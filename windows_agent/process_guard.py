"""
SpectreKernel v2.0 - Fast Event-Diff Process & LOLBin WatchGuard
==================================================================
Replaces v1.0's slow substring process scanner (which spawned powershell.exe or
false-triggered on paths containing 'ducky') with:

1. Ultra-fast (~0.07ms) `psutil.pids()` set-diff polling at 100ms intervals,
   inspecting ONLY newly created PIDs (zero child shell spawns).
2. Reconstructed LOLBin / interpreter command-line evaluation through the
   Step 2 obfuscation decoder (`normalize_and_decode_command`), critical-pattern
   signatures, Payload Studio classifier, and recent Win+R / BadUSB correlation.
3. Saved-file AST & capability scanning via `SavedFileCapabilityGuard` when a
   spawned shell or interpreter launches a local script (`.py`, `.ps1`, `.bat`,
   `.vbs`, `.hta`).
4. Periodic 1s outbound socket inspection on live shells/interpreters to catch
   delayed C2 reverse-shell connections (`4444`, `1337`, `8888`, `9001`, `9090`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    from .command_guard import (
        PreEnterCommandGuard,
        _extract_inline_python_code,
        detect_critical_patterns,
        normalize_and_decode_command,
    )
    from .file_capability_guard import analyze_python_ast, extract_script_targets
except ImportError:
    from command_guard import (
        PreEnterCommandGuard,
        _extract_inline_python_code,
        detect_critical_patterns,
        normalize_and_decode_command,
    )
    from file_capability_guard import analyze_python_ast, extract_script_targets


LOLBIN_PROCESS_NAMES: frozenset[str] = frozenset({
    "powershell",
    "pwsh",
    "powershell_ise",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "rundll32",
    "wmic",
    "installutil",
    "regasm",
    "regsvcs",
    "cmstp",
    "msiexec",
    "forfiles",
    "hh",
    "odbcconf",
    "certreq",
})

SCRIPT_INTERPRETER_NAMES: frozenset[str] = frozenset({
    "python",
    "pythonw",
    "python3",
    "py",
    "bash",
    "sh",
    "zsh",
    "dash",
    "wsl",
    "node",
})

MONITORED_PROCESS_NAMES: frozenset[str] = LOLBIN_PROCESS_NAMES | SCRIPT_INTERPRETER_NAMES

C2_PORTS: frozenset[int] = frozenset({4444, 1337, 8888, 9001, 9090})

_TRUSTED_IDE_PARENTS: frozenset[str] = frozenset({
    "agy",
    "antigravity ide",
    "code",
    "code - insiders",
    "cursor",
    "windsurf",
    "devenv",
    "pycharm64",
    "idea64",
})

_SPECTRE_OWN_FILES: Tuple[str, ...] = (
    "spectre_badusb_shield.py",
    "spectre_engine.py",
    "device_trust.py",
    "command_guard.py",
    "file_capability_guard.py",
    "test_payload.py",
    "harden_windows.ps1",
    "process_guard.py",
    "corpus_trainer.py",
    "test_step3_guards.py",
    "test_payload_corpus.py",
    "test_device_trust.py",
    "run_verification_suite.py",
)


def _norm_proc_name(name: str) -> str:
    low = (name or "").strip().lower()
    if low.endswith(".exe"):
        low = low[:-4]
    return low


@dataclass
class ProcessThreat:
    pid: int
    ppid: int
    name: str
    parent_name: str
    cmdline: str
    reasons: List[str] = field(default_factory=list)
    probability: float = 0.0
    c2_remote: str = ""
    target_file: str = ""
    terminated: bool = False


def terminate_process_tree(pid: int) -> int:
    """Terminates a process and all its descendants cleanly. Returns terminated count."""
    if psutil is None or not pid or pid == os.getpid():
        return 0
    killed = 0
    try:
        parent = psutil.Process(int(pid))
        children = []
        try:
            children = parent.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            children = []
        for child in reversed(children):
            try:
                child.kill()
                killed += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        try:
            parent.kill()
            killed += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return killed


class WindowsProcessGuard:
    """
    Event-diff process watchguard using `psutil.pids()` set subtraction (~0.07ms/tick)
    plus CommandClassifier + SavedFileCapabilityGuard + C2 socket detection.
    """

    def __init__(
        self,
        command_guard: Optional[PreEnterCommandGuard] = None,
        on_threat_killed: Optional[Callable[[ProcessThreat], None]] = None,
        poll_interval_sec: float = 0.10,
        recent_trigger_window_sec: float = 20.0,
        enable_c2_trap: bool = True,
        dry_run: bool = False,
    ):
        self.command_guard = command_guard or PreEnterCommandGuard()
        self.on_threat_killed = on_threat_killed
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self.recent_trigger_window_sec = float(recent_trigger_window_sec)
        self.enable_c2_trap = enable_c2_trap
        self.dry_run = dry_run

        self._self_pid = os.getpid()
        self._seen_pids: Set[int] = set()
        self._active_shell_pids: Dict[int, Tuple[str, str]] = {}
        self._last_trigger_ts: float = 0.0
        self._trigger_source: str = ""
        self._tick_count: int = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._killed_pids: Set[int] = set()

    def note_suspicious_input(self, source: str = "input", ts: Optional[float] = None) -> None:
        """Marks a recent Win+R / untrusted USB / Pre-ENTER event for correlation."""
        now = ts if ts is not None else time.monotonic()
        with self._lock:
            self._last_trigger_ts = now
            self._trigger_source = source

    def has_recent_trigger(self, now: Optional[float] = None) -> bool:
        ts = now if now is not None else time.monotonic()
        with self._lock:
            return self._last_trigger_ts > 0.0 and (ts - self._last_trigger_ts) <= self.recent_trigger_window_sec

    @staticmethod
    def _is_self_component(cmdline: str) -> bool:
        low = (cmdline or "").lower()
        return any(marker in low for marker in _SPECTRE_OWN_FILES)

    def evaluate_spawn(
        self,
        pid: int,
        name: str,
        cmdline_list: List[str],
        parent_name: str = "",
        cwd: str = "",
        ppid: int = 0,
        remote_conns: Optional[List[Tuple[str, int]]] = None,
        recent_trigger: bool = False,
    ) -> Optional[ProcessThreat]:
        """
        Pure evaluation method for a spawned process snapshot.
        Safe to invoke directly from unit tests on any OS.
        """
        if not pid or pid == self._self_pid:
            return None

        norm_name = _norm_proc_name(name)
        cmd_str = " ".join(str(x) for x in (cmdline_list or []) if x is not None).strip()
        if self._is_self_component(cmd_str):
            return None

        reasons: List[str] = []
        prob = 0.0
        target_file = ""
        c2_remote = ""

        # 1. C2 socket port check across ALL processes (catches even compiled C/Go/Rust binaries)
        if remote_conns:
            for raddr, rport in remote_conns:
                if int(rport) in C2_PORTS:
                    c2_remote = f"{raddr}:{rport}"
                    reasons.append(f"Outbound C2 reverse-shell connection to {c2_remote}")
                    prob = max(prob, 0.99)
                    break

        if norm_name not in MONITORED_PROCESS_NAMES:
            if not reasons:
                return None
            return ProcessThreat(
                pid=int(pid),
                ppid=int(ppid),
                name=name,
                parent_name=parent_name,
                cmdline=cmd_str,
                reasons=reasons[:4],
                probability=prob,
                c2_remote=c2_remote,
            )

        # 2. Command-line analysis for LOLBins (with arguments) & script interpreters
        if cmd_str and len(cmdline_list) > 1:
            if norm_name in LOLBIN_PROCESS_NAMES:
                norm_parent = _norm_proc_name(parent_name)
                if norm_parent in _TRUSTED_IDE_PARENTS and not recent_trigger:
                    # IDE internal host wrappers (e.g. UTF8Encoding / LanguageMode probe) must only be killed
                    # on high-signal exploit primitives, decoded Base64 payloads, or malicious AST script files.
                    combined, decoded = normalize_and_decode_command(cmd_str)
                    crit = detect_critical_patterns(combined, cmd_str, decoded)
                    if crit:
                        prob = max(prob, 0.97)
                        for r in crit:
                            if r not in reasons:
                                reasons.append(r)
                    elif self.command_guard.file_guard is not None and extract_script_targets(cmd_str):
                        file_res = self.command_guard.file_guard.inspect_command_files(
                            cmd_str,
                            search_dirs=[cwd] if cwd else [],
                        )
                        if file_res is not None and file_res.action == "BLOCK":
                            prob = max(prob, file_res.probability)
                            target_file = file_res.file_path
                            for r in file_res.reasons:
                                if r not in reasons:
                                    reasons.append(r)
                else:
                    verdict = self.command_guard.evaluate_command(
                        cmd_str,
                        win_r_macro=recent_trigger or (norm_parent == "explorer"),
                        robotic_timing=recent_trigger,
                        target_window=parent_name or "Spawned Process",
                        cwd_candidates=[cwd] if cwd else [],
                        check_files=True,
                    )
                    if verdict.action == "BLOCK":
                        prob = max(prob, verdict.probability)
                        target_file = verdict.target_file
                        for r in verdict.reasons:
                            if r not in reasons:
                                reasons.append(r)
            else:
                # For Python / Node / Bash: rely on explicit critical patterns, inline Python -c AST,
                # and structural script-file capability checks to keep dev workflows FP-free.
                combined, decoded = normalize_and_decode_command(cmd_str)
                crit = detect_critical_patterns(combined, cmd_str, decoded)
                if crit:
                    prob = max(prob, 0.97)
                    for r in crit:
                        if r not in reasons:
                            reasons.append(r)
                else:
                    inline_py = None
                    for idx_arg, tok in enumerate(cmdline_list[1:], start=1):
                        if str(tok) == "-c" and idx_arg + 1 < len(cmdline_list):
                            inline_py = str(cmdline_list[idx_arg + 1])
                            break
                    if not inline_py:
                        inline_py = _extract_inline_python_code(cmd_str)
                    if inline_py:
                        inline_res = analyze_python_ast(inline_py, file_path="<python -c>")
                        if inline_res.action == "BLOCK":
                            prob = max(prob, inline_res.probability)
                            for r in inline_res.reasons:
                                if r not in reasons:
                                    reasons.append(r)
                    if not reasons and self.command_guard.file_guard is not None and extract_script_targets(cmd_str):
                        file_res = self.command_guard.file_guard.inspect_command_files(
                            cmd_str,
                            search_dirs=[cwd] if cwd else [],
                        )
                        if file_res is not None and file_res.action == "BLOCK":
                            prob = max(prob, file_res.probability)
                            target_file = file_res.file_path
                            for r in file_res.reasons:
                                if r not in reasons:
                                    reasons.append(r)

        if not reasons:
            return None

        return ProcessThreat(
            pid=int(pid),
            ppid=int(ppid),
            name=name,
            parent_name=parent_name,
            cmdline=cmd_str,
            reasons=reasons[:4],
            probability=prob,
            c2_remote=c2_remote,
            target_file=target_file,
        )

    def _inspect_pid(self, pid: int, recent_trigger: bool, check_c2: bool = False) -> Optional[ProcessThreat]:
        if psutil is None or pid in self._killed_pids or pid == self._self_pid:
            return None
        try:
            proc = psutil.Process(pid)
            name = proc.name() or ""
            exe_low = ""
            try:
                exe_low = (proc.exe() or "").lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass
            is_monitored = _norm_proc_name(name) in MONITORED_PROCESS_NAMES
            is_temp_bin = any(tok in exe_low for tok in ("\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/"))
            if not is_monitored and not is_temp_bin:
                return None

            ppid = proc.ppid()
            parent_name = ""
            try:
                if ppid:
                    parent_name = psutil.Process(ppid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            try:
                cmdline_list = proc.cmdline()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cmdline_list = []

            cwd = ""
            try:
                cwd = proc.cwd()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass

            self._active_shell_pids[pid] = (name, " ".join(cmdline_list))

            remote_conns: List[Tuple[str, int]] = []
            if check_c2 and self.enable_c2_trap:
                try:
                    for c in proc.net_connections(kind="inet"):
                        if c.raddr and len(c.raddr) >= 2 and int(c.raddr.port) in C2_PORTS:
                            remote_conns.append((str(c.raddr.ip), int(c.raddr.port)))
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError):
                    pass

            return self.evaluate_spawn(
                pid=pid,
                name=name,
                cmdline_list=cmdline_list,
                parent_name=parent_name,
                cwd=cwd,
                ppid=ppid,
                remote_conns=remote_conns,
                recent_trigger=recent_trigger,
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None

    def _sweep_active_c2_sockets(self) -> List[ProcessThreat]:
        threats: List[ProcessThreat] = []
        if psutil is None or not self.enable_c2_trap:
            return threats
        for pid in list(self._active_shell_pids.keys()):
            if pid in self._killed_pids or pid == self._self_pid:
                self._active_shell_pids.pop(pid, None)
                continue
            try:
                proc = psutil.Process(pid)
                name, cmd_str = self._active_shell_pids[pid]
                if self._is_self_component(cmd_str):
                    continue
                for c in proc.net_connections(kind="inet"):
                    if c.raddr and len(c.raddr) >= 2 and int(c.raddr.port) in C2_PORTS:
                        remote = f"{c.raddr.ip}:{c.raddr.port}"
                        threats.append(
                            ProcessThreat(
                                pid=pid,
                                ppid=proc.ppid(),
                                name=name,
                                parent_name="",
                                cmdline=cmd_str,
                                reasons=[f"Outbound C2 reverse-shell connection to {remote}"],
                                probability=0.99,
                                c2_remote=remote,
                            )
                        )
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError):
                self._active_shell_pids.pop(pid, None)
        return threats

    def _handle_threat(self, threat: ProcessThreat) -> None:
        self._killed_pids.add(threat.pid)
        if not self.dry_run:
            terminate_process_tree(threat.pid)
            threat.terminated = True
        self._active_shell_pids.pop(threat.pid, None)
        if self.on_threat_killed:
            try:
                self.on_threat_killed(threat)
            except Exception:
                pass

    def prime_baseline(self) -> None:
        if psutil is None:
            return
        self._seen_pids = set(psutil.pids())

    def scan_once(self, now: Optional[float] = None) -> List[ProcessThreat]:
        """Executes one fast PID-diff tick. Returns detected ProcessThreat entries."""
        if psutil is None:
            return []
        if not self._seen_pids:
            self.prime_baseline()
            return []

        current_pids = set(psutil.pids())
        new_pids = current_pids - self._seen_pids
        self._seen_pids = current_pids
        for dead in list(self._active_shell_pids.keys()):
            if dead not in current_pids:
                self._active_shell_pids.pop(dead, None)

        recent = self.has_recent_trigger(now)
        detected: List[ProcessThreat] = []

        for pid in new_pids:
            threat = self._inspect_pid(pid, recent_trigger=recent, check_c2=True)
            if threat is not None:
                self._handle_threat(threat)
                detected.append(threat)

        self._tick_count += 1
        if self._tick_count % 10 == 0:
            for threat in self._sweep_active_c2_sockets():
                self._handle_threat(threat)
                detected.append(threat)

        return detected

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.prime_baseline()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="spectre-process-guard")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=1.5)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_sec)
