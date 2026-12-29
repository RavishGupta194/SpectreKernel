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
        detect_critical_pattern_details,
        detect_critical_patterns,
        normalize_and_decode_command,
        sanitize_command_for_log,
    )
    from .file_capability_guard import analyze_python_ast, extract_script_targets, is_verified_ps_ast_worker
except ImportError:
    from command_guard import (
        PreEnterCommandGuard,
        _extract_inline_python_code,
        detect_critical_pattern_details,
        detect_critical_patterns,
        normalize_and_decode_command,
        sanitize_command_for_log,
    )
    from file_capability_guard import analyze_python_ast, extract_script_targets, is_verified_ps_ast_worker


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

_SPECTRE_OWN_FILES: Tuple[str, ...] = (
    "spectre_badusb_shield.py",
    "spectre_engine.py",
    "device_trust.py",
    "command_guard.py",
    "file_capability_guard.py",
    "test_payload.py",
    "harden_windows.ps1",
    "process_guard.py",
    "runtime_telemetry.py",
    "runtime_behavior.py",
    "corpus_trainer.py",
    "test_step3_guards.py",
    "test_payload_corpus.py",
    "test_device_trust.py",
    "test_phase1_reliability.py",
    "test_phase2_static_ast.py",
    "test_phase3_correlation.py",
    "test_phase3_corpus_daemon.py",
    "test_phase3_extreme.py",
    "test_phase3b_behavior.py",
    "test_phase3_sast_dast_load.py",
    "test_fp_regressions.py",
    "ransomware_detector.py",
    "test_phase4_ransomware.py",
    "test_phase4_sast_dast_load.py",
    "run_verification_suite.py",
)


def _norm_proc_name(name: str) -> str:
    low = (name or "").strip().lower()
    if low.endswith(".exe"):
        low = low[:-4]
    return low


@dataclass
class TerminationOutcome:
    """Verified outcome of a process-tree termination attempt."""
    status: str  # "SUCCESS" | "PARTIAL" | "FAILED" | "ALREADY_EXITED" | "SIMULATED" | "OBSERVED_ONLY"
    primary_terminated: bool = False
    killed_pids: List[int] = field(default_factory=list)
    survived_pids: List[int] = field(default_factory=list)
    attempted_pids: List[int] = field(default_factory=list)
    error: str = ""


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
    decision: str = "KILL"  # "KILL" | "WARN"
    rule_hits: List[str] = field(default_factory=list)
    ml_score: Optional[float] = None
    heuristic_risk: float = 0.0
    analysis_coverage: str = ""
    redacted_cmdline: str = ""
    enforcement_attempted: bool = False
    enforcement_status: str = "OBSERVED_ONLY"
    killed_pids: List[int] = field(default_factory=list)
    survived_pids: List[int] = field(default_factory=list)
    pre_execution_prevented: bool = False
    prevention_stage: str = "POST_SPAWN_PROCESS_TERMINATION"

    def __post_init__(self) -> None:
        if not self.redacted_cmdline and self.cmdline:
            self.redacted_cmdline = sanitize_command_for_log(self.cmdline)


def _is_pid_still_running(proc) -> bool:
    try:
        return bool(proc.is_running())
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def _default_terminate_process_tree_detailed(pid: int) -> TerminationOutcome:
    """Terminates process tree via psutil and verifies whether processes actually exited."""
    if psutil is None or not pid or int(pid) == os.getpid():
        return TerminationOutcome(status="FAILED", error="psutil unavailable or invalid pid")

    target_pid = int(pid)
    attempted: List[int] = [target_pid]
    killed: List[int] = []
    survived: List[int] = []
    errors: List[str] = []

    try:
        parent = psutil.Process(target_pid)
    except psutil.NoSuchProcess:
        return TerminationOutcome(status="ALREADY_EXITED", attempted_pids=attempted)
    except (psutil.AccessDenied, OSError) as exc:
        return TerminationOutcome(
            status="FAILED",
            attempted_pids=attempted,
            survived_pids=[target_pid],
            error=type(exc).__name__,
        )

    children = []
    try:
        children = parent.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        children = []

    for child in reversed(children):
        cpid = int(getattr(child, "pid", 0) or 0)
        if not cpid or cpid == os.getpid():
            continue
        attempted.append(cpid)
        try:
            child.kill()
            try:
                child.wait(timeout=0.05)
            except Exception:
                pass
            if _is_pid_still_running(child):
                survived.append(cpid)
            else:
                killed.append(cpid)
        except psutil.NoSuchProcess:
            killed.append(cpid)
        except (psutil.AccessDenied, OSError) as exc:
            survived.append(cpid)
            errors.append(f"child {cpid}: {type(exc).__name__}")

    primary_dead = False
    try:
        parent.kill()
        try:
            parent.wait(timeout=0.08)
        except Exception:
            pass
        if _is_pid_still_running(parent):
            survived.append(target_pid)
        else:
            killed.append(target_pid)
            primary_dead = True
    except psutil.NoSuchProcess:
        # Target exited right before/during kill call
        if not killed and not survived:
            return TerminationOutcome(status="ALREADY_EXITED", attempted_pids=attempted)
        primary_dead = True
    except (psutil.AccessDenied, OSError) as exc:
        survived.append(target_pid)
        errors.append(f"parent {target_pid}: {type(exc).__name__}")

    if not primary_dead:
        status = "FAILED"
    elif survived:
        status = "PARTIAL"
    else:
        status = "SUCCESS"
    return TerminationOutcome(
        status=status,
        primary_terminated=primary_dead,
        killed_pids=killed,
        survived_pids=survived,
        attempted_pids=attempted,
        error="; ".join(errors[:3]),
    )


def terminate_process_tree(pid: int) -> int:
    """Terminates a process tree cleanly and returns verified terminated PID count."""
    return len(_default_terminate_process_tree_detailed(pid).killed_pids)


_DEFAULT_TERMINATE_FN = terminate_process_tree


def terminate_process_tree_detailed(pid: int) -> TerminationOutcome:
    """
    Executes tree termination and honors monkeypatched `terminate_process_tree`
    in unit tests without ever reporting unverified kills as successful.
    """
    if terminate_process_tree is not _DEFAULT_TERMINATE_FN:
        res = terminate_process_tree(int(pid))
        if isinstance(res, TerminationOutcome):
            return res
        if isinstance(res, dict):
            st = str(res.get("status", "FAILED")).upper()
            return TerminationOutcome(
                status=st,
                primary_terminated=bool(res.get("primary_terminated", st in ("SUCCESS", "PARTIAL"))),
                killed_pids=list(res.get("killed_pids") or ([] if st == "FAILED" else [int(pid)])),
                survived_pids=list(res.get("survived_pids") or []),
                attempted_pids=list(res.get("attempted_pids") or [int(pid)]),
                error=str(res.get("error", "")),
            )
        count = int(res or 0)
        if count > 0:
            return TerminationOutcome(
                status="SUCCESS",
                primary_terminated=True,
                killed_pids=[int(pid)],
                attempted_pids=[int(pid)],
            )
        return TerminationOutcome(
            status="FAILED",
            primary_terminated=False,
            survived_pids=[int(pid)],
            attempted_pids=[int(pid)],
            error="Termination returned 0",
        )
    return _default_terminate_process_tree_detailed(pid)


class WindowsProcessGuard:
    """
    Event-diff process watchguard using `psutil.pids()` set subtraction (~0.07ms/tick)
    plus CommandClassifier + SavedFileCapabilityGuard + C2 socket detection.
    """

    def __init__(
        self,
        command_guard: Optional[PreEnterCommandGuard] = None,
        on_threat_killed: Optional[Callable[[ProcessThreat], None]] = None,
        on_threat_warn: Optional[Callable[[ProcessThreat], None]] = None,
        poll_interval_sec: float = 0.10,
        recent_trigger_window_sec: float = 20.0,
        enable_c2_trap: bool = True,
        dry_run: bool = False,
    ):
        self.command_guard = command_guard or PreEnterCommandGuard()
        self.on_threat_killed = on_threat_killed
        self.on_threat_warn = on_threat_warn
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

    def _get_recent_trigger_state(self, now: Optional[float] = None) -> Tuple[bool, str]:
        ts = now if now is not None else time.monotonic()
        with self._lock:
            active = self._last_trigger_ts > 0.0 and (ts - self._last_trigger_ts) <= self.recent_trigger_window_sec
            return active, (self._trigger_source if active else "")

    @staticmethod
    def _is_self_component(
        cmdline: str,
        proc_name: str = "",
        cmdline_list: Optional[List[str]] = None,
    ) -> bool:
        """
        Verify whether a spawned process is a legitimate SpectreKernel Python entrypoint.
        Never exempts shells/LOLBins (powershell/cmd/wscript/etc.) on filename substrings.
        """
        tokens = list(cmdline_list) if cmdline_list else (cmdline or "").split()
        if not tokens and not proc_name:
            return False
        exe_norm = _norm_proc_name(proc_name or (tokens[0] if tokens else ""))
        if exe_norm == "spectre_badusb_shield":
            return True
        if exe_norm in LOLBIN_PROCESS_NAMES:
            # Allow only explicit non-Command harden_windows.ps1 script invocations without shell chainer tokens
            low_full = (cmdline or "").lower()
            if (
                exe_norm in ("powershell", "powershell_ise", "pwsh")
                and "harden_windows.ps1" in low_full
                and " -command" not in low_full
                and " -c " not in low_full
                and not any(op in low_full for op in (";", "|", "&&", "$(", "`"))
            ):
                return any(os.path.basename(str(t).strip('"').strip("'").lower()) == "harden_windows.ps1" for t in tokens[1:])
            return False
        if exe_norm not in ("python", "pythonw", "python3", "py"):
            return False

        # For Python runners, never exempt inline `-c` code; require a clean script argument matching _SPECTRE_OWN_FILES
        for idx, tok in enumerate(tokens[1:], start=1):
            t = str(tok or "").strip().strip('"').strip("'")
            if not t:
                continue
            if t == "-c":
                return False
            if t.startswith("-"):
                continue
            if any(bad in t for bad in (";", "|", "&", "$", "<", ">", "`", "\r", "\n")) or "://" in t:
                return False
            base = os.path.basename(t.replace("\\", "/")).lower()
            if base in _SPECTRE_OWN_FILES:
                return True
            # First positional non-flag arg wasn't a Spectre file (don't match user args after script)
            if idx >= 1:
                return False
        return False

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
        trigger_source: str = "",
    ) -> Optional[ProcessThreat]:
        """
        Pure evaluation method for a spawned process snapshot.
        Safe to invoke directly from unit tests on any OS.
        """
        if not pid or pid == self._self_pid:
            return None

        norm_name = _norm_proc_name(name)
        cmd_str = " ".join(str(x) for x in (cmdline_list or []) if x is not None).strip()
        if is_verified_ps_ast_worker(
            cmdline_list,
            ppid,
            expected_parent_pids={self._self_pid},
        ):
            return None
        if self._is_self_component(cmd_str, proc_name=name, cmdline_list=cmdline_list):
            return None

        reasons: List[str] = []
        rule_hits: List[str] = []
        prob = 0.0
        ml_score: Optional[float] = None
        coverage = ""
        decision = "KILL"
        target_file = ""
        c2_remote = ""

        # 1. Monitored destination port telemetry (port number alone NEVER justifies process termination)
        if remote_conns:
            for raddr, rport in remote_conns:
                if int(rport) in C2_PORTS:
                    c2_remote = f"{raddr}:{rport}"
                    reasons.append(
                        f"Outbound connection to monitored port {c2_remote} (port alone cannot prove malicious intent; observed only)"
                    )
                    rule_hits.append("NETWORK_PORT_REVIEW")
                    prob = max(prob, 0.45)
                    coverage = "PORT_HEURISTIC_UNCORROBORATED"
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
                decision="WARN",
                rule_hits=rule_hits,
                heuristic_risk=prob,
                analysis_coverage=coverage,
                redacted_cmdline=sanitize_command_for_log(cmd_str),
            )

        # Evaluate local script target & wrapper safety before Shared Allow-Once check
        resolved_target_hint = ""
        has_critical_wrapper_flags = False
        if cmd_str:
            combined_probe, decoded_probe = normalize_and_decode_command(cmd_str)
            has_critical_wrapper_flags = bool(detect_critical_patterns(combined_probe, cmd_str, decoded_probe))
        if cmd_str and len(cmdline_list) > 1 and self.command_guard.file_guard is not None:
            for _, tc in extract_script_targets(cmd_str):
                res_path = self.command_guard.file_guard.resolve_path(
                    tc, raw_cmd=cmd_str, search_dirs=[cwd] if cwd else []
                )
                if res_path:
                    resolved_target_hint = res_path
                    break

        if cmd_str:
            consumed_once = self.command_guard.allow_once_broker.consume_process(
                cmd_str,
                target_file=resolved_target_hint,
                has_critical_flags=has_critical_wrapper_flags,
                ppid=int(ppid or 0),
                cwd=cwd or "",
            )
            if consumed_once:
                return None

        # 2. Evidence-based command & file capability evaluation across ALL parents
        has_corroborated_kill = False
        if cmd_str and len(cmdline_list) > 1:
            if norm_name in LOLBIN_PROCESS_NAMES:
                actual_win_r = bool(recent_trigger and trigger_source in ("", "hotkey_win_r"))
                verdict = self.command_guard.evaluate_command(
                    cmd_str,
                    win_r_macro=actual_win_r,
                    robotic_timing=recent_trigger,
                    target_window=parent_name or "Spawned Process",
                    cwd_candidates=[cwd] if cwd else [],
                    check_files=True,
                    allow_ml_only=True,
                )
                if verdict.action == "BLOCK":
                    ml_score = verdict.ml_score
                    coverage = verdict.analysis_coverage
                    target_file = verdict.target_file
                    rule_hits.extend(verdict.rule_hits)
                    non_ml_rules = [
                        r for r in verdict.rule_hits
                        if not r.startswith("ML_CLI_") and r != "ALLOW_ONCE_OVERRIDE"
                    ]
                    if non_ml_rules or target_file or recent_trigger:
                        has_corroborated_kill = True
                        decision = "KILL"
                        prob = max(prob, verdict.heuristic_risk)
                    else:
                        # Uncorroborated ML classifier score alone -> WARN only (no live kill)
                        decision = "WARN"
                        prob = max(prob, verdict.heuristic_risk)
                    for r in verdict.reasons:
                        if r not in reasons:
                            reasons.append(r)
                elif verdict.action == "WARN":
                    decision = "WARN"
                    prob = max(prob, verdict.heuristic_risk)
                    ml_score = verdict.ml_score
                    coverage = verdict.analysis_coverage
                    target_file = verdict.target_file
                    rule_hits.extend(verdict.rule_hits)
                    for r in verdict.reasons:
                        if r not in reasons:
                            reasons.append(r)
            else:
                # For Python / Node / Bash: rely on explicit critical patterns, inline Python -c AST,
                # and structural script-file capability checks to keep dev workflows FP-free.
                combined, decoded = normalize_and_decode_command(cmd_str)
                crit_details = detect_critical_pattern_details(combined, cmd_str, decoded)
                if crit_details:
                    has_corroborated_kill = True
                    prob = max(prob, 0.97)
                    coverage = "PROCESS_CRITICAL_RULES"
                    for rid, desc in crit_details:
                        if rid not in rule_hits:
                            rule_hits.append(rid)
                        if desc not in reasons:
                            reasons.append(desc)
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
                            has_corroborated_kill = True
                            prob = max(prob, inline_res.heuristic_risk)
                            coverage = inline_res.analysis_coverage
                            rule_hits.extend(inline_res.rule_hits)
                            for r in inline_res.reasons:
                                if r not in reasons:
                                    reasons.append(r)
                    if not has_corroborated_kill and self.command_guard.file_guard is not None and extract_script_targets(cmd_str):
                        file_res = self.command_guard.file_guard.inspect_command_files(
                            cmd_str,
                            search_dirs=[cwd] if cwd else [],
                        )
                        if file_res is not None and file_res.action == "BLOCK":
                            has_corroborated_kill = True
                            prob = max(prob, file_res.heuristic_risk)
                            target_file = file_res.file_path
                            coverage = file_res.analysis_coverage
                            rule_hits.extend(file_res.rule_hits)
                            for r in file_res.reasons:
                                if r not in reasons:
                                    reasons.append(r)

        if not reasons:
            return None

        final_decision = "KILL" if has_corroborated_kill else "WARN"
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
            decision=final_decision,
            rule_hits=sorted(set(rule_hits)),
            ml_score=ml_score,
            heuristic_risk=prob,
            analysis_coverage=coverage,
            redacted_cmdline=sanitize_command_for_log(cmd_str),
        )

    def _inspect_pid(
        self,
        pid: int,
        recent_trigger: bool,
        check_c2: bool = False,
        trigger_source: str = "",
    ) -> Optional[ProcessThreat]:
        if psutil is None or pid == self._self_pid:
            return None
        with self._lock:
            if pid in self._killed_pids:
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

            with self._lock:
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
                trigger_source=trigger_source,
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None

    def _sweep_active_c2_sockets(self) -> List[ProcessThreat]:
        threats: List[ProcessThreat] = []
        if psutil is None or not self.enable_c2_trap:
            return threats
        with self._lock:
            active_items = list(self._active_shell_pids.items())
            killed_snapshot = set(self._killed_pids)
        for pid, (name, cmd_str) in active_items:
            if pid in killed_snapshot or pid == self._self_pid:
                with self._lock:
                    self._active_shell_pids.pop(pid, None)
                continue
            try:
                proc = psutil.Process(pid)
                if self._is_self_component(cmd_str, proc_name=name):
                    continue
                for c in proc.net_connections(kind="inet"):
                    if c.raddr and len(c.raddr) >= 2 and int(c.raddr.port) in C2_PORTS:
                        remote = f"{c.raddr.ip}:{c.raddr.port}"
                        # Check if process also exhibits corroborated malicious CLI/script evidence
                        combined, decoded = normalize_and_decode_command(cmd_str)
                        crit_details = detect_critical_pattern_details(combined, cmd_str, decoded)
                        has_corroborated = bool(crit_details)
                        threats.append(
                            ProcessThreat(
                                pid=pid,
                                ppid=proc.ppid(),
                                name=name,
                                parent_name="",
                                cmdline=cmd_str,
                                reasons=(
                                    [d for _, d in crit_details]
                                    + [f"Outbound connection on monitored port {remote}"]
                                ) if has_corroborated else [
                                    f"Outbound connection to monitored port {remote} (port alone cannot prove malicious intent; observed only)"
                                ],
                                probability=0.95 if has_corroborated else 0.45,
                                c2_remote=remote,
                                decision="KILL" if has_corroborated else "WARN",
                                rule_hits=([r for r, _ in crit_details] + ["NETWORK_PORT_REVIEW"]) if has_corroborated else ["NETWORK_PORT_REVIEW"],
                                heuristic_risk=0.95 if has_corroborated else 0.45,
                                analysis_coverage="RUNTIME_SOCKET_PLUS_CLI_RULES" if has_corroborated else "PORT_HEURISTIC_UNCORROBORATED",
                                redacted_cmdline=sanitize_command_for_log(cmd_str),
                            )
                        )
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, AttributeError):
                with self._lock:
                    self._active_shell_pids.pop(pid, None)
        return threats

    def _handle_threat(self, threat: ProcessThreat) -> None:
        with self._lock:
            if len(self._killed_pids) >= 4096:
                self._killed_pids.clear()
            self._killed_pids.add(threat.pid)
        if threat.decision == "WARN":
            threat.terminated = False
            threat.enforcement_attempted = False
            threat.enforcement_status = "OBSERVED_ONLY"
            if self.on_threat_warn:
                try:
                    self.on_threat_warn(threat)
                except Exception:
                    pass
            return
        if self.dry_run:
            threat.terminated = False
            threat.enforcement_attempted = False
            threat.enforcement_status = "SIMULATED"
        else:
            outcome = terminate_process_tree_detailed(threat.pid)
            threat.enforcement_attempted = (outcome.status != "ALREADY_EXITED")
            threat.enforcement_status = outcome.status
            threat.killed_pids = list(outcome.killed_pids)
            threat.survived_pids = list(outcome.survived_pids)
            # Only confirm full containment when primary and tree stopped successfully
            threat.terminated = (outcome.status == "SUCCESS" and outcome.primary_terminated)
        with self._lock:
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
        with self._lock:
            for dead in list(self._active_shell_pids.keys()):
                if dead not in current_pids:
                    self._active_shell_pids.pop(dead, None)

        recent, trig_src = self._get_recent_trigger_state(now)
        detected: List[ProcessThreat] = []

        for pid in new_pids:
            threat = self._inspect_pid(pid, recent_trigger=recent, check_c2=True, trigger_source=trig_src)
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
