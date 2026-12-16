"""
SpectreKernel v2.0 - Saved-Script Pre-ENTER AST & Capability Guard
==================================================================
Inspects local script files (.py, .pyw, .ps1, .bat, .cmd, .vbs, .js, .hta)
referenced inside terminal/Run commands BEFORE ENTER executes them.

Zero hardcoded script filenames:
- Python files are parsed with stdlib `ast` to extract real behavioral
  capabilities (media hardware capture, keylogging/screen spy, mass FS walk +
  crypto encryption, dynamic base64/zlib exec, persistence, native Win32 APIs).
- PowerShell/Batch/WSH/HTA scripts are deobfuscated & evaluated through the
  Step 2 command classifier + .NET/COM/WSH capability rules.
"""

from __future__ import annotations

import ast
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import os
import re
import shlex
import sys
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:
    psutil = None

IS_WINDOWS = sys.platform.startswith("win")
MAX_SCAN_FILE_BYTES = 512 * 1024

_SCRIPT_EXTS = (".py", ".pyw", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".sh")
_PYTHON_RUNNERS = frozenset({"python", "python.exe", "python3", "python3.exe", "py", "py.exe"})
_PS_RUNNERS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_WSH_RUNNERS = frozenset({"wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe"})
_BASH_RUNNERS = frozenset({"bash", "bash.exe", "sh", "sh.exe", "zsh", "dash"})
_SHELL_WRAPPERS = frozenset({"cmd", "cmd.exe", "call", "start", "wsl", "wsl.exe"})

# Python AST Capability Match Tables
_MEDIA_API_SUFFIXES = (
    "cv2.videocapture", "videocapture", "pyaudio.pyaudio", "sounddevice.rec",
    "sounddevice.inputstream", "capcreatecapturewindow", "mediacapture",
)
_SPY_INPUT_MODULES = ("pynput", "keyboard", "mss", "imagegrab")
_SPY_CALL_SUFFIXES = (
    "setwindowshookex", "setwindowshookexw", "setwindowshookexa", "getasynckeystate",
    "imagegrab.grab", "pyautogui.screenshot", "keyboard.hook", "keyboard.on_press",
    "keyboard.read_event", "pynput.keyboard.listener", "pynput.mouse.listener",
    "keyboard.listener", "mouse.listener",
)
_FS_WALK_SUFFIXES = ("os.walk", "os.scandir", "rglob", "glob.glob", "glob.iglob", "shutil.rmtree")
_CRYPTO_MODULES = ("cryptography", "crypto", "cryptodome", "nacl", "fernet", "pycryptodome")
_CRYPTO_CALL_SUFFIXES = (
    "fernet", "aes.new", "chacha20", "pbkdf2_hmac", "pbkdf2hmac", "cipher.encryptor",
)
_CRYPTO_METHOD_SHORTS = frozenset({"encrypt", "encrypt_bytes", "encrypt_file", "encryptor"})
_DYNAMIC_EXEC_FUNCS = frozenset({"exec", "eval", "compile", "__import__"})
_DECODE_OR_FETCH_SUFFIXES = (
    "b64decode", "b64encode", "zlib.decompress", "gzip.decompress", "lzma.decompress",
    "marshal.loads", "codecs.decode", "bytes.fromhex", "urlopen", "requests.get",
)
_NATIVE_INJECT_SUFFIXES = (
    "virtualalloc", "virtualallocex", "createremotethread", "writeprocessmemory",
    "rtlmovememory", "ntallocatevirtualmemory", "shellexecutew",
)
_NETWORK_MODULES = ("socket", "requests", "urllib", "http.client", "smtplib", "ftplib", "aiohttp", "httpx")
_NETWORK_CALL_SUFFIXES = (
    "socket.socket", ".connect", ".connect_ex", "urlopen", "requests.post", "requests.put",
    "requests.get", "httpx.post", "aiohttp.clientsession", ".sendmail",
)
_WEBHOOK_URL_RE = re.compile(
    r"https?://(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site/|transfer\.sh/)",
    re.I,
)

# PowerShell / Batch / VBS script capability patterns
_PS_CAPABILITY_RULES = [
    ("CAP_PS_PINVOKE_NATIVE", re.compile(r"\bAdd-Type\b.*?\b(?:DllImport|VirtualAlloc|CreateRemoteThread|GetAsyncKeyState|SetWindowsHookEx|capCreateCaptureWindow)\b", re.I | re.S)),
    ("CAP_PS_MEDIA_OR_SCREEN", re.compile(r"\b(?:MediaCapture|avicap32|CopyFromScreen|System\.Drawing\.Bitmap)\b", re.I)),
    ("CAP_PS_CRYPTO_WALK", re.compile(r"\bGet-ChildItem\b.*?-Recurse.*\b(?:RijndaelManaged|AesManaged|CryptoStream|Encrypt)\b", re.I | re.S)),
    ("CAP_PS_PERSISTENCE", re.compile(r"\b(?:New-ScheduledTask|Register-ScheduledTask|CurrentVersion\\Run)\b|\bschtasks\s+/create\b", re.I)),
    ("CAP_PS_KEYLOGGER", re.compile(r"\b(?:GetAsyncKeyState|SetWindowsHookEx|\[System\.Windows\.Forms\.SendKeys\])\b", re.I)),
]
_VBS_WSH_RULES = [
    ("CAP_VBS_HIDDEN_EXEC", re.compile(r"WScript\.Shell.*?\.(?:Run|Exec)\b.*,\s*0\b", re.I | re.S)),
    ("CAP_VBS_DOWNLOAD_DROP", re.compile(r"\b(?:MSXML2\.|WinHttp\.WinHttpRequest|ADODB\.Stream)\b", re.I)),
]
_BASH_SH_RULES = [
    ("CAP_SH_DOWNLOAD_EXEC", re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b", re.I)),
    ("CAP_SH_REVSHELL", re.compile(r"/dev/tcp/\d|bash\s+-i\s+>&|\bnc(?:at)?\b.*\s-e\s|\bmkfifo\b.*\b(?:sh|nc)\b", re.I)),
    ("CAP_SH_DESTRUCTIVE_FS", re.compile(r"\brm\s+-[rf]{1,4}\s+(?:/|~|\$HOME|\$PWD|\*)|\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/", re.I)),
    ("CAP_SH_SPY_MEDIA", re.compile(r"\b(?:ffmpeg|fswebcam|arecord|sox|scrot|xinput\s+test|xdotool)\b.*(?:/dev/video|pulse|alsa|key|screen)", re.I)),
    ("CAP_SH_WIN_CROSS_EXEC", re.compile(r"\b(?:powershell|pwsh|cmd)\.exe\b.*(?:-enc|-w\s+hidden|iex|downloadstring|/c)", re.I)),
    ("CAP_HAK5_PAYLOAD_FRAMEWORK", re.compile(r"\b(?:ATTACKMODE\s+(?:HID|STORAGE|ECM|RNDIS|SERIAL)|QUACK\s+(?:STRING|GUI|DELAY)|DUCKYSCRIPT_USER_CONFIRMED|LIST_PICKER\b|RINGTONE\b)", re.I)),
]


@dataclass
class FileCapabilityAssessment:
    file_path: str
    action: str  # "ALLOW" | "BLOCK"
    capabilities: Dict[str, List[str]] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    probability: float = 0.0
    file_sha256: str = ""
    latency_ms: float = 0.0


def _split_cmdline_tokens(cmd: str) -> List[str]:
    text = (cmd or "").strip()
    if not text:
        return []
    try:
        return shlex.split(text, posix=False)
    except ValueError:
        return text.split()


def _strip_quotes(tok: str) -> str:
    s = tok.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def extract_script_targets(raw_cmd: str) -> List[Tuple[str, str]]:
    """
    Extracts `(runner_kind, raw_script_path)` pairs from terminal command lines
    such as `python cam.py`, `powershell -File evil.ps1`, `.\\run.bat`, or `wscript a.vbs`.
    """
    targets: List[Tuple[str, str]] = []
    if not raw_cmd or not raw_cmd.strip():
        return targets

    segments = re.split(r"\s*(?:&&|\|\||;|\||&)\s*", raw_cmd.strip())
    for seg in segments:
        tokens = [_strip_quotes(t) for t in _split_cmdline_tokens(seg) if _strip_quotes(t)]
        if not tokens:
            continue

        idx = 0
        # Unwrap optional `cmd /c` / `cmd /k` / `call` / `start` prefixes
        while idx < len(tokens):
            base = os.path.basename(tokens[idx]).lower()
            if base in _SHELL_WRAPPERS:
                idx += 1
                while idx < len(tokens) and tokens[idx].lower() in ("/c", "/k", "/b", "/min", "/wait", "-e", "--"):
                    idx += 1
                if base.lower() in ("wsl", "wsl.exe") and idx + 1 < len(tokens) and tokens[idx].lower() == "-d":
                    idx += 2
                # Unwrap quoted sub-command passed to cmd /c "python evil.py" while preserving quoted file paths
                if idx < len(tokens):
                    nxt = tokens[idx]
                    nxt_head = os.path.basename(nxt.split()[0]).lower() if " " in nxt else ""
                    if (
                        nxt_head
                        and not os.path.isfile(nxt)
                        and (nxt_head in (_PYTHON_RUNNERS | _PS_RUNNERS | _WSH_RUNNERS | _BASH_RUNNERS))
                    ):
                        sub_toks = [_strip_quotes(t) for t in _split_cmdline_tokens(nxt) if _strip_quotes(t)]
                        tokens = tokens[:idx] + sub_toks + tokens[idx + 1:]
                continue
            break

        if idx >= len(tokens):
            continue

        head = tokens[idx]
        head_base = os.path.basename(head).lower()

        # Direct script invocation (e.g. `.\cam.ps1`, `C:\temp\run.bat`, `script.py`)
        if head_base.endswith(_SCRIPT_EXTS):
            targets.append(("direct", head))
            continue

        if head_base in _PYTHON_RUNNERS:
            j = idx + 1
            while j < len(tokens):
                arg = tokens[j]
                if arg in ("-c", "-m"):
                    break
                if arg.startswith("-"):
                    j += 1
                    continue
                if arg.lower().endswith((".py", ".pyw")):
                    targets.append(("python", arg))
                break
            continue

        if head_base in _PS_RUNNERS:
            j = idx + 1
            while j < len(tokens):
                arg = tokens[j]
                low = arg.lower()
                if low in ("-file", "-f") and j + 1 < len(tokens):
                    targets.append(("powershell", tokens[j + 1]))
                    break
                if low in ("-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"):
                    break
                if arg.startswith("-"):
                    if low in ("-executionpolicy", "-ep", "-windowstyle", "-w") and j + 1 < len(tokens):
                        j += 2
                    else:
                        j += 1
                    continue
                if low.endswith(".ps1"):
                    targets.append(("powershell", arg))
                break
            continue

        if head_base in _WSH_RUNNERS:
            for arg in tokens[idx + 1:]:
                if arg.startswith("/") or arg.startswith("-"):
                    continue
                if arg.lower().endswith((".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta")):
                    targets.append(("wsh", arg))
                break
            continue

        if head_base in _BASH_RUNNERS:
            for arg in tokens[idx + 1:]:
                if arg.startswith("-"):
                    continue
                if arg.lower().endswith(".sh"):
                    targets.append(("bash", arg))
                break
            continue

    return targets


if IS_WINDOWS:
    _u32_fg = ctypes.WinDLL("user32", use_last_error=True)
    _u32_fg.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _u32_fg.GetWindowThreadProcessId.restype = wintypes.DWORD


def get_foreground_cwds(hwnd: int) -> List[str]:
    """
    Resolves working directory candidates for the active terminal window HWND.
    Handles direct console hosts (cmd/powershell) as well as tabbed WindowsTerminal
    child shells using psutil's native Windows PEB CWD inspection.
    """
    cwds: List[str] = []
    if not IS_WINDOWS or not hwnd or psutil is None:
        return cwds
    pid = wintypes.DWORD(0)
    _u32_fg.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    if not pid.value:
        return cwds
    try:
        proc = psutil.Process(int(pid.value))
        name = proc.name().lower()
        if name in ("windowsterminal.exe", "openconsole.exe", "wt.exe"):
            children = proc.children(recursive=True)
            # Check newest child shell tabs first
            for child in reversed(children):
                try:
                    cname = child.name().lower()
                    if cname in ("powershell.exe", "pwsh.exe", "cmd.exe", "bash.exe", "wsl.exe", "python.exe"):
                        c_cwd = child.cwd()
                        if c_cwd and c_cwd not in cwds:
                            cwds.append(c_cwd)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
        own_cwd = proc.cwd()
        if own_cwd and own_cwd not in cwds:
            cwds.append(own_cwd)
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        pass
    return cwds


def resolve_script_path(raw_target: str, search_dirs: Optional[List[str]] = None) -> Optional[str]:
    expanded = os.path.expandvars(_strip_quotes(raw_target or ""))
    if not expanded:
        return None
    # Strip trailing PowerShell/CMD punctuation if any
    expanded = expanded.rstrip(";")
    candidates: List[str] = []
    if os.path.isabs(expanded):
        candidates.append(expanded)
    else:
        for d in (search_dirs or []):
            if d:
                candidates.append(os.path.join(d, expanded))
        candidates.append(os.path.abspath(expanded))

    for cand in candidates:
        try:
            ap = os.path.abspath(cand)
            if os.path.isfile(ap) and os.path.getsize(ap) <= MAX_SCAN_FILE_BYTES:
                return ap
        except OSError:
            continue
    return None


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _matches_api(resolved: str, suffixes: Tuple[str, ...]) -> bool:
    if not resolved:
        return False
    for s in suffixes:
        if s.startswith("."):
            if resolved.endswith(s):
                return True
        elif resolved == s or resolved.endswith("." + s):
            return True
    return False


def _expand_alias(dotted: str, aliases: Dict[str, str]) -> str:
    if not dotted:
        return ""
    parts = dotted.split(".")
    head = aliases.get(parts[0], parts[0])
    return ".".join([head] + parts[1:]).lower()


def analyze_python_ast(source: str, file_path: str = "<script>") -> FileCapabilityAssessment:
    """
    Statically inspects Python source via `ast.parse` to detect risky capability
    profiles without relying on script filenames or hardcoded line templates.
    """
    t0 = time.perf_counter()
    caps: Dict[str, Set[str]] = {}

    def _add(cap: str, evidence: str) -> None:
        caps.setdefault(cap, set()).add(evidence)

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        return FileCapabilityAssessment(
            file_path=file_path,
            action="ALLOW",
            reasons=[f"Unparsed Python syntax ({exc.msg})"],
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    aliases: Dict[str, str] = {}
    imported_modules: Set[str] = set()
    used_exec_eval = False
    used_decode_or_fetch = False
    used_fs_walk = False
    used_crypto = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name.lower()
                imported_modules.add(mod)
                as_name = alias.asname or alias.name.split(".")[0]
                aliases[as_name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").lower()
            if mod:
                imported_modules.add(mod)
            for alias in node.names:
                full = f"{node.module}.{alias.name}" if node.module else alias.name
                as_name = alias.asname or alias.name
                aliases[as_name] = full

    for mod in imported_modules:
        if any(m in mod for m in _SPY_INPUT_MODULES):
            _add("CAP_SPY_INPUT_MODULE", f"import:{mod}")
        if any(m in mod for m in _CRYPTO_MODULES):
            used_crypto = True
        if any(m == mod or mod.startswith(m + ".") for m in _NETWORK_MODULES):
            _add("CAP_NETWORK_CAPABLE", f"import:{mod}")
        if mod == "winreg" or mod.endswith(".winreg"):
            _add("CAP_WINREG_MOD", f"import:{mod}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if _WEBHOOK_URL_RE.search(val):
                _add("CAP_NETWORK_EXFIL", "webhook_url")
            if "currentversion\\run" in val.lower():
                _add("CAP_OS_PERSISTENCE", "registry_run_key")
            if any(k in val.lower() for k in ("videocapture", "mediacapture", "avicap32", "setwindowshookex")):
                _add("CAP_MEDIA_OR_HOOK_API", val.lower()[:48])

        elif isinstance(node, ast.Attribute):
            resolved = _expand_alias(_dotted_name(node), aliases)
            if _matches_api(resolved, _MEDIA_API_SUFFIXES):
                _add("CAP_MEDIA_CAPTURE", resolved)
            if _matches_api(resolved, _NATIVE_INJECT_SUFFIXES):
                _add("CAP_NATIVE_INJECT", resolved)

        elif isinstance(node, ast.Call):
            resolved = _expand_alias(_dotted_name(node.func), aliases)
            short = resolved.split(".")[-1] if resolved else ""

            if short in _DYNAMIC_EXEC_FUNCS:
                used_exec_eval = True
            if _matches_api(resolved, _DECODE_OR_FETCH_SUFFIXES) or short in ("b64decode", "fromhex", "urlopen"):
                used_decode_or_fetch = True
            if _matches_api(resolved, _MEDIA_API_SUFFIXES):
                _add("CAP_MEDIA_CAPTURE", resolved)
            if _matches_api(resolved, _SPY_CALL_SUFFIXES):
                _add("CAP_SCREEN_OR_INPUT_SPY", resolved)
            if _matches_api(resolved, _FS_WALK_SUFFIXES):
                used_fs_walk = True
                _add("CAP_FS_WALK", resolved)
            if _matches_api(resolved, _CRYPTO_CALL_SUFFIXES) or (used_crypto and short in _CRYPTO_METHOD_SHORTS):
                used_crypto = True
                _add("CAP_CRYPTO", resolved)
            if _matches_api(resolved, _NATIVE_INJECT_SUFFIXES):
                _add("CAP_NATIVE_INJECT", resolved)
            if _matches_api(resolved, _NETWORK_CALL_SUFFIXES):
                _add("CAP_NETWORK_EXFIL", resolved)
            if _matches_api(resolved, ("winreg.setvalue", "winreg.setvalueex")):
                _add("CAP_OS_PERSISTENCE", resolved)
            if resolved.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        _add("CAP_SHELL_SPAWN", f"{resolved}(shell=True)")

    reasons: List[str] = []
    if used_exec_eval and used_decode_or_fetch:
        _add("CAP_DYNAMIC_OBFUSCATED_EXEC", "exec/eval+decode_or_fetch")
        reasons.append("Obfuscated dynamic execution (base64/zlib/network + eval/exec)")
    if used_fs_walk and used_crypto:
        _add("CAP_FS_CRYPTO_OR_WIPE", "fs_walk+crypto")
        reasons.append("Ransomware capability (recursive filesystem walk + encryption)")
    if "CAP_NATIVE_INJECT" in caps:
        reasons.append(f"Native process/memory APIs ({', '.join(sorted(caps['CAP_NATIVE_INJECT'])[:2])})")
    if "CAP_OS_PERSISTENCE" in caps:
        reasons.append("Windows startup persistence modification (Run registry / task)")
    if "CAP_SCREEN_OR_INPUT_SPY" in caps or "CAP_SPY_INPUT_MODULE" in caps:
        reasons.append("Keylogger / global input hook or silent screen capture capability")
    if "CAP_MEDIA_CAPTURE" in caps or "CAP_MEDIA_OR_HOOK_API" in caps:
        has_net = ("CAP_NETWORK_EXFIL" in caps) or ("CAP_NETWORK_CAPABLE" in caps)
        if has_net:
            reasons.append("Spyware capability combo: Webcam/Audio capture + Network exfiltration")
        else:
            reasons.append("Hardware media capability: Script accesses Webcam or Microphone APIs")

    action = "BLOCK" if reasons else "ALLOW"
    prob = min(0.99, 0.72 + 0.08 * len(reasons)) if reasons else 0.05
    return FileCapabilityAssessment(
        file_path=file_path,
        action=action,
        capabilities={k: sorted(v) for k, v in caps.items()},
        reasons=reasons,
        probability=prob,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
    )


class SavedFileCapabilityGuard:
    """Inspects local script files referenced by terminal commands with mtime/size caching."""

    def __init__(self, command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None):
        self.command_evaluator = command_evaluator
        self._cache: Dict[str, Tuple[int, int, FileCapabilityAssessment]] = {}

    def inspect_file(self, file_path: str) -> FileCapabilityAssessment:
        t0 = time.perf_counter()
        try:
            st = os.stat(file_path)
            if st.st_size > MAX_SCAN_FILE_BYTES:
                return FileCapabilityAssessment(
                    file_path=file_path,
                    action="ALLOW",
                    reasons=[f"Skipped large file ({st.st_size} bytes)"],
                )
        except OSError as exc:
            return FileCapabilityAssessment(file_path=file_path, action="ALLOW", reasons=[str(exc)])

        cached = self._cache.get(file_path)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]

        try:
            with open(file_path, "rb") as f:
                raw_bytes = f.read(MAX_SCAN_FILE_BYTES)
        except OSError as exc:
            return FileCapabilityAssessment(file_path=file_path, action="ALLOW", reasons=[str(exc)])

        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        text = raw_bytes.decode("utf-8", errors="ignore")
        ext = os.path.splitext(file_path)[1].lower()

        if ext in (".py", ".pyw"):
            res = analyze_python_ast(text, file_path=file_path)
            res.file_sha256 = file_hash
        else:
            res = self._analyze_script_text(text, file_path, ext, file_hash, t0)

        if len(self._cache) > 256:
            self._cache.clear()
        self._cache[file_path] = (st.st_mtime_ns, st.st_size, res)
        return res

    def _analyze_script_text(
        self,
        text: str,
        file_path: str,
        ext: str,
        file_hash: str,
        t0: float,
    ) -> FileCapabilityAssessment:
        caps: Dict[str, List[str]] = {}
        reasons: List[str] = []
        max_prob = 0.0

        # Collapse line continuations for accurate multi-line cradle detection
        joined = re.sub(r"[`\^\\]\r?\n\s*", " ", text)
        for cap_name, regex in (_PS_CAPABILITY_RULES + _VBS_WSH_RULES + _BASH_SH_RULES):
            if regex.search(joined):
                caps[cap_name] = ["matched"]
                reasons.append(f"Script capability matched: {cap_name}")

        if self.command_evaluator is not None:
            # Evaluate both joined script lines and whole chunk up to 4KB
            lines = [ln.strip() for ln in joined.splitlines() if ln.strip() and not ln.strip().startswith(("#", "REM ", "::"))]
            for ln in lines[:120]:
                action, prob, line_reasons = self.command_evaluator(ln)
                max_prob = max(max_prob, prob)
                if action == "BLOCK":
                    for r in line_reasons:
                        if r not in reasons:
                            reasons.append(r)

        action = "BLOCK" if reasons else "ALLOW"
        prob = max(max_prob, 0.85 if reasons else 0.05)
        return FileCapabilityAssessment(
            file_path=file_path,
            action=action,
            capabilities=caps,
            reasons=reasons[:4],
            probability=prob,
            file_sha256=file_hash,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def inspect_command_files(
        self,
        raw_cmd: str,
        search_dirs: Optional[List[str]] = None,
    ) -> Optional[FileCapabilityAssessment]:
        targets = extract_script_targets(raw_cmd)
        for _runner, raw_target in targets:
            resolved = resolve_script_path(raw_target, search_dirs=search_dirs)
            if not resolved:
                continue
            res = self.inspect_file(resolved)
            if res.action == "BLOCK":
                return res
        return None
