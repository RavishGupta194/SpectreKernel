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
import base64
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:
    psutil = None

IS_WINDOWS = sys.platform.startswith("win")
MAX_SCAN_FILE_BYTES = 512 * 1024

COMPLETENESS_COMPLETE = "COMPLETE"
COMPLETENESS_PARTIAL = "PARTIAL"
COMPLETENESS_DEFERRED = "DEFERRED"
COMPLETENESS_UNSUPPORTED = "UNSUPPORTED"

RISK_WARN_THRESHOLD = 0.30
RISK_BLOCK_THRESHOLD = 0.70

PS_AST_WORKER_PATH = os.path.realpath(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "ps_ast_worker.ps1"))
)


def compute_file_sha256(path: str, normalize_crlf: bool = False) -> str:
    try:
        with open(path, "rb") as f:
            data = f.read()
        if normalize_crlf:
            data = data.replace(b"\r\n", b"\n")
        return hashlib.sha256(data).hexdigest()
    except OSError:
        return ""


def compute_normalized_worker_sha256(path: str) -> str:
    """Computes canonical CRLF->LF normalized SHA-256 hex digest for ps_ast_worker.ps1."""
    return compute_file_sha256(path, normalize_crlf=True)


# Release-pinned LF-normalized SHA-256 of windows_agent/ps_ast_worker.ps1
PS_AST_WORKER_PINNED_SHA256 = "4170073a0eadc7028780fb1d4bdf571f5cdfde7c54cb42e19a8d7dd05a21b24d"


def classify_risk_decision(risk: float) -> str:
    """
    Deterministic, gap-free risk decision mapping on [0.0, 1.0]:
      - [0.00, 0.30) -> "ALLOW"
      - [0.30, 0.70) -> "WARN"
      - [0.70, 1.00] -> "BLOCK"
    Heuristic risk scores represent rule severity weights, NOT calibrated probabilities.
    """
    try:
        val = float(risk)
    except (TypeError, ValueError):
        return "WARN"
    if math.isnan(val):
        return "WARN"
    val = max(0.0, min(1.0, val))
    if val < RISK_WARN_THRESHOLD:
        return "ALLOW"
    if val < RISK_BLOCK_THRESHOLD:
        return "WARN"
    return "BLOCK"

_SCRIPT_EXTS = (".py", ".pyw", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh")
_PYTHON_RUNNERS = frozenset({"python", "python.exe", "pythonw", "pythonw.exe", "python3", "python3.exe", "py", "py.exe"})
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
_FS_WALK_SUFFIXES = ("os.walk", "os.scandir", "rglob", "glob.glob", "glob.iglob")
_FS_WIPE_SUFFIXES = ("os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", ".unlink")
_CRYPTO_MODULES = ("cryptography", "crypto", "cryptodome", "nacl", "fernet", "pycryptodome")
_CRYPTO_CALL_SUFFIXES = (
    "fernet", "aes.new", "chacha20", "pbkdf2_hmac", "pbkdf2hmac", "cipher.encryptor",
)
_CRYPTO_METHOD_SHORTS = frozenset({"encrypt", "encrypt_bytes", "encrypt_file", "encryptor"})
_DYNAMIC_EXEC_FUNCS = frozenset({"exec", "eval", "compile"})
_DYNAMIC_IMPORT_SUFFIXES = ("__import__", "importlib.import_module")
_DECODE_OR_FETCH_SUFFIXES = (
    "b64decode", "b64encode", "b32decode", "b16decode", "b85decode", "a85decode",
    "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress",
    "marshal.loads", "pickle.loads", "codecs.decode", "bytes.fromhex",
    "urlopen", "requests.get", "requests.post", "httpx.get", "httpx.post",
)
_NATIVE_INJECT_SUFFIXES = (
    "virtualalloc", "virtualallocex", "createremotethread", "writeprocessmemory",
    "rtlmovememory", "ntallocatevirtualmemory", "shellexecutew", "shellexecutea",
    "winexec", "setcursorpos", "mouse_event", "keybd_event", "sendinput",
    "sendmessage", "postmessage", "mcisendstring",
)
_LOLBIN_IN_PY_RE = re.compile(
    r"(?:\b(?:vssadmin\s+delete\s+shadows|schtasks\s+/create|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|netsh\s+interface\s+set\s+interface.*?\bdisable\b|set-mppreference|disable-netadapter|frombase64string|downloadstring|certutil\s+.*-(?:urlcache|decode)|bitsadmin\s+.*/transfer|regsvr32\s+/s\s+/n\s+/u\s+/i:|mshta\s+https?://)\b|\b(?:powershell|pwsh|cmd)(?:\.exe)?\b.*?(?:-w(?:indowstyle)?\s*(?:hidden|1\b)|\s-(?:enc|encodedcommand)\b|\biex\b|\birm\b|\biwr\b))",
    re.I,
)
_CRED_STEAL_SUFFIXES = ("cryptunprotectdata", "win32crypt.cryptunprotectdata")
_CLIPBOARD_MODULES = ("pyperclip", "win32clipboard")
_CLIPBOARD_CALL_SUFFIXES = (
    "openclipboard", "getclipboarddata", "setclipboarddata",
    "win32clipboard.getclipboarddata", "win32clipboard.setclipboarddata",
    "pyperclip.paste", "pyperclip.copy",
)
_REVSHELL_CALL_SUFFIXES = ("os.dup2", "pty.spawn")
_PROC_SPAWN_SUFFIXES = (
    "subprocess.popen", "subprocess.run", "subprocess.call",
    "subprocess.check_output", "subprocess.check_call", "os.system", "os.popen",
    "os.startfile", "webbrowser.open",
)
_BROWSER_SECRET_MARKERS = (
    "login data", "local state", "cookies.sqlite", "logins.json",
    "key4.db", "web data", "network\\cookies", "discord\\local storage",
    "\\user data\\default",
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

# PowerShell / Batch / VBS / Bash script capability patterns (fallback/lexical rules)
_PS_CAPABILITY_RULES = [
    ("CAP_PS_PINVOKE_NATIVE", re.compile(r"\bAdd-Type\b.*?\b(?:DllImport|VirtualAlloc|CreateRemoteThread|GetAsyncKeyState|SetWindowsHookEx|capCreateCaptureWindow|CryptUnprotectData|SetCursorPos|mouse_event|keybd_event|SendInput|SendMessage|PostMessage)\b", re.I | re.S)),
    ("CAP_PS_MEDIA_OR_SCREEN", re.compile(r"\b(?:MediaCapture|avicap32|CopyFromScreen)\b|microsoft\.windows\.camera:|ms-settings:(?:privacy-webcam|privacy-microphone|camera)", re.I)),
    ("CAP_PS_CRYPTO_OR_WIPE", re.compile(r"\bGet-ChildItem\b.*?-Recurse.*?\b(?:RijndaelManaged|AesManaged|CryptoStream|CreateEncryptor|SymmetricAlgorithm)\b|\b(?:vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit\s+/set.*recoveryenabled\s+no)\b", re.I | re.S)),
    ("CAP_PS_PERSISTENCE", re.compile(r"\b(?:New-ScheduledTask|Register-ScheduledTask|CurrentVersion\\Run)\b|\bschtasks\s+/create\b|(?:Out-File|Add-Content|Set-Content)\b[^\r\n;]*\$PROFILE\b", re.I)),
    ("CAP_PS_KEYLOGGER", re.compile(r"\b(?:GetAsyncKeyState|SetWindowsHookEx|RegisterHotKey)\b", re.I)),
    ("CAP_PS_SYNTHETIC_INPUT", re.compile(r"\[(?:System\.)?Windows\.Forms\.Cursor\]::Position\s*=|SendKeys\]?::Send(?:Wait)?\b|\bWScript\.Shell\b[^\r\n;]*\.SendKeys\b|\bNew-Object\b[^\r\n;]*WScript\.Shell\b.*?\.SendKeys\b", re.I | re.S)),
    ("CAP_PS_HIDDEN_OR_SHELL_WSH", re.compile(r"\bWScript\.Shell\b.*?(?:\.(?:Run|Exec)\b[^\r\n;]*(?:,\s*0\b|\b(?:powershell|pwsh|cmd(?:\.exe)?\s+/c|mshta|certutil|bitsadmin|regsvr32)\b))", re.I | re.S)),
    ("CAP_PS_TAMPER_DEFENSE", re.compile(r"\b(?:Set-MpPreference|Add-MpPreference)\b.*\b(?:DisableRealtimeMonitoring|ExclusionPath|ExclusionExtension|DisableBehaviorMonitoring|DisableIOAVProtection)\b|\bnetsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off\b|\bDisable-NetAdapter\b|\bnetsh\s+interface\s+set\s+interface\b.*?\bdisable\b", re.I | re.S)),
    ("CAP_PS_CRED_OR_EXFIL", re.compile(r"\b(?:CryptUnprotectData|sekurlsa|mimikatz|cmdkey\s+/list)\b|\bnetsh\s+wlan\s+show\s+profile.*key\s*=\s*clear\b|System\.Net\.Sockets\.TcpClient\b", re.I | re.S)),
    ("CAP_PS_OBFUSCATED_STUNT", re.compile(r"(?:\[char\]\s*\d+\s*[\+,]){3,}|\$env:comspec\s*\[|(?:FromBase64String|GZipStream|DeflateStream|MemoryStream)\b.*?\b(?:IEX|Invoke|ScriptBlock|Assembly)\b|\[ScriptBlock\]::Create\s*\(", re.I | re.S)),
    ("CAP_PS_WMI_OR_CLIPBOARD", re.compile(r"(?:Invoke-(?:Wmi|Cim)Method|\[WMICLASS\].*?Win32_Process).*?Create\b|(?:Set-Clipboard|Get-Clipboard|Windows\.Clipboard).*?(?:while\s*\(|Invoke-RestMethod|WebClient)", re.I | re.S)),
]
_BAT_RULES = [
    ("CAP_BAT_DESTRUCTIVE_WIPE", re.compile(r"\bdel\s+/[fsq]{1,4}\s+/[fsq]{1,4}\b|\brm(?:dir)?\s+/[sq]{1,2}\b.*?(?:c:\\|%?userprofile%|%?appdata%)|\bvssadmin\s+delete\s+shadows\b|\bbcdedit\s+/set.*recoveryenabled\s+no\b|\bcipher\s+/w:", re.I)),
    ("CAP_BAT_LOLBIN_DROP", re.compile(r"\bcertutil\b.*(?:-urlcache|-decode)\b|\bbitsadmin\b.*/transfer\b|\bmshta\s+https?://|\bregsvr32\b.*/i:https?://|\bwmic\s+process\s+call\s+create\b", re.I)),
    ("CAP_BAT_TAMPER_OR_PERSIST", re.compile(r"\bnetsh\s+(?:advfirewall\s+set\s+allprofiles\s+state\s+off|wlan\s+show\b.*key\s*=\s*clear|interface\s+set\s+interface\b.*?\bdisable\b)|\bschtasks\s+/create\b|\breg\s+(?:add\s+.*\\CurrentVersion\\Run|save\s+hklm\\(?:sam|system|security))\b|\bfor\s+/f\b.*?\b(?:curl|iwr|mshta|certutil)\b", re.I)),
]
_BAT_FOR_PS_LINE_RE = re.compile(r"\bfor\s+/f\b.*?\b(?:powershell|pwsh)(?:\.exe)?\b(.*)$", re.I)
_BAT_FOR_PS_SUSPICIOUS_RE = re.compile(
    r"(?:-(?:enc|encodedcommand|ec)\b|-w(?:indowstyle)?\s*(?:hidden|1\b)|-(?:executionpolicy|ep)\s+bypass\b|"
    r"\b(?:iex|invoke-expression|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|"
    r"frombase64string|scriptblock|add-type|set-mppreference|add-mppreference|disable-netadapter|"
    r"net\.webclient|tcpclient|wscript\.shell|new-scheduledtask|register-scheduledtask|schtasks\s+/create|"
    r"reg\s+add|remove-item\b[^\r\n]*-recurse|set-content|out-file|add-content|bitstransfer)\b|"
    r"-verb\s+runas\b|https?://|\[char\]\s*\d+|\$env:comspec\s*\[)",
    re.I,
)
_WINREG_PERSISTENCE_MARKERS = (
    "currentversion\\run",
    "runonce",
    "runservices",
    "policies\\explorer\\run",
    "winlogon",
    "user shell folders",
    "shell folders",
    "image file execution options",
    "command processor",
    "appinit_dlls",
    "userinit",
    "safeboot",
    "bootexecute",
    "control\\session manager",
    "currentcontrolset\\services",
    "\\environment",
)


def _has_suspicious_batch_for_powershell(text: str) -> bool:
    """
    Returns True only when a Batch `for /f` invokes PowerShell/pwsh with risky
    execution, download, encoding, bypass, tamper, or write indicators.
    Read-only queries (e.g. Get-CimInstance Win32_DeviceGuard) do not trigger.
    """
    for line in (text or "").splitlines():
        m = _BAT_FOR_PS_LINE_RE.search(line)
        if m and _BAT_FOR_PS_SUSPICIOUS_RE.search(m.group(1) or ""):
            return True
    return False
# WSH / VBS / JS / HTA rules: strictly separate visible process launch, hidden execution, shell invocation, window activation, and synthetic input
_VBS_WSH_RULES = [
    ("CAP_WSH_HIDDEN_EXEC", re.compile(r"(?:WScript\.Shell|ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\)).*?\.(?:Run|Exec)\b[^\r\n;:]*,\s*0\b|\bShell\.Application\b.*?\.ShellExecute\b[^\r\n;:]*,\s*0\b", re.I | re.S)),
    ("CAP_WSH_SHELL_EXEC", re.compile(r"(?:WScript\.Shell|ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\)).*?\.(?:Run|Exec)\b[^\r\n;:]*\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/c|mshta(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|rundll32(?:\.exe)?)\b|\bShell\.Application\b.*?\.ShellExecute\b[^\r\n;:]*\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|mshta(?:\.exe)?)\b|\bpowershell(?:\.exe)?\s+-[a-z]+\b|\bcmd(?:\.exe)?\s+/c\b", re.I | re.S)),
    ("CAP_WSH_SYNTHETIC_INPUT", re.compile(r"(?:WScript\.Shell|ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\)).*?\.SendKeys\b", re.I | re.S)),
    ("CAP_VBS_DOWNLOAD_DROP", re.compile(r"\b(?:MSXML2\.|WinHttp\.WinHttpRequest|ADODB\.Stream)\b", re.I)),
    ("CAP_VBS_OBFUSCATED_EVAL", re.compile(r"\bExecute(?:Global)?\s*\(.*?\b(?:Chr|StrReverse|Split)\b|#@~\^|\b(?:eval|unescape)\s*\(.*?ActiveXObject\b", re.I | re.S)),
]
_WSH_INFO_PROCESS_EXEC_RE = re.compile(
    r"(?:WScript\.Shell|ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\)).*?\.(?:Run|Exec)\b|\bShell\.Application\b.*?\.ShellExecute\b",
    re.I | re.S,
)
_WSH_INFO_WINDOW_ACTIVATE_RE = re.compile(
    r"(?:WScript\.Shell|ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\)).*?\.AppActivate\b",
    re.I | re.S,
)
_PS_INFO_WINDOW_ACTIVATE_RE = re.compile(
    r"\b(?:WScript\.Shell|New-Object\b[^\r\n;]*WScript\.Shell\b).*?\.AppActivate\b",
    re.I | re.S,
)
_SCRIPT_CAP_DESCRIPTIONS = {
    "CAP_WSH_HIDDEN_EXEC": "WSH hidden-window execution (window style 0)",
    "CAP_WSH_SHELL_EXEC": "WSH launches shell or living-off-the-land binary (cmd/powershell/LOLBin)",
    "CAP_WSH_SYNTHETIC_INPUT": "WSH synthetic keyboard input API (SendKeys)",
    "CAP_WSH_WINDOW_ACTIVATE": "WSH window focus activation (AppActivate; non-blocking informational signal)",
    "CAP_WSH_PROCESS_EXEC": "WSH visible process launch (non-hidden, non-shell informational signal)",
    "CAP_PS_WINDOW_ACTIVATE": "PowerShell WSH window focus activation (AppActivate; non-blocking informational signal)",
    "CAP_VBS_DOWNLOAD_DROP": "WSH network download/file-stream COM object (MSXML2/WinHttp/ADODB.Stream)",
    "CAP_VBS_OBFUSCATED_EVAL": "Obfuscated WSH/VBScript dynamic evaluation or script encoding",
    "CAP_PS_PINVOKE_NATIVE": "PowerShell native Win32 P/Invoke declaration",
    "CAP_PS_MEDIA_OR_SCREEN": "PowerShell media device or screen capture API",
    "CAP_PS_CRYPTO_OR_WIPE": "PowerShell recursive encryption/wipe or shadow-copy deletion",
    "CAP_PS_PERSISTENCE": "PowerShell scheduled task, Run key, or profile persistence",
    "CAP_PS_KEYLOGGER": "PowerShell keyboard hook or keystate polling API",
    "CAP_PS_SYNTHETIC_INPUT": "PowerShell synthetic UI input / cursor manipulation API",
    "CAP_PS_HIDDEN_OR_SHELL_WSH": "PowerShell WScript.Shell hidden or sub-shell invocation",
    "CAP_PS_TAMPER_DEFENSE": "PowerShell Defender, firewall, or network adapter disabling",
    "CAP_PS_CRED_OR_EXFIL": "PowerShell credential access or raw TCP client socket API",
    "CAP_PS_OBFUSCATED_STUNT": "PowerShell obfuscated string/stream execution pattern",
    "CAP_PS_DOWNLOAD_EXEC": "PowerShell remote payload download coupled with execution sink",
    "CAP_PS_WMI_OR_CLIPBOARD": "PowerShell WMI Win32_Process execution or clipboard loop",
    "CAP_BAT_DESTRUCTIVE_WIPE": "Batch recursive wipe or shadow-copy deletion",
    "CAP_BAT_LOLBIN_DROP": "Batch living-off-the-land downloader/proxy command",
    "CAP_BAT_TAMPER_OR_PERSIST": "Batch defense tampering, registry run/dump, or persistence",
    "CAP_SH_DOWNLOAD_EXEC": "Shell download-and-execute pipeline",
    "CAP_SH_REVSHELL": "Shell reverse-shell socket redirection",
    "CAP_SH_DESTRUCTIVE_FS": "Shell destructive recursive delete or raw device overwrite",
    "CAP_SH_SPY_MEDIA": "Shell media/input capture or exfiltration command",
    "CAP_SH_WIN_CROSS_EXEC": "Shell script invokes obfuscated Windows interpreter",
    "CAP_SH_SHELL_PROFILE_OR_NET": "Shell startup profile persistence or network disabling",
    "CAP_HAK5_PAYLOAD_FRAMEWORK": "Hak5 DuckyScript/BashBunny payload helper macro",
}
_BASH_SH_RULES = [
    ("CAP_SH_DOWNLOAD_EXEC", re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:ba)?sh\b", re.I)),
    ("CAP_SH_REVSHELL", re.compile(r"/dev/tcp/\d|bash\s+-i\s+>&|\bnc(?:at)?\b.*\s-e\s|\bmkfifo\b.*\b(?:sh|nc)\b|\bsocat\b.*\bexec:|\b(?:perl|php|ruby)\b.*?(?:socket|fsockopen)", re.I)),
    ("CAP_SH_DESTRUCTIVE_FS", re.compile(r"\brm\s+-[rf]{1,4}\s+(?:/|~|\$HOME|\$PWD|\*)|\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/", re.I)),
    ("CAP_SH_SPY_MEDIA", re.compile(r"\b(?:ffmpeg|fswebcam|arecord|sox|scrot|xinput\s+test|xdotool)\b.*(?:/dev/video|pulse|alsa|key|screen)|(?:xclip|xsel|wl-paste|screencapture|import\s+-window)\b.*?(?:curl|wget|\bnc\b)", re.I)),
    ("CAP_SH_WIN_CROSS_EXEC", re.compile(r"\b(?:powershell|pwsh|cmd)\.exe\b.*(?:-enc|-w\s+hidden|iex|downloadstring|/c)", re.I)),
    ("CAP_SH_SHELL_PROFILE_OR_NET", re.compile(r">>\s*(?:~/|\$HOME/)?\.(?:bashrc|zshrc|bash_aliases|profile|ssh/authorized_keys)\b|\bnmcli\s+radio\s+wifi\s+off\b|\brfkill\s+block\b|\bcrontab\b.*(?:curl|wget|/dev/tcp)", re.I)),
    ("CAP_HAK5_PAYLOAD_FRAMEWORK", re.compile(r"\b(?:ATTACKMODE\s+(?:HID|STORAGE|ECM|RNDIS|SERIAL)|QUACK\s+(?:STRING|GUI|DELAY)|DUCKYSCRIPT_USER_CONFIRMED|LIST_PICKER\b|RINGTONE\b)", re.I)),
]


@dataclass
class FileCapabilityAssessment:
    file_path: str
    action: str  # "ALLOW" | "WARN" | "BLOCK"
    capabilities: Dict[str, List[str]] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    rule_hits: List[str] = field(default_factory=list)
    ml_score: Optional[float] = None
    heuristic_risk: float = 0.0
    probability: float = 0.0  # Heuristic risk alias for caller compatibility (NOT calibrated probability)
    analysis_coverage: str = "COMPLETE"
    analysis_completeness: str = COMPLETENESS_COMPLETE  # COMPLETE | PARTIAL | DEFERRED | UNSUPPORTED
    verified_safe: bool = False
    parse_errors: List[str] = field(default_factory=list)
    ast_truncated: bool = False
    file_sha256: str = ""
    latency_ms: float = 0.0


def finalize_assessment(
    assessment: FileCapabilityAssessment,
    *,
    preserve_unreadable_action: bool = False,
) -> FileCapabilityAssessment:
    """
    Applies uniform non-overlapping risk boundaries while keeping analysis completeness
    strictly orthogonal from risk severity. Incomplete/unsupported analysis is NEVER marked
    `verified_safe=True` and (except UNREADABLE file stats) never returns unqualified ALLOW.
    """
    risk = max(0.0, min(1.0, float(assessment.heuristic_risk or 0.0)))
    assessment.heuristic_risk = risk
    assessment.probability = risk
    if preserve_unreadable_action and assessment.analysis_coverage == "UNREADABLE":
        assessment.analysis_completeness = COMPLETENESS_UNSUPPORTED
        assessment.verified_safe = False
        assessment.action = classify_risk_decision(risk)
        return assessment

    decision = classify_risk_decision(risk)
    if assessment.analysis_completeness != COMPLETENESS_COMPLETE:
        assessment.verified_safe = False
        if decision == "ALLOW":
            decision = "WARN"
            assessment.heuristic_risk = max(risk, RISK_WARN_THRESHOLD + 0.05)
            assessment.probability = assessment.heuristic_risk
            if not any("incomplete" in r.lower() or "unsupported" in r.lower() or "partial" in r.lower() or "syntax" in r.lower() or "deferred" in r.lower() for r in assessment.reasons):
                assessment.reasons.append(f"Static analysis {assessment.analysis_completeness.lower()}; cannot verify safe")
    else:
        assessment.verified_safe = (decision == "ALLOW")
    assessment.action = decision
    return assessment


def is_verified_ps_ast_worker(
    cmdline_list: Any,
    ppid: int,
    *,
    expected_parent_pids: Optional[Set[int]] = None,
    allow_spectre_parent_lookup: bool = True,
    expected_script_path: Optional[str] = None,
    expected_sha256: Optional[str] = None,
) -> bool:
    """
    Strictly identifies SpectreKernel's legitimate parser-only PowerShell AST worker.
    Never grants blanket PowerShell exclusions; requires exact argv layout, canonical path,
    SHA-256 integrity match against ps_ast_worker.ps1, and trusted Spectre parent PID.
    """
    if not isinstance(cmdline_list, (list, tuple)) or len(cmdline_list) != 7:
        return False
    exe_raw = str(cmdline_list[0] or "").strip().strip('"').strip("'")
    exe_base = os.path.basename(exe_raw).lower()
    if exe_base not in ("powershell.exe", "powershell", "pwsh.exe", "pwsh"):
        return False

    flags = [str(x or "").strip().lower() for x in cmdline_list[1:6]]
    if flags != ["-noprofile", "-noninteractive", "-executionpolicy", "bypass", "-file"]:
        return False

    script_arg = str(cmdline_list[6] or "").strip().strip('"').strip("'")
    if not script_arg or any(ch in script_arg for ch in (";", "|", "&", "`", "$", "<", ">", "\r", "\n")):
        return False

    target_expected = expected_script_path or PS_AST_WORKER_PATH
    try:
        canon_arg = os.path.normcase(os.path.realpath(os.path.abspath(script_arg)))
        canon_exp = os.path.normcase(os.path.realpath(os.path.abspath(target_expected)))
    except OSError:
        return False
    if canon_arg != canon_exp:
        return False

    live_sha = compute_normalized_worker_sha256(canon_exp)
    pinned_sha = expected_sha256 if expected_sha256 is not None else PS_AST_WORKER_PINNED_SHA256
    if not live_sha or not pinned_sha or not hmac.compare_digest(live_sha, pinned_sha):
        return False

    try:
        parent_id = int(ppid or 0)
    except (TypeError, ValueError):
        return False
    if parent_id <= 0:
        return False

    if expected_parent_pids is not None:
        return parent_id in expected_parent_pids

    if parent_id == os.getpid():
        return True

    if allow_spectre_parent_lookup and psutil is not None:
        try:
            pproc = psutil.Process(parent_id)
            pname = (pproc.name() or "").lower()
            if "python" in pname:
                pcmd = " ".join(pproc.cmdline() or []).lower()
                if any(m in pcmd for m in ("spectre_badusb_shield.py", "spectre_engine.py")):
                    return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return False
    return False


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
    while len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    return s


def extract_inline_cd_dirs(raw_cmd: str) -> List[str]:
    """Extracts any chained `cd <dir>` targets inside a multi-segment command line."""
    dirs: List[str] = []
    if not raw_cmd:
        return dirs
    for seg in re.split(r"\s*(?:&&|\|\||;|\||&)\s*", raw_cmd.strip()):
        m = re.match(r"^\s*(?:cd|chdir|set-location|sl|pushd)\s+(?:/d\s+)?(.+?)\s*$", seg, flags=re.I)
        if m:
            d = os.path.expandvars(_strip_quotes(m.group(1)))
            if d and d not in dirs:
                dirs.append(d)
    return dirs


def _scan_fallback_script_tokens(tokens: List[str], targets: List[Tuple[str, str]]) -> None:
    seen_raw = {t[1] for t in targets}
    for tok in tokens:
        cleaned = tok.strip().strip('"').strip("'").lstrip("&").strip().rstrip(");}],").strip('"').strip("'")
        if cleaned.lower().endswith(_SCRIPT_EXTS) and cleaned not in seen_raw:
            seen_raw.add(cleaned)
            targets.append(("fallback", cleaned))


def extract_script_targets(raw_cmd: str) -> List[Tuple[str, str]]:
    """
    Extracts `(runner_kind, raw_script_path)` pairs from terminal command lines
    such as `python cam.py`, `powershell -File evil.ps1`, `.\\run.bat`, `& .\\a.ps1`,
    or `bash noise_maker.sh`.
    """
    targets: List[Tuple[str, str]] = []
    if not raw_cmd or not raw_cmd.strip():
        return targets

    segments = re.split(r"\s*(?:&&|\|\||;|\||&)\s*", raw_cmd.strip())
    for seg in segments:
        seg_clean = seg.strip()
        # Handle PowerShell dot-sourcing or call operator (`& "evil.ps1"`, `. .\evil.ps1`)
        if seg_clean.startswith(". ") and not seg_clean.startswith("./") and not seg_clean.startswith(".\\"):
            seg_clean = seg_clean[2:].strip()
        elif seg_clean.startswith("&"):
            seg_clean = seg_clean[1:].strip()

        tokens = [_strip_quotes(t) for t in _split_cmdline_tokens(seg_clean) if _strip_quotes(t)]
        if not tokens:
            continue

        idx = 0
        # Unwrap optional `cmd /c` / `cmd /k` / `call` / `start` / `wsl` prefixes
        while idx < len(tokens):
            base = os.path.basename(tokens[idx]).lower()
            if base in _SHELL_WRAPPERS:
                idx += 1
                while idx < len(tokens) and tokens[idx].lower() in ("/c", "/k", "/b", "/min", "/wait", "-e", "--"):
                    idx += 1
                if base in ("wsl", "wsl.exe") and idx + 1 < len(tokens) and tokens[idx].lower() == "-d":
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

        matched_runner = False
        if head_base in _PYTHON_RUNNERS:
            matched_runner = True
            j = idx + 1
            while j < len(tokens):
                arg = tokens[j]
                if arg in ("-c", "-m"):
                    break
                if arg in ("-W", "-X") and j + 1 < len(tokens):
                    j += 2
                    continue
                if arg.startswith("-"):
                    j += 1
                    continue
                if arg.lower().endswith((".py", ".pyw")):
                    targets.append(("python", arg))
                break

        elif head_base in _PS_RUNNERS:
            matched_runner = True
            j = idx + 1
            while j < len(tokens):
                arg = tokens[j]
                low = arg.lower()
                if low in ("-file", "-f") and j + 1 < len(tokens):
                    targets.append(("powershell", tokens[j + 1]))
                    break
                if low in ("-encodedcommand", "-enc", "-e", "-ec"):
                    break
                if low in ("-command", "-c") and j + 1 < len(tokens):
                    # Also scan inside `powershell -Command "& '.\evil.ps1'"`
                    inner_toks = [_strip_quotes(t) for t in _split_cmdline_tokens(" ".join(tokens[j + 1:])) if _strip_quotes(t)]
                    _scan_fallback_script_tokens(inner_toks, targets)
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

        elif head_base in _WSH_RUNNERS:
            matched_runner = True
            for arg in tokens[idx + 1:]:
                if arg.startswith("/") or arg.startswith("-"):
                    continue
                if arg.lower().endswith((".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta")):
                    targets.append(("wsh", arg))
                break

        elif head_base in _BASH_RUNNERS:
            matched_runner = True
            for arg in tokens[idx + 1:]:
                if arg.startswith("-"):
                    continue
                if arg.lower().endswith(".sh"):
                    targets.append(("bash", arg))
                break

        if not matched_runner or not any(tok.endswith(_SCRIPT_EXTS) for _, tok in targets):
            _scan_fallback_script_tokens(tokens[idx:], targets)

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
        if name in ("windowsterminal.exe", "openconsole.exe", "wt.exe", "conhost.exe"):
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


def _eval_py_const_str(node: Optional[ast.AST], str_env: Dict[str, str], depth: int = 0) -> Optional[str]:
    """Statically folds pure string expressions in Python AST without executing code."""
    if node is None or depth > 8:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return str_env.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_py_const_str(node.left, str_env, depth + 1)
        right = _eval_py_const_str(node.right, str_env, depth + 1)
        if isinstance(left, str) and isinstance(right, str):
            out = left + right
            return out if len(out) <= 4096 else out[:4096]
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                fv = _eval_py_const_str(v.value, str_env, depth + 1)
                if fv is None:
                    return None
                parts.append(fv)
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Subscript):
        base = _eval_py_const_str(node.value, str_env, depth + 1)
        if isinstance(base, str) and isinstance(node.slice, ast.Slice):
            if (
                node.slice.lower is None
                and node.slice.upper is None
                and isinstance(node.slice.step, ast.UnaryOp)
                and isinstance(node.slice.step.op, ast.USub)
                and isinstance(node.slice.step.operand, ast.Constant)
                and node.slice.step.operand.value == 1
            ):
                return base[::-1]
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and 0 <= arg.value <= 0x10FFFF:
                return chr(arg.value)
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and len(node.args) == 1
            and isinstance(node.args[0], (ast.List, ast.Tuple))
        ):
            sep = _eval_py_const_str(node.func.value, str_env, depth + 1)
            if isinstance(sep, str):
                elems: List[str] = []
                for el in node.args[0].elts[:64]:
                    ev = _eval_py_const_str(el, str_env, depth + 1)
                    if ev is None:
                        return None
                    elems.append(ev)
                return sep.join(elems)
    return None


def analyze_python_ast(source: str, file_path: str = "<script>") -> FileCapabilityAssessment:
    """
    Statically inspects Python source via `ast.parse` with constant string folding,
    dynamic attribute lookup resolution, and function/loop scope correlation.
    """
    t0 = time.perf_counter()
    caps: Dict[str, Set[str]] = {}

    def _add(cap: str, evidence: str) -> None:
        caps.setdefault(cap, set()).add(evidence)

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        err_msg = f"Line {exc.lineno or 0}: {exc.msg}"
        return finalize_assessment(
            FileCapabilityAssessment(
                file_path=file_path,
                action="WARN",
                rule_hits=["PYTHON_SYNTAX_ERROR"],
                reasons=[f"Python syntax error; partial/unparsed script cannot be verified safe ({exc.msg})"],
                heuristic_risk=0.40,
                analysis_coverage="PYTHON_SYNTAX_ERROR",
                analysis_completeness=COMPLETENESS_PARTIAL,
                verified_safe=False,
                parse_errors=[err_msg],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )

    aliases: Dict[str, str] = {}
    imported_modules: Set[str] = set()
    str_env: Dict[str, str] = {}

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
            _add("CAP_CRYPTO_MOD", f"import:{mod}")
        if any(m == mod or mod.startswith(m + ".") for m in _NETWORK_MODULES):
            _add("CAP_NETWORK_CAPABLE", f"import:{mod}")
        if mod == "winreg" or mod.endswith(".winreg"):
            _add("CAP_WINREG_MOD", f"import:{mod}")
        if mod == "sqlite3" or mod.endswith(".sqlite3"):
            _add("CAP_SQLITE_READ", f"import:{mod}")
        if any(m in mod for m in _CLIPBOARD_MODULES):
            _add("CAP_CLIPBOARD_MOD", f"import:{mod}")
        if mod.startswith(("win32com", "comtypes")):
            _add("CAP_COM_AUTOMATION", f"import:{mod}")

    # Scope-aware AST walk collecting constants, loops, call graph, and capabilities
    walk_scopes: Set[str] = set()
    wipe_scopes: Set[str] = set()
    wipe_loop_scopes: Set[str] = set()
    crypto_scopes: Set[str] = set()
    clipboard_scopes: Set[str] = set()
    clipboard_loop_scopes: Set[str] = set()
    net_scopes: Set[str] = set()
    exec_eval_scopes: Set[str] = set()
    decode_fetch_scopes: Set[str] = set()
    infinite_loop_scopes: Set[str] = set()
    func_name_to_scopes: Dict[str, Set[str]] = {}
    calls_by_scope: Dict[str, Set[str]] = {}
    loop_calls_by_scope: Dict[str, Set[str]] = {}
    all_str_literals: List[str] = []
    winreg_open_keys: List[Optional[str]] = []
    winreg_set_calls: List[str] = []

    def _inspect_string_literal(val: str) -> None:
        if not val:
            return
        low_val = val.lower()
        all_str_literals.append(low_val.replace("/", "\\"))
        if _WEBHOOK_URL_RE.search(val):
            _add("CAP_NETWORK_EXFIL", "webhook_url")
            net_scopes.add("<literal>")
        if "currentversion\\run" in low_val:
            _add("CAP_OS_PERSISTENCE", "registry_run_key")
        if any(k in low_val for k in ("videocapture", "mediacapture", "avicap32", "setwindowshookex", "microsoft.windows.camera:")):
            _add("CAP_MEDIA_OR_HOOK_API", low_val[:48])
        if any(m in low_val for m in _BROWSER_SECRET_MARKERS):
            _add("CAP_BROWSER_SECRET_PATH", low_val[:48])
        if "wscript.shell" in low_val:
            _add("CAP_WSH_COM_NAME", "wscript.shell")

    def _visit(node: ast.AST, scope: str, loop_depth: int, walk_loop_depth: int) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            new_scope = f"func:{node.lineno}:{node.name}"
            func_name_to_scopes.setdefault(node.name, set()).add(new_scope)
            for child in node.body:
                _visit(child, new_scope, 0, 0)
            return

        if isinstance(node, ast.Assign):
            folded_rhs = _eval_py_const_str(node.value, str_env)
            if isinstance(folded_rhs, str):
                _inspect_string_literal(folded_rhs)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        str_env[tgt.id] = folded_rhs

        next_loop = loop_depth
        next_walk_loop = walk_loop_depth
        if isinstance(node, (ast.For, ast.AsyncFor)):
            next_loop += 1
            for sub in ast.walk(node.iter):
                if isinstance(sub, ast.Call):
                    r_iter = _expand_alias(_dotted_name(sub.func), aliases)
                    if _matches_api(r_iter, _FS_WALK_SUFFIXES):
                        next_walk_loop += 1
                        walk_scopes.add(scope)
                        break
        elif isinstance(node, ast.While):
            next_loop += 1
            if isinstance(node.test, ast.Constant) and bool(node.test.value):
                infinite_loop_scopes.add(scope)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            next_loop += 1

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            _inspect_string_literal(node.value)
        elif isinstance(node, ast.Attribute):
            resolved = _expand_alias(_dotted_name(node), aliases)
            if _matches_api(resolved, _MEDIA_API_SUFFIXES):
                _add("CAP_MEDIA_CAPTURE", resolved)
            if _matches_api(resolved, _NATIVE_INJECT_SUFFIXES):
                _add("CAP_NATIVE_INJECT", resolved)
            if _matches_api(resolved, _CRED_STEAL_SUFFIXES):
                _add("CAP_DPAPI_DECRYPT", resolved)
            if "create_no_window" in resolved:
                _add("CAP_HIDDEN_PROCESS_FLAG", resolved)
        elif isinstance(node, ast.Call):
            resolved = _expand_alias(_dotted_name(node.func), aliases)
            short = resolved.split(".")[-1] if resolved else ""
            if isinstance(node.func, ast.Name):
                calls_by_scope.setdefault(scope, set()).add(node.func.id)
                if next_loop > 0:
                    loop_calls_by_scope.setdefault(scope, set()).add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls_by_scope.setdefault(scope, set()).add(node.func.attr)
                if next_loop > 0:
                    loop_calls_by_scope.setdefault(scope, set()).add(node.func.attr)
            for arg_n in node.args[:4]:
                if isinstance(arg_n, ast.Name):
                    calls_by_scope.setdefault(scope, set()).add(arg_n.id)
                    if next_loop > 0:
                        loop_calls_by_scope.setdefault(scope, set()).add(arg_n.id)
            for kw_n in node.keywords:
                if kw_n.arg in ("target", "fn", "func") and isinstance(kw_n.value, ast.Name):
                    calls_by_scope.setdefault(scope, set()).add(kw_n.value.id)
                    if next_loop > 0:
                        loop_calls_by_scope.setdefault(scope, set()).add(kw_n.value.id)

            # Resolve getattr(obj, "Virtual" + "Alloc") / __import__("os")
            if short == "getattr" and len(node.args) >= 2:
                attr_val = _eval_py_const_str(node.args[1], str_env)
                if attr_val:
                    low_attr = attr_val.lower()
                    if low_attr in _DYNAMIC_EXEC_FUNCS:
                        exec_eval_scopes.add(scope)
                    if _matches_api(low_attr, _NATIVE_INJECT_SUFFIXES):
                        _add("CAP_NATIVE_INJECT", f"getattr:{low_attr}")
                    if _matches_api(low_attr, _CRED_STEAL_SUFFIXES):
                        _add("CAP_DPAPI_DECRYPT", f"getattr:{low_attr}")
                    if _matches_api(low_attr, _SPY_CALL_SUFFIXES):
                        _add("CAP_SCREEN_OR_INPUT_SPY", f"getattr:{low_attr}")
                    if low_attr in ("system", "popen"):
                        _add("CAP_PROC_EXEC", f"getattr:{low_attr}")
                    if low_attr in ("b64decode", "b64encode", "fromhex", "decompress", "loads"):
                        decode_fetch_scopes.add(scope)

            if resolved in ("exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile"):
                exec_eval_scopes.add(scope)
                for a in node.args[:1]:
                    folded_exec = _eval_py_const_str(a, str_env)
                    if folded_exec and _LOLBIN_IN_PY_RE.search(folded_exec):
                        _add("CAP_SUBPROCESS_LOLBIN", folded_exec[:64])

            if _matches_api(resolved, _DYNAMIC_IMPORT_SUFFIXES) or short == "__import__":
                exec_eval_scopes.add(scope)
                _add("CAP_DYNAMIC_IMPORT", resolved)
                if node.args:
                    imp_str = _eval_py_const_str(node.args[0], str_env)
                    if imp_str:
                        low_imp = imp_str.lower()
                        if any(m in low_imp for m in _SPY_INPUT_MODULES):
                            _add("CAP_SPY_INPUT_MODULE", f"dyn_import:{low_imp}")
                        if any(m in low_imp for m in _CRYPTO_MODULES):
                            crypto_scopes.add(scope)
                            _add("CAP_CRYPTO_MOD", f"dyn_import:{low_imp}")

            if _matches_api(resolved, _DECODE_OR_FETCH_SUFFIXES) or short in ("b64decode", "fromhex", "urlopen"):
                decode_fetch_scopes.add(scope)
            if _matches_api(resolved, _MEDIA_API_SUFFIXES):
                _add("CAP_MEDIA_CAPTURE", resolved)
            if _matches_api(resolved, _SPY_CALL_SUFFIXES):
                _add("CAP_SCREEN_OR_INPUT_SPY", resolved)
            if _matches_api(resolved, _FS_WALK_SUFFIXES):
                walk_scopes.add(scope)
                _add("CAP_FS_WALK", resolved)
            if _matches_api(resolved, _FS_WIPE_SUFFIXES):
                wipe_scopes.add(scope)
                if next_loop > 0 or next_walk_loop > 0 or resolved.endswith("rmtree"):
                    wipe_loop_scopes.add(scope)
                _add("CAP_FS_WIPE", resolved)
            if _matches_api(resolved, _CRYPTO_CALL_SUFFIXES) or ("CAP_CRYPTO_MOD" in caps and short in _CRYPTO_METHOD_SHORTS):
                crypto_scopes.add(scope)
                _add("CAP_CRYPTO", resolved)
            if _matches_api(resolved, _NATIVE_INJECT_SUFFIXES):
                _add("CAP_NATIVE_INJECT", resolved)
            if _matches_api(resolved, _CRED_STEAL_SUFFIXES):
                _add("CAP_DPAPI_DECRYPT", resolved)
            if _matches_api(resolved, _CLIPBOARD_CALL_SUFFIXES):
                clipboard_scopes.add(scope)
                if next_loop > 0:
                    clipboard_loop_scopes.add(scope)
                _add("CAP_CLIPBOARD_API", resolved)
            if _matches_api(resolved, _REVSHELL_CALL_SUFFIXES):
                _add("CAP_REVSHELL_PRIMITIVE", resolved)
            if _matches_api(resolved, _PROC_SPAWN_SUFFIXES):
                _add("CAP_PROC_EXEC", resolved)
                arg_parts: List[str] = []
                for arg in node.args[:2]:
                    f_arg = _eval_py_const_str(arg, str_env)
                    if f_arg is not None:
                        arg_parts.append(f_arg)
                    elif isinstance(arg, (ast.List, ast.Tuple)):
                        for elt in arg.elts:
                            fe = _eval_py_const_str(elt, str_env)
                            if fe is not None:
                                arg_parts.append(fe)
                if arg_parts:
                    joined_proc_cmd = " ".join(arg_parts)
                    if _LOLBIN_IN_PY_RE.search(joined_proc_cmd):
                        _add("CAP_SUBPROCESS_LOLBIN", joined_proc_cmd[:64])
            if _matches_api(resolved, _NETWORK_CALL_SUFFIXES):
                net_scopes.add(scope)
                if resolved.endswith((".connect", ".connect_ex")):
                    _add("CAP_SOCKET_CONNECT", resolved)
                _add("CAP_NETWORK_EXFIL", resolved)
            if _matches_api(resolved, ("winreg.openkey", "winreg.openkeyex", "winreg.createkey", "winreg.createkeyex")):
                key_arg = _eval_py_const_str(node.args[1], str_env) if len(node.args) >= 2 else None
                if key_arg is None:
                    for kw_n in node.keywords:
                        if kw_n.arg == "sub_key":
                            key_arg = _eval_py_const_str(kw_n.value, str_env)
                            break
                winreg_open_keys.append(key_arg)
            if _matches_api(resolved, ("winreg.setvalue", "winreg.setvalueex")):
                winreg_set_calls.append(resolved)
                _add("CAP_WINREG_MOD", resolved)
            if resolved.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        _add("CAP_SHELL_SPAWN", f"{resolved}(shell=True)")
                    if kw.arg == "creationflags" and isinstance(kw.value, ast.Constant) and kw.value.value == 0x08000000:
                        _add("CAP_HIDDEN_PROCESS_FLAG", "CREATE_NO_WINDOW")

        for child in ast.iter_child_nodes(node):
            _visit(child, scope, next_loop, next_walk_loop)

    _visit(tree, "<module>", 0, 0)

    def _scope_reaches(start_scope: str, target_scopes: Set[str], use_loop_edges_only: bool = False) -> bool:
        if start_scope in target_scopes:
            return True
        visited: Set[str] = {start_scope}
        edge_map = loop_calls_by_scope if use_loop_edges_only else calls_by_scope
        stack = list(edge_map.get(start_scope, ()))
        while stack:
            fn_name = stack.pop()
            for dst in func_name_to_scopes.get(fn_name, ()):
                if dst in target_scopes:
                    return True
                if dst not in visited:
                    visited.add(dst)
                    stack.extend(calls_by_scope.get(dst, ()))
        return False

    reasons: List[str] = []
    warn_reasons: List[str] = []
    if winreg_set_calls and "CAP_OS_PERSISTENCE" not in caps:
        joined_norm_literals = "\n".join(all_str_literals)
        has_persist_marker = any(m in joined_norm_literals for m in _WINREG_PERSISTENCE_MARKERS)
        has_open_persist = any(
            k is not None and any(m in k.lower().replace("/", "\\") for m in _WINREG_PERSISTENCE_MARKERS)
            for k in winreg_open_keys
        )
        has_untrusted_ctx = bool(
            decode_fetch_scopes
            or "CAP_NETWORK_EXFIL" in caps
            or (exec_eval_scopes and decode_fetch_scopes)
        )
        if has_persist_marker or has_open_persist or has_untrusted_ctx:
            _add("CAP_OS_PERSISTENCE", winreg_set_calls[0])
        elif not (winreg_open_keys and all(k is not None for k in winreg_open_keys)):
            warn_reasons.append("Python modifies Windows registry key whose target path cannot be statically verified")

    if exec_eval_scopes and (decode_fetch_scopes or "CAP_NETWORK_EXFIL" in caps):
        _add("CAP_DYNAMIC_OBFUSCATED_EXEC", "exec/import+decode_or_fetch")
        reasons.append("Obfuscated dynamic execution (base64/zlib/network + eval/exec/import)")

    has_ransom_crypto = any(_scope_reaches(ws, crypto_scopes) for ws in walk_scopes)
    has_loop_wipe = any(
        _scope_reaches(ws, wipe_loop_scopes)
        or _scope_reaches(ws, wipe_scopes - {ws}, use_loop_edges_only=True)
        for ws in walk_scopes
    )
    if has_ransom_crypto:
        _add("CAP_FS_CRYPTO_OR_WIPE", "fs_walk+crypto")
        reasons.append("Ransomware capability (recursive filesystem walk + encryption)")
    elif has_loop_wipe:
        _add("CAP_FS_CRYPTO_OR_WIPE", "fs_walk+wipe")
        reasons.append("Mass file wiper capability (recursive walk + loop/recursive delete)")

    if "CAP_DPAPI_DECRYPT" in caps or (
        "CAP_BROWSER_SECRET_PATH" in caps
        and ("CAP_SQLITE_READ" in caps or "CAP_NETWORK_EXFIL" in caps or "CAP_NETWORK_CAPABLE" in caps or bool(crypto_scopes))
    ):
        _add("CAP_CRED_BROWSER_THEFT", "browser_creds_or_dpapi")
        reasons.append("Browser credential / DPAPI secret theft capability")

    if ("CAP_CLIPBOARD_API" in caps or "CAP_CLIPBOARD_MOD" in caps) and (
        "CAP_NETWORK_EXFIL" in caps
        or "CAP_NETWORK_CAPABLE" in caps
        or bool(infinite_loop_scopes)
        or bool(clipboard_loop_scopes)
        or any("setclipboard" in x for x in caps.get("CAP_CLIPBOARD_API", ()))
    ):
        _add("CAP_CLIPBOARD_SPY", "clipboard_hijack_or_loop")
        reasons.append("Clipboard hijacker / crypto-clipper monitoring loop")

    if "CAP_REVSHELL_PRIMITIVE" in caps or (
        "CAP_SOCKET_CONNECT" in caps and ("CAP_PROC_EXEC" in caps or "CAP_SHELL_SPAWN" in caps)
    ) or ("CAP_HIDDEN_PROCESS_FLAG" in caps and ("CAP_NETWORK_EXFIL" in caps or "CAP_NETWORK_CAPABLE" in caps)):
        _add("CAP_REVSHELL_OR_DROPPER", "shell+network_or_dup2")
        reasons.append("Interactive reverse shell or silent network dropper capability")

    if "CAP_SUBPROCESS_LOLBIN" in caps:
        reasons.append("Python subprocess executes high-risk Windows LOLBin / security tamper command")
    if "CAP_WSH_COM_NAME" in caps and "CAP_COM_AUTOMATION" in caps:
        reasons.append("COM WScript.Shell automation inside Python script")
    if "CAP_NATIVE_INJECT" in caps:
        reasons.append(f"Native process/memory APIs ({', '.join(sorted(caps['CAP_NATIVE_INJECT'])[:2])})")
    if "CAP_OS_PERSISTENCE" in caps:
        reasons.append("Windows startup persistence modification (Run registry / task)")
    if "CAP_SCREEN_OR_INPUT_SPY" in caps or "CAP_SPY_INPUT_MODULE" in caps:
        reasons.append("Keylogger / global input hook or silent screen capture capability")
    media_api_string_with_sink = (
        "CAP_MEDIA_OR_HOOK_API" in caps
        and any(
            k in caps
            for k in (
                "CAP_PROC_EXEC", "CAP_SHELL_SPAWN", "CAP_NATIVE_INJECT",
                "CAP_COM_AUTOMATION", "CAP_NETWORK_EXFIL", "CAP_NETWORK_CAPABLE",
            )
        )
    )
    if "CAP_MEDIA_CAPTURE" in caps or media_api_string_with_sink:
        has_net = ("CAP_NETWORK_EXFIL" in caps) or ("CAP_NETWORK_CAPABLE" in caps)
        if has_net:
            reasons.append("Spyware capability combo: Webcam/Audio capture + Network exfiltration")
        else:
            reasons.append("Hardware media capability: Script accesses Webcam or Microphone APIs")

    if reasons:
        risk = min(0.95, 0.72 + 0.08 * max(0, len(reasons) - 1))
        out_reasons = reasons
    elif warn_reasons:
        risk = 0.40
        out_reasons = warn_reasons
    else:
        risk = 0.05
        out_reasons = []
    return finalize_assessment(
        FileCapabilityAssessment(
            file_path=file_path,
            action=classify_risk_decision(risk),
            capabilities={k: sorted(v) for k, v in caps.items()},
            reasons=out_reasons,
            rule_hits=sorted(caps.keys()),
            ml_score=None,
            heuristic_risk=risk,
            probability=risk,
            analysis_coverage="PYTHON_AST_FULL",
            analysis_completeness=COMPLETENESS_COMPLETE,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    )


class PowerShellAstWorker:
    """
    Persistent parser-only PowerShell worker running `ps_ast_worker.ps1` via explicit `-File`
    (never `-Command -`). Source text is passed strictly as Base64 data and inspected only with
    `[System.Management.Automation.Language.Parser]::ParseInput(...)`.
    """

    def __init__(
        self,
        script_path: Optional[str] = None,
        expected_sha256: Optional[str] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._out_queue: Optional[queue.Queue] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._starting: bool = False
        self._disabled: bool = False
        self._warned_pin_mismatch: bool = False
        self._script_path: str = os.path.realpath(os.path.abspath(script_path or PS_AST_WORKER_PATH))
        self._expected_sha256: str = expected_sha256 if expected_sha256 is not None else PS_AST_WORKER_PINNED_SHA256
        self.worker_pid: int = 0

    def is_ready(self) -> bool:
        p = self._proc
        return bool(p is not None and p.poll() is None)

    def verify_worker_integrity(self) -> Tuple[bool, str, str]:
        """Verifies ps_ast_worker.ps1 canonical path and CRLF->LF SHA-256 against the pinned hash."""
        live_sha = compute_normalized_worker_sha256(self._script_path)
        pinned = self._expected_sha256
        ok = bool(
            os.path.isfile(self._script_path)
            and live_sha
            and pinned
            and hmac.compare_digest(live_sha, pinned)
        )
        if not ok and not self._warned_pin_mismatch:
            self._warned_pin_mismatch = True
            print(
                f"[!] [SpectreKernel] PowerShell AST worker pin check failed for {self._script_path} "
                f"(actual={live_sha or 'MISSING'}, expected={pinned}); worker will not start (falling back to DEFERRED/WARN).",
                file=sys.stderr,
                flush=True,
            )
        return ok, live_sha, pinned

    def start(self) -> bool:
        """Verifies the hardcoded worker hash and starts the PowerShell AST worker process."""
        with self._lock:
            return self._spawn_locked()

    @staticmethod
    def _find_ps_exe() -> Optional[str]:
        if not IS_WINDOWS:
            return shutil.which("pwsh")
        for cand in (
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
            shutil.which("powershell.exe"),
            shutil.which("powershell"),
            shutil.which("pwsh.exe"),
        ):
            if cand and os.path.isfile(cand):
                return cand
        return None

    def _spawn_locked(self) -> bool:
        if self._proc is not None and self._proc.poll() is None:
            return True
        if self._disabled:
            return False
        pin_ok, _, _ = self.verify_worker_integrity()
        if not pin_ok:
            return False
        exe = self._find_ps_exe()
        if not exe:
            return False
        cmd = [
            exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            self._script_path,
        ]
        # Cryptographically validate exact launch spec before spawning worker
        if not is_verified_ps_ast_worker(
            cmd,
            os.getpid(),
            expected_parent_pids={os.getpid()},
            expected_script_path=self._script_path,
            expected_sha256=self._expected_sha256,
        ):
            return False

        creationflags = 0x08000000 if IS_WINDOWS else 0
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
        except OSError:
            return False

        q: queue.Queue = queue.Queue(maxsize=64)

        def _read_loop(pipe_out, target_q: queue.Queue) -> None:
            try:
                for raw_ln in iter(pipe_out.readline, ""):
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    try:
                        target_q.put_nowait(ln)
                    except queue.Full:
                        pass
            except Exception:
                pass
            finally:
                try:
                    target_q.put_nowait(None)
                except queue.Full:
                    pass

        t = threading.Thread(target=_read_loop, args=(proc.stdout, q), daemon=True, name="spectre-ps-ast-reader")
        t.start()
        self._proc = proc
        self._out_queue = q
        self._reader_thread = t
        self.worker_pid = int(proc.pid or 0)
        return True

    def start_async(self) -> None:
        if self.is_ready() or self._starting or self._disabled:
            return
        pin_ok, _, _ = self.verify_worker_integrity()
        if not pin_ok:
            return
        self._starting = True

        def _bg() -> None:
            try:
                with self._lock:
                    self._spawn_locked()
            finally:
                self._starting = False

        threading.Thread(target=_bg, daemon=True, name="spectre-ps-ast-prewarm").start()

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        self._out_queue = None
        self.worker_pid = 0
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=0.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def parse(self, source: str, timeout_sec: float = 1.5, allow_cold_start: bool = True) -> Optional[Dict[str, Any]]:
        if self._disabled:
            return None
        if not self.is_ready():
            if not allow_cold_start:
                self.start_async()
                return None
        with self._lock:
            was_cold = self._proc is None or self._proc.poll() is not None
            if not self._spawn_locked():
                return None
            proc = self._proc
            out_q = self._out_queue
            if proc is None or proc.stdin is None or out_q is None:
                return None
            while not out_q.empty():
                try:
                    out_q.get_nowait()
                except queue.Empty:
                    break
            req_id = uuid.uuid4().hex[:12]
            b64_src = base64.b64encode((source or "").encode("utf-8", errors="replace")).decode("ascii")
            payload_line = json.dumps({"id": req_id, "op": "parse", "b64": b64_src}, ensure_ascii=True)
            try:
                proc.stdin.write(payload_line + "\n")
                proc.stdin.flush()
            except OSError:
                self.stop()
                return None

            wait_timeout = float(timeout_sec)
            if was_cold and allow_cold_start:
                wait_timeout = max(wait_timeout, 5.0)
            deadline = time.monotonic() + max(0.05, wait_timeout)
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self.stop()
                    return None
                try:
                    raw = out_q.get(timeout=rem)
                except queue.Empty:
                    self.stop()
                    return None
                if raw is None:
                    self.stop()
                    return None
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and obj.get("id") == req_id:
                    return obj if obj.get("ok") else None


_SHARED_PS_AST_WORKER = PowerShellAstWorker()


def get_shared_ps_ast_worker() -> PowerShellAstWorker:
    return _SHARED_PS_AST_WORKER


def _strip_ps_comments_outside_quotes(text: str) -> str:
    """Strips PowerShell `<# ... #>` and `# ...` comments while respecting quoted strings."""
    no_block = re.sub(r"<#.*?#>", " ", text or "", flags=re.S)
    out_lines: List[str] = []
    for line in no_block.splitlines():
        in_single = False
        in_double = False
        esc = False
        cut_idx = len(line)
        for idx, ch in enumerate(line):
            if esc:
                esc = False
                continue
            if ch == "`" and in_double:
                esc = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                cut_idx = idx
                break
        out_lines.append(line[:cut_idx])
    return "\n".join(out_lines)


def _strip_ps_backticks(text: str) -> str:
    """Collapses PowerShell backtick line continuations and non-escape obfuscation backticks."""
    collapsed = re.sub(r"`\r?\n\s*", " ", text or "")
    return re.sub(r"`([A-Za-z_.\-])", r"\1", collapsed)


def _analyze_ps_structural_fallback(
    text: str,
    file_path: str,
    t0: float,
    command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None,
) -> FileCapabilityAssessment:
    """Safe Python structural fallback when the persistent .NET AST worker is unavailable or deferred."""
    stripped = _strip_ps_comments_outside_quotes(text)
    normalized = _strip_ps_backticks(stripped)
    caps: Dict[str, List[str]] = {}
    reasons: List[str] = []
    rule_hits: List[str] = []

    for cap_name, regex in _PS_CAPABILITY_RULES:
        if regex.search(normalized):
            caps[cap_name] = ["fallback_matched"]
            rule_hits.append(cap_name)
            reasons.append(f"{cap_name}: {_SCRIPT_CAP_DESCRIPTIONS.get(cap_name, cap_name)}")
    if _PS_INFO_WINDOW_ACTIVATE_RE.search(normalized):
        caps["CAP_PS_WINDOW_ACTIVATE"] = ["window_focus"]
    if command_evaluator is not None:
        full_act, _, full_r = command_evaluator(normalized[:8192])
        if full_act == "BLOCK":
            for r in full_r:
                if r not in reasons:
                    reasons.append(r)

    if reasons:
        risk = min(0.92, 0.72 + 0.07 * max(0, len(reasons) - 1))
    elif "CAP_PS_WINDOW_ACTIVATE" in caps:
        risk = 0.35
    else:
        risk = 0.35

    return finalize_assessment(
        FileCapabilityAssessment(
            file_path=file_path,
            action=classify_risk_decision(risk),
            capabilities=caps,
            reasons=reasons[:4] or ["PowerShell .NET AST deferred; structural fallback incomplete"],
            rule_hits=rule_hits or sorted(caps.keys()),
            ml_score=None,
            heuristic_risk=risk,
            probability=risk,
            analysis_coverage="PS_AST_DEFERRED_REGEX_FALLBACK",
            analysis_completeness=COMPLETENESS_DEFERRED,
            verified_safe=False,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    )


def _evaluate_ps_ast_payload(
    ast_data: Dict[str, Any],
    file_path: str,
    t0: float,
    command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None,
) -> FileCapabilityAssessment:
    """Evaluates sanitized .NET AST data from `ps_ast_worker.ps1` using capability correlation."""
    caps: Dict[str, List[str]] = {}
    reasons: List[str] = []
    rule_hits: List[str] = []

    def _add(cap: str, ev: str, desc: Optional[str] = None) -> None:
        caps.setdefault(cap, []).append(ev)
        if cap not in rule_hits:
            rule_hits.append(cap)
        if desc and desc not in reasons:
            reasons.append(desc)

    var_env: Dict[str, str] = {}
    position_writes: Set[int] = set()
    profile_writes: Set[int] = set()
    for asgn in ast_data.get("assignments") or []:
        vname = str(asgn.get("var") or "").lower()
        folded = asgn.get("folded")
        raw = str(asgn.get("raw") or "")
        ln = int(asgn.get("line") or 0)
        if vname and isinstance(folded, str) and folded:
            var_env[vname] = folded
        if "cursor]::position" in vname or "cursor]::clip" in vname or vname.endswith("::position"):
            position_writes.add(ln)
        if "$profile" == vname:
            profile_writes.add(ln)

    member_reads = ast_data.get("member_reads") or []
    for mr in member_reads:
        if str(mr.get("member") or "").lower() == "position" and "cursor" in str(mr.get("target") or "").lower():
            # Cursor::Position read is benign unless an assignment writes ::Position = ...
            pass

    loops = ast_data.get("loops") or []

    def _line_in_same_loop(l1: int, l2: int) -> bool:
        for lp in loops:
            sl = int(lp.get("start_line") or 0)
            el = int(lp.get("end_line") or 0)
            if sl <= l1 <= el and sl <= l2 <= el:
                return True
        return False

    def _in_any_loop(ln: int) -> bool:
        return any(int(lp.get("start_line") or 0) <= ln <= int(lp.get("end_line") or 0) for lp in loops)

    has_download = False
    has_exec_sink = False
    has_gci_or_enum: List[int] = []
    has_crypto_api: List[int] = []
    has_wipe_cmd: List[int] = []
    clipboard_in_loop = False
    wsh_vars: Set[str] = set()
    shell_app_vars: Set[str] = set()

    for asgn in ast_data.get("assignments") or []:
        raw_low = str(asgn.get("raw") or "").lower()
        folded_low = str(asgn.get("folded") or "").lower()
        vname = str(asgn.get("var") or "").lower()
        if vname and ("wscript.shell" in raw_low or "wscript.shell" in folded_low):
            wsh_vars.add(vname)
        if vname and ("shell.application" in raw_low or "shell.application" in folded_low):
            shell_app_vars.add(vname)

    all_type_names = [str(tr.get("name") or "").lower() for tr in (ast_data.get("type_refs") or [])]
    all_str_pool = [
        str(s)
        for s in (list(ast_data.get("string_literals") or []) + list(ast_data.get("folded_strings") or []) + list(var_env.values()))
        if s
    ]
    joined_literals = "\n".join(all_str_pool)

    # Check TypeExpressionAst references (clean whitespace normalized automatically by .NET Parser)
    has_tcp_client = False
    for tr_low in all_type_names:
        if any(k in tr_low for k in ("rijndael", "aesmanaged", "cryptostream", "symmetricalgorithm")):
            has_crypto_api.append(0)
        if "tcpclient" in tr_low or "net.sockets" in tr_low:
            has_tcp_client = True
        if tr_low.endswith("sendkeys"):
            pass  # Check actual invoke/member calls below

    # Check static / folded string contents inside AST (never comments!)
    for lit in all_str_pool:
        low_l = lit.lower()
        if any(k in low_l for k in ("microsoft.windows.camera:", "ms-settings:privacy-webcam", "ms-settings:privacy-microphone", "avicap32", "mediacapture")):
            _add("CAP_PS_MEDIA_OR_SCREEN", lit[:48], f"CAP_PS_MEDIA_OR_SCREEN: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_MEDIA_OR_SCREEN']}")
        if "dllimport" in low_l and any(api in low_l for api in ("virtualalloc", "createremotethread", "getasynckeystate", "setwindowshookex", "capcreatecapturewindow", "cryptunprotectdata", "setcursorpos", "mouse_event", "keybd_event", "sendinput")):
            _add("CAP_PS_PINVOKE_NATIVE", lit[:48], f"CAP_PS_PINVOKE_NATIVE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_PINVOKE_NATIVE']}")
        if any(k in low_l for k in ("getasynckeystate", "setwindowshookex")):
            _add("CAP_PS_KEYLOGGER", lit[:48], f"CAP_PS_KEYLOGGER: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_KEYLOGGER']}")
        if "currentversion\\run" in low_l:
            _add("CAP_PS_PERSISTENCE", "CurrentVersion\\Run", f"CAP_PS_PERSISTENCE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_PERSISTENCE']}")
        if any(k in low_l for k in ("sekurlsa", "mimikatz", "cryptunprotectdata")):
            _add("CAP_PS_CRED_OR_EXFIL", lit[:48], f"CAP_PS_CRED_OR_EXFIL: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRED_OR_EXFIL']}")

    # Inspect CommandAst entries resolved by .NET parser
    for cmd_obj in ast_data.get("commands") or []:
        raw_cname = str(cmd_obj.get("name") or "").strip()
        folded_cname = str(cmd_obj.get("folded_name") or "").strip()
        head_var = str(cmd_obj.get("head_var") or "").lower()
        if not raw_cname and folded_cname:
            raw_cname = folded_cname
        elif not raw_cname and head_var and head_var in var_env:
            raw_cname = var_env[head_var]
        cname = raw_cname.lower()
        ln = int(cmd_obj.get("line") or 0)
        args = cmd_obj.get("args") or []
        param_names: Set[str] = set()
        resolved_args: List[str] = []
        for a in args:
            if a.get("kind") == "param":
                pname = str(a.get("name") or "").lower()
                param_names.add(pname)
                pv = str(a.get("value") or "")
                if pv:
                    resolved_args.append(pv)
            else:
                val_a = str(a.get("value") or "")
                if a.get("kind") == "var" and val_a.lower() in var_env:
                    val_a = var_env[val_a.lower()]
                if val_a:
                    resolved_args.append(val_a)
        arg_joined = " ".join(resolved_args)
        arg_low = arg_joined.lower()

        # Reconstruct normalized command line for inline CLI rule verification
        if cname in ("iex", "invoke-expression"):
            has_exec_sink = True
            if "download" in arg_low or "frombase64" in arg_low or head_var or any(a.get("kind") == "var" for a in args):
                _add("CAP_PS_OBFUSCATED_STUNT", f"{raw_cname} {arg_joined[:48]}", f"CAP_PS_OBFUSCATED_STUNT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_OBFUSCATED_STUNT']}")
        if cname in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget", "start-bitstransfer"):
            has_download = True
        if cname in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
            if any(p in param_names for p in ("enc", "e", "encodedcommand")) or "-enc " in arg_low:
                _add("CAP_PS_OBFUSCATED_STUNT", "powershell -EncodedCommand", f"CAP_PS_OBFUSCATED_STUNT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_OBFUSCATED_STUNT']}")
            if any(w in param_names for w in ("w", "windowstyle")) and ("hidden" in arg_low or "1" in resolved_args):
                _add("CAP_WSH_HIDDEN_EXEC", "powershell -WindowStyle Hidden", f"CAP_WSH_HIDDEN_EXEC: {_SCRIPT_CAP_DESCRIPTIONS['CAP_WSH_HIDDEN_EXEC']}")
        if cname in ("new-object",):
            if "wscript.shell" in arg_low or "net.webclient" in arg_low:
                if "net.webclient" in arg_low:
                    has_download = True
            if "net.sockets.tcpclient" in arg_low:
                has_tcp_client = True
        if cname in ("get-childitem", "gci", "dir", "ls") and ("recurse" in param_names or "-recurse" in arg_low):
            has_gci_or_enum.append(ln)
        if cname in ("remove-item", "ri", "del", "rm") and ("recurse" in param_names or "force" in param_names):
            has_wipe_cmd.append(ln)
        if cname in ("add-type",):
            if "dllimport" in arg_low and any(api in arg_low for api in ("virtualalloc", "createremotethread", "getasynckeystate", "setwindowshookex", "capcreatecapturewindow", "cryptunprotectdata", "setcursorpos", "mouse_event", "keybd_event", "sendinput")):
                _add("CAP_PS_PINVOKE_NATIVE", "Add-Type DllImport", f"CAP_PS_PINVOKE_NATIVE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_PINVOKE_NATIVE']}")
        if cname in ("set-mppreference", "add-mppreference"):
            if any(p in param_names for p in ("disablerealtimemonitoring", "exclusionpath", "exclusionextension", "disablebehaviormonitoring", "disableioavprotection")) or any(k in arg_low for k in ("disablerealtimemonitoring", "exclusionpath")):
                _add("CAP_PS_TAMPER_DEFENSE", f"{raw_cname}", f"CAP_PS_TAMPER_DEFENSE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_TAMPER_DEFENSE']}")
        if cname == "disable-netadapter":
            _add("CAP_PS_TAMPER_DEFENSE", "Disable-NetAdapter", f"CAP_PS_TAMPER_DEFENSE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_TAMPER_DEFENSE']}")
        if cname in ("netsh", "netsh.exe"):
            if ("advfirewall" in arg_low and "off" in arg_low) or ("interface" in arg_low and "disable" in arg_low):
                _add("CAP_PS_TAMPER_DEFENSE", "netsh tamper", f"CAP_PS_TAMPER_DEFENSE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_TAMPER_DEFENSE']}")
            if "wlan" in arg_low and "key=clear" in arg_low.replace(" ", ""):
                _add("CAP_PS_CRED_OR_EXFIL", "netsh wlan key=clear", f"CAP_PS_CRED_OR_EXFIL: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRED_OR_EXFIL']}")
        if cname in ("vssadmin", "vssadmin.exe") and "delete" in arg_low and "shadows" in arg_low:
            _add("CAP_PS_CRYPTO_OR_WIPE", "vssadmin delete shadows", f"CAP_PS_CRYPTO_OR_WIPE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRYPTO_OR_WIPE']}")
        if cname in ("wbadmin", "wbadmin.exe") and "delete" in arg_low and "catalog" in arg_low:
            _add("CAP_PS_CRYPTO_OR_WIPE", "wbadmin delete catalog", f"CAP_PS_CRYPTO_OR_WIPE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRYPTO_OR_WIPE']}")
        if cname in ("bcdedit", "bcdedit.exe") and "recoveryenabled" in arg_low and "no" in arg_low:
            _add("CAP_PS_CRYPTO_OR_WIPE", "bcdedit recoveryenabled no", f"CAP_PS_CRYPTO_OR_WIPE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRYPTO_OR_WIPE']}")
        if cname in ("register-scheduledtask", "new-scheduledtask") or (cname in ("schtasks", "schtasks.exe") and "/create" in arg_low):
            _add("CAP_PS_PERSISTENCE", raw_cname, f"CAP_PS_PERSISTENCE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_PERSISTENCE']}")
        if cname in ("out-file", "set-content", "add-content") and "$profile" in arg_low:
            _add("CAP_PS_PERSISTENCE", f"{raw_cname} $PROFILE", f"CAP_PS_PERSISTENCE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_PERSISTENCE']}")
        if cname in ("get-clipboard", "set-clipboard") and _in_any_loop(ln):
            clipboard_in_loop = True
        if cname in ("invoke-wmimethod", "invoke-cimmethod") and "win32_process" in arg_low and "create" in arg_low:
            _add("CAP_PS_WMI_OR_CLIPBOARD", "WMI Win32_Process Create", f"CAP_PS_WMI_OR_CLIPBOARD: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_WMI_OR_CLIPBOARD']}")
        if cname in ("start-process", "saps"):
            has_exec_sink = True
            if "hidden" in arg_low:
                _add("CAP_WSH_HIDDEN_EXEC", "Start-Process Hidden", f"CAP_WSH_HIDDEN_EXEC: {_SCRIPT_CAP_DESCRIPTIONS['CAP_WSH_HIDDEN_EXEC']}")
        if command_evaluator is not None and raw_cname:
            line_eval = f"{raw_cname} {arg_joined}".strip()
            act, _, line_r = command_evaluator(line_eval[:512])
            if act == "BLOCK":
                for r in line_r:
                    _add("CAP_PS_COMMAND_RULE", line_eval[:48], r)

    # Inspect InvokeMemberExpressionAst entries
    for mc in ast_data.get("member_calls") or []:
        mname = str(mc.get("member") or "").strip().lower()
        t_type = str(mc.get("target_type") or "").lower()
        t_var = str(mc.get("target_var") or "").lower()
        t_txt = str(mc.get("target_text") or "").lower()
        args = [str(a) for a in (mc.get("args") or [])]
        arg0 = args[0].lower() if args else ""
        arg1 = args[1].strip().lower() if len(args) > 1 else ""
        ln = int(mc.get("line") or 0)

        if mname in ("downloadstring", "downloadfile", "downloaddata", "openread"):
            has_download = True
        if mname in ("create", "invoke") and ("scriptblock" in t_type or "scriptblock" in t_txt):
            has_exec_sink = True
            _add("CAP_PS_OBFUSCATED_STUNT", "ScriptBlock::Create/Invoke", f"CAP_PS_OBFUSCATED_STUNT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_OBFUSCATED_STUNT']}")
        if mname == "frombase64string":
            if has_exec_sink or any("iex" in x.lower() or "scriptblock" in x.lower() or "assembly" in x.lower() for x in all_str_pool) or any("scriptblock" in t for t in all_type_names):
                _add("CAP_PS_OBFUSCATED_STUNT", "FromBase64String+Exec", f"CAP_PS_OBFUSCATED_STUNT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_OBFUSCATED_STUNT']}")
        if mname == "copyfromscreen":
            _add("CAP_PS_MEDIA_OR_SCREEN", "Graphics.CopyFromScreen", f"CAP_PS_MEDIA_OR_SCREEN: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_MEDIA_OR_SCREEN']}")
        if mname in ("getfiles", "enumeratefiles"):
            has_gci_or_enum.append(ln)
        if mname in ("createencryptor", "transformfinalblock", "encrypt"):
            has_crypto_api.append(ln)
        if mname in ("send", "sendwait") and ("sendkeys" in t_type or "sendkeys" in t_txt):
            _add("CAP_PS_SYNTHETIC_INPUT", "Windows.Forms.SendKeys", f"CAP_PS_SYNTHETIC_INPUT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_SYNTHETIC_INPUT']}")
        if mname == "sendkeys" and (t_var in wsh_vars or "wscript.shell" in t_txt):
            _add("CAP_PS_SYNTHETIC_INPUT", "WScript.Shell.SendKeys", f"CAP_PS_SYNTHETIC_INPUT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_SYNTHETIC_INPUT']}")
        if mname == "appactivate" and (t_var in wsh_vars or "wscript.shell" in t_txt):
            caps.setdefault("CAP_PS_WINDOW_ACTIVATE", []).append("WScript.Shell.AppActivate")
        if mname in ("run", "exec") and (t_var in wsh_vars or "wscript.shell" in t_txt):
            if arg1 == "0":
                _add("CAP_WSH_HIDDEN_EXEC", f"WScript.Shell.{mname}(..., 0)", f"CAP_WSH_HIDDEN_EXEC: {_SCRIPT_CAP_DESCRIPTIONS['CAP_WSH_HIDDEN_EXEC']}")
            elif any(tok in arg0 for tok in ("powershell", "pwsh", "cmd", "mshta", "certutil", "bitsadmin", "regsvr32")):
                _add("CAP_PS_HIDDEN_OR_SHELL_WSH", f"WScript.Shell.{mname}({arg0[:40]})", f"CAP_PS_HIDDEN_OR_SHELL_WSH: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_HIDDEN_OR_SHELL_WSH']}")
            else:
                caps.setdefault("CAP_WSH_PROCESS_EXEC", []).append(f"WScript.Shell.{mname}({arg0[:40]})")
        if mname == "shellexecute" and (t_var in shell_app_vars or "shell.application" in t_txt):
            style_arg = args[4].strip().lower() if len(args) > 4 else ""
            if style_arg == "0":
                _add("CAP_WSH_HIDDEN_EXEC", "ShellExecute(..., 0)", f"CAP_WSH_HIDDEN_EXEC: {_SCRIPT_CAP_DESCRIPTIONS['CAP_WSH_HIDDEN_EXEC']}")
        if mname == "create" and "win32_process" in t_txt:
            _add("CAP_PS_WMI_OR_CLIPBOARD", "WMICLASS Win32_Process.Create", f"CAP_PS_WMI_OR_CLIPBOARD: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_WMI_OR_CLIPBOARD']}")

    # Correlated multi-signal PowerShell rules
    if position_writes:
        _add("CAP_PS_SYNTHETIC_INPUT", "Cursor::Position write", f"CAP_PS_SYNTHETIC_INPUT: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_SYNTHETIC_INPUT']}")
    if has_download and has_exec_sink:
        _add("CAP_PS_DOWNLOAD_EXEC", "download+exec_sink", f"CAP_PS_DOWNLOAD_EXEC: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_DOWNLOAD_EXEC']}")
    elif has_download:
        # Check whether an AST command also matches download+pipe patterns
        if command_evaluator is not None and re.search(r"\b(?:DownloadString|Invoke-WebRequest|iwr|irm)\b", joined_literals, re.I):
            pass
    if has_gci_or_enum and (has_crypto_api or has_wipe_cmd):
        same_loop_ransom = any(_line_in_same_loop(g, c) for g in has_gci_or_enum for c in (has_crypto_api + has_wipe_cmd))
        if same_loop_ransom or has_crypto_api:
            _add("CAP_PS_CRYPTO_OR_WIPE", "enum+crypto_or_wipe", f"CAP_PS_CRYPTO_OR_WIPE: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRYPTO_OR_WIPE']}")
    if clipboard_in_loop and (has_download or any("clipboard" in s.lower() for s in all_str_pool) or True):
        _add("CAP_PS_WMI_OR_CLIPBOARD", "clipboard_loop", f"CAP_PS_WMI_OR_CLIPBOARD: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_WMI_OR_CLIPBOARD']}")
    if has_tcp_client and (has_exec_sink or any("getstream" in str(mc.get("member") or "").lower() for mc in (ast_data.get("member_calls") or []))):
        _add("CAP_PS_CRED_OR_EXFIL", "TcpClient+Stream/Exec", f"CAP_PS_CRED_OR_EXFIL: {_SCRIPT_CAP_DESCRIPTIONS['CAP_PS_CRED_OR_EXFIL']}")
    elif has_tcp_client and not reasons:
        # Uncorroborated TcpClient socket open -> WARN only, not automatic BLOCK
        caps.setdefault("CAP_PS_NET_SOCKET", []).append("TcpClient")
        reasons.append("PowerShell opens raw TcpClient socket without execution sink (review recommended)")
        rule_hits.append("CAP_PS_NET_SOCKET")

    # Apply fallback rules ONLY over folded constant literals (so dynamic `'i'+'ex'` patterns in literals still surface, never raw comments)
    if command_evaluator is not None and all_str_pool:
        act_lit, _, lit_reasons = command_evaluator(joined_literals[:8192])
        if act_lit == "BLOCK":
            for lr in lit_reasons:
                if lr not in reasons:
                    reasons.append(lr)
            if "CAP_PS_LITERAL_RULE" not in rule_hits:
                rule_hits.append("CAP_PS_LITERAL_RULE")

    parse_errors_raw = ast_data.get("parse_errors") or []
    parse_errs = [
        f"Line {e.get('line', 0)}: {e.get('message', '')}"
        for e in parse_errors_raw[:10]
        if isinstance(e, dict)
    ]
    ast_truncated = bool(ast_data.get("truncated"))

    if parse_errs:
        completeness = COMPLETENESS_PARTIAL
        coverage = "PS_AST_PARTIAL_PARSE_ERRORS"
    elif ast_truncated:
        completeness = COMPLETENESS_PARTIAL
        coverage = "PS_AST_TRUNCATED"
    else:
        completeness = COMPLETENESS_COMPLETE
        coverage = "PS_AST_FULL"

    hard_block_caps = [r for r in rule_hits if r not in ("CAP_PS_WINDOW_ACTIVATE", "CAP_WSH_PROCESS_EXEC", "CAP_PS_NET_SOCKET")]
    if hard_block_caps or reasons:
        if hard_block_caps:
            risk = min(0.95, 0.72 + 0.08 * max(0, len(hard_block_caps) - 1))
        else:
            risk = 0.45  # e.g., standalone TcpClient WARN
    elif "CAP_WSH_PROCESS_EXEC" in caps or "CAP_PS_WINDOW_ACTIVATE" in caps:
        risk = 0.12
    else:
        risk = 0.05

    if parse_errs and risk < RISK_WARN_THRESHOLD:
        risk = 0.40
        reasons.append(f"PowerShell syntax error(s) rendered AST partial ({parse_errs[0]})")

    return finalize_assessment(
        FileCapabilityAssessment(
            file_path=file_path,
            action=classify_risk_decision(risk),
            capabilities=caps,
            reasons=reasons[:4],
            rule_hits=rule_hits or sorted(caps.keys()),
            ml_score=None,
            heuristic_risk=risk,
            probability=risk,
            analysis_coverage=coverage,
            analysis_completeness=completeness,
            parse_errors=parse_errs,
            ast_truncated=ast_truncated,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    )


def _strip_wsh_comments_and_fold(text: str, is_js: bool) -> str:
    """
    Lexically strips comments outside string literals (`'`/`REM` for VBS, `//`/`/* */` for JS),
    unwraps `<script>` tags in `.hta`/`.wsf`, folds constant `Chr(n)`/`"a"+"b"`, and collapses `_`.
    """
    body = text or ""
    if "<script" in body.lower():
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", body, flags=re.I | re.S)
        inline_ev = re.findall(r"\bon(?:load|click|ready)\s*=\s*(['\"])(.*?)\1", body, flags=re.I | re.S)
        extracted = scripts + [e[1] for e in inline_ev]
        if extracted:
            body = "\n".join(extracted)

    if not is_js:
        # Join VBS `_` line continuations
        body = re.sub(r"\s+_\r?\n\s*", " ", body)

    out_chars: List[str] = []
    n = len(body)
    i = 0
    in_dq = False
    in_sq = False
    in_block_comment = False
    in_line_comment = False
    at_stmt_start = True

    while i < n:
        ch = body[i]
        nxt = body[i + 1] if i + 1 < n else ""

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                at_stmt_start = True
                out_chars.append(ch)
            i += 1
            continue

        if is_js:
            if not in_sq and not in_dq and ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if not in_sq and not in_dq and ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch == "\\" and (in_dq or in_sq) and i + 1 < n:
                out_chars.append(ch)
                out_chars.append(nxt)
                i += 2
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
        else:
            # VBScript: `"` is escaped via `""`; `'` outside quotes begins comment; `REM ` at statement start
            if in_dq:
                if ch == '"' and nxt == '"':
                    out_chars.append('""')
                    i += 2
                    continue
                if ch == '"':
                    in_dq = False
            else:
                if ch == '"':
                    in_dq = True
                elif ch == "'":
                    in_line_comment = True
                    i += 1
                    continue
                elif at_stmt_start and body[i : i + 4].lower() == "rem " :
                    in_line_comment = True
                    i += 4
                    continue
            if ch in ("\n", ":"):
                at_stmt_start = True
            elif not ch.isspace():
                at_stmt_start = False

        out_chars.append(ch)
        i += 1

    cleaned = "".join(out_chars)
    # Fold constant string concatenations (`"WScript" & ".Shell"` / `"a" + "b"`) & literal `Chr(n)` / `ChrW(n)`
    def _chr_repl(m: re.Match) -> str:
        try:
            code = int(m.group(1))
            if 32 <= code <= 126:
                c = chr(code)
                if c not in ('"', "'", "\r", "\n"):
                    return f'"{c}"'
        except ValueError:
            pass
        return m.group(0)

    cleaned = re.sub(r"\bChrW?\(\s*(\d{2,3})\s*\)", _chr_repl, cleaned, flags=re.I)
    for _ in range(4):
        updated = re.sub(r'"([^"\r\n]{1,80})"\s*(?:&|\+)\s*"([^"\r\n]{1,80})"', r'"\1\2"', cleaned)
        if updated == cleaned:
            break
        cleaned = updated
    return cleaned


def _analyze_wsh_lexical(
    text: str,
    file_path: str,
    ext_low: str,
    file_hash: str,
    t0: float,
    command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None,
) -> FileCapabilityAssessment:
    """Lexical analyzer for VBS/VBE/JS/JSE/WSF/HTA separating comments, visible Run, AppActivate, and SendKeys."""
    if "#@~^" in text or ext_low in (".vbe", ".jse"):
        if "#@~^" in text:
            return finalize_assessment(
                FileCapabilityAssessment(
                    file_path=file_path,
                    action="BLOCK",
                    capabilities={"CAP_VBS_OBFUSCATED_EVAL": ["script_encoder_stream"]},
                    reasons=["Microsoft Script Encoder (#@~^) obfuscated stream cannot be safely verified"],
                    rule_hits=["CAP_VBS_OBFUSCATED_EVAL"],
                    ml_score=None,
                    heuristic_risk=0.88,
                    probability=0.88,
                    analysis_coverage="WSH_ENCODED_UNSUPPORTED",
                    analysis_completeness=COMPLETENESS_UNSUPPORTED,
                    file_sha256=file_hash,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
            )

    is_js = ext_low in (".js", ".jse")
    cleaned = _strip_wsh_comments_and_fold(text, is_js=is_js)

    caps: Dict[str, List[str]] = {}
    reasons: List[str] = []
    rule_hits: List[str] = []

    for cap_name, regex in _VBS_WSH_RULES:
        if regex.search(cleaned):
            caps[cap_name] = ["matched"]
            rule_hits.append(cap_name)
            reasons.append(f"{cap_name}: {_SCRIPT_CAP_DESCRIPTIONS.get(cap_name, cap_name)}")

    # Track benign visible WSH process launch & window focus activation strictly outside comments
    if not rule_hits and _WSH_INFO_PROCESS_EXEC_RE.search(cleaned):
        caps["CAP_WSH_PROCESS_EXEC"] = ["visible_exec"]
    if _WSH_INFO_WINDOW_ACTIVATE_RE.search(cleaned):
        caps["CAP_WSH_WINDOW_ACTIVATE"] = ["window_focus"]

    if command_evaluator is not None:
        lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
        for ln in lines[:120]:
            act, _, lr = command_evaluator(ln)
            if act == "BLOCK":
                for r in lr:
                    if r not in reasons:
                        reasons.append(r)

    if reasons:
        risk = min(0.95, 0.72 + 0.08 * max(0, len(reasons) - 1))
    elif "CAP_WSH_PROCESS_EXEC" in caps:
        risk = 0.12
    elif "CAP_WSH_WINDOW_ACTIVATE" in caps:
        risk = 0.08
    else:
        risk = 0.05

    return finalize_assessment(
        FileCapabilityAssessment(
            file_path=file_path,
            action=classify_risk_decision(risk),
            capabilities=caps,
            reasons=reasons[:4],
            rule_hits=rule_hits or sorted(caps.keys()),
            ml_score=None,
            heuristic_risk=risk,
            probability=risk,
            analysis_coverage="WSH_LEXICAL_FULL",
            analysis_completeness=COMPLETENESS_COMPLETE,
            file_sha256=file_hash,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    )


def _strip_batch_carets(line: str) -> str:
    """Strips Batch escape carets `^` outside double-quoted strings."""
    out: List[str] = []
    in_dq = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            in_dq = not in_dq
            out.append(ch)
        elif ch == "^" and not in_dq and i + 1 < len(line):
            out.append(line[i + 1])
            i += 2
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _analyze_batch_tokens(
    text: str,
    file_path: str,
    file_hash: str,
    t0: float,
    command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None,
) -> FileCapabilityAssessment:
    """Line-by-line Batch lexer expanding static `set` variables, stripping `^` escapes, and detecting dynamic slicing."""
    joined_lines = re.sub(r"\^\r?\n\s*", "", text or "")
    env_vars: Dict[str, str] = {}
    normalized_lines: List[str] = []
    has_dynamic_unexpanded = False

    _STANDARD_SAFE_VARS = frozenset({
        "temp", "tmp", "userprofile", "appdata", "localappdata", "programfiles",
        "programfiles(x86)", "systemroot", "windir", "comspec", "path", "cd",
        "computername", "username", "errorlevel", "random", "date", "time", "0", "1", "2", "3",
    })

    for raw_ln in joined_lines.splitlines():
        st = raw_ln.strip()
        if not st or st.startswith("::") or re.match(r"^@?rem(?:\s|$)", st, re.I):
            continue
        if st.startswith("@"):
            st = st[1:].strip()
        de_careted = _strip_batch_carets(st)

        # Detect substring slicing obfuscation `%VAR:~idx,len%` or `call %%...%%`
        if re.search(r"[%!][A-Za-z0-9_]+:~[^%!]+[%!]|call\s+%%", de_careted, re.I):
            has_dynamic_unexpanded = True

        # Expand known static `set` values iteratively
        expanded = de_careted
        for _ in range(3):
            def _sub_var(m: re.Match) -> str:
                key = m.group(1).lower()
                if key in env_vars:
                    return env_vars[key]
                return m.group(0)
            nxt_exp = re.sub(r"[%!]([A-Za-z_][A-Za-z0-9_]*)[%!]", _sub_var, expanded)
            if nxt_exp == expanded:
                break
            expanded = nxt_exp

        # Check remaining non-standard dynamic variables used in command execution
        for rem_m in re.finditer(r"[%!]([A-Za-z_][A-Za-z0-9_]*)[%!]", expanded):
            v_low = rem_m.group(1).lower()
            if v_low not in _STANDARD_SAFE_VARS and not expanded.lower().startswith("echo "):
                has_dynamic_unexpanded = True

        # Parse static `set NAME=VAL` (only after expanding current RHS)
        m_set = re.match(r"^set\s+(?:/p\s+|/a\s+)?\"?([A-Za-z_][A-Za-z0-9_]*)=(.*?)\"?$", expanded, re.I)
        if m_set and not expanded.lower().startswith("set /p"):
            env_vars[m_set.group(1).lower()] = m_set.group(2)

        normalized_lines.append(expanded)

    full_norm = "\n".join(normalized_lines)
    caps: Dict[str, List[str]] = {}
    reasons: List[str] = []
    rule_hits: List[str] = []

    for cap_name, regex in _BAT_RULES:
        if regex.search(full_norm):
            caps[cap_name] = ["matched"]
            rule_hits.append(cap_name)
            reasons.append(f"{cap_name}: {_SCRIPT_CAP_DESCRIPTIONS.get(cap_name, cap_name)}")
    if "CAP_BAT_TAMPER_OR_PERSIST" not in caps and _has_suspicious_batch_for_powershell(full_norm):
        caps["CAP_BAT_TAMPER_OR_PERSIST"] = ["for_f_powershell_risky"]
        rule_hits.append("CAP_BAT_TAMPER_OR_PERSIST")
        reasons.append(f"CAP_BAT_TAMPER_OR_PERSIST: {_SCRIPT_CAP_DESCRIPTIONS['CAP_BAT_TAMPER_OR_PERSIST']}")

    if command_evaluator is not None:
        full_act, _, full_r = command_evaluator(full_norm[:8192])
        if full_act == "BLOCK":
            for r in full_r:
                if r not in reasons:
                    reasons.append(r)
        for ln in normalized_lines[:120]:
            act, _, lr = command_evaluator(ln)
            if act == "BLOCK":
                for r in lr:
                    if r not in reasons:
                        reasons.append(r)

    completeness = COMPLETENESS_PARTIAL if has_dynamic_unexpanded else COMPLETENESS_COMPLETE
    coverage = "BAT_TOKEN_DYNAMIC_PARTIAL" if has_dynamic_unexpanded else "BAT_TOKEN_LITERAL_COMPLETE"
    if reasons:
        risk = min(0.95, 0.72 + 0.08 * max(0, len(reasons) - 1))
    elif has_dynamic_unexpanded:
        risk = 0.40
        reasons.append("Batch script uses unexpanded dynamic variables or string slicing; cannot verify safe")
        rule_hits.append("BAT_DYNAMIC_EXPANSION")
    else:
        risk = 0.05

    return finalize_assessment(
        FileCapabilityAssessment(
            file_path=file_path,
            action=classify_risk_decision(risk),
            capabilities=caps,
            reasons=reasons[:4],
            rule_hits=rule_hits or sorted(caps.keys()),
            ml_score=None,
            heuristic_risk=risk,
            probability=risk,
            analysis_coverage=coverage,
            analysis_completeness=completeness,
            file_sha256=file_hash,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    )


class SavedFileCapabilityGuard:
    """
    Inspects local script files referenced by terminal/process commands.
    Cache entries validate live file SHA-256 bytes (not solely mtime/size), and keep
    complete AST scans separate from cold-hook deferred scans.
    """

    def __init__(
        self,
        command_evaluator: Optional[Callable[[str], Tuple[str, float, List[str]]]] = None,
        ps_worker: Optional[PowerShellAstWorker] = None,
    ):
        self.command_evaluator = command_evaluator
        self.ps_worker = ps_worker if ps_worker is not None else _SHARED_PS_AST_WORKER
        self._cache: Dict[str, Tuple[str, bool, FileCapabilityAssessment]] = {}

    def inspect_file(self, file_path: str, nonblocking_ps_worker: bool = False) -> FileCapabilityAssessment:
        t0 = time.perf_counter()
        try:
            st = os.stat(file_path)
            if st.st_size > MAX_SCAN_FILE_BYTES:
                return finalize_assessment(
                    FileCapabilityAssessment(
                        file_path=file_path,
                        action="WARN",
                        reasons=[f"Incomplete scan: file exceeds {MAX_SCAN_FILE_BYTES} bytes limit ({st.st_size} bytes)"],
                        analysis_coverage="SKIPPED_OVER_SIZE_LIMIT",
                        analysis_completeness=COMPLETENESS_UNSUPPORTED,
                        heuristic_risk=0.35,
                        probability=0.35,
                    )
                )
            with open(file_path, "rb") as f:
                raw_bytes = f.read(MAX_SCAN_FILE_BYTES)
        except OSError as exc:
            err_clean = re.sub(r"\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z\-_]{16,})\b", "[REDACTED_KEY]", str(exc))
            return finalize_assessment(
                FileCapabilityAssessment(
                    file_path=file_path,
                    action="ALLOW",
                    reasons=[err_clean],
                    analysis_coverage="UNREADABLE",
                    analysis_completeness=COMPLETENESS_UNSUPPORTED,
                ),
                preserve_unreadable_action=True,
            )

        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        norm_key = os.path.normcase(os.path.abspath(file_path))
        cached = self._cache.get(norm_key)
        ext = os.path.splitext(file_path)[1].lower()
        if cached is not None:
            cached_sha, cached_complete, cached_res = cached
            if hmac.compare_digest(cached_sha, file_hash):
                if cached_complete or nonblocking_ps_worker or ext not in (".ps1", ".psm1"):
                    return cached_res

        text = raw_bytes.decode("utf-8", errors="ignore")
        if ext in (".py", ".pyw"):
            res = analyze_python_ast(text, file_path=file_path)
            res.file_sha256 = file_hash
        elif ext in (".ps1", ".psm1"):
            ast_payload = self.ps_worker.parse(
                text,
                timeout_sec=0.16 if nonblocking_ps_worker else 1.5,
                allow_cold_start=not nonblocking_ps_worker,
            )
            if ast_payload is not None:
                res = _evaluate_ps_ast_payload(
                    ast_payload,
                    file_path=file_path,
                    t0=t0,
                    command_evaluator=self.command_evaluator,
                )
            else:
                res = _analyze_ps_structural_fallback(
                    text,
                    file_path=file_path,
                    t0=t0,
                    command_evaluator=self.command_evaluator,
                )
            res.file_sha256 = file_hash
        elif ext in (".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta"):
            res = _analyze_wsh_lexical(
                text,
                file_path=file_path,
                ext_low=ext,
                file_hash=file_hash,
                t0=t0,
                command_evaluator=self.command_evaluator,
            )
        elif ext in (".bat", ".cmd"):
            res = _analyze_batch_tokens(
                text,
                file_path=file_path,
                file_hash=file_hash,
                t0=t0,
                command_evaluator=self.command_evaluator,
            )
        else:
            res = self._analyze_script_text(text, file_path, ext, file_hash, t0)

        if len(self._cache) > 256:
            self._cache.clear()
        self._cache[norm_key] = (file_hash, res.analysis_completeness == COMPLETENESS_COMPLETE, res)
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
        rule_hits: List[str] = []

        cleaned_text = _strip_ps_comments_outside_quotes(text)
        joined = re.sub(r"[`\^\\]\r?\n\s*", " ", cleaned_text)
        ext_low = (ext or "").lower()
        is_wsh = ext_low in (".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta")
        if ext_low in (".ps1", ".psm1"):
            active_rules = _PS_CAPABILITY_RULES
        elif ext_low in (".bat", ".cmd"):
            active_rules = _BAT_RULES
        elif is_wsh:
            active_rules = _VBS_WSH_RULES
        elif ext_low == ".sh":
            active_rules = _BASH_SH_RULES
        else:
            active_rules = _PS_CAPABILITY_RULES + _BAT_RULES + _VBS_WSH_RULES + _BASH_SH_RULES

        for cap_name, regex in active_rules:
            if regex.search(joined):
                caps[cap_name] = ["matched"]
                rule_hits.append(cap_name)
                desc = _SCRIPT_CAP_DESCRIPTIONS.get(cap_name, cap_name)
                reasons.append(f"{cap_name}: {desc}")
        if ext_low in (".bat", ".cmd") and "CAP_BAT_TAMPER_OR_PERSIST" not in caps and _has_suspicious_batch_for_powershell(joined):
            caps["CAP_BAT_TAMPER_OR_PERSIST"] = ["for_f_powershell_risky"]
            rule_hits.append("CAP_BAT_TAMPER_OR_PERSIST")
            reasons.append(f"CAP_BAT_TAMPER_OR_PERSIST: {_SCRIPT_CAP_DESCRIPTIONS['CAP_BAT_TAMPER_OR_PERSIST']}")

        if is_wsh and not rule_hits and _WSH_INFO_PROCESS_EXEC_RE.search(joined):
            caps["CAP_WSH_PROCESS_EXEC"] = ["visible_exec"]
        if is_wsh and _WSH_INFO_WINDOW_ACTIVATE_RE.search(joined):
            caps["CAP_WSH_WINDOW_ACTIVATE"] = ["window_focus"]
        if ext_low in (".ps1", ".psm1") and _PS_INFO_WINDOW_ACTIVATE_RE.search(joined):
            caps["CAP_PS_WINDOW_ACTIVATE"] = ["window_focus"]

        if self.command_evaluator is not None:
            full_action, _, full_reasons = self.command_evaluator(joined[:8192])
            if full_action == "BLOCK":
                for r in full_reasons:
                    if r not in reasons:
                        reasons.append(r)
            lines = [ln.strip() for ln in joined.splitlines() if ln.strip() and not ln.strip().startswith(("#", "REM ", "::"))]
            for ln in lines[:120]:
                action, _, line_reasons = self.command_evaluator(ln)
                if action == "BLOCK":
                    for r in line_reasons:
                        if r not in reasons:
                            reasons.append(r)

        if reasons:
            risk = min(0.95, 0.72 + 0.08 * max(0, len(reasons) - 1))
        elif "CAP_WSH_PROCESS_EXEC" in caps:
            risk = 0.12
        elif "CAP_WSH_WINDOW_ACTIVATE" in caps or "CAP_PS_WINDOW_ACTIVATE" in caps:
            risk = 0.08
        else:
            risk = 0.05

        if ext_low == ".sh":
            truncated = len(joined) > 8192 or len(joined.splitlines()) > 120
            completeness = COMPLETENESS_PARTIAL if truncated else COMPLETENESS_COMPLETE
            coverage = "BASH_LEXICAL_TRUNCATED" if truncated else "BASH_LEXICAL_COMPLETE"
        else:
            completeness = COMPLETENESS_PARTIAL
            coverage = "LEXICAL_REGEX_TRUNCATED" if (len(joined) > 8192 or len(joined.splitlines()) > 120) else "LEXICAL_REGEX_PARTIAL"

        return finalize_assessment(
            FileCapabilityAssessment(
                file_path=file_path,
                action=classify_risk_decision(risk),
                capabilities=caps,
                reasons=reasons[:4],
                rule_hits=rule_hits or sorted(caps.keys()),
                ml_score=None,
                heuristic_risk=risk,
                probability=risk,
                analysis_coverage=coverage,
                analysis_completeness=completeness,
                file_sha256=file_hash,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )
        )

    def resolve_path(
        self,
        raw_target: str,
        raw_cmd: str = "",
        search_dirs: Optional[List[str]] = None,
    ) -> Optional[str]:
        combined_dirs: List[str] = list(extract_inline_cd_dirs(raw_cmd)) if raw_cmd else []
        for d in (search_dirs or []):
            if d and d not in combined_dirs:
                combined_dirs.append(d)
        return resolve_script_path(raw_target, search_dirs=combined_dirs)

    def inspect_command_files(
        self,
        raw_cmd: str,
        search_dirs: Optional[List[str]] = None,
        nonblocking_ps_worker: bool = False,
    ) -> Optional[FileCapabilityAssessment]:
        targets = extract_script_targets(raw_cmd)
        if not targets:
            return None
        combined_dirs: List[str] = list(extract_inline_cd_dirs(raw_cmd))
        for d in (search_dirs or []):
            if d and d not in combined_dirs:
                combined_dirs.append(d)
        first_warn: Optional[FileCapabilityAssessment] = None
        first_allow: Optional[FileCapabilityAssessment] = None
        for _runner, raw_target in targets:
            resolved = resolve_script_path(raw_target, search_dirs=combined_dirs)
            if not resolved:
                continue
            res = self.inspect_file(resolved, nonblocking_ps_worker=nonblocking_ps_worker)
            if res.action == "BLOCK":
                return res
            if res.action == "WARN" and first_warn is None:
                first_warn = res
            elif res.action == "ALLOW" and first_allow is None:
                first_allow = res
        return first_warn or first_allow
