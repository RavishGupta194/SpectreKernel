"""
SpectreKernel v2.0 - Pre-ENTER Terminal Command Guard & Classifier
===================================================================
Intercepts terminal and Windows Run (#32770) keystroke buffers in memory and
evaluates each typed command BEFORE the ENTER keystroke executes it.

Key design guarantees:
1. Privacy & zero global keylogging: only buffers keys when the active Win32
   foreground window is the Windows Run dialog or a known shell/terminal
   (cmd, powershell, pwsh, WindowsTerminal, wsl, conhost, etc.). Switching focus
   clears the rolling buffer immediately.
2. Pre-ENTER blocking (<1ms pure-Python stdlib): decodes PowerShell/CMD
   obfuscation & UTF-16LE/UTF-8 Base64 payloads, detects Win+R macro + robotic
   keystroke cadence (including alternating 10ms/31ms speed-evasion), and scores
   the command with the Payload Studio logistic classifier.
3. Zero heavy ML runtime deps: pure Python stdlib inference for standalone
   PyInstaller packaging.
"""

from __future__ import annotations

import base64
from collections import deque
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
import re
import sys
import time
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

try:
    from .file_capability_guard import (
        SavedFileCapabilityGuard,
        analyze_python_ast,
        extract_script_targets,
        get_foreground_cwds,
    )
except ImportError:
    from file_capability_guard import (
        SavedFileCapabilityGuard,
        analyze_python_ast,
        extract_script_targets,
        get_foreground_cwds,
    )

IS_WINDOWS = sys.platform.startswith("win")


def _resolve_default_model_path() -> str:
    local = os.path.abspath(os.path.join(os.path.dirname(__file__), "command_model.json"))
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = os.path.join(meipass, "command_model.json")
        if os.path.exists(bundled):
            return bundled
    return local


DEFAULT_MODEL_PATH = _resolve_default_model_path()

TERMINAL_PROCESS_NAMES = frozenset({
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "windowsterminal.exe",
    "wt.exe",
    "openconsole.exe",
    "conhost.exe",
    "wsl.exe",
    "ubuntu.exe",
    "bash.exe",
    "mintty.exe",
    "alacritty.exe",
    "wezterm-gui.exe",
    "hyper.exe",
})

TERMINAL_WINDOW_CLASSES = frozenset({
    "ConsoleWindowClass",
    "CASCADIA_HOSTING_WINDOW_CLASS",
    "mintty",
})

# Virtual Key Constants
VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_CAPITAL = 0x14
VK_ESCAPE = 0x1B
VK_SPACE = 0x20
VK_END = 0x23
VK_HOME = 0x24
VK_LEFT = 0x25
VK_UP = 0x26
VK_RIGHT = 0x27
VK_DOWN = 0x28
VK_INSERT = 0x2D
VK_DELETE = 0x2E
CF_UNICODETEXT = 13
VK_LWIN = 0x5B
VK_RWIN = 0x5C
VK_LSHIFT = 0xA0
VK_RSHIFT = 0xA1
VK_LCONTROL = 0xA2
VK_RCONTROL = 0xA3
VK_LMENU = 0xA4
VK_RMENU = 0xA5
VK_PACKET = 0xE7

_SHIFT_MAP_DIGITS = {
    ord("0"): ")", ord("1"): "!", ord("2"): "@", ord("3"): "#", ord("4"): "$",
    ord("5"): "%", ord("6"): "^", ord("7"): "&", ord("8"): "*", ord("9"): "(",
}

_OEM_UNSHIFTED = {
    0xBA: ";", 0xBB: "=", 0xBC: ",", 0xBD: "-", 0xBE: ".", 0xBF: "/", 0xC0: "`",
    0xDB: "[", 0xDC: "\\", 0xDD: "]", 0xDE: "'",
}

_OEM_SHIFTED = {
    0xBA: ":", 0xBB: "+", 0xBC: "<", 0xBD: "_", 0xBE: ">", 0xBF: "?", 0xC0: "~",
    0xDB: "{", 0xDC: "|", 0xDD: "}", 0xDE: '"',
}

# Pre-compiled normalization & detection patterns
_TOKEN_RE = re.compile(r"[a-z0-9_.\-/:$]+")
_ENC_FLAG_RE = re.compile(
    r"(?:^|\s)-(?:encodedcommand|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?)?)?)?)?)?)?|ec?)\s+['\"]?([A-Za-z0-9+/=]{12,})['\"]?",
    re.I,
)
_FROM_B64_RE = re.compile(
    r"frombase64string\s*\(\s*['\"]([A-Za-z0-9+/=]{12,})['\"]\s*\)",
    re.I,
)
_PS_CONCAT_RE = re.compile(r"(['\"])([A-Za-z0-9_\-:.\\/]{1,16})\1\s*\+\s*(['\"])([A-Za-z0-9_\-:.\\/]{1,16})\3")
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9\-|&<>])")

_STEALTH_PS_RE = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?\b.*?(?:-w(?:in(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?\s*(?:hidden|1\b)(?!.*?\$executioncontext\.sessionstate\.languagemode)|-nop(?:rofile)?.*?(?:\s-(?:encodedcommand|enc|ec|e)(?=\s|$)|\b(?:iex|frombase64string|downloadstring|irm|iwr)\b))",
    re.I,
)
_DL_SRC_RE = re.compile(
    r"\b(?:irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring|downloaddata|downloadfile|net\.webclient|xmlhttp|bitsadmin|certutil)\b|\b(?:curl|wget)\b",
    re.I,
)
_EXEC_SINK_RE = re.compile(
    r"(?:\|\s*(?:iex|invoke-expression|sh|bash|zsh|pwsh|powershell|python3?)\b|\biex\s*[\(\$\"']|\binvoke-expression\b|\[scriptblock\]::create\b|reflection\.assembly\]::load\b|\bstart-process\b|(?:-urlcache\b.*http|http.*-urlcache\b)|-decode\b.*\.(?:exe|dll|ps1|bat|vbs|hta)\b|https?://.*\.(?:ps1|bat|cmd|vbs|exe|sh)\b)",
    re.I,
)
_MSHTA_LOLBIN_RE = re.compile(
    r"\b(?:mshta(?:\.exe)?\s+(?:https?://|vbscript:|javascript:|\\\\[^\\\s]+\\)|regsvr32(?:\.exe)?\s+/s\s+/n\s+/u\s+/i:https?://|rundll32(?:\.exe)?\s+javascript:|forfiles\s+/p.*powershell|wmic(?:\.exe)?\s+process\s+call\s+create\b.*\b(?:powershell|pwsh|cmd|mshta|wscript|cscript)\b|python(?:3(?:\.\d+)?)?(?:\.exe)?\b.*?(?:urlopen|urllib\.request|requests\.get).*?(?:\bexec\s*\(|\beval\s*\()|msiexec(?:\.exe)?\b.*?(?:/[iq]|/[qn]+).*?https?://|\bhh(?:\.exe)?\s+https?://|\bodbcconf(?:\.exe)?\b.*?\bregsvr\b|\bcertreq(?:\.exe)?\b.*?-post\b.*?https?://|\bcurl(?:\.exe)?\b.*?(?:-o|--output)\s+\S+\.(?:exe|dll|bat|cmd|ps1|vbs|hta)\b.*?(?:&&|\|\||;))",
    re.I,
)
_PS_OBF_BYPASS_RE = re.compile(
    r"(?:\$env:comspec\s*\[|\$pshome\s*\[|(?:\[char\]\s*\d+\s*[\+,]){3,}|['\"]\{0\}\{1\}.*?['\"]\s*-f\s*|&\s*\([^)]*(?:\[char\]|-join\b|-f\s)|\bcmd(?:\.exe)?\b[^\n]*(?:/v:on\b.*![a-z_][a-z0-9_]*!|(?:%[a-z_][a-z0-9_]*:~[\d,-]+%){2,}|\bfor\s+/f\b.*\b(?:curl|iwr|powershell|mshta|certutil)\b))",
    re.I,
)
_DEFENDER_TAMPER_RE = re.compile(
    r"\b(?:set-mppreference|add-mppreference)\b.*\b(?:disablerealtimemonitoring|exclusionpath|exclusionextension|disablebehaviormonitoring|disableioavprotection)\b|\bnetsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off\b|\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
    re.I,
)
_CRED_EXFIL_RE = re.compile(
    r"(?:\bnetsh\s+wlan\s+show\s+profile.*key\s*=\s*clear\b|\b(?:sekurlsa|mimikatz|lsass\.dmp)\b|\breg\s+save\s+hklm\\(?:sam|system|security)\b|discord\.com/api/webhooks|api\.telegram\.org/bot.*send|transfer\.sh/|webhook\.site/)",
    re.I,
)
_REVSHELL_RE = re.compile(
    r"(?:/dev/tcp/\d|net\.sockets\.tcpclient|\bnc(?:at)?\b.*\s-e\s|\bmkfifo\b.*\bsh\b|\bbash\s+-i\s+>&)",
    re.I,
)
_PERSIST_RE = re.compile(
    r"(?:>>\s*(?:~/|\$HOME/)?\.(?:bashrc|zshrc|bash_aliases|profile)\b|>>\s*\.bashrc\b|\badd-content\b.*\$profile\b|>>\s*\$profile\b|\bschtasks\s+/create\b.*(?:powershell|cmd\.exe|mshta|http)|\breg\s+add\b.*\\currentversion\\run\b)",
    re.I,
)
_NET_DISRUPTION_RE = re.compile(
    r"(?:\bnetsh\s+interface\s+set\s+interface\b.*?\bdisable\b|\bdisable-netadapter\b|\bnmcli\s+radio\s+wifi\s+off\b|\brfkill\s+block\b)",
    re.I,
)
_INPUT_HIJACK_PRANK_RE = re.compile(
    r"(?:\[(?:system\.)?windows\.forms\.(?:cursor|sendkeys)\]|sendkeys\]?::send(?:wait)?\b|\b(?:setcursorpos|mouse_event|keybd_event|sendinput)\b|wscript\.shell.*?\.(?:sendkeys|run|exec|appactivate)\b)",
    re.I | re.S,
)
_WIN_EXPLOIT_PATH_RE = re.compile(r"(?:[a-z]:|\\)\\?\$mft(?:\\|$|\s)", re.I)
_MEDIA_LAUNCH_RE = re.compile(
    r"(?:microsoft\.windows\.camera:|ms-settings:(?:privacy-webcam|privacy-microphone|camera))",
    re.I,
)


def _try_decode_base64_blob(blob: str) -> Optional[str]:
    padded = blob.strip()
    mod = len(padded) % 4
    if mod:
        padded += "=" * (4 - mod)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None
    if len(raw) < 4:
        return None

    # PowerShell -EncodedCommand defaults to UTF-16LE (every 2nd byte often 0x00 for ASCII)
    candidates: List[str] = []
    if len(raw) % 2 == 0 and raw[1::2].count(0) >= max(2, len(raw) // 6):
        try:
            candidates.append(raw.decode("utf-16le", errors="ignore"))
        except Exception:
            pass
    try:
        candidates.append(raw.decode("utf-8", errors="ignore"))
    except Exception:
        pass

    for txt in candidates:
        cleaned = txt.replace("\x00", "").strip()
        if len(cleaned) < 4:
            continue
        printable = sum(1 for ch in cleaned if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if printable / max(1, len(cleaned)) >= 0.80:
            return cleaned
    return None


def normalize_and_decode_command(raw_cmd: str) -> Tuple[str, List[str]]:
    """
    Normalizes simple CMD/PowerShell obfuscation (carets, backticks, string concat)
    and extracts decoded Base64 payloads (UTF-16LE and UTF-8).
    """
    text = (raw_cmd or "").strip()
    if not text:
        return "", []

    deobf = text.replace("`", "")
    deobf = _CARET_ESCAPE_RE.sub(r"\1", deobf)
    deobf = re.sub(r"(?<=[A-Za-z0-9])''(?=[A-Za-z0-9])", "", deobf)
    deobf = re.sub(r'(?<=[A-Za-z0-9])""(?=[A-Za-z0-9])', "", deobf)
    for _ in range(24):
        nxt = _PS_CONCAT_RE.sub(r"\1\2\4\1", deobf)
        if nxt == deobf:
            break
        deobf = nxt

    decoded: List[str] = []
    seen_b64: Set[str] = set()
    for regex in (_ENC_FLAG_RE, _FROM_B64_RE):
        for source in (text, deobf):
            for m in regex.finditer(source):
                blob = m.group(1)
                if blob in seen_b64:
                    continue
                seen_b64.add(blob)
                inner = _try_decode_base64_blob(blob)
                if inner:
                    decoded.append(inner)

    combined = deobf.lower()
    if decoded:
        combined = combined + "\n" + "\n".join(d.lower() for d in decoded)
    return combined, decoded


def _extract_inline_python_code(raw_cmd: str) -> Optional[str]:
    text = raw_cmd or ""
    m = re.search(
        r"\b(?:pythonw?(?:3(?:\.\d+)?)?|pyw?)(?:\.exe)?(?:\s+-[^\s'\"]+)*\s+-c\s+(?P<q>['\"])(?P<code>.+?)(?P=q)",
        text,
        flags=re.I | re.S,
    )
    if m:
        return m.group("code")
    m_unq = re.search(
        r"\b(?:pythonw?(?:3(?:\.\d+)?)?|pyw?)(?:\.exe)?(?:\s+-[^\s'\"]+)*\s+-c\s+(?P<code>.+)$",
        text,
        flags=re.I | re.S,
    )
    if m_unq:
        return m_unq.group("code").strip()
    return None


def detect_critical_patterns(combined_text: str, raw_cmd: str, decoded: List[str]) -> List[str]:
    """Returns unambiguous high-risk BadUSB / terminal attack indicators."""
    reasons: List[str] = []
    target = combined_text
    if _STEALTH_PS_RE.search(target):
        reasons.append("Stealth hidden PowerShell / bypass launcher")
    if _DL_SRC_RE.search(target) and _EXEC_SINK_RE.search(target):
        reasons.append("Download-and-execute cradle (irm/iwr/curl/certutil + iex/shell)")
    if _MSHTA_LOLBIN_RE.search(target):
        reasons.append("Living-off-the-land script proxy (mshta/regsvr32/wmic/python-dl/curl-drop)")
    if _PS_OBF_BYPASS_RE.search(target):
        reasons.append("Obfuscated interpreter payload (Invoke-Obfuscation / DOSfuscation)")
    if _DEFENDER_TAMPER_RE.search(target):
        reasons.append("Security / Defender / Firewall / ShadowCopy tampering")
    if _CRED_EXFIL_RE.search(target):
        reasons.append("Credential / WiFi key dump or webhook exfiltration")
    if _REVSHELL_RE.search(target):
        reasons.append("Reverse shell / socket redirect one-liner")
    if _PERSIST_RE.search(target):
        reasons.append("Persistence / shell profile hijack (Scheduled Task / Run key / .bashrc/.zshrc/$PROFILE)")
    if _NET_DISRUPTION_RE.search(target):
        reasons.append("Unauthorized network / Wi-Fi adapter disruption")
    if _INPUT_HIJACK_PRANK_RE.search(target):
        reasons.append("Synthetic mouse/keyboard hijack or prank injection API")
    if _WIN_EXPLOIT_PATH_RE.search(target):
        reasons.append("Windows NTFS $MFT kernel crash exploit path")
    if _MEDIA_LAUNCH_RE.search(target):
        reasons.append("Unauthorized Windows Camera / Mic hardware URI invocation")
    if decoded and (_DL_SRC_RE.search(" ".join(decoded).lower()) or _EXEC_SINK_RE.search(" ".join(decoded).lower()) or _REVSHELL_RE.search(" ".join(decoded).lower())):
        if "Base64-encoded malicious payload" not in reasons:
            reasons.append("Base64-encoded malicious payload")
    return reasons


def extract_features(
    combined_text: str,
    decoded_count: int = 0,
    win_r_recent: bool = False,
    robotic_timing: bool = False,
) -> Dict[str, float]:
    """
    Extracts normalized word unigrams, word bigrams, bounded char 3/4-grams,
    and structural BadUSB features shared between trainer and runtime guard.
    """
    feats: Dict[str, float] = {}
    if not combined_text:
        return feats

    tok_src = combined_text if len(combined_text) <= 3000 else (combined_text[:1500] + " " + combined_text[-1500:])
    words = _TOKEN_RE.findall(tok_src)[:140]
    for i, tok in enumerate(words):
        feats[f"w:{tok}"] = 1.0
        if i + 1 < len(words):
            feats[f"w2:{tok} {words[i + 1]}"] = 1.0

    c_src = combined_text if len(combined_text) <= 800 else (combined_text[:400] + " " + combined_text[-400:])
    compact = re.sub(r"\s+", " ", c_src).strip()
    if len(compact) >= 3:
        for i in range(len(compact) - 2):
            feats[f"c3:{compact[i:i + 3]}"] = 1.0
    if len(compact) >= 4:
        for i in range(len(compact) - 3):
            feats[f"c4:{compact[i:i + 4]}"] = 1.0

    # Structural indicators
    if _STEALTH_PS_RE.search(combined_text):
        feats["s:stealth_ps"] = 1.0
    if _DL_SRC_RE.search(combined_text):
        feats["s:dl_src"] = 1.0
    if _EXEC_SINK_RE.search(combined_text):
        feats["s:exec_sink"] = 1.0
    if _DL_SRC_RE.search(combined_text) and _EXEC_SINK_RE.search(combined_text):
        feats["s:dl_exec"] = 1.0
    if _ENC_FLAG_RE.search(combined_text) or _FROM_B64_RE.search(combined_text):
        feats["s:has_b64"] = 1.0
    if decoded_count > 0:
        feats["s:decoded_b64"] = 1.0
    if _DEFENDER_TAMPER_RE.search(combined_text):
        feats["s:defender_tamper"] = 1.0
    if _CRED_EXFIL_RE.search(combined_text):
        feats["s:cred_exfil"] = 1.0
    if _REVSHELL_RE.search(combined_text):
        feats["s:revshell"] = 1.0
    if _PERSIST_RE.search(combined_text):
        feats["s:persist"] = 1.0
    if win_r_recent:
        feats["s:win_r_macro"] = 1.0
    if robotic_timing:
        feats["s:robotic_timing"] = 1.0
    if len(combined_text) >= 110 and (";" in combined_text or "|" in combined_text):
        feats["s:long_chained_cmd"] = 1.0

    return feats


def normalize_feature_vector(feats: Dict[str, float]) -> Dict[str, float]:
    """L2-normalizes lexical n-grams while keeping structural signals unscaled."""
    lex_sq = sum(v * v for k, v in feats.items() if not k.startswith("s:"))
    norm = math.sqrt(lex_sq) or 1.0
    return {k: (v if k.startswith("s:") else (v / norm)) for k, v in feats.items()}


class CommandClassifier:
    """Zero-dependency sparse logistic classifier loaded from JSON weights."""

    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path or DEFAULT_MODEL_PATH
        self.bias: float = -2.0
        self.threshold: float = 0.82
        self.weights: Dict[str, float] = {}
        self.metadata: Dict[str, object] = {}
        self.loaded: bool = False
        self.load()

    def load(self) -> bool:
        if not self.model_path or not os.path.exists(self.model_path):
            self.loaded = False
            return False
        try:
            with open(self.model_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.bias = float(data.get("bias", -2.0))
            self.threshold = float(data.get("threshold", 0.82))
            self.weights = {str(k): float(v) for k, v in (data.get("weights") or {}).items()}
            self.metadata = dict(data.get("metadata") or {})
            self.loaded = len(self.weights) > 0
            return self.loaded
        except (OSError, json.JSONDecodeError, ValueError):
            self.loaded = False
            return False

    def predict_proba(self, features: Dict[str, float]) -> float:
        if not self.loaded or not features:
            return 0.0
        scaled = normalize_feature_vector(features)
        score = self.bias
        weights = self.weights
        for feat, val in scaled.items():
            w = weights.get(feat)
            if w:
                score += w * val
        if score >= 30.0:
            return 1.0
        if score <= -30.0:
            return 0.0
        return 1.0 / (1.0 + math.exp(-score))


@dataclass
class CommandVerdict:
    action: str  # "ALLOW" | "BLOCK"
    probability: float
    raw_command: str
    decoded_payloads: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    win_r_macro: bool = False
    robotic_timing: bool = False
    target_window: str = ""
    latency_ms: float = 0.0
    target_file: str = ""


def _vk_to_char(vk: int, shift_down: bool, caps_on: bool) -> Optional[str]:
    if vk == VK_SPACE:
        return " "
    if 0x41 <= vk <= 0x5A:  # A-Z
        upper = shift_down ^ caps_on
        ch = chr(vk)
        return ch if upper else ch.lower()
    if 0x30 <= vk <= 0x39:  # 0-9
        return _SHIFT_MAP_DIGITS[vk] if shift_down else chr(vk)
    if 0x60 <= vk <= 0x69:  # Numpad 0-9
        return chr(ord("0") + (vk - 0x60))
    if vk in _OEM_UNSHIFTED:
        return _OEM_SHIFTED[vk] if shift_down else _OEM_UNSHIFTED[vk]
    numpad_ops = {0x6A: "*", 0x6B: "+", 0x6D: "-", 0x6E: ".", 0x6F: "/"}
    return numpad_ops.get(vk)


def is_robotic_cadence(inter_key_dts: List[float]) -> bool:
    """
    Detects automated USB keystroke injection even under evasion strategies like
    DELAY 35 or alternating 10ms/31ms delays that defeat fixed <30ms burst counters.
    """
    if len(inter_key_dts) < 8:
        return False
    sorted_dts = sorted(inter_key_dts)
    median = sorted_dts[len(sorted_dts) // 2]
    fast_ratio = sum(1 for dt in inter_key_dts if dt < 0.036) / len(inter_key_dts)
    if median <= 0.038 or fast_ratio >= 0.45:
        return True
    if len(inter_key_dts) >= 12:
        mean = sum(inter_key_dts) / len(inter_key_dts)
        if mean < 0.085:
            variance = sum((d - mean) ** 2 for d in inter_key_dts) / len(inter_key_dts)
            # Machine-paced scripts often use identical fixed DELAY between keys
            if math.sqrt(variance) < 0.008:
                return True
    return False


if IS_WINDOWS:
    _u32 = ctypes.WinDLL("user32", use_last_error=True)
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    _u32.GetForegroundWindow.argtypes = []
    _u32.GetForegroundWindow.restype = wintypes.HWND
    _u32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _u32.GetClassNameW.restype = ctypes.c_int
    _u32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _u32.GetWindowTextW.restype = ctypes.c_int
    _u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _u32.GetWindowThreadProcessId.restype = wintypes.DWORD
    _u32.GetKeyState.argtypes = [ctypes.c_int]
    _u32.GetKeyState.restype = ctypes.c_short
    _u32.OpenClipboard.argtypes = [wintypes.HWND]
    _u32.OpenClipboard.restype = wintypes.BOOL
    _u32.CloseClipboard.argtypes = []
    _u32.CloseClipboard.restype = wintypes.BOOL
    _u32.GetClipboardData.argtypes = [wintypes.UINT]
    _u32.GetClipboardData.restype = wintypes.HANDLE
    _k32.GlobalLock.argtypes = [wintypes.HANDLE]
    _k32.GlobalLock.restype = ctypes.c_void_p
    _k32.GlobalUnlock.argtypes = [wintypes.HANDLE]
    _k32.GlobalUnlock.restype = wintypes.BOOL
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL


class ForegroundContextTracker:
    """Fast HWND-cached terminal/Run-dialog detector safe for WH_KEYBOARD_LL (<0.05ms cache hit)."""

    def __init__(self, cache_ttl: float = 0.4):
        self.cache_ttl = cache_ttl
        self._cache: Dict[int, Tuple[bool, str, float]] = {}

    def get_active_terminal(self, now: Optional[float] = None) -> Tuple[int, bool, str]:
        if not IS_WINDOWS:
            return 0, False, ""
        ts = now if now is not None else time.monotonic()
        hwnd = int(_u32.GetForegroundWindow() or 0)
        if not hwnd:
            return 0, False, ""

        cached = self._cache.get(hwnd)
        if cached and (ts - cached[2]) <= self.cache_ttl:
            return hwnd, cached[0], cached[1]

        cls_buf = ctypes.create_unicode_buffer(128)
        _u32.GetClassNameW(hwnd, cls_buf, 128)
        cls_name = cls_buf.value

        if cls_name == "#32770":
            title_buf = ctypes.create_unicode_buffer(128)
            _u32.GetWindowTextW(hwnd, title_buf, 128)
            title = title_buf.value.strip()
            is_run = title.lower() == "run" or title.lower().endswith(" run")
            res = (is_run, "Windows Run (#32770)" if is_run else "")
        elif cls_name in TERMINAL_WINDOW_CLASSES:
            res = (True, cls_name)
        else:
            pid = wintypes.DWORD(0)
            _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            proc_name = ""
            if pid.value:
                hproc = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
                if hproc:
                    try:
                        pbuf = ctypes.create_unicode_buffer(512)
                        plen = wintypes.DWORD(512)
                        if _k32.QueryFullProcessImageNameW(hproc, 0, pbuf, ctypes.byref(plen)):
                            proc_name = os.path.basename(pbuf.value).lower()
                    finally:
                        _k32.CloseHandle(hproc)
            is_term = proc_name in TERMINAL_PROCESS_NAMES
            res = (is_term, proc_name if is_term else "")

        if len(self._cache) > 64:
            self._cache.clear()
        self._cache[hwnd] = (res[0], res[1], ts)
        return hwnd, res[0], res[1]


class PreEnterCommandGuard:
    """
    Rolling terminal command buffer + Pre-ENTER classifier engine.
    Tracks only active terminal / Run contexts and clears buffer on focus loss.
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        context_tracker: Optional[ForegroundContextTracker] = None,
        on_blocked_command: Optional[Callable[[CommandVerdict], None]] = None,
        enable_file_guard: bool = True,
    ):
        self.classifier = CommandClassifier(model_path)
        self.context_tracker = context_tracker or ForegroundContextTracker()
        self.on_blocked_command = on_blocked_command
        self.file_guard: Optional[SavedFileCapabilityGuard] = (
            SavedFileCapabilityGuard(command_evaluator=self._evaluate_inline_line)
            if enable_file_guard
            else None
        )

        self._buffer: List[str] = []
        self._cursor: int = 0
        self._dts: Deque[float] = deque(maxlen=64)
        self._last_hwnd: int = 0
        self._last_key_ts: float = 0.0
        self._last_win_r_ts: float = 0.0
        self._allow_once_hashes: Set[str] = set()
        self._cwd_hints: Dict[int, str] = {}
        self._pending_blocked_cmd: Dict[int, str] = {}
        self._history_by_hwnd: Dict[int, List[str]] = {}
        self._hist_pos_by_hwnd: Dict[int, int] = {}

    def _push_history(self, hwnd: int, cmd: str) -> None:
        hist = self._history_by_hwnd.setdefault(hwnd, [])
        if not hist or hist[-1] != cmd:
            hist.append(cmd)
            if len(hist) > 30:
                del hist[0]
        self._hist_pos_by_hwnd[hwnd] = len(hist)

    def _evaluate_inline_line(self, line: str) -> Tuple[str, float, List[str]]:
        v = self.evaluate_command(line, check_files=False, allow_ml_only=False)
        return v.action, v.probability, v.reasons

    def _track_cd_command(self, hwnd: int, cmd: str) -> None:
        m = re.match(
            r"^\s*(?:cd|chdir|set-location|sl|pushd)\s+(?:/d\s+)?(.+?)\s*$",
            cmd,
            flags=re.IGNORECASE,
        )
        if not m:
            return
        raw_dir = m.group(1).strip().strip('"').strip("'")
        if not raw_dir or raw_dir in ("-", ".."):
            if raw_dir == ".." and hwnd in self._cwd_hints:
                parent = os.path.dirname(self._cwd_hints[hwnd])
                if os.path.isdir(parent):
                    self._cwd_hints[hwnd] = parent
            return
        expanded = os.path.expandvars(raw_dir)
        if not os.path.isabs(expanded):
            base = self._cwd_hints.get(hwnd)
            if not base:
                live = get_foreground_cwds(hwnd)
                base = live[0] if live else os.getcwd()
            expanded = os.path.abspath(os.path.join(base, expanded))
        if os.path.isdir(expanded):
            if len(self._cwd_hints) > 32:
                self._cwd_hints.clear()
            self._cwd_hints[hwnd] = expanded

    def _resolve_search_dirs(self, hwnd: int, cwd_candidates: Optional[List[str]]) -> List[str]:
        dirs: List[str] = []
        if cwd_candidates:
            dirs.extend(cwd_candidates)
        hint = self._cwd_hints.get(hwnd)
        if hint and hint not in dirs:
            dirs.append(hint)
        if cwd_candidates is None and hwnd:
            for d in get_foreground_cwds(hwnd):
                if d and d not in dirs:
                    dirs.append(d)
        return dirs

    @staticmethod
    def _cmd_hash(cmd: str) -> str:
        norm = re.sub(r"\s+", " ", (cmd or "").strip().lower())
        return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()

    def allow_once(self, cmd: str) -> None:
        h = self._cmd_hash(cmd)
        self._allow_once_hashes.add(h)

    def clear_buffer(self) -> None:
        self._buffer.clear()
        self._cursor = 0
        self._dts.clear()

    def _is_caps_locked(self) -> bool:
        if not IS_WINDOWS:
            return False
        return bool(_u32.GetKeyState(VK_CAPITAL) & 0x0001)

    @staticmethod
    def _read_clipboard_text(max_chars: int = 16384) -> str:
        if not IS_WINDOWS:
            return ""
        if not _u32.OpenClipboard(None):
            return ""
        try:
            handle = _u32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = _k32.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                txt = ctypes.wstring_at(ptr) or ""
                return txt[:max_chars]
            finally:
                _k32.GlobalUnlock(handle)
        except Exception:
            return ""
        finally:
            _u32.CloseClipboard()

    def evaluate_command(
        self,
        raw_cmd: str,
        win_r_macro: bool = False,
        robotic_timing: bool = False,
        target_window: str = "",
        cwd_candidates: Optional[List[str]] = None,
        check_files: bool = True,
        hwnd: int = 0,
        allow_ml_only: bool = True,
    ) -> CommandVerdict:
        t0 = time.perf_counter()
        cmd = (raw_cmd or "").strip()
        if not cmd:
            return CommandVerdict("ALLOW", 0.0, raw_cmd, latency_ms=0.0)

        h = self._cmd_hash(cmd)
        if h in self._allow_once_hashes:
            self._allow_once_hashes.discard(h)
            return CommandVerdict(
                action="ALLOW",
                probability=0.0,
                raw_command=cmd,
                reasons=["Explicit user Allow-Once override"],
                target_window=target_window,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        combined, decoded = normalize_and_decode_command(cmd)
        critical_reasons = detect_critical_patterns(combined, cmd, decoded)
        feats = extract_features(
            combined,
            decoded_count=len(decoded),
            win_r_recent=False,
            robotic_timing=False,
        )
        prob = self.classifier.predict_proba(feats)

        action = "ALLOW"
        reasons = list(critical_reasons)
        ml_thresh = self.classifier.threshold

        if critical_reasons:
            action = "BLOCK"
        elif allow_ml_only and prob >= ml_thresh:
            action = "BLOCK"
            reasons.append(f"Payload Studio classifier match ({prob * 100:.0f}% confidence)")
        elif allow_ml_only and (win_r_macro or robotic_timing) and prob >= 0.62 and len(cmd) >= 18:
            action = "BLOCK"
            reasons.append(
                f"Suspicious command ({prob * 100:.0f}%) with {'Win+R macro' if win_r_macro else 'automated cadence'}"
            )

        if win_r_macro and action == "BLOCK":
            reasons.append("Preceded by Win+R launcher shortcut")
        if robotic_timing and action == "BLOCK":
            reasons.append("Automated keystroke pacing detected")

        target_file = ""
        if action == "ALLOW" and check_files and self.file_guard is not None:
            inline_py = _extract_inline_python_code(cmd)
            if inline_py:
                inline_res = analyze_python_ast(inline_py, file_path="<python -c>")
                if inline_res.action == "BLOCK":
                    action = "BLOCK"
                    prob = max(prob, inline_res.probability)
                    reasons = list(inline_res.reasons)
            if action == "ALLOW" and extract_script_targets(cmd):
                search_dirs = self._resolve_search_dirs(hwnd, cwd_candidates)
                file_verdict = self.file_guard.inspect_command_files(cmd, search_dirs=search_dirs)
                if file_verdict is not None and file_verdict.action == "BLOCK":
                    action = "BLOCK"
                    target_file = file_verdict.file_path
                    prob = max(prob, file_verdict.probability)
                    reasons = list(file_verdict.reasons)

        return CommandVerdict(
            action=action,
            probability=prob,
            raw_command=cmd,
            decoded_payloads=decoded,
            reasons=reasons,
            win_r_macro=win_r_macro,
            robotic_timing=robotic_timing,
            target_window=target_window,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            target_file=target_file,
        )

    def handle_key_down(
        self,
        vk: int,
        pressed_vks: Set[int],
        now: Optional[float] = None,
        is_autorepeat: bool = False,
        context_override: Optional[Tuple[int, bool, str]] = None,
        caps_override: Optional[bool] = None,
        scan_code: int = 0,
        cwd_candidates: Optional[List[str]] = None,
        paste_override: Optional[str] = None,
    ) -> Optional[CommandVerdict]:
        """
        Processes a single WM_KEYDOWN event. Returns a blocking CommandVerdict ONLY
        when ENTER is pressed on a flagged command inside a terminal / Run window.
        """
        ts = now if now is not None else time.monotonic()

        win_down = (VK_LWIN in pressed_vks) or (VK_RWIN in pressed_vks)
        ctrl_down = (VK_CONTROL in pressed_vks) or (VK_LCONTROL in pressed_vks) or (VK_RCONTROL in pressed_vks)
        alt_down = (VK_MENU in pressed_vks) or (VK_LMENU in pressed_vks) or (VK_RMENU in pressed_vks)
        shift_down = (VK_SHIFT in pressed_vks) or (VK_LSHIFT in pressed_vks) or (VK_RSHIFT in pressed_vks)

        if win_down and vk in (ord("R"), ord("X")):
            self._last_win_r_ts = ts
            self.clear_buffer()
            return None

        hwnd, is_term, win_label = (
            context_override if context_override is not None else self.context_tracker.get_active_terminal(ts)
        )
        if not is_term:
            if self._buffer:
                self.clear_buffer()
            self._last_hwnd = hwnd
            self._last_key_ts = 0.0
            return None

        if hwnd != self._last_hwnd:
            self.clear_buffer()
            self._last_hwnd = hwnd
            self._last_key_ts = 0.0

        # Allow multi-minute DuckyScript DELAY pauses inside the same focused window
        if self._last_key_ts and (ts - self._last_key_ts) > 180.0:
            self.clear_buffer()

        if ctrl_down and vk == ord("C"):
            self.clear_buffer()
            self._pending_blocked_cmd.pop(hwnd, None)
            self._last_key_ts = 0.0
            return None

        if vk == VK_ESCAPE:
            self.clear_buffer()
            self._pending_blocked_cmd.pop(hwnd, None)
            self._last_key_ts = 0.0
            return None

        # Intercept terminal Ctrl+V / Shift+Insert clipboard pastes so pasted commands or
        # multi-line payloads ending in newline are evaluated BEFORE execution.
        if (ctrl_down and vk == ord("V")) or (shift_down and vk == VK_INSERT):
            pasted = paste_override if paste_override is not None else self._read_clipboard_text()
            if pasted:
                if "\n" in pasted or "\r" in pasted:
                    win_r_recent = (ts - self._last_win_r_ts) <= 15.0
                    prefix = "".join(self._buffer[:self._cursor])
                    lines = [ln.strip() for ln in re.split(r"\r?\n", pasted) if ln.strip()]
                    if lines:
                        first_full = (prefix + lines[0]).strip()
                        check_candidates = [first_full] + lines[1:]
                        for candidate in check_candidates:
                            verdict = self.evaluate_command(
                                candidate,
                                win_r_macro=win_r_recent,
                                robotic_timing=True,
                                target_window=win_label,
                                cwd_candidates=cwd_candidates,
                                hwnd=hwnd,
                            )
                            if verdict.action == "BLOCK":
                                self.clear_buffer()
                                if self.on_blocked_command:
                                    self.on_blocked_command(verdict)
                                return verdict
                        # Tail line stays buffered if user continues editing
                        if not pasted.endswith(("\n", "\r")):
                            tail = lines[-1]
                            self._buffer = list(tail[:16384])
                            self._cursor = len(self._buffer)
                        else:
                            self.clear_buffer()
                else:
                    for ch in pasted:
                        if len(self._buffer) >= 16384:
                            break
                        if ch >= " ":
                            self._buffer.insert(self._cursor, ch)
                            self._cursor += 1
            return None

        if not is_autorepeat and self._last_key_ts > 0.0:
            self._dts.append(max(0.0, ts - self._last_key_ts))
        if not is_autorepeat:
            self._last_key_ts = ts

        if vk == VK_RETURN:
            cmd = "".join(self._buffer).strip()
            if not cmd:
                # If previous ENTER on this terminal line was blocked (swallowed), the command
                # text remains in the OS prompt until cleared or edited: keep re-evaluating it.
                cmd = self._pending_blocked_cmd.get(hwnd, "").strip()
            win_r_recent = (ts - self._last_win_r_ts) <= 15.0
            robotic = is_robotic_cadence(list(self._dts))
            self.clear_buffer()
            if not cmd:
                return None
            self._push_history(hwnd, cmd)
            verdict = self.evaluate_command(
                cmd,
                win_r_macro=win_r_recent,
                robotic_timing=robotic,
                target_window=win_label,
                cwd_candidates=cwd_candidates,
                hwnd=hwnd,
            )
            if verdict.action == "ALLOW":
                self._pending_blocked_cmd.pop(hwnd, None)
                self._track_cd_command(hwnd, cmd)
            else:
                self._pending_blocked_cmd[hwnd] = cmd
            if verdict.action == "BLOCK" and self.on_blocked_command:
                self.on_blocked_command(verdict)
            return verdict

        if ctrl_down or alt_down or win_down:
            return None

        if vk == VK_UP:
            hist = self._history_by_hwnd.get(hwnd) or []
            if hist:
                pos = self._hist_pos_by_hwnd.get(hwnd, len(hist))
                pos = max(0, pos - 1)
                self._hist_pos_by_hwnd[hwnd] = pos
                self._buffer = list(hist[pos])
                self._cursor = len(self._buffer)
                self._pending_blocked_cmd.pop(hwnd, None)
            return None
        if vk == VK_DOWN:
            hist = self._history_by_hwnd.get(hwnd) or []
            if hist:
                pos = self._hist_pos_by_hwnd.get(hwnd, len(hist))
                pos = min(len(hist), pos + 1)
                self._hist_pos_by_hwnd[hwnd] = pos
                if pos < len(hist):
                    self._buffer = list(hist[pos])
                    self._cursor = len(self._buffer)
                else:
                    self.clear_buffer()
                self._pending_blocked_cmd.pop(hwnd, None)
            return None

        if vk in (VK_HOME, VK_END, VK_LEFT, VK_RIGHT, VK_BACK, VK_DELETE) and not self._buffer:
            pending = self._pending_blocked_cmd.pop(hwnd, "")
            if pending:
                self._buffer = list(pending)
                self._cursor = len(self._buffer)

        if vk == VK_HOME:
            self._cursor = 0
            return None
        if vk == VK_END:
            self._cursor = len(self._buffer)
            return None
        if vk == VK_LEFT:
            self._cursor = max(0, self._cursor - 1)
            return None
        if vk == VK_RIGHT:
            self._cursor = min(len(self._buffer), self._cursor + 1)
            return None
        if vk == VK_DELETE:
            if 0 <= self._cursor < len(self._buffer):
                del self._buffer[self._cursor]
            return None
        if vk == VK_BACK:
            if self._cursor > 0 and self._buffer:
                self._cursor -= 1
                del self._buffer[self._cursor]
            return None

        if vk == VK_PACKET and scan_code:
            ch = chr(scan_code) if 32 <= scan_code <= 0x10FFFF else None
        else:
            caps_on = caps_override if caps_override is not None else self._is_caps_locked()
            ch = _vk_to_char(vk, shift_down=shift_down, caps_on=caps_on)

        if ch is not None and len(self._buffer) < 16384:
            self._pending_blocked_cmd.pop(hwnd, None)
            self._buffer.insert(self._cursor, ch)
            self._cursor += 1
        return None
