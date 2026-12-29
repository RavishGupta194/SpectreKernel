"""
=============================================================================
🛡️ SPECTRE HOST SHIELD | WINDOWS BADUSB & KEYSTROKE INJECTION NEUTRALIZER
=============================================================================
Intercepts superhuman typing speeds and raw keystroke bursts at the Windows OS
input layer using WH_KEYBOARD_LL low-level hooks.

Features:
1. Inhuman Typing Speed Detection (Bursts with <25ms inter-key latency / >1500 WPM).
2. Hardware Input Dropping: Intercepts and swallows keystrokes so Windows NEVER
   delivers them to the Run dialog, CMD, or PowerShell.
3. Instant Run Dialog Kill: Closes the Windows 'Run' (#32770) dialog via WM_CLOSE.
4. Process Guard: Kills stealth PowerShell/CMD processes spawned during the burst.
5. Real-Time Dashboard Integration: Dispatches event to SpectreKernel daemon (port 5001).
6. Audible Confirmation: Plays system warning beep upon threat neutralization.
=============================================================================
"""

import argparse
import sys
import os
import subprocess
import tempfile
import time
import json
from typing import Optional, Tuple
import ctypes
from ctypes import wintypes
import threading
import queue
import urllib.request
import urllib.error
import winsound
from xml.sax.saxutils import escape as xml_escape
from collections import deque
from datetime import datetime, timezone

try:
    import psutil
except ImportError:
    psutil = None

try:
    import tkinter as tk
except ImportError:
    tk = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from command_guard import (
    AllowOnceBroker,
    CommandVerdict,
    PreEnterCommandGuard,
    is_sensitive_terminal_context,
    sanitize_command_for_log,
)
from runtime_telemetry import CorrelationAlert, RuntimeTelemetryMonitor
from runtime_behavior import BehaviorAlert, RuntimeBehaviorMonitor
from ransomware_detector import RansomwareAssessment
from device_trust import (
    DeviceDescriptor,
    HardwareTrustMonitor,
    TrustedDeviceStore,
    get_default_trust_file,
    is_admin,
)
from process_guard import ProcessThreat, WindowsProcessGuard

LOGS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs"))
NODE_TOKEN_FILE = os.path.join(LOGS_DIR, "node_auth.token")
SHIELD_LOG_FILE = os.path.join(LOGS_DIR, "badusb_shield.log")
SECURITY_EVENTS_FILE = os.path.join(LOGS_DIR, "security_events.jsonl")
TASK_NAME = "SpectreKernelBadUSBShield"
MUTEX_NAME = r"Local\SpectreKernelBadUSBShield"
WM_APP_REHOOK = 0x8001
ERROR_ALREADY_EXISTS = 183
DEFAULT_AUDIT_INCLUDE_COMMAND = False
_audit_log_lock = threading.Lock()


def _audit_include_command_enabled(explicit_flag: Optional[bool] = None) -> bool:
    if explicit_flag is not None:
        return bool(explicit_flag)
    if DEFAULT_AUDIT_INCLUDE_COMMAND:
        return True
    return os.environ.get("SPECTRE_AUDIT_INCLUDE_COMMAND", "").strip().lower() in ("1", "true", "yes")


def _safe_command_preview(raw_cmd: str, win_title: str = "", include_command: Optional[bool] = None, max_len: int = 180) -> str:
    txt = (raw_cmd or "").strip()
    if not txt:
        return ""
    if is_sensitive_terminal_context(txt, win_title):
        return "[SENSITIVE_INPUT_REDACTED]"
    if not _audit_include_command_enabled(include_command):
        return "[OMITTED_METADATA_ONLY]"
    return sanitize_command_for_log(txt, max_len=max_len)


def emit_security_audit_event(
    *,
    source: str,
    decision: str,
    rule_hits: list = None,
    ml_score=None,
    heuristic_risk: float = 0.0,
    analysis_coverage: str = "",
    latency_ms=None,
    target_window: str = "",
    target_file: str = "",
    raw_command: str = "",
    reasons: list = None,
    pid: int = 0,
    extra: dict = None,
    log_path: Optional[str] = None,
    include_command: Optional[bool] = None,
) -> dict:
    """
    Appends one sanitized ALLOW/WARN/BLOCK security audit entry to structured JSONL logs.
    Defaults to metadata-only retention (`command_logged=False`) unless explicitly enabled
    on a non-sensitive command; sensitive inputs are always redacted or omitted.
    """
    dest_path = log_path or SECURITY_EVENTS_FILE
    log_cmd = _audit_include_command_enabled(include_command)
    redacted_preview = sanitize_command_for_log(raw_command) if (raw_command and log_cmd) else ""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": source,
        "decision": decision,
        "privacy_mode": "REDACTED" if log_cmd else "METADATA_ONLY",
        "command_logged": bool(raw_command and log_cmd),
        "rule_hits": list(rule_hits or []),
        "ml_score": round(float(ml_score), 4) if ml_score is not None else None,
        "heuristic_risk": round(float(heuristic_risk or 0.0), 4),
        "analysis_coverage": analysis_coverage or "UNKNOWN",
        "latency_ms": round(float(latency_ms), 3) if latency_ms is not None else None,
        "target_window": target_window or "",
        "target_file": target_file or "",
        "redacted_command": redacted_preview,
        "reasons": list(reasons or []),
        "pid": int(pid or 0),
    }
    if extra:
        record.update(extra)
    try:
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        with _audit_log_lock:
            if os.path.exists(dest_path) and os.path.getsize(dest_path) > 5 * 1024 * 1024:
                backup = dest_path + ".1"
                try:
                    os.replace(dest_path, backup)
                except OSError:
                    pass
            with open(dest_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=True) + "\n")
    except OSError:
        pass
    return record


def _configure_background_logging(force_file=False):
    """Redirects stdout/stderr to a size-capped log file when running windowless via pythonw.exe."""
    if not force_file and sys.stdout is not None and sys.stderr is not None:
        return None
    os.makedirs(LOGS_DIR, exist_ok=True)
    try:
        if os.path.exists(SHIELD_LOG_FILE) and os.path.getsize(SHIELD_LOG_FILE) > 2 * 1024 * 1024:
            backup = SHIELD_LOG_FILE + ".1"
            try:
                os.replace(SHIELD_LOG_FILE, backup)
            except OSError:
                pass
        log_fp = open(SHIELD_LOG_FILE, "a", encoding="utf-8", buffering=1)
        sys.stdout = log_fp
        sys.stderr = log_fp
        return log_fp
    except OSError:
        return None


def get_node_token():
    """Reads the local 256-bit Node Authentication Token if available."""
    env_token = os.environ.get("SPECTRE_NODE_TOKEN", "").strip()
    if env_token:
        return env_token
    if os.path.exists(NODE_TOKEN_FILE):
        try:
            with open(NODE_TOKEN_FILE, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    return ""

if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
        sys.stderr.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
    except Exception:
        pass

# ---------------------------------------------------------------------------
# Windows API Definitions
# ---------------------------------------------------------------------------
user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
shell32 = ctypes.WinDLL('shell32', use_last_error=True)
try:
    comctl32 = ctypes.WinDLL('comctl32', use_last_error=True)
except OSError:
    comctl32 = None
try:
    dwmapi = ctypes.WinDLL('dwmapi')
except OSError:
    dwmapi = None
DWMWA_TRANSITIONS_FORCEDISABLED = 3
SM_CXSCREEN = 0
SM_CYSCREEN = 1

# Native Windows TaskDialogIndirect (comctl32 v6) constants
TDF_ALLOW_DIALOG_CANCELLATION = 0x0008
TDF_USE_COMMAND_LINKS = 0x0010
TDF_EXPANDED_BY_DEFAULT = 0x0080
TDF_CALLBACK_TIMER = 0x0800
TDN_CREATED = 0
TDN_BUTTON_CLICKED = 2
TDN_TIMER = 4
TDM_CLICK_BUTTON = 0x0400 + 102
TDM_SET_ELEMENT_TEXT = 0x0400 + 108
TDE_FOOTER = 2
TD_ERROR_ICON = 0xFFFE
TD_SHIELD_ICON = 0xFFFC
IDCANCEL_BTN = 2
BTN_ID_BLOCK = 1001
BTN_ID_ALLOW_SESSION = 1002
BTN_ID_TRUST_PERM = 1003

_PFTASKDIALOGCALLBACK = ctypes.WINFUNCTYPE(
    ctypes.c_long, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM, ctypes.c_ssize_t
)


class _TASKDIALOG_BUTTON(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("nButtonID", ctypes.c_int),
        ("pszButtonText", wintypes.LPCWSTR),
    ]


class _TASKDIALOGCONFIG(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("hwndParent", wintypes.HWND),
        ("hInstance", wintypes.HINSTANCE),
        ("dwFlags", wintypes.DWORD),
        ("dwCommonButtons", wintypes.DWORD),
        ("pszWindowTitle", wintypes.LPCWSTR),
        ("hMainIcon", wintypes.LPVOID),
        ("pszMainInstruction", wintypes.LPCWSTR),
        ("pszContent", wintypes.LPCWSTR),
        ("cButtons", wintypes.UINT),
        ("pButtons", ctypes.POINTER(_TASKDIALOG_BUTTON)),
        ("nDefaultButton", ctypes.c_int),
        ("cRadioButtons", wintypes.UINT),
        ("pRadioButtons", ctypes.c_void_p),
        ("nDefaultRadioButton", ctypes.c_int),
        ("pszVerificationText", wintypes.LPCWSTR),
        ("pszExpandedInformation", wintypes.LPCWSTR),
        ("pszExpandedControlText", wintypes.LPCWSTR),
        ("pszCollapsedControlText", wintypes.LPCWSTR),
        ("hFooterIcon", wintypes.LPVOID),
        ("pszFooter", wintypes.LPCWSTR),
        ("pfCallback", _PFTASKDIALOGCALLBACK),
        ("lpCallbackData", ctypes.c_ssize_t),
        ("cxWidth", wintypes.UINT),
    ]

WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_CLOSE = 0x0010

kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetCurrentThreadId.argtypes = []
kernel32.GetCurrentThreadId.restype = wintypes.DWORD
user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.PostThreadMessageW.restype = wintypes.BOOL
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.GetMessageW.restype = ctypes.c_int

ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong
LRESULT = ctypes.c_ssize_t

class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ('vkCode', wintypes.DWORD),
        ('scanCode', wintypes.DWORD),
        ('flags', wintypes.DWORD),
        ('time', wintypes.DWORD),
        ('dwExtraInfo', ULONG_PTR)
    ]

HOOKPROC = ctypes.WINFUNCTYPE(
    LRESULT,
    ctypes.c_int,
    wintypes.WPARAM,
    wintypes.LPARAM
)

HWND_TOPMOST = wintypes.HWND(-1)
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
SWP_FRAMECHANGED = 0x0020
SWP_SHOWWINDOW = 0x0040
GWL_STYLE = -16
GWL_EXSTYLE = -20
WS_MINIMIZEBOX = 0x00020000
WS_MAXIMIZEBOX = 0x00010000
WS_EX_TOPMOST = 0x00000008

user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.CallNextHookEx.restype = LRESULT
user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
user32.UnhookWindowsHookEx.restype = wintypes.BOOL
user32.GetParent.argtypes = [wintypes.HWND]
user32.GetParent.restype = wintypes.HWND
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
user32.AttachThreadInput.restype = wintypes.BOOL
user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.SetWindowPos.restype = wintypes.BOOL
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.SetForegroundWindow.restype = wintypes.BOOL
user32.BringWindowToTop.argtypes = [wintypes.HWND]
user32.BringWindowToTop.restype = wintypes.BOOL
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.ShowWindow.restype = wintypes.BOOL
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.GetWindowRect.restype = wintypes.BOOL
user32.GetSystemMetrics.argtypes = [ctypes.c_int]
user32.GetSystemMetrics.restype = ctypes.c_int
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.PostMessageW.restype = wintypes.BOOL
if ctypes.sizeof(ctypes.c_void_p) == 8:
    user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetWindowLongPtrW.restype = ctypes.c_ssize_t
    user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
    user32.SetWindowLongPtrW.restype = ctypes.c_ssize_t
else:
    user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetWindowLongW.restype = ctypes.c_long
    user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
    user32.SetWindowLongW.restype = ctypes.c_long

# ---------------------------------------------------------------------------
# Attack Detection Heuristics
# ---------------------------------------------------------------------------
# Human biological limit: rarely under 60-80ms per key.
# BadUSB / HackyPi / Rubber Ducky: 0-15ms per key (>1,500 words/min).
FAST_KEY_THRESHOLD_SEC = 0.030    # 30 ms interval between consecutive keys
BURST_TRIGGER_COUNT = 4           # 4 consecutive fast keystrokes = BadUSB payload
SUPPRESSION_WINDOW_SEC = 2.5      # Swallow all keys for 2.5s after trigger

key_history = deque(maxlen=16)
pressed_vks = set()
burst_count = 0
suppress_until = 0.0
last_alert_time = 0.0
total_attacks_blocked = 0
remediation_queue = queue.Queue(maxsize=64)
command_alert_queue = queue.Queue(maxsize=32)
approval_queue = queue.Queue(maxsize=32)
trust_store = None
trust_monitor = None
command_guard = None
process_guard = None
gui_prompts_enabled = True
_prompt_lock = threading.Lock()
_active_prompt = {"hwnd": 0, "instance_id": None, "instance_ids": set(), "dismiss_event": None}
_main_hook_tid = 0
_dashboard_tx_queue = queue.Queue(maxsize=64)
_dashboard_tx_started = False
_audit_event_queue = queue.Queue(maxsize=256)
_audit_worker_started = False


def _audit_event_worker():
    while True:
        kwargs = _audit_event_queue.get()
        try:
            emit_security_audit_event(**kwargs)
        except Exception:
            pass
        finally:
            _audit_event_queue.task_done()


def _ensure_audit_worker():
    global _audit_worker_started
    if not _audit_worker_started:
        _audit_worker_started = True
        threading.Thread(target=_audit_event_worker, daemon=True, name="spectre-audit-writer").start()


def enqueue_security_audit_event(**kwargs):
    """Non-blocking audit queue helper safe for WH_KEYBOARD_LL hook thread."""
    _ensure_audit_worker()
    try:
        _audit_event_queue.put_nowait(kwargs)
    except queue.Full:
        pass


def _dashboard_tx_worker():
    default_url = "http://localhost:5001/api/v1/event"
    while True:
        item = _dashboard_tx_queue.get()
        try:
            if isinstance(item, tuple) and len(item) == 2:
                url, payload = item
            else:
                url, payload = default_url, item
            headers = {'Content-Type': 'application/json'}
            token = get_node_token()
            if token:
                headers['X-Spectre-Token'] = token
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode('utf-8'),
                headers=headers,
                method='POST'
            )
            with urllib.request.urlopen(req, timeout=1.5):
                pass
        except Exception:
            pass
        finally:
            _dashboard_tx_queue.task_done()


def _ensure_dashboard_tx_worker():
    global _dashboard_tx_started
    if not _dashboard_tx_started:
        _dashboard_tx_started = True
        threading.Thread(target=_dashboard_tx_worker, daemon=True, name="spectre-dashboard-tx").start()


def send_allow_once_arm_to_daemon(grace_info: dict):
    """Propagates Pre-ENTER-armed 15s process grace to daemon /api/v1/allow-once/arm."""
    if not isinstance(grace_info, dict) or not grace_info.get("cmd"):
        return
    _ensure_dashboard_tx_worker()
    try:
        _dashboard_tx_queue.put_nowait(("http://localhost:5001/api/v1/allow-once/arm", dict(grace_info)))
    except queue.Full:
        pass


def send_alert_to_dashboard(
    attack_desc,
    speed_wpm,
    name="HackyPi / BadUSB Keystroke Injection",
    rule_id="RULE_001_BADUSB_INJECTION",
    target="Windows Raw Input Subsystem (WH_KEYBOARD_LL)",
    action="BLOCKED (DROPPED & KILLED)",
    pid=0,
    latency_us=None,
    decision="",
    ml_score=None,
    heuristic_risk=None,
    analysis_coverage="",
    enforcement_status="",
    dedup_key="",
    pre_execution_prevented=None,
    prevention_stage="",
):
    """Queues neutralized threat alert for SpectreKernel engine /api/v1/event without unbounded threads."""
    _ensure_dashboard_tx_worker()
    payload = {
        "name": name,
        "pid": int(pid or 0),
        "rule": rule_id,
        "desc": f"{attack_desc} (Speed: ~{speed_wpm} WPM)." if speed_wpm else attack_desc,
        "target": target,
        "action": action,
        "decision": decision or action,
        "latency_us": round(float(latency_us), 2) if latency_us is not None else None,
        "ml_score": round(float(ml_score), 4) if ml_score is not None else None,
        "heuristic_risk": round(float(heuristic_risk), 4) if heuristic_risk is not None else None,
        "analysis_coverage": analysis_coverage or "",
        "enforcement_status": enforcement_status or "",
        "dedup_key": dedup_key or "",
        "pre_execution_prevented": pre_execution_prevented,
        "prevention_stage": prevention_stage or "",
    }
    try:
        _dashboard_tx_queue.put_nowait(payload)
    except queue.Full:
        pass

def neutralize_windows_run_dialog():
    """Finds and forcefully closes the Windows 'Run' dialog (#32770)"""
    def _close_callback(hwnd, extra):
        title = ctypes.create_unicode_buffer(256)
        class_name = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, title, 256)
        user32.GetClassNameW(hwnd, class_name, 256)
        
        # Windows Run dialog has title 'Run' or class '#32770'
        if title.value.strip() == "Run" or (class_name.value == "#32770" and "Run" in title.value):
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            return False # Stop enumeration
        return True

    ENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows(ENUMPROC(_close_callback), 0)

def _remediation_worker():
    """Executes Run-dialog closure, alerts, and logging off the hook callback thread."""
    while True:
        speed_wpm, dt_avg, blocked_count = remediation_queue.get()
        try:
            timestamp = time.strftime("%H:%M:%S")
            print(f"\n[!] 🚨 [{timestamp}] BADUSB / HACKYPI ATTACK INTERCEPTED & NEUTRALIZED!", flush=True)
            print(f"    ├─ Injection Speed: ~{speed_wpm} WPM (Inhuman Keystroke Burst: {dt_avg*1000:.1f}ms latency)", flush=True)
            print(f"    ├─ Mitigation Action: KEYSTROKES DROPPED (Swallowed at OS Level)", flush=True)
            print(f"    ├─ Windows Run Dialog: CLOSED & SUPPRESSED", flush=True)
            print(f"    └─ Dashboard Alert: Dispatched to SpectreKernel Engine (Total Neutralized: {blocked_count})", flush=True)

            neutralize_windows_run_dialog()
            emit_security_audit_event(
                source="BadUSBKeystrokeBurstGuard",
                decision="BLOCK",
                rule_hits=["RULE_001_BADUSB_INJECTION"],
                heuristic_risk=0.98,
                analysis_coverage="KEYSTROKE_CADENCE_TIMING",
                latency_ms=dt_avg * 1000.0,
                reasons=[f"Keystroke burst (~{speed_wpm} WPM, avg dt {dt_avg*1000:.1f}ms)"],
            )
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
            send_alert_to_dashboard(
                "Inhuman Keystroke Injection Burst",
                speed_wpm,
                latency_us=dt_avg * 1_000_000.0,
                decision="BLOCK",
                heuristic_risk=0.98,
                analysis_coverage="KEYSTROKE_CADENCE_TIMING",
            )
        except Exception:
            pass
        finally:
            remediation_queue.task_done()

def _compute_burst_metrics(history_ts, trigger_count: int = BURST_TRIGGER_COUNT):
    """Computes average inter-key delta (sec) and estimated WPM over the active burst slice only."""
    ts_list = list(history_ts)[-(max(1, int(trigger_count)) + 1):]
    deltas = [
        ts_list[i] - ts_list[i - 1]
        for i in range(1, len(ts_list))
        if 0.0 <= (ts_list[i] - ts_list[i - 1]) < 2.0
    ]
    dt_avg = max(0.001, (sum(deltas) / len(deltas)) if deltas else 0.001)
    speed_wpm = int((1.0 / dt_avg) * 12)
    return dt_avg, speed_wpm


# ---------------------------------------------------------------------------
# Low-Level Keyboard Hook Callback (Strictly Non-Blocking)
# ---------------------------------------------------------------------------
def low_level_keyboard_handler(nCode, wParam, lParam):
    global burst_count, suppress_until, last_alert_time, total_attacks_blocked

    if nCode >= 0:
        kb_struct = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
        vk = kb_struct.vkCode

        if wParam in (WM_KEYUP, WM_SYSKEYUP):
            pressed_vks.discard(vk)
        elif wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
            now = time.monotonic()

            if len(key_history) > 0 and (now - key_history[-1]) > 2.0:
                # Clear stale key-down states and old idle timestamps across focus/idle gaps
                pressed_vks.clear()
                key_history.clear()
                burst_count = 0

            # Ignore OS key auto-repeat while a physical key is held down
            is_autorepeat = vk in pressed_vks
            pressed_vks.add(vk)

            # Layer 1: Untrusted external hardware quarantine lockdown
            if trust_monitor is not None and trust_monitor.is_lockdown_active():
                return 1

            if now < suppress_until:
                return 1

            # Track Win+R / Win+X hotkey timing for post-spawn Explorer->shell correlation
            if vk in (ord("R"), ord("X")) and ((0x5B in pressed_vks) or (0x5C in pressed_vks)):
                if process_guard is not None:
                    process_guard.note_suspicious_input("hotkey_win_r")

            # Layer 2: Pre-ENTER Terminal & Run Command Guard (<1ms evaluation + AST script scan)
            if command_guard is not None:
                verdict = command_guard.handle_key_down(
                    vk,
                    pressed_vks,
                    now=now,
                    is_autorepeat=is_autorepeat,
                    scan_code=int(kb_struct.scanCode),
                )
                if verdict is not None and verdict.action == "BLOCK":
                    total_attacks_blocked += 1
                    burst_count = 0
                    if process_guard is not None:
                        process_guard.note_suspicious_input("pre_enter_block")
                    try:
                        command_alert_queue.put_nowait(verdict)
                    except queue.Full:
                        pass
                    return 1

            if not is_autorepeat:
                if len(key_history) > 0:
                    dt = now - key_history[-1]
                    if dt < FAST_KEY_THRESHOLD_SEC:
                        burst_count += 1
                    else:
                        burst_count = max(0, burst_count - 1)
                else:
                    burst_count = 0

                key_history.append(now)

                if burst_count >= BURST_TRIGGER_COUNT:
                    dt_avg, speed_wpm = _compute_burst_metrics(key_history, BURST_TRIGGER_COUNT)

                    suppress_until = now + SUPPRESSION_WINDOW_SEC
                    total_attacks_blocked += 1
                    burst_count = 0

                    if process_guard is not None:
                        process_guard.note_suspicious_input("burst_injection")

                    try:
                        remediation_queue.put_nowait((speed_wpm, dt_avg, total_attacks_blocked))
                    except queue.Full:
                        pass

                    return 1

    return user32.CallNextHookEx(None, nCode, wParam, lParam)

def _on_command_evaluated(verdict: CommandVerdict):
    """Enqueues metadata-only structured audit events off the WH_KEYBOARD_LL hook thread."""
    enqueue_security_audit_event(
        source="PreEnterCommandGuard",
        decision=verdict.decision or verdict.action,
        rule_hits=verdict.rule_hits,
        ml_score=verdict.ml_score,
        heuristic_risk=verdict.heuristic_risk,
        analysis_coverage=verdict.analysis_coverage,
        latency_ms=verdict.latency_ms,
        target_window=verdict.target_window,
        target_file=verdict.target_file,
        raw_command="",
        reasons=verdict.reasons,
        extra={
            "analysis_completeness": getattr(verdict, "analysis_completeness", "COMPLETE"),
            "verified_safe": getattr(verdict, "verified_safe", False),
            "pre_execution_prevented": getattr(verdict, "pre_execution_prevented", False),
            "prevention_stage": getattr(verdict, "prevention_stage", "NONE"),
        },
        include_command=False,
    )


def _on_rogue_process_warn(threat: ProcessThreat):
    """Logs non-blocking process warnings (e.g. uncorroborated ML match) without killing the process."""
    ts = time.strftime("%H:%M:%S")
    cmd_disp = _safe_command_preview(threat.cmdline, threat.parent_name)
    print(f"\n[*] ⚠️ [{ts}] PROCESS MONITOR WARNING ({threat.name}, PID: {threat.pid}) — Observed Only", flush=True)
    print(f"    ├─ Cmdline   : {cmd_disp}", flush=True)
    print(f"    └─ Reason(s) : {'; '.join(threat.reasons)}", flush=True)
    emit_security_audit_event(
        source="WindowsProcessGuard",
        decision="WARN",
        rule_hits=threat.rule_hits,
        ml_score=threat.ml_score,
        heuristic_risk=threat.heuristic_risk,
        analysis_coverage=threat.analysis_coverage,
        target_window=threat.parent_name,
        target_file=threat.target_file,
        raw_command=threat.cmdline,
        reasons=threat.reasons,
        pid=threat.pid,
    )


def _on_rogue_process_killed(threat: ProcessThreat):
    """Alert and dashboard dispatch reporting verified post-spawn containment outcome."""
    ts = time.strftime("%H:%M:%S")
    cmd_disp = _safe_command_preview(threat.cmdline, threat.parent_name)
    enf_status = (threat.enforcement_status or ("SUCCESS" if threat.terminated else "FAILED")).upper()
    banner = {
        "SUCCESS": "ROGUE PROCESS TERMINATED (Post-Spawn Containment)",
        "PARTIAL": "ROGUE PROCESS PARTIAL TERMINATION (Descendant(s) Survived)",
        "FAILED": "ROGUE PROCESS TERMINATION FAILED (Target Still Running / AccessDenied)",
        "ALREADY_EXITED": "ROGUE PROCESS EXITED BEFORE CONTAINMENT",
        "SIMULATED": "ROGUE PROCESS FLAGGED (Dry-Run Simulation)",
    }.get(enf_status, f"ROGUE PROCESS STATUS: {enf_status}")
    action_str = {
        "SUCCESS": "PROCESS TREE TERMINATED",
        "PARTIAL": "PARTIAL TERMINATION",
        "FAILED": "KILL_FAILED",
        "ALREADY_EXITED": "ALREADY_EXITED",
        "SIMULATED": "SIMULATED",
    }.get(enf_status, enf_status)
    print(f"\n[!] 🚨 [{ts}] {banner}! ({threat.name}, PID: {threat.pid})", flush=True)
    if threat.parent_name:
        print(f"    ├─ Parent    : {threat.parent_name} (PPID {threat.ppid})", flush=True)
    if threat.target_file:
        print(f"    ├─ Script    : {threat.target_file}", flush=True)
    if threat.c2_remote:
        print(f"    ├─ C2 Remote : {threat.c2_remote}", flush=True)
    print(f"    ├─ Cmdline   : {cmd_disp}", flush=True)
    print(f"    ├─ Outcome   : {enf_status} | Killed={threat.killed_pids} | Survived={threat.survived_pids}", flush=True)
    print(f"    ├─ Rules     : {', '.join(threat.rule_hits) or 'N/A'} | Risk: {threat.heuristic_risk * 100:.0f}%", flush=True)
    print(f"    └─ Reason(s) : {'; '.join(threat.reasons)}", flush=True)
    emit_security_audit_event(
        source="WindowsProcessGuard",
        decision=threat.decision or "KILL",
        rule_hits=threat.rule_hits,
        ml_score=threat.ml_score,
        heuristic_risk=threat.heuristic_risk,
        analysis_coverage=threat.analysis_coverage,
        target_window=threat.parent_name,
        target_file=threat.target_file,
        raw_command=threat.cmdline,
        reasons=threat.reasons,
        pid=threat.pid,
        extra={
            "c2_remote": threat.c2_remote,
            "enforcement_status": enf_status,
            "terminated": threat.terminated,
            "pre_execution_prevented": False,
            "prevention_stage": threat.prevention_stage,
        },
    )
    if enf_status in ("SUCCESS", "PARTIAL", "FAILED"):
        try:
            winsound.MessageBeep(winsound.MB_ICONHAND)
        except Exception:
            pass
    target_info = threat.c2_remote or threat.target_file or threat.name
    desc_tail = cmd_disp[:120] if _audit_include_command_enabled() else f"{threat.name} ({threat.analysis_coverage or 'PROCESS_RULES'})"
    send_alert_to_dashboard(
        attack_desc=f"{'; '.join(threat.reasons[:2])}: {desc_tail}",
        speed_wpm=0,
        name=f"{banner} ({threat.name})",
        rule_id=",".join(threat.rule_hits) or "RULE_004_ROGUE_PROCESS_SPAWN",
        target=target_info,
        action=action_str,
        pid=threat.pid,
        decision=threat.decision or "KILL",
        ml_score=threat.ml_score,
        heuristic_risk=threat.heuristic_risk,
        analysis_coverage=threat.analysis_coverage,
        enforcement_status=enf_status,
        dedup_key=f"proc_kill:{int(threat.pid or 0)}",
        pre_execution_prevented=False,
        prevention_stage=threat.prevention_stage,
    )


def run_suppression_loop():
    """Continuously closes Windows Run (#32770) during active keystroke suppression windows."""
    while True:
        try:
            if time.monotonic() < suppress_until:
                neutralize_windows_run_dialog()
            time.sleep(0.25)
        except Exception:
            pass

def _center_window_geometry(req_w: int, req_h: int, screen_w: int, screen_h: int):
    """Computes dead-center modal coordinates `(x, y, w, h)` clamped cleanly to screen bounds."""
    sw = max(1, int(screen_w))
    sh = max(1, int(screen_h))
    w = min(max(1, int(req_w)), sw)
    h = min(max(1, int(req_h)), sh)
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 2)
    return x, y, w, h


def _build_device_dialog_spec(
    desc: DeviceDescriptor,
    status: str,
    pnp_disabled: bool,
    clone_risk: bool,
    siblings: list,
    is_admin_flag: bool,
    auto_pnp_disable: bool,
) -> dict:
    """Builds native Windows-style copy, severity palette, warnings, and detail rows."""
    sibling_kinds = sorted({s.device_kind for s in siblings})
    kind_label_map = {
        "KEYBOARD": "Keyboard",
        "MOUSE": "Mouse",
        "USB_NET": "Network Adapter",
    }
    kind_label = kind_label_map.get(desc.device_kind, desc.device_kind.title())
    is_composite_kbd = ("MOUSE" in sibling_kinds and "KEYBOARD" in sibling_kinds)
    is_critical = (desc.device_kind in ("KEYBOARD", "USB_NET") or clone_risk or is_composite_kbd)

    if is_critical:
        accent_bar = "#C42B1C"
        header_bg = "#FDE7E9"
        header_border = "#E8B7BC"
        shield_fill = "#C42B1C"
        shield_outline = "#9E1F14"
        heading_fg = "#8E1910"
    else:
        accent_bar = "#FFB900"
        header_bg = "#FFF4CE"
        header_border = "#E6D39A"
        shield_fill = "#FFB900"
        shield_outline = "#B07C00"
        heading_fg = "#1B1B1B"

    if pnp_disabled:
        quarantine_text = "Hardware HID driver disabled via pnputil (Admin)."
    elif desc.device_kind == "KEYBOARD":
        quarantine_text = "Software keyboard input lockdown is active. Use your touchpad or mouse to respond."
    elif desc.device_kind == "MOUSE":
        if not is_admin_flag and auto_pnp_disable:
            quarantine_text = "Built-in touchpad and keyboard remain active. Clicking Block requests UAC to disable this mouse driver."
        elif not auto_pnp_disable:
            quarantine_text = "Alert and logging only (--no-pnp); PnP driver blocking is disabled."
        else:
            quarantine_text = "Built-in touchpad and keyboard remain active. Clicking Block disables this mouse driver immediately."
    else:
        quarantine_text = "Device held pending your approval."

    warnings = []
    if is_composite_kbd:
        warnings.append("Composite dongle exposes a HID KEYBOARD interface alongside mouse input.")
    if clone_risk:
        warnings.append("VID:PID matches another enrolled USB device (possible clone or port swap).")
    if desc.device_kind == "USB_NET":
        warnings.append("Unexpected USB Network Adapter detected (possible Bash Bunny / LAN Turtle).")

    details = [
        ("Device", desc.friendly_name),
        ("Type / Bus", f"{desc.device_kind} via {desc.transport}"),
        ("VID:PID", desc.vid_pid or "N/A"),
        ("Status", status),
    ]
    if len(siblings) > 1:
        details.append(("Interfaces", f"{len(siblings)} ({', '.join(sibling_kinds)} — single decision applies to all)"))
    details.append(("Instance ID", desc.instance_id))

    return {
        "title": "SpectreKernel Security",
        "heading": f"Untrusted {desc.transport} {kind_label} detected",
        "subtitle": "Do you want to allow this external device to connect to this PC?",
        "quarantine_text": quarantine_text,
        "warnings": warnings,
        "details": details,
        "accent_bar": accent_bar,
        "header_bg": header_bg,
        "header_border": header_border,
        "shield_fill": shield_fill,
        "shield_outline": shield_outline,
        "heading_fg": heading_fg,
    }


def _get_toplevel_hwnd(root) -> int:
    try:
        inner = int(root.winfo_id())
        parent = int(user32.GetParent(inner) or 0)
        return parent if parent else inner
    except Exception:
        return 0


def _strip_min_max_buttons(hwnd: int) -> None:
    if not hwnd:
        return
    try:
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            style = user32.GetWindowLongPtrW(hwnd, GWL_STYLE)
            new_style = style & ~(WS_MINIMIZEBOX | WS_MAXIMIZEBOX)
            user32.SetWindowLongPtrW(hwnd, GWL_STYLE, new_style)
        else:
            style = user32.GetWindowLongW(hwnd, GWL_STYLE)
            new_style = style & ~(WS_MINIMIZEBOX | WS_MAXIMIZEBOX)
            user32.SetWindowLongW(hwnd, GWL_STYLE, new_style)
    except Exception:
        pass


def _is_window_topmost(hwnd: int) -> bool:
    if not hwnd:
        return False
    try:
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            ex_style = user32.GetWindowLongPtrW(hwnd, GWL_EXSTYLE)
        else:
            ex_style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        return bool(ex_style & WS_EX_TOPMOST)
    except Exception:
        return False


def _disable_dwm_open_transition(hwnd: int) -> None:
    """Disables Windows 10/11 DWM pop-in outline animation so modals appear in one crisp frame."""
    if not hwnd or dwmapi is None:
        return
    try:
        disabled = ctypes.c_int(1)
        dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd),
            wintypes.DWORD(DWMWA_TRANSITIONS_FORCEDISABLED),
            ctypes.byref(disabled),
            ctypes.sizeof(disabled),
        )
    except Exception:
        pass


def _bring_dialog_topmost_center(root, x: int, y: int, w: int, h: int, steal_focus: bool = True, prep_only: bool = False) -> int:
    """
    Non-blocking Win32 placement helper (no AttachThreadInput, no WS_EX_LAYERED alpha ghost outline).
    - `prep_only=True`: strips min/max buttons, disables DWM open transition, and positions while withdrawn.
    - `steal_focus=True`: ensures HWND_TOPMOST + foreground focus once after deiconify.
    - `steal_focus=False`: lightweight z-order recheck without Tk attribute churn or focus steal.
    """
    hwnd = _get_toplevel_hwnd(root)
    if not hwnd:
        return 0
    try:
        if prep_only:
            _strip_min_max_buttons(hwnd)
            _disable_dwm_open_transition(hwnd)
            user32.SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                x,
                y,
                w,
                h,
                SWP_FRAMECHANGED | SWP_NOACTIVATE,
            )
            return hwnd
        if steal_focus:
            user32.SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
        elif not _is_window_topmost(hwnd):
            user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
    except Exception:
        pass
    return hwnd


def _draw_windows_shield_icon(canvas, fill_hex: str, outline_hex: str) -> None:
    """Draws a crisp native-style Windows security shield with exclamation mark."""
    canvas.create_polygon(
        20, 3,
        35, 9,
        33, 25,
        20, 37,
        7, 25,
        5, 9,
        fill=fill_hex,
        outline=outline_hex,
        width=2,
        smooth=False,
    )
    canvas.create_polygon(
        20, 6,
        31, 11,
        20, 11,
        fill="#FFFFFF",
        outline="",
        stipple="gray25",
    )
    canvas.create_rectangle(18, 12, 22, 24, fill="#FFFFFF", outline="")
    canvas.create_rectangle(18, 27, 22, 31, fill="#FFFFFF", outline="")


def _bind_win_button_hover(btn, base_bg: str, base_bd: str, hover_bg: str, hover_bd: str) -> None:
    def _on_enter(_e):
        if str(btn.cget("state")) != "disabled":
            btn.config(bg=hover_bg, highlightbackground=hover_bd)

    def _on_leave(_e):
        if str(btn.cget("state")) != "disabled":
            btn.config(bg=base_bg, highlightbackground=base_bd)

    btn.bind("<Enter>", _on_enter)
    btn.bind("<Leave>", _on_leave)


def _run_native_hardware_task_dialog(
    spec: dict,
    is_critical: bool,
    desc: DeviceDescriptor,
    pnp_disabled: bool,
    sibling_ids: set,
    footer_error: str = "",
) -> Tuple[int, bool]:
    """
    Displays the real Windows `comctl32.dll` v6 TaskDialogIndirect modal (zero Tkinter/tcl86t.dll!).
    Returns `(button_id, dismissed_by_unplug)`.
    """
    if comctl32 is None or not hasattr(comctl32, "TaskDialogIndirect"):
        return 0, False

    dismiss_event = threading.Event()
    state = {"hwnd": 0, "ticks": 0, "dismiss_sent": False}
    upper_ids = {i.upper() for i in sibling_ids}

    with _prompt_lock:
        _active_prompt["hwnd"] = 0
        _active_prompt["instance_id"] = desc.instance_id.upper()
        _active_prompt["instance_ids"] = upper_ids
        _active_prompt["dismiss_event"] = dismiss_event

    content_parts = [spec["quarantine_text"]]
    if spec["warnings"]:
        content_parts.append("\n".join(f"Warning: {w}" for w in spec["warnings"]))
    content_text = "\n\n".join(content_parts)
    details_text = "\n".join(f"{lbl}: {val}" for lbl, val in spec["details"])
    footer_text = footer_error or "Use your mouse or touchpad to respond. External keyboards stay blocked until approved."

    buttons = (_TASKDIALOG_BUTTON * 3)(
        _TASKDIALOG_BUTTON(BTN_ID_BLOCK, "Block / Quarantine\nDisable this device driver and save your block decision."),
        _TASKDIALOG_BUTTON(BTN_ID_ALLOW_SESSION, "Allow Until Unplug\nPermit this device temporarily until disconnected."),
        _TASKDIALOG_BUTTON(BTN_ID_TRUST_PERM, "Trust Permanently\nAdd this device and USB port to the trusted allowlist."),
    )

    def _callback(hwnd, msg, wparam, _lparam, _data):
        if msg == TDN_CREATED:
            state["hwnd"] = int(hwnd or 0)
            with _prompt_lock:
                if _active_prompt["dismiss_event"] is dismiss_event:
                    _active_prompt["hwnd"] = state["hwnd"]
            if dismiss_event.is_set() and state["hwnd"]:
                state["dismiss_sent"] = True
                user32.PostMessageW(state["hwnd"], TDM_CLICK_BUTTON, IDCANCEL_BTN, 0)
                return 0
            try:
                rect = wintypes.RECT()
                sw = user32.GetSystemMetrics(SM_CXSCREEN) or 1280
                sh = user32.GetSystemMetrics(SM_CYSCREEN) or 720
                if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                    rw = max(1, rect.right - rect.left)
                    rh = max(1, rect.bottom - rect.top)
                else:
                    rw, rh = 520, 420
                x, y, w, h = _center_window_geometry(rw, rh, sw, sh)
                user32.SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h, SWP_SHOWWINDOW)
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
            except Exception:
                pass
            return 0

        if msg == TDN_TIMER:
            if dismiss_event.is_set() and not state["dismiss_sent"] and state["hwnd"]:
                state["dismiss_sent"] = True
                user32.PostMessageW(state["hwnd"], TDM_CLICK_BUTTON, IDCANCEL_BTN, 0)
                return 0
            state["ticks"] += 1
            if state["ticks"] % 10 == 0 and state["hwnd"] and not _is_window_topmost(state["hwnd"]):
                user32.SetWindowPos(state["hwnd"], HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
            return 0

        if msg == TDN_BUTTON_CLICKED:
            btn_id = int(wparam)
            if (
                btn_id == IDCANCEL_BTN
                and not dismiss_event.is_set()
                and not pnp_disabled
                and desc.device_kind == "KEYBOARD"
            ):
                # Do not strand user in software keyboard lockdown without explicit action
                msg_buf = ctypes.c_wchar_p("Action required: Unplug the device or choose Block / Allow / Trust above.")
                user32.SendMessageW(hwnd, TDM_SET_ELEMENT_TEXT, TDE_FOOTER, ctypes.cast(msg_buf, wintypes.LPARAM))
                return 1  # S_FALSE keeps dialog open
            return 0
        return 0

    cb_ref = _PFTASKDIALOGCALLBACK(_callback)
    cfg = _TASKDIALOGCONFIG()
    cfg.cbSize = ctypes.sizeof(_TASKDIALOGCONFIG)
    cfg.dwFlags = (
        TDF_ALLOW_DIALOG_CANCELLATION
        | TDF_USE_COMMAND_LINKS
        | TDF_EXPANDED_BY_DEFAULT
        | TDF_CALLBACK_TIMER
    )
    cfg.pszWindowTitle = spec["title"]
    cfg.hMainIcon = ctypes.c_void_p(TD_ERROR_ICON if is_critical else TD_SHIELD_ICON)
    cfg.pszMainInstruction = spec["heading"]
    cfg.pszContent = content_text
    cfg.cButtons = 3
    cfg.pButtons = buttons
    cfg.nDefaultButton = BTN_ID_BLOCK
    cfg.pszExpandedInformation = details_text
    cfg.pszExpandedControlText = "Hide device details"
    cfg.pszCollapsedControlText = "Show device details"
    cfg.pszFooter = footer_text
    cfg.pfCallback = cb_ref
    cfg.cxWidth = 240

    selected_btn = ctypes.c_int(0)
    try:
        hr = comctl32.TaskDialogIndirect(ctypes.byref(cfg), ctypes.byref(selected_btn), None, None)
        if hr != 0:
            print(f"[!] TaskDialogIndirect failed with HRESULT=0x{hr & 0xFFFFFFFF:08X}", flush=True)
            return 0, dismiss_event.is_set()
        return int(selected_btn.value), dismiss_event.is_set()
    finally:
        with _prompt_lock:
            if _active_prompt["dismiss_event"] is dismiss_event:
                _active_prompt["hwnd"] = 0
                _active_prompt["instance_id"] = None
                _active_prompt["instance_ids"] = set()
                _active_prompt["dismiss_event"] = None


def _show_mouse_approval_dialog(desc: DeviceDescriptor, status: str, pnp_disabled: bool):
    """
    Displays the native Windows `TaskDialogIndirect` centered topmost security modal
    for an untrusted external device. Eliminates Tkinter/tcl86t.dll crashes completely
    while supporting thread-safe auto-dismiss on unplug and mouse/touchpad-only clicks.
    """
    if trust_monitor is None:
        return

    clone_risk = trust_store.has_vid_pid_clone_risk(desc) if trust_store else False
    siblings = trust_monitor.get_composite_siblings(desc)
    sibling_ids = {s.instance_id for s in siblings} | {desc.instance_id}
    spec = _build_device_dialog_spec(
        desc=desc,
        status=status,
        pnp_disabled=pnp_disabled,
        clone_risk=clone_risk,
        siblings=siblings,
        is_admin_flag=is_admin(),
        auto_pnp_disable=trust_monitor.auto_pnp_disable,
    )
    is_critical = (spec["accent_bar"] == "#C42B1C")
    footer_error = ""

    # Retry loop only when a Block/Allow PnP call fails on a device that stays attached
    for _attempt in range(3):
        btn_id, unplugged = _run_native_hardware_task_dialog(
            spec=spec,
            is_critical=is_critical,
            desc=desc,
            pnp_disabled=pnp_disabled,
            sibling_ids=sibling_ids,
            footer_error=footer_error,
        )
        if unplugged or btn_id == 0:
            return

        if btn_id == BTN_ID_BLOCK:
            ok, msg = trust_monitor.apply_user_decision(
                desc,
                allow=False,
                persist=True,
                prompt_uac=trust_monitor.auto_pnp_disable,
            )
            if ok:
                print(
                    f"[+] Hardware PnP driver disabled: {desc.instance_id}\n"
                    f"    To re-enable later: python windows_agent\\device_trust.py --enable \"{desc.instance_id}\"",
                    flush=True,
                )
                return
            if desc.device_kind == "KEYBOARD":
                print(f"[*] Keyboard kept in WH_KEYBOARD_LL software lockdown ({msg}).", flush=True)
                return
            footer_error = f"Driver not blocked ({msg}). Click Block / Quarantine and approve UAC, or [X] to dismiss."
            continue

        if btn_id == BTN_ID_ALLOW_SESSION:
            ok, msg = trust_monitor.apply_user_decision(
                desc,
                allow=True,
                persist=False,
                prompt_uac=trust_monitor.auto_pnp_disable,
            )
            if not ok:
                footer_error = f"Session allow saved, but PnP re-enable failed ({msg})."
                continue
            return

        if btn_id == BTN_ID_TRUST_PERM:
            ok, msg = trust_monitor.apply_user_decision(
                desc,
                allow=True,
                persist=True,
                prompt_uac=trust_monitor.auto_pnp_disable,
            )
            if not ok:
                footer_error = f"Saved trust, but PnP re-enable failed ({msg})."
                continue
            return

        # Close [X] button on mouse / pre-disabled keyboard: dismiss without persisting
        trust_monitor.apply_user_decision(
            desc,
            allow=False,
            persist=False,
            prompt_uac=False,
        )
        return


def _on_device_removed(_h_device, removed_instance_id):
    if not removed_instance_id:
        return
    rem_up = removed_instance_id.upper()
    with _prompt_lock:
        active_id = _active_prompt.get("instance_id")
        active_ids = _active_prompt.get("instance_ids") or set()
        dismiss_ev = _active_prompt.get("dismiss_event")
        hwnd = int(_active_prompt.get("hwnd") or 0)
        if dismiss_ev is not None and (rem_up == active_id or rem_up in active_ids):
            dismiss_ev.set()
            if hwnd:
                # Win32 PostMessageW is 100% thread-safe across threads
                user32.PostMessageW(hwnd, TDM_CLICK_BUTTON, IDCANCEL_BTN, 0)


def _on_wake_or_unlock(reason: str):
    pressed_vks.clear()
    print(f"[*] Re-checked hardware trust & refreshing keyboard hook ({reason}).", flush=True)
    if _main_hook_tid:
        user32.PostThreadMessageW(_main_hook_tid, WM_APP_REHOOK, 0, 0)


def _get_pythonw_path() -> str:
    candidate = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return candidate if os.path.exists(candidate) else sys.executable


def _build_task_xml(
    pythonw_path: str,
    script_path: str,
    work_dir: str,
    user_id: str,
    monitor_mice: bool = False,
    store_path: str = None,
) -> str:
    arg_parts = [f'"{xml_escape(script_path)}"', "--background"]
    if monitor_mice:
        arg_parts.append("--monitor-mice")
    if store_path:
        arg_parts.append(f'--store "{xml_escape(os.path.abspath(store_path))}"')
    task_args = " ".join(arg_parts)
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>SpectreKernel v2.0 Silent Background BadUSB and USB/BT Device Trust Shield</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{xml_escape(user_id)}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{xml_escape(user_id)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{xml_escape(pythonw_path)}</Command>
      <Arguments>{task_args}</Arguments>
      <WorkingDirectory>{xml_escape(work_dir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _elevate_self(args_list) -> bool:
    """Re-launches the current script once with UAC prompt for service setup."""
    params = subprocess.list2cmdline([os.path.abspath(__file__)] + args_list)
    rc = shell32.ShellExecuteW(None, "runas", sys.executable, params, os.getcwd(), 1)
    return rc > 32


def _stop_running_shields() -> int:
    stopped = 0
    if psutil is None:
        return stopped
    self_pid = os.getpid()
    for proc in psutil.process_iter(["pid", "cmdline"]):
        pid = proc.info.get("pid")
        if not pid or pid == self_pid:
            continue
        cmd = " ".join(proc.info.get("cmdline") or []).lower()
        if "spectre_badusb_shield.py" in cmd and "--install-service" not in cmd and "--uninstall-service" not in cmd and "--status" not in cmd:
            try:
                p = psutil.Process(pid)
                p.terminate()
                p.wait(timeout=2)
                stopped += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                pass
    return stopped


def install_background_service(start_now: bool = True, monitor_mice: bool = False, store_path: str = None) -> int:
    if not is_admin():
        print("[*] Requesting one-time Administrator approval to register silent startup protection...")
        elev_args = ["--install-service"]
        if not start_now:
            elev_args.append("--no-start")
        if monitor_mice:
            elev_args.append("--monitor-mice")
        if store_path:
            elev_args.extend(["--store", os.path.abspath(store_path)])
        if _elevate_self(elev_args):
            print("[+] UAC prompt launched. Once approved, SpectreKernel runs silently as Admin with zero UAC popups.")
            return 0
        print("[-] Elevation cancelled or failed.")
        return 1

    script_path = os.path.abspath(__file__)
    work_dir = os.path.abspath(os.path.join(os.path.dirname(script_path), ".."))
    pythonw_path = _get_pythonw_path()
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    user_id = f"{domain}\\{user}" if domain else user

    xml_text = _build_task_xml(
        pythonw_path,
        script_path,
        work_dir,
        user_id,
        monitor_mice=monitor_mice,
        store_path=store_path,
    )
    with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-16", delete=False) as tf:
        tf.write(xml_text)
        xml_path = tf.name

    try:
        # Stop any previously running scheduled task instance so IgnoreNew never blocks restart
        subprocess.run(["schtasks", "/End", "/TN", TASK_NAME], capture_output=True, text=True, timeout=6)
        _stop_running_shields()

        res = subprocess.run(
            ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", xml_path, "/F"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0:
            print(f"[-] Failed to register scheduled task: {(res.stderr or res.stdout).strip()}")
            return 1
        print(f"[+] Registered silent background service '{TASK_NAME}' (RunLevel: Highest, AtLogOn).")

        if start_now:
            _stop_running_shields()
            time.sleep(0.6)
            run_res = subprocess.run(["schtasks", "/Run", "/TN", TASK_NAME], capture_output=True, text=True, timeout=10)
            if run_res.returncode == 0:
                print(f"[+] SpectreKernel BadUSB Shield is now RUNNING silently in the background.")
                print(f"    Log file: {SHIELD_LOG_FILE}")
            else:
                print(f"[!] Task registered, manual start output: {(run_res.stderr or run_res.stdout).strip()}")
        return 0
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


def uninstall_background_service() -> int:
    if not is_admin():
        print("[*] Requesting Administrator approval to remove background service...")
        if _elevate_self(["--uninstall-service"]):
            return 0
        print("[-] Elevation cancelled or failed.")
        return 1

    subprocess.run(["schtasks", "/End", "/TN", TASK_NAME], capture_output=True, text=True, timeout=6)
    stopped = _stop_running_shields()
    res = subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, text=True, timeout=10)
    if res.returncode == 0:
        print(f"[+] Uninstalled background service '{TASK_NAME}' and stopped {stopped} process(es).")
        return 0
    print(f"[-] Could not remove task '{TASK_NAME}': {(res.stderr or res.stdout).strip()}")
    return 1


def print_service_status() -> int:
    running = False
    handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    err = ctypes.get_last_error()
    if handle:
        if err == ERROR_ALREADY_EXISTS:
            running = True
        kernel32.CloseHandle(handle)

    task_res = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME], capture_output=True, text=True, timeout=6)
    registered = (task_res.returncode == 0)
    print(f"SpectreKernel BadUSB Shield Active in Memory : {running}")
    print(f"Silent Startup Service Registered           : {registered} ({TASK_NAME})")
    print(f"Background Log File                         : {SHIELD_LOG_FILE}")
    return 0


def _show_command_guard_dialog(verdict: CommandVerdict):
    """Displays a non-blocking alert when a malicious command is stopped Pre-ENTER."""
    if tk is None:
        return

    root = tk.Tk()
    root.title("SpectreKernel - Command Blocked Pre-ENTER")
    root.attributes("-topmost", True)
    root.configure(bg="#0f172a")
    root.resizable(False, False)

    preview = verdict.redacted_command or sanitize_command_for_log(verdict.raw_command, max_len=260)
    ml_str = f"{verdict.ml_score * 100:.1f}%" if verdict.ml_score is not None else "N/A (script file)"
    lines = [
        f"Window / Context : {verdict.target_window or 'Terminal'}",
        f"Heuristic Risk   : {verdict.heuristic_risk * 100:.1f}% | Measured Latency: {verdict.latency_ms:.2f}ms",
        f"Raw CLI ML       : {ml_str} | Coverage: {verdict.analysis_coverage}",
        f"Triggered Rules  : {', '.join(verdict.rule_hits) or 'None'}",
        f"Reason(s)        : {'; '.join(verdict.reasons[:3]) or 'Suspicious script pattern'}",
        f"Blocked Command  : {preview}",
    ]
    if verdict.target_file:
        lines.insert(1, f"Script File      : {verdict.target_file}")
    if verdict.decoded_payloads:
        dec_prev = sanitize_command_for_log(verdict.decoded_payloads[0], max_len=180)
        lines.append(f"Decoded Base64   : {dec_prev}")

    tk.Label(
        root,
        text="MALICIOUS TERMINAL COMMAND BLOCKED BEFORE EXECUTION",
        font=("Segoe UI", 10, "bold"),
        fg="#f87171",
        bg="#0f172a",
        padx=16,
        pady=10,
    ).pack(anchor="w")

    tk.Label(
        root,
        text="\n".join(lines),
        justify="left",
        font=("Consolas", 9),
        fg="#e2e8f0",
        bg="#1e293b",
        padx=14,
        pady=10,
        wraplength=560,
    ).pack(fill="x", padx=16, pady=4)

    btn_frame = tk.Frame(root, bg="#0f172a", padx=16, pady=12)
    btn_frame.pack(fill="x")

    tk.Button(
        btn_frame,
        text="Keep Blocked & Dismiss",
        command=root.destroy,
        bg="#dc2626",
        fg="white",
        font=("Segoe UI", 9, "bold"),
        padx=12,
        pady=6,
    ).pack(side="left", padx=4)

    def _allow_once():
        if command_guard is not None:
            command_guard.allow_once(
                verdict.raw_command,
                target_file=verdict.target_file,
                expected_hwnd=verdict.hwnd or None,
                expected_cwds=verdict.search_dirs or None,
            )
        emit_security_audit_event(
            source="PreEnterCommandGuard",
            decision="ALLOW_ONCE_GRANTED",
            rule_hits=verdict.rule_hits,
            target_window=verdict.target_window,
            target_file=verdict.target_file,
            raw_command="",
            reasons=["User authorized one-time execution via dialog"],
            include_command=False,
        )
        root.destroy()

    tk.Button(
        btn_frame,
        text="Allow Once (Next ENTER)",
        command=_allow_once,
        bg="#d97706",
        fg="white",
        font=("Segoe UI", 9, "bold"),
        padx=12,
        pady=6,
    ).pack(side="right", padx=4)

    root.mainloop()


def _command_alert_worker():
    """Handles logging, Run-dialog suppression, and dashboard telemetry off the hook thread."""
    while True:
        verdict = command_alert_queue.get()
        try:
            ts = time.strftime("%H:%M:%S")
            cmd_disp = _safe_command_preview(verdict.raw_command, verdict.target_window)
            ml_str = f"{verdict.ml_score * 100:.1f}%" if verdict.ml_score is not None else "N/A"
            print(f"\n[!] 🚨 [{ts}] PRE-ENTER COMMAND BLOCKED ({verdict.target_window})!", flush=True)
            print(f"    ├─ Command   : {cmd_disp}", flush=True)
            if verdict.target_file:
                print(f"    ├─ Script    : {verdict.target_file} ({verdict.analysis_coverage})", flush=True)
            if verdict.decoded_payloads and _audit_include_command_enabled():
                print(f"    ├─ Decoded   : {sanitize_command_for_log(verdict.decoded_payloads[0], max_len=160)}", flush=True)
            print(f"    ├─ Risk/ML   : Risk={verdict.heuristic_risk * 100:.1f}% | RawML={ml_str} | Latency={verdict.latency_ms:.2f}ms", flush=True)
            print(f"    ├─ Rules     : {', '.join(verdict.rule_hits) or 'None'}", flush=True)
            print(f"    └─ Reason(s) : {'; '.join(verdict.reasons)}", flush=True)

            if verdict.target_window == "Windows Run (#32770)":
                neutralize_windows_run_dialog()
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
            desc_prefix = f"Script {os.path.basename(verdict.target_file)} blocked" if verdict.target_file else "Pre-ENTER blocked"
            desc_detail = cmd_disp[:140] if _audit_include_command_enabled() else (verdict.analysis_coverage or "Pre-ENTER")
            send_alert_to_dashboard(
                attack_desc=f"{desc_prefix} (Risk {verdict.heuristic_risk * 100:.0f}%): {desc_detail}",
                speed_wpm=0,
                name="Pre-ENTER Malicious Command / Script Blocked",
                rule_id=",".join(verdict.rule_hits) or "RULE_003_PRE_ENTER_COMMAND_GUARD",
                target=verdict.target_file or verdict.target_window or "Terminal",
                action="ENTER SWALLOWED (NOT EXECUTED)",
                latency_us=verdict.latency_ms * 1000.0,
                decision=verdict.decision or verdict.action,
                ml_score=verdict.ml_score,
                heuristic_risk=verdict.heuristic_risk,
                analysis_coverage=verdict.analysis_coverage,
                pre_execution_prevented=bool(getattr(verdict, "pre_execution_prevented", True)),
                prevention_stage=getattr(verdict, "prevention_stage", "PRE_EXECUTION_ENTER_SWALLOWED"),
            )
            if gui_prompts_enabled:
                try:
                    approval_queue.put_nowait(("COMMAND", verdict))
                except queue.Full:
                    pass
        except Exception:
            pass
        finally:
            command_alert_queue.task_done()


def _approval_prompt_worker():
    while True:
        kind, payload = approval_queue.get()
        try:
            if kind == "COMMAND":
                if gui_prompts_enabled and tk is not None:
                    _show_command_guard_dialog(payload)
            else:
                desc, status, pnp_disabled = payload
                still_relevant = True if trust_monitor is None else trust_monitor.is_instance_present_or_quarantined(desc)
                if gui_prompts_enabled and tk is not None and still_relevant:
                    _show_mouse_approval_dialog(desc, status, pnp_disabled)
        except Exception as exc:
            print(f"[!] Approval prompt worker error ({kind}): {type(exc).__name__}: {exc}", flush=True)
        finally:
            approval_queue.task_done()


def _on_untrusted_hardware(desc: DeviceDescriptor, status: str, pnp_disabled: bool):
    if process_guard is not None:
        process_guard.note_suspicious_input(f"untrusted_{desc.device_kind.lower()}")
    timestamp = time.strftime("%H:%M:%S")
    if pnp_disabled:
        mode = "PnP Device Disabled (Admin)"
    elif desc.device_kind == "KEYBOARD":
        mode = "Software Input Quarantine (WH_KEYBOARD_LL)"
    else:
        mode = "Alert Open (Clicking Block triggers Admin PnP Quarantine)"
    print(f"\n[!] 🚨 [{timestamp}] UNTRUSTED {desc.transport} {desc.device_kind} DETECTED!", flush=True)
    print(f"    ├─ Name: {desc.friendly_name}", flush=True)
    print(f"    ├─ VID:PID: {desc.vid_pid or 'N/A'} | Status: {status}", flush=True)
    print(f"    ├─ Instance: {desc.instance_id}", flush=True)
    print(f"    └─ Quarantine: {mode}", flush=True)

    try:
        winsound.MessageBeep(winsound.MB_ICONHAND)
    except Exception:
        pass

    emit_security_audit_event(
        source="HardwareTrustMonitor",
        decision="QUARANTINE",
        rule_hits=["RULE_002_UNTRUSTED_HARDWARE_DEVICE"],
        heuristic_risk=0.95 if desc.device_kind == "KEYBOARD" else 0.70,
        analysis_coverage="WIN32_RAWINPUT_PNP_ALLOWLIST",
        target_window=desc.transport,
        target_file=desc.instance_id,
        reasons=[f"{desc.friendly_name} ({desc.vid_pid or 'N/A'}) status={status} mode={mode}"],
    )

    send_alert_to_dashboard(
        attack_desc=f"Untrusted {desc.transport} {desc.device_kind} quarantined: {desc.friendly_name} ({desc.vid_pid or 'N/A'})",
        speed_wpm=0,
        name=f"Untrusted {desc.transport} {desc.device_kind}",
        rule_id="RULE_002_UNTRUSTED_HARDWARE_DEVICE",
        target=desc.instance_id,
        action=f"QUARANTINED ({mode})",
        decision="QUARANTINE",
        heuristic_risk=0.95 if desc.device_kind == "KEYBOARD" else 0.70,
        analysis_coverage="WIN32_RAWINPUT_PNP_ALLOWLIST",
    )

    if gui_prompts_enabled:
        try:
            approval_queue.put_nowait(("DEVICE", (desc, status, pnp_disabled)))
        except queue.Full:
            pass


def _on_runtime_correlation_alert(alert: CorrelationAlert):
    """Observation-only Phase 3A WARN logger for HID_ARRIVAL_SHELL_SPAWN."""
    dev_id = alert.device.get("device_id", "")
    vid_pid = alert.device.get("vid_pid", "") or "N/A"
    timestamp = time.strftime("%H:%M:%S")
    print(
        f"\n[!] ⚠️ [{timestamp}] [OBSERVATION_ONLY WARN] HID_ARRIVAL_SHELL_SPAWN: "
        f"untrusted={vid_pid} -> {alert.image} (pid={alert.pid}, parent={alert.parent}, "
        f"delta_ms={alert.delta_ms}, source={alert.source})",
        flush=True,
    )
    enqueue_security_audit_event(
        source="RuntimeTelemetryMonitor",
        decision="WARN",
        rule_hits=["HID_ARRIVAL_SHELL_SPAWN"],
        heuristic_risk=0.60,
        analysis_coverage=alert.source,
        target_window=alert.parent,
        target_file=alert.image,
        raw_command="",
        reasons=[
            f"Untrusted {alert.device.get('device_kind', 'KEYBOARD')} ({vid_pid}) "
            f"followed by {alert.image} (pid={alert.pid}, parent={alert.parent}, delta_ms={alert.delta_ms})"
        ],
        pid=alert.pid,
        extra={"correlation": alert.to_dict()},
        include_command=False,
    )
    send_alert_to_dashboard(
        attack_desc=(
            f"Observation-only WARN: untrusted keyboard arrival ({vid_pid}) "
            f"followed by {alert.image} after {alert.delta_ms} ms"
        ),
        speed_wpm=0,
        name="HID_ARRIVAL_SHELL_SPAWN",
        rule_id="HID_ARRIVAL_SHELL_SPAWN",
        target=f"{alert.image} (pid={alert.pid}, parent={alert.parent}, dev={dev_id})",
        action="WARN (OBSERVATION_ONLY)",
        pid=alert.pid,
        decision="WARN",
        heuristic_risk=0.60,
        analysis_coverage=alert.source,
        enforcement_status="OBSERVED_ONLY",
        dedup_key=f"hid_corr:{dev_id}:{alert.image}",
        pre_execution_prevented=False,
        prevention_stage="OBSERVATION_ONLY",
    )


def _on_runtime_behavior_alert(alert: BehaviorAlert):
    """Observation-only Phase 3B WARN logger for FS/Registry/Network runtime correlations."""
    timestamp = time.strftime("%H:%M:%S")
    sigs = "+".join(alert.correlated_signals) or alert.rule_id
    print(
        f"\n[!] ⚠️ [{timestamp}] [OBSERVATION_ONLY WARN] {alert.rule_id}: "
        f"{alert.summary} (pid={alert.pid}, image={alert.image or 'N/A'}, target={alert.target}, "
        f"signals={sigs}, source={alert.source})",
        flush=True,
    )
    enqueue_security_audit_event(
        source="RuntimeBehaviorMonitor",
        decision="WARN",
        rule_hits=[alert.rule_id],
        heuristic_risk=alert.severity_score,
        analysis_coverage=alert.source,
        target_window=alert.image,
        target_file=alert.target,
        raw_command="",
        reasons=[alert.summary],
        pid=alert.pid,
        extra={"behavior_alert": alert.to_dict()},
        include_command=False,
    )
    send_alert_to_dashboard(
        attack_desc=f"Observation-only WARN: {alert.summary}",
        speed_wpm=0,
        name=alert.event_type,
        rule_id=alert.rule_id,
        target=alert.target or (alert.image or "runtime_behavior"),
        action="WARN (OBSERVATION_ONLY)",
        pid=alert.pid,
        decision="WARN",
        heuristic_risk=alert.severity_score,
        analysis_coverage=alert.source,
        enforcement_status="OBSERVED_ONLY",
        dedup_key=f"beh_{alert.rule_id}:{alert.target or alert.image}",
        pre_execution_prevented=False,
        prevention_stage="OBSERVATION_ONLY",
    )


def _on_ransomware_alert(alert: RansomwareAssessment):
    """Observation-only Phase 4 multi-signal ransomware indicator logger."""
    timestamp = time.strftime("%H:%M:%S")
    sigs = "+".join(alert.active_signals) or alert.tier
    print(
        f"\n[!] ⚠️ [{timestamp}] [OBSERVATION_ONLY WARN] {alert.tier}: "
        f"{alert.summary} (zone={alert.zone}, pid={alert.pid}, attr={alert.pid_attribution}, signals={sigs})",
        flush=True,
    )
    enqueue_security_audit_event(
        source="RansomwareBehaviorDetector",
        decision="WARN",
        rule_hits=[alert.rule_id],
        heuristic_risk=alert.heuristic_score,
        analysis_coverage=f"MULTI_SIGNAL:{alert.pid_attribution}",
        target_window=alert.image,
        target_file=alert.zone,
        raw_command="",
        reasons=[alert.summary],
        pid=alert.pid,
        extra={"ransomware_alert": alert.to_dict()},
        include_command=False,
    )
    send_alert_to_dashboard(
        attack_desc=f"Observation-only WARN: {alert.summary}",
        speed_wpm=0,
        name=alert.event_type,
        rule_id=alert.rule_id,
        target=alert.zone or "user_files",
        action="WARN (OBSERVATION_ONLY)",
        pid=alert.pid,
        decision="WARN",
        heuristic_risk=alert.heuristic_score,
        analysis_coverage=f"MULTI_SIGNAL:{alert.pid_attribution}",
        enforcement_status="OBSERVED_ONLY",
        dedup_key=f"rw_{alert.tier}:{alert.zone}:{alert.image}",
        pre_execution_prevented=False,
        prevention_stage="OBSERVATION_ONLY",
    )


# ---------------------------------------------------------------------------
# Main Hook Server Loop
# ---------------------------------------------------------------------------
def main():
    global trust_store, trust_monitor, command_guard, process_guard, gui_prompts_enabled, _main_hook_tid

    parser = argparse.ArgumentParser(description="SpectreKernel Windows BadUSB & Device Trust Shield")
    parser.add_argument("--no-gui", action="store_true", help="Disable mouse-clickable approval popups")
    parser.add_argument("--no-pnp", action="store_true", help="Disable Admin pnputil device disabling")
    parser.add_argument("--monitor-mice", action="store_true", help="Prompt on external mouse/dongle insertion without locking keyboard or touchpad")
    parser.add_argument("--background", action="store_true", help="Redirect logs to file for silent background execution")
    parser.add_argument("--install-service", action="store_true", help="Install silent auto-start background service (Highest privileges)")
    parser.add_argument("--no-start", action="store_true", help="Used with --install-service to skip immediate start")
    parser.add_argument("--uninstall-service", action="store_true", help="Stop and remove the silent auto-start background service")
    parser.add_argument("--status", action="store_true", help="Check whether the background shield is active")
    parser.add_argument("--store", default=None, help="Path to trusted_devices.json")
    args = parser.parse_args()

    if args.status:
        sys.exit(print_service_status())
    if args.install_service:
        sys.exit(
            install_background_service(
                start_now=(not args.no_start),
                monitor_mice=args.monitor_mice,
                store_path=args.store,
            )
        )
    if args.uninstall_service:
        sys.exit(uninstall_background_service())

    log_fp = _configure_background_logging(force_file=args.background)

    mutex_handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    if mutex_handle and ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        print("[*] SpectreKernel BadUSB Shield is already running in the background. Exiting duplicate instance.")
        kernel32.CloseHandle(mutex_handle)
        if log_fp:
            log_fp.close()
        sys.exit(0)

    gui_prompts_enabled = not args.no_gui
    shared_allow_broker = AllowOnceBroker(on_spawn_grace_armed=send_allow_once_arm_to_daemon)
    command_guard = PreEnterCommandGuard(
        enable_file_guard=True,
        on_command_evaluated=_on_command_evaluated,
        allow_once_broker=shared_allow_broker,
        on_process_grace_armed=send_allow_once_arm_to_daemon,
    )
    # Dedicated worker-side guard avoids shared mutable state while sharing AllowOnceBroker
    process_command_guard = PreEnterCommandGuard(
        enable_file_guard=True,
        allow_once_broker=shared_allow_broker,
    )
    process_guard = WindowsProcessGuard(
        command_guard=process_command_guard,
        on_threat_killed=_on_rogue_process_killed,
        on_threat_warn=_on_rogue_process_warn,
        poll_interval_sec=0.10,
    )
    behavior_monitor = RuntimeBehaviorMonitor(
        on_alert=_on_runtime_behavior_alert,
        on_ransomware_alert=_on_ransomware_alert,
    )
    runtime_telemetry = RuntimeTelemetryMonitor(
        on_alert=_on_runtime_correlation_alert,
        allow_etw=True,
        on_process_spawn=behavior_monitor.on_process_spawn,
        on_device_arrival_event=behavior_monitor.on_device_arrival,
    )
    trust_store = TrustedDeviceStore(args.store or get_default_trust_file())
    trust_monitor = HardwareTrustMonitor(
        store=trust_store,
        on_untrusted_device=_on_untrusted_hardware,
        on_device_removed=_on_device_removed,
        on_wake_or_unlock=_on_wake_or_unlock,
        on_device_arrival=runtime_telemetry.on_device_trust_event,
        auto_pnp_disable=(not args.no_pnp),
        monitor_mice=args.monitor_mice,
    )

    print(f"""
=============================================================================
🛡️ SPECTRE HOST SHIELD v2.0 | STEP 3 DEFENSE ACTIVE
=============================================================================
[*] Time: {time.strftime('%Y-%m-%d %H:%M:%S')} | Admin PnP Quarantine: {is_admin() and not args.no_pnp} | Mouse Rule: {args.monitor_mice}
[*] Trust Allowlist: {trust_store.store_path}
[*] Pre-ENTER Model: loaded={command_guard.classifier.loaded} ({len(command_guard.classifier.weights)} features)
[*] Defense Layers:
    1. Hardware Trust (Raw Input hDevice + USB/BT/ACPI PnP Parent Check)
    2. Pre-ENTER Command + Static Script Guard (PS AST / Python AST / WSH & Batch Lexical)
    3. Keystroke Burst Guard (<30ms median / alternating-cadence filter)
    4. 100ms PID-Diff Process WatchGuard (Decoded LOLBins + C2 Socket Trap)
    5. Sleep/Wake & Session-Unlock Auto-Rehook + Device Re-Audit
    6. Authenticated Telemetry: http://localhost:5001/api/v1/event
-----------------------------------------------------------------------------
Scanning attached devices (external USB/BT devices require explicit trust)...
""")

    threading.Thread(target=_remediation_worker, daemon=True, name="spectre-remediation").start()
    threading.Thread(target=_command_alert_worker, daemon=True, name="spectre-cmd-alert").start()
    threading.Thread(target=_approval_prompt_worker, daemon=True, name="spectre-approval-ui").start()
    threading.Thread(target=run_suppression_loop, daemon=True, name="spectre-run-suppressor").start()

    process_guard.start()
    runtime_source = runtime_telemetry.start()
    behavior_sources = behavior_monitor.start()
    print(f"[*] Phase 3A Runtime Telemetry active source: {runtime_source} ({runtime_telemetry.etw_reason})", flush=True)
    print(
        f"[*] Phase 3B Runtime Behavior active sources (observation-only): "
        f"fs={behavior_sources['fs']}, reg={behavior_sources['registry']}, net={behavior_sources['network']}",
        flush=True,
    )
    print(
        f"[*] Phase 4 Ransomware Detector active: {behavior_monitor.ransomware_detector is not None} (observation-only, multi-signal)",
        flush=True,
    )
    trust_monitor.start()
    findings = trust_monitor.scan_initial_devices()
    for desc, status in findings:
        print(f"  [{status:<14}] {desc.device_kind:<8} | {desc.transport:<9} | {desc.vid_pid or 'N/A':<9} | {desc.friendly_name}")

    _main_hook_tid = kernel32.GetCurrentThreadId()
    hook_callback = HOOKPROC(low_level_keyboard_handler)
    hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, hook_callback, 0, 0)

    if not hook:
        err = ctypes.get_last_error()
        print(f"[-] Error installing Windows hook: Error Code {err}")
        trust_monitor.stop()
        if mutex_handle:
            kernel32.CloseHandle(mutex_handle)
        sys.exit(1)

    print("[+] Windows WH_KEYBOARD_LL + Raw Input Device Monitor Active.", flush=True)

    try:
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_APP_REHOOK:
                if hook:
                    user32.UnhookWindowsHookEx(hook)
                hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, hook_callback, 0, 0)
                print(f"[*] Refreshed WH_KEYBOARD_LL hook (handle={hook}).", flush=True)
                continue
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    except KeyboardInterrupt:
        print("\n[*] Unhooking Windows input listener...")
    finally:
        process_guard.stop()
        runtime_telemetry.stop()
        behavior_monitor.stop()
        trust_monitor.stop()
        if hook:
            user32.UnhookWindowsHookEx(hook)
        if mutex_handle:
            kernel32.CloseHandle(mutex_handle)
        print("[+] Spectre Host Shield Cleanly Detached.", flush=True)
        if log_fp:
            sys.stdout = sys.__stdout__
            sys.stderr = sys.__stderr__
            log_fp.close()

if __name__ == "__main__":
    main()
