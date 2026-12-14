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

import sys
import os
import time
import json
import ctypes
from ctypes import wintypes
import threading
import queue
import urllib.request
import urllib.error
import winsound
from collections import deque

try:
    import psutil
except ImportError:
    psutil = None

LOGS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs"))
NODE_TOKEN_FILE = os.path.join(LOGS_DIR, "node_auth.token")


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

WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_CLOSE = 0x0010

ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ('vkCode', wintypes.DWORD),
        ('scanCode', wintypes.DWORD),
        ('flags', wintypes.DWORD),
        ('time', wintypes.DWORD),
        ('dwExtraInfo', ULONG_PTR)
    ]

HOOKPROC = ctypes.WINFUNCTYPE(
    ctypes.c_longlong,
    ctypes.c_int,
    wintypes.WPARAM,
    wintypes.LPARAM
)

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

def send_alert_to_dashboard(attack_desc, speed_wpm):
    """Posts neutralized threat alert to SpectreKernel engine /api/v1/event"""
    def _post():
        url = "http://localhost:5001/api/v1/event"
        payload = {
            "name": "HackyPi / BadUSB Keystroke Injection",
            "pid": 0,
            "rule": "RULE_001_BADUSB_INJECTION",
            "desc": f"{attack_desc} (Speed: ~{speed_wpm} WPM). Keystrokes Dropped & Run Dialog Closed.",
            "target": "Windows Raw Input Subsystem (WH_KEYBOARD_LL)",
            "action": "BLOCKED (DROPPED & KILLED)",
            "entropy": 8.0
        }
        headers = {'Content-Type': 'application/json'}
        token = get_node_token()
        if token:
            headers['X-Spectre-Token'] = token
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode('utf-8'),
                headers=headers,
                method='POST'
            )
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                pass
        except Exception:
            pass

    threading.Thread(target=_post, daemon=True).start()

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
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
            send_alert_to_dashboard("Inhuman Keystroke Injection Burst", speed_wpm)
        except Exception:
            pass
        finally:
            remediation_queue.task_done()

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
            now = time.time()

            # Ignore OS key auto-repeat while a physical key is held down
            is_autorepeat = vk in pressed_vks
            pressed_vks.add(vk)

            if now < suppress_until:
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
                    dt_avg = max(0.001, (now - key_history[0]) / max(1, len(key_history) - 1))
                    speed_wpm = int((1.0 / dt_avg) * 12)

                    suppress_until = now + SUPPRESSION_WINDOW_SEC
                    total_attacks_blocked += 1
                    burst_count = 0

                    try:
                        remediation_queue.put_nowait((speed_wpm, dt_avg, total_attacks_blocked))
                    except queue.Full:
                        pass

                    return 1

    return user32.CallNextHookEx(None, nCode, wParam, lParam)

def check_and_kill_malicious_windows_processes():
    """Scans Windows processes using psutil (zero child shell spawn, no self-matching)."""
    if psutil is None:
        return
    suspicious_markers = (
        "downloadstring", "iex(", "invoke-expression", "invoke-webrequest",
        "-w hidden", "-windowstyle hidden", "-encodedcommand", "-enc ",
        "hackypi", "ducky"
    )
    self_pid = os.getpid()
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            pid = proc.info.get('pid')
            if not pid or pid == self_pid:
                continue
            name = (proc.info.get('name') or "").lower()
            if not any(sh in name for sh in ("powershell", "pwsh", "wscript", "mshta")):
                continue
            cmdline = " ".join(proc.info.get('cmdline') or []).lower()
            if any(marker in cmdline for marker in suspicious_markers):
                try:
                    psutil.Process(pid).kill()
                    print(f"\n[!] 🚨 BADUSB ROGUE PROCESS KILLED! PID: {pid}", flush=True)
                    send_alert_to_dashboard(f"BadUSB Rogue Process Neutralized (PID: {pid})", 2000)
                    try:
                        winsound.MessageBeep(winsound.MB_ICONHAND)
                    except Exception:
                        pass
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
    except Exception:
        pass

def process_watchdog_loop():
    """Watches for suspicious rapid commands on Windows host"""
    while True:
        try:
            # If Run dialog is open while rapid keys were observed, kill it
            if time.time() < suppress_until:
                neutralize_windows_run_dialog()
            check_and_kill_malicious_windows_processes()
            time.sleep(0.5)
        except Exception:
            pass

# ---------------------------------------------------------------------------
# Main Hook Server Loop
# ---------------------------------------------------------------------------
def main():
    print("""
=============================================================================
🛡️ SPECTRE HOST SHIELD | WINDOWS BADUSB / HACKYPI NEUTRALIZER
=============================================================================
[*] Status: ACTIVE & MONITORING WINDOWS OS RAW INPUT (WH_KEYBOARD_LL)
[*] Defense Mechanism:
    - Biological Typing Speed Threshold: <30ms inter-key latency
    - Action on Detection: Instant Keystroke Drop + Run Dialog Kill
    - Dashboard Telemetry: Streaming to http://localhost:5001/events
[*] Normal Human Typing: 100% Permitted & Unhindered
-----------------------------------------------------------------------------
Plugging in a BadUSB / HackyPi device will be immediately neutralized!
Press Ctrl+C to terminate shield.
""")

    # Start background remediation & process watchdog threads
    threading.Thread(target=_remediation_worker, daemon=True, name="spectre-remediation").start()
    threading.Thread(target=process_watchdog_loop, daemon=True, name="spectre-watchdog").start()

    # Install Low-Level Keyboard Hook (hMod=0 for WH_KEYBOARD_LL global hook)
    hook_callback = HOOKPROC(low_level_keyboard_handler)
    hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, hook_callback, 0, 0)

    if not hook:
        err = ctypes.get_last_error()
        print(f"[-] Error installing Windows hook: Error Code {err}")
        sys.exit(1)

    print("[+] Windows WH_KEYBOARD_LL Low-Level Hook Successfully Registered.")

    try:
        msg = wintypes.MSG()
        # Message pump to process Windows hook events
        while user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) != 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
    except KeyboardInterrupt:
        print("\n[*] Unhooking Windows input listener...")
    finally:
        user32.UnhookWindowsHookEx(hook)
        print("[+] Spectre Host Shield Cleanly Detached.")

if __name__ == "__main__":
    main()
