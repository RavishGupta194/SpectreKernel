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
import ctypes
from ctypes import wintypes
import threading
import queue
import urllib.request
import urllib.error
import winsound
from xml.sax.saxutils import escape as xml_escape
from collections import deque

try:
    import psutil
except ImportError:
    psutil = None

try:
    import tkinter as tk
except ImportError:
    tk = None

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from command_guard import CommandVerdict, PreEnterCommandGuard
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
TASK_NAME = "SpectreKernelBadUSBShield"
MUTEX_NAME = r"Local\SpectreKernelBadUSBShield"
WM_APP_REHOOK = 0x8001
ERROR_ALREADY_EXISTS = 183


def _configure_background_logging(force_file=False):
    """Redirects stdout/stderr to a size-capped log file when running windowless via pythonw.exe."""
    if not force_file and sys.stdout is not None and sys.stderr is not None:
        return None
    os.makedirs(LOGS_DIR, exist_ok=True)
    try:
        if os.path.exists(SHIELD_LOG_FILE) and os.path.getsize(SHIELD_LOG_FILE) > 2 * 1024 * 1024:
            with open(SHIELD_LOG_FILE, "w", encoding="utf-8") as f:
                f.write("[*] Rotated badusb_shield.log (>2MB)\n")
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

user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
user32.CallNextHookEx.restype = LRESULT
user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
user32.UnhookWindowsHookEx.restype = wintypes.BOOL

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
_active_prompt = {"root": None, "instance_id": None}
_main_hook_tid = 0

def send_alert_to_dashboard(
    attack_desc,
    speed_wpm,
    name="HackyPi / BadUSB Keystroke Injection",
    rule_id="RULE_001_BADUSB_INJECTION",
    target="Windows Raw Input Subsystem (WH_KEYBOARD_LL)",
    action="BLOCKED (DROPPED & KILLED)",
    pid=0,
):
    """Posts neutralized threat alert to SpectreKernel engine /api/v1/event"""
    def _post():
        url = "http://localhost:5001/api/v1/event"
        payload = {
            "name": name,
            "pid": int(pid or 0),
            "rule": rule_id,
            "desc": f"{attack_desc} (Speed: ~{speed_wpm} WPM)." if speed_wpm else attack_desc,
            "target": target,
            "action": action,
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

            if pressed_vks and len(key_history) > 0 and (now - key_history[-1]) > 2.0:
                # Clear stale key-down states missed across UAC/LockScreen focus transitions
                pressed_vks.clear()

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
                    now=time.monotonic(),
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
                    dt_avg = max(0.001, (now - key_history[0]) / max(1, len(key_history) - 1))
                    speed_wpm = int((1.0 / dt_avg) * 12)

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

def _on_rogue_process_killed(threat: ProcessThreat):
    """Alert and dashboard dispatch when Step 3 WindowsProcessGuard neutralizes a rogue spawn."""
    ts = time.strftime("%H:%M:%S")
    print(f"\n[!] 🚨 [{ts}] ROGUE PROCESS / LOLBIN NEUTRALIZED! ({threat.name}, PID: {threat.pid})", flush=True)
    if threat.parent_name:
        print(f"    ├─ Parent    : {threat.parent_name} (PPID {threat.ppid})", flush=True)
    if threat.target_file:
        print(f"    ├─ Script    : {threat.target_file}", flush=True)
    if threat.c2_remote:
        print(f"    ├─ C2 Remote : {threat.c2_remote}", flush=True)
    print(f"    ├─ Cmdline   : {threat.cmdline[:180]}", flush=True)
    print(f"    └─ Reason(s) : {'; '.join(threat.reasons)}", flush=True)
    try:
        winsound.MessageBeep(winsound.MB_ICONHAND)
    except Exception:
        pass
    target_info = threat.c2_remote or threat.target_file or threat.name
    send_alert_to_dashboard(
        attack_desc=f"{'; '.join(threat.reasons[:2])}: {threat.cmdline[:120]}",
        speed_wpm=0,
        name=f"Rogue Process Neutralized ({threat.name})",
        rule_id="RULE_004_ROGUE_PROCESS_SPAWN",
        target=target_info,
        action="PROCESS TREE TERMINATED",
        pid=threat.pid,
    )


def run_suppression_loop():
    """Continuously closes Windows Run (#32770) during active keystroke suppression windows."""
    while True:
        try:
            if time.time() < suppress_until:
                neutralize_windows_run_dialog()
            time.sleep(0.25)
        except Exception:
            pass

def _show_mouse_approval_dialog(desc: DeviceDescriptor, status: str, pnp_disabled: bool):
    """
    Displays a mouse/touchpad-clickable approval window for an untrusted external device.
    Never requires keyboard input so users can approve/block even while keyboard lock is active.
    """
    if tk is None or trust_monitor is None:
        return

    clone_risk = trust_store.has_vid_pid_clone_risk(desc) if trust_store else False
    root = tk.Tk()
    root.title("SpectreKernel - Untrusted Hardware Quarantined")
    root.attributes("-topmost", True)
    root.configure(bg="#0f172a")
    root.resizable(False, False)

    lines = [
        f"Device: {desc.friendly_name}",
        f"Kind / Bus: {desc.device_kind} via {desc.transport}",
        f"VID:PID: {desc.vid_pid or 'N/A'} | Status: {status}",
        f"Instance ID: {desc.instance_id}",
    ]
    if pnp_disabled:
        lines.append("Quarantine Mode: Hardware HID driver disabled via pnputil (Admin).")
    elif desc.device_kind == "KEYBOARD":
        lines.append("Quarantine Mode: Software keyboard input lockdown active (use mouse/touchpad).")
    elif desc.device_kind == "MOUSE":
        if not is_admin() and trust_monitor.auto_pnp_disable:
            lines.append("Mouse Monitor Mode: Built-in touchpad & keyboard stay active. Clicking Block asks UAC to disable this mouse driver.")
        elif not trust_monitor.auto_pnp_disable:
            lines.append("Mouse Monitor Mode (--no-pnp): Alert/logging only; PnP driver block is disabled.")
        else:
            lines.append("Mouse Monitor Mode (Admin): Clicking Block disables this mouse driver immediately.")
    if clone_risk:
        lines.append("WARNING: VID:PID matches another enrolled USB device (possible clone or port swap)!")
    if desc.device_kind == "USB_NET":
        lines.append("WARNING: Unexpected USB Network Adapter (possible Bash Bunny / LAN Turtle)!")

    tk.Label(
        root,
        text="UNTRUSTED EXTERNAL HARDWARE DETECTED",
        font=("Segoe UI", 11, "bold"),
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
        wraplength=540,
    ).pack(fill="x", padx=16, pady=4)

    btn_frame = tk.Frame(root, bg="#0f172a", padx=16, pady=12)
    btn_frame.pack(fill="x")

    buttons = []

    def _set_buttons_state(state: str):
        for btn in buttons:
            try:
                btn.config(state=state)
            except Exception:
                pass

    def _choose(allow: bool, persist: bool):
        _set_buttons_state("disabled")
        if not allow and persist:
            status_lbl.config(
                text="Applying PnP quarantine (click YES on UAC prompt if shown)...",
                fg="#fbbf24",
            )

            def _block_worker():
                ok, msg = trust_monitor.apply_user_decision(
                    desc,
                    allow=False,
                    persist=True,
                    prompt_uac=trust_monitor.auto_pnp_disable,
                )

                def _finish_block():
                    if ok:
                        print(
                            f"[+] Hardware PnP driver disabled: {desc.instance_id}\n"
                            f"    To re-enable later: python windows_agent\\device_trust.py --enable \"{desc.instance_id}\"",
                            flush=True,
                        )
                        root.destroy()
                    elif desc.device_kind == "KEYBOARD":
                        print(f"[*] Keyboard kept in WH_KEYBOARD_LL software lockdown ({msg}).", flush=True)
                        root.destroy()
                    else:
                        _set_buttons_state("normal")
                        status_lbl.config(
                            text=f"Driver NOT blocked ({msg}). Click 'Block / Quarantine' and approve UAC, or [X] to dismiss.",
                            fg="#f87171",
                        )

                try:
                    root.after(0, _finish_block)
                except Exception:
                    pass

            threading.Thread(target=_block_worker, daemon=True, name="spectre-uac-block").start()
            return

        if allow:
            status_lbl.config(text="Applying trust decision...", fg="#38bdf8")

        def _allow_worker():
            ok, msg = trust_monitor.apply_user_decision(
                desc,
                allow=allow,
                persist=persist,
                prompt_uac=(allow and trust_monitor.auto_pnp_disable),
            )

            def _finish_allow():
                if allow and not ok:
                    _set_buttons_state("normal")
                    status_lbl.config(
                        text=f"Saved trust, but PnP re-enable failed ({msg}).",
                        fg="#f87171",
                    )
                else:
                    root.destroy()

            try:
                root.after(0, _finish_allow)
            except Exception:
                pass

        threading.Thread(target=_allow_worker, daemon=True, name="spectre-allow-decision").start()

    b_block = tk.Button(
        btn_frame,
        text="Block / Quarantine",
        command=lambda: _choose(False, True),
        bg="#dc2626",
        fg="white",
        font=("Segoe UI", 9, "bold"),
        padx=10,
        pady=6,
    )
    b_block.pack(side="left", padx=4)
    buttons.append(b_block)

    b_sess = tk.Button(
        btn_frame,
        text="Allow Until Unplug",
        command=lambda: _choose(True, False),
        bg="#d97706",
        fg="white",
        font=("Segoe UI", 9, "bold"),
        padx=10,
        pady=6,
    )
    b_sess.pack(side="left", padx=4)
    buttons.append(b_sess)

    b_trust = tk.Button(
        btn_frame,
        text="Trust Permanently",
        command=lambda: _choose(True, True),
        bg="#059669",
        fg="white",
        font=("Segoe UI", 9, "bold"),
        padx=10,
        pady=6,
    )
    b_trust.pack(side="right", padx=4)
    buttons.append(b_trust)

    def _on_window_close():
        if pnp_disabled or desc.device_kind != "KEYBOARD":
            _choose(False, False)
        else:
            # In software lockdown, closing without deciding would strand the user without keyboard input
            status_lbl.config(
                text="Action required: Unplug the device or click Allow / Trust / Block above.",
                fg="#fbbf24",
            )

    status_lbl = tk.Label(
        root,
        text="",
        font=("Segoe UI", 8, "bold"),
        fg="#fbbf24",
        bg="#0f172a",
        padx=16,
        pady=6,
        wraplength=540,
        justify="left",
    )
    status_lbl.pack(anchor="w")

    root.protocol("WM_DELETE_WINDOW", _on_window_close)
    with _prompt_lock:
        _active_prompt["root"] = root
        _active_prompt["instance_id"] = desc.instance_id
    try:
        root.mainloop()
    finally:
        with _prompt_lock:
            if _active_prompt["root"] is root:
                _active_prompt["root"] = None
                _active_prompt["instance_id"] = None


def _on_device_removed(_h_device, removed_instance_id):
    if not removed_instance_id:
        return
    with _prompt_lock:
        root = _active_prompt.get("root")
        active_id = _active_prompt.get("instance_id")
        if root is not None and active_id == removed_instance_id:
            try:
                root.after(0, root.destroy)
            except Exception:
                pass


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

    preview = verdict.raw_command[:260] + ("..." if len(verdict.raw_command) > 260 else "")
    lines = [
        f"Window / Context : {verdict.target_window or 'Terminal'}",
        f"Confidence       : {verdict.probability * 100:.1f}% ({verdict.latency_ms:.2f}ms)",
        f"Reason(s)        : {'; '.join(verdict.reasons[:3]) or 'Suspicious script pattern'}",
        f"Blocked Command  : {preview}",
    ]
    if verdict.target_file:
        lines.insert(1, f"Script File      : {verdict.target_file}")
    if verdict.decoded_payloads:
        dec_prev = verdict.decoded_payloads[0][:180]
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
            command_guard.allow_once(verdict.raw_command)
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
            print(f"\n[!] 🚨 [{ts}] PRE-ENTER COMMAND BLOCKED ({verdict.target_window})!", flush=True)
            print(f"    ├─ Command   : {verdict.raw_command[:180]}", flush=True)
            if verdict.target_file:
                print(f"    ├─ File AST  : {verdict.target_file}", flush=True)
            if verdict.decoded_payloads:
                print(f"    ├─ Decoded   : {verdict.decoded_payloads[0][:160]}", flush=True)
            print(f"    ├─ ML Prob   : {verdict.probability * 100:.1f}% ({verdict.latency_ms:.2f}ms)", flush=True)
            print(f"    └─ Reason(s) : {'; '.join(verdict.reasons)}", flush=True)

            if verdict.target_window == "Windows Run (#32770)":
                neutralize_windows_run_dialog()
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
            desc_prefix = f"Script {os.path.basename(verdict.target_file)} blocked" if verdict.target_file else "Pre-ENTER blocked"
            send_alert_to_dashboard(
                attack_desc=f"{desc_prefix} ({verdict.probability * 100:.0f}%): {verdict.raw_command[:140]}",
                speed_wpm=0,
                name="Pre-ENTER Malicious Command / Script Blocked",
                rule_id="RULE_003_PRE_ENTER_COMMAND_GUARD",
                target=verdict.target_file or verdict.target_window or "Terminal",
                action="ENTER SWALLOWED (NOT EXECUTED)",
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
        except Exception:
            pass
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

    send_alert_to_dashboard(
        attack_desc=f"Untrusted {desc.transport} {desc.device_kind} quarantined: {desc.friendly_name} ({desc.vid_pid or 'N/A'})",
        speed_wpm=0,
        name=f"Untrusted {desc.transport} {desc.device_kind}",
        rule_id="RULE_002_UNTRUSTED_HARDWARE_DEVICE",
        target=desc.instance_id,
        action=f"QUARANTINED ({mode})",
    )

    if gui_prompts_enabled:
        try:
            approval_queue.put_nowait(("DEVICE", (desc, status, pnp_disabled)))
        except queue.Full:
            pass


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
    command_guard = PreEnterCommandGuard(enable_file_guard=True)
    # Dedicated worker-side guard avoids shared mutable state with WH_KEYBOARD_LL hook thread
    process_command_guard = PreEnterCommandGuard(enable_file_guard=True)
    process_guard = WindowsProcessGuard(
        command_guard=process_command_guard,
        on_threat_killed=_on_rogue_process_killed,
        poll_interval_sec=0.10,
    )
    trust_store = TrustedDeviceStore(args.store or get_default_trust_file())
    trust_monitor = HardwareTrustMonitor(
        store=trust_store,
        on_untrusted_device=_on_untrusted_hardware,
        on_device_removed=_on_device_removed,
        on_wake_or_unlock=_on_wake_or_unlock,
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
    2. Pre-ENTER Command + Saved-Script AST Guard (Inline & Local .py/.ps1/.bat/.vbs)
    3. Keystroke Burst Guard (<30ms inter-key latency + auto-repeat filter)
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
