"""
SpectreKernel v2.0 - Hardware Device Trust & Quarantine Engine (Windows)
========================================================================
Identifies and enforces trust for keyboard and USB network interfaces using
Win32 Raw Input (hDevice -> RIDI_DEVICENAME) and SetupAPI/cfgmgr32 parent-chain
resolution (ACPI/Internal vs USB vs Bluetooth Classic/BLE).

Design rules:
1. Built-in laptop devices (ACPI / PS2 / internal I2C HID with no USB or BT
   ancestors) are classified as INTERNAL and allowed automatically.
2. External USB keyboards, 2.4 GHz wireless dongles, Bluetooth keyboards, and
   USB network adapters are NEVER auto-trusted at startup. They must be
   explicitly enrolled in logs/trusted_devices.json.
3. When running as Administrator, untrusted USB keyboard HID leaf instances
   can be disabled via pnputil without disabling combo-dongle mouse interfaces.
   When running as Standard User, Raw Input hDevice tracking + WH_KEYBOARD_LL
   lockdown is used instead.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from dataclasses import asdict, dataclass
import json
import os
import re
import subprocess
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

IS_WINDOWS = sys.platform.startswith("win")

DEFAULT_TRUST_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "logs", "trusted_devices.json")
)


def get_default_trust_file() -> str:
    """
    Uses a root/admin-protected directory (%ProgramData%\\SpectreKernel) when elevated
    so unprivileged user processes cannot tamper with trusted_devices.json.
    """
    if IS_WINDOWS and is_admin():
        prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
        return os.path.join(prog_data, "SpectreKernel", "trusted_devices.json")
    return DEFAULT_TRUST_FILE

# Win32 Raw Input & Device Notification Constants
RIM_TYPEMOUSE = 0
RIM_TYPEKEYBOARD = 1
RIM_TYPEHID = 2

RID_INPUT = 0x10000003
RIDI_DEVICENAME = 0x20000007
RIDI_DEVICEINFO = 0x2000000B

RIDEV_INPUTSINK = 0x00000100
RIDEV_DEVNOTIFY = 0x00002000

WM_INPUT = 0x00FF
WM_INPUT_DEVICE_CHANGE = 0x00FE
WM_DEVICECHANGE = 0x0219
WM_POWERBROADCAST = 0x0218
WM_WTSSESSION_CHANGE = 0x02B1
WM_DESTROY = 0x0002

GIDC_ARRIVAL = 1
GIDC_REMOVAL = 2

DBT_DEVICEARRIVAL = 0x8000
DBT_DEVICEREMOVECOMPLETE = 0x8004
DBT_DEVNODES_CHANGED = 0x0007

PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012
WTS_SESSION_UNLOCK = 0x8
NOTIFY_FOR_THIS_SESSION = 0

NET_CLASS_GUID = "{4D36E972-E325-11CE-BFC1-08002BE10318}"
KEYBOARD_CLASS_GUID = "{4D36E96B-E325-11CE-BFC1-08002BE10318}"
MOUSE_CLASS_GUID = "{4D36E96F-E325-11CE-BFC1-08002BE10318}"
CM_GETIDLIST_FILTER_CLASS = 0x00000200
CM_GETIDLIST_FILTER_PRESENT = 0x00000100
CM_DRP_DEVICEDESC = 0x00000001
CM_DRP_FRIENDLYNAME = 0x0000000D
CM_PROB_DISABLED = 22
DN_HAS_PROBLEM = 0x00000400
SEE_MASK_NOCLOSEPROCESS = 0x00000040
SW_HIDE = 0

_USB_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4}).*?PID_([0-9A-Fa-f]{4})")
_BT_VID_PID_RE = re.compile(r"VID&([0-9A-Fa-f]{4,6}).*?PID&([0-9A-Fa-f]{4})")


@dataclass
class DeviceDescriptor:
    instance_id: str
    device_kind: str  # "KEYBOARD" | "MOUSE" | "USB_NET"
    transport: str    # "INTERNAL" | "USB" | "BLUETOOTH" | "VIRTUAL" | "EXTERNAL_UNKNOWN"
    vid: Optional[str] = None
    pid: Optional[str] = None
    friendly_name: str = ""
    raw_path: str = ""
    parent_chain: Tuple[str, ...] = ()
    usb_parent_id: Optional[str] = None
    bt_identity: Optional[str] = None
    h_device: Optional[int] = None

    @property
    def vid_pid(self) -> Optional[str]:
        if self.vid and self.pid:
            return f"{self.vid}:{self.pid}"
        return None


def raw_path_to_instance_id(raw_path: str) -> str:
    """Converts a Win32 Raw Input path (\\\\?\\HID#...#{guid}) to PnP Instance ID."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip()
    if cleaned.startswith("\\\\?\\"):
        cleaned = cleaned[4:]
    if "#" in cleaned:
        parts = cleaned.rsplit("#", 1)
        if parts[1].startswith("{") and parts[1].endswith("}"):
            cleaned = parts[0]
    return cleaned.replace("#", "\\").upper()


def extract_vid_pid(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Extracts (VID, PID) in uppercase hex from USB or Bluetooth PnP IDs."""
    if not text:
        return None, None
    m = _USB_VID_PID_RE.search(text)
    if m:
        return m.group(1).upper(), m.group(2).upper()
    m_bt = _BT_VID_PID_RE.search(text)
    if m_bt:
        vid_raw = m_bt.group(1).upper()
        # BLE GATT prefixes 2-digit vendor type before 4-hex VID (e.g. 02046D -> 046D)
        vid = vid_raw[-4:] if len(vid_raw) > 4 else vid_raw
        return vid, m_bt.group(2).upper()
    return None, None


def classify_transport(parent_chain: List[str] | Tuple[str, ...]) -> str:
    """
    Classifies a device's physical bus using its PnP ancestor chain.
    Internal ACPI/PCI/I2C laptop keyboards & touchpads have no USB/BT/Virtual
    ancestors and return INTERNAL. Anything external fails closed as USB,
    BLUETOOTH, VIRTUAL, or EXTERNAL_UNKNOWN.
    """
    if not parent_chain:
        return "EXTERNAL_UNKNOWN"

    upper_chain = [node.upper() for node in parent_chain if node]

    for node in upper_chain:
        if node.startswith(("BTHENUM\\", "BTHLEDEVICE\\", "BTH\\")):
            return "BLUETOOTH"
    for node in upper_chain:
        if node.startswith("USB\\"):
            return "USB"
    for node in upper_chain:
        if node.startswith(("ROOT\\RDP_", "TSBUS\\", "SWD\\RDP")):
            return "VIRTUAL"
    for node in upper_chain:
        if node.startswith(("ACPI\\", "PCI\\", "BUTTONCONVERTER\\", "ACPI_HAL\\")):
            return "INTERNAL"

    return "EXTERNAL_UNKNOWN"


def extract_usb_parent_id(parent_chain: List[str] | Tuple[str, ...]) -> Optional[str]:
    for node in parent_chain:
        up = node.upper()
        if up.startswith("USB\\") and not up.startswith("USB\\ROOT_HUB"):
            return up
    return None


def get_usb_composite_root(desc: DeviceDescriptor) -> Optional[str]:
    """
    Returns the physical composite USB parent container shared across interfaces
    of a single dongle (e.g. MI_00 KEYBOARD + MI_01 MOUSE under USB\\VID_X&PID_Y\\INSTANCE).
    Requires a specific USB parent instance node; never groups purely by VID:PID so
    two independent dongles of the same model remain isolated.
    """
    if desc.parent_chain:
        non_hub_usb = [
            node.upper()
            for node in desc.parent_chain
            if node
            and node.upper().startswith("USB\\")
            and not node.upper().startswith("USB\\ROOT_HUB")
            and node.count("\\") >= 2
        ]
        for node in reversed(non_hub_usb):
            if "&MI_" not in node:
                return node
        if len(non_hub_usb) == 1:
            parts = non_hub_usb[0].rsplit("\\", 1)
            stripped_dev = re.sub(r"&MI_[0-9A-F]{2}(?=(?:&|$))", "", parts[0])
            if stripped_dev != parts[0]:
                return f"{stripped_dev}\\{parts[1]}"
    if desc.usb_parent_id:
        up = desc.usb_parent_id.upper()
        if up.count("\\") >= 2 and not up.startswith("USB\\ROOT_HUB"):
            if "&MI_" in up:
                parts = up.rsplit("\\", 1)
                stripped_dev = re.sub(r"&MI_[0-9A-F]{2}(?=(?:&|$))", "", parts[0])
                return f"{stripped_dev}\\{parts[1]}"
            return up
    return None


def extract_bt_identity(parent_chain: List[str] | Tuple[str, ...]) -> Optional[str]:
    """
    Extracts a stable Bluetooth device identity (MAC/device node) so BT keyboards
    survive sleep/wake reconnections without repeated lockouts.
    """
    for node in parent_chain:
        up = node.upper()
        if up.startswith(("BTHENUM\\DEV_", "BTHLEDEVICE\\")):
            return up
    for node in parent_chain:
        up = node.upper()
        if up.startswith("BTHENUM\\"):
            return up
    return None


class TrustedDeviceStore:
    """
    Persistent allowlist/blocklist for external keyboards and USB network adapters.
    Never auto-trusts external devices on startup.
    """

    def __init__(self, store_path: Optional[str] = None):
        self.store_path = store_path or get_default_trust_file()
        self._lock = threading.Lock()
        self.devices: Dict[str, dict] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if os.path.exists(self.store_path):
                try:
                    with open(self.store_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        if isinstance(data, dict) and isinstance(data.get("devices"), dict):
                            self.devices = {
                                k.upper(): v for k, v in data["devices"].items() if isinstance(v, dict)
                            }
                            return
                except (OSError, json.JSONDecodeError):
                    pass
            self.devices = {}

    def save(self) -> None:
        with self._lock:
            parent = os.path.dirname(self.store_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            payload = {
                "version": "2.0",
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "devices": self.devices,
            }
            with open(self.store_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            # Harden Admin allowlist in %ProgramData% against unprivileged writes
            if IS_WINDOWS and is_admin() and "ProgramData" in self.store_path:
                try:
                    subprocess.run(
                        ["icacls", parent, "/inheritance:r", "/grant:r", "Administrators:(OI)(CI)F", "SYSTEM:(OI)(CI)F", "Users:(OI)(CI)R"],
                        capture_output=True,
                        timeout=4,
                    )
                except Exception:
                    pass

    def _find_record(self, desc: DeviceDescriptor) -> Optional[dict]:
        key = desc.instance_id.upper()
        if key in self.devices:
            return self.devices[key]

        # Bluetooth HID collections re-enumerate under the same BT device node after sleep
        if desc.transport == "BLUETOOTH" and desc.bt_identity:
            for rec in self.devices.values():
                if rec.get("transport") == "BLUETOOTH" and rec.get("bt_identity") == desc.bt_identity:
                    return rec
        return None

    def evaluate_device(self, desc: DeviceDescriptor) -> str:
        """
        Returns:
          - "ALLOW_INTERNAL"  : built-in ACPI/I2C laptop hardware
          - "ALLOW_ENROLLED"  : explicitly trusted external USB/Dongle/BT device
          - "BLOCKED"         : explicitly blocked in store
          - "UNTRUSTED"       : unknown external device (quarantine required)
        """
        if desc.transport == "INTERNAL":
            return "ALLOW_INTERNAL"

        with self._lock:
            rec = self._find_record(desc)
            if rec:
                decision = rec.get("decision", "").upper()
                if decision == "ALLOW":
                    return "ALLOW_ENROLLED"
                if decision == "BLOCK":
                    return "BLOCKED"

        return "UNTRUSTED"

    def has_vid_pid_clone_risk(self, desc: DeviceDescriptor) -> bool:
        """
        Detects when an untrusted USB device shares the same VID:PID as an already
        enrolled device, which can indicate either port-swapping or VID/PID spoofing.
        """
        if not desc.vid_pid or desc.transport != "USB":
            return False
        with self._lock:
            for key, rec in self.devices.items():
                if (
                    rec.get("decision") == "ALLOW"
                    and rec.get("vid_pid") == desc.vid_pid
                    and key != desc.instance_id.upper()
                ):
                    return True
        return False

    def set_decision(self, desc: DeviceDescriptor, decision: str) -> None:
        normalized = decision.upper()
        if normalized not in ("ALLOW", "BLOCK"):
            raise ValueError(f"Unsupported decision: {decision}")

        with self._lock:
            self.devices[desc.instance_id.upper()] = {
                "instance_id": desc.instance_id.upper(),
                "device_kind": desc.device_kind,
                "transport": desc.transport,
                "vid": desc.vid,
                "pid": desc.pid,
                "vid_pid": desc.vid_pid,
                "friendly_name": desc.friendly_name,
                "usb_parent_id": desc.usb_parent_id,
                "bt_identity": desc.bt_identity,
                "decision": normalized,
                "enrolled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
        self.save()


# ---------------------------------------------------------------------------
# Win32 Native Enumeration (cfgmgr32.dll + user32.dll)
# ---------------------------------------------------------------------------

if IS_WINDOWS:
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _cfgmgr32 = ctypes.WinDLL("cfgmgr32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    _wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
    _wtsapi32.WTSRegisterSessionNotification.restype = wintypes.BOOL
    _wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]
    _wtsapi32.WTSUnRegisterSessionNotification.restype = wintypes.BOOL

    _user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.DefWindowProcW.restype = LRESULT
    _user32.GetRawInputData.argtypes = [
        wintypes.HANDLE,
        wintypes.UINT,
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.UINT),
        wintypes.UINT,
    ]
    _user32.GetRawInputData.restype = wintypes.UINT
    _user32.GetRawInputDeviceInfoW.argtypes = [
        wintypes.HANDLE,
        wintypes.UINT,
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.UINT),
    ]
    _user32.GetRawInputDeviceInfoW.restype = wintypes.UINT
    _user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    _user32.PostMessageW.restype = wintypes.BOOL
    _user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wintypes.HWND

    class RAWINPUTDEVICELIST(ctypes.Structure):
        _fields_ = [("hDevice", wintypes.HANDLE), ("dwType", wintypes.DWORD)]

    class RAWINPUTDEVICE(ctypes.Structure):
        _fields_ = [
            ("usUsagePage", wintypes.USHORT),
            ("usUsage", wintypes.USHORT),
            ("dwFlags", wintypes.DWORD),
            ("hwndTarget", wintypes.HWND),
        ]

    class RAWINPUTHEADER(ctypes.Structure):
        _fields_ = [
            ("dwType", wintypes.DWORD),
            ("dwSize", wintypes.DWORD),
            ("hDevice", wintypes.HANDLE),
            ("wParam", wintypes.WPARAM),
        ]

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class RID_DEVICE_INFO_MOUSE(ctypes.Structure):
        _fields_ = [
            ("dwId", wintypes.DWORD),
            ("dwNumberOfButtons", wintypes.DWORD),
            ("dwSampleRate", wintypes.DWORD),
            ("fHasHorizontalWheel", wintypes.BOOL),
        ]

    class RID_DEVICE_INFO_KEYBOARD(ctypes.Structure):
        _fields_ = [
            ("dwType", wintypes.DWORD),
            ("dwSubType", wintypes.DWORD),
            ("dwKeyboardMode", wintypes.DWORD),
            ("dwNumberOfFunctionKeys", wintypes.DWORD),
            ("dwNumberOfIndicators", wintypes.DWORD),
            ("dwNumberOfKeysTotal", wintypes.DWORD),
        ]

    class RID_DEVICE_INFO_HID(ctypes.Structure):
        _fields_ = [
            ("dwVendorId", wintypes.DWORD),
            ("dwProductId", wintypes.DWORD),
            ("dwVersionNumber", wintypes.DWORD),
            ("usUsagePage", wintypes.USHORT),
            ("usUsage", wintypes.USHORT),
        ]

    class RID_DEVICE_INFO_UNION(ctypes.Union):
        _fields_ = [
            ("mouse", RID_DEVICE_INFO_MOUSE),
            ("keyboard", RID_DEVICE_INFO_KEYBOARD),
            ("hid", RID_DEVICE_INFO_HID),
        ]

    class RID_DEVICE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
            ("u", RID_DEVICE_INFO_UNION),
        ]

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", wintypes.LPVOID),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    _shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    _shell32.ShellExecuteExW.restype = wintypes.BOOL
    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


def is_admin() -> bool:
    if not IS_WINDOWS:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(_shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_pnp_parent_chain(instance_id: str, max_depth: int = 8) -> Tuple[str, ...]:
    if not IS_WINDOWS or not instance_id:
        return (instance_id.upper(),) if instance_id else ()

    chain: List[str] = [instance_id.upper()]
    devinst = wintypes.DWORD(0)
    if _cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), 0) != 0:
        return tuple(chain)

    for _ in range(max_depth):
        parent = wintypes.DWORD(0)
        if _cfgmgr32.CM_Get_Parent(ctypes.byref(parent), devinst, 0) != 0:
            break
        buf = ctypes.create_unicode_buffer(512)
        if _cfgmgr32.CM_Get_Device_IDW(parent, buf, 512, 0) != 0:
            break
        chain.append(buf.value.upper())
        devinst = parent

    return tuple(chain)


def get_pnp_friendly_name(instance_id: str) -> str:
    if not IS_WINDOWS or not instance_id:
        return instance_id
    devinst = wintypes.DWORD(0)
    if _cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), 0) != 0:
        return instance_id

    for prop in (CM_DRP_FRIENDLYNAME, CM_DRP_DEVICEDESC):
        buf = ctypes.create_unicode_buffer(256)
        size = wintypes.ULONG(ctypes.sizeof(buf))
        reg_type = wintypes.ULONG(0)
        rc = _cfgmgr32.CM_Get_DevNode_Registry_PropertyW(
            devinst, prop, ctypes.byref(reg_type), buf, ctypes.byref(size), 0
        )
        if rc == 0 and buf.value.strip():
            return buf.value.strip()
    return instance_id


def get_raw_device_path(h_device: int) -> str:
    if not IS_WINDOWS or not h_device:
        return ""
    sz = wintypes.UINT(0)
    _user32.GetRawInputDeviceInfoW(wintypes.HANDLE(h_device), RIDI_DEVICENAME, None, ctypes.byref(sz))
    if sz.value == 0:
        return ""
    buf = ctypes.create_unicode_buffer(sz.value + 1)
    _user32.GetRawInputDeviceInfoW(wintypes.HANDLE(h_device), RIDI_DEVICENAME, buf, ctypes.byref(sz))
    return buf.value


def get_raw_device_type(h_device: int) -> Optional[int]:
    """Returns RIM_TYPEMOUSE (0), RIM_TYPEKEYBOARD (1), or RIM_TYPEHID (2)."""
    if not IS_WINDOWS or not h_device:
        return None
    info = RID_DEVICE_INFO()
    info.cbSize = ctypes.sizeof(RID_DEVICE_INFO)
    sz = wintypes.UINT(ctypes.sizeof(RID_DEVICE_INFO))
    rc = _user32.GetRawInputDeviceInfoW(
        wintypes.HANDLE(h_device), RIDI_DEVICEINFO, ctypes.byref(info), ctypes.byref(sz)
    )
    if rc == 0xFFFFFFFF:
        return None
    return int(info.dwType)


def describe_raw_device(h_device: int, device_kind: str = "KEYBOARD") -> Optional[DeviceDescriptor]:
    if not IS_WINDOWS or not h_device:
        return None
    raw_path = get_raw_device_path(h_device)
    if not raw_path:
        return None

    instance_id = raw_path_to_instance_id(raw_path)
    chain = get_pnp_parent_chain(instance_id)
    transport = classify_transport(chain)
    vid, pid = extract_vid_pid(" ".join(chain))

    friendly = get_pnp_friendly_name(instance_id)
    usb_parent = extract_usb_parent_id(chain)
    if usb_parent:
        parent_name = get_pnp_friendly_name(usb_parent)
        if parent_name and parent_name != usb_parent and parent_name not in friendly:
            friendly = f"{parent_name} ({friendly})"
    bt_id = extract_bt_identity(chain)
    if bt_id:
        bt_name = get_pnp_friendly_name(bt_id)
        if bt_name and bt_name != bt_id and bt_name not in friendly:
            friendly = f"{bt_name} ({friendly})"

    return DeviceDescriptor(
        instance_id=instance_id,
        device_kind=device_kind,
        transport=transport,
        vid=vid,
        pid=pid,
        friendly_name=friendly,
        raw_path=raw_path,
        parent_chain=chain,
        usb_parent_id=usb_parent,
        bt_identity=bt_id,
        h_device=int(h_device),
    )


def describe_raw_keyboard(h_device: int) -> Optional[DeviceDescriptor]:
    return describe_raw_device(h_device, device_kind="KEYBOARD")


def enumerate_raw_devices(include_mice: bool = False) -> List[DeviceDescriptor]:
    if not IS_WINDOWS:
        return []
    count = wintypes.UINT(0)
    _user32.GetRawInputDeviceList(None, ctypes.byref(count), ctypes.sizeof(RAWINPUTDEVICELIST))
    if count.value == 0:
        return []
    arr = (RAWINPUTDEVICELIST * count.value)()
    actual = _user32.GetRawInputDeviceList(arr, ctypes.byref(count), ctypes.sizeof(RAWINPUTDEVICELIST))
    if actual == 0xFFFFFFFF:
        return []

    target_types = {RIM_TYPEKEYBOARD: "KEYBOARD"}
    if include_mice:
        target_types[RIM_TYPEMOUSE] = "MOUSE"

    devices: List[DeviceDescriptor] = []
    for item in arr[:actual]:
        kind = target_types.get(int(item.dwType))
        if kind and item.hDevice:
            desc = describe_raw_device(int(item.hDevice), device_kind=kind)
            if desc:
                devices.append(desc)
    return devices


def enumerate_raw_keyboards() -> List[DeviceDescriptor]:
    return enumerate_raw_devices(include_mice=False)


def enumerate_usb_network_adapters() -> List[DeviceDescriptor]:
    """Enumerates active Windows network adapters whose PnP parent chain is USB."""
    if not IS_WINDOWS:
        return []
    sz = wintypes.ULONG(0)
    flags = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT
    rc = _cfgmgr32.CM_Get_Device_ID_List_SizeW(ctypes.byref(sz), ctypes.c_wchar_p(NET_CLASS_GUID), flags)
    if rc != 0 or sz.value == 0:
        return []

    buf = (ctypes.c_wchar * sz.value)()
    rc2 = _cfgmgr32.CM_Get_Device_ID_ListW(ctypes.c_wchar_p(NET_CLASS_GUID), buf, sz.value, flags)
    if rc2 != 0:
        return []

    raw = ctypes.wstring_at(buf, sz.value)
    ids = [x for x in raw.split("\x00") if x]
    adapters: List[DeviceDescriptor] = []
    for inst in ids:
        chain = get_pnp_parent_chain(inst)
        transport = classify_transport(chain)
        if transport == "USB":
            vid, pid = extract_vid_pid(" ".join(chain))
            adapters.append(
                DeviceDescriptor(
                    instance_id=inst.upper(),
                    device_kind="USB_NET",
                    transport=transport,
                    vid=vid,
                    pid=pid,
                    friendly_name=get_pnp_friendly_name(inst),
                    parent_chain=chain,
                    usb_parent_id=extract_usb_parent_id(chain),
                )
            )
    return adapters


def enumerate_disabled_external_hid_devices(monitor_mice: bool = False) -> List[DeviceDescriptor]:
    """
    Finds currently-present external Keyboard (and optionally Mouse) devnodes that are
    PnP-disabled (CM_PROB_DISABLED = 22), including auto-quarantined devices left disabled
    across agent restarts without a persisted BLOCK decision.
    """
    if not IS_WINDOWS:
        return []
    class_specs = [(KEYBOARD_CLASS_GUID, "KEYBOARD")]
    if monitor_mice:
        class_specs.append((MOUSE_CLASS_GUID, "MOUSE"))

    flags = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT
    found: List[DeviceDescriptor] = []
    for class_guid, kind in class_specs:
        sz = wintypes.ULONG(0)
        rc = _cfgmgr32.CM_Get_Device_ID_List_SizeW(ctypes.byref(sz), ctypes.c_wchar_p(class_guid), flags)
        if rc != 0 or sz.value <= 1:
            continue
        buf = (ctypes.c_wchar * sz.value)()
        rc2 = _cfgmgr32.CM_Get_Device_ID_ListW(ctypes.c_wchar_p(class_guid), buf, sz.value, flags)
        if rc2 != 0:
            continue
        raw = ctypes.wstring_at(buf, sz.value)
        for inst in (x for x in raw.split("\x00") if x):
            inst_up = inst.upper()
            if not is_device_pnp_disabled(inst_up):
                continue
            chain = get_pnp_parent_chain(inst_up)
            transport = classify_transport(chain)
            if transport == "INTERNAL":
                continue
            vid, pid = extract_vid_pid(" ".join((inst_up,) + chain))
            found.append(
                DeviceDescriptor(
                    instance_id=inst_up,
                    device_kind=kind,
                    transport=transport,
                    vid=vid,
                    pid=pid,
                    friendly_name=get_pnp_friendly_name(inst_up),
                    parent_chain=chain,
                    usb_parent_id=extract_usb_parent_id(chain),
                    bt_identity=extract_bt_identity(chain),
                )
            )
    return found


def is_device_pnp_disabled(instance_id: str) -> bool:
    """Checks via cfgmgr32 whether a PnP device currently has CM_PROB_DISABLED (22)."""
    if not IS_WINDOWS or not instance_id:
        return False
    devinst = wintypes.DWORD(0)
    if _cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), 0) != 0:
        return False
    status = wintypes.ULONG(0)
    problem = wintypes.ULONG(0)
    if _cfgmgr32.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem), devinst, 0) != 0:
        return False
    return bool(status.value & DN_HAS_PROBLEM) and int(problem.value) == CM_PROB_DISABLED


def is_device_present_in_pnp(instance_id: str) -> bool:
    """Returns True if PnP currently sees the device physically attached (including PnP-disabled devnodes)."""
    if not IS_WINDOWS or not instance_id:
        return False
    devinst = wintypes.DWORD(0)
    return _cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), 0) == 0


def set_device_enabled(instance_id: str, enabled: bool, prompt_uac: bool = False) -> Tuple[bool, str]:
    """
    Disables or re-enables a specific HID leaf or network adapter via pnputil.
    Requires Administrator privileges (directly or via user-approved UAC prompt when prompt_uac=True).
    Never targets parent USB composite hubs so built-in touchpads/other devices keep working.
    """
    if not IS_WINDOWS:
        return False, "PnP control only supported on Windows"
    if not instance_id or any(ch in instance_id for ch in ('"', "\r", "\n", "\x00")):
        return False, "Missing or invalid device instance ID"

    verb = "/enable-device" if enabled else "/disable-device"
    if is_admin():
        try:
            res = subprocess.run(
                ["pnputil", verb, instance_id],
                capture_output=True,
                text=True,
                timeout=8,
            )
            output = (res.stdout or res.stderr or "").strip()
            if res.returncode == 3010:
                return False, "Windows requires a restart (exit 3010) for this PnP change"
            return res.returncode == 0, output
        except Exception as exc:
            return False, str(exc)

    if not prompt_uac:
        return False, "Administrator privileges required for PnP device quarantine"

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = "pnputil.exe"
    sei.lpParameters = subprocess.list2cmdline([verb, instance_id])
    sei.nShow = SW_HIDE

    if not _shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == 1223:
            return False, "UAC Administrator prompt was cancelled"
        return False, f"UAC elevation failed (Win32 error {err})"

    try:
        wait_rc = _kernel32.WaitForSingleObject(sei.hProcess, 15000)
        if wait_rc != 0:
            return False, "Timed out waiting for elevated pnputil"
        exit_code = wintypes.DWORD(1)
        _kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code))
        rc = int(exit_code.value)
        if rc == 0:
            return True, f"Elevated pnputil {verb} succeeded"
        if rc == 3010:
            return False, "Windows requires a restart (exit 3010) before this mouse driver disables"
        return False, f"Elevated pnputil {verb} failed (exit code {rc})"
    finally:
        if sei.hProcess:
            _kernel32.CloseHandle(sei.hProcess)


# ---------------------------------------------------------------------------
# Background Win32 Raw Input + PnP Device Monitor
# ---------------------------------------------------------------------------

class HardwareTrustMonitor:
    """
    Monitors keyboard hDevice arrivals, raw keystroke sources, and USB network
    adapter insertions on a dedicated message-only Win32 window thread.
    """

    def __init__(
        self,
        store: Optional[TrustedDeviceStore] = None,
        on_untrusted_device: Optional[Callable[[DeviceDescriptor, str, bool], None]] = None,
        on_device_removed: Optional[Callable[[int, Optional[str]], None]] = None,
        on_wake_or_unlock: Optional[Callable[[str], None]] = None,
        on_device_arrival: Optional[Callable[[DeviceDescriptor, str, str], None]] = None,
        auto_pnp_disable: bool = True,
        monitor_mice: bool = False,
        composite_coalesce_sec: float = 0.08,
    ):
        self.store = store or TrustedDeviceStore()
        self.on_untrusted_device = on_untrusted_device
        self.on_device_removed = on_device_removed
        self.on_wake_or_unlock = on_wake_or_unlock
        self.on_device_arrival = on_device_arrival
        self.auto_pnp_disable = auto_pnp_disable
        self.monitor_mice = monitor_mice
        self.composite_coalesce_sec = max(0.0, float(composite_coalesce_sec))

        self._lock = threading.Lock()
        self.trusted_handles: Set[int] = set()
        self.untrusted_handles: Set[int] = set()
        self.handle_map: Dict[int, DeviceDescriptor] = {}
        self.known_net_ids: Set[str] = set()
        self.known_pnp_present_blocked: Set[str] = set()
        self._pnp_tracked_descriptors: Dict[str, DeviceDescriptor] = {}
        self._prompted_instances: Set[str] = set()
        self._prompted_composite_keys: Set[str] = set()
        self._composite_peers: Dict[str, Dict[str, DeviceDescriptor]] = {}
        self._session_allowed: Set[str] = set()
        self._pnp_quarantined: Set[str] = set()

        self._hwnd = None
        self._thread: Optional[threading.Thread] = None
        self._ready_event = threading.Event()
        self._wndproc_ref = None
        self._running = False

    def _notify_device_arrival(self, desc: DeviceDescriptor, status: str, source: str) -> None:
        if self.on_device_arrival is None:
            return
        try:
            self.on_device_arrival(desc, status, source)
        except Exception:
            pass

    def is_lockdown_active(self) -> bool:
        with self._lock:
            return len(self.untrusted_handles) > 0

    def is_handle_trusted(self, h_device: Optional[int]) -> bool:
        if not h_device:
            return True
        with self._lock:
            return int(h_device) in self.trusted_handles

    def _effective_status(self, desc: DeviceDescriptor) -> str:
        status = self.store.evaluate_device(desc)
        if status in ("UNTRUSTED", "BLOCKED"):
            with self._lock:
                if desc.instance_id.upper() in self._session_allowed or (
                    desc.bt_identity and desc.bt_identity.upper() in self._session_allowed
                ):
                    return "ALLOW_SESSION"
        return status

    def _has_internal_pointer(self) -> bool:
        with self._lock:
            if any(m.device_kind == "MOUSE" and m.transport == "INTERNAL" for m in self.handle_map.values()):
                return True
        if IS_WINDOWS:
            return any(
                d.device_kind == "MOUSE" and d.transport == "INTERNAL"
                for d in enumerate_raw_devices(include_mice=True)
            )
        return False

    def get_composite_siblings(self, desc: DeviceDescriptor) -> List[DeviceDescriptor]:
        comp_key = get_usb_composite_root(desc)
        if not comp_key:
            return [desc]
        with self._lock:
            peers = dict(self._composite_peers.get(comp_key) or {})
        peers.setdefault(desc.instance_id.upper(), desc)
        return sorted(peers.values(), key=lambda d: (0 if d.device_kind == "KEYBOARD" else 1, d.instance_id))

    def scan_initial_devices(self) -> List[Tuple[DeviceDescriptor, str]]:
        """
        Audits all currently attached keyboards (plus mice when monitor_mice=True)
        and USB network adapters without blindly trusting external devices.
        """
        findings: List[Tuple[DeviceDescriptor, str]] = []

        for desc in enumerate_raw_devices(include_mice=self.monitor_mice):
            status = self._effective_status(desc)
            with self._lock:
                if desc.h_device:
                    self.handle_map[desc.h_device] = desc
                    # Never add MOUSE handles to untrusted_handles so built-in input stays usable to click Allow/Block
                    if desc.device_kind == "KEYBOARD":
                        if status in ("ALLOW_INTERNAL", "ALLOW_ENROLLED", "ALLOW_SESSION"):
                            self.trusted_handles.add(desc.h_device)
                            self.untrusted_handles.discard(desc.h_device)
                        else:
                            self.untrusted_handles.add(desc.h_device)
                            self.trusted_handles.discard(desc.h_device)
            findings.append((desc, status))
            self._notify_device_arrival(desc, status, "initial_scan")
            if status in ("UNTRUSTED", "BLOCKED"):
                self._handle_untrusted_found(desc, status)

        for net_desc in enumerate_usb_network_adapters():
            with self._lock:
                self.known_net_ids.add(net_desc.instance_id)
            status = self._effective_status(net_desc)
            findings.append((net_desc, status))
            if status in ("UNTRUSTED", "BLOCKED"):
                self._handle_untrusted_found(net_desc, status)

        self._check_pnp_disabled_replugs()
        return findings

    def _cleanup_composite_if_gone_locked(self, desc: DeviceDescriptor) -> None:
        comp_key = get_usb_composite_root(desc)
        if not comp_key:
            return
        peers = self._composite_peers.get(comp_key)
        if peers:
            peers.pop(desc.instance_id.upper(), None)
        still_present = any(
            get_usb_composite_root(m) == comp_key
            for m in self.handle_map.values()
        ) or any(
            (inst in self._composite_peers.get(comp_key, {}))
            and (inst in self.known_pnp_present_blocked or inst in self._prompted_instances)
            for inst in list(self._composite_peers.get(comp_key, {}).keys())
        )
        if not still_present:
            self._prompted_composite_keys.discard(comp_key)
            if not peers:
                self._composite_peers.pop(comp_key, None)

    def _handle_untrusted_found(self, desc: DeviceDescriptor, status: str, pre_disabled: bool = False) -> None:
        inst_key = desc.instance_id.upper()
        comp_key = get_usb_composite_root(desc)
        should_quarantine = False
        should_notify_group = False

        with self._lock:
            if desc.device_kind != "USB_NET":
                self._pnp_tracked_descriptors[inst_key] = desc
            if comp_key and desc.device_kind != "USB_NET":
                self._composite_peers.setdefault(comp_key, {})[inst_key] = desc
            if desc.instance_id not in self._prompted_instances and inst_key not in self._prompted_instances:
                self._prompted_instances.add(desc.instance_id)
                should_quarantine = True
                if comp_key and desc.device_kind != "USB_NET":
                    if comp_key not in self._prompted_composite_keys:
                        self._prompted_composite_keys.add(comp_key)
                        should_notify_group = True
                else:
                    should_notify_group = True

        if not should_quarantine:
            return

        def _quarantine_and_notify():
            pnp_disabled = pre_disabled
            # When running elevated as Admin, disable untrusted USB keyboards/NICs AND external USB mice on arrival
            # (so long as an INTERNAL touchpad keeps pointer control available, or the device is already BLOCKED).
            should_auto_pnp = (
                not pre_disabled
                and self.auto_pnp_disable
                and desc.transport == "USB"
                and (desc.device_kind != "MOUSE" or status == "BLOCKED" or (is_admin() and self._has_internal_pointer()))
            )
            if should_auto_pnp:
                with self._lock:
                    self._pnp_quarantined.add(desc.instance_id)
                ok, _ = set_device_enabled(desc.instance_id, enabled=False)
                pnp_disabled = ok
                if ok:
                    with self._lock:
                        self.known_pnp_present_blocked.add(inst_key)
                else:
                    with self._lock:
                        self._pnp_quarantined.discard(desc.instance_id)

            if not should_notify_group or not self.on_untrusted_device:
                return

            primary_desc = desc
            primary_status = status
            any_pnp_disabled = pnp_disabled
            if comp_key and desc.device_kind != "USB_NET":
                if self.composite_coalesce_sec > 0.0:
                    time.sleep(self.composite_coalesce_sec)
                with self._lock:
                    peers = list((self._composite_peers.get(comp_key) or {}).values())
                    pnp_set = set(self.known_pnp_present_blocked) | {x.upper() for x in self._pnp_quarantined}
                if peers:
                    # Prefer KEYBOARD over MOUSE when both interfaces come from one composite dongle
                    peers.sort(key=lambda d: (0 if d.device_kind == "KEYBOARD" else 1, d.instance_id))
                    primary_desc = peers[0]
                    primary_status = self._effective_status(primary_desc)
                    any_pnp_disabled = any_pnp_disabled or any(
                        p.instance_id.upper() in pnp_set for p in peers
                    )

            self.on_untrusted_device(primary_desc, primary_status, any_pnp_disabled)

        # Execute pnputil off the Win32 WndProc thread while WH_KEYBOARD_LL lock is already active
        threading.Thread(target=_quarantine_and_notify, daemon=True, name="spectre-pnp-quarantine").start()

    def apply_user_decision(
        self,
        desc: DeviceDescriptor,
        allow: bool,
        persist: bool,
        prompt_uac: bool = False,
    ) -> Tuple[bool, str]:
        """Applies user Allow/Block choice from mouse-clickable approval prompt across composite peers."""
        targets: List[DeviceDescriptor] = [desc]
        comp_key = get_usb_composite_root(desc)
        if comp_key and desc.device_kind != "USB_NET":
            seen_ids = {desc.instance_id.upper()}
            for peer in self.get_composite_siblings(desc):
                pid_key = peer.instance_id.upper()
                if pid_key not in seen_ids:
                    targets.append(peer)
                    seen_ids.add(pid_key)

        results: List[Tuple[bool, str]] = []
        for idx_t, target_desc in enumerate(targets):
            ok, msg = self._apply_single_decision(
                target_desc,
                allow=allow,
                persist=persist,
                prompt_uac=(prompt_uac and idx_t == 0),
            )
            results.append((ok, msg))
        all_ok = all(ok for ok, _ in results)
        first_msg = next((msg for ok, msg in results if not ok and msg), results[0][1])
        return all_ok, first_msg

    def _apply_single_decision(
        self,
        desc: DeviceDescriptor,
        allow: bool,
        persist: bool,
        prompt_uac: bool = False,
    ) -> Tuple[bool, str]:
        """Applies user Allow/Block choice to a single device descriptor."""
        decision = "ALLOW" if allow else "BLOCK"
        if persist:
            self.store.set_decision(desc, decision)

        inst_key = desc.instance_id.upper()
        with self._lock:
            was_quarantined = desc.instance_id in self._pnp_quarantined or inst_key in self.known_pnp_present_blocked
            self._pnp_quarantined.discard(desc.instance_id)
            if allow:
                self.known_pnp_present_blocked.discard(inst_key)
                self._pnp_tracked_descriptors.pop(inst_key, None)
                self._session_allowed.add(inst_key)
                if desc.bt_identity:
                    self._session_allowed.add(desc.bt_identity.upper())
                if desc.device_kind == "KEYBOARD":
                    if desc.h_device:
                        self.trusted_handles.add(desc.h_device)
                        self.untrusted_handles.discard(desc.h_device)
                    # Also allow any matching handle in handle_map (e.g. Bluetooth re-bind)
                    for hd, mapped in self.handle_map.items():
                        if mapped.instance_id == desc.instance_id or (
                            desc.bt_identity and mapped.bt_identity == desc.bt_identity
                        ):
                            self.trusted_handles.add(hd)
                            self.untrusted_handles.discard(hd)
            else:
                self._session_allowed.discard(inst_key)
                if desc.bt_identity:
                    self._session_allowed.discard(desc.bt_identity.upper())
                if desc.device_kind == "KEYBOARD" and desc.h_device:
                    self.untrusted_handles.add(desc.h_device)
                    self.trusted_handles.discard(desc.h_device)

        if allow:
            need_enable = was_quarantined or is_device_pnp_disabled(desc.instance_id)
            if is_admin() or need_enable:
                ok, msg = set_device_enabled(
                    desc.instance_id,
                    enabled=True,
                    prompt_uac=(prompt_uac and need_enable),
                )
                return (True if not need_enable else ok), (msg or "Allowed")
            return True, "Allowed"

        if persist or (self.auto_pnp_disable and desc.device_kind != "MOUSE"):
            # Guard against GIDC_REMOVAL/DBT_DEVNODES_CHANGED closing the prompt or double-alerting while still plugged in
            with self._lock:
                self._pnp_quarantined.add(desc.instance_id)
                self.known_pnp_present_blocked.add(inst_key)
                self._pnp_tracked_descriptors[inst_key] = desc
            ok, msg = set_device_enabled(desc.instance_id, enabled=False, prompt_uac=prompt_uac)
            if not ok:
                with self._lock:
                    self._pnp_quarantined.discard(desc.instance_id)
                    if not is_device_pnp_disabled(desc.instance_id):
                        self.known_pnp_present_blocked.discard(inst_key)
                if desc.device_kind == "KEYBOARD":
                    return False, f"Blocked in software lockdown ({msg})"
            return ok, msg or "Blocked"
        if was_quarantined or is_device_pnp_disabled(desc.instance_id):
            with self._lock:
                self.known_pnp_present_blocked.add(inst_key)
                self._pnp_tracked_descriptors[inst_key] = desc
        return True, "Alert dismissed for session"

    def is_instance_present_or_quarantined(self, desc: DeviceDescriptor) -> bool:
        inst_key = desc.instance_id.upper()
        with self._lock:
            if desc.instance_id in self._pnp_quarantined or inst_key in self.known_pnp_present_blocked:
                return True
            if desc.device_kind == "USB_NET":
                return desc.instance_id in self.known_net_ids
            return any(m.instance_id == desc.instance_id for m in self.handle_map.values())

    def _check_pnp_disabled_replugs(self) -> None:
        """
        Windows does not fire Raw Input GIDC_ARRIVAL when a previously PnP-disabled USB
        dongle is unplugged and re-inserted into the same port. Polling cfgmgr32 devnode
        presence on WM_DEVICECHANGE lets SpectreKernel detect unplug/replug and prompt
        every time while keeping the hardware disabled until allowed.
        """
        if not IS_WINDOWS:
            return

        candidates: Dict[str, DeviceDescriptor] = {}
        with self._lock:
            for key, rec in self.store.devices.items():
                if rec.get("decision") != "BLOCK":
                    continue
                kind = rec.get("device_kind", "KEYBOARD")
                if kind == "USB_NET" or (kind == "MOUSE" and not self.monitor_mice):
                    continue
                inst = str(rec.get("instance_id") or key).upper()
                candidates[inst] = DeviceDescriptor(
                    instance_id=inst,
                    device_kind=kind,
                    transport=str(rec.get("transport") or "USB"),
                    vid=rec.get("vid"),
                    pid=rec.get("pid"),
                    friendly_name=str(rec.get("friendly_name") or inst),
                    usb_parent_id=rec.get("usb_parent_id"),
                    bt_identity=rec.get("bt_identity"),
                )
            for inst, tracked in self._pnp_tracked_descriptors.items():
                candidates.setdefault(inst.upper(), tracked)

        # Also recover any present external HID device left PnP-disabled from a prior run
        for disc in enumerate_disabled_external_hid_devices(monitor_mice=self.monitor_mice):
            inst_up = disc.instance_id.upper()
            if inst_up not in candidates:
                candidates[inst_up] = disc
                with self._lock:
                    self._pnp_tracked_descriptors.setdefault(inst_up, disc)

        removed_to_notify: List[DeviceDescriptor] = []
        arrived_to_notify: List[Tuple[DeviceDescriptor, str, bool]] = []

        for inst_key, desc in candidates.items():
            with self._lock:
                active_live = any(m.instance_id.upper() == inst_key for m in self.handle_map.values())
            if active_live and not is_device_pnp_disabled(inst_key):
                continue

            present = is_device_present_in_pnp(inst_key)
            if not present:
                was_tracked_present = False
                with self._lock:
                    if inst_key in self.known_pnp_present_blocked or desc.instance_id in self._prompted_instances:
                        was_tracked_present = True
                    self.known_pnp_present_blocked.discard(inst_key)
                    self._session_allowed.discard(inst_key)
                    self._prompted_instances.discard(desc.instance_id)
                    self._prompted_instances.discard(inst_key)
                    self._pnp_quarantined.discard(desc.instance_id)
                    self._pnp_quarantined.discard(inst_key)
                    self._cleanup_composite_if_gone_locked(desc)
                if was_tracked_present:
                    removed_to_notify.append(desc)
                continue

            with self._lock:
                already_known = inst_key in self.known_pnp_present_blocked
            if not already_known and is_device_pnp_disabled(inst_key):
                with self._lock:
                    self.known_pnp_present_blocked.add(inst_key)
                status = self._effective_status(desc)
                if status in ("BLOCKED", "UNTRUSTED"):
                    arrived_to_notify.append((desc, status, True))

        for desc in removed_to_notify:
            if self.on_device_removed:
                self.on_device_removed(0, desc.instance_id)

        for desc, status, pre_dis in arrived_to_notify:
            self._notify_device_arrival(desc, status, "pnp_replug")
            self._handle_untrusted_found(desc, status, pre_disabled=pre_dis)

    def _check_new_usb_network_adapters(self) -> None:
        current_adapters = enumerate_usb_network_adapters()
        current_ids = {a.instance_id for a in current_adapters}

        with self._lock:
            # Clear unplugged USB NICs so replugging them later triggers detection again
            removed_nets = self.known_net_ids - current_ids
            for rid in removed_nets:
                if rid not in self._pnp_quarantined:
                    self._prompted_instances.discard(rid)
            self.known_net_ids = current_ids

        for net_desc in current_adapters:
            with self._lock:
                already_prompted = net_desc.instance_id in self._prompted_instances
            if not already_prompted:
                status = self._effective_status(net_desc)
                self._notify_device_arrival(net_desc, status, "usb_net")
                if status in ("UNTRUSTED", "BLOCKED"):
                    self._handle_untrusted_found(net_desc, status)

    def _process_raw_arrival(self, h_device: int) -> None:
        dev_type = get_raw_device_type(h_device)
        if dev_type == RIM_TYPEKEYBOARD:
            # Fail-closed immediately before PnP/cfgmgr32 lookups so 0 keys slip through
            if not self.is_handle_trusted(h_device):
                with self._lock:
                    self.untrusted_handles.add(h_device)
            device_kind = "KEYBOARD"
        elif dev_type == RIM_TYPEMOUSE and self.monitor_mice:
            device_kind = "MOUSE"
        else:
            # Fallback if RIDI_DEVICEINFO is unavailable in mocks or unsupported stubs
            if dev_type is not None:
                return
            device_kind = "KEYBOARD"
            if not self.is_handle_trusted(h_device):
                with self._lock:
                    self.untrusted_handles.add(h_device)

        desc = (
            describe_raw_keyboard(h_device)
            if device_kind == "KEYBOARD"
            else describe_raw_device(h_device, device_kind=device_kind)
        )
        if not desc:
            return
        status = self._effective_status(desc)
        with self._lock:
            self.handle_map[h_device] = desc
            if device_kind == "KEYBOARD":
                if status in ("ALLOW_INTERNAL", "ALLOW_ENROLLED", "ALLOW_SESSION"):
                    self.trusted_handles.add(h_device)
                    self.untrusted_handles.discard(h_device)
                else:
                    self.untrusted_handles.add(h_device)
                    self.trusted_handles.discard(h_device)

        self._notify_device_arrival(desc, status, "raw_input_arrival")
        if status in ("UNTRUSTED", "BLOCKED"):
            self._handle_untrusted_found(desc, status)

    def _process_raw_removal(self, h_device: int) -> None:
        removed_inst = None
        is_self_pnp_disable = False
        with self._lock:
            removed = self.handle_map.pop(h_device, None)
            self.trusted_handles.discard(h_device)
            self.untrusted_handles.discard(h_device)
            if removed:
                removed_inst = removed.instance_id
                is_self_pnp_disable = removed_inst in self._pnp_quarantined
                if not is_self_pnp_disable:
                    self._prompted_instances.discard(removed_inst)
                    self._prompted_instances.discard(removed_inst.upper())
                    # Temporary "Allow Until Unplug" permission must expire on physical USB removal
                    if removed.transport == "USB":
                        self._session_allowed.discard(removed_inst.upper())
                        self.known_pnp_present_blocked.discard(removed_inst.upper())
                    self._cleanup_composite_if_gone_locked(removed)
        # Do not auto-close the user's approval dialog if removal was caused by our own pnputil disable
        if self.on_device_removed and not is_self_pnp_disable:
            self.on_device_removed(h_device, removed_inst)

    def _process_raw_input(self, lparam: int) -> None:
        header = RAWINPUTHEADER()
        sz = wintypes.UINT(ctypes.sizeof(RAWINPUTHEADER))
        rc = _user32.GetRawInputData(
            wintypes.HANDLE(lparam), RID_INPUT, ctypes.byref(header), ctypes.byref(sz), ctypes.sizeof(RAWINPUTHEADER)
        )
        if rc == 0xFFFFFFFF:
            return
        h_dev = int(header.hDevice) if header.hDevice else 0
        if h_dev == 0:
            # Software-injected input (SendInput/keybd_event) has hDevice == NULL
            return
        if header.dwType == RIM_TYPEKEYBOARD:
            if not self.is_handle_trusted(h_dev):
                with self._lock:
                    already_known = h_dev in self.untrusted_handles
                if not already_known:
                    self._process_raw_arrival(h_dev)
        elif header.dwType == RIM_TYPEMOUSE and self.monitor_mice:
            with self._lock:
                already_known = h_dev in self.handle_map
            if not already_known:
                self._process_raw_arrival(h_dev)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_INPUT_DEVICE_CHANGE:
            h_dev = int(lparam) if lparam else 0
            if wparam == GIDC_ARRIVAL and h_dev:
                self._process_raw_arrival(h_dev)
            elif wparam == GIDC_REMOVAL and h_dev:
                self._process_raw_removal(h_dev)
            return 0
        if msg == WM_INPUT:
            self._process_raw_input(lparam)
            return 0
        if msg == WM_DEVICECHANGE and wparam in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVNODES_CHANGED):
            self._check_new_usb_network_adapters()
            self._check_pnp_disabled_replugs()
        elif msg == WM_POWERBROADCAST and wparam in (PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND):
            threading.Thread(target=self._handle_resume_or_unlock, args=("POWER_RESUME",), daemon=True).start()
            return 1
        elif msg == WM_WTSSESSION_CHANGE and wparam == WTS_SESSION_UNLOCK:
            threading.Thread(target=self._handle_resume_or_unlock, args=("SESSION_UNLOCK",), daemon=True).start()
            return 0
        elif msg == WM_DESTROY:
            try:
                _wtsapi32.WTSUnRegisterSessionNotification(hwnd)
            except Exception:
                pass
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _handle_resume_or_unlock(self, reason: str) -> None:
        """Re-audits attached hardware and refreshes hooks after OS sleep or lock screen."""
        time.sleep(0.5)
        self.scan_initial_devices()
        if self.on_wake_or_unlock:
            self.on_wake_or_unlock(reason)

    def start(self) -> bool:
        if not IS_WINDOWS or self._running:
            return False
        self._running = True
        self._ready_event.clear()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="spectre-rawinput-monitor")
        self._thread.start()
        self._ready_event.wait(timeout=3.0)
        return self._hwnd is not None

    def _run_loop(self) -> None:
        self._wndproc_ref = WNDPROC(self._wndproc)
        hinst = _kernel32.GetModuleHandleW(None)
        cls_name = f"SpectreRawInputMonitor_{os.getpid()}"

        cls = WNDCLASSEXW(
            cbSize=ctypes.sizeof(WNDCLASSEXW),
            lpfnWndProc=self._wndproc_ref,
            hInstance=hinst,
            lpszClassName=cls_name,
        )
        _user32.RegisterClassExW(ctypes.byref(cls))

        # Top-level hidden window (parent=None) receives WM_POWERBROADCAST and WTS session unlock
        hwnd = _user32.CreateWindowExW(
            0, cls_name, "SpectreDeviceTrust", 0, 0, 0, 0, 0, None, None, hinst, None
        )
        self._hwnd = hwnd
        if hwnd:
            rids = [RAWINPUTDEVICE(0x01, 0x06, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, hwnd)]
            if self.monitor_mice:
                rids.append(RAWINPUTDEVICE(0x01, 0x02, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, hwnd))
            arr = (RAWINPUTDEVICE * len(rids))(*rids)
            _user32.RegisterRawInputDevices(arr, len(rids), ctypes.sizeof(RAWINPUTDEVICE))
            _wtsapi32.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
        self._ready_event.set()

        if not hwnd:
            return

        msg = wintypes.MSG()
        while self._running and _user32.GetMessageW(ctypes.byref(msg), hwnd, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

    def stop(self) -> None:
        self._running = False
        if IS_WINDOWS and self._hwnd:
            _user32.PostMessageW(self._hwnd, WM_DESTROY, 0, 0)
            self._hwnd = None


def _cli_main() -> None:
    parser = argparse.ArgumentParser(description="SpectreKernel v2.0 Hardware Device Trust Utility")
    parser.add_argument("--list", action="store_true", help="List keyboards and USB network adapters with trust status")
    parser.add_argument("--enroll", action="store_true", help="Interactively enroll or block external devices")
    parser.add_argument("--monitor-mice", action="store_true", help="Include mouse / touchpad HID devices")
    parser.add_argument("--enable", metavar="INSTANCE_ID", help="Re-enable a previously disabled PnP device ID (uses Admin/UAC)")
    parser.add_argument("--store", default=None, help="Path to trusted_devices.json")
    args = parser.parse_args()

    if args.enable:
        ok, msg = set_device_enabled(args.enable, enabled=True, prompt_uac=True)
        print(f"{'[+]' if ok else '[-]'} PnP enable ({args.enable}): {msg or ('OK' if ok else 'Failed')}")
        sys.exit(0 if ok else 1)

    store = TrustedDeviceStore(args.store)
    devices = enumerate_raw_devices(include_mice=args.monitor_mice) + enumerate_usb_network_adapters()

    if args.list or not args.enroll:
        print(f"SpectreKernel Device Trust Store: {store.store_path}")
        print(f"Admin PnP Quarantine Capable: {is_admin()}")
        print("-" * 78)
        for d in devices:
            status = store.evaluate_device(d)
            vp = d.vid_pid or "N/A"
            print(f"[{status:<14}] {d.device_kind:<8} | {d.transport:<9} | {vp:<9} | {d.friendly_name}")
            print(f"                 Instance: {d.instance_id}")
        return

    for d in devices:
        if d.transport == "INTERNAL":
            continue
        status = store.evaluate_device(d)
        print(f"\nDevice: {d.friendly_name}")
        print(f"  Kind: {d.device_kind} | Transport: {d.transport} | VID:PID: {d.vid_pid or 'N/A'}")
        print(f"  InstanceId: {d.instance_id}")
        print(f"  Current Status: {status}")
        ans = input("Trust this device? [a=Allow / b=Block / s=Skip]: ").strip().lower()
        if ans == "a":
            store.set_decision(d, "ALLOW")
            if is_device_pnp_disabled(d.instance_id):
                set_device_enabled(d.instance_id, enabled=True, prompt_uac=True)
            print("  -> Saved as ALLOW")
        elif ans == "b":
            store.set_decision(d, "BLOCK")
            print("  -> Saved as BLOCK")


if __name__ == "__main__":
    _cli_main()
