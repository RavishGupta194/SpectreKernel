"""
SpectreKernel Phase 3B - Windows Runtime Behaviour Monitoring (Observation-Only)
================================================================================
Extends Phase 3A process & HID-arrival telemetry with native Windows runtime
sensors in STRICT OBSERVATION-ONLY mode (`WARN` / `OBSERVED_ONLY`):
  1. Filesystem Watcher: Overlapped `ReadDirectoryChangesW` monitoring scoped
     user/staging/startup directories for CREATED / MODIFIED / DELETED / RENAMED
     events + sliding-window bulk file activity detection.
  2. Registry Persistence Watcher: Event-driven `RegNotifyChangeKeyValue` +
     `winreg` diffing across user/system Run, RunOnce, Policy Run, Environment
     logon scripts, and Shell Folder Startup entries.
  3. Network Connection Metadata Collector: Non-blocking outbound TCP/UDP socket
     metadata snapshots (never infers malicious intent or kills by port alone).
  4. Multi-Sensor Correlation Engine (`RuntimeBehaviorCorrelator`): Connects
     HID arrivals, shell/LOLBin spawns, temp/startup file drops, bulk file
     activity, registry persistence edits, and outbound network metadata.

Privacy & Safety Boundaries:
  - `METADATA_ONLY` default: retains hashes (`sha256` + lengths) for registry
    value payloads and path/extension metadata, never file contents or raw cmdlines.
  - Zero process kills, zero file modifications/quarantine, zero custom drivers.
"""

from __future__ import annotations

import collections
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import ipaddress
import math
import os
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Set, Tuple

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

if os.name == "nt":
    import winreg
else:  # pragma: no cover
    winreg = None

try:
    from .runtime_telemetry import (
        BoundedRingBuffer,
        DeviceArrivalEvent,
        IS_WINDOWS,
        ProcessSpawnEvent,
        TARGET_SHELL_IMAGES,
        hash_cmdline_metadata,
        normalize_image_name,
    )
    from .ransomware_detector import (
        EntropyProfile,
        RansomwareAssessment,
        RansomwareDetector,
        measure_file_entropy_profile,
    )
except ImportError:
    from runtime_telemetry import (
        BoundedRingBuffer,
        DeviceArrivalEvent,
        IS_WINDOWS,
        ProcessSpawnEvent,
        TARGET_SHELL_IMAGES,
        hash_cmdline_metadata,
        normalize_image_name,
    )
    from ransomware_detector import (
        EntropyProfile,
        RansomwareAssessment,
        RansomwareDetector,
        measure_file_entropy_profile,
    )


# ---------------------------------------------------------------------------
# Constants & Policy Configuration
# ---------------------------------------------------------------------------

FS_SOURCE_WIN32 = "WIN32_READ_DIRECTORY_CHANGES"
FS_SOURCE_SYNTHETIC = "SYNTHETIC_FS"
FS_SOURCE_UNAVAILABLE = "UNAVAILABLE"

REG_SOURCE_WIN32 = "WIN32_REG_NOTIFY_CHANGE"
REG_SOURCE_SYNTHETIC = "SYNTHETIC_REG"
REG_SOURCE_UNAVAILABLE = "UNAVAILABLE"

NET_SOURCE_PSUTIL = "PSUTIL_NET_CONNECTIONS"
NET_SOURCE_SYNTHETIC = "SYNTHETIC_NET"
NET_SOURCE_UNAVAILABLE = "UNAVAILABLE"

DEFAULT_BEHAVIOR_RING_CAPACITY = 4096
DEFAULT_CORRELATION_WINDOW_SEC = 60.0
DEFAULT_BULK_WINDOW_SEC = 10.0
DEFAULT_BULK_FS_THRESHOLD = 15
DEFAULT_BULK_RENAME_THRESHOLD = 8
DEFAULT_BEHAVIOR_DEDUPE_SEC = 10.0
DEFAULT_NET_POLL_INTERVAL_SEC = 1.0
MAX_NET_POLL_INTERVAL_SEC = 5.0
DEFAULT_REGISTRY_RESCAN_SEC = 2.5

# Extensions of interest when created/written in staging or Startup paths
STAGING_DROP_EXTS = frozenset(
    {
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".hta",
        ".wsf",
        ".exe",
        ".dll",
        ".msi",
        ".scr",
        ".lnk",
        ".py",
        ".pyw",
    }
)

# Correlated scripts/interpreters checked alongside TARGET_SHELL_IMAGES
INTERPRETER_NET_IMAGES = TARGET_SHELL_IMAGES | frozenset(
    {
        "python",
        "python3",
        "pythonw",
        "py",
        "curl",
        "wget",
        "node",
    }
)

# Spectre's exact canonical runtime log directories & filenames (prevents Desktop\logs\... spoofing)
_SPECTRE_LOGS_DIR = os.path.normcase(
    os.path.realpath(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs")))
)
_SPECTRE_USER_VAULT_DIR = os.path.normcase(
    os.path.realpath(os.path.abspath(os.path.expanduser("~/.spectre")))
)
_SPECTRE_SELF_LOG_FILENAMES = frozenset(
    {
        "security_events.jsonl",
        "badusb_shield.log",
        "spectre_audit.log",
        "trusted_devices.json",
        "forensic_incidents.json",
    }
)

# Win32 ReadDirectoryChangesW & Event constants
_FILE_LIST_DIRECTORY = 0x0001
_FILE_SHARE_ALL = 0x00000007
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OVERLAPPED = 0x40000000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_FILE_NOTIFY_CHANGE_MASK = 0x01 | 0x02 | 0x08 | 0x10 | 0x40  # FILE_NAME|DIR_NAME|SIZE|LAST_WRITE|CREATION
_ERROR_IO_PENDING = 997
_ERROR_NOTIFY_ENUM_DIR = 1022
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x00000102
_WAIT_FAILED = 0xFFFFFFFF

_FILE_ACTION_MAP = {
    1: "CREATED",
    2: "DELETED",
    3: "MODIFIED",
    4: "RENAMED_OLD",
    5: "RENAMED_NEW",
}

_REG_NOTIFY_CHANGE_NAME = 0x00000001
_REG_NOTIFY_CHANGE_LAST_SET = 0x00000004


def _hash_value_metadata(raw_value: Any) -> Tuple[str, int, str]:
    """Return `(sha256_hex, length, normalized_category_hint)` without storing raw data."""
    if raw_value is None:
        text = ""
    elif isinstance(raw_value, bytes):
        digest = hashlib.sha256(raw_value).hexdigest()
        return digest, len(raw_value), "binary"
    elif isinstance(raw_value, (list, tuple)):
        text = "\n".join(str(x) for x in raw_value)
    else:
        text = str(raw_value)

    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    low = text.strip().lower()
    hint = "generic"
    for candidate in ("powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "python"):
        if candidate in low:
            hint = candidate
            break
    else:
        if any(ext in low for ext in (".ps1", ".bat", ".cmd", ".vbs", ".hta", ".js")):
            hint = "script_path"
        elif low.endswith(".exe") or ".exe " in low:
            hint = "executable"
    return digest, len(text), hint


def _norm_path(path: str) -> str:
    if not path:
        return ""
    return os.path.normpath(path)


def _is_self_artifact_path(path: str) -> bool:
    if not path:
        return False
    try:
        canon = os.path.normcase(os.path.realpath(os.path.abspath(path)))
    except OSError:
        return False
    parent = os.path.dirname(canon)
    base = os.path.basename(canon)
    if base not in _SPECTRE_SELF_LOG_FILENAMES:
        return False
    return parent == _SPECTRE_LOGS_DIR or parent == _SPECTRE_USER_VAULT_DIR


def _classify_path_zone(path: str) -> str:
    low = (path or "").replace("/", "\\").lower()
    if "\\start menu\\programs\\startup" in low:
        return "STARTUP"
    if "\\appdata\\local\\temp" in low or "\\windows\\temp" in low or low.startswith("/tmp/"):
        return "TEMP_STAGING"
    if "\\downloads\\" in low or low.endswith("\\downloads"):
        return "DOWNLOADS"
    if "\\desktop\\" in low or low.endswith("\\desktop"):
        return "DESKTOP"
    if "\\documents\\" in low or low.endswith("\\documents"):
        return "DOCUMENTS"
    if "\\users\\public\\" in low:
        return "PUBLIC_STAGING"
    return "USER_SCOPED"


def default_monitored_fs_paths() -> List[str]:
    """Return existing high-signal user/staging directories (scoped to bound noise/CPU)."""
    candidates: List[str] = []
    home = os.path.expanduser("~")
    if home and os.path.isdir(home):
        for rel in (
            "Desktop",
            "Documents",
            "Downloads",
            os.path.join("OneDrive", "Desktop"),
            os.path.join("OneDrive", "Documents"),
            os.path.join("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
        ):
            p = os.path.join(home, rel)
            if os.path.isdir(p):
                candidates.append(p)
    for env_key in ("TEMP", "TMP"):
        tp = os.environ.get(env_key, "").strip()
        if tp and os.path.isdir(tp):
            candidates.append(tp)

    deduped: List[str] = []
    seen: Set[str] = set()
    for path in candidates:
        canon = os.path.normcase(os.path.realpath(os.path.abspath(path)))
        if canon not in seen:
            seen.add(canon)
            deduped.append(os.path.abspath(path))
    return deduped


def _sanitize_notify_child_path(root_dir: str, rel_name: str) -> str:
    """Contain Win32 relative path safely inside `root_dir`, rejecting drive/UNC/.. escapes."""
    root_abs = _norm_path(os.path.abspath(root_dir))
    clean_rel = (rel_name or "").split("\x00", 1)[0].strip().lstrip("\\/")
    if not clean_rel or os.path.isabs(clean_rel) or ":" in clean_rel.split("\\", 1)[0].split("/", 1)[0]:
        return root_abs
    joined = _norm_path(os.path.abspath(os.path.join(root_abs, clean_rel)))
    try:
        if os.path.commonpath([os.path.normcase(root_abs), os.path.normcase(joined)]) != os.path.normcase(root_abs):
            return root_abs
    except ValueError:
        return root_abs
    return joined


def parse_file_notify_information(raw: bytes, root_dir: str) -> List[Tuple[str, str, Optional[str]]]:
    """
    Parse Win32 `FILE_NOTIFY_INFORMATION` record chain from raw bytes.
    Returns list of `(action_str, full_path, old_path_if_rename)`.
    """
    entries: List[Tuple[str, str]] = []
    offset = 0
    total = len(raw)
    max_iters = max(1, (total // 12) + 1)
    iters = 0
    while offset + 12 <= total and iters < max_iters:
        iters += 1
        next_entry = int.from_bytes(raw[offset : offset + 4], "little")
        action_code = int.from_bytes(raw[offset + 4 : offset + 8], "little")
        fn_len = int.from_bytes(raw[offset + 8 : offset + 12], "little")
        name_start = offset + 12
        name_end = min(total, name_start + fn_len)
        even_len = max(0, (name_end - name_start) & ~1)
        rel_name = raw[name_start : name_start + even_len].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        action_str = _FILE_ACTION_MAP.get(action_code, f"UNKNOWN_{action_code}")
        full_path = _sanitize_notify_child_path(root_dir, rel_name)
        entries.append((action_str, full_path))
        if next_entry == 0:
            break
        if next_entry < 12 or offset + next_entry > total:
            break
        offset += next_entry

    # Pair adjacent RENAMED_OLD -> RENAMED_NEW into unified RENAMED events
    merged: List[Tuple[str, str, Optional[str]]] = []
    i = 0
    while i < len(entries):
        act, path = entries[i]
        if act == "RENAMED_OLD":
            if i + 1 < len(entries) and entries[i + 1][0] == "RENAMED_NEW":
                merged.append(("RENAMED", entries[i + 1][1], path))
                i += 2
                continue
            merged.append(("RENAMED_OLD", path, None))
        elif act == "RENAMED_NEW":
            merged.append(("RENAMED", path, None))
        else:
            merged.append((act, path, None))
        i += 1
    return merged


# ---------------------------------------------------------------------------
# Phase 3B Data Models (Strictly Metadata-Only)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FileSystemEvent:
    action: str  # CREATED, MODIFIED, DELETED, RENAMED
    path: str
    old_path: str = ""
    ext_after: str = ""
    ext_before: str = ""
    zone: str = "USER_SCOPED"
    ts: float = field(default_factory=time.time)
    source: str = FS_SOURCE_WIN32
    path_sha256: str = ""
    detected_ts: Optional[float] = None
    pid_hint: int = 0
    entropy_profile: Optional[EntropyProfile] = None

    @classmethod
    def from_paths(
        cls,
        action: str,
        path: str,
        old_path: str = "",
        ts: Optional[float] = None,
        source: str = FS_SOURCE_WIN32,
        detected_ts: Optional[float] = None,
        pid_hint: int = 0,
        entropy_profile: Optional[EntropyProfile] = None,
    ) -> "FileSystemEvent":
        norm_p = _norm_path(path)
        norm_old = _norm_path(old_path) if old_path else ""
        _, ext_after = os.path.splitext(norm_p.lower())
        _, ext_before = os.path.splitext(norm_old.lower()) if norm_old else ("", "")
        zone = _classify_path_zone(norm_p)
        p_sha = hashlib.sha256(norm_p.encode("utf-8", errors="replace")).hexdigest()
        now_ts = float(ts if ts is not None else time.time())
        return cls(
            action=(action or "").strip().upper(),
            path=norm_p,
            old_path=norm_old,
            ext_after=ext_after,
            ext_before=ext_before,
            zone=zone,
            ts=now_ts,
            source=source,
            path_sha256=p_sha,
            detected_ts=float(detected_ts if detected_ts is not None else time.time()),
            pid_hint=int(pid_hint or 0),
            entropy_profile=entropy_profile,
        )


@dataclass(frozen=True)
class RegistryModificationEvent:
    op: str  # SET, MODIFIED, DELETED
    hive: str
    key_path: str
    value_name: str
    value_type: int
    value_sha256: str
    value_length: int
    value_hint: str = "generic"
    ts: float = field(default_factory=time.time)
    source: str = REG_SOURCE_WIN32
    detected_ts: Optional[float] = None

    @classmethod
    def create(
        cls,
        op: str,
        hive: str,
        key_path: str,
        value_name: str,
        raw_value: Any,
        value_type: int = 0,
        ts: Optional[float] = None,
        source: str = REG_SOURCE_WIN32,
    ) -> "RegistryModificationEvent":
        v_sha, v_len, v_hint = _hash_value_metadata(raw_value)
        now_ts = float(ts if ts is not None else time.time())
        return cls(
            op=(op or "").strip().upper(),
            hive=hive,
            key_path=key_path,
            value_name=value_name,
            value_type=int(value_type or 0),
            value_sha256=v_sha,
            value_length=v_len,
            value_hint=v_hint,
            ts=now_ts,
            source=source,
            detected_ts=time.time(),
        )


@dataclass(frozen=True)
class NetworkConnectionEvent:
    pid: int
    image: str
    remote_ip: str
    remote_port: int
    local_port: int = 0
    protocol: str = "TCP"
    status: str = "ESTABLISHED"
    is_loopback: bool = False
    ts: float = field(default_factory=time.time)
    source: str = NET_SOURCE_PSUTIL
    detected_ts: Optional[float] = None


@dataclass(frozen=True)
class BehaviorAlert:
    event_type: str
    rule_id: str
    severity_score: float
    summary: str
    pid: int = 0
    image: str = ""
    target: str = ""
    correlated_signals: Tuple[str, ...] = ()
    metadata: Dict[str, Any] = field(default_factory=dict)
    decision: str = "WARN"
    pre_execution_prevented: bool = False
    prevention_stage: str = "OBSERVATION_ONLY"
    logging_mode: str = "METADATA_ONLY"
    source: str = "RuntimeBehaviorMonitor"
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "rule_id": self.rule_id,
            "decision": self.decision,
            "pre_execution_prevented": self.pre_execution_prevented,
            "prevention_stage": self.prevention_stage,
            "logging_mode": self.logging_mode,
            "severity_score": round(float(self.severity_score), 3),
            "summary": self.summary,
            "pid": self.pid,
            "image": self.image,
            "target": self.target,
            "correlated_signals": list(self.correlated_signals),
            "metadata": dict(self.metadata),
            "source": self.source,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Win32 Overlapped Structure for ReadDirectoryChangesW
# ---------------------------------------------------------------------------

_ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", _ULONG_PTR),
        ("InternalHigh", _ULONG_PTR),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


# ---------------------------------------------------------------------------
# Sensor 1: Native Windows Filesystem Watcher (ReadDirectoryChangesW)
# ---------------------------------------------------------------------------


class WindowsFileSystemWatcher:
    """
    Event-driven Windows filesystem watcher using overlapped `ReadDirectoryChangesW`.
    Standard-user compatible, zero polling loop, tracks kernel buffer overflows.
    """

    def __init__(
        self,
        paths: Optional[Sequence[str]] = None,
        on_event: Optional[Callable[[FileSystemEvent], None]] = None,
        buf_size: int = 65536,
        sample_entropy: bool = True,
    ):
        self.paths: List[str] = [os.path.abspath(p) for p in (paths if paths is not None else default_monitored_fs_paths())]
        self.on_event = on_event
        self.buf_size = max(4096, int(buf_size))
        self.sample_entropy = bool(sample_entropy)
        self.active_source: str = FS_SOURCE_UNAVAILABLE
        self.watched_paths: List[str] = []
        self.skipped_paths: List[Tuple[str, str]] = []
        self.events_captured: int = 0
        self.events_ignored_self: int = 0
        self.overflow_count: int = 0
        self.latencies_ms: Deque[float] = collections.deque(maxlen=4096)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._stop_win32_evt = None
        self._dir_handles: List[Any] = []
        self._io_events: List[Any] = []

    def _watch_dir_worker(self, dir_path: str, dir_handle: Any, io_evt: Any, stop_evt: Any) -> None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        buf = (ctypes.c_ubyte * self.buf_size)()
        ov = _OVERLAPPED()
        ov.hEvent = io_evt
        bytes_ret = wintypes.DWORD(0)
        wait_handles = (wintypes.HANDLE * 2)(stop_evt, io_evt)

        while not self._stop_event.is_set():
            k32.ResetEvent(io_evt)
            bytes_ret.value = 0
            ctypes.set_last_error(0)
            ok = k32.ReadDirectoryChangesW(
                dir_handle,
                ctypes.byref(buf),
                self.buf_size,
                True,
                _FILE_NOTIFY_CHANGE_MASK,
                None,
                ctypes.byref(ov),
                None,
            )
            err = ctypes.get_last_error()
            if not ok and err != _ERROR_IO_PENDING:
                break

            wait_rc = k32.WaitForMultipleObjects(2, wait_handles, False, 0xFFFFFFFF)
            if wait_rc == _WAIT_OBJECT_0 or self._stop_event.is_set():
                try:
                    k32.CancelIoEx(dir_handle, ctypes.byref(ov))
                    # Wait synchronously for cancelled IRP completion before freeing stack ov/buf
                    k32.GetOverlappedResult(dir_handle, ctypes.byref(ov), ctypes.byref(bytes_ret), True)
                except Exception:
                    pass
                break
            if wait_rc != (_WAIT_OBJECT_0 + 1):
                break

            ctypes.set_last_error(0)
            ov_ok = k32.GetOverlappedResult(dir_handle, ctypes.byref(ov), ctypes.byref(bytes_ret), False)
            ov_err = ctypes.get_last_error()
            n_bytes = int(bytes_ret.value)
            if (not ov_ok and ov_err == _ERROR_NOTIFY_ENUM_DIR) or n_bytes == 0:
                with self._lock:
                    self.overflow_count += 1
                continue

            now_ts = time.time()
            raw = bytes(buf[:n_bytes])
            parsed = parse_file_notify_information(raw, dir_path)
            for action, fpath, old_fpath in parsed:
                if _is_self_artifact_path(fpath) or (old_fpath and _is_self_artifact_path(old_fpath)):
                    with self._lock:
                        self.events_ignored_self += 1
                    continue
                ent_prof = None
                if self.sample_entropy and action in ("CREATED", "MODIFIED", "RENAMED"):
                    ent_prof = measure_file_entropy_profile(fpath)
                ev = FileSystemEvent.from_paths(
                    action=action,
                    path=fpath,
                    old_path=old_fpath or "",
                    ts=now_ts,
                    source=FS_SOURCE_WIN32,
                    detected_ts=now_ts,
                    entropy_profile=ent_prof,
                )
                with self._lock:
                    self.events_captured += 1
                if self.on_event is not None:
                    try:
                        self.on_event(ev)
                    except Exception:
                        pass

    def start(self) -> str:
        if self._threads or self._dir_handles:
            self.stop()
        self._stop_event.clear()
        self.watched_paths.clear()
        self.skipped_paths.clear()

        if not IS_WINDOWS:
            self.active_source = FS_SOURCE_UNAVAILABLE
            return self.active_source

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.SetEvent.argtypes = [wintypes.HANDLE]
        k32.SetEvent.restype = wintypes.BOOL
        k32.ResetEvent.argtypes = [wintypes.HANDLE]
        k32.ResetEvent.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.ReadDirectoryChangesW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        k32.ReadDirectoryChangesW.restype = wintypes.BOOL
        k32.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD]
        k32.WaitForMultipleObjects.restype = wintypes.DWORD
        k32.GetOverlappedResult.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
        k32.GetOverlappedResult.restype = wintypes.BOOL
        k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.CancelIoEx.restype = wintypes.BOOL

        self._stop_win32_evt = k32.CreateEventW(None, True, False, None)
        if not self._stop_win32_evt:
            self.active_source = FS_SOURCE_UNAVAILABLE
            return self.active_source

        for p in self.paths:
            if not os.path.isdir(p):
                self.skipped_paths.append((p, "directory_missing"))
                continue
            ctypes.set_last_error(0)
            h_dir = k32.CreateFileW(
                p,
                _FILE_LIST_DIRECTORY,
                _FILE_SHARE_ALL,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OVERLAPPED,
                None,
            )
            if not h_dir or h_dir == _INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                self.skipped_paths.append((p, f"CreateFileW_err_{err}"))
                continue
            io_evt = k32.CreateEventW(None, True, False, None)
            if not io_evt:
                k32.CloseHandle(h_dir)
                self.skipped_paths.append((p, "CreateEventW_failed"))
                continue
            self._dir_handles.append(h_dir)
            self._io_events.append(io_evt)
            self.watched_paths.append(p)
            t = threading.Thread(
                target=self._watch_dir_worker,
                args=(p, h_dir, io_evt, self._stop_win32_evt),
                name=f"SpectrePhase3BFS:{os.path.basename(p)[:18]}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

        self.active_source = FS_SOURCE_WIN32 if self.watched_paths else FS_SOURCE_UNAVAILABLE
        return self.active_source

    def stop(self) -> None:
        self._stop_event.set()
        if IS_WINDOWS and self._stop_win32_evt:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            try:
                k32.SetEvent(self._stop_win32_evt)
            except Exception:
                pass
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        self._threads.clear()
        if IS_WINDOWS:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            for h in self._dir_handles:
                try:
                    k32.CloseHandle(h)
                except Exception:
                    pass
            for ev in self._io_events:
                try:
                    k32.CloseHandle(ev)
                except Exception:
                    pass
            if self._stop_win32_evt:
                try:
                    k32.CloseHandle(self._stop_win32_evt)
                except Exception:
                    pass
        self._dir_handles.clear()
        self._io_events.clear()
        self._stop_win32_evt = None


# ---------------------------------------------------------------------------
# Sensor 2: Registry Persistence Monitor (RegNotifyChangeKeyValue + winreg)
# ---------------------------------------------------------------------------


DEFAULT_REGISTRY_WATCH_SPECS: Tuple[Tuple[str, str], ...] = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
    ("HKCU", r"Environment"),
    ("HKCU", r"Software\Microsoft\Command Processor"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
)

_HIVE_MAP = {
    "HKCU": getattr(winreg, "HKEY_CURRENT_USER", 0) if winreg else 0,
    "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", 0) if winreg else 0,
}


def diff_registry_snapshots(
    hive: str,
    key_path: str,
    old_snap: Dict[str, Tuple[int, Any]],
    new_snap: Dict[str, Tuple[int, Any]],
    *,
    ts: Optional[float] = None,
    source: str = REG_SOURCE_WIN32,
    interesting_names: Optional[Set[str]] = None,
) -> List[RegistryModificationEvent]:
    """
    Pure helper diffing two `(value_name -> (reg_type, raw_value))` dicts.
    Produces SET / MODIFIED / DELETED `RegistryModificationEvent` entries cleanly.
    """
    events: List[RegistryModificationEvent] = []
    now_ts = float(ts if ts is not None else time.time())
    all_names = set(old_snap.keys()) | set(new_snap.keys())
    for name in sorted(all_names):
        if interesting_names is not None and name not in interesting_names:
            continue
        in_old = name in old_snap
        in_new = name in new_snap
        if not in_old and in_new:
            v_type, v_raw = new_snap[name]
            events.append(RegistryModificationEvent.create("SET", hive, key_path, name, v_raw, v_type, ts=now_ts, source=source))
        elif in_old and not in_new:
            v_type, v_raw = old_snap[name]
            events.append(RegistryModificationEvent.create("DELETED", hive, key_path, name, v_raw, v_type, ts=now_ts, source=source))
        elif in_old and in_new:
            old_t, old_v = old_snap[name]
            new_t, new_v = new_snap[name]
            if old_t != new_t or old_v != new_v:
                events.append(RegistryModificationEvent.create("MODIFIED", hive, key_path, name, new_v, new_t, ts=now_ts, source=source))
    return events


class WindowsRegistryMonitor:
    """
    Event-driven registry persistence monitor using `RegNotifyChangeKeyValue`
    with `winreg` baseline/diffing (`METADATA_ONLY` value hashes).
    """

    def __init__(
        self,
        watch_specs: Optional[Sequence[Tuple[str, str]]] = None,
        on_event: Optional[Callable[[RegistryModificationEvent], None]] = None,
        rescan_interval_sec: float = DEFAULT_REGISTRY_RESCAN_SEC,
    ):
        self.watch_specs: List[Tuple[str, str]] = list(watch_specs if watch_specs is not None else DEFAULT_REGISTRY_WATCH_SPECS)
        self.on_event = on_event
        self.rescan_interval_sec = max(0.5, float(rescan_interval_sec))
        self.active_source: str = REG_SOURCE_UNAVAILABLE
        self.watched_keys: List[str] = []
        self.skipped_keys: List[Tuple[str, str]] = []
        self.events_captured: int = 0

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stop_win32_evt = None
        self._handles: List[Tuple[str, str, Any, Any]] = []  # (hive, key_path, py_hkey, evt_handle)
        self._snapshots: Dict[Tuple[str, str], Dict[str, Tuple[int, Any]]] = {}

    @staticmethod
    def _read_key_values(py_hkey: Any) -> Dict[str, Tuple[int, Any]]:
        vals: Dict[str, Tuple[int, Any]] = {}
        if winreg is None:
            return vals
        try:
            _, value_count, _ = winreg.QueryInfoKey(py_hkey)
            for idx in range(int(value_count)):
                try:
                    name, val, v_type = winreg.EnumValue(py_hkey, idx)
                    vals[str(name)] = (int(v_type), val)
                except OSError:
                    break
        except OSError:
            pass
        return vals

    @staticmethod
    def _interesting_subset(key_path: str) -> Optional[Set[str]]:
        low = (key_path or "").lower()
        if low.endswith("environment"):
            return {"UserInitMprLogonScript", "ComSpec"}
        if low.endswith("user shell folders"):
            return {"Startup", "Common Startup"}
        if low.endswith("command processor"):
            return {"AutoRun"}
        return None

    def scan_once(self) -> List[RegistryModificationEvent]:
        """Re-enumerate opened registry handles synchronously (used both on notify and cleanly in tests)."""
        emitted: List[RegistryModificationEvent] = []
        now_ts = time.time()
        with self._lock:
            items = list(self._handles)
        for hive, key_path, py_hkey, _ in items:
            cur_vals = self._read_key_values(py_hkey)
            with self._lock:
                old_vals = self._snapshots.get((hive, key_path), {})
                self._snapshots[(hive, key_path)] = cur_vals
            diffs = diff_registry_snapshots(
                hive,
                key_path,
                old_vals,
                cur_vals,
                ts=now_ts,
                source=REG_SOURCE_WIN32,
                interesting_names=self._interesting_subset(key_path),
            )
            for ev in diffs:
                emitted.append(ev)
                with self._lock:
                    self.events_captured += 1
                if self.on_event is not None:
                    try:
                        self.on_event(ev)
                    except Exception:
                        pass
        return emitted

    def _watch_loop(self) -> None:
        adv32 = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv32.RegNotifyChangeKeyValue.argtypes = [
            wintypes.HKEY,
            wintypes.BOOL,
            wintypes.DWORD,
            wintypes.HANDLE,
            wintypes.BOOL,
        ]
        adv32.RegNotifyChangeKeyValue.restype = wintypes.LONG

        def _arm(py_hkey, evt_h) -> bool:
            k32.ResetEvent(evt_h)
            rc = adv32.RegNotifyChangeKeyValue(
                int(py_hkey.handle),
                False,
                _REG_NOTIFY_CHANGE_NAME | _REG_NOTIFY_CHANGE_LAST_SET,
                evt_h,
                True,
            )
            return rc == 0

        for _, _, py_hkey, evt_h in self._handles:
            if not _arm(py_hkey, evt_h):
                return

        n_handles = 1 + len(self._handles)
        wait_arr = (wintypes.HANDLE * n_handles)(self._stop_win32_evt, *[h[3] for h in self._handles])
        timeout_ms = int(self.rescan_interval_sec * 1000)

        while not self._stop_event.is_set():
            rc = k32.WaitForMultipleObjects(n_handles, wait_arr, False, timeout_ms)
            if rc == _WAIT_OBJECT_0 or self._stop_event.is_set():
                break
            if rc == _WAIT_TIMEOUT:
                self.scan_once()
                continue
            idx = int(rc) - (_WAIT_OBJECT_0 + 1)
            if 0 <= idx < len(self._handles):
                hive, key_path, py_hkey, evt_h = self._handles[idx]
                armed_ok = _arm(py_hkey, evt_h)
                cur_vals = self._read_key_values(py_hkey)
                with self._lock:
                    old_vals = self._snapshots.get((hive, key_path), {})
                    self._snapshots[(hive, key_path)] = cur_vals
                now_ts = time.time()
                for ev in diff_registry_snapshots(
                    hive,
                    key_path,
                    old_vals,
                    cur_vals,
                    ts=now_ts,
                    source=REG_SOURCE_WIN32,
                    interesting_names=self._interesting_subset(key_path),
                ):
                    with self._lock:
                        self.events_captured += 1
                    if self.on_event is not None:
                        try:
                            self.on_event(ev)
                        except Exception:
                            pass
                if not armed_ok:
                    # Fallback periodic scan interval remains safe if key handle wait became invalid
                    self._stop_event.wait(self.rescan_interval_sec)
            else:
                break

    def start(self) -> str:
        if self._thread is not None or self._handles:
            self.stop()
        self._stop_event.clear()
        self.watched_keys.clear()
        self.skipped_keys.clear()
        self._handles.clear()
        self._snapshots.clear()

        if not IS_WINDOWS or winreg is None:
            self.active_source = REG_SOURCE_UNAVAILABLE
            return self.active_source

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD]
        k32.WaitForMultipleObjects.restype = wintypes.DWORD

        self._stop_win32_evt = k32.CreateEventW(None, True, False, None)
        if not self._stop_win32_evt:
            self.active_source = REG_SOURCE_UNAVAILABLE
            return self.active_source

        access = winreg.KEY_READ | winreg.KEY_NOTIFY
        for hive, key_path in self.watch_specs[:60]:
            root = _HIVE_MAP.get(hive.upper())
            if not root:
                self.skipped_keys.append((f"{hive}\\{key_path}", "unknown_hive"))
                continue
            try:
                py_hkey = winreg.OpenKeyEx(root, key_path, 0, access)
            except OSError as exc:
                self.skipped_keys.append((f"{hive}\\{key_path}", f"open_failed_{exc.winerror or type(exc).__name__}"))
                continue
            evt_h = k32.CreateEventW(None, True, False, None)
            if not evt_h:
                py_hkey.Close()
                self.skipped_keys.append((f"{hive}\\{key_path}", "event_failed"))
                continue
            self._snapshots[(hive, key_path)] = self._read_key_values(py_hkey)
            self._handles.append((hive, key_path, py_hkey, evt_h))
            self.watched_keys.append(f"{hive}\\{key_path}")

        if not self._handles:
            self.stop()
            self.active_source = REG_SOURCE_UNAVAILABLE
            return self.active_source

        self.active_source = REG_SOURCE_WIN32
        self._thread = threading.Thread(target=self._watch_loop, name="SpectrePhase3BRegMonitor", daemon=True)
        self._thread.start()
        return self.active_source

    def stop(self) -> None:
        self._stop_event.set()
        if IS_WINDOWS and self._stop_win32_evt:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            try:
                k32.SetEvent(self._stop_win32_evt)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None
        if IS_WINDOWS:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            for _, _, py_hkey, evt_h in self._handles:
                try:
                    py_hkey.Close()
                except Exception:
                    pass
                try:
                    k32.CloseHandle(evt_h)
                except Exception:
                    pass
            if self._stop_win32_evt:
                try:
                    k32.CloseHandle(self._stop_win32_evt)
                except Exception:
                    pass
        self._handles.clear()
        self._stop_win32_evt = None


# ---------------------------------------------------------------------------
# Sensor 3: Outbound Network Connection Metadata Collector
# ---------------------------------------------------------------------------


def _is_loopback_ip(ip: str) -> bool:
    s = (ip or "").strip()
    if not s:
        return True
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return bool(addr.is_loopback or addr.is_unspecified)
    except ValueError:
        low = s.lower()
        return low.startswith("127.") or low in ("::1", "::ffff:127.0.0.1", "0.0.0.0", "::")


class NetworkMetadataCollector:
    """
    Lightweight observation-only outbound connection metadata collector.
    Reuses `psutil.net_connections(kind='inet')`, keys PID identity cache on
    `(pid, create_time)` to resist Windows PID reuse, and bounds cache memory.
    """

    def __init__(
        self,
        on_event: Optional[Callable[[NetworkConnectionEvent], None]] = None,
        poll_interval_sec: float = DEFAULT_NET_POLL_INTERVAL_SEC,
        include_loopback: bool = False,
        ignored_pids: Optional[Set[int]] = None,
        snapshot_provider: Optional[Callable[[], List[Tuple[int, str, str, int, int, str]]]] = None,
    ):
        self.on_event = on_event
        self.poll_interval_sec = min(MAX_NET_POLL_INTERVAL_SEC, max(0.25, float(poll_interval_sec)))
        self.include_loopback = bool(include_loopback)
        self._ignored_pids: Set[int] = set(ignored_pids or {0, 4, os.getpid()})
        self._snapshot_provider = snapshot_provider
        self.active_source: str = NET_SOURCE_UNAVAILABLE
        self.events_captured: int = 0

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._seen_conns: Dict[Tuple[int, str, int], float] = {}
        self._pid_name_cache: Dict[int, Tuple[float, str]] = {}

    def register_ignored_pid(self, pid: int) -> None:
        if pid > 0:
            with self._lock:
                self._ignored_pids.add(int(pid))

    def _resolve_pid_image(self, pid: int) -> str:
        if psutil is None:
            return "unknown"
        try:
            proc = psutil.Process(pid)
            ct = float(proc.create_time() or 0.0)
            with self._lock:
                cached = self._pid_name_cache.get(pid)
            if cached is not None and abs(cached[0] - ct) < 1e-3:
                return cached[1]
            name = proc.name() or "unknown"
            with self._lock:
                if len(self._pid_name_cache) > 2048:
                    self._pid_name_cache.clear()
                self._pid_name_cache[pid] = (ct, name)
            return name
        except Exception:
            with self._lock:
                self._pid_name_cache.pop(pid, None)
            return "unknown"

    def scan_once(self, now: Optional[float] = None) -> List[NetworkConnectionEvent]:
        """Collect newly active outbound sockets since last snapshot."""
        now_ts = float(now if now is not None else time.time())
        raw_entries: List[Tuple[int, str, str, int, int, str]] = []

        if self._snapshot_provider is not None:
            raw_entries = list(self._snapshot_provider())
        elif psutil is not None:
            try:
                for conn in psutil.net_connections(kind="inet"):
                    if not conn.raddr or len(conn.raddr) < 2:
                        continue
                    pid = int(conn.pid or 0)
                    if pid <= 0:
                        continue
                    r_ip = str(conn.raddr.ip)
                    r_port = int(conn.raddr.port)
                    l_port = int(conn.laddr.port) if conn.laddr and len(conn.laddr) >= 2 else 0
                    status = str(getattr(conn, "status", "ESTABLISHED") or "ESTABLISHED")
                    if status in ("LISTEN", "NONE"):
                        continue
                    raw_entries.append((pid, self._resolve_pid_image(pid), r_ip, r_port, l_port, status))
            except Exception:
                return []
        else:
            return []

        emitted: List[NetworkConnectionEvent] = []
        with self._lock:
            ignored = set(self._ignored_pids)
            # Prune connection cache older than 60s
            if len(self._seen_conns) > 4096:
                stale = [k for k, t in self._seen_conns.items() if (now_ts - t) > 60.0]
                for sk in stale:
                    self._seen_conns.pop(sk, None)

        src = NET_SOURCE_SYNTHETIC if self._snapshot_provider is not None else NET_SOURCE_PSUTIL
        for pid, image, r_ip, r_port, l_port, status in raw_entries:
            if pid in ignored or r_port <= 0:
                continue
            loopback = _is_loopback_ip(r_ip)
            if loopback and not self.include_loopback:
                continue
            norm_img = normalize_image_name(image)
            key = (pid, r_ip, r_port)
            with self._lock:
                prev_ts = self._seen_conns.get(key)
                if prev_ts is not None and (now_ts - prev_ts) < 30.0:
                    continue
                self._seen_conns[key] = now_ts
                self.events_captured += 1

            ev = NetworkConnectionEvent(
                pid=pid,
                image=norm_img or image or "unknown",
                remote_ip=r_ip,
                remote_port=r_port,
                local_port=l_port,
                status=status,
                is_loopback=loopback,
                ts=now_ts,
                source=src,
                detected_ts=now_ts,
            )
            emitted.append(ev)
            if self.on_event is not None:
                try:
                    self.on_event(ev)
                except Exception:
                    pass
        return emitted

    def start(self) -> str:
        if self._thread is not None and self._thread.is_alive():
            self.stop()
        self._stop_event.clear()
        if self._snapshot_provider is None and psutil is None:
            self.active_source = NET_SOURCE_UNAVAILABLE
            return self.active_source
        self.active_source = NET_SOURCE_SYNTHETIC if self._snapshot_provider is not None else NET_SOURCE_PSUTIL
        self.scan_once()  # Prime baseline connections so pre-existing sockets do not burst at startup
        self._thread = threading.Thread(target=self._poll_loop, name="SpectrePhase3BNetPoller", daemon=True)
        self._thread.start()
        return self.active_source

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_sec)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None


# ---------------------------------------------------------------------------
# Phase 3B Multi-Sensor Behavior Correlator
# ---------------------------------------------------------------------------


class RuntimeBehaviorCorrelator:
    """
    Correlates HID arrival, process creation, filesystem activity, registry persistence,
    and outbound network metadata within bounded sliding windows. Strictly observation-only.
    """

    def __init__(
        self,
        correlation_window_sec: float = DEFAULT_CORRELATION_WINDOW_SEC,
        bulk_window_sec: float = DEFAULT_BULK_WINDOW_SEC,
        bulk_fs_threshold: int = DEFAULT_BULK_FS_THRESHOLD,
        bulk_rename_threshold: int = DEFAULT_BULK_RENAME_THRESHOLD,
        dedupe_sec: float = DEFAULT_BEHAVIOR_DEDUPE_SEC,
        on_alert: Optional[Callable[[BehaviorAlert], None]] = None,
    ):
        self.correlation_window_sec = max(1.0, float(correlation_window_sec))
        self.bulk_window_sec = max(1.0, float(bulk_window_sec))
        self.bulk_fs_threshold = max(2, int(bulk_fs_threshold))
        self.bulk_rename_threshold = max(2, int(bulk_rename_threshold))
        self.dedupe_sec = max(0.0, float(dedupe_sec))
        self.on_alert = on_alert

        self._lock = threading.Lock()
        self._arrivals: Deque[DeviceArrivalEvent] = collections.deque(maxlen=256)
        self._spawns: Deque[ProcessSpawnEvent] = collections.deque(maxlen=512)
        self._fs_events: Deque[FileSystemEvent] = collections.deque(maxlen=1024)
        self._bulk_ops: Deque[Tuple[float, str, str]] = collections.deque()  # (ts, action, path_key) bounded with O(1) counts
        self._bulk_path_counts: Dict[str, int] = {}
        self._bulk_renames: Deque[Tuple[float, str]] = collections.deque()  # (ts, path_key) bounded with O(1) counts
        self._bulk_rename_counts: Dict[str, int] = {}
        self._reg_events: Deque[RegistryModificationEvent] = collections.deque(maxlen=512)
        self._net_events: Deque[NetworkConnectionEvent] = collections.deque(maxlen=512)
        self._dedupe_history: Dict[Tuple[str, str], Deque[float]] = {}
        self._alerts: Deque[BehaviorAlert] = collections.deque(maxlen=512)

        self.fs_events_processed: int = 0
        self.reg_events_processed: int = 0
        self.net_events_processed: int = 0
        self.alerts_emitted: int = 0
        self.deduped_count: int = 0

    def _emit_if_not_deduped_locked(self, rule_id: str, scope_key: str, ts: float, alert: BehaviorAlert) -> Optional[BehaviorAlert]:
        if not isinstance(ts, (int, float)) or not math.isfinite(float(ts)):
            return None
        key = (rule_id, scope_key.lower())
        if self.dedupe_sec > 0.0:
            dq = self._dedupe_history.get(key)
            if dq:
                for prev in dq:
                    if abs(ts - prev) < self.dedupe_sec:
                        self.deduped_count += 1
                        return None
            if dq is None:
                dq = collections.deque(maxlen=16)
                self._dedupe_history[key] = dq
            dq.append(ts)
            if len(self._dedupe_history) > 256:
                stale = [
                    k for k, v in self._dedupe_history.items()
                    if not v or max(v) + self.dedupe_sec <= ts
                ]
                for sk in stale:
                    self._dedupe_history.pop(sk, None)

        self._alerts.append(alert)
        self.alerts_emitted += 1
        return alert

    def _dispatch_alerts(self, alerts: List[BehaviorAlert]) -> None:
        cb = self.on_alert
        if cb is None or not alerts:
            return
        for a in alerts:
            try:
                cb(a)
            except Exception:
                pass

    def _latest_untrusted_arrival_locked(self, ts: float, max_age_sec: Optional[float] = None) -> Optional[DeviceArrivalEvent]:
        win = self.correlation_window_sec if max_age_sec is None else max_age_sec
        best: Optional[DeviceArrivalEvent] = None
        best_ts = -1.0
        for arr in self._arrivals:
            if not arr.is_keyboard_untrusted():
                continue
            delta = ts - arr.ts
            if 0.0 <= delta <= win and arr.ts >= best_ts:
                best = arr
                best_ts = arr.ts
        return best

    def _latest_shell_spawn_locked(self, ts: float, allowed_images: Optional[Set[str]] = None) -> Optional[ProcessSpawnEvent]:
        img_set = allowed_images if allowed_images is not None else TARGET_SHELL_IMAGES
        best: Optional[ProcessSpawnEvent] = None
        best_ts = -1.0
        for sp in self._spawns:
            norm_img = normalize_image_name(sp.image)
            if norm_img not in img_set:
                continue
            delta = ts - sp.ts
            if 0.0 <= delta <= self.correlation_window_sec and sp.ts >= best_ts:
                best = sp
                best_ts = sp.ts
        return best

    def record_device_arrival(self, arrival: DeviceArrivalEvent) -> None:
        with self._lock:
            self._arrivals.append(arrival)

    def record_process_spawn(self, spawn: ProcessSpawnEvent) -> List[BehaviorAlert]:
        """Record spawn and retroactively check recent persistence events in case ETW flushed after FS/Reg."""
        emitted: List[BehaviorAlert] = []
        norm_img = normalize_image_name(spawn.image)
        with self._lock:
            self._spawns.append(spawn)
            if norm_img in TARGET_SHELL_IMAGES:
                # Tolerate small jitter (-0.5s to +window) when ETW ProcessStart delivers after FS/Registry
                for reg_ev in reversed(self._reg_events):
                    if reg_ev.op not in ("SET", "MODIFIED"):
                        continue
                    delta = reg_ev.ts - spawn.ts
                    if delta < -0.5:
                        break
                    if delta <= self.correlation_window_sec:
                        arr_match = self._latest_untrusted_arrival_locked(max(spawn.ts, reg_ev.ts))
                        sigs = ["REG_PERSISTENCE_MODIFIED", "SHELL_SPAWN"] + (
                            ["UNTRUSTED_HID_ARRIVAL"] if arr_match is not None else []
                        )
                        score = 0.75 if arr_match is not None else 0.72
                        alert = BehaviorAlert(
                            event_type="BEHAVIOR_REGISTRY_PERSISTENCE",
                            rule_id="BEHAVIOR_SHELL_PERSISTENCE",
                            severity_score=score,
                            summary=f"Persistence key {reg_ev.hive}\\{reg_ev.key_path} ({reg_ev.value_name}) correlated with {norm_img}",
                            pid=spawn.pid,
                            image=norm_img,
                            target=f"{reg_ev.hive}\\{reg_ev.key_path}\\{reg_ev.value_name}",
                            correlated_signals=tuple(sigs),
                            metadata={
                                "op": reg_ev.op,
                                "hive": reg_ev.hive,
                                "key_path": reg_ev.key_path,
                                "value_name": reg_ev.value_name,
                                "value_sha256": reg_ev.value_sha256,
                                "value_length": reg_ev.value_length,
                                "value_hint": reg_ev.value_hint,
                            },
                            source=reg_ev.source,
                            timestamp=max(spawn.ts, reg_ev.ts),
                        )
                        kept = self._emit_if_not_deduped_locked(
                            "BEHAVIOR_SHELL_PERSISTENCE",
                            f"{reg_ev.hive}\\{reg_ev.key_path}\\{reg_ev.value_name}",
                            max(spawn.ts, reg_ev.ts),
                            alert,
                        )
                        if kept is not None:
                            emitted.append(kept)
        self._dispatch_alerts(emitted)
        return emitted

    def record_fs_event(self, ev: FileSystemEvent) -> List[BehaviorAlert]:
        """Process one filesystem event and emit any triggered observation alerts."""
        if not isinstance(ev.ts, (int, float)) or not math.isfinite(float(ev.ts)):
            return []
        emitted: List[BehaviorAlert] = []
        with self._lock:
            self.fs_events_processed += 1
            self._fs_events.append(ev)

            # 1. O(1) sliding-window bulk activity tracking (single op never alerts)
            path_key = os.path.normcase(ev.path)
            if ev.action in ("CREATED", "MODIFIED", "DELETED", "RENAMED"):
                self._bulk_ops.append((ev.ts, ev.action, path_key))
                self._bulk_path_counts[path_key] = self._bulk_path_counts.get(path_key, 0) + 1
            while self._bulk_ops and (len(self._bulk_ops) > 4096 or (ev.ts - self._bulk_ops[0][0]) > self.bulk_window_sec):
                _, _, old_pk = self._bulk_ops.popleft()
                cnt = self._bulk_path_counts.get(old_pk, 0) - 1
                if cnt <= 0:
                    self._bulk_path_counts.pop(old_pk, None)
                else:
                    self._bulk_path_counts[old_pk] = cnt

            if len(self._bulk_path_counts) >= self.bulk_fs_threshold:
                dirs = sorted({os.path.dirname(p) for p in self._bulk_path_counts})
                alert = BehaviorAlert(
                    event_type="BEHAVIOR_BULK_FS_ACTIVITY",
                    rule_id="FS_BULK_ACTIVITY_BURST",
                    severity_score=0.58,
                    summary=f"Bulk filesystem burst: {len(self._bulk_path_counts)} distinct files touched across {len(dirs)} dir(s) within {self.bulk_window_sec:.0f}s",
                    target=ev.zone,
                    correlated_signals=("FS_BURST",),
                    metadata={
                        "distinct_files": len(self._bulk_path_counts),
                        "affected_dirs": len(dirs),
                        "window_sec": self.bulk_window_sec,
                        "latest_ext": ev.ext_after,
                        "source": ev.source,
                    },
                    source=ev.source,
                    timestamp=ev.ts,
                )
                kept = self._emit_if_not_deduped_locked("FS_BULK_ACTIVITY_BURST", ev.zone, ev.ts, alert)
                if kept is not None:
                    emitted.append(kept)

            # 2. O(1) bulk rename / extension swap burst
            if ev.action == "RENAMED" and ev.ext_after and ev.ext_after != ev.ext_before:
                self._bulk_renames.append((ev.ts, path_key))
                self._bulk_rename_counts[path_key] = self._bulk_rename_counts.get(path_key, 0) + 1
            while self._bulk_renames and (len(self._bulk_renames) > 2048 or (ev.ts - self._bulk_renames[0][0]) > self.bulk_window_sec):
                _, old_rk = self._bulk_renames.popleft()
                rcnt = self._bulk_rename_counts.get(old_rk, 0) - 1
                if rcnt <= 0:
                    self._bulk_rename_counts.pop(old_rk, None)
                else:
                    self._bulk_rename_counts[old_rk] = rcnt

            if len(self._bulk_rename_counts) >= self.bulk_rename_threshold:
                alert = BehaviorAlert(
                    event_type="BEHAVIOR_BULK_RENAME",
                    rule_id="FS_BULK_RENAME_BURST",
                    severity_score=0.65,
                    summary=f"Bulk extension rename burst: {len(self._bulk_rename_counts)} renames within {self.bulk_window_sec:.0f}s (latest {ev.ext_before}->{ev.ext_after})",
                    target=ev.zone,
                    correlated_signals=("FS_RENAME_BURST",),
                    metadata={
                        "distinct_renames": len(self._bulk_rename_counts),
                        "ext_before": ev.ext_before,
                        "ext_after": ev.ext_after,
                        "window_sec": self.bulk_window_sec,
                        "source": ev.source,
                    },
                    source=ev.source,
                    timestamp=ev.ts,
                )
                kept = self._emit_if_not_deduped_locked("FS_BULK_RENAME_BURST", ev.zone, ev.ts, alert)
                if kept is not None:
                    emitted.append(kept)

            # 3. High-signal staging/Startup executable or script creation
            is_script_write = ev.action in ("CREATED", "MODIFIED", "RENAMED") and ev.ext_after in STAGING_DROP_EXTS
            if is_script_write and ev.zone == "STARTUP":
                shell_match = self._latest_shell_spawn_locked(ev.ts)
                sigs = ["FS_STARTUP_DROP"] + (["SHELL_SPAWN"] if shell_match else [])
                alert = BehaviorAlert(
                    event_type="BEHAVIOR_PERSISTENCE_DROP",
                    rule_id="FS_STARTUP_DROP",
                    severity_score=0.72 if shell_match else 0.62,
                    summary=f"Executable/script artifact ({ev.ext_after}) written to Windows Startup folder",
                    pid=shell_match.pid if shell_match else 0,
                    image=normalize_image_name(shell_match.image) if shell_match else "",
                    target=os.path.basename(ev.path),
                    correlated_signals=tuple(sigs),
                    metadata={"zone": ev.zone, "ext": ev.ext_after, "path_sha256": ev.path_sha256, "source": ev.source},
                    source=ev.source,
                    timestamp=ev.ts,
                )
                kept = self._emit_if_not_deduped_locked("FS_STARTUP_DROP", os.path.basename(ev.path), ev.ts, alert)
                if kept is not None:
                    emitted.append(kept)

            # 4. Untrusted HID arrival followed by dropped script/executable in staging zone
            if is_script_write and ev.zone in ("TEMP_STAGING", "DOWNLOADS", "DESKTOP", "PUBLIC_STAGING", "STARTUP"):
                arr = self._latest_untrusted_arrival_locked(ev.ts, max_age_sec=30.0)
                if arr is not None:
                    delta_ms = round((ev.ts - arr.ts) * 1000.0, 2)
                    alert = BehaviorAlert(
                        event_type="BEHAVIOR_HID_SCRIPT_DROP",
                        rule_id="BEHAVIOR_HID_SCRIPT_DROP",
                        severity_score=0.68,
                        summary=f"Untrusted keyboard arrival ({arr.vid_pid or arr.device_id}) followed by {ev.ext_after} drop in {ev.zone}",
                        target=f"{ev.zone}:{os.path.basename(ev.path)}",
                        correlated_signals=("UNTRUSTED_HID_ARRIVAL", "FS_STAGE_DROP"),
                        metadata={
                            "device_id": arr.device_id,
                            "vid_pid": arr.vid_pid,
                            "delta_ms": delta_ms,
                            "ext": ev.ext_after,
                            "zone": ev.zone,
                            "path_sha256": ev.path_sha256,
                        },
                        source=ev.source,
                        timestamp=ev.ts,
                    )
                    kept = self._emit_if_not_deduped_locked("BEHAVIOR_HID_SCRIPT_DROP", f"{arr.device_id}:{ev.ext_after}", ev.ts, alert)
                    if kept is not None:
                        emitted.append(kept)

        self._dispatch_alerts(emitted)
        return emitted

    def record_registry_event(self, ev: RegistryModificationEvent) -> List[BehaviorAlert]:
        """Process one registry persistence diff event and correlate with spawns/HID arrivals."""
        emitted: List[BehaviorAlert] = []
        if ev.op not in ("SET", "MODIFIED"):
            with self._lock:
                self.reg_events_processed += 1
                self._reg_events.append(ev)
            return emitted

        with self._lock:
            self.reg_events_processed += 1
            self._reg_events.append(ev)

            shell_match = self._latest_shell_spawn_locked(ev.ts)
            arr_match = self._latest_untrusted_arrival_locked(ev.ts)
            sigs = ["REG_PERSISTENCE_MODIFIED"]
            score = 0.58
            rule_id = "REG_PERSISTENCE_MODIFIED"
            if shell_match is not None:
                sigs.append("SHELL_SPAWN")
                score = 0.72
                rule_id = "BEHAVIOR_SHELL_PERSISTENCE"
            if arr_match is not None:
                sigs.append("UNTRUSTED_HID_ARRIVAL")
                score = max(score, 0.75)
                rule_id = "BEHAVIOR_SHELL_PERSISTENCE"

            alert = BehaviorAlert(
                event_type="BEHAVIOR_REGISTRY_PERSISTENCE",
                rule_id=rule_id,
                severity_score=score,
                summary=f"Persistence key {ev.hive}\\{ev.key_path} ({ev.value_name}) {ev.op}",
                pid=shell_match.pid if shell_match else 0,
                image=normalize_image_name(shell_match.image) if shell_match else "",
                target=f"{ev.hive}\\{ev.key_path}\\{ev.value_name}",
                correlated_signals=tuple(sigs),
                metadata={
                    "op": ev.op,
                    "hive": ev.hive,
                    "key_path": ev.key_path,
                    "value_name": ev.value_name,
                    "value_sha256": ev.value_sha256,
                    "value_length": ev.value_length,
                    "value_hint": ev.value_hint,
                },
                source=ev.source,
                timestamp=ev.ts,
            )
            kept = self._emit_if_not_deduped_locked(rule_id, f"{ev.hive}\\{ev.key_path}\\{ev.value_name}", ev.ts, alert)
            if kept is not None:
                emitted.append(kept)

        self._dispatch_alerts(emitted)
        return emitted

    def record_network_event(self, ev: NetworkConnectionEvent) -> List[BehaviorAlert]:
        """
        Process outbound connection metadata.
        NEVER emits an alert on port alone; correlates only with recent shell/script drops or HID arrival.
        """
        emitted: List[BehaviorAlert] = []
        norm_img = normalize_image_name(ev.image)
        with self._lock:
            self.net_events_processed += 1
            self._net_events.append(ev)

            if norm_img not in INTERPRETER_NET_IMAGES:
                return emitted

            arr_match = self._latest_untrusted_arrival_locked(ev.ts, max_age_sec=30.0)
            recent_drop = None
            for f_ev in reversed(self._fs_events):
                delta_f = ev.ts - f_ev.ts
                if delta_f > self.correlation_window_sec:
                    break
                if delta_f < 0.0:
                    continue
                if f_ev.action in ("CREATED", "MODIFIED", "RENAMED") and f_ev.ext_after in STAGING_DROP_EXTS:
                    if f_ev.zone in ("TEMP_STAGING", "DOWNLOADS", "PUBLIC_STAGING", "STARTUP"):
                        recent_drop = f_ev
                        break

            # Require independent corroboration (untrusted HID arrival OR staged script drop)
            if arr_match is None and recent_drop is None:
                return emitted

            sigs = ["NET_OUTBOUND"]
            if arr_match is not None:
                sigs.append("UNTRUSTED_HID_ARRIVAL")
            if recent_drop is not None:
                sigs.append("FS_STAGE_DROP")

            alert = BehaviorAlert(
                event_type="BEHAVIOR_SHELL_NET_CORRELATION",
                rule_id="BEHAVIOR_SHELL_STAGING_NET",
                severity_score=0.68 if (arr_match and recent_drop) else 0.56,
                summary=f"Correlated outbound socket from {norm_img} (pid={ev.pid}) to {ev.remote_ip}:{ev.remote_port}",
                pid=ev.pid,
                image=norm_img,
                target=f"{ev.remote_ip}:{ev.remote_port}",
                correlated_signals=tuple(sigs),
                metadata={
                    "remote_ip": ev.remote_ip,
                    "remote_port": ev.remote_port,
                    "local_port": ev.local_port,
                    "protocol": ev.protocol,
                    "has_hid_arrival": arr_match is not None,
                    "has_stage_drop": recent_drop is not None,
                },
                source=ev.source,
                timestamp=ev.ts,
            )
            kept = self._emit_if_not_deduped_locked(
                "BEHAVIOR_SHELL_STAGING_NET",
                f"{norm_img}:{ev.remote_ip}:{ev.remote_port}",
                ev.ts,
                alert,
            )
            if kept is not None:
                emitted.append(kept)

        self._dispatch_alerts(emitted)
        return emitted

    def get_recent_alerts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "fs_events_processed": self.fs_events_processed,
                "reg_events_processed": self.reg_events_processed,
                "net_events_processed": self.net_events_processed,
                "alerts_emitted": self.alerts_emitted,
                "deduped_count": self.deduped_count,
            }


# ---------------------------------------------------------------------------
# Unified Phase 3B Monitor Orchestrator
# ---------------------------------------------------------------------------


class RuntimeBehaviorMonitor:
    """
    Coordinates bounded Phase 3B Filesystem, Registry, and Network sensors
    plus unified cross-sensor correlation. Strictly observation-only (`WARN`).
    """

    def __init__(
        self,
        correlator: Optional[RuntimeBehaviorCorrelator] = None,
        on_alert: Optional[Callable[[BehaviorAlert], None]] = None,
        fs_paths: Optional[Sequence[str]] = None,
        reg_watch_specs: Optional[Sequence[Tuple[str, str]]] = None,
        net_poll_interval_sec: float = DEFAULT_NET_POLL_INTERVAL_SEC,
        include_loopback_net: bool = False,
        ring_capacity: int = DEFAULT_BEHAVIOR_RING_CAPACITY,
        enable_fs: bool = True,
        enable_registry: bool = True,
        enable_network: bool = True,
        enable_ransomware_detector: bool = True,
        ransomware_detector: Optional[RansomwareDetector] = None,
        on_ransomware_alert: Optional[Callable[[RansomwareAssessment], None]] = None,
        sample_fs_entropy: bool = True,
        net_snapshot_provider: Optional[Callable[[], List[Tuple[int, str, str, int, int, str]]]] = None,
    ):
        self.correlator = correlator or RuntimeBehaviorCorrelator(on_alert=on_alert)
        if correlator is not None and on_alert is not None and self.correlator.on_alert is None:
            self.correlator.on_alert = on_alert

        if enable_ransomware_detector:
            self.ransomware_detector: Optional[RansomwareDetector] = (
                ransomware_detector or RansomwareDetector(on_alert=on_ransomware_alert)
            )
            if ransomware_detector is not None and on_ransomware_alert is not None and self.ransomware_detector.on_alert is None:
                self.ransomware_detector.on_alert = on_ransomware_alert
        else:
            self.ransomware_detector = None

        self.ring = BoundedRingBuffer(capacity=ring_capacity)
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._consumer_thread: Optional[threading.Thread] = None
        self._drain_lock = threading.Lock()
        self.latencies_ms: Deque[float] = collections.deque(maxlen=4096)
        self._lat_lock = threading.Lock()

        self.fs_watcher = (
            WindowsFileSystemWatcher(
                paths=fs_paths,
                on_event=self._enqueue_event,
                sample_entropy=(sample_fs_entropy and enable_ransomware_detector),
            )
            if enable_fs
            else None
        )
        self.reg_monitor = (
            WindowsRegistryMonitor(watch_specs=reg_watch_specs, on_event=self._enqueue_event)
            if enable_registry
            else None
        )
        self.net_collector = (
            NetworkMetadataCollector(
                on_event=self._enqueue_event,
                poll_interval_sec=net_poll_interval_sec,
                include_loopback=include_loopback_net,
                snapshot_provider=net_snapshot_provider,
            )
            if enable_network
            else None
        )

    def _enqueue_event(self, ev: Any) -> None:
        self.ring.push(ev)
        self._wake_event.set()

    def on_device_arrival(self, arrival: DeviceArrivalEvent) -> None:
        """Feed Phase 3A device arrival metadata cleanly without polling."""
        self.correlator.record_device_arrival(arrival)
        if self.ransomware_detector is not None:
            self.ransomware_detector.record_device_arrival(arrival)

    def on_process_spawn(self, spawn: ProcessSpawnEvent) -> None:
        """Feed Phase 3A ETW/polling process spawn metadata cleanly."""
        self.correlator.record_process_spawn(spawn)
        if self.ransomware_detector is not None:
            self.ransomware_detector.record_process_spawn(spawn)

    def _process_batch_locked(self, batch: List[Any]) -> int:
        now_ts = time.time()
        for ev in batch:
            det_ts = getattr(ev, "detected_ts", None)
            if isinstance(det_ts, (int, float)) and det_ts <= now_ts:
                lat = round(max(0.0, (now_ts - float(det_ts)) * 1000.0), 3)
                with self._lat_lock:
                    self.latencies_ms.append(lat)
            if isinstance(ev, FileSystemEvent):
                self.correlator.record_fs_event(ev)
                if self.ransomware_detector is not None:
                    self.ransomware_detector.evaluate_event(
                        ts=ev.ts,
                        path=ev.path,
                        action=ev.action,
                        zone=ev.zone,
                        ext_before=ev.ext_before,
                        ext_after=ev.ext_after,
                        prev_path=ev.old_path,
                        entropy_profile=ev.entropy_profile,
                        owner_pid=ev.pid_hint,
                    )
            elif isinstance(ev, RegistryModificationEvent):
                self.correlator.record_registry_event(ev)
            elif isinstance(ev, NetworkConnectionEvent):
                self.correlator.record_network_event(ev)
        return len(batch)

    def drain_pending_events(self, max_items: Optional[int] = 1024) -> int:
        with self._drain_lock:
            batch = self.ring.drain(max_items=max_items)
            return self._process_batch_locked(batch)

    def flush(self) -> int:
        """Synchronously drain and process all queued events into the correlator."""
        total = 0
        with self._drain_lock:
            while True:
                batch = self.ring.drain(max_items=1024)
                if not batch:
                    break
                total += self._process_batch_locked(batch)
        return total

    def _consumer_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=0.10)
            self._wake_event.clear()
            while not self._stop_event.is_set() and self.drain_pending_events(max_items=1024) > 0:
                pass
        self.flush()

    def start(self) -> Dict[str, str]:
        if self._consumer_thread is not None and self._consumer_thread.is_alive():
            self.stop()
        self._stop_event.clear()
        self._wake_event.clear()
        sources = {
            "fs": self.fs_watcher.start() if self.fs_watcher is not None else "DISABLED",
            "registry": self.reg_monitor.start() if self.reg_monitor is not None else "DISABLED",
            "network": self.net_collector.start() if self.net_collector is not None else "DISABLED",
        }
        self._consumer_thread = threading.Thread(
            target=self._consumer_loop,
            name="SpectrePhase3BBehaviorConsumer",
            daemon=True,
        )
        self._consumer_thread.start()
        return sources

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        for sensor in (self.fs_watcher, self.reg_monitor, self.net_collector):
            if sensor is not None:
                try:
                    sensor.stop()
                except Exception:
                    pass
        if self._consumer_thread and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=2.0)
        self._consumer_thread = None

    def get_stats(self) -> Dict[str, Any]:
        ring_stats = self.ring.stats()
        corr_stats = self.correlator.get_stats()
        with self._lat_lock:
            lats = sorted(self.latencies_ms)
        p50 = lats[len(lats) // 2] if lats else None
        p95 = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else None
        rw_stats = self.ransomware_detector.get_stats() if self.ransomware_detector is not None else {}
        return {
            "fs_source": self.fs_watcher.active_source if self.fs_watcher else "DISABLED",
            "fs_watched_paths": len(self.fs_watcher.watched_paths) if self.fs_watcher else 0,
            "fs_overflow_count": self.fs_watcher.overflow_count if self.fs_watcher else 0,
            "reg_source": self.reg_monitor.active_source if self.reg_monitor else "DISABLED",
            "reg_watched_keys": len(self.reg_monitor.watched_keys) if self.reg_monitor else 0,
            "reg_skipped_keys": len(self.reg_monitor.skipped_keys) if self.reg_monitor else 0,
            "net_source": self.net_collector.active_source if self.net_collector else "DISABLED",
            "ring_capacity": ring_stats["capacity"],
            "ring_size": ring_stats["size"],
            "ring_dropped": ring_stats["dropped"],
            "ring_total_pushed": ring_stats["total_pushed"],
            "latency_sample_count": len(lats),
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            "ransomware_detector_active": self.ransomware_detector is not None,
            **{f"rw_{k}": v for k, v in rw_stats.items()},
            **corr_stats,
        }
