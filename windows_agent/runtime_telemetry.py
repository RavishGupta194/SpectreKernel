"""
SpectreKernel Phase 3A - Windows Runtime Process Telemetry & HID Arrival Correlator
====================================================================================
STRICTLY OBSERVATION-ONLY (Phase 3A).
Correlates untrusted keyboard-class hardware arrivals from `device_trust` against
newly spawned shells and LOLBins using either:
  1. ETW `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`)
     when running with trace-session privileges (Administrator / Performance Log Users), or
  2. Bounded `psutil` PID-diff polling (100-250 ms) as the non-admin fallback.

Out of scope for Phase 3A: file/registry/network telemetry, ransomware scoring,
custom kernel drivers, and any process kill/block enforcement. Emitted
`HID_ARRIVAL_SHELL_SPAWN` records are WARN-only metadata (`METADATA_ONLY` default;
no raw command-line strings stored).
"""

from __future__ import annotations

import collections
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import math
import os
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


# ---------------------------------------------------------------------------
# Constants & Coverage Metadata
# ---------------------------------------------------------------------------

IS_WINDOWS = os.name == "nt"

PROCESS_SOURCE_ETW = "ETW_KERNEL_PROCESS"
PROCESS_SOURCE_POLLING = "PSUTIL_PID_DIFF_POLLING"
PROCESS_SOURCE_UNAVAILABLE = "UNAVAILABLE"

# Microsoft-Windows-Kernel-Process provider GUID: {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
KERNEL_PROCESS_PROVIDER_GUID_STR = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
KERNEL_PROCESS_EVENT_START = 1
WINEVENT_KEYWORD_PROCESS = 0x10

ETW_SESSION_NAME = "SpectreKernelPhase3ProcessTrace"

DEFAULT_CORRELATION_WINDOW_SEC = 30.0
DEFAULT_DEDUPE_WINDOW_SEC = 5.0
DEFAULT_RING_CAPACITY = 4096
DEFAULT_POLL_INTERVAL_SEC = 0.10
MIN_POLL_INTERVAL_SEC = 0.10
MAX_POLL_INTERVAL_SEC = 0.25

TARGET_SHELL_IMAGES = frozenset(
    {
        "powershell",
        "pwsh",
        "cmd",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
    }
)

TRUSTED_ARRIVAL_STATES = frozenset(
    {
        "TRUSTED",
        "INTERNAL",
        "ALLOW_INTERNAL",
        "ALLOW_ENROLLED",
        "ALLOW_SESSION",
    }
)

SPECTRE_SELF_MARKERS = (
    "spectre_badusb_shield.py",
    "spectre_engine.py",
    "ps_ast_worker.ps1",
    "spectrekernelbadusbshield",
)

COVERAGE_DIFFERENCE_SUMMARY = {
    "ETW_KERNEL_PROCESS": (
        "Admin / Performance Log Users privilege required for StartTraceW. "
        "Receives kernel ProcessStart events immediately upon creation, capturing "
        "short-lived processes (<20 ms) with minimal polling overhead."
    ),
    "PSUTIL_PID_DIFF_POLLING": (
        "Works as standard non-admin user via 100-250 ms PID snapshot diffs. "
        "Incurs up to one poll interval detection latency and can miss fast-exiting "
        "processes (e.g., <20 ms `cmd /c exit`) that terminate between polls."
    ),
}


def normalize_image_name(image_or_path: str) -> str:
    """Return lowercase basename without `.exe` suffix."""
    raw = (image_or_path or "").strip()
    if not raw:
        return ""
    base = os.path.basename(raw.replace("\\", "/")).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def hash_cmdline_metadata(cmdline: Optional[str]) -> Tuple[str, int]:
    """Return `(sha256_hex, length)` without retaining raw command text."""
    text = cmdline or ""
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    return digest, len(text)


def is_windows_admin() -> bool:
    """Check whether the current process has Administrator token elevation."""
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceArrivalEvent:
    device_id: str
    vid_pid: str
    trust_state: str
    device_kind: str
    ts: float
    transport: str = ""
    friendly_name: str = ""
    composite_key: str = ""
    source: str = "device_trust"

    def is_keyboard_untrusted(self) -> bool:
        return (
            (self.device_kind or "").strip().upper() == "KEYBOARD"
            and (self.trust_state or "").strip().upper() not in TRUSTED_ARRIVAL_STATES
        )


@dataclass(frozen=True)
class ProcessSpawnEvent:
    pid: int
    ppid: int
    image: str
    parent_image: str
    cmdline_sha256: str
    cmdline_len: int
    ts: float
    source: str = PROCESS_SOURCE_POLLING
    detected_ts: Optional[float] = None
    event_latency_ms: Optional[float] = None


@dataclass(frozen=True)
class CorrelationAlert:
    event_type: str
    device: Dict[str, str]
    image: str
    pid: int
    ppid: int
    parent: str
    delta_ms: float
    cmdline_sha256: str
    cmdline_length: int
    decision: str = "WARN"
    pre_execution_prevented: bool = False
    prevention_stage: str = "OBSERVATION_ONLY"
    logging_mode: str = "METADATA_ONLY"
    source: str = PROCESS_SOURCE_POLLING
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, object]:
        return {
            "event_type": self.event_type,
            "decision": self.decision,
            "pre_execution_prevented": self.pre_execution_prevented,
            "prevention_stage": self.prevention_stage,
            "logging_mode": self.logging_mode,
            "device": dict(self.device),
            "image": self.image,
            "pid": self.pid,
            "ppid": self.ppid,
            "parent": self.parent,
            "delta_ms": self.delta_ms,
            "cmdline_sha256": self.cmdline_sha256,
            "cmdline_length": self.cmdline_length,
            "source": self.source,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Bounded Ring Buffer (Capacity 4096 with explicit drop counter)
# ---------------------------------------------------------------------------


class BoundedRingBuffer:
    """Thread-safe bounded ring buffer counting dropped/evicted events."""

    def __init__(self, capacity: int = DEFAULT_RING_CAPACITY):
        if capacity <= 0:
            raise ValueError("capacity must be > 0")
        self.capacity = int(capacity)
        self._buf: Deque[object] = collections.deque()
        self._lock = threading.Lock()
        self.dropped: int = 0
        self.total_pushed: int = 0

    def push(self, event: object) -> bool:
        """Append event; if buffer is full, evict oldest unread item and count drop."""
        dropped_oldest = False
        with self._lock:
            self.total_pushed += 1
            if len(self._buf) >= self.capacity:
                self._buf.popleft()
                self.dropped += 1
                dropped_oldest = True
            self._buf.append(event)
        return not dropped_oldest

    def drain(self, max_items: Optional[int] = None) -> List[Any]:
        """Pop queued events in FIFO order."""
        items: List[Any] = []
        with self._lock:
            if max_items is None or max_items >= len(self._buf):
                items.extend(self._buf)
                self._buf.clear()
            else:
                for _ in range(max_items):
                    if not self._buf:
                        break
                    items.append(self._buf.popleft())
        return items

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "capacity": self.capacity,
                "size": len(self._buf),
                "dropped": self.dropped,
                "total_pushed": self.total_pushed,
            }


class BoundedProcessRingBuffer(BoundedRingBuffer):
    """Backward-compatible Phase 3A ring buffer alias for process spawn events."""


# ---------------------------------------------------------------------------
# HID Arrival <-> Process Creation Correlator
# ---------------------------------------------------------------------------


class HidProcessCorrelator:
    """
    Correlates untrusted keyboard arrival events with subsequent target shell/LOLBin
    spawns within `window_sec`. Observation-only (`WARN`), metadata-only by default.
    """

    def __init__(
        self,
        window_sec: float = DEFAULT_CORRELATION_WINDOW_SEC,
        dedupe_sec: float = DEFAULT_DEDUPE_WINDOW_SEC,
        on_alert: Optional[Callable[[CorrelationAlert], None]] = None,
    ):
        self.window_sec = max(0.0, float(window_sec))
        self.dedupe_sec = max(0.0, float(dedupe_sec))
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self._arrivals: Deque[DeviceArrivalEvent] = collections.deque(maxlen=256)
        self._dedupe_history: Dict[Tuple[str, str], Deque[float]] = {}
        self._alerts: Deque[CorrelationAlert] = collections.deque(maxlen=512)
        self.arrivals_recorded: int = 0
        self.spawns_evaluated: int = 0
        self.alerts_emitted: int = 0
        self.deduped_count: int = 0

    def record_device_arrival(self, arrival: DeviceArrivalEvent) -> None:
        """Record a keyboard/device arrival event from `device_trust`."""
        with self._lock:
            self.arrivals_recorded += 1
            self._arrivals.append(arrival)

    def _is_deduped_locked(self, key: Tuple[str, str], proc_ts: float) -> bool:
        if self.dedupe_sec <= 0.0:
            return False
        bucket = self._dedupe_history.get(key)
        if not bucket:
            return False
        # Suppress within half-open [0, dedupe_sec); elapsed == dedupe_sec permits a fresh alert
        if not isinstance(proc_ts, (int, float)) or not math.isfinite(float(proc_ts)):
            return True
        for prev_ts in bucket:
            if abs(proc_ts - prev_ts) < self.dedupe_sec:
                return True
        return False

    def _mark_dedupe_locked(self, key: Tuple[str, str], proc_ts: float) -> None:
        bucket = self._dedupe_history.get(key)
        if bucket is None:
            bucket = collections.deque(maxlen=16)
            self._dedupe_history[key] = bucket
        bucket.append(proc_ts)

    def record_process_spawn(self, proc: ProcessSpawnEvent) -> Optional[CorrelationAlert]:
        """
        Evaluate a newly started process against recent untrusted keyboard arrivals.
        Returns one `CorrelationAlert` if matched (and not deduped), else `None`.
        """
        image_norm = normalize_image_name(proc.image)
        if image_norm not in TARGET_SHELL_IMAGES:
            with self._lock:
                self.spawns_evaluated += 1
            return None
        if not isinstance(proc.ts, (int, float)) or not math.isfinite(float(proc.ts)):
            with self._lock:
                self.spawns_evaluated += 1
            return None

        alert: Optional[CorrelationAlert] = None
        cb = self.on_alert
        with self._lock:
            self.spawns_evaluated += 1

            # Pick the most recent eligible untrusted KEYBOARD arrival matching 0 <= (proc.ts - arrival.ts) <= window_sec
            matched_arrival: Optional[DeviceArrivalEvent] = None
            best_arrival_ts = -1.0
            for arr in self._arrivals:
                if not arr.is_keyboard_untrusted():
                    continue
                delta_sec = proc.ts - arr.ts
                if not (0.0 <= delta_sec <= self.window_sec):
                    continue
                if arr.ts >= best_arrival_ts:
                    best_arrival_ts = arr.ts
                    matched_arrival = arr

            if matched_arrival is None:
                return None

            dedupe_device = (matched_arrival.composite_key or matched_arrival.device_id).strip().upper()
            dedupe_key = (dedupe_device, image_norm)
            if self._is_deduped_locked(dedupe_key, proc.ts):
                self.deduped_count += 1
                return None

            self._mark_dedupe_locked(dedupe_key, proc.ts)
            if len(self._dedupe_history) > 256 and self.dedupe_sec > 0.0:
                stale_keys = [
                    k for k, dq in self._dedupe_history.items()
                    if not dq or max(dq) + self.dedupe_sec <= proc.ts
                ]
                for sk in stale_keys:
                    self._dedupe_history.pop(sk, None)
            delta_ms = round((proc.ts - matched_arrival.ts) * 1000.0, 2)
            alert = CorrelationAlert(
                event_type="HID_ARRIVAL_SHELL_SPAWN",
                device={
                    "device_id": matched_arrival.device_id,
                    "vid_pid": matched_arrival.vid_pid or "",
                    "trust_state": matched_arrival.trust_state,
                    "device_kind": matched_arrival.device_kind,
                    "transport": matched_arrival.transport or "",
                },
                image=image_norm,
                pid=proc.pid,
                ppid=proc.ppid,
                parent=normalize_image_name(proc.parent_image) or (proc.parent_image or "unknown"),
                delta_ms=delta_ms,
                cmdline_sha256=proc.cmdline_sha256,
                cmdline_length=proc.cmdline_len,
                decision="WARN",
                pre_execution_prevented=False,
                prevention_stage="OBSERVATION_ONLY",
                logging_mode="METADATA_ONLY",
                source=proc.source,
                timestamp=proc.ts,
            )
            self._alerts.append(alert)
            self.alerts_emitted += 1

        if alert is not None and cb is not None:
            try:
                cb(alert)
            except Exception:
                pass
        return alert

    def get_recent_alerts(self) -> List[Dict[str, object]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts]

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "arrivals_recorded": self.arrivals_recorded,
                "active_arrival_window_count": len(self._arrivals),
                "spawns_evaluated": self.spawns_evaluated,
                "alerts_emitted": self.alerts_emitted,
                "deduped_count": self.deduped_count,
            }


# ---------------------------------------------------------------------------
# ETW Microsoft-Windows-Kernel-Process Real-Time Consumer (ctypes)
# ---------------------------------------------------------------------------


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
_KERNEL_PROCESS_GUID = _GUID(
    0x22FB2CD6,
    0x0E7B,
    0x422B,
    (ctypes.c_ubyte * 8)(0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16),
)


class _WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("ProviderId", wintypes.ULONG),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", _GUID),
        ("ClientContext", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
    ]


class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", _WNODE_HEADER),
        ("BufferSize", wintypes.ULONG),
        ("MinimumBuffers", wintypes.ULONG),
        ("MaximumBuffers", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("FlushTimer", wintypes.ULONG),
        ("EnableFlags", wintypes.ULONG),
        ("AgeLimit", wintypes.LONG),
        ("NumberOfBuffers", wintypes.ULONG),
        ("FreeBuffers", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("LogBuffersLost", wintypes.ULONG),
        ("RealTimeBuffersLost", wintypes.ULONG),
        ("LoggerThreadId", wintypes.HANDLE),
        ("LogFileNameOffset", wintypes.ULONG),
        ("LoggerNameOffset", wintypes.ULONG),
    ]


class _EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", wintypes.USHORT),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", wintypes.USHORT),
        ("Keyword", ctypes.c_uint64),
    ]


class _EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("HeaderType", wintypes.USHORT),
        ("Flags", wintypes.USHORT),
        ("EventProperty", wintypes.USHORT),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", _GUID),
        ("EventDescriptor", _EVENT_DESCRIPTOR),
        ("KernelTime", wintypes.ULONG),
        ("UserTime", wintypes.ULONG),
        ("ActivityId", _GUID),
    ]


class _ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("Union", wintypes.USHORT),
        ("LoggerId", wintypes.USHORT),
    ]


class _EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", _EVENT_HEADER),
        ("BufferContext", _ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", wintypes.USHORT),
        ("UserDataLength", wintypes.USHORT),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class _TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", wintypes.LONG),
        ("StandardName", wintypes.WCHAR * 32),
        ("StandardDate", wintypes.WORD * 8),
        ("StandardBias", wintypes.LONG),
        ("DaylightName", wintypes.WCHAR * 32),
        ("DaylightDate", wintypes.WORD * 8),
        ("DaylightBias", wintypes.LONG),
    ]


class _TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", wintypes.ULONG),
        ("Version", wintypes.ULONG),
        ("ProviderVersion", wintypes.ULONG),
        ("NumberOfProcessors", wintypes.ULONG),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", wintypes.ULONG),
        ("MaximumFileSize", wintypes.ULONG),
        ("LogFileMode", wintypes.ULONG),
        ("BuffersWritten", wintypes.ULONG),
        ("StartBuffers", wintypes.ULONG),
        ("PointerSize", wintypes.ULONG),
        ("EventsLost", wintypes.ULONG),
        ("CpuSpeedInMHz", wintypes.ULONG),
        ("LoggerName", wintypes.LPWSTR),
        ("LogFileName", wintypes.LPWSTR),
        ("TimeZone", _TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", wintypes.ULONG),
        ("BuffersLost", wintypes.ULONG),
    ]


_EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EVENT_RECORD)) if IS_WINDOWS else None
_EVENT_TRACE_BUFFER_CALLBACK = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p) if IS_WINDOWS else None


class _EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.USHORT),
        ("FieldTypeFlags", wintypes.USHORT),
        ("Version", wintypes.ULONG),
        ("ThreadId", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", _GUID),
        ("KernelTime", wintypes.ULONG),
        ("UserTime", wintypes.ULONG),
    ]


class _EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", _EVENT_TRACE_HEADER),
        ("InstanceId", wintypes.ULONG),
        ("ParentInstanceId", wintypes.ULONG),
        ("ParentGuid", _GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", wintypes.ULONG),
        ("ClientContext", wintypes.ULONG),
    ]


if IS_WINDOWS:
    class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
        _fields_ = [
            ("LogFileName", wintypes.LPWSTR),
            ("LoggerName", wintypes.LPWSTR),
            ("CurrentTime", ctypes.c_int64),
            ("BuffersRead", wintypes.ULONG),
            ("ProcessTraceMode", wintypes.ULONG),
            ("CurrentEvent", _EVENT_TRACE),
            ("LogfileHeader", _TRACE_LOGFILE_HEADER),
            ("BufferCallback", _EVENT_TRACE_BUFFER_CALLBACK),
            ("BufferSize", wintypes.ULONG),
            ("Filled", wintypes.ULONG),
            ("EventsLost", wintypes.ULONG),
            ("EventRecordCallback", _EVENT_RECORD_CALLBACK),
            ("IsKernelTrace", wintypes.ULONG),
            ("Context", ctypes.c_void_p),
        ]


def _filetime_to_epoch(ft: int) -> Optional[float]:
    """Convert Windows 100-ns FILETIME since 1601-01-01 UTC to Unix epoch seconds."""
    if ft <= 116444736000000000:
        return None
    return (ft - 116444736000000000) / 10_000_000.0


def _read_utf16_z(raw: bytes, offset: int) -> str:
    """Read a null-terminated UTF-16LE string from binary ETW payload."""
    if offset < 0 or offset >= len(raw):
        return ""
    end = offset
    limit = len(raw) - 1
    while end < limit:
        if raw[end] == 0 and raw[end + 1] == 0:
            break
        end += 2
    if end <= offset:
        return ""
    try:
        return raw[offset:end].decode("utf-16-le", errors="replace").strip("\x00 ")
    except Exception:
        return ""


class KernelProcessEtwConsumer:
    """
    Real-time ETW trace session for `Microsoft-Windows-Kernel-Process`.
    Requires Administrator or `Performance Log Users` privileges.
    """

    EVENT_TRACE_REAL_TIME_MODE = 0x00000100
    EVENT_TRACE_CONTROL_QUERY = 0
    EVENT_TRACE_CONTROL_STOP = 1
    EVENT_TRACE_CONTROL_FLUSH = 3
    WNODE_FLAG_TRACED_GUID = 0x00020000
    EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
    TRACE_LEVEL_INFORMATION = 4
    PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
    PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
    ERROR_ACCESS_DENIED = 5
    ERROR_ALREADY_EXISTS = 183
    INVALID_PROCESSTRACE_HANDLE = ctypes.c_uint64(-1).value

    def __init__(
        self,
        on_process_start: Callable[..., None],
        session_name: str = ETW_SESSION_NAME,
        flush_interval_sec: float = 0.15,
    ):
        self.on_process_start = on_process_start
        self.session_name = session_name
        self.flush_interval_sec = max(0.05, float(flush_interval_sec))
        self._session_handle = ctypes.c_uint64(0)
        self._trace_handle = ctypes.c_uint64(self.INVALID_PROCESSTRACE_HANDLE)
        self._thread: Optional[threading.Thread] = None
        self._flush_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._ctrl_lock = threading.Lock()
        self._callback_ref = None
        self._props_buf = None
        self.events_received: int = 0
        self.events_lost: int = 0
        self.process_trace_rc: Optional[int] = None
        self.last_error: str = ""

    def _build_properties_buffer(self) -> ctypes.Array:
        name_bytes = (self.session_name + "\x00").encode("utf-16-le")
        props_size = ctypes.sizeof(_EVENT_TRACE_PROPERTIES)
        total_size = props_size + len(name_bytes) + 64
        buf = (ctypes.c_byte * total_size)()
        props = ctypes.cast(buf, ctypes.POINTER(_EVENT_TRACE_PROPERTIES)).contents
        props.Wnode.BufferSize = total_size
        props.Wnode.Flags = self.WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 2  # SystemTime (UTC FILETIME)
        props.BufferSize = 4  # KB (small buffers deliver real-time bursts promptly)
        props.MinimumBuffers = 4
        props.MaximumBuffers = 64
        props.LogFileMode = self.EVENT_TRACE_REAL_TIME_MODE
        props.FlushTimer = 1
        props.LoggerNameOffset = props_size
        ctypes.memmove(ctypes.addressof(buf) + props_size, name_bytes, len(name_bytes))
        return buf

    def start(self) -> Tuple[bool, str]:
        if not IS_WINDOWS:
            return False, "Non-Windows platform"

        advapi32 = ctypes.windll.advapi32
        advapi32.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPWSTR, ctypes.c_void_p]
        advapi32.StartTraceW.restype = wintypes.ULONG
        advapi32.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPWSTR, ctypes.c_void_p, wintypes.ULONG]
        advapi32.ControlTraceW.restype = wintypes.ULONG
        advapi32.EnableTraceEx2.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(_GUID),
            wintypes.ULONG,
            ctypes.c_ubyte,
            ctypes.c_uint64,
            ctypes.c_uint64,
            wintypes.ULONG,
            ctypes.c_void_p,
        ]
        advapi32.EnableTraceEx2.restype = wintypes.ULONG
        advapi32.OpenTraceW.argtypes = [ctypes.c_void_p]
        advapi32.OpenTraceW.restype = ctypes.c_uint64
        advapi32.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p]
        advapi32.ProcessTrace.restype = wintypes.ULONG
        advapi32.CloseTrace.argtypes = [ctypes.c_uint64]
        advapi32.CloseTrace.restype = wintypes.ULONG

        self._props_buf = self._build_properties_buffer()
        ret = advapi32.StartTraceW(ctypes.byref(self._session_handle), self.session_name, self._props_buf)
        if ret == self.ERROR_ALREADY_EXISTS:
            stop_buf = self._build_properties_buffer()
            advapi32.ControlTraceW(0, self.session_name, stop_buf, self.EVENT_TRACE_CONTROL_STOP)
            self._props_buf = self._build_properties_buffer()
            ret = advapi32.StartTraceW(ctypes.byref(self._session_handle), self.session_name, self._props_buf)

        if ret != 0:
            if ret == self.ERROR_ACCESS_DENIED:
                self.last_error = "StartTraceW returned ERROR_ACCESS_DENIED (5); requires Administrator or Performance Log Users"
            else:
                self.last_error = f"StartTraceW failed with Win32 error {ret}"
            return False, self.last_error

        ret_enable = advapi32.EnableTraceEx2(
            self._session_handle,
            ctypes.byref(_KERNEL_PROCESS_GUID),
            self.EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            self.TRACE_LEVEL_INFORMATION,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
        if ret_enable != 0:
            self.stop()
            self.last_error = f"EnableTraceEx2 failed with Win32 error {ret_enable}"
            return False, self.last_error

        def _on_record(rec_ptr):
            try:
                rec = rec_ptr.contents
                if rec.EventHeader.EventDescriptor.Id != KERNEL_PROCESS_EVENT_START:
                    return
                detect_ts = time.time()
                pid, ppid, image_hint, create_ts = self._extract_process_start_fields(rec)
                if pid > 0:
                    self.events_received += 1
                    self.on_process_start(pid, ppid, detect_ts, image_hint, create_ts)
            except Exception:
                pass

        self._callback_ref = _EVENT_RECORD_CALLBACK(_on_record)
        logfile = _EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = self.session_name
        logfile.ProcessTraceMode = self.PROCESS_TRACE_MODE_REAL_TIME | self.PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._callback_ref

        self._trace_handle = ctypes.c_uint64(advapi32.OpenTraceW(ctypes.byref(logfile)))
        if self._trace_handle.value == self.INVALID_PROCESSTRACE_HANDLE:
            err = ctypes.GetLastError()
            self.stop()
            self.last_error = f"OpenTraceW failed with Win32 error {err}"
            return False, self.last_error

        self._stop_event.clear()

        def _run_trace():
            handles = (ctypes.c_uint64 * 1)(self._trace_handle.value)
            rc = advapi32.ProcessTrace(handles, 1, None, None)
            self.process_trace_rc = int(rc)

        self._thread = threading.Thread(target=_run_trace, name="SpectreETWKernelProcess", daemon=True)
        self._thread.start()

        def _flush_loop():
            while not self._stop_event.wait(self.flush_interval_sec):
                self.flush()

        self._flush_thread = threading.Thread(target=_flush_loop, name="SpectreETWFlushTicker", daemon=True)
        self._flush_thread.start()
        return True, "ETW session active"

    @classmethod
    def parse_process_start_payload(
        cls,
        raw: bytes,
        version: int,
        header_pid: int = 0,
        header_timestamp: int = 0,
    ) -> Tuple[int, int, str, Optional[float]]:
        """
        Parse PID, ParentProcessID, ImageName, and CreateTime epoch from
        Microsoft-Windows-Kernel-Process Event ID 1 (`ProcessStart`) v0..v4 manifests.
        """
        if not raw or len(raw) < 16:
            return int(header_pid), 0, "", _filetime_to_epoch(header_timestamp)

        pid = int.from_bytes(raw[0:4], "little") or int(header_pid)
        ppid = 0
        image_name = ""
        create_ts: Optional[float] = None

        if version == 0 and len(raw) >= 20:
            ct_ft = int.from_bytes(raw[4:12], "little")
            create_ts = _filetime_to_epoch(ct_ft)
            ppid = int.from_bytes(raw[12:16], "little")
            image_name = _read_utf16_z(raw, 20)
        elif version in (1, 2) and len(raw) >= 24:
            ct_ft = int.from_bytes(raw[4:12], "little")
            create_ts = _filetime_to_epoch(ct_ft)
            ppid = int.from_bytes(raw[12:16], "little")
            image_name = _read_utf16_z(raw, 24)
        elif version >= 3 and len(raw) >= 56:
            ct_ft = int.from_bytes(raw[12:20], "little")
            create_ts = _filetime_to_epoch(ct_ft)
            ppid = int.from_bytes(raw[20:24], "little")
            sub_auth_count = int(raw[49])
            sid_len = 8 + 4 * sub_auth_count
            img_offset = 48 + sid_len
            if img_offset < len(raw):
                image_name = _read_utf16_z(raw, img_offset)

        if create_ts is None:
            create_ts = _filetime_to_epoch(header_timestamp)

        if image_name:
            image_name = os.path.basename(image_name.replace("\\", "/"))
        return pid, ppid, image_name, create_ts

    @classmethod
    def _extract_process_start_fields(cls, rec: _EVENT_RECORD) -> Tuple[int, int, str, Optional[float]]:
        data_len = int(rec.UserDataLength or 0)
        ptr = rec.UserData
        raw = ctypes.string_at(ptr, data_len) if (ptr and data_len > 0) else b""
        return cls.parse_process_start_payload(
            raw=raw,
            version=int(rec.EventHeader.EventDescriptor.Version),
            header_pid=int(rec.EventHeader.ProcessId),
            header_timestamp=int(rec.EventHeader.TimeStamp),
        )

    def query_events_lost(self) -> int:
        """Query Windows kernel trace session for lost events or real-time buffers."""
        if not IS_WINDOWS:
            return self.events_lost
        with self._ctrl_lock:
            if not self._session_handle.value:
                return self.events_lost
            try:
                advapi32 = ctypes.windll.advapi32
                qbuf = self._build_properties_buffer()
                rc = advapi32.ControlTraceW(self._session_handle, self.session_name, qbuf, self.EVENT_TRACE_CONTROL_QUERY)
                if rc == 0:
                    props = ctypes.cast(qbuf, ctypes.POINTER(_EVENT_TRACE_PROPERTIES)).contents
                    self.events_lost = int(props.EventsLost) + int(props.RealTimeBuffersLost)
            except Exception:
                pass
        return self.events_lost

    def flush(self) -> None:
        if not IS_WINDOWS:
            return
        with self._ctrl_lock:
            if not self._session_handle.value:
                return
            try:
                advapi32 = ctypes.windll.advapi32
                flush_buf = self._build_properties_buffer()
                advapi32.ControlTraceW(self._session_handle, self.session_name, flush_buf, self.EVENT_TRACE_CONTROL_FLUSH)
                props = ctypes.cast(flush_buf, ctypes.POINTER(_EVENT_TRACE_PROPERTIES)).contents
                self.events_lost = int(props.EventsLost) + int(props.RealTimeBuffersLost)
            except Exception:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._flush_thread and self._flush_thread.is_alive():
            self._flush_thread.join(timeout=1.0)
        if not IS_WINDOWS:
            return
        advapi32 = ctypes.windll.advapi32
        with self._ctrl_lock:
            if self._session_handle.value:
                try:
                    flush_buf = self._build_properties_buffer()
                    advapi32.ControlTraceW(self._session_handle, self.session_name, flush_buf, self.EVENT_TRACE_CONTROL_FLUSH)
                    stop_buf = self._build_properties_buffer()
                    advapi32.ControlTraceW(self._session_handle, self.session_name, stop_buf, self.EVENT_TRACE_CONTROL_STOP)
                    props = ctypes.cast(stop_buf, ctypes.POINTER(_EVENT_TRACE_PROPERTIES)).contents
                    self.events_lost = int(props.EventsLost) + int(props.RealTimeBuffersLost)
                except Exception:
                    pass
                self._session_handle = ctypes.c_uint64(0)
            if self._trace_handle.value != self.INVALID_PROCESSTRACE_HANDLE:
                try:
                    advapi32.CloseTrace(self._trace_handle)
                except Exception:
                    pass
                self._trace_handle = ctypes.c_uint64(self.INVALID_PROCESSTRACE_HANDLE)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)


# ---------------------------------------------------------------------------
# Unified Runtime Telemetry Monitor
# ---------------------------------------------------------------------------


class RuntimeTelemetryMonitor:
    """
    Phase 3A runtime process-creation monitor & HID arrival correlator.
    Prefers ETW `Microsoft-Windows-Kernel-Process` when available; falls back to
    bounded PID-diff polling (`100-250 ms`). Strictly observation-only.
    """

    def __init__(
        self,
        correlator: Optional[HidProcessCorrelator] = None,
        on_alert: Optional[Callable[[CorrelationAlert], None]] = None,
        correlation_window_sec: float = DEFAULT_CORRELATION_WINDOW_SEC,
        dedupe_sec: float = DEFAULT_DEDUPE_WINDOW_SEC,
        ring_capacity: int = DEFAULT_RING_CAPACITY,
        poll_interval_sec: float = DEFAULT_POLL_INTERVAL_SEC,
        allow_etw: bool = True,
        etw_factory: Optional[Callable[[Callable[[int, int, float, str], None]], object]] = None,
        on_process_spawn: Optional[Callable[[ProcessSpawnEvent], None]] = None,
        on_device_arrival_event: Optional[Callable[[DeviceArrivalEvent], None]] = None,
    ):
        self.correlator = correlator or HidProcessCorrelator(
            window_sec=correlation_window_sec,
            dedupe_sec=dedupe_sec,
            on_alert=on_alert,
        )
        if correlator is not None and on_alert is not None and self.correlator.on_alert is None:
            self.correlator.on_alert = on_alert

        self.ring = BoundedProcessRingBuffer(capacity=ring_capacity)
        self.poll_interval_sec = min(MAX_POLL_INTERVAL_SEC, max(MIN_POLL_INTERVAL_SEC, float(poll_interval_sec)))
        self.allow_etw = bool(allow_etw)
        self._etw_factory = etw_factory
        self.on_process_spawn = on_process_spawn
        self.on_device_arrival_event = on_device_arrival_event

        self._self_pid = os.getpid()
        self._ignored_pids: Set[int] = {self._self_pid, 0, 4}
        self._known_pids: Set[int] = set()
        self._pid_meta_cache: Dict[int, str] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._poll_thread: Optional[threading.Thread] = None
        self._consumer_thread: Optional[threading.Thread] = None
        self._wake_event = threading.Event()
        self._etw_consumer = None

        self.active_source: str = PROCESS_SOURCE_UNAVAILABLE
        self.etw_available: bool = False
        self.etw_reason: str = "Not initialized"
        self.is_admin: bool = is_windows_admin()
        self.events_seen: int = 0
        self.self_events_ignored: int = 0
        self.latencies_ms: Deque[float] = collections.deque(maxlen=4096)

    def register_internal_pid(self, pid: int) -> None:
        """Register a child helper PID (e.g. PS AST worker) to exclude from telemetry."""
        if pid > 0:
            with self._lock:
                self._ignored_pids.add(int(pid))

    def _is_spectre_process(self, pid: int, cmdline_joined: str, image_name: str) -> bool:
        with self._lock:
            if pid in self._ignored_pids:
                return True
        norm_img = normalize_image_name(image_name)
        if norm_img == "spectre_badusb_shield":
            return True
        # Never allow attackers to bypass LOLBin/shell monitoring by placing Spectre markers in shell args
        if norm_img in TARGET_SHELL_IMAGES:
            return False
        if norm_img in ("python", "pythonw", "py", "python3"):
            low_cmd = (cmdline_joined or "").lower()
            for marker in ("spectre_badusb_shield.py", "spectre_engine.py"):
                if marker in low_cmd:
                    return True
        return False

    def _inspect_pid_metadata(
        self,
        pid: int,
        fallback_ppid: int = 0,
        fallback_image: str = "",
        detect_ts: Optional[float] = None,
        fallback_create_ts: Optional[float] = None,
    ) -> Optional[ProcessSpawnEvent]:
        """Collect metadata-only attributes for `pid`; returns None if Spectre self-process."""
        now_ts = float(detect_ts if detect_ts is not None else time.time())
        image = os.path.basename(fallback_image.replace("\\", "/")) if fallback_image else ""
        ppid = int(fallback_ppid or 0)
        parent_image = ""
        cmdline_joined = ""
        start_ts = float(fallback_create_ts) if fallback_create_ts is not None else now_ts
        create_time_known = fallback_create_ts is not None

        if psutil is not None:
            try:
                proc = psutil.Process(pid)
                with proc.oneshot():
                    image = proc.name() or image
                    ppid = int(proc.ppid() or ppid)
                    if not create_time_known:
                        try:
                            ct = proc.create_time()
                            if ct:
                                start_ts = float(ct)
                                create_time_known = True
                        except Exception:
                            pass
                    try:
                        args = proc.cmdline()
                        cmdline_joined = " ".join(args) if args else ""
                    except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess):
                        cmdline_joined = ""
            except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
                if not image:
                    image = "unknown"

        if self._is_spectre_process(pid, cmdline_joined, image):
            with self._lock:
                self.self_events_ignored += 1
            return None

        if ppid > 0:
            cached_parent = None
            with self._lock:
                cached_entry = self._pid_meta_cache.get(ppid)
            if isinstance(cached_entry, tuple):
                cached_parent = cached_entry[1]
                cached_ct = cached_entry[0]
            elif isinstance(cached_entry, str):
                cached_parent = cached_entry
                cached_ct = None
            else:
                cached_ct = None

            if psutil is not None:
                try:
                    pproc = psutil.Process(ppid)
                    p_ct = float(pproc.create_time() or 0.0)
                    if cached_parent and cached_ct is not None and abs(cached_ct - p_ct) < 1e-3:
                        parent_image = cached_parent
                    else:
                        parent_image = pproc.name()
                        with self._lock:
                            if len(self._pid_meta_cache) > 4096:
                                self._pid_meta_cache.clear()
                            self._pid_meta_cache[ppid] = (p_ct, parent_image)
                except Exception:
                    parent_image = cached_parent or f"pid:{ppid}"
            elif cached_parent:
                parent_image = cached_parent

        with self._lock:
            if len(self._pid_meta_cache) > 4096:
                self._pid_meta_cache.clear()
            if image and image != "unknown":
                self._pid_meta_cache[pid] = (start_ts if create_time_known else 0.0, image)

        cmd_sha, cmd_len = hash_cmdline_metadata(cmdline_joined)
        # Wipe temporary joined string reference right after hashing
        cmdline_joined = ""

        latency_ms = round(max(0.0, (now_ts - start_ts) * 1000.0), 3) if create_time_known and start_ts <= now_ts else None
        return ProcessSpawnEvent(
            pid=pid,
            ppid=ppid,
            image=image or "unknown",
            parent_image=parent_image or f"pid:{ppid}",
            cmdline_sha256=cmd_sha,
            cmdline_len=cmd_len,
            ts=start_ts,
            source=self.active_source,
            detected_ts=now_ts,
            event_latency_ms=latency_ms,
        )

    def _enqueue_pid_spawn(
        self,
        pid: int,
        ppid: int = 0,
        detect_ts: Optional[float] = None,
        image_hint: str = "",
        create_ts: Optional[float] = None,
    ) -> None:
        ev = self._inspect_pid_metadata(
            pid,
            fallback_ppid=ppid,
            fallback_image=image_hint,
            detect_ts=detect_ts,
            fallback_create_ts=create_ts,
        )
        if ev is None:
            return
        with self._lock:
            self.events_seen += 1
            if ev.event_latency_ms is not None:
                self.latencies_ms.append(ev.event_latency_ms)
        self.ring.push(ev)
        self._wake_event.set()

    def on_device_trust_event(self, desc, trust_state: str, source: str = "device_trust", ts: Optional[float] = None) -> None:
        """Hook compatible with `HardwareTrustMonitor.on_device_arrival`."""
        try:
            composite_key = getattr(desc, "usb_parent_id", None) or getattr(desc, "bt_identity", None) or ""
            arr = DeviceArrivalEvent(
                device_id=getattr(desc, "instance_id", "") or "",
                vid_pid=getattr(desc, "vid_pid", None) or "",
                trust_state=trust_state or "UNTRUSTED",
                device_kind=getattr(desc, "device_kind", "") or "UNKNOWN",
                ts=float(ts if ts is not None else time.time()),
                transport=getattr(desc, "transport", "") or "",
                friendly_name=getattr(desc, "friendly_name", "") or "",
                composite_key=composite_key,
                source=source,
            )
            self.correlator.record_device_arrival(arr)
            if self.on_device_arrival_event is not None:
                try:
                    self.on_device_arrival_event(arr)
                except Exception:
                    pass
        except Exception:
            pass

    def _consumer_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=0.10)
            self._wake_event.clear()
            while self.drain_pending_events() > 0:
                pass
        self.drain_pending_events()

    def drain_pending_events(self) -> int:
        """Drain buffered process events into the correlator."""
        batch = self.ring.drain()
        for ev in batch:
            self.correlator.record_process_spawn(ev)
            if self.on_process_spawn is not None:
                try:
                    self.on_process_spawn(ev)
                except Exception:
                    pass
        return len(batch)

    def flush(self) -> int:
        """Flush active ETW kernel buffers (if enabled) and drain queued events."""
        if self._etw_consumer is not None and hasattr(self._etw_consumer, "flush"):
            self._etw_consumer.flush()
            time.sleep(0.05)
        return self.drain_pending_events()

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            if psutil is None:
                self._stop_event.wait(self.poll_interval_sec)
                continue
            try:
                current = set(psutil.pids())
                new_pids = current - self._known_pids
                self._known_pids = current
                for pid in new_pids:
                    try:
                        self._enqueue_pid_spawn(pid)
                    except Exception:
                        pass
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_sec)

    def start(self) -> str:
        """Initialize ETW or fallback PID-diff telemetry and start background threads."""
        self._stop_event.clear()
        self._wake_event.clear()

        if psutil is not None:
            try:
                self._known_pids = set(psutil.pids())
                for pid in list(self._known_pids)[:1024]:
                    try:
                        self._pid_meta_cache[pid] = psutil.Process(pid).name()
                    except Exception:
                        pass
            except Exception:
                self._known_pids = set()

        # 1. Try ETW Microsoft-Windows-Kernel-Process if allowed
        if self.allow_etw and (IS_WINDOWS or self._etw_factory is not None):
            consumer = (
                self._etw_factory(self._enqueue_pid_spawn)
                if self._etw_factory is not None
                else KernelProcessEtwConsumer(self._enqueue_pid_spawn)
            )
            try:
                ok, reason = consumer.start()
            except Exception as exc:
                ok, reason = False, f"ETW probe raised {type(exc).__name__}: {exc}"
            if ok:
                self._etw_consumer = consumer
                self.etw_available = True
                self.etw_reason = reason
                self.active_source = PROCESS_SOURCE_ETW
            else:
                self.etw_available = False
                self.etw_reason = reason
                self.active_source = PROCESS_SOURCE_POLLING if psutil is not None else PROCESS_SOURCE_UNAVAILABLE
        else:
            self.etw_available = False
            self.etw_reason = "ETW disabled by config" if not self.allow_etw else "Non-Windows platform"
            self.active_source = PROCESS_SOURCE_POLLING if psutil is not None else PROCESS_SOURCE_UNAVAILABLE

        self._consumer_thread = threading.Thread(
            target=self._consumer_loop,
            name="SpectrePhase3CorrelatorConsumer",
            daemon=True,
        )
        self._consumer_thread.start()

        if self.active_source == PROCESS_SOURCE_POLLING:
            self._poll_thread = threading.Thread(
                target=self._poll_loop,
                name="SpectrePhase3PidDiffPoller",
                daemon=True,
            )
            self._poll_thread.start()

        return self.active_source

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._etw_consumer is not None:
            try:
                self._etw_consumer.stop()
            except Exception:
                pass
            self._etw_consumer = None
        if self._poll_thread and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
        if self._consumer_thread and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=2.0)

    def get_stats(self) -> Dict[str, object]:
        ring_stats = self.ring.stats()
        corr_stats = self.correlator.get_stats()
        with self._lock:
            lats = sorted(self.latencies_ms)
            seen = self.events_seen
            ignored = self.self_events_ignored

        p50 = lats[len(lats) // 2] if lats else None
        p95 = lats[min(len(lats) - 1, int(len(lats) * 0.95))] if lats else None

        etw_lost = 0
        if self._etw_consumer is not None and hasattr(self._etw_consumer, "query_events_lost"):
            etw_lost = int(self._etw_consumer.query_events_lost())
        elif self._etw_consumer is not None and hasattr(self._etw_consumer, "events_lost"):
            etw_lost = int(getattr(self._etw_consumer, "events_lost", 0))

        return {
            "active_source": self.active_source,
            "etw_available": self.etw_available,
            "etw_reason": self.etw_reason,
            "etw_events_lost": etw_lost,
            "is_admin": self.is_admin,
            "coverage_difference": COVERAGE_DIFFERENCE_SUMMARY,
            "poll_interval_sec": self.poll_interval_sec if self.active_source == PROCESS_SOURCE_POLLING else None,
            "ring_capacity": ring_stats["capacity"],
            "ring_size": ring_stats["size"],
            "ring_dropped": ring_stats["dropped"],
            "ring_total_pushed": ring_stats["total_pushed"],
            "events_seen": seen,
            "self_events_ignored": ignored,
            "latency_sample_count": len(lats),
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            **corr_stats,
        }
