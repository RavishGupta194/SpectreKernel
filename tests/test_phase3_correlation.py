"""
SpectreKernel Phase 3A Hardcore Tests & Real-Host Benchmarks
============================================================
Tri-state reporting: PASS / SKIP / FAIL ("N run: P pass / S skip / F fail").
Every test uses strict assertions (missed targets or telemetry failures FAIL; no soft PASS).
Each case is explicitly labeled [SYNTHETIC], [REAL], or [MOCKED].
Run from repo root: python tests/test_phase3_correlation.py
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, List

try:
    import psutil  # type: ignore
except Exception:
    psutil = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(REPO_ROOT, "windows_agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from device_trust import DeviceDescriptor, HardwareTrustMonitor, TrustedDeviceStore
from runtime_telemetry import (
    BoundedProcessRingBuffer,
    DeviceArrivalEvent,
    HidProcessCorrelator,
    IS_WINDOWS,
    KernelProcessEtwConsumer,
    PROCESS_SOURCE_ETW,
    PROCESS_SOURCE_POLLING,
    ProcessSpawnEvent,
    RuntimeTelemetryMonitor,
    TARGET_SHELL_IMAGES,
    hash_cmdline_metadata,
)


def _make_arrival(
    *,
    device_id: str = "USB\\VID_DEAD&PID_BEEF\\001",
    vid_pid: str = "DEAD:BEEF",
    trust_state: str = "UNTRUSTED",
    device_kind: str = "KEYBOARD",
    ts: float = 1000.0,
    transport: str = "USB",
    composite_key: str = "",
) -> DeviceArrivalEvent:
    return DeviceArrivalEvent(
        device_id=device_id,
        vid_pid=vid_pid,
        trust_state=trust_state,
        device_kind=device_kind,
        ts=ts,
        transport=transport,
        composite_key=composite_key,
    )


def _make_spawn(
    *,
    pid: int = 12345,
    ppid: int = 4444,
    image: str = "powershell.exe",
    parent_image: str = "explorer.exe",
    cmdline: str = "powershell -NoLogo -File C:\\Temp\\demo.ps1",
    ts: float = 1002.0,
    source: str = PROCESS_SOURCE_POLLING,
) -> ProcessSpawnEvent:
    sha, length = hash_cmdline_metadata(cmdline)
    return ProcessSpawnEvent(
        pid=pid,
        ppid=ppid,
        image=image,
        parent_image=parent_image,
        cmdline_sha256=sha,
        cmdline_len=length,
        ts=ts,
        source=source,
    )


# ---------------------------------------------------------------------------
# [SYNTHETIC] Unit, Edge & Torture Tests
# ---------------------------------------------------------------------------


def test_window_boundaries():
    """[SYNTHETIC] Window edges: 0ms, N-1s, N, N+1s, -1ms, custom window_sec, all 10 targets."""
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    corr.record_device_arrival(_make_arrival(ts=1000.0))

    # Exact 0.000 ms (same timestamp as arrival) -> MUST fire
    a0 = corr.record_process_spawn(_make_spawn(pid=100, image="mshta.exe", ts=1000.0))
    assert a0 is not None and a0.delta_ms == 0.0

    # -1 ms before arrival -> MUST NOT fire
    a_neg = corr.record_process_spawn(_make_spawn(pid=1000, image="cmd.exe", ts=999.999))
    assert a_neg is None

    # N-1 s = 29 s -> MUST fire
    a1 = corr.record_process_spawn(_make_spawn(pid=101, image="powershell.exe", ts=1029.0))
    assert a1 is not None and a1.delta_ms == 29000.0
    assert a1.event_type == "HID_ARRIVAL_SHELL_SPAWN"
    assert a1.decision == "WARN"
    assert a1.pre_execution_prevented is False
    assert a1.prevention_stage == "OBSERVATION_ONLY"

    # Exact N s = 30 s -> MUST fire
    a2 = corr.record_process_spawn(_make_spawn(pid=102, image="cmd.exe", ts=1030.0))
    assert a2 is not None and a2.delta_ms == 30000.0

    # N+1 ms & N+1 s -> MUST NOT fire
    assert corr.record_process_spawn(_make_spawn(pid=103, image="wscript.exe", ts=1030.001)) is None
    assert corr.record_process_spawn(_make_spawn(pid=1031, image="wscript.exe", ts=1031.0)) is None

    # Benign non-target image inside window -> MUST NOT fire
    assert corr.record_process_spawn(_make_spawn(pid=104, image="notepad.exe", ts=1005.0)) is None

    # Configurable custom window_sec=10.0 (9s fires, 11s doesn't) & window_sec=0.0
    c10 = HidProcessCorrelator(window_sec=10.0, dedupe_sec=5.0)
    c10.record_device_arrival(_make_arrival(device_id="DEV_W10", ts=5000.0))
    assert c10.record_process_spawn(_make_spawn(pid=105, image="cmd.exe", ts=5009.0)) is not None
    assert c10.record_process_spawn(_make_spawn(pid=106, image="pwsh.exe", ts=5011.0)) is None

    # All 10 required LOLBin / shell target names (case-insensitive + full paths)
    expected_targets = {
        "powershell", "pwsh", "cmd", "wscript", "cscript",
        "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
    }
    assert TARGET_SHELL_IMAGES == expected_targets
    for idx, name in enumerate(sorted(expected_targets)):
        c = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
        c.record_device_arrival(_make_arrival(device_id=f"DEV_{idx}", ts=2000.0))
        path_img = f"C:\\Windows\\System32\\{name.upper()}.EXE"
        res = c.record_process_spawn(_make_spawn(pid=500 + idx, image=path_img, ts=2002.0))
        assert res is not None and res.image == name

    return ("PASS", "0ms/N-1s/N/N+1ms/N+1s edges, custom window, 10/10 target images passed")


def test_negative_trusted_no_arrival_mouse():
    """[SYNTHETIC] Negative checks: trusted/internal keyboard, no arrival, mouse, USB_NET."""
    c_empty = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    assert c_empty.record_process_spawn(_make_spawn(ts=1002.0)) is None

    for state in ("TRUSTED", "INTERNAL", "ALLOW_INTERNAL", "ALLOW_ENROLLED", "ALLOW_SESSION"):
        c_trust = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
        c_trust.record_device_arrival(_make_arrival(trust_state=state, device_kind="KEYBOARD", ts=1000.0))
        assert c_trust.record_process_spawn(_make_spawn(image="cmd.exe", ts=1003.0)) is None

    for kind in ("MOUSE", "USB_NET"):
        c_other = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
        c_other.record_device_arrival(_make_arrival(trust_state="UNTRUSTED", device_kind=kind, ts=1000.0))
        assert c_other.record_process_spawn(_make_spawn(image="powershell.exe", ts=1002.0)) is None

    return ("PASS", "0 false positives across 5 trusted states, no-arrival, MOUSE, USB_NET")


def test_composite_device():
    """[SYNTHETIC] Composite USB: mouse interface ignored; keyboard interface fires once & dedupes sibling endpoint."""
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    parent = "USB\\VID_1234&PID_ABCD\\SER999"

    corr.record_device_arrival(
        _make_arrival(
            device_id="HID\\VID_1234&PID_ABCD&MI_01\\1",
            vid_pid="1234:ABCD",
            device_kind="MOUSE",
            trust_state="UNTRUSTED",
            composite_key=parent,
            ts=1000.0,
        )
    )
    assert corr.record_process_spawn(_make_spawn(pid=201, image="cmd.exe", ts=1000.5)) is None

    corr.record_device_arrival(
        _make_arrival(
            device_id="HID\\VID_1234&PID_ABCD&MI_00\\1",
            vid_pid="1234:ABCD",
            device_kind="KEYBOARD",
            trust_state="UNTRUSTED",
            composite_key=parent,
            ts=1001.0,
        )
    )
    alert = corr.record_process_spawn(_make_spawn(pid=202, image="cmd.exe", ts=1001.5))
    assert alert is not None and alert.device["vid_pid"] == "1234:ABCD"

    corr.record_device_arrival(
        _make_arrival(
            device_id="HID\\VID_1234&PID_ABCD&MI_00&COL02\\1",
            vid_pid="1234:ABCD",
            device_kind="KEYBOARD",
            trust_state="UNTRUSTED",
            composite_key=parent,
            ts=1001.6,
        )
    )
    assert corr.record_process_spawn(_make_spawn(pid=203, image="cmd.exe", ts=1002.0)) is None
    assert corr.get_stats()["deduped_count"] == 1

    return ("PASS", "composite mouse ignored, single keyboard alert emitted, sibling endpoint deduped")


def test_two_devices():
    """[SYNTHETIC] Two devices: untrusted+trusted mix attributes correctly; two distinct untrusted keyboards dedupe independently."""
    c1 = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    c1.record_device_arrival(_make_arrival(device_id="USB_UNTRUSTED_1", vid_pid="CAFE:0001", trust_state="UNTRUSTED", ts=2000.0))
    c1.record_device_arrival(_make_arrival(device_id="PS2_INTERNAL", vid_pid="", trust_state="ALLOW_INTERNAL", ts=2001.0))
    a1 = c1.record_process_spawn(_make_spawn(pid=301, image="powershell.exe", ts=2002.0))
    assert a1 is not None and a1.device["device_id"] == "USB_UNTRUSTED_1"

    c2 = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    c2.record_device_arrival(_make_arrival(device_id="USB_UNTRUSTED_A", vid_pid="AAAA:0001", trust_state="UNTRUSTED", ts=3000.0))
    first = c2.record_process_spawn(_make_spawn(pid=302, image="cmd.exe", ts=3001.0))
    c2.record_device_arrival(_make_arrival(device_id="USB_UNTRUSTED_B", vid_pid="BBBB:0002", trust_state="UNTRUSTED", ts=3002.0))
    second = c2.record_process_spawn(_make_spawn(pid=303, image="cmd.exe", ts=3003.0))
    assert first is not None and first.device["device_id"] == "USB_UNTRUSTED_A"
    assert second is not None and second.device["device_id"] == "USB_UNTRUSTED_B"

    return ("PASS", "mixed trust attributed to untrusted device; two distinct devices tracked independently")


def test_out_of_order_timestamps():
    """[SYNTHETIC] Out-of-order timestamps: spawn before arrival rejected; jittered older spawn respects dedupe."""
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    corr.record_device_arrival(_make_arrival(device_id="DEV_OOO", ts=4000.0))

    assert corr.record_process_spawn(_make_spawn(pid=401, image="powershell.exe", ts=3999.0)) is None
    valid = corr.record_process_spawn(_make_spawn(pid=402, image="powershell.exe", ts=4008.0))
    assert valid is not None and valid.delta_ms == 8000.0
    assert corr.record_process_spawn(_make_spawn(pid=403, image="powershell.exe", ts=4005.0)) is None
    later = corr.record_process_spawn(_make_spawn(pid=404, image="powershell.exe", ts=4014.0))
    assert later is not None and later.delta_ms == 14000.0

    return ("PASS", "negative delta rejected; jittered 4005s deduped against 4008s; 4014s emitted")


def test_dedupe_5s_and_map_pruning():
    """[SYNTHETIC] 5s dedupe per (device, image), dedupe_sec=0 disabled, and stale map pruning."""
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    corr.record_device_arrival(_make_arrival(device_id="DEV_DEDUPE", ts=5000.0))

    assert corr.record_process_spawn(_make_spawn(pid=501, image="cmd.exe", ts=5001.0)) is not None
    assert corr.record_process_spawn(_make_spawn(pid=502, image="cmd.exe", ts=5002.5)) is None
    assert corr.record_process_spawn(_make_spawn(pid=503, image="cmd.exe", ts=5005.9)) is None
    assert corr.record_process_spawn(_make_spawn(pid=504, image="certutil.exe", ts=5003.0)) is not None
    assert corr.record_process_spawn(_make_spawn(pid=505, image="cmd.exe", ts=5006.5)) is not None
    stats = corr.get_stats()
    assert stats["alerts_emitted"] == 3 and stats["deduped_count"] == 2

    # dedupe_sec=0 disables suppression cleanly
    c_nodup = HidProcessCorrelator(window_sec=30.0, dedupe_sec=0.0)
    c_nodup.record_device_arrival(_make_arrival(device_id="DEV_ND", ts=6000.0))
    assert c_nodup.record_process_spawn(_make_spawn(pid=601, image="cmd.exe", ts=6001.0)) is not None
    assert c_nodup.record_process_spawn(_make_spawn(pid=602, image="cmd.exe", ts=6001.1)) is not None

    # Stale dedupe map pruning prevents unbounded growth (>256 distinct keys over time)
    c_prune = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    for i in range(600):
        t = 10000.0 + i * 10.0
        c_prune.record_device_arrival(_make_arrival(device_id=f"PRUNE_{i}", ts=t))
        assert c_prune.record_process_spawn(_make_spawn(pid=7000 + i, image="cmd.exe", ts=t + 1.0)) is not None
    assert len(c_prune._dedupe_history) <= 256, f"Stale dedupe map grew past cap: {len(c_prune._dedupe_history)}"

    return ("PASS", f"5s dedupe, dedupe=0 mode, and stale map pruning verified (keys={len(c_prune._dedupe_history)} after 600 arrivals)")


def test_ring_buffer_4096_and_metadata_privacy():
    """[SYNTHETIC] Ring buffer 4096 drops, partial drain FIFO, invalid capacity, METADATA_ONLY privacy."""
    for bad in (0, -5):
        raised = False
        try:
            BoundedProcessRingBuffer(capacity=bad)
        except ValueError:
            raised = True
        assert raised, f"Expected ValueError for ring capacity={bad}"

    ring = BoundedProcessRingBuffer(capacity=4096)
    for i in range(4150):
        ring.push(_make_spawn(pid=10000 + i, cmdline=f"cmd /c secret_{i}", ts=6000.0 + i * 0.001))
    rstats = ring.stats()
    assert rstats["capacity"] == 4096 and rstats["size"] == 4096
    assert rstats["dropped"] == 54 and rstats["total_pushed"] == 4150
    head_batch = ring.drain(max_items=100)
    assert len(head_batch) == 100 and head_batch[0].pid == 10054 and head_batch[-1].pid == 10153
    rest = ring.drain()
    assert len(rest) == 3996 and rest[-1].pid == 14149

    secret_cmd = "powershell.exe -Authorization SECRET_TOKEN_PHASE3_DO_NOT_LOG_987654"
    expected_sha = hashlib.sha256(secret_cmd.encode("utf-8")).hexdigest()
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    corr.record_device_arrival(_make_arrival(device_id="DEV_PRIV", ts=7000.0))
    alert = corr.record_process_spawn(_make_spawn(pid=9999, image="powershell.exe", cmdline=secret_cmd, ts=7002.0))
    assert alert is not None
    payload = alert.to_dict()
    serialized = json.dumps(payload)
    assert "SECRET_TOKEN_PHASE3_DO_NOT_LOG_987654" not in serialized
    assert "cmdline" not in payload and "raw_cmdline" not in payload
    assert payload["logging_mode"] == "METADATA_ONLY"
    assert payload["cmdline_sha256"] == expected_sha
    assert payload["cmdline_length"] == len(secret_cmd)
    assert payload["decision"] == "WARN" and payload["pre_execution_prevented"] is False

    return ("PASS", "ring=4096 drops=54, FIFO partial drain, capacity validation, zero raw cmdline leak")


def test_self_marker_evasion_and_etw_parser_torture():
    """[SYNTHETIC] LOLBins with Spectre strings NOT ignored; ETW v0..v4 & truncated/corrupt SID guards."""
    mon = RuntimeTelemetryMonitor(allow_etw=False)
    # Spoofed LOLBins containing Spectre filename markers in args MUST NOT be ignored!
    assert mon._is_spectre_process(91001, "powershell.exe -c # spectre_badusb_shield.py", "powershell.exe") is False
    assert mon._is_spectre_process(91002, "cmd.exe /c echo spectre_engine.py", "cmd.exe") is False
    # Actual Spectre Python entrypoint & self PID MUST be ignored
    assert mon._is_spectre_process(os.getpid(), "", "python.exe") is True
    assert mon._is_spectre_process(91003, "pythonw.exe C:\\App\\windows_agent\\spectre_badusb_shield.py --background", "pythonw.exe") is True

    ft_2026 = 134100000000000000
    img_utf16 = "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe\x00".encode("utf-16-le")

    # v0: @0 PID, @4 CT(8), @12 PPID, @16 Session, @20 Image
    v0 = bytearray(20)
    v0[0:4] = (1001).to_bytes(4, "little")
    v0[4:12] = ft_2026.to_bytes(8, "little")
    v0[12:16] = (2001).to_bytes(4, "little")
    p, pp, im, ct = KernelProcessEtwConsumer.parse_process_start_payload(bytes(v0) + img_utf16, version=0)
    assert p == 1001 and pp == 2001 and im == "cmd.exe" and ct is not None

    # v1 & v2: @0 PID, @4 CT(8), @12 PPID, @24 Image
    v2 = bytearray(24)
    v2[0:4] = (1002).to_bytes(4, "little")
    v2[4:12] = ft_2026.to_bytes(8, "little")
    v2[12:16] = (2002).to_bytes(4, "little")
    for ver in (1, 2):
        p, pp, im, ct = KernelProcessEtwConsumer.parse_process_start_payload(bytes(v2) + img_utf16, version=ver)
        assert p == 1002 and pp == 2002 and im == "cmd.exe" and ct is not None

    # v3 & v4: @0 PID, @12 CT(8), @20 PPID, @48 SID(1 subauth=12B), @60 Image
    v4 = bytearray(60)
    v4[0:4] = (4242).to_bytes(4, "little")
    v4[12:20] = ft_2026.to_bytes(8, "little")
    v4[20:24] = (1111).to_bytes(4, "little")
    v4[48] = 1
    v4[49] = 1
    for ver in (3, 4):
        p, pp, im, ct = KernelProcessEtwConsumer.parse_process_start_payload(bytes(v4) + img_utf16, version=ver)
        assert p == 4242 and pp == 1111 and im == "cmd.exe" and ct is not None

    # Truncated & corrupt SubAuthorityCount=250 overrun resilience
    assert KernelProcessEtwConsumer.parse_process_start_payload(b"", version=4, header_pid=77)[0] == 77
    assert KernelProcessEtwConsumer.parse_process_start_payload(b"\x01\x02", version=4, header_pid=88)[0] == 88
    bad_sid = bytearray(60)
    bad_sid[0:4] = (5555).to_bytes(4, "little")
    bad_sid[49] = 250  # Overflow offset past buffer end -> must not raise
    bp, _, bim, _ = KernelProcessEtwConsumer.parse_process_start_payload(bytes(bad_sid), version=4)
    assert bp == 5555 and bim == ""

    return ("PASS", "self-marker spoofing blocked; v0..v4 & corrupt/truncated ETW payloads handled")


def test_multithread_concurrency_torture():
    """[SYNTHETIC] 4 producer threads + arrival thread + 2 drainer threads executing 2000 events cleanly."""
    ring = BoundedProcessRingBuffer(capacity=4096)
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
    errors: List[str] = []
    drained_total = [0]
    done = threading.Event()
    dlock = threading.Lock()

    def _producer(tid: int):
        try:
            for i in range(500):
                ring.push(_make_spawn(pid=tid * 10000 + i, image="cmd.exe" if i % 5 == 0 else "svchost.exe", ts=8000.0 + i * 0.01))
        except Exception as exc:
            errors.append(f"prod-{tid}: {exc}")

    def _arrivals():
        try:
            for i in range(50):
                corr.record_device_arrival(_make_arrival(device_id=f"TDEV_{i % 5}", ts=7999.0 + i * 0.1))
                time.sleep(0.001)
        except Exception as exc:
            errors.append(f"arr: {exc}")

    def _drainer(did: int):
        try:
            while not done.is_set() or ring.stats()["size"] > 0:
                items = ring.drain(max_items=64)
                for ev in items:
                    corr.record_process_spawn(ev)
                if items:
                    with dlock:
                        drained_total[0] += len(items)
                else:
                    time.sleep(0.001)
        except Exception as exc:
            errors.append(f"drain-{did}: {exc}")

    threads = [threading.Thread(target=_producer, args=(t,)) for t in range(4)]
    arr_t = threading.Thread(target=_arrivals)
    drainers = [threading.Thread(target=_drainer, args=(d,)) for d in range(2)]
    for t in threads + [arr_t] + drainers:
        t.start()
    for t in threads + [arr_t]:
        t.join(timeout=10.0)
    done.set()
    for d in drainers:
        d.join(timeout=10.0)

    assert not errors, f"Concurrency errors: {errors}"
    rstats = ring.stats()
    assert rstats["total_pushed"] == 2000
    assert drained_total[0] + rstats["size"] + rstats["dropped"] == 2000

    return ("PASS", f"2000 multi-threaded pushes drained={drained_total[0]}, drops={rstats['dropped']}, errors=0")


# ---------------------------------------------------------------------------
# [MOCKED] Integration Test
# ---------------------------------------------------------------------------


def test_mocked_etw_and_device_trust_hook():
    """[MOCKED] Mocked ETW vs polling source selection, ABI offsets, HardwareTrustMonitor hook, self-PID ignore."""
    class _FakeEtwSuccess:
        def __init__(self, cb):
            self.cb = cb
            self.events_lost = 0

        def start(self):
            return True, "mocked ETW active"

        def query_events_lost(self):
            return self.events_lost

        def flush(self):
            pass

        def stop(self):
            pass

    alerts: List[dict] = []
    mon_etw = RuntimeTelemetryMonitor(
        on_alert=lambda a: alerts.append(a.to_dict()),
        allow_etw=True,
        etw_factory=lambda cb: _FakeEtwSuccess(cb),
    )
    src_etw = mon_etw.start()
    try:
        assert src_etw == PROCESS_SOURCE_ETW and mon_etw.etw_available is True

        with tempfile.TemporaryDirectory() as tmpdir:
            store = TrustedDeviceStore(store_path=os.path.join(tmpdir, "trusted_devices.json"))
            htm = HardwareTrustMonitor(store=store, on_device_arrival=mon_etw.on_device_trust_event, auto_pnp_disable=False)
            fake_desc = DeviceDescriptor(
                instance_id="USB\\VID_ABCD&PID_1234\\MOCK",
                device_kind="KEYBOARD",
                transport="USB",
                vid="ABCD",
                pid="1234",
                friendly_name="Mock Keyboard",
            )
            htm._notify_device_arrival(fake_desc, "UNTRUSTED", "mock_raw_input")

        mon_etw._enqueue_pid_spawn(os.getpid(), ppid=1, image_hint="python.exe")
        mon_etw.register_internal_pid(777777)
        mon_etw._enqueue_pid_spawn(777777, ppid=os.getpid(), image_hint="powershell.exe")
        mon_etw.drain_pending_events()
        assert len(alerts) == 0 and mon_etw.self_events_ignored >= 2

        sha, length = hash_cmdline_metadata("cmd /c ver")
        mon_etw.ring.push(
            ProcessSpawnEvent(
                pid=888888, ppid=4444, image="cmd.exe", parent_image="explorer.exe",
                cmdline_sha256=sha, cmdline_len=length, ts=time.time() + 0.05, source=mon_etw.active_source,
            )
        )
        mon_etw.drain_pending_events()
        assert len(alerts) == 1 and alerts[0]["source"] == PROCESS_SOURCE_ETW
    finally:
        mon_etw.stop()

    class _FakeEtwDenied:
        def __init__(self, cb):
            pass

        def start(self):
            return False, "StartTraceW returned ERROR_ACCESS_DENIED (5)"

        def stop(self):
            pass

    mon_poll = RuntimeTelemetryMonitor(allow_etw=True, etw_factory=lambda cb: _FakeEtwDenied(cb))
    try:
        src_poll = mon_poll.start()
        assert src_poll == PROCESS_SOURCE_POLLING
        stats = mon_poll.get_stats()
        assert stats["etw_available"] is False and "ERROR_ACCESS_DENIED" in str(stats["etw_reason"])
        assert "PSUTIL_PID_DIFF_POLLING" in stats["coverage_difference"]
        assert "ETW_KERNEL_PROCESS" in stats["coverage_difference"]
    finally:
        mon_poll.stop()

    if IS_WINDOWS and ctypes.sizeof(ctypes.c_void_p) == 8:
        import runtime_telemetry as rt

        assert ctypes.sizeof(rt._EVENT_TRACE) == 88
        assert ctypes.sizeof(rt._TRACE_LOGFILE_HEADER) == 280
        assert rt._EVENT_TRACE_LOGFILEW.EventRecordCallback.offset == 424
        assert ctypes.sizeof(rt._EVENT_TRACE_LOGFILEW) == 448

    return ("PASS", "ETW active path, Win64 ABI offsets, arrival hook, self-PID ignore, fallback verified")


# ---------------------------------------------------------------------------
# [REAL] Live Host Correlation, Burst & Idle Benchmarks (Strict Fail Gates!)
# ---------------------------------------------------------------------------


def test_real_live_e2e_correlation_and_surviving_10_burst():
    """[REAL] Strict E2E: trusted=0 alerts, untrusted+real cmd.exe=1 WARN alert (no secret leak), 10/10 surviving."""
    if not IS_WINDOWS or psutil is None:
        return ("SKIP", "Requires Windows host + psutil")

    alerts: List[dict] = []
    observed_surv_pids: set[int] = set()

    class _E2ECorr(HidProcessCorrelator):
        def record_process_spawn(self, proc: ProcessSpawnEvent):
            if "cmd" in (proc.image or "").lower():
                observed_surv_pids.add(int(proc.pid))
            return super().record_process_spawn(proc)

    mon = RuntimeTelemetryMonitor(
        correlator=_E2ECorr(window_sec=30.0, dedupe_sec=5.0, on_alert=lambda a: alerts.append(a.to_dict())),
        poll_interval_sec=0.10,
        allow_etw=True,
    )
    active_src = mon.start()
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        time.sleep(0.25)

        # Phase A: Trusted internal keyboard + real surviving cmd.exe -> MUST emit 0 alerts
        trusted_desc = DeviceDescriptor(
            instance_id="ACPI\\PNP0303\\TRUSTED_E2E",
            device_kind="KEYBOARD",
            transport="INTERNAL",
            friendly_name="Built-in Keyboard",
        )
        mon.on_device_trust_event(trusted_desc, "ALLOW_INTERNAL", "real_e2e_test")
        p_trust = subprocess.Popen(
            ["cmd", "/k", "echo SPECTRE_TRUSTED_QUIET_TEST"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        time.sleep(0.45)
        try:
            p_trust.stdin.close()
        except Exception:
            pass
        p_trust.terminate()
        p_trust.wait(timeout=5.0)
        if active_src == PROCESS_SOURCE_ETW:
            time.sleep(1.05)
        mon.flush()
        assert len(alerts) == 0, f"Trusted arrival triggered unexpected alert: {alerts}"

        # Phase B: Untrusted USB keyboard + real surviving cmd.exe with secret token -> MUST emit 1 WARN metadata alert
        untrusted_desc = DeviceDescriptor(
            instance_id="USB\\VID_DEAD&PID_C0DE\\UNTRUSTED_E2E",
            device_kind="KEYBOARD",
            transport="USB",
            vid="DEAD",
            pid="C0DE",
            friendly_name="Untrusted Test USB HID",
        )
        mon.on_device_trust_event(untrusted_desc, "UNTRUSTED", "real_e2e_test")
        p_live = subprocess.Popen(
            ["cmd", "/k", "echo SPECTRE_LIVE_SECRET_DO_NOT_STORE"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        try:
            time.sleep(0.45)
        finally:
            try:
                p_live.stdin.close()
            except Exception:
                pass
            p_live.terminate()
            p_live.wait(timeout=5.0)
        if active_src == PROCESS_SOURCE_ETW:
            time.sleep(1.05)
        mon.flush()

        live_hits = [a for a in alerts if int(a["pid"]) == p_live.pid]
        if len(live_hits) != 1:
            return ("FAIL", f"Expected exactly 1 HID_ARRIVAL_SHELL_SPAWN for PID {p_live.pid}, got {len(live_hits)} (all={alerts})")
        hit = live_hits[0]
        assert hit["event_type"] == "HID_ARRIVAL_SHELL_SPAWN", f"Bad event_type: {hit}"
        assert hit["image"] == "cmd", f"Bad image: {hit}"
        assert hit["decision"] == "WARN" and hit["pre_execution_prevented"] is False, f"Bad decision: {hit}"
        assert hit["prevention_stage"] == "OBSERVATION_ONLY", f"Bad prevention_stage: {hit}"
        assert hit["logging_mode"] == "METADATA_ONLY", f"Bad logging_mode: {hit}"
        serialized = json.dumps(hit)
        assert "SPECTRE_LIVE_SECRET_DO_NOT_STORE" not in serialized, f"Raw secret leaked in live E2E alert: {hit}"
        assert len(hit["cmdline_sha256"]) == 64 and hit["cmdline_length"] > 0, (
            f"Expected cmdline hash+length before exit, got hit={hit}"
        )

        # Phase C: 10 surviving (~450ms) cmd.exe spawns -> strict 10/10 (100%) catch required even on non-admin polling!
        observed_surv_pids.clear()
        surv_procs = []
        for _ in range(10):
            ps = subprocess.Popen(
                ["cmd", "/k", "echo SPECTRE_SURV_BURST"],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            surv_procs.append(ps)
        expected_surv = {ps.pid for ps in surv_procs}
        time.sleep(0.45)
        for ps in surv_procs:
            try:
                ps.stdin.close()
            except Exception:
                pass
            ps.terminate()
        for ps in surv_procs:
            ps.wait(timeout=5.0)
        if active_src == PROCESS_SOURCE_ETW:
            time.sleep(1.05)
        mon.flush()
        caught_count = len(expected_surv & observed_surv_pids)
        if caught_count != 10:
            return ("FAIL", f"Surviving 450ms cmd burst missed processes: caught {caught_count}/10 ({active_src})")
    finally:
        mon.stop()

    return ("PASS", f"source={active_src}, trusted=0 alerts, live untrusted cmd PID={p_live.pid} -> 1 WARN redacted (delta={hit['delta_ms']}ms), surviving=10/10")


def test_real_burst_200_cmd_spawns():
    """[REAL] Burst of 200 real `cmd /c exit` spawns with STRICT ETW pass/fail gates (no soft PASS on seen=0)."""
    if not IS_WINDOWS or psutil is None:
        return ("SKIP", "Requires Windows host + psutil")

    class _RecordingCorrelator(HidProcessCorrelator):
        def __init__(self):
            super().__init__(window_sec=30.0, dedupe_sec=5.0)
            self.observed_events: List[ProcessSpawnEvent] = []

        def record_process_spawn(self, proc: ProcessSpawnEvent):
            self.observed_events.append(proc)
            return super().record_process_spawn(proc)

    rec_corr = _RecordingCorrelator()
    mon = RuntimeTelemetryMonitor(correlator=rec_corr, poll_interval_sec=0.10, allow_etw=True)
    active_src = mon.start()
    time.sleep(0.25)

    spawn_records: List[Dict[str, float]] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        for _ in range(0, 200, 10):
            procs = []
            for _j in range(10):
                t_before = time.time()
                p = subprocess.Popen(
                    ["cmd", "/c", "exit"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                )
                procs.append((p, t_before))
            for p, t_before in procs:
                p.wait(timeout=10.0)
                t_after = time.time()
                spawn_records.append(
                    {"pid": float(p.pid), "t_before": t_before, "t_after": t_after, "matched": 0.0}
                )
            time.sleep(0.02)

        time.sleep(1.15 if active_src == PROCESS_SOURCE_ETW else 0.35)
        mon.flush()
        stats = mon.get_stats()
    finally:
        mon.stop()

    matched_latencies_ms: List[float] = []
    resolved_image_seen = 0
    for ev in rec_corr.observed_events:
        det_ts = float(ev.detected_ts or time.time())
        has_kernel_ct = bool(ev.event_latency_ms is not None)
        if has_kernel_ct:
            candidates = [
                rec for rec in spawn_records
                if rec["matched"] == 0.0 and int(rec["pid"]) == ev.pid
                and (rec["t_before"] - 0.15) <= ev.ts <= (rec["t_after"] + 0.15)
            ]
        else:
            candidates = [
                rec for rec in spawn_records
                if rec["matched"] == 0.0 and int(rec["pid"]) == ev.pid
                and (rec["t_before"] - 0.05) <= det_ts <= (rec["t_after"] + 0.35)
            ]
        if not candidates:
            continue
        ref_ts = ev.ts if has_kernel_ct else det_ts
        best = min(candidates, key=lambda r: abs(ref_ts - r["t_before"]))
        best["matched"] = 1.0
        if "cmd" in (ev.image or "").lower():
            resolved_image_seen += 1
        if has_kernel_ct and (best["t_before"] - 0.25) <= ev.ts <= det_ts:
            matched_latencies_ms.append(max(0.0, (det_ts - ev.ts) * 1000.0))
        else:
            matched_latencies_ms.append(max(0.0, (det_ts - best["t_before"]) * 1000.0))

    total = len(spawn_records)
    seen = len(matched_latencies_ms)
    missed = total - seen
    miss_label = "etw_missed" if active_src == PROCESS_SOURCE_ETW else "polling_missed"
    ring_dropped = int(stats["ring_dropped"])
    etw_lost = int(stats.get("etw_events_lost", 0))

    latencies = sorted(matched_latencies_ms)
    if latencies:
        p50 = round(statistics.median(latencies), 2)
        idx95 = min(len(latencies) - 1, int(len(latencies) * 0.95))
        p95 = round(latencies[idx95], 2)
        lat_str = f"p50={p50}ms, p95={p95}ms"
    else:
        lat_str = "p50=NOT_MEASURED, p95=NOT_MEASURED"

    etw_note = (
        f"ETW active (events_lost={etw_lost})"
        if active_src == PROCESS_SOURCE_ETW
        else f"ETW=NOT MEASURED ({stats['etw_reason']})"
    )

    detail = (
        f"source={active_src} (is_admin={stats['is_admin']}); "
        f"spawned={total}, seen_pids={seen} (resolved_image={resolved_image_seen}), "
        f"{miss_label}={missed}, ring_dropped={ring_dropped}; "
        f"{lat_str}; {etw_note}"
    )

    # STRICT PASS/FAIL GATES (never mask broken capture as PASS)
    if ring_dropped > 0:
        return ("FAIL", f"Ring buffer overflowed on 200-burst: {detail}")
    if active_src == PROCESS_SOURCE_ETW:
        if seen < 190 or resolved_image_seen < 190 or etw_lost > 0:
            return ("FAIL", f"ETW failed >=190/200 strict threshold: {detail}")
    else:
        if seen < 1:
            return ("FAIL", f"Polling saw 0/200 processes: {detail}")

    return ("PASS", detail)


def test_real_idle_60s_cpu_and_rss():
    """[REAL] Measure 60s idle CPU% and extra RSS MB; strictly FAILS if >=3% CPU or >=100 MB RSS."""
    if psutil is None:
        return ("SKIP", "psutil not installed")

    proc = psutil.Process(os.getpid())
    logical_cpus = psutil.cpu_count(logical=True) or 1
    rss_before_mb = proc.memory_info().rss / (1024 * 1024)

    mon = RuntimeTelemetryMonitor(poll_interval_sec=0.10, allow_etw=True)
    src = mon.start()
    try:
        time.sleep(1.0)
        rss_peak_mb = proc.memory_info().rss / (1024 * 1024)
        t_start = time.perf_counter()
        cpu_start = proc.cpu_times()

        duration_sec = 60.0
        while (time.perf_counter() - t_start) < duration_sec:
            time.sleep(5.0)
            rss_now = proc.memory_info().rss / (1024 * 1024)
            if rss_now > rss_peak_mb:
                rss_peak_mb = rss_now

        elapsed = time.perf_counter() - t_start
        cpu_end = proc.cpu_times()
        rss_end_mb = proc.memory_info().rss / (1024 * 1024)
    finally:
        mon.stop()

    cpu_used_sec = (cpu_end.user + cpu_end.system) - (cpu_start.user + cpu_start.system)
    single_core_cpu_pct = round((cpu_used_sec / elapsed) * 100.0, 3)
    host_cpu_pct = round(single_core_cpu_pct / logical_cpus, 3)
    extra_rss_peak_mb = round(max(0.0, rss_peak_mb - rss_before_mb), 2)
    extra_rss_end_mb = round(max(0.0, rss_end_mb - rss_before_mb), 2)

    cpu_target_ok = host_cpu_pct < 3.0
    rss_target_ok = extra_rss_peak_mb < 100.0
    target_status = "TARGETS_MET" if (cpu_target_ok and rss_target_ok) else "TARGET_MISSED"

    detail = (
        f"source={src}, duration={elapsed:.1f}s, host_cpu={host_cpu_pct}% (<3%={cpu_target_ok}), "
        f"1core_cpu={single_core_cpu_pct}%, rss_before={rss_before_mb:.2f}MB, "
        f"rss_peak_delta=+{extra_rss_peak_mb}MB (<100MB={rss_target_ok}), "
        f"rss_end_delta=+{extra_rss_end_mb}MB [{target_status}]"
    )
    if not (cpu_target_ok and rss_target_ok):
        return ("FAIL", detail)
    return ("PASS", detail)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def main() -> int:
    tests = [
        ("window_boundaries [SYNTHETIC]", test_window_boundaries),
        ("negative_trusted_no_arrival_mouse [SYNTHETIC]", test_negative_trusted_no_arrival_mouse),
        ("composite_device [SYNTHETIC]", test_composite_device),
        ("two_devices [SYNTHETIC]", test_two_devices),
        ("out_of_order_timestamps [SYNTHETIC]", test_out_of_order_timestamps),
        ("dedupe_5s_and_map_pruning [SYNTHETIC]", test_dedupe_5s_and_map_pruning),
        ("ring_buffer_4096_and_privacy [SYNTHETIC]", test_ring_buffer_4096_and_metadata_privacy),
        ("self_marker_evasion_and_etw_parser [SYNTHETIC]", test_self_marker_evasion_and_etw_parser_torture),
        ("multithread_concurrency_torture [SYNTHETIC]", test_multithread_concurrency_torture),
        ("etw_vs_polling_and_device_trust_hook [MOCKED]", test_mocked_etw_and_device_trust_hook),
        ("live_e2e_correlation_and_surviving_10_burst [REAL]", test_real_live_e2e_correlation_and_surviving_10_burst),
        ("burst_200_cmd_spawns [REAL]", test_real_burst_200_cmd_spawns),
        ("idle_60s_cpu_and_rss [REAL]", test_real_idle_60s_cpu_and_rss),
    ]

    passed = 0
    skipped = 0
    failed = 0

    print("=== SpectreKernel Phase 3A Hardcore Correlation Suite ===")
    for name, fn in tests:
        t0 = time.perf_counter()
        try:
            status, detail = fn()
        except Exception as exc:
            status = "FAIL"
            detail = f"{type(exc).__name__}: {exc}"
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if status == "PASS":
            passed += 1
        elif status == "SKIP":
            skipped += 1
        else:
            failed += 1
        print(f"[{status}] {name} ({dt_ms:.1f} ms) -> {detail}", flush=True)

    total = len(tests)
    print(f"\n{total} run: {passed} pass / {skipped} skip / {failed} fail", flush=True)
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
