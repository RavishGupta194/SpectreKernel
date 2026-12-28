"""
SpectreKernel Phase 3B Verification Suite (FS, Registry, Network & Multi-Sensor Correlation)
=============================================================================================
Tri-state reporting: PASS / SKIP / FAIL ("N run: P pass / S skip / F fail").
Labelling: [SYNTHETIC], [MOCKED], [REAL], [REAL_HTTP+MOCKED].
Strictly observation-only verification in isolated temp paths / disposable HKCU test subkey.
Never kills real processes, never leaves test registry keys behind, and never claims unmeasured data.
"""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
import os
import socket
import statistics
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

try:
    import psutil  # type: ignore
except Exception:
    psutil = None

if os.name == "nt":
    import winreg
else:
    winreg = None

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(REPO_ROOT, "windows_agent")
for p in (REPO_ROOT, AGENT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from runtime_telemetry import (
    DeviceArrivalEvent,
    IS_WINDOWS,
    PROCESS_SOURCE_POLLING,
    ProcessSpawnEvent,
    RuntimeTelemetryMonitor,
    hash_cmdline_metadata,
)
from runtime_behavior import (
    BehaviorAlert,
    FS_SOURCE_WIN32,
    FileSystemEvent,
    NET_SOURCE_PSUTIL,
    NET_SOURCE_SYNTHETIC,
    NetworkConnectionEvent,
    NetworkMetadataCollector,
    REG_SOURCE_WIN32,
    RegistryModificationEvent,
    RuntimeBehaviorCorrelator,
    RuntimeBehaviorMonitor,
    WindowsFileSystemWatcher,
    WindowsRegistryMonitor,
    default_monitored_fs_paths,
    diff_registry_snapshots,
    parse_file_notify_information,
)


def _pack_notify_record(action: int, filename: str, next_offset: int) -> bytes:
    name_bytes = filename.encode("utf-16-le")
    header = (
        int(next_offset).to_bytes(4, "little")
        + int(action).to_bytes(4, "little")
        + len(name_bytes).to_bytes(4, "little")
    )
    body = header + name_bytes
    if next_offset > 0 and len(body) < next_offset:
        body += b"\x00" * (next_offset - len(body))
    return body


# ---------------------------------------------------------------------------
# 1. [SYNTHETIC] Win32 FILE_NOTIFY_INFORMATION Parser & Zone Privacy
# ---------------------------------------------------------------------------


def test_fs_notify_parser_and_zones():
    root = r"C:\Users\Dev\Desktop\test_zone"
    rec1 = _pack_notify_record(1, "drop.ps1", 32)
    rec2 = _pack_notify_record(4, "notes.txt", 36)
    rec3 = _pack_notify_record(5, "notes.txt.locked", 0)
    raw = rec1 + rec2 + rec3

    parsed = parse_file_notify_information(raw, root)
    assert len(parsed) == 2, f"Expected CREATED + paired RENAMED, got {parsed}"
    assert parsed[0][0] == "CREATED" and parsed[0][1].endswith("drop.ps1")
    assert parsed[1][0] == "RENAMED" and parsed[1][1].endswith("notes.txt.locked") and parsed[1][2].endswith("notes.txt")

    ev = FileSystemEvent.from_paths("RENAMED", parsed[1][1], parsed[1][2], ts=100.0)
    assert ev.ext_before == ".txt" and ev.ext_after == ".locked" and ev.zone == "DESKTOP" and len(ev.path_sha256) == 64

    return ("PASS", "FILE_NOTIFY_INFORMATION CREATED/RENAMED_OLD+NEW paired; zone/ext metadata verified")


# ---------------------------------------------------------------------------
# 2. [SYNTHETIC] Bulk FS / Rename Single vs Burst & Sliding Window Eviction
# ---------------------------------------------------------------------------


def test_bulk_fs_single_signal_and_burst():
    corr = RuntimeBehaviorCorrelator(
        bulk_window_sec=10.0,
        bulk_fs_threshold=15,
        bulk_rename_threshold=8,
        dedupe_sec=5.0,
    )

    # Single .locked rename MUST emit 0 alerts (no single-signal ransomware trigger)
    single_res = corr.record_fs_event(
        FileSystemEvent.from_paths("RENAMED", r"C:\Users\Dev\Documents\a.txt.locked", r"C:\Users\Dev\Documents\a.txt", ts=1000.0)
    )
    assert single_res == [], f"Single .locked rename unexpectedly alerted: {single_res}"

    # 14 distinct writes across 2s (<15 threshold) -> 0 alerts
    for i in range(14):
        res = corr.record_fs_event(
            FileSystemEvent.from_paths("MODIFIED", rf"C:\Users\Dev\Documents\doc_{i}.txt", ts=1015.0 + i * 0.1)
        )
        assert res == [], f"Sub-threshold write #{i} alerted prematurely: {res}"

    # 15th distinct file within 10s crosses FS_BULK_ACTIVITY_BURST threshold
    res_15 = corr.record_fs_event(
        FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\Documents\doc_14.txt", ts=1016.5)
    )
    assert any(a.rule_id == "FS_BULK_ACTIVITY_BURST" for a in res_15), f"Missed FS_BULK_ACTIVITY_BURST: {res_15}"
    assert all(a.decision == "WARN" and a.pre_execution_prevented is False and a.prevention_stage == "OBSERVATION_ONLY" for a in res_15)

    # Duplicate burst within dedupe_sec suppressed cleanly
    res_dup = corr.record_fs_event(
        FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\Documents\doc_15.txt", ts=1017.0)
    )
    assert res_dup == [], f"Duplicate FS_BULK_ACTIVITY_BURST within dedupe window not suppressed: {res_dup}"

    # 8 distinct extension renames -> FS_BULK_RENAME_BURST
    rename_alerts = []
    for i in range(8):
        rename_alerts.extend(
            corr.record_fs_event(
                FileSystemEvent.from_paths(
                    "RENAMED",
                    rf"C:\Users\Dev\Desktop\file_{i}.locked",
                    rf"C:\Users\Dev\Desktop\file_{i}.docx",
                    ts=1050.0 + i * 0.2,
                )
            )
        )
    assert any(a.rule_id == "FS_BULK_RENAME_BURST" for a in rename_alerts), f"Missed FS_BULK_RENAME_BURST: {rename_alerts}"

    # Spaced writes (>10s apart) never accumulate bulk alerts
    corr_slow = RuntimeBehaviorCorrelator(bulk_window_sec=10.0, bulk_fs_threshold=5)
    for i in range(20):
        slow_res = corr_slow.record_fs_event(
            FileSystemEvent.from_paths("MODIFIED", rf"C:\Users\Dev\Documents\slow_{i}.txt", ts=2000.0 + i * 11.0)
        )
        assert slow_res == [], f"Slow spaced writes triggered bulk alert: {slow_res}"

    return ("PASS", "single .locked=0 alerts, 15-file FS_BULK_ACTIVITY_BURST + 8-rename FS_BULK_RENAME_BURST + window eviction verified")


# ---------------------------------------------------------------------------
# 3. [SYNTHETIC] Registry Diffing, Secret Privacy & Multi-Sensor Correlation
# ---------------------------------------------------------------------------


def test_registry_privacy_and_multi_sensor_correlation():
    secret_val = "powershell.exe -NoP -c Invoke-Login SPECTRE_REG_SECRET_NEVER_LOG_8844"
    old_snap = {"ExistingApp": (1, r'"C:\Program Files\App\app.exe"')}
    new_snap = {
        "ExistingApp": (1, r'"C:\Program Files\App\app.exe"'),
        "EvilPersist": (1, secret_val),
    }
    diffs = diff_registry_snapshots("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", old_snap, new_snap, ts=5000.0)
    assert len(diffs) == 1 and diffs[0].op == "SET" and diffs[0].value_name == "EvilPersist"
    assert diffs[0].value_hint == "powershell" and diffs[0].value_length == len(secret_val)
    assert "SPECTRE_REG_SECRET_NEVER_LOG_8844" not in json.dumps(diffs[0].__dict__)

    # Correlate shell spawn -> late or early Run key write + HID script drop + Net outbound
    alerts = []
    corr = RuntimeBehaviorCorrelator(correlation_window_sec=60.0, dedupe_sec=10.0, on_alert=lambda a: alerts.append(a))

    # Port alone (AND port + benign non-staging .txt write) WITHOUT HID arrival or staging drop MUST emit 0 alerts
    corr.record_fs_event(FileSystemEvent.from_paths("MODIFIED", r"C:\Users\Dev\Documents\report.txt", ts=4970.0))
    lone_net = corr.record_network_event(
        NetworkConnectionEvent(pid=1234, image="powershell.exe", remote_ip="198.51.100.44", remote_port=4444, ts=4975.0, source=NET_SOURCE_SYNTHETIC)
    )
    assert lone_net == [], f"Standalone port 4444 triggered false alert: {lone_net}"

    # Pre-arrival temp script activity MUST NOT correlate with future untrusted arrival
    corr.record_fs_event(FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\AppData\Local\Temp\old.ps1", ts=4980.0))
    assert not any(a.rule_id == "BEHAVIOR_HID_SCRIPT_DROP" for a in alerts)

    # Trusted keyboard -> staging drop -> MUST emit 0 HID_SCRIPT_DROP alerts
    corr.record_device_arrival(DeviceArrivalEvent("TRUSTED_KB", "", "ALLOW_INTERNAL", "KEYBOARD", ts=4995.0))
    res_trusted = corr.record_fs_event(FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\AppData\Local\Temp\ben.ps1", ts=4996.0))
    assert not any(a.rule_id == "BEHAVIOR_HID_SCRIPT_DROP" for a in res_trusted)

    # Untrusted keyboard arrival -> Temp .ps1 drop -> outbound net -> shell -> HKCU Run persistence
    corr.record_device_arrival(DeviceArrivalEvent("BAD_USB", "DEAD:BEEF", "UNTRUSTED", "KEYBOARD", ts=5000.0))
    res_drop = corr.record_fs_event(FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\AppData\Local\Temp\stage.ps1", ts=5002.0))
    assert any(a.rule_id == "BEHAVIOR_HID_SCRIPT_DROP" for a in res_drop)

    res_net = corr.record_network_event(
        NetworkConnectionEvent(pid=4455, image="curl.exe", remote_ip="203.0.113.10", remote_port=443, ts=5003.0, source=NET_SOURCE_SYNTHETIC)
    )
    assert any(a.rule_id == "BEHAVIOR_SHELL_STAGING_NET" for a in res_net), f"Expected HID+Staging+Net alert: {res_net}"

    # Test ETW 150ms late flush order: Reg event arrives at ts=5004.0, ProcessSpawn(ts=5003.90) drains AFTER!
    res_reg = corr.record_registry_event(diffs[0])
    assert any(a.rule_id == "BEHAVIOR_SHELL_PERSISTENCE" for a in res_reg)
    sha, clen = hash_cmdline_metadata("powershell -w hidden")
    res_late_proc = corr.record_process_spawn(
        ProcessSpawnEvent(pid=9988, ppid=100, image="powershell.exe", parent_image="explorer.exe", cmdline_sha256=sha, cmdline_len=clen, ts=5003.9, source=PROCESS_SOURCE_POLLING)
    )
    # Within dedupe window -> same target already alerted so no duplicate spam; verify secret absent everywhere
    assert res_late_proc == [], f"Duplicate shell persistence alert emitted inside dedupe window: {res_late_proc}"
    assert "SPECTRE_REG_SECRET_NEVER_LOG_8844" not in json.dumps([a.to_dict() for a in alerts])

    # Dedicated retroactive ETW late-order test (fresh target where Reg arrived at ts=6000.05 BEFORE spawn(ts=6000.0))
    corr_retro = RuntimeBehaviorCorrelator(correlation_window_sec=60.0, dedupe_sec=10.0)
    reg_only_ev = RegistryModificationEvent.create("SET", "HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "RetroKey", "cmd /c test", ts=6000.05)
    r1 = corr_retro.record_registry_event(reg_only_ev)
    assert r1[0].rule_id == "REG_PERSISTENCE_MODIFIED"
    r2 = corr_retro.record_process_spawn(
        ProcessSpawnEvent(pid=5555, ppid=1, image="powershell.exe", parent_image="explorer.exe", cmdline_sha256=sha, cmdline_len=clen, ts=6000.0)
    )
    assert len(r2) == 1 and r2[0].rule_id == "BEHAVIOR_SHELL_PERSISTENCE" and "SHELL_SPAWN" in r2[0].correlated_signals

    return ("PASS", "reg diff privacy (no raw secret), standalone port=0 alert, HID+FS+Net+Reg multi-sensor & ETW late-order correlation verified")


# ---------------------------------------------------------------------------
# 4. [REAL] Live Windows ReadDirectoryChangesW Overlapped FS Test
# ---------------------------------------------------------------------------


def test_real_win32_filesystem_watcher():
    if not IS_WINDOWS:
        return ("SKIP", "Win32 ReadDirectoryChangesW requires Windows")

    with tempfile.TemporaryDirectory() as tmpdir:
        mon = RuntimeBehaviorMonitor(
            fs_paths=[tmpdir],
            enable_fs=True,
            enable_registry=False,
            enable_network=False,
        )
        # Ensure our temporary dir creates are tested with real OS calls
        mon.correlator.bulk_fs_threshold = 12
        mon.correlator.bulk_rename_threshold = 6

        captured_fs = []
        orig_on_ev = mon.fs_watcher.on_event

        def _tap(ev: FileSystemEvent):
            captured_fs.append(ev)
            orig_on_ev(ev)

        mon.fs_watcher.on_event = _tap
        srcs = mon.start()
        try:
            assert srcs["fs"] == FS_SOURCE_WIN32, f"Expected Win32 FS watcher active, got {srcs}"
            time.sleep(0.25)

            # A. Create, modify, rename (.txt -> .locked), delete single benign file
            p1 = os.path.join(tmpdir, "note.txt")
            p1_lock = os.path.join(tmpdir, "note.txt.locked")
            with open(p1, "w", encoding="utf-8") as f:
                f.write("hello phase 3b\n")
            time.sleep(0.10)
            with open(p1, "a", encoding="utf-8") as f:
                f.write("second write\n")
            time.sleep(0.10)
            os.rename(p1, p1_lock)
            time.sleep(0.10)
            os.remove(p1_lock)

            # B. Trigger real 14-file create burst + 7-file rename burst inside tmpdir
            for i in range(14):
                fp = os.path.join(tmpdir, f"burst_{i}.txt")
                with open(fp, "w", encoding="utf-8") as f:
                    f.write(f"data {i}\n")
            for i in range(7):
                os.rename(os.path.join(tmpdir, f"burst_{i}.txt"), os.path.join(tmpdir, f"burst_{i}.enc"))

            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                mon.drain_pending_events()
                rules = {a["rule_id"] for a in mon.correlator.get_recent_alerts()}
                if "FS_BULK_ACTIVITY_BURST" in rules and "FS_BULK_RENAME_BURST" in rules:
                    break
                time.sleep(0.05)

            actions_seen = {e.action for e in captured_fs}
            alerts = mon.correlator.get_recent_alerts()
            rules_seen = {a["rule_id"] for a in alerts}
            stats = mon.get_stats()

            assert "CREATED" in actions_seen and "RENAMED" in actions_seen and "DELETED" in actions_seen, (
                f"Missing expected Win32 FS actions: {actions_seen}"
            )
            assert "FS_BULK_ACTIVITY_BURST" in rules_seen, f"Real bulk write burst missed: {rules_seen}"
            assert "FS_BULK_RENAME_BURST" in rules_seen, f"Real bulk rename burst missed: {rules_seen}"
            assert stats["fs_overflow_count"] == 0, f"Unexpected FS buffer overflow: {stats}"
        finally:
            t_stop0 = time.perf_counter()
            mon.stop()
            stop_ms = (time.perf_counter() - t_stop0) * 1000.0

        assert stop_ms < 2000.0, f"ReadDirectoryChangesW teardown hung: {stop_ms:.1f}ms"
        return ("PASS", f"events={len(captured_fs)}, actions={sorted(actions_seen)}, rules={sorted(rules_seen)}, overflow=0, stop={stop_ms:.1f}ms")


# ---------------------------------------------------------------------------
# 5. [REAL] Live Windows RegNotifyChangeKeyValue on Disposable HKCU Subkey
# ---------------------------------------------------------------------------


def test_real_win32_registry_notify():
    if not IS_WINDOWS or winreg is None:
        return ("SKIP", "Win32 RegNotifyChangeKeyValue requires Windows")

    subkey_path = rf"Software\SpectreKernel_Phase3B_Unit_{os.getpid()}"
    secret_cmd = r"powershell.exe -NoP -c echo REG_NOTIFY_SECRET_DO_NOT_LOG"
    created_key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey_path)
    created_key.Close()

    mon = RuntimeBehaviorMonitor(
        reg_watch_specs=[("HKCU", subkey_path)],
        enable_fs=False,
        enable_registry=True,
        enable_network=False,
    )
    try:
        srcs = mon.start()
        assert srcs["registry"] == REG_SOURCE_WIN32, f"Expected Win32 registry monitor active, got {srcs}"
        time.sleep(0.15)

        t_write = time.perf_counter()
        with winreg.OpenKeyEx(winreg.HKEY_CURRENT_USER, subkey_path, 0, winreg.KEY_SET_VALUE) as wk:
            winreg.SetValueEx(wk, "SpectreTempEntry", 0, winreg.REG_SZ, secret_cmd)
            time.sleep(0.25)
            winreg.SetValueEx(wk, "SpectreTempEntry", 0, winreg.REG_SZ, secret_cmd + " --v2")
            time.sleep(0.25)
            winreg.DeleteValue(wk, "SpectreTempEntry")

        deadline = time.monotonic() + 3.0
        alerts = []
        while time.monotonic() < deadline:
            mon.drain_pending_events()
            alerts = mon.correlator.get_recent_alerts()
            if alerts:
                break
            time.sleep(0.05)

        detect_ms = round((time.perf_counter() - t_write) * 1000.0, 1)
        assert len(alerts) >= 1, "RegNotifyChangeKeyValue did not trigger REG_PERSISTENCE_MODIFIED"
        serialized = json.dumps(alerts)
        assert "REG_NOTIFY_SECRET_DO_NOT_LOG" not in serialized, f"Raw secret leaked in registry alert: {alerts}"
        assert alerts[0]["logging_mode"] == "METADATA_ONLY" and alerts[0]["decision"] == "WARN"
        assert alerts[0]["pre_execution_prevented"] is False
    finally:
        mon.stop()
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey_path)
        except OSError:
            pass

    return ("PASS", f"HKCU disposable key notified cleanly ({detect_ms}ms), alerts={len(alerts)}, METADATA_ONLY secret redacted")


# ---------------------------------------------------------------------------
# 6. [REAL] Live Local Socket Capture via NetworkMetadataCollector
# ---------------------------------------------------------------------------


def test_real_network_metadata_collector():
    if psutil is None:
        return ("SKIP", "psutil not installed")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    captured = []
    collector = NetworkMetadataCollector(
        on_event=lambda ev: captured.append(ev),
        poll_interval_sec=0.25,
        include_loopback=True,
        ignored_pids={0, 4},  # Allow observing self socket cleanly in this test
    )
    cli = None
    try:
        src = collector.start()
        assert src == NET_SOURCE_PSUTIL
        cli = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        conn_srv, _ = srv.accept()
        try:
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                collector.scan_once()
                if any(ev.pid == os.getpid() and ev.remote_port == port for ev in captured):
                    break
                time.sleep(0.05)
            hits = [ev for ev in captured if ev.pid == os.getpid() and ev.remote_port == port]
            assert len(hits) == 1, f"Expected exact 1 deduped real socket event for port {port}, got {len(hits)}"
            assert hits[0].is_loopback is True and hits[0].remote_ip == "127.0.0.1"
        finally:
            conn_srv.close()
    finally:
        if cli is not None:
            cli.close()
        collector.stop()
        srv.close()

    return ("PASS", f"psutil.net_connections captured & deduped live socket to 127.0.0.1:{port}")


# ---------------------------------------------------------------------------
# 7. [REAL_HTTP+MOCKED] Shield -> Daemon Phase 3B OBSERVED_ONLY & JSONL Audit
# ---------------------------------------------------------------------------


def test_real_shield_daemon_phase3b_http():
    if not IS_WINDOWS:
        return ("SKIP", "Requires Windows host for shield Win32/winsound imports")

    import daemon.spectre_engine as se
    import spectre_badusb_shield as shield

    with tempfile.TemporaryDirectory() as tmpdir:
        orig_sec_file = shield.SECURITY_EVENTS_FILE
        orig_inc_file = se.INCIDENT_FILE
        orig_history = list(se.INCIDENT_HISTORY)
        orig_logs = list(se.TELEMETRY_LOGS)
        orig_tot = se.TOTAL_EVENT_COUNT
        orig_threats = se.NEUTRALIZED_THREAT_COUNT
        orig_enf = se.ENFORCEMENT_ATTEMPTED_COUNT
        orig_soar = se.SOAR_ENGINE
        orig_sub_run = se.subprocess.run

        test_jsonl = os.path.join(tmpdir, "sec_3b.jsonl")
        shield.SECURITY_EVENTS_FILE = test_jsonl
        se.INCIDENT_FILE = os.path.join(tmpdir, "inc_3b.json")
        se.INCIDENT_HISTORY.clear()
        se.TELEMETRY_LOGS.clear()
        se.TOTAL_EVENT_COUNT = 0
        se.NEUTRALIZED_THREAT_COUNT = 0
        se.ENFORCEMENT_ATTEMPTED_COUNT = 0
        se.SOAR_ENGINE = None
        se.subprocess.run = lambda *a, **kw: None

        while not shield._dashboard_tx_queue.empty():
            try:
                shield._dashboard_tx_queue.get_nowait()
                shield._dashboard_tx_queue.task_done()
            except Exception:
                break

        srv = ThreadingHTTPServer(("127.0.0.1", 0), se.EnterpriseAPIHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            alert = BehaviorAlert(
                event_type="BEHAVIOR_REGISTRY_PERSISTENCE",
                rule_id="BEHAVIOR_SHELL_PERSISTENCE",
                severity_score=0.75,
                summary="Persistence key HKCU\\...\\Run (Updater) SET after powershell spawn",
                pid=54321,
                image="powershell",
                target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
                correlated_signals=("REG_PERSISTENCE_MODIFIED", "SHELL_SPAWN"),
                metadata={"value_sha256": "a" * 64, "value_length": 48},
                source=REG_SOURCE_WIN32,
            )

            orig_tx_started = shield._dashboard_tx_started
            shield._dashboard_tx_started = True
            try:
                shield._on_runtime_behavior_alert(alert)
            finally:
                shield._dashboard_tx_started = orig_tx_started

            shield._audit_event_queue.join()
            dash_payload = shield._dashboard_tx_queue.get_nowait()
            shield._dashboard_tx_queue.task_done()

            with open(test_jsonl, "r", encoding="utf-8") as f:
                rec = json.loads(f.readline())
            assert rec["source"] == "RuntimeBehaviorMonitor"
            assert rec["decision"] == "WARN" and rec["privacy_mode"] == "METADATA_ONLY"
            assert rec["behavior_alert"]["rule_id"] == "BEHAVIOR_SHELL_PERSISTENCE"

            req_401 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/event",
                data=json.dumps(dash_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_401, timeout=3)
                raise AssertionError("Expected 401 on unauthenticated request")
            except urllib.error.HTTPError as e:
                assert e.code == 401

            req_200 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/event",
                data=json.dumps(dash_payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Spectre-Token": se.NODE_AUTH_TOKEN},
                method="POST",
            )
            with urllib.request.urlopen(req_200, timeout=3) as r:
                assert r.status == 200

            assert se.NEUTRALIZED_THREAT_COUNT == 0
            assert se.ENFORCEMENT_ATTEMPTED_COUNT == 0
            assert se.TELEMETRY_LOGS[0]["enforcement_status"] == "OBSERVED_ONLY"
            assert se.TELEMETRY_LOGS[0]["pre_execution_prevented"] is False
            assert "Observation Only - No Process Termination" in se.INCIDENT_HISTORY[0]["mitigation"]
        finally:
            srv.shutdown()
            srv.server_close()
            shield.SECURITY_EVENTS_FILE = orig_sec_file
            se.INCIDENT_FILE = orig_inc_file
            se.INCIDENT_HISTORY[:] = orig_history
            se.TELEMETRY_LOGS[:] = orig_logs
            se.TOTAL_EVENT_COUNT = orig_tot
            se.NEUTRALIZED_THREAT_COUNT = orig_threats
            se.ENFORCEMENT_ATTEMPTED_COUNT = orig_enf
            se.SOAR_ENGINE = orig_soar
            se.subprocess.run = orig_sub_run

    return ("PASS", "HTTP 401/200 verified, status=OBSERVED_ONLY, threat_count=0, JSONL source=RuntimeBehaviorMonitor")


# ---------------------------------------------------------------------------
# 8. [REAL] Live Windows Full Phase 3A+3B Background Noise & Overhead (30s)
# ---------------------------------------------------------------------------


def test_real_live_host_30s_noise_and_overhead():
    if psutil is None:
        return ("SKIP", "psutil not installed")

    proc = psutil.Process(os.getpid())
    logical_cpus = psutil.cpu_count(logical=True) or 1
    rss_before_mb = proc.memory_info().rss / (1024 * 1024)

    beh_mon = RuntimeBehaviorMonitor(
        fs_paths=default_monitored_fs_paths() if IS_WINDOWS else [],
        enable_fs=IS_WINDOWS,
        enable_registry=IS_WINDOWS,
        enable_network=True,
    )
    proc_mon = RuntimeTelemetryMonitor(
        allow_etw=True,
        poll_interval_sec=0.10,
        on_process_spawn=beh_mon.on_process_spawn,
        on_device_arrival_event=beh_mon.on_device_arrival,
    )

    try:
        proc_src = proc_mon.start()
        beh_srcs = beh_mon.start()
        time.sleep(1.0)

        rss_peak_mb = proc.memory_info().rss / (1024 * 1024)
        t_start = time.perf_counter()
        cpu_start = proc.cpu_times()

        duration_sec = 30.0
        while (time.perf_counter() - t_start) < duration_sec:
            time.sleep(5.0)
            rss_now = proc.memory_info().rss / (1024 * 1024)
            if rss_now > rss_peak_mb:
                rss_peak_mb = rss_now

        elapsed = time.perf_counter() - t_start
        cpu_end = proc.cpu_times()
        rss_end_mb = proc.memory_info().rss / (1024 * 1024)
        proc_mon.flush()
        beh_mon.drain_pending_events()

        b_stats = beh_mon.get_stats()
        alerts = beh_mon.correlator.get_recent_alerts()
    finally:
        proc_mon.stop()
        beh_mon.stop()

    cpu_used_sec = (cpu_end.user + cpu_end.system) - (cpu_start.user + cpu_start.system)
    single_core_cpu_pct = round((cpu_used_sec / elapsed) * 100.0, 3)
    host_cpu_pct = round(single_core_cpu_pct / logical_cpus, 3)
    extra_rss_peak_mb = round(max(0.0, rss_peak_mb - rss_before_mb), 2)
    extra_rss_end_mb = round(max(0.0, rss_end_mb - rss_before_mb), 2)

    cpu_ok = host_cpu_pct < 3.0
    rss_ok = extra_rss_peak_mb < 100.0
    no_drop_ok = int(b_stats["ring_dropped"]) == 0 and int(b_stats["fs_overflow_count"]) == 0

    rule_counts: dict[str, int] = {}
    for a in alerts:
        r = str(a["rule_id"])
        rule_counts[r] = rule_counts.get(r, 0) + 1

    detail = (
        f"proc={proc_src}, fs={beh_srcs['fs']}({b_stats['fs_watched_paths']} dirs), "
        f"reg={beh_srcs['registry']}({b_stats['reg_watched_keys']} keys/{b_stats['reg_skipped_keys']} skip), "
        f"net={beh_srcs['network']}; 30s seen(fs={b_stats['fs_events_processed']}, reg={b_stats['reg_events_processed']}, "
        f"net={b_stats['net_events_processed']}), bg_alerts={len(alerts)}{rule_counts}, "
        f"dropped={b_stats['ring_dropped']}, fs_ov={b_stats['fs_overflow_count']}, "
        f"host_cpu={host_cpu_pct}%, rss_peak=+{extra_rss_peak_mb}MB, rss_end=+{extra_rss_end_mb}MB"
    )
    if not (cpu_ok and rss_ok and no_drop_ok):
        return ("FAIL", detail)
    return ("PASS", detail)


# ---------------------------------------------------------------------------
# 9. [SYNTHETIC] Startup Folder Drop, Hak5 curl Staging Closure & Bounded Ring
# ---------------------------------------------------------------------------


def test_startup_drop_hak5_curl_closure_and_ring_drops():
    alerts = []
    corr = RuntimeBehaviorCorrelator(correlation_window_sec=60.0, dedupe_sec=10.0, on_alert=lambda a: alerts.append(a))

    # A. Non-shell Hak5 pattern: untrusted HID arrival + curl.exe temp .exe drop + outbound HTTPS
    corr.record_device_arrival(DeviceArrivalEvent("HAK5_CURL", "F000:BAD1", "UNTRUSTED", "KEYBOARD", ts=7000.0))
    res_drop = corr.record_fs_event(
        FileSystemEvent.from_paths("CREATED", r"C:\Users\Dev\Downloads\stage_helper.exe", ts=7001.2)
    )
    assert any(a.rule_id == "BEHAVIOR_HID_SCRIPT_DROP" for a in res_drop), f"Missed Downloads .exe drop: {res_drop}"

    res_curl = corr.record_network_event(
        NetworkConnectionEvent(pid=7711, image="curl.exe", remote_ip="198.51.100.88", remote_port=443, ts=7001.5, source=NET_SOURCE_SYNTHETIC)
    )
    assert any(
        a.rule_id == "BEHAVIOR_SHELL_STAGING_NET"
        and "UNTRUSTED_HID_ARRIVAL" in a.correlated_signals
        and "FS_STAGE_DROP" in a.correlated_signals
        for a in res_curl
    ), f"Hak5 curl staging+net correlation missed: {res_curl}"

    # B. Startup persistence drop (.lnk/.bat written to Startup folder after shell)
    sha, clen = hash_cmdline_metadata("cmd /c copy payload.bat ...")
    corr.record_process_spawn(
        ProcessSpawnEvent(pid=7722, ppid=1, image="cmd.exe", parent_image="explorer.exe", cmdline_sha256=sha, cmdline_len=clen, ts=7010.0)
    )
    res_startup = corr.record_fs_event(
        FileSystemEvent.from_paths(
            "CREATED",
            r"C:\Users\Dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\updater.bat",
            ts=7011.0,
        )
    )
    assert any(a.rule_id == "FS_STARTUP_DROP" and "SHELL_SPAWN" in a.correlated_signals for a in res_startup), (
        f"Startup persistence drop missed: {res_startup}"
    )

    # C. Bounded ring buffer overflow accounting under burst push (not started -> deterministic overflow)
    ring_mon = RuntimeBehaviorMonitor(ring_capacity=16, enable_fs=False, enable_registry=False, enable_network=False)
    for i in range(50):
        ring_mon._enqueue_event(FileSystemEvent.from_paths("CREATED", rf"C:\Users\Dev\Desktop\r_{i}.txt", ts=8000.0 + i))
    rstats = ring_mon.ring.stats()
    assert rstats["total_pushed"] == 50 and rstats["size"] == 16 and rstats["dropped"] == 34, (
        f"Unexpected ring overflow stats: {rstats}"
    )
    drained = ring_mon.drain_pending_events()
    assert drained == 16 and ring_mon.correlator.fs_events_processed == 16

    return ("PASS", "Hak5 curl+Downloads+Net correlation, Startup drop+shell, and ring=16/dropped=34 verified")


def main() -> int:
    tests = [
        ("fs_notify_parser_and_zones [SYNTHETIC]", test_fs_notify_parser_and_zones),
        ("bulk_fs_single_signal_and_burst [SYNTHETIC]", test_bulk_fs_single_signal_and_burst),
        ("registry_privacy_and_multi_sensor_corr [SYNTHETIC]", test_registry_privacy_and_multi_sensor_correlation),
        ("startup_drop_hak5_curl_closure_and_ring [SYNTHETIC]", test_startup_drop_hak5_curl_closure_and_ring_drops),
        ("real_win32_filesystem_watcher [REAL]", test_real_win32_filesystem_watcher),
        ("real_win32_registry_notify [REAL]", test_real_win32_registry_notify),
        ("real_network_metadata_collector [REAL]", test_real_network_metadata_collector),
        ("real_shield_daemon_phase3b_http [REAL_HTTP+MOCKED]", test_real_shield_daemon_phase3b_http),
        ("real_live_host_30s_noise_and_overhead [REAL]", test_real_live_host_30s_noise_and_overhead),
    ]
    passed = skipped = failed = 0
    print("=== SpectreKernel Phase 3B Windows Runtime Behavior Suite ===")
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

    print(f"\n{len(tests)} run: {passed} pass / {skipped} skip / {failed} fail", flush=True)
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
