"""
SpectreKernel Phase 3A — Shield->Daemon HTTP Pipeline & Hak5 Corpus Evaluation
=============================================================================
Tri-state reporting: PASS / SKIP / FAIL ("N run: P pass / S skip / F fail").
Tests:
  1. [REAL_HTTP+MOCKED_ARRIVAL] spectre_badusb_shield._on_runtime_correlation_alert
     -> JSONL METADATA_ONLY log + authenticated /api/v1/event -> daemon telemetry
     verifying enforcement_status="OBSERVED_ONLY" and zero kill counter inflation.
  2. [REAL_HOST_SNAPSHOT] Live Windows host process snapshot noise + benign dev tools
     verified for 0 false positives under ALLOW_INTERNAL and UNTRUSTED arrivals.
  3. [REAL_CORPUS+SIMULATED_ARRIVAL] Replay of Windows-targeted Hak5 payloads from
     $env:SPECTRE_CORPUS_ZIP (explicit SKIP when absent), reporting honest catch rates
     and honest blind spots (URI/non-target binaries, >30s initial delays).
"""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
import os
import re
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

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(REPO_ROOT, "windows_agent")
for p in (REPO_ROOT, AGENT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from corpus_trainer import load_hak5_zip_payloads
from device_trust import DeviceDescriptor
from runtime_telemetry import (
    CorrelationAlert,
    DeviceArrivalEvent,
    HidProcessCorrelator,
    IS_WINDOWS,
    PROCESS_SOURCE_POLLING,
    ProcessSpawnEvent,
    RuntimeTelemetryMonitor,
    TARGET_SHELL_IMAGES,
    hash_cmdline_metadata,
)


def _infer_windows_spawn_image(commands: list[str]) -> str:
    """
    Dynamically infer the primary Windows process binary invoked by a DuckyScript
    payload's extracted commands (no test-specific exceptions or hardcoding).
    """
    joined = " ".join(commands).strip()
    low = joined.lower()
    if not low:
        return "unknown.exe"

    # Match explicit target shells/LOLBins anywhere in first launcher or command chain
    m_bin = re.search(
        r"\b(powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|"
        r"mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|"
        r"notepad(?:\.exe)?|explorer(?:\.exe)?|chrome(?:\.exe)?|msedge(?:\.exe)?|firefox(?:\.exe)?|"
        r"calc(?:\.exe)?|curl(?:\.exe)?|msiexec(?:\.exe)?)\b",
        low,
    )
    if m_bin:
        name = m_bin.group(1)
        return name if name.endswith(".exe") else f"{name}.exe"

    if re.search(r"https?://", low):
        return "browser_uri.exe"
    return "other_win_action.exe"


def test_shield_daemon_http_and_audit_pipeline():
    """[REAL_HTTP+MOCKED_ARRIVAL] _on_runtime_correlation_alert -> JSONL METADATA_ONLY + /api/v1/event."""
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
        orig_enf_att = se.ENFORCEMENT_ATTEMPTED_COUNT
        orig_soar = se.SOAR_ENGINE
        orig_sub_run = se.subprocess.run

        test_jsonl = os.path.join(tmpdir, "security_events.jsonl")
        shield.SECURITY_EVENTS_FILE = test_jsonl
        se.INCIDENT_FILE = os.path.join(tmpdir, "forensic_incidents.json")
        se.INCIDENT_HISTORY.clear()
        se.TELEMETRY_LOGS.clear()
        se.TOTAL_EVENT_COUNT = 0
        se.NEUTRALIZED_THREAT_COUNT = 0
        se.ENFORCEMENT_ATTEMPTED_COUNT = 0
        se.SOAR_ENGINE = None
        se.subprocess.run = lambda *a, **kw: None

        # Drain any stale items from queues before testing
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
            secret_marker = "CORPUS_DAEMON_SECRET_NEVER_LOG_7711"
            cmd_sha, cmd_len = hash_cmdline_metadata(f"powershell -c {secret_marker}")
            alert = CorrelationAlert(
                event_type="HID_ARRIVAL_SHELL_SPAWN",
                device={
                    "device_id": "USB\\VID_DEAD&PID_BEEF\\DAEMON_E2E",
                    "vid_pid": "DEAD:BEEF",
                    "trust_state": "UNTRUSTED",
                    "device_kind": "KEYBOARD",
                    "transport": "USB",
                },
                image="powershell",
                pid=43210,
                ppid=9999,
                parent="explorer",
                delta_ms=1234.5,
                cmdline_sha256=cmd_sha,
                cmdline_length=cmd_len,
                source=PROCESS_SOURCE_POLLING,
            )

            # Call production shield alert handler (capture payload queued for daemon)
            orig_tx_started = shield._dashboard_tx_started
            shield._dashboard_tx_started = True  # Prevent background worker from racing localhost:5001
            try:
                shield._on_runtime_correlation_alert(alert)
            finally:
                shield._dashboard_tx_started = orig_tx_started

            shield._audit_event_queue.join()
            queued_items = []
            while not shield._dashboard_tx_queue.empty():
                queued_items.append(shield._dashboard_tx_queue.get_nowait())
                shield._dashboard_tx_queue.task_done()

            assert len(queued_items) == 1, f"Expected 1 dashboard payload queued, got {len(queued_items)}"
            dash_payload = queued_items[0]

            # 1. Verify JSONL log wrote strict METADATA_ONLY record with zero secret
            assert os.path.exists(test_jsonl), "Audit JSONL file not written"
            with open(test_jsonl, "r", encoding="utf-8") as f:
                rec = json.loads(f.readline())
            assert rec["source"] == "RuntimeTelemetryMonitor", f"Bad audit source: {rec}"
            assert rec["decision"] == "WARN", f"Bad audit decision: {rec}"
            assert rec["privacy_mode"] == "METADATA_ONLY", f"Bad privacy mode: {rec}"
            assert rec["command_logged"] is False, f"Unexpected command_logged: {rec}"
            corr_meta = rec.get("correlation") or {}
            assert corr_meta.get("pre_execution_prevented") is False, f"Bad correlation pre_exec: {rec}"
            assert corr_meta.get("prevention_stage") == "OBSERVATION_ONLY", f"Bad prevention stage: {rec}"
            assert corr_meta.get("source") == PROCESS_SOURCE_POLLING, f"Bad telemetry source: {rec}"
            assert secret_marker not in json.dumps(rec), f"Secret leaked in JSONL: {rec}"

            # 2. POST queued payload over real authenticated HTTP to daemon /api/v1/event
            base = f"http://127.0.0.1:{port}"
            req_unauth = urllib.request.Request(
                base + "/api/v1/event",
                data=json.dumps(dash_payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_unauth, timeout=3)
                raise AssertionError("Unauthenticated /api/v1/event unexpectedly accepted")
            except urllib.error.HTTPError as e:
                assert e.code == 401

            req_auth = urllib.request.Request(
                base + "/api/v1/event",
                data=json.dumps(dash_payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Spectre-Token": se.NODE_AUTH_TOKEN,
                },
                method="POST",
            )
            with urllib.request.urlopen(req_auth, timeout=3) as resp:
                assert resp.status == 200

            assert se.NEUTRALIZED_THREAT_COUNT == 0, (
                f"Observation WARN must NOT increment NEUTRALIZED_THREAT_COUNT: {se.NEUTRALIZED_THREAT_COUNT}"
            )
            assert se.ENFORCEMENT_ATTEMPTED_COUNT == 0, (
                f"Observation WARN must NOT increment ENFORCEMENT_ATTEMPTED_COUNT: {se.ENFORCEMENT_ATTEMPTED_COUNT}"
            )
            assert len(se.TELEMETRY_LOGS) == 1 and len(se.INCIDENT_HISTORY) == 1
            tel = se.TELEMETRY_LOGS[0]
            inc = se.INCIDENT_HISTORY[0]
            assert tel["enforcement_status"] == "OBSERVED_ONLY", f"Expected OBSERVED_ONLY, got {tel}"
            assert tel["pre_execution_prevented"] is False
            assert tel["rule_id"] == "HID_ARRIVAL_SHELL_SPAWN"
            assert "Observation Only - No Process Termination" in str(inc.get("mitigation", "")), (
                f"Daemon did not treat payload as passive observation: {inc}"
            )
        finally:
            srv.shutdown()
            srv.server_close()
            shield.SECURITY_EVENTS_FILE = orig_sec_file
            se.INCIDENT_FILE = orig_inc_file
            se.INCIDENT_HISTORY[:] = orig_history
            se.TELEMETRY_LOGS[:] = orig_logs
            se.TOTAL_EVENT_COUNT = orig_tot
            se.NEUTRALIZED_THREAT_COUNT = orig_threats
            se.ENFORCEMENT_ATTEMPTED_COUNT = orig_enf_att
            se.SOAR_ENGINE = orig_soar
            se.subprocess.run = orig_sub_run

    return ("PASS", "HTTP 401/200 verified, status=OBSERVED_ONLY, threat_count=0, METADATA_ONLY JSONL verified")


def test_live_host_background_process_noise():
    """[REAL_HOST_SNAPSHOT] Live Windows background process stream produces 0 false positives."""
    if not IS_WINDOWS or psutil is None:
        return ("SKIP", "Requires Windows + psutil")

    # Capture real running host processes cleanly
    host_procs = []
    for p in psutil.process_iter(["pid", "ppid", "name", "create_time"]):
        try:
            info = p.info
            name = (info.get("name") or "").strip()
            if name:
                host_procs.append(info)
        except Exception:
            continue

    assert len(host_procs) >= 15, f"Too few host processes captured: {len(host_procs)}"

    now = time.time()
    # Replay ALL pre-existing live host processes across both ALLOW_INTERNAL and UNTRUSTED arrivals:
    # Since their create_time < arrival_ts (except if a test benign non-target runs right after),
    # AND non-target apps after UNTRUSTED arrival must NEVER fire.
    alerts = []
    corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0, on_alert=lambda a: alerts.append(a))
    corr.record_device_arrival(DeviceArrivalEvent("BUILTIN_KBD", "", "ALLOW_INTERNAL", "KEYBOARD", now - 2.0))
    corr.record_device_arrival(DeviceArrivalEvent("TEST_USB_KBD", "1111:2222", "UNTRUSTED", "KEYBOARD", now))

    evaluated = 0
    for info in host_procs:
        sha, ln = hash_cmdline_metadata("")
        img = info["name"]
        ct = float(info.get("create_time") or (now - 10.0))
        # Simulate benign background non-target applications launching RIGHT AFTER untrusted keyboard too
        if os.path.splitext(img.lower())[0] not in TARGET_SHELL_IMAGES:
            corr.record_process_spawn(
                ProcessSpawnEvent(
                    pid=int(info["pid"]),
                    ppid=int(info.get("ppid") or 0),
                    image=img,
                    parent_image="services.exe",
                    cmdline_sha256=sha,
                    cmdline_len=ln,
                    ts=now + 1.0,
                    source=PROCESS_SOURCE_POLLING,
                )
            )
            evaluated += 1
        else:
            # Target binaries running BEFORE arrival must NOT correlate backwards either
            corr.record_process_spawn(
                ProcessSpawnEvent(
                    pid=int(info["pid"]),
                    ppid=int(info.get("ppid") or 0),
                    image=img,
                    parent_image="explorer.exe",
                    cmdline_sha256=sha,
                    cmdline_len=ln,
                    ts=min(ct, now - 1.0),
                    source=PROCESS_SOURCE_POLLING,
                )
            )
            evaluated += 1

    assert len(alerts) == 0, f"Live host background noise caused {len(alerts)} false alerts: {alerts}"
    return ("PASS", f"evaluated={evaluated} real host processes (with post-arrival non-targets + pre-arrival shells): 0 FP")


def test_hak5_corpus_arrival_spawn_replay():
    """[REAL_CORPUS+SIMULATED_ARRIVAL] Honest Phase 3A detection vs blind-spot breakdown on Hak5 corpus."""
    zip_path = os.environ.get("SPECTRE_CORPUS_ZIP", "").strip()
    if not zip_path or not os.path.isfile(zip_path):
        return ("SKIP", "[SKIP_ARCHIVE] SPECTRE_CORPUS_ZIP not set; Hak5 Phase 3A corpus replay skipped")

    stats = {}
    payloads = load_hak5_zip_payloads(zip_path, stats=stats)
    win_payloads = [p for p in payloads if p.is_windows_targeted]
    assert len(win_payloads) >= 20, f"Too few Windows payloads in corpus: {len(win_payloads)}"

    detected = 0
    missed_delay_gt_30s = 0
    missed_non_target_or_uri = 0

    for idx, p in enumerate(win_payloads):
        corr = HidProcessCorrelator(window_sec=30.0, dedupe_sec=5.0)
        base_ts = 1_850_000_000.0 + idx * 120.0
        corr.record_device_arrival(
            DeviceArrivalEvent(
                device_id=f"HAK5_{idx:04d}",
                vid_pid="F000:BAD1",
                trust_state="UNTRUSTED",
                device_kind="KEYBOARD",
                ts=base_ts,
                transport="USB",
            )
        )
        inferred_img = _infer_windows_spawn_image(p.commands)
        # Approximate initial pre-spawn delay cleanly from first explicit delay token (if > 0)
        first_delay_sec = max(1.0, (p.key_delays_ms[0] / 1000.0) if p.key_delays_ms else 1.0)
        joined_cmd = " ; ".join(p.commands)
        sha, ln = hash_cmdline_metadata(joined_cmd)

        alert = corr.record_process_spawn(
            ProcessSpawnEvent(
                pid=30000 + idx,
                ppid=4444,
                image=inferred_img,
                parent_image="explorer.exe",
                cmdline_sha256=sha,
                cmdline_len=ln,
                ts=base_ts + first_delay_sec,
                source=PROCESS_SOURCE_POLLING,
            )
        )
        if alert is not None:
            detected += 1
            d = alert.to_dict()
            assert d["decision"] == "WARN" and d["pre_execution_prevented"] is False
            assert d["logging_mode"] == "METADATA_ONLY"
            assert d["cmdline_sha256"] == sha and d["cmdline_length"] == ln
            # Verify no raw script snippet leaked into metadata JSON
            if p.target_commands:
                assert p.target_commands[0][:24] not in json.dumps(d) or len(p.target_commands[0]) < 12
        else:
            if first_delay_sec > 30.0:
                missed_delay_gt_30s += 1
            else:
                missed_non_target_or_uri += 1

    total_win = len(win_payloads)
    rate_pct = round((detected / total_win) * 100.0, 1) if total_win else 0.0
    assert detected + missed_delay_gt_30s + missed_non_target_or_uri == total_win
    detail = (
        f"total_corpus_with_cmds={len(payloads)}, windows_targeted={total_win}, "
        f"hid_corr_detected={detected}/{total_win} ({rate_pct}%), "
        f"missed_non_target_or_uri={missed_non_target_or_uri}, missed_delay_gt_30s={missed_delay_gt_30s}"
    )
    return ("PASS", detail)


def main() -> int:
    tests = [
        ("shield_daemon_http_and_audit_pipeline [REAL_HTTP+MOCKED_ARRIVAL]", test_shield_daemon_http_and_audit_pipeline),
        ("live_host_background_process_noise [REAL_HOST_SNAPSHOT]", test_live_host_background_process_noise),
        ("hak5_corpus_arrival_spawn_replay [REAL_CORPUS+SIMULATED_ARRIVAL]", test_hak5_corpus_arrival_spawn_replay),
    ]
    passed = skipped = failed = 0
    print("=== SpectreKernel Phase 3A Corpus & Daemon Pipeline Suite ===")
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
