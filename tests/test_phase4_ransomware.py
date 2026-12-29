#!/usr/bin/env python3
"""
SpectreKernel Phase 4 Ransomware Behaviour Detection Verification Suite
=======================================================================
Strictly harmless validation using disposable dummy files in temp directories,
synthetic event sequences, and mocked/HTTP observation-only daemon telemetry.
Zero real ransomware, zero user files touched, zero automatic process kills.
"""

from __future__ import annotations

import http.server
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Dict, List

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WIN_AGENT_DIR = os.path.join(REPO_ROOT, "windows_agent")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if WIN_AGENT_DIR not in sys.path:
    sys.path.insert(0, WIN_AGENT_DIR)

import daemon.spectre_engine as se
from ransomware_detector import (
    RansomwareDetector,
    TIER_BENIGN,
    TIER_HIGH_CONFIDENCE,
    TIER_SUSPICIOUS_ELEVATED,
    TIER_SUSPICIOUS_LOW,
    classify_ransomware_tier,
    measure_bytes_entropy_profile,
    measure_file_entropy_profile,
)
from runtime_behavior import FileSystemEvent, RuntimeBehaviorMonitor
from runtime_telemetry import DeviceArrivalEvent, ProcessSpawnEvent

IS_WINDOWS = os.name == "nt"


def _log(name: str, state: str, kind: str, detail: str) -> str:
    print(f"[{state}] {name} [{kind}] -> {detail}", flush=True)
    return state


def test_entropy_profiles_and_evasion_vectors() -> str:
    t0 = time.perf_counter()
    plain = b"Harmless structured project notes line.\n" * 400
    p_plain = measure_bytes_entropy_profile(plain)
    assert p_plain.whole_entropy < 5.0 and not p_plain.evasion_mixed_blocks

    full_rand = secrets.token_bytes(16384)
    p_full = measure_bytes_entropy_profile(full_rand)
    assert p_full.whole_entropy >= 7.8 and p_full.high_entropy_chunk_ratio == 1.0

    # Vector 2: Zero-padded 4 KB header + 12 KB random payload (defeats whole-file avg H > 7.0)
    padded = (b"\x00" * 4096) + secrets.token_bytes(12288)
    p_pad = measure_bytes_entropy_profile(padded)
    assert p_pad.whole_entropy < 7.0, f"Expected whole H < 7.0 on padded evasion, got {p_pad.whole_entropy}"
    assert p_pad.chunk_max_entropy >= 7.7 and p_pad.high_entropy_chunk_ratio >= 0.70 and p_pad.evasion_mixed_blocks

    # Vector 3: Intermittent block-skip (alternating 1 KB plaintext + 1 KB random)
    inter = b"".join((b"A" * 1024 if i % 2 == 0 else secrets.token_bytes(1024)) for i in range(16))
    p_int = measure_bytes_entropy_profile(inter)
    assert p_int.whole_entropy < 7.0, f"Expected whole H < 7.0 on intermittent evasion, got {p_int.whole_entropy}"
    assert p_int.chunk_max_entropy >= 7.7 and p_int.high_entropy_chunk_ratio >= 0.45 and p_int.evasion_mixed_blocks

    # Tier boundary & anti-single-signal gate sweep
    assert classify_ransomware_tier(0.95, 0) == TIER_BENIGN
    assert classify_ransomware_tier(0.95, 1) == TIER_BENIGN
    assert classify_ransomware_tier(0.85, 2) == TIER_SUSPICIOUS_ELEVATED
    assert classify_ransomware_tier(0.75, 3) == TIER_HIGH_CONFIDENCE
    assert classify_ransomware_tier(0.55, 2) == TIER_SUSPICIOUS_ELEVATED
    assert classify_ransomware_tier(0.30, 2) == TIER_SUSPICIOUS_LOW
    assert classify_ransomware_tier(0.2999, 4) == TIER_BENIGN
    assert classify_ransomware_tier(float("nan"), 5) == TIER_BENIGN

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "entropy_profiles_and_evasion_vectors",
        "PASS",
        "SYNTHETIC",
        f"({dt:.1f} ms) plain={p_plain.whole_entropy}, full={p_full.whole_entropy}, "
        f"padded=(whole={p_pad.whole_entropy},max={p_pad.chunk_max_entropy},mixed={p_pad.evasion_mixed_blocks}), "
        f"intermittent=(whole={p_int.whole_entropy},max={p_int.chunk_max_entropy},mixed={p_int.evasion_mixed_blocks})",
    )


def test_single_signal_and_benign_bulk_zero_fp() -> str:
    t0 = time.perf_counter()
    plain_prof = measure_bytes_entropy_profile(b"Harmless test data\n" * 64)
    rand_prof = measure_bytes_entropy_profile(secrets.token_bytes(8192))

    # 1. Single `.locked` rename -> 0 alerts
    det1 = RansomwareDetector()
    r = det1.evaluate_event(ts=1000.0, path=r"C:\tmp\a.txt.locked", action="RENAMED", ext_before=".txt", ext_after=".locked", entropy_profile=plain_prof)
    assert r is None and det1.alerts_emitted == 0

    # 2. Harmless test_ransomware.ps1 style: 20 low-entropy dummy writes + copies to .locked in 1 folder -> 0 alerts
    det2 = RansomwareDetector()
    for i in range(20):
        assert det2.evaluate_event(ts=1000.0 + i * 0.05, path=rf"C:\Temp\lab\dummy_{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_prof) is None
        assert det2.evaluate_event(ts=1000.0 + i * 0.05 + 0.01, path=rf"C:\Temp\lab\dummy_{i}.txt.locked", action="CREATED", ext_after=".locked", entropy_profile=plain_prof) is None
    assert det2.alerts_emitted == 0, f"Benign dummy copy loop triggered FP: {det2.get_recent_alerts()}"

    # 3. 30 `.locked` renames in 1 folder with low entropy -> single signal (EXTENSION_MUTATION) -> 0 alerts
    det3 = RansomwareDetector()
    for i in range(30):
        res = det3.evaluate_event(
            ts=2000.0 + i * 0.1,
            path=rf"C:\Docs\single_dir\note_{i}.txt.locked",
            action="RENAMED",
            ext_before=".txt",
            ext_after=".locked",
            entropy_profile=plain_prof,
        )
        assert res is None, f"Low-entropy single-dir rename triggered FP: {res}"
    # Even if velocity + extension mutation both light up in 1 dir with zero entropy/spread/corr, must NOT hit HIGH
    assert all(a["tier"] != TIER_HIGH_CONFIDENCE for a in det3.get_recent_alerts())

    # 4. 60 compressed `.png` / `.zip` copies across 4 directories -> 0 alerts
    det4 = RansomwareDetector()
    for i in range(60):
        ext = ".png" if i % 2 == 0 else ".zip"
        d = f"dir_{i % 4}"
        res = det4.evaluate_event(
            ts=3000.0 + i * 0.05,
            path=rf"C:\Users\demo\Pictures\{d}\item_{i}{ext}",
            action="CREATED",
            ext_after=ext,
            entropy_profile=rand_prof,
        )
        assert res is None, f"Compressed media/archive copy triggered FP: {res}"
    assert det4.alerts_emitted == 0

    # 5. Browser `.crdownload` -> `.pdf` renames across 3 dirs + compiler `.pyc`/`.obj` churn -> 0 alerts
    det5 = RansomwareDetector()
    for i in range(25):
        d = f"dl_{i % 3}"
        assert det5.evaluate_event(
            ts=4000.0 + i * 0.1,
            path=rf"C:\Downloads\{d}\paper_{i}.pdf",
            action="RENAMED",
            ext_before=".crdownload",
            ext_after=".pdf",
            entropy_profile=rand_prof,
        ) is None
        assert det5.evaluate_event(
            ts=4000.0 + i * 0.1,
            path=rf"C:\Proj\__pycache__\mod_{i}.pyc",
            action="CREATED",
            ext_after=".pyc",
            entropy_profile=rand_prof,
        ) is None
    assert det5.alerts_emitted == 0

    # 6. Single shadow-copy tamper indicator alone without FS activity -> 0 ransomware alerts
    det6 = RansomwareDetector()
    det6.record_tamper_indicator(5000.0)
    assert det6.evaluate_event(ts=5001.0, path=r"C:\Temp\one.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_prof) is None

    # 7. High-entropy single file alone -> 0 alerts
    det7 = RansomwareDetector()
    assert det7.evaluate_event(ts=6000.0, path=r"C:\Docs\secret.bin", action="MODIFIED", ext_after=".bin", entropy_profile=rand_prof) is None

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "single_signal_and_benign_bulk_zero_fp",
        "PASS",
        "SYNTHETIC",
        f"({dt:.1f} ms) single_locked=0, lab_copy=0, 60_png_zip=0, 25_browser_pyc=0, tamper_alone=0, high_ent_single=0",
    )


def test_multi_signal_evasion_vectors_and_attribution() -> str:
    t0 = time.perf_counter()
    plain_prof = measure_bytes_entropy_profile(b"Quarterly ledger text record.\n" * 200)
    full_prof = measure_bytes_entropy_profile(secrets.token_bytes(16384))
    padded_prof = measure_bytes_entropy_profile((b"\x00" * 4096) + secrets.token_bytes(12288))
    inter_prof = measure_bytes_entropy_profile(b"".join((b"A" * 1024 if i % 2 == 0 else secrets.token_bytes(1024)) for i in range(16)))
    note_bytes = b"DUMMY SIMULATION README: test recovery instructions.\n" * 4
    note_prof = measure_bytes_entropy_profile(note_bytes, compute_note_hash=True)

    results = {}
    for vec_name, enc_prof in (
        ("full_random", full_prof),
        ("header_padded", padded_prof),
        ("intermittent_skip", inter_prof),
    ):
        alerts = []
        det = RansomwareDetector(on_alert=alerts.append)
        # Seed baseline low-entropy documents across 4 dummy directories
        base_ts = 10000.0
        for i in range(16):
            folder = rf"C:\Users\demo\Vault\folder_{i % 4}"
            det.evaluate_event(ts=base_ts + i * 0.02, path=rf"{folder}\doc_{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_prof)

        # Simulate encrypted overwrite + rename + repeated identical note drop with DIRECT ownership
        sweep_ts = base_ts + 2.0
        for i in range(16):
            folder = rf"C:\Users\demo\Vault\folder_{i % 4}"
            orig = rf"{folder}\doc_{i}.txt"
            mut = rf"{folder}\doc_{i}.txt.simenc"
            det.evaluate_event(
                ts=sweep_ts + i * 0.1,
                path=mut,
                prev_path=orig,
                action="RENAMED",
                ext_before=".txt",
                ext_after=".simenc",
                entropy_profile=enc_prof,
                owner_pid=4242,
                owner_image="python.exe",
                owner_exe_path=r"C:\Temp\sim_dropper.exe",
            )
            if i < 4:
                det.evaluate_event(
                    ts=sweep_ts + i * 0.1 + 0.02,
                    path=rf"{folder}\readme_sim.txt",
                    action="CREATED",
                    ext_after=".txt",
                    entropy_profile=note_prof,
                    owner_pid=4242,
                    owner_image="python.exe",
                    owner_exe_path=r"C:\Temp\sim_dropper.exe",
                )

        high = [a for a in alerts if a.tier == TIER_HIGH_CONFIDENCE]
        assert high, f"Vector {vec_name} did not reach HIGH tier: {[a.to_dict() for a in alerts]}"
        top = high[-1]
        assert len(top.active_signals) >= 4
        assert top.pid_attribution == "DIRECT" and top.pid == 4242
        assert top.decision == "WARN" and top.enforcement_status == "OBSERVED_ONLY" and top.pre_execution_prevented is False
        assert "multi_dir_identical_note" in top.metadata["correlation_tags"]
        results[vec_name] = (round(top.heuristic_score, 3), len(top.active_signals))

    # Vector 4: Create-new-encrypted + delete-original + TEMPORAL_CORRELATION (no direct PID!)
    det_t = RansomwareDetector()
    det_t.record_process_spawn(
        ProcessSpawnEvent(
            pid=9901,
            ppid=100,
            image="powershell.exe",
            parent_image="explorer.exe",
            cmdline_sha256="0" * 64,
            cmdline_len=0,
            ts=20000.0,
        )
    )
    det_t.record_device_arrival(DeviceArrivalEvent("USB_TEST", "DEAD:BEEF", "UNTRUSTED", "KEYBOARD", 19995.0))
    for i in range(16):
        folder = rf"C:\Users\demo\Sim\cat_{i % 4}"
        det_t.evaluate_event(ts=20002.0 + i * 0.05, path=rf"{folder}\file_{i}.dat.crypt", action="CREATED", ext_after=".crypt", entropy_profile=full_prof)
        det_t.evaluate_event(ts=20002.0 + i * 0.05 + 0.01, path=rf"{folder}\file_{i}.dat", action="DELETED", ext_after=".dat")
    t_high = [a for a in det_t.get_recent_alerts() if a["tier"] == TIER_HIGH_CONFIDENCE]
    assert t_high, f"Vector 4 create+delete+HID missed: {det_t.get_recent_alerts()}"
    assert t_high[-1]["pid_attribution"] == "TEMPORAL_CORRELATION" and t_high[-1]["pid"] == 9901
    assert "high_entropy_create_delete_pair" in t_high[-1]["metadata"]["correlation_tags"]
    assert "untrusted_hid_arrival" in t_high[-1]["metadata"]["correlation_tags"]

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "multi_signal_evasion_vectors_and_attribution",
        "PASS",
        "SYNTHETIC",
        f"({dt:.1f} ms) vectors={results}, create_delete_temporal=(score={t_high[-1]['heuristic_score']}, attr={t_high[-1]['pid_attribution']})",
    )


def test_real_win32_fs_to_ransomware_detector_e2e() -> str:
    if not IS_WINDOWS:
        return _log("real_win32_fs_to_ransomware_detector_e2e", "SKIP", "SKIPPED_NON_WINDOWS", "ReadDirectoryChangesW Windows-only")

    t0 = time.perf_counter()
    rw_alerts = []
    with tempfile.TemporaryDirectory(prefix="spectre_p4_sim_") as tmpdir:
        mon = RuntimeBehaviorMonitor(
            fs_paths=[tmpdir],
            enable_fs=True,
            enable_registry=False,
            enable_network=False,
            enable_ransomware_detector=True,
            on_ransomware_alert=rw_alerts.append,
            sample_fs_entropy=True,
        )
        srcs = mon.start()
        assert srcs["fs"] == "WIN32_READ_DIRECTORY_CHANGES"
        try:
            # 1. Create 16 disposable low-entropy dummy files across 4 subdirs
            note_bytes = b"Harmless Phase 4 simulation note.\n" * 4
            files = []
            for d_idx in range(4):
                sub = os.path.join(tmpdir, f"dummy_dir_{d_idx}")
                os.makedirs(sub, exist_ok=True)
                for f_idx in range(4):
                    p = os.path.join(sub, f"sample_{d_idx}_{f_idx}.txt")
                    with open(p, "wb") as fh:
                        fh.write(b"Disposable benign lab text row.\n" * 200)
                    files.append((sub, p))
            time.sleep(0.35)
            mon.flush()
            assert len(rw_alerts) == 0, f"Dummy plaintext setup caused FP: {rw_alerts}"

            # 2. Overwrite dummy files with harmless random bytes, rename to .simlock, drop repeated dummy note
            for sub, p in files:
                mut = p + ".simlock"
                with open(p, "wb") as fh:
                    fh.write((b"\x00" * 4096) + secrets.token_bytes(12288))
                os.replace(p, mut)
                note_p = os.path.join(sub, "sim_note.txt")
                if not os.path.exists(note_p):
                    with open(note_p, "wb") as fh:
                        fh.write(note_bytes)

            time.sleep(0.55)
            mon.flush()
            stats = mon.get_stats()
        finally:
            mon.stop()

    high = [a for a in rw_alerts if a.tier == TIER_HIGH_CONFIDENCE]
    assert high, f"Real Win32 E2E missed multi-signal dummy sweep: alerts={[a.to_dict() for a in rw_alerts]}, stats={stats}"
    top = high[-1]
    assert top.pid_attribution == "UNATTRIBUTED"  # Honest Win32 ReadDirectoryChangesW boundary
    assert top.decision == "WARN" and top.enforcement_status == "OBSERVED_ONLY"
    # Privacy check: zero raw dummy filename or file content inside metadata/summary
    blob = json.dumps(top.to_dict())
    assert "Disposable benign" not in blob and "sample_0_0" not in blob

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "real_win32_fs_to_ransomware_detector_e2e",
        "PASS",
        "REAL",
        f"({dt:.1f} ms) tier={top.tier}, score={top.heuristic_score:.3f}, signals={list(top.active_signals)}, "
        f"attr={top.pid_attribution}, fs_ov={stats['fs_overflow_count']}, rw_ops={stats['rw_events_processed']}",
    )


def test_real_shield_daemon_phase4_http() -> str:
    if not IS_WINDOWS:
        return _log("real_shield_daemon_phase4_http", "SKIP", "SKIPPED_NON_WINDOWS", "shield imports Win32 APIs")

    t0 = time.perf_counter()
    import spectre_badusb_shield as sbs

    with tempfile.TemporaryDirectory() as tmpdir:
        orig_inc = se.INCIDENT_FILE
        orig_soar = se.SOAR_ENGINE
        orig_sub_run = se.subprocess.run
        orig_audit_file = sbs.SECURITY_EVENTS_FILE
        se.INCIDENT_FILE = os.path.join(tmpdir, "p4_inc.json")
        se.SOAR_ENGINE = None
        se.subprocess.run = lambda *a, **kw: None
        sbs.SECURITY_EVENTS_FILE = os.path.join(tmpdir, "p4_audit.jsonl")

        with se.STATE_LOCK:
            orig_state = (
                list(se.TELEMETRY_LOGS),
                list(se.INCIDENT_HISTORY),
                se.TOTAL_EVENT_COUNT,
                se.NEUTRALIZED_THREAT_COUNT,
                se.ENFORCEMENT_ATTEMPTED_COUNT,
            )
            se.TELEMETRY_LOGS.clear()
            se.INCIDENT_HISTORY.clear()
            se.TOTAL_EVENT_COUNT = 0
            se.NEUTRALIZED_THREAT_COUNT = 0
            se.ENFORCEMENT_ATTEMPTED_COUNT = 0

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), se.EnterpriseAPIHandler)
        port = server.server_address[1]
        st = threading.Thread(target=server.serve_forever, daemon=True)
        st.start()

        # Route shield dashboard queue to ephemeral server port
        orig_tx = sbs._dashboard_tx_queue
        det = RansomwareDetector()
        alert = None
        plain_p = measure_bytes_entropy_profile(b"hello " * 500)
        rand_p = measure_bytes_entropy_profile(secrets.token_bytes(16384))
        for i in range(12):
            det.evaluate_event(ts=100.0 + i * 0.01, path=rf"C:\Sim\d{i%4}\f{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_p)
        for i in range(12):
            r = det.evaluate_event(ts=102.0 + i * 0.05, path=rf"C:\Sim\d{i%4}\f{i}.txt.enc", prev_path=rf"C:\Sim\d{i%4}\f{i}.txt", action="RENAMED", ext_before=".txt", ext_after=".enc", entropy_profile=rand_p)
            if r is not None:
                alert = r
        assert alert is not None

        try:
            # Verify unauthenticated POST rejected (401) and authenticated POST recorded OBSERVED_ONLY (200)
            payload = json.dumps({
                "name": alert.event_type,
                "pid": alert.pid,
                "rule": alert.rule_id,
                "desc": alert.summary,
                "target": alert.zone,
                "action": "WARN (OBSERVATION_ONLY)",
                "decision": "WARN",
                "heuristic_score": alert.heuristic_score,
                "heuristic_risk": alert.heuristic_score,
                "enforcement_status": "OBSERVED_ONLY",
                "pre_execution_prevented": False,
                "prevention_stage": "OBSERVATION_ONLY",
            }).encode("utf-8")

            req_unauth = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/event", data=payload, headers={"Content-Type": "application/json"}, method="POST")
            code_unauth = 0
            try:
                urllib.request.urlopen(req_unauth, timeout=2)
            except urllib.error.HTTPError as exc:
                code_unauth = exc.code
            assert code_unauth == 401

            tok = se.NODE_AUTH_TOKEN
            req_auth = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/event",
                data=payload,
                headers={"Content-Type": "application/json", "X-Spectre-Token": tok},
                method="POST",
            )
            with urllib.request.urlopen(req_auth, timeout=2) as resp:
                assert resp.status == 200

            with se.STATE_LOCK:
                assert se.NEUTRALIZED_THREAT_COUNT == 0
                assert se.ENFORCEMENT_ATTEMPTED_COUNT == 0
                assert len(se.TELEMETRY_LOGS) == 1
                assert se.TELEMETRY_LOGS[0].get("enforcement_status") == "OBSERVED_ONLY"
                assert se.TELEMETRY_LOGS[0].get("pre_execution_prevented") is False

            sbs._on_ransomware_alert(alert)
            if sbs._audit_event_queue is not None:
                sbs._audit_event_queue.join()
            with open(sbs.SECURITY_EVENTS_FILE, "r", encoding="utf-8") as fh:
                rec = json.loads(fh.readline())
            assert rec["source"] == "RansomwareBehaviorDetector"
            assert rec["decision"] == "WARN" and rec["privacy_mode"] == "METADATA_ONLY"
            assert rec["ransomware_alert"]["enforcement_status"] == "OBSERVED_ONLY"
        finally:
            server.shutdown()
            server.server_close()
            se.INCIDENT_FILE = orig_inc
            se.SOAR_ENGINE = orig_soar
            se.subprocess.run = orig_sub_run
            sbs.SECURITY_EVENTS_FILE = orig_audit_file
            sbs._dashboard_tx_queue = orig_tx
            with se.STATE_LOCK:
                se.TELEMETRY_LOGS[:] = orig_state[0]
                se.INCIDENT_HISTORY[:] = orig_state[1]
                se.TOTAL_EVENT_COUNT = orig_state[2]
                se.NEUTRALIZED_THREAT_COUNT = orig_state[3]
                se.ENFORCEMENT_ATTEMPTED_COUNT = orig_state[4]

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "real_shield_daemon_phase4_http",
        "PASS",
        "REAL_HTTP+MOCKED",
        f"({dt:.1f} ms) unauth=401, auth=200, OBSERVED_ONLY, neutralized=0, attempted=0, jsonl_source=RansomwareBehaviorDetector",
    )


def test_nan_bounded_cache_and_10k_throughput() -> str:
    t0 = time.perf_counter()
    det = RansomwareDetector(baseline_cache_max=128)
    assert det.evaluate_event(ts=float("nan"), path=r"C:\tmp\x.txt", action="CREATED") is None
    assert det.evaluate_event(ts=float("inf"), path=r"C:\tmp\x.txt", action="CREATED") is None
    assert det.invalid_timestamp_dropped == 2

    plain_p = measure_bytes_entropy_profile(b"normal build artifact text\n" * 40)
    lats_ms: List[float] = []
    n_events = 10000
    b_start = time.perf_counter()
    for i in range(n_events):
        e0 = time.perf_counter()
        det.evaluate_event(
            ts=50000.0 + i * 0.002,
            path=rf"C:\workspace\build\file_{i}.txt",
            action="MODIFIED",
            ext_after=".txt",
            entropy_profile=plain_p,
        )
        lats_ms.append((time.perf_counter() - e0) * 1000.0)
    total_s = time.perf_counter() - b_start
    ev_per_s = n_events / max(1e-6, total_s)
    lats_ms.sort()
    p50 = lats_ms[len(lats_ms) // 2]
    p95 = lats_ms[min(len(lats_ms) - 1, int(len(lats_ms) * 0.95))]
    stats = det.get_stats()
    assert stats["baseline_cache_size"] <= 128, f"LRU cache unbounded: {stats}"
    assert stats["alerts_emitted"] == 0, f"Benign single-dir stream emitted FP: {stats}"

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "nan_bounded_cache_and_10k_throughput",
        "PASS",
        "LOAD",
        f"({dt:.1f} ms) 10k events in {total_s:.2f}s ({ev_per_s:.0f} ev/s), p50={p50:.4f}ms, p95={p95:.4f}ms, "
        f"cache={stats['baseline_cache_size']}/128, nan_dropped={stats['invalid_timestamp_dropped']}, fp=0",
    )


def main() -> int:
    print("=== SpectreKernel Phase 4 Ransomware Behaviour Detection Suite ===")
    tests = [
        test_entropy_profiles_and_evasion_vectors,
        test_single_signal_and_benign_bulk_zero_fp,
        test_multi_signal_evasion_vectors_and_attribution,
        test_real_win32_fs_to_ransomware_detector_e2e,
        test_real_shield_daemon_phase4_http,
        test_nan_bounded_cache_and_10k_throughput,
    ]
    counts: Dict[str, int] = {"PASS": 0, "SKIP": 0, "FAIL": 0}
    for fn in tests:
        try:
            st = fn()
        except Exception as exc:
            st = _log(fn.__name__, "FAIL", "ERROR", f"{type(exc).__name__}: {exc}")
        counts[st] = counts.get(st, 0) + 1
    print(f"\n{len(tests)} run: {counts['PASS']} pass / {counts['SKIP']} skip / {counts['FAIL']} fail")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
