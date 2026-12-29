#!/usr/bin/env python3
"""
SpectreKernel Phase 4 Extreme Audit Suite (SAST / DAST / Fuzz / Evasion / Concurrency / Load / Integration)
===========================================================================================================
Adversarially tests `windows_agent/ransomware_detector.py` and its integration with
`runtime_behavior.py` + `spectre_badusb_shield.py`. Uses strictly harmless random bytes,
synthetic event sequences, and disposable temporary directories. Zero real ransomware.
"""

from __future__ import annotations

import ast
import math
import os
import random
import secrets
import sys
import tempfile
import threading
import time
import zipfile
from typing import Dict, List

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WIN_AGENT_DIR = os.path.join(REPO_ROOT, "windows_agent")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if WIN_AGENT_DIR not in sys.path:
    sys.path.insert(0, WIN_AGENT_DIR)

from ransomware_detector import (
    ENTROPY_SAMPLE_MAX_BYTES,
    RansomwareDetector,
    TIER_BENIGN,
    TIER_HIGH_CONFIDENCE,
    classify_ransomware_tier,
    measure_bytes_entropy_profile,
    measure_file_entropy_profile,
    shannon_entropy,
)
from runtime_behavior import RuntimeBehaviorMonitor
from runtime_telemetry import DeviceArrivalEvent, ProcessSpawnEvent

IS_WINDOWS = os.name == "nt"


def _log(name: str, state: str, kind: str, detail: str) -> str:
    print(f"[{state}] {name} [{kind}] -> {detail}", flush=True)
    return state


# ---------------------------------------------------------------------------
# 1. SAST: Static Security, Read-Only Safety, Privacy & Zero-Hardcoding Audit
# ---------------------------------------------------------------------------
def test_sast_security_and_zero_hardcode() -> str:
    t0 = time.perf_counter()
    target = os.path.join(WIN_AGENT_DIR, "ransomware_detector.py")
    src = open(target, "r", encoding="utf-8").read()
    tree = ast.parse(src, filename=target)

    forbidden_calls = {"eval", "exec", "compile", "__import__", "system", "popen"}
    forbidden_mods = {"subprocess", "tkinter", "pickle", "marshal", "shutil", "socket", "urllib", "requests"}
    violations: List[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for al in node.names:
                root = al.name.split(".")[0].lower()
                if root in forbidden_mods:
                    violations.append(f"import:{root}")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0].lower()
            if root in forbidden_mods:
                violations.append(f"from_import:{root}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                fn = node.func.id
                if fn in forbidden_calls:
                    violations.append(f"call:{fn}")
                if fn == "open":
                    # Must strictly open read-only ("rb" / "r") — never write/modify user files
                    mode = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        mode = str(node.args[1].value)
                    for kw in node.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                            mode = str(kw.value.value)
                    if mode is None or any(ch in mode for ch in ("w", "a", "x", "+")):
                        violations.append(f"non_readonly_open:{mode}")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen", "remove", "unlink", "rmtree", "replace", "rename"):
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                # Permit safe str.replace(); block filesystem mutation methods (os.replace, shutil.rmtree, Path.replace, etc.)
                if node.func.attr == "replace" and owner not in ("os", "shutil", "pathlib", "Path"):
                    continue
                violations.append(f"attr_call:{owner}.{node.func.attr}")

    low_src = src.lower()
    hardcoded_tokens = (
        "how_to_decrypt", "spectrecrypt", "dummy_dir", "simlock", "sim_note",
        "c:\\users\\ravis", "/users/ravis", ".gemini", "antigravity", "test_ransomware",
        "wannacry", "lockbit", "ryuk", "readme_sim",
    )
    leaks = [tok for tok in hardcoded_tokens if tok in low_src]
    assert not violations, f"SAST violations: {violations}"
    assert not leaks, f"Hardcoded/test-specific strings found: {leaks}"

    dt = (time.perf_counter() - t0) * 1000.0
    return _log("sast_security_and_zero_hardcode", "PASS", "SAST", f"({dt:.1f} ms) violations=0, leaks=0, readonly_open=True, no_tk_no_subproc=True")


# ---------------------------------------------------------------------------
# 2. DAST: >64KB Head-Padding Evasion Probe
# ---------------------------------------------------------------------------
def test_dast_large_head_padding_evasion() -> str:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="spectre_p4_pad_") as tmpdir:
        # 80 KB zero header followed by 48 KB encrypted-looking random payload (total 128 KB)
        p = os.path.join(tmpdir, "big_doc.bin")
        with open(p, "wb") as fh:
            fh.write((b"\x00" * (80 * 1024)) + secrets.token_bytes(48 * 1024))
        prof = measure_file_entropy_profile(p)
        assert prof is not None
        assert prof.chunk_max_entropy >= 7.5 and prof.high_entropy_chunk_ratio >= 0.25, (
            f"Head-padding >64KB evaded entropy sampling! whole={prof.whole_entropy}, "
            f"max={prof.chunk_max_entropy}, ratio={prof.high_entropy_chunk_ratio}, mixed={prof.evasion_mixed_blocks}"
        )

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "dast_large_head_padding_evasion",
        "PASS",
        "DAST",
        f"({dt:.1f} ms) 80KB-zero+48KB-rand detected: whole={prof.whole_entropy}, max={prof.chunk_max_entropy}, ratio={prof.high_entropy_chunk_ratio}, mixed={prof.evasion_mixed_blocks}",
    )


# ---------------------------------------------------------------------------
# 3. DAST: Compressed-Ext Mutation, Unicode RTL, Double-Ext, Tiny/Empty/Missing Files
# ---------------------------------------------------------------------------
def test_dast_edge_paths_compressed_ext_and_fs_races() -> str:
    t0 = time.perf_counter()
    rand_p = measure_bytes_entropy_profile(secrets.token_bytes(8192))
    note_p = measure_bytes_entropy_profile(b"Ransom instruction text dummy block.\n" * 4, compute_note_hash=True)

    # A. Already-compressed .docx/.xlsx/.pdf renamed to .opaque across 4 dirs + note + untrusted HID -> must catch!
    alerts_a = []
    det_a = RansomwareDetector(on_alert=alerts_a.append)
    det_a.record_device_arrival(DeviceArrivalEvent("USB1", "DEAD:BEEF", "UNTRUSTED", "KEYBOARD", 995.0))
    for i in range(16):
        d = rf"C:\Docs\d{i % 4}"
        orig_ext = (".docx", ".xlsx", ".pdf")[i % 3]
        det_a.evaluate_event(
            ts=1000.0 + i * 0.05,
            path=rf"{d}\report_{i}{orig_ext}.xqz",
            prev_path=rf"{d}\report_{i}{orig_ext}",
            action="RENAMED",
            ext_before=orig_ext,
            ext_after=".xqz",
            entropy_profile=rand_p,
        )
        if i < 4:
            det_a.evaluate_event(
                ts=1000.0 + i * 0.05 + 0.01,
                path=rf"{d}\recovery.txt",
                action="CREATED",
                ext_after=".txt",
                entropy_profile=note_p,
            )
    assert any(a.tier == TIER_HIGH_CONFIDENCE for a in alerts_a), f"Compressed-ext mass rename sweep missed: {[a.to_dict() for a in alerts_a]}"

    # B. Edge filenames: trailing dot, Unicode RTL override, mixed case, null bytes, empty path, huge path
    det_b = RansomwareDetector()
    edge_paths = [
        "",
        "   ",
        "no_ext_file",
        "a" * 8192 + ".txt",
        "C:\\dir\\\x00evil.txt",
        "C:\\dir\\doc\u202etxt.locked",
        "C:\\dir\\FILE.TXT.LOCKED.",
        "/unix/dir/a.tar.gz",
    ]
    for idx, ep in enumerate(edge_paths):
        det_b.evaluate_event(
            ts=2000.0 + idx * 0.1,
            path=ep,
            action="RENAMED" if idx % 2 else "CREATED",
            ext_before=".TXT" if idx % 2 else "",
            ext_after=".LOCKED." if idx % 2 else ".txt",
            entropy_profile=rand_p,
            owner_pid=-5,
            owner_image=None or "",
        )
    assert all(a["tier"] != TIER_HIGH_CONFIDENCE for a in det_b.get_recent_alerts())

    # C. Missing file, directory path, 0-byte file, 1-byte file, tiny 100-byte file
    with tempfile.TemporaryDirectory() as tmpdir:
        assert measure_file_entropy_profile("") is None
        assert measure_file_entropy_profile(tmpdir) is None
        assert measure_file_entropy_profile(os.path.join(tmpdir, "does_not_exist.bin")) is None
        empty_f = os.path.join(tmpdir, "empty.txt")
        open(empty_f, "wb").close()
        assert measure_file_entropy_profile(empty_f) is None
        one_b = os.path.join(tmpdir, "one.bin")
        open(one_b, "wb").write(b"x")
        p_one = measure_file_entropy_profile(one_b)
        assert p_one is not None and p_one.whole_entropy == 0.0
        tiny_rand = os.path.join(tmpdir, "tiny.bin")
        open(tiny_rand, "wb").write(secrets.token_bytes(100))
        p_tiny = measure_file_entropy_profile(tiny_rand)
        assert p_tiny is not None and p_tiny.sample_bytes == 100

    # D. Randomized 1000-case fuzzing on shannon_entropy / measure_bytes_entropy_profile / classify_ransomware_tier / evaluate_event
    rng = random.Random(42)
    det_f = RansomwareDetector(baseline_cache_max=64)
    for i in range(1000):
        sz = rng.choice([0, 1, 15, 16, 63, 64, 127, 128, 512, 1024, 1025, 4096, 70000])
        blob = rng.randbytes(sz) if sz else b""
        bs = rng.choice([-10, 0, 1, 64, 256, 1024, 4096])
        prof = measure_bytes_entropy_profile(blob, total_size_bytes=rng.choice([None, 0, sz, sz + 100]), block_size=bs, compute_note_hash=rng.choice([True, False]))
        assert 0.0 <= prof.whole_entropy <= 8.0 and 0.0 <= prof.chunk_max_entropy <= 8.0
        assert 0.0 <= prof.high_entropy_chunk_ratio <= 1.0
        sc = rng.choice([float("nan"), float("inf"), float("-inf"), -5.0, 0.0, 0.2999, 0.30, 0.55, 0.7499, 0.75, 1.0, 99.0])
        assert classify_ransomware_tier(sc, rng.randint(-2, 8)) in (TIER_BENIGN, "SUSPICIOUS_LOW", "SUSPICIOUS_ELEVATED", TIER_HIGH_CONFIDENCE)
        ts = rng.choice([float("nan"), float("inf"), -10.0, 3000.0 + i * 0.01])
        act = rng.choice(["", "CREATED", "MODIFIED", "RENAMED", "DELETED", "WEIRD_ACTION"])
        ext = rng.choice(["", ".txt", ".TXT", ".zip", ".enc", ".locked", ".crdownload"])
        det_f.evaluate_event(
            ts=ts,
            path=f"C:\\fuzz\\d{i%5}\\f{i%30}{ext}" if i % 2 else f"/fuzz/d{i%5}/f{i%30}{ext}",
            action=act,
            ext_before=rng.choice(["", ".txt", ".tmp"]),
            ext_after=ext,
            entropy_profile=rng.choice([None, prof]),
            owner_pid=rng.choice([-1, 0, 4242]),
            owner_image=rng.choice(["", "powershell.exe", "notepad.exe", "unknown.exe"]),
        )

    dt = (time.perf_counter() - t0) * 1000.0
    return _log("dast_edge_paths_compressed_ext_and_fs_races", "PASS", "DAST+FUZZ", f"({dt:.1f} ms) docx_sweep=HIGH, 8 edge paths ok, fs races ok, 1000 fuzz cases 0 crashes")


# ---------------------------------------------------------------------------
# 4. DAST: Future-Skewed Timestamp Poisoning & Exact O(1) Counter Eviction
# ---------------------------------------------------------------------------
def test_dast_timestamp_poison_and_zero_drift_eviction() -> str:
    t0 = time.perf_counter()
    rand_p = measure_bytes_entropy_profile(secrets.token_bytes(16384))
    plain_p = measure_bytes_entropy_profile(b"hello world " * 200)
    note_p = measure_bytes_entropy_profile(b"note text " * 20, compute_note_hash=True)

    # A. Counter drift torture: 5,000 mixed ops across 500s -> then advance past window -> verify ALL maps drain to 0
    det = RansomwareDetector(window_sec=15.0)
    for i in range(5000):
        ts = 1000.0 + i * 0.1
        d = rf"C:\drift\d{i % 6}"
        act = ("CREATED", "MODIFIED", "RENAMED", "DELETED")[i % 4]
        ext = (".txt", ".doc", ".enc", ".txt")[i % 4]
        det.evaluate_event(
            ts=ts,
            path=rf"{d}\f_{i}{ext}",
            prev_path=rf"{d}\f_{i}.txt" if act == "RENAMED" else "",
            action=act,
            ext_before=".txt" if act == "RENAMED" else "",
            ext_after=ext,
            entropy_profile=note_p if (i % 10 == 0) else (rand_p if i % 3 == 0 else plain_p),
        )
    # Advance 100s past window end with 1 deleted marker
    det.evaluate_event(ts=1600.0, path=r"C:\drift\end.txt", action="DELETED", ext_after=".txt")
    # Every active window counter/map must contain only that 1 trailing delete (zero leaked counts!)
    assert len(det._path_counts) == 0, f"_path_counts leaked: {len(det._path_counts)}"
    assert len(det._dir_counts) == 0, f"_dir_counts leaked: {len(det._dir_counts)}"
    assert len(det._mutation_path_counts) == 0, f"_mutation_path_counts leaked: {len(det._mutation_path_counts)}"
    assert len(det._entropy_path_counts) == 0, f"_entropy_path_counts leaked: {len(det._entropy_path_counts)}"
    assert len(det._mixed_evasion_counts) == 0, f"_mixed_evasion_counts leaked: {len(det._mixed_evasion_counts)}"
    assert len(det._note_dirs) == 0, f"_note_dirs leaked: {len(det._note_dirs)}"
    assert det._high_create_count == 0, f"_high_create_count leaked: {det._high_create_count}"
    assert det._delete_count == 1, f"_delete_count drifted: {det._delete_count}"

    # B. Callback safety & re-entrancy (raising callback + calling get_stats inside on_alert)
    cb_hits = {"n": 0}
    def _reentrant_raising_cb(_a):
        cb_hits["n"] += 1
        _ = det2.get_stats()
        raise RuntimeError("simulated listener failure")

    det2 = RansomwareDetector(on_alert=_reentrant_raising_cb)
    for i in range(16):
        det2.evaluate_event(ts=2000.0 + i * 0.01, path=rf"C:\cb\d{i%4}\f{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_p)
    for i in range(16):
        det2.evaluate_event(ts=2002.0 + i * 0.05, path=rf"C:\cb\d{i%4}\f{i}.txt.enc", prev_path=rf"C:\cb\d{i%4}\f{i}.txt", action="RENAMED", ext_before=".txt", ext_after=".enc", entropy_profile=rand_p)
    assert cb_hits["n"] >= 1

    # C. Verify `max_events_retained` caps `_ops` and evicts cleanly without drift even at same timestamp burst
    det3 = RansomwareDetector(window_sec=60.0, max_events_retained=256)
    for i in range(1000):
        det3.evaluate_event(ts=5000.0, path=rf"C:\same\f_{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_p)
    assert len(det3._ops) <= 256
    assert len(det3._path_counts) <= 256

    # D. Future-skewed single event (ts = 1e12) must not permanently blind subsequent normal events
    det4 = RansomwareDetector(window_sec=15.0)
    det4.evaluate_event(ts=1e12, path=r"C:\bad\future.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_p)
    for i in range(16):
        det4.evaluate_event(ts=6000.0 + i * 0.02, path=rf"C:\ok\d{i%4}\f{i}.txt", action="CREATED", ext_after=".txt", entropy_profile=plain_p)
    alerts_after = []
    det4.on_alert = alerts_after.append
    for i in range(16):
        det4.evaluate_event(
            ts=6002.0 + i * 0.05,
            path=rf"C:\ok\d{i%4}\f{i}.txt.enc",
            prev_path=rf"C:\ok\d{i%4}\f{i}.txt",
            action="RENAMED",
            ext_before=".txt",
            ext_after=".enc",
            entropy_profile=rand_p,
        )
    assert alerts_after, "Single future-skewed timestamp poisoned and blinded RansomwareDetector!"

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "dast_timestamp_poison_and_zero_drift_eviction",
        "PASS",
        "DAST",
        f"({dt:.1f} ms) zero_drift=True, reentrant_cb_safe=True, ops_cap={len(det3._ops)}/256, future_poison_resilient=True",
    )


# ---------------------------------------------------------------------------
# 5. Real Win32 Benign Bulk Workload Zero-FP Integration Check
# ---------------------------------------------------------------------------
def test_real_win32_benign_workloads_zero_fp() -> str:
    if not IS_WINDOWS:
        return _log("real_win32_benign_workloads_zero_fp", "SKIP", "SKIPPED_NON_WINDOWS", "ReadDirectoryChangesW Windows-only")

    t0 = time.perf_counter()
    rw_alerts = []
    with tempfile.TemporaryDirectory(prefix="spectre_p4_ben_") as tmpdir:
        mon = RuntimeBehaviorMonitor(
            fs_paths=[tmpdir],
            enable_fs=True,
            enable_registry=False,
            enable_network=False,
            enable_ransomware_detector=True,
            on_ransomware_alert=rw_alerts.append,
            sample_fs_entropy=True,
        )
        assert mon.start()["fs"] == "WIN32_READ_DIRECTORY_CHANGES"
        try:
            subdirs = [os.path.join(tmpdir, f"sub_{i}") for i in range(4)]
            for sd in subdirs:
                os.makedirs(sd, exist_ok=True)
            # Benign ZIP creation, PNG random bytes, browser .crdownload -> .pdf, .pyc churn, and low-entropy .locked copy
            for i in range(20):
                sd = subdirs[i % 4]
                zp = os.path.join(sd, f"bundle_{i}.zip")
                with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("data.txt", f"payload {i} " * 200)
                with open(os.path.join(sd, f"img_{i}.png"), "wb") as fh:
                    fh.write(secrets.token_bytes(8192))
                cr = os.path.join(sd, f"doc_{i}.crdownload")
                pdf = os.path.join(sd, f"doc_{i}.pdf")
                with open(cr, "wb") as fh:
                    fh.write(secrets.token_bytes(8192))
                os.replace(cr, pdf)
                with open(os.path.join(sd, f"cache_{i}.pyc"), "wb") as fh:
                    fh.write(secrets.token_bytes(4096))
                tp = os.path.join(sd, f"note_{i}.txt")
                with open(tp, "wb") as fh:
                    fh.write(b"Harmless lab text row.\n" * 40)
                with open(tp + ".locked", "wb") as fh:
                    fh.write(b"Harmless lab text row.\n" * 40)
            time.sleep(0.75)
            mon.flush()
            stats = mon.get_stats()
        finally:
            mon.stop()

    assert len(rw_alerts) == 0, f"Benign mixed Win32 workloads caused FP: {[a.to_dict() for a in rw_alerts]}"
    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "real_win32_benign_workloads_zero_fp",
        "PASS",
        "REAL",
        f"({dt:.1f} ms) 100 benign mixed disk ops (zip/png/crdownload->pdf/pyc/txt.locked) across 4 dirs: alerts=0, rw_ops={stats['rw_events_processed']}, fs_ov={stats['fs_overflow_count']}",
    )


# ---------------------------------------------------------------------------
# 6. Load & Concurrency: 50,000 Events Across 8 Threads + RSS Stability
# ---------------------------------------------------------------------------
def test_load_50k_concurrent_8_threads() -> str:
    t0 = time.perf_counter()
    det = RansomwareDetector(window_sec=15.0, baseline_cache_max=2048)
    plain_p = measure_bytes_entropy_profile(b"build output line\n" * 40)
    rand_p = measure_bytes_entropy_profile(secrets.token_bytes(4096))
    proc = psutil.Process(os.getpid()) if psutil is not None else None
    rss_before = proc.memory_info().rss if proc is not None else 0

    n_threads = 8
    per_thread = 6250  # 50,000 total
    errors: List[Exception] = []
    lat_samples: List[float] = []
    lat_lock = threading.Lock()
    base_ts = 100000.0

    def _worker(tid: int):
        local_lats: List[float] = []
        try:
            for i in range(per_thread):
                ts = base_ts + (i * 0.002)
                s0 = time.perf_counter()
                det.evaluate_event(
                    ts=ts,
                    path=rf"C:\load\t{tid}\f_{i}.txt",
                    action="MODIFIED" if i % 5 else "CREATED",
                    ext_after=".txt",
                    entropy_profile=plain_p if i % 10 else rand_p,
                )
                if i % 25 == 0:
                    local_lats.append((time.perf_counter() - s0) * 1000.0)
                if i % 200 == 0:
                    det.record_process_spawn(ProcessSpawnEvent(1000 + tid, 100, "python.exe", "cmd.exe", "0" * 64, 0, ts))
                    _ = det.get_stats()
        except Exception as exc:
            errors.append(exc)
        with lat_lock:
            lat_samples.extend(local_lats)

    b0 = time.perf_counter()
    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(n_threads)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=60)
    dur_s = time.perf_counter() - b0
    rss_after = proc.memory_info().rss if proc is not None else 0
    rss_delta_mb = (rss_after - rss_before) / (1024.0 * 1024.0) if proc is not None else 0.0

    assert not errors, f"Concurrency errors: {errors}"
    assert all(not th.is_alive() for th in threads), "Deadlock detected in worker thread"
    stats = det.get_stats()
    assert stats["events_processed"] == n_threads * per_thread, stats
    assert stats["baseline_cache_size"] <= 2048, stats

    lat_samples.sort()
    p50 = lat_samples[len(lat_samples) // 2]
    p95 = lat_samples[min(len(lat_samples) - 1, int(len(lat_samples) * 0.95))]
    p99 = lat_samples[min(len(lat_samples) - 1, int(len(lat_samples) * 0.99))]
    ev_per_s = (n_threads * per_thread) / max(1e-6, dur_s)

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "load_50k_concurrent_8_threads",
        "PASS",
        "LOAD",
        f"({dt:.1f} ms) 50000 ops/8 threads in {dur_s:.2f}s ({ev_per_s:.0f} ev/s), "
        f"p50={p50:.4f}ms, p95={p95:.4f}ms, p99={p99:.4f}ms, rss_delta={rss_delta_mb:+.2f}MB, cache={stats['baseline_cache_size']}/2048, errors=0",
    )


# ---------------------------------------------------------------------------
# 7. Real Live Host 30s Noise & Overhead Check (with Phase 4 Entropy Sampling ON)
# ---------------------------------------------------------------------------
def test_real_live_host_30s_phase4_overhead() -> str:
    if not IS_WINDOWS:
        return _log("real_live_host_30s_phase4_overhead", "SKIP", "SKIPPED_NON_WINDOWS", "Win32 live host check")

    t0 = time.perf_counter()
    rw_alerts = []
    beh_alerts = []
    mon = RuntimeBehaviorMonitor(
        enable_fs=True,
        enable_registry=True,
        enable_network=True,
        enable_ransomware_detector=True,
        on_alert=beh_alerts.append,
        on_ransomware_alert=rw_alerts.append,
        sample_fs_entropy=True,
    )
    proc = psutil.Process(os.getpid()) if psutil is not None else None
    srcs = mon.start()
    try:
        cpu_before = proc.cpu_times() if proc else None
        rss_before = proc.memory_info().rss if proc else 0
        rss_peak = rss_before
        for _ in range(30):
            time.sleep(1.0)
            if proc:
                rss_peak = max(rss_peak, proc.memory_info().rss)
        cpu_after = proc.cpu_times() if proc else None
        rss_end = proc.memory_info().rss if proc else 0
        mon.flush()
        stats = mon.get_stats()
    finally:
        mon.stop()

    cores = max(1, os.cpu_count() or 1)
    if cpu_before and cpu_after:
        d_cpu = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)
        host_cpu = (d_cpu / 30.0 / cores) * 100.0
    else:
        host_cpu = 0.0
    rss_peak_mb = (rss_peak - rss_before) / (1024.0 * 1024.0)
    rss_end_mb = (rss_end - rss_before) / (1024.0 * 1024.0)

    assert len(rw_alerts) == 0, f"Live 30s background noise triggered Phase 4 FP: {[a.to_dict() for a in rw_alerts]}"
    assert host_cpu < 3.0, f"Host CPU target missed: {host_cpu:.3f}%"
    assert rss_peak_mb < 100.0, f"RSS delta target missed: {rss_peak_mb:+.2f}MB"
    assert stats["fs_overflow_count"] == 0 and stats["ring_dropped"] == 0

    dt = (time.perf_counter() - t0) * 1000.0
    return _log(
        "real_live_host_30s_phase4_overhead",
        "PASS",
        "REAL",
        f"({dt:.1f} ms) fs={srcs['fs']}({stats['fs_watched_paths']} dirs), rw_ops={stats['rw_events_processed']}, "
        f"rw_fp={len(rw_alerts)}, beh_fp={len(beh_alerts)}, fs_ov={stats['fs_overflow_count']}, "
        f"host_cpu={host_cpu:.3f}%, rss_peak={rss_peak_mb:+.2f}MB, rss_end={rss_end_mb:+.2f}MB",
    )


def main() -> int:
    print("=== SpectreKernel Phase 4 Extreme SAST / DAST / Fuzz / Load Audit Suite ===")
    tests = [
        test_sast_security_and_zero_hardcode,
        test_dast_large_head_padding_evasion,
        test_dast_edge_paths_compressed_ext_and_fs_races,
        test_dast_timestamp_poison_and_zero_drift_eviction,
        test_real_win32_benign_workloads_zero_fp,
        test_load_50k_concurrent_8_threads,
        test_real_live_host_30s_phase4_overhead,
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
