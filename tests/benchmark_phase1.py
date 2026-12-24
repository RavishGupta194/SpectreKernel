#!/usr/bin/env python3
"""
SpectreKernel Phase 1 Reproducible Performance Benchmark
=========================================================
Separately measures:
  1. WH_KEYBOARD_LL handler callback latency (`low_level_keyboard_handler`,
     stubbing OS CallNextHookEx/GetForegroundWindow/GetKeyState to isolate callback work).
  2. Standalone command evaluation latency (`PreEnterCommandGuard.evaluate_command`).
  3. Cold saved-script static analysis latency across `.py`, `.vbs`, `.ps1`, and `.bat`.
  4. Agent idle CPU%, active stress CPU%, process RSS MB, and sustained memory stability.

Uses harmless isolated temporary fixtures only. Live physical Win32 desktop interrupt
dispatch and Linux kernel eBPF ring-buffer latencies are out of scope (UNVERIFIED here).
"""

import ctypes
import json
import os
import sys
import tempfile
import time
import tracemalloc

import psutil

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WIN_AGENT_DIR = os.path.join(PROJECT_ROOT, "windows_agent")
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
if WIN_AGENT_DIR not in sys.path:
    sys.path.insert(0, WIN_AGENT_DIR)

from command_guard import AllowOnceBroker, PreEnterCommandGuard, VK_RETURN  # noqa: E402
from device_trust import HardwareTrustMonitor, TrustedDeviceStore  # noqa: E402
from file_capability_guard import SavedFileCapabilityGuard  # noqa: E402
from process_guard import WindowsProcessGuard  # noqa: E402
import spectre_badusb_shield as shield  # noqa: E402


def _pct(sorted_vals, p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((p / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def _stats(vals) -> dict:
    s = sorted(vals)
    return {
        "n": len(s),
        "median_ms": round(_pct(s, 50), 4),
        "p95_ms": round(_pct(s, 95), 4),
        "p99_ms": round(_pct(s, 99), 4),
        "max_ms": round(s[-1], 4) if s else 0.0,
    }


def run_benchmark() -> dict:
    if not sys.platform.startswith("win"):
        raise RuntimeError("benchmark_phase1.py targets Windows host agents only")

    with tempfile.TemporaryDirectory() as tmpdir:
        py_path = os.path.join(tmpdir, "sample_check.py")
        with open(py_path, "w", encoding="utf-8") as f:
            f.write("import json, os\nprint(json.dumps({'cwd': os.getcwd()}))\n")

        vbs_path = os.path.join(tmpdir, "sample_vis.vbs")
        with open(vbs_path, "w", encoding="utf-8") as f:
            f.write(
                'Set voice = CreateObject("SAPI.SpVoice")\n'
                'MsgBox "OK", 64, "Lab"\n'
                'Set shell = CreateObject("WScript.Shell")\n'
                'shell.Run "calc.exe"\n'
            )

        ps_path = os.path.join(tmpdir, "sample_copy.ps1")
        with open(ps_path, "w", encoding="utf-8") as f:
            f.write(
                '$folder = Join-Path $env:TEMP "bench_tmp"\n'
                'for ($i = 1; $i -le 10; $i++) { Write-Output $i }\n'
            )

        bat_path = os.path.join(tmpdir, "sample_echo.bat")
        with open(bat_path, "w", encoding="utf-8") as f:
            f.write("@echo off\necho hello\n")

        # 1. Standalone CLI command evaluation (N=500)
        cg = PreEnterCommandGuard(enable_file_guard=True)
        cmd_samples = [
            "git status",
            "python --version",
            r"dir C:\Users",
            "curl -s https://api.github.com/zen",
            "netstat -ano",
        ]
        cmd_lat = []
        for i in range(500):
            cmd = cmd_samples[i % len(cmd_samples)]
            t0 = time.perf_counter()
            cg.evaluate_command(cmd, check_files=False)
            cmd_lat.append((time.perf_counter() - t0) * 1000.0)

        # 2. Cold saved-script analysis (N=200, clearing cache per call)
        fg = SavedFileCapabilityGuard(command_evaluator=lambda ln: ("ALLOW", 0.0, []))
        script_lat_all = []
        script_by_ext = {".py": [], ".vbs": [], ".ps1": [], ".bat": []}
        paths = [(".py", py_path), (".vbs", vbs_path), (".ps1", ps_path), (".bat", bat_path)]
        for i in range(200):
            ext, p = paths[i % len(paths)]
            fg._cache.clear()
            t0 = time.perf_counter()
            fg.inspect_file(p)
            dt = (time.perf_counter() - t0) * 1000.0
            script_lat_all.append(dt)
            script_by_ext[ext].append(dt)

        # 3. Isolated low_level_keyboard_handler callback latency
        broker = AllowOnceBroker()
        hook_audit_path = os.path.join(tmpdir, "hook_events.jsonl")
        hook_eval_count = 0

        def _count_eval(v):
            nonlocal hook_eval_count
            hook_eval_count += 1
            shield.enqueue_security_audit_event(
                source="PreEnterCommandGuard",
                decision=v.decision,
                rule_hits=v.rule_hits,
                raw_command="",
                log_path=hook_audit_path,
                include_command=False,
            )

        hook_cg = PreEnterCommandGuard(
            enable_file_guard=True,
            allow_once_broker=broker,
            on_command_evaluated=_count_eval,
        )
        hwnd = 98765
        hook_cg.context_tracker._cache[hwnd] = (True, "wt.exe", time.monotonic() + 3600.0)
        hook_cg._cwd_hints[hwnd] = tmpdir
        hook_pg = WindowsProcessGuard(
            command_guard=PreEnterCommandGuard(enable_file_guard=True, allow_once_broker=broker),
            dry_run=True,
        )
        hook_tm = HardwareTrustMonitor(
            store=TrustedDeviceStore(os.path.join(tmpdir, "trust.json")),
            auto_pnp_disable=False,
        )

        import command_guard as cg_mod

        orig_cg, orig_pg, orig_tm = shield.command_guard, shield.process_guard, shield.trust_monitor
        orig_gui = shield.gui_prompts_enabled
        orig_call_next = shield.user32.CallNextHookEx
        orig_get_fw = cg_mod._u32.GetForegroundWindow
        orig_get_ks = cg_mod._u32.GetKeyState

        shield.command_guard = hook_cg
        shield.process_guard = hook_pg
        shield.trust_monitor = hook_tm
        shield.gui_prompts_enabled = False
        shield.user32.CallNextHookEx = lambda *a: 0
        cg_mod._u32.GetForegroundWindow = lambda: hwnd
        cg_mod._u32.GetKeyState = lambda vk: 0

        try:
            kb = shield.KBDLLHOOKSTRUCT()
            lp = ctypes.cast(ctypes.byref(kb), ctypes.c_void_p).value

            # 3a. Regular keystrokes (N=500)
            hook_char_lat = []
            for i in range(500):
                shield.suppress_until = 0.0
                shield.burst_count = 0
                shield.key_history.clear()
                shield.pressed_vks.clear()
                kb.vkCode = ord("A") + (i % 26)
                kb.scanCode = 0x1E
                t0 = time.perf_counter()
                shield.low_level_keyboard_handler(0, shield.WM_KEYDOWN, lp)
                hook_char_lat.append((time.perf_counter() - t0) * 1000.0)
                shield.pressed_vks.clear()

            # 3b. Benign CLI ENTER (N=200)
            hook_cli_enter_lat = []
            for _ in range(200):
                shield.suppress_until = 0.0
                shield.burst_count = 0
                shield.key_history.clear()
                shield.pressed_vks.clear()
                hook_cg._last_hwnd = hwnd
                hook_cg._buffer = list("git status")
                hook_cg._cursor = len(hook_cg._buffer)
                hook_cg._dts.clear()
                hook_cg._last_key_ts = 0.0
                kb.vkCode = VK_RETURN
                t0 = time.perf_counter()
                shield.low_level_keyboard_handler(0, shield.WM_KEYDOWN, lp)
                hook_cli_enter_lat.append((time.perf_counter() - t0) * 1000.0)
                shield.pressed_vks.clear()

            # 3c. Warm cached script ENTER (N=200) and Cold uncached script ENTER (N=50)
            hook_cg.evaluate_command(f'wscript "{vbs_path}"', cwd_candidates=[tmpdir], allow_blocking_peb=False)
            hook_script_warm_lat = []
            for _ in range(200):
                shield.suppress_until = 0.0
                shield.burst_count = 0
                shield.key_history.clear()
                shield.pressed_vks.clear()
                hook_cg._last_hwnd = hwnd
                hook_cg._buffer = list(f'wscript "{vbs_path}"')
                hook_cg._cursor = len(hook_cg._buffer)
                hook_cg._dts.clear()
                hook_cg._last_key_ts = 0.0
                kb.vkCode = VK_RETURN
                t0 = time.perf_counter()
                shield.low_level_keyboard_handler(0, shield.WM_KEYDOWN, lp)
                hook_script_warm_lat.append((time.perf_counter() - t0) * 1000.0)
                shield.pressed_vks.clear()

            hook_script_cold_lat = []
            for _ in range(50):
                shield.suppress_until = 0.0
                shield.burst_count = 0
                shield.key_history.clear()
                shield.pressed_vks.clear()
                hook_cg.file_guard._cache.clear()
                hook_cg._last_hwnd = hwnd
                hook_cg._buffer = list(f'wscript "{vbs_path}"')
                hook_cg._cursor = len(hook_cg._buffer)
                hook_cg._dts.clear()
                hook_cg._last_key_ts = 0.0
                kb.vkCode = VK_RETURN
                t0 = time.perf_counter()
                shield.low_level_keyboard_handler(0, shield.WM_KEYDOWN, lp)
                hook_script_cold_lat.append((time.perf_counter() - t0) * 1000.0)
                shield.pressed_vks.clear()

            assert hook_eval_count == 450, f"Expected 450 hook ENTER evals, got {hook_eval_count}"
        finally:
            shield.command_guard, shield.process_guard, shield.trust_monitor = orig_cg, orig_pg, orig_tm
            shield.gui_prompts_enabled = orig_gui
            shield.user32.CallNextHookEx = orig_call_next
            cg_mod._u32.GetForegroundWindow = orig_get_fw
            cg_mod._u32.GetKeyState = orig_get_ks

        time.sleep(0.2)

        # 4. Headless agent CPU, RAM, and sustained memory stability
        proc = psutil.Process(os.getpid())
        hook_pg.start()
        try:
            proc.cpu_percent(interval=None)
            time.sleep(3.0)
            idle_cpu = proc.cpu_percent(interval=None)
            idle_rss_mb = proc.memory_info().rss / (1024 * 1024)

            tracemalloc.start()
            snap_start = tracemalloc.take_snapshot()
            rss_before = proc.memory_info().rss / (1024 * 1024)
            proc.cpu_percent(interval=None)
            t_active_0 = time.perf_counter()
            for i in range(2000):
                hook_cg.evaluate_command(cmd_samples[i % len(cmd_samples)], check_files=False)
                if i % 10 == 0:
                    hook_pg.scan_once()
            while (time.perf_counter() - t_active_0) < 2.0:
                hook_pg.scan_once()
                time.sleep(0.05)
            active_cpu = proc.cpu_percent(interval=None)
            rss_after = proc.memory_info().rss / (1024 * 1024)
            snap_end = tracemalloc.take_snapshot()
            top_diff = sum(st.size_diff for st in snap_end.compare_to(snap_start, "lineno"))
            tracemalloc.stop()
        finally:
            hook_pg.stop()

        return {
            "hook_callback_char": _stats(hook_char_lat),
            "hook_callback_cli_enter": _stats(hook_cli_enter_lat),
            "hook_callback_script_warm_enter": _stats(hook_script_warm_lat),
            "hook_callback_script_cold_enter": _stats(hook_script_cold_lat),
            "cmd_eval_standalone": _stats(cmd_lat),
            "script_cold_all": _stats(script_lat_all),
            "script_cold_by_ext": {ext: _stats(arr) for ext, arr in script_by_ext.items()},
            "cpu_ram_stability": {
                "idle_cpu_pct": round(idle_cpu, 2),
                "active_cpu_pct": round(active_cpu, 2),
                "idle_rss_mb": round(idle_rss_mb, 2),
                "rss_before_sustained_mb": round(rss_before, 2),
                "rss_after_sustained_mb": round(rss_after, 2),
                "rss_delta_mb": round(rss_after - rss_before, 3),
                "tracemalloc_net_delta_kb": round(top_diff / 1024.0, 2),
            },
        }


def main() -> int:
    results = run_benchmark()
    print("=== PHASE 1 REPRODUCIBLE PERFORMANCE BENCHMARK RESULTS ===")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
