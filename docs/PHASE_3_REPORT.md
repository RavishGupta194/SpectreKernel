# SpectreKernel Phase 3A Report — Device-Arrival to Process-Creation Correlation (Detect & Alert Only)

**Scope:** Phase 3A (`device-arrival <-> shell/LOLBin process-creation correlation`), real Shield -> Daemon HTTP/JSONL telemetry wiring, live host background noise check, and Hak5 corpus arrival-to-spawn replay.  
**Role:** Strictly **detect and alert** (`OBSERVED_ONLY` / `OBSERVATION_ONLY`, `WARN`, `pre_execution_prevented=False`). Does **not** prevent or block execution. Observed live Admin ETW median delivery latency (`259.48 ms`) is acceptable for post-arrival detection and alerting, but too slow for prevention. Zero new process kills, input blocks, filesystem/registry/network telemetry, ransomware scoring, or custom drivers were added.  
**Precondition Verified:** Git tag `phase-2-closed` exists; scheduled task `\SpectreKernelBadUSBShield` was **not** stopped, restarted, or modified during development or testing. GitHub Actions CI is **not** claimed green here.  
**Hardware Gate Status:** **NOT MEASURED** (no physical BadUSB / programmable HID injection hardware supplied yet; scheduled when user provides hardware later). Do not describe Phase 3A correlation as validated on physical BadUSB hardware.

---

## 1. Implemented

### Files Added / Modified
| File | Role | Scope Note |
| :--- | :--- | :--- |
| [windows_agent/runtime_telemetry.py](../windows_agent/runtime_telemetry.py) | Phase 3A ETW/polling telemetry producer, `4096` ring buffer, and `HidProcessCorrelator` | Out-of-scope sensors (file/registry/network) omitted |
| [windows_agent/device_trust.py](../windows_agent/device_trust.py) | Minimal `on_device_arrival` callback hook in `HardwareTrustMonitor` (`_notify_device_arrival`) | Reuses existing `DeviceDescriptor` & trust state; zero new device logic |
| [windows_agent/spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py) | Minimal wiring of `RuntimeTelemetryMonitor` into `main()` and `_on_runtime_correlation_alert` | Emits observation-only `WARN` metadata (`OBSERVED_ONLY`, `extra={"correlation": ...}`) |
| [tests/test_phase3_correlation.py](../tests/test_phase3_correlation.py) | 13-case tri-state (`PASS`/`SKIP`/`FAIL`) suite (`[SYNTHETIC]`, `[MOCKED]`, `[REAL]` process spawns with **`mocked-arrival`** descriptors) | `13 run: 13 pass / 0 skip / 0 fail` on non-admin host post-final edit |
| [tests/test_phase3_corpus_daemon.py](../tests/test_phase3_corpus_daemon.py) | 3-case tri-state (`[REAL_HTTP+MOCKED_ARRIVAL]`, `[REAL_HOST_SNAPSHOT]`, `[REAL_CORPUS+SIMULATED_ARRIVAL]`) suite | `3/3 PASS` with `SPECTRE_CORPUS_ZIP`; `2 pass / 1 skip / 0 fail` when archive unset |
| [tests/test_phase3_extreme.py](../tests/test_phase3_extreme.py) | Offline synthetic, policy, microbenchmark, and probe suite (`[SYNTHETIC]`, `[POLICY]`, `[BENCH]`, `[REAL]` child spawn) | Author-environment stress suite (not independent validation; not for resume claims) |
| [docs/PHASE_3_REPORT.md](./PHASE_3_REPORT.md) | This report | Honest boundary between simulated/mocked arrival vs real process/corpus/HTTP checks and unmeasured physical hardware |

### Hardening & Defects Fixed During Development
1. **Closed LOLBin Self-Marker Evasion (`_is_spectre_process`):** Stopped filtering `SPECTRE_SELF_MARKERS` on arbitrary command lines so `TARGET_SHELL_IMAGES` containing Spectre filenames cannot bypass telemetry; only `pid in _ignored_pids` or Spectre Python entrypoints (`spectre_badusb_shield.py`, `spectre_engine.py`) under `python`/`pythonw`/`py` are excluded.
2. **Kernel ETW Session Loss Tracking, ABI Fixes & 150 ms Buffer Flush (`KernelProcessEtwConsumer`):**
   - Fixed `_EVENT_TRACE_LOGFILEW.CurrentEvent` (`_EVENT_TRACE` = `88` bytes -> `EventRecordCallback.offset == 424`) and decoded `Microsoft-Windows-Kernel-Process` `ProcessStart` (`v0..v4`) cleanly with bounds guards on corrupt/truncated SID payloads.
   - Added `EVENT_TRACE_CONTROL_QUERY` in `query_events_lost()` reporting kernel `EventsLost + RealTimeBuffersLost`.
   - Added a thread-safe `150 ms` periodic ETW flush (`SpectreETWFlushTicker`) after an Admin `live_e2e_correlation_and_surviving_10_burst` test caught a genuine `AssertionError` (`cmdline_length == 0` when a `450 ms` process exited before the `1 s` default `FlushTimer`), reducing Admin burst delivery latency from `1516.27 ms` / `1992.17 ms` down to **`259.48 ms` / `364.48 ms`**.
3. **Half-Open Deduplication Boundary (`[0, dedupe_sec)`):** Updated `_is_deduped_locked()` and `_dedupe_history` pruning from `<= dedupe_sec` to `< dedupe_sec` so `elapsed == dedupe_sec` (`6 s - 1 s == 5.0 s`) starts a fresh warning window.
4. **Race-Free Consumer Drain & Strict Benchmark Fail Gates:** `_consumer_loop` drains until empty after wakeup clear, `_dedupe_history` prunes stale keys past `256` entries, and [tests/test_phase3_correlation.py](../tests/test_phase3_correlation.py) enforces strict `FAIL` gates instead of unconditional `PASS`.
5. **Fixed Shield -> Daemon `OBSERVED_ONLY` Protocol Mismatch ([spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py)):** End-to-end integration testing revealed `_on_runtime_correlation_alert` was passing `enforcement_status="OBSERVATION_ONLY"` whereas `daemon/spectre_engine.py` specifically checks `status_up == "OBSERVED_ONLY"` for non-enforcement passive telemetry (`is_passive_obs=True`). Updated `_on_runtime_correlation_alert` to pass `enforcement_status="OBSERVED_ONLY"` (while retaining `prevention_stage="OBSERVATION_ONLY"` inside correlation metadata), ensuring zero false increments to `NEUTRALIZED_THREAT_COUNT` / `ENFORCEMENT_ATTEMPTED_COUNT`.
6. **Preserved Audit `source` Field in JSONL (`spectre_badusb_shield.py`):** Nested alert payload under `extra={"correlation": alert.to_dict()}` instead of flat top-level `extra=alert.to_dict()`, preventing `alert.source` from overwriting `record["source"] == "RuntimeTelemetryMonitor"` in `spectre_security.jsonl`.

---

## 2. Measured Results

### End-to-End Daemon Integration, Live Host Noise & Real Hak5 Corpus Replay (`tests/test_phase3_corpus_daemon.py` — Post-Final Edit)
- **With external Hak5 archive (`SPECTRE_CORPUS_ZIP` env var set):** `3 run: 3 pass / 0 skip / 0 fail`
- **Without archive env var (`SPECTRE_CORPUS_ZIP` unset):** `3 run: 2 pass / 1 skip / 0 fail` (`[SKIP_ARCHIVE]`, never misreported as `PASS`)
- **`shield_daemon_http_and_audit_pipeline [REAL_HTTP+MOCKED_ARRIVAL]`:** Started real local `daemon/spectre_engine.py` HTTP server and invoked `spectre_badusb_shield._on_runtime_correlation_alert`. Verified unauthenticated requests fail (`401`), authenticated alerts deliver (`200`), daemon records `"status": "OBSERVED_ONLY"` (`NEUTRALIZED_THREAT_COUNT == 0`, `ENFORCEMENT_ATTEMPTED_COUNT == 0`), and `spectre_security.jsonl` logs `METADATA_ONLY` with `source == "RuntimeTelemetryMonitor"` and zero raw command-line strings (`cmdline_sha256` + `cmdline_length` only).
- **`live_host_background_process_noise [REAL_HOST_SNAPSHOT]`:** Replayed **`354` real Windows host background processes** (capturing running OS processes alongside post-arrival non-targets and pre-arrival shells through `HidProcessCorrelator`) -> **`0 FP`**.
- **`hak5_corpus_arrival_spawn_replay [REAL_CORPUS+SIMULATED_ARRIVAL]`:** Parsed actual Hak5 DuckyScript corpus payloads (`load_hak5_zip_payloads`): **`276`** payloads yielded extracted terminal commands, **`211`** targeted Windows, and **`171/211 (81.0%)` triggered `HID_ARRIVAL_SHELL_SPAWN`** under simulated untrusted keyboard arrival (`missed_delay_gt_30s=0`, **`40/211 (19.0%)` missed**). Inspection confirms those `40` misses are real Phase 3A shell-filter boundaries: DuckyScripts opening direct URIs/browsers (`iexplore https://...`), standalone downloaders (`curl.exe`), GUI editors (`notepad.exe`), `explorer`, localized OS UI settings, or concatenated typo tokens without spaces (`powershellSet-MpPreference...`).

### Offline Synthetic Stress & Policy Suite (`tests/test_phase3_extreme.py` — Author Environment)
> **Methodological Caveat:** These runs execute on the author's own setup (`same environment`, non-independent test suite). **`BENCH` throughput/latency rows and `20/20` / `19/19` counts are descriptive author-setup checks and must NOT be cited as independent or resume headline metrics.**

- **Quick + Policy + Live Child Probe (`--policy --live` — Post-Final Edit):** `20 selected | 20 pass / 0 skip / 0 fail`
  - `trust_matrix [SYNTHETIC]`: `576` simulated combinations (`20` positives, `556` negatives) -> `0 FP / 0 FN`
  - `windows_capture [REAL process spawn only, no HID arrival]`: Non-admin `PSUTIL_PID_DIFF_POLLING`: `24/24` idle Python children launched & resolved, `0` duplicates, `0` ring drops (`p50=93.0892 ms`, `p95=138.2225 ms`, `p99=142.9488 ms`, `max=142.9488 ms`)
  - `POLICY` (`exact_dedupe`, `zero_window`, `late_attribution`, `callback_stats`): `4/4 PASS`
- **Max + Policy Stress (`--max --policy` — Baseline Reference on identical `runtime_telemetry.py` prior to 2-line `spectre_badusb_shield.py` edit):** `19 selected | 19 pass / 0 skip / 0 fail`
  - `mixed_replay [SYNTHETIC]`: `200,000` simulated events (`TP=31,309`, `TN=168,691`, `FP=0`, `FN=0`, `deduped=26,950`)
  - `concurrent_delivery [SYNTHETIC]`: `12` writers x `4` readers = `120,000` events (`0` drops/dupes) + overflow accounting exact
  - `atomic_dedupe [SYNTHETIC]`: `16` threads x `200` barrier rounds = `200` winners, `3,000` suppressed
  - `state_churn [SYNTHETIC]`: `30,000` simulated arrivals (`83.33 hrs`), peak `_dedupe_history = 256`
  - `memory_waves [SYNTHETIC]`: `100,000` measured events across `10` waves -> `rss_change_mib` flat at `0.1367 MiB`, `peak_extra_python_mib = 0.0229 MiB`
  - `mixed_cost [BENCH, synthetic in-memory]`: `1,000,000` events (5% alerts) -> `697,318 events/sec`, `p50=0.0011 ms`, `p99.9=0.0096 ms`
  - `alert_cost [BENCH, synthetic in-memory]`: `100,000` alerts (`100%`) -> `193,549 events/sec`, `p50=0.0049 ms`, `p99.9=0.0619 ms`
  - `repeat_cost [BENCH, synthetic in-memory]`: `100,000` events (`99,999` suppressed) -> `605,377 events/sec`, `p50=0.0015 ms`, `p99.9=0.0125 ms`

### Windows Host Process Telemetry & Mocked-Arrival Correlation (`tests/test_phase3_correlation.py`)
> **Label Note:** In `live_e2e_correlation_and_surviving_10_burst`, **`cmd.exe` process execution is REAL**, while hardware insertion is a **`mocked-arrival`** (`simulated HID descriptor` passed directly to `on_device_trust_event`).

| Metric | Non-Admin Polling *(Post-Final Edit)* | Live Admin ETW *(Baseline reference; `runtime_telemetry.py` unchanged)* |
| :--- | :--- | :--- |
| **Active Source** | `PSUTIL_PID_DIFF_POLLING` (`0.10 s`) | `ETW_KERNEL_PROCESS` (`StartTraceW`, 150 ms flush) |
| **`live_e2e_correlation_and_surviving_10_burst` (`[REAL proc + mocked-arrival]`)** | `PASS`: trusted mocked arrival=`0`, untrusted mocked arrival + real `cmd` (`PID=28412`) -> `1` redacted `WARN` (`delta=0.91 ms`), surviving `450 ms` `cmd.exe`=`10/10` | `PASS`: trusted mocked arrival=`0`, untrusted mocked arrival + real `cmd` (`PID=29024`) -> `1` redacted `WARN` (`delta=1.79 ms`), surviving `450 ms` `cmd.exe`=`10/10` |
| **200 `<20 ms` `cmd /c exit` Spawned (`[REAL]`)** | `200` | `200` |
| **PIDs Observed (`seen_pids`)** | `71 / 200` (`35.5%`) | **`200 / 200` (`100.0%`)** |
| **Image Resolved (`resolved_image`)** | `19 / 200` (`52` exited before `proc.name()`) | **`200 / 200` (`100.0%`)** |
| **Missed (`polling_missed` / `etw_missed`)** | `129` | **`0`** (`events_lost=0`) |
| **Ring Drops (`ring_dropped`)** | `0` | `0` |
| **Start -> Event Latency (`p50` / `p95`)** | `55.53 ms` / `86.69 ms` *(caught subset only)* | **`259.48 ms` / `364.48 ms`** *(150 ms flush; detect/alert only, not prevent)* |
| **60 s Idle Host CPU% (Target `<3%`)** | `0.08%` (`1core_cpu=1.432%`) — **MET** | `0.022%` (`1core_cpu=0.391%`) — **MET** |
| **60 s Idle RSS Peak Delta (Target `<100 MB`)** | `+0.09 MB` (end `+0.05 MB`) — **MET** | `+0.27 MB` (end `+0.21 MB`) — **MET** |

*Note on Non-Admin ETW Reason:* Depending on whether an elevated `SpectreKernelPhase3ProcessTrace` ETW session already exists from an earlier Admin run, non-admin `StartTraceW` fails cleanly with Win32 error `5` (`ERROR_ACCESS_DENIED`) or `183` (`ERROR_ALREADY_EXISTS`) and deterministically falls back to `PSUTIL_PID_DIFF_POLLING` (`ETW=NOT MEASURED`).

**Non-Admin Phase 3A Suite Total (Post-Final Edit):** `13 run: 13 pass / 0 skip / 0 fail`

### Post-Edit Regression Suites (Verified on Final Code)
- `python -m compileall -q daemon tests windows_agent`: exit `0`
- `python tests\test_phase3_correlation.py`: `13 run: 13 pass / 0 skip / 0 fail`
- `python tests\test_phase3_corpus_daemon.py`: `3 run: 3 pass / 0 skip / 0 fail` (with `SPECTRE_CORPUS_ZIP`) / `3 run: 2 pass / 1 skip / 0 fail` (unset)
- `python tests\test_phase3_extreme.py --policy --live`: `20 selected | 20 pass / 0 skip / 0 fail`
- `python tests\test_device_trust.py`: `9 run: 9 pass / 0 skip / 0 fail`
- `python tests\test_phase2_static_ast.py`: `10 run: 10 pass / 0 skip / 0 fail`
- `python tests\test_phase1_reliability.py`: `9/9 Phase 1 verification test suites passed.`
- `python tests\test_step3_guards.py`: `3 run: 3 pass / 0 skip / 0 fail`

---

## 3. NOT MEASURED (Explicit Gaps)

- **Physical BadUSB / Injection Hardware (`physical BadUSB hardware pe test nahi hua`):** **NOT MEASURED** (no Raspberry Pi Pico, Digispark, or external programmable BadUSB hardware available). All USB insertion triggers in Phase 3A correlation tests used `mocked-arrival` / simulated HID descriptors, and all synthetic keystroke bursts remain software-injected (`SendInput` flagged as injected by Windows, unlike physical USB hardware).
- **Physical Spare External USB / Bluetooth Keyboard Arrival <-> Shell Correlation:** **NOT MEASURED** yet (optional future check with physical external keyboard).
- **Admin `--require-etw` / 13-Case Run After Final `< dedupe_sec` 2-Line Change:** Pending user Admin confirmation run (`etw_events_lost` & `200/200` kernel capture path untouched by that 2-line change, but not yet re-executed elevated since it).
- **GitHub Actions CI Status:** **NOT MEASURED / NOT CLAIMED GREEN** (local Windows verification only).

### Honest Summary Wording (Resume / Viva Safe)
> *"Implemented observation-only (detect & alert) HID-arrival-to-process correlation via Windows ETW (`Microsoft-Windows-Kernel-Process`, 200/200 transient spawns captured in Admin reference run, p50=259.48 ms) with standard-user polling fallback (`0.08%` idle host CPU) and authenticated daemon `OBSERVED_ONLY` telemetry. Validated against `354` real Windows background processes (`0 FP`), `211` Windows-targeted Hak5 corpus payloads (`171/211 = 81.0%` detected; `40` non-shell/URI misses documented), and real OS process spawns; physical BadUSB hardware testing not yet performed."*

---

## 4. Known Evasions & Limitations

1. **Delayed Execution Beyond Window (`> N s`):** Delays longer than `window_sec` (default `30 s`) evade `HID_ARRIVAL_SHELL_SPAWN`.
2. **Short-Lived Processes Under Non-Admin Polling:** Without ETW elevation or `Performance Log Users`, `<20 ms` processes evade `100 ms` polling (`129/200` missed) or lose image identity before `proc.name()` (`52/71` caught PIDs lost image name).
3. **Detection vs. Prevention Latency:** ETW median notification latency (`259.48 ms`) is adequate for post-arrival alerting (`OBSERVED_ONLY` / `WARN`), too slow to prevent execution before a fast LOLBin starts.
4. **Command-Line Hash Loss on `<150 ms` Fast Processes under ETW:** `Microsoft-Windows-Kernel-Process` Event ID `1` lacks process command lines; processes exiting `<150 ms` before PEB inspection fall back to `cmdline_length = 0` (`sha256` of `""`).
5. **Spoofed / Cloned `VID:PID` Matching Allowlist:** Trusted/internal keyboards bypass correlation by design.
6. **Unlisted Interpreters, Non-Shell URIs & Benign Overlap:** Only the `10` core `TARGET_SHELL_IMAGES` are matched (`40/211` Hak5 payloads launched `curl.exe`, browsers/URIs, GUI apps, or concatenated tokens), and manual shell launches within `30 s` of plugging an untrusted keyboard remain ambiguous (`WARN` detect & alert only). Layer 1 device trust + Layer 2 Pre-ENTER + upcoming Phase 3B/4 behavioral sensors close this gap.
7. **Roadmap & Deferred Scope:** **Phase 3A is complete.** Per project plan, **Phase 3B (Windows Runtime Filesystem & Registry Telemetry — observation-only)** proceeds next (`Phase 3B -> Phase 4 -> Phase 5 -> Phase 6 -> Phase 7 -> Phase 8`), alongside physical BadUSB hardware validation once hardware is supplied.
