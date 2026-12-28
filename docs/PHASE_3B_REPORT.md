# SpectreKernel Phase 3B Report — Windows Runtime Filesystem, Registry, Network & Multi-Sensor Correlation

**Scope:** Phase 3B (Windows runtime behaviour monitoring extending Phase 3A process & HID-arrival telemetry with Filesystem, Registry persistence, Network connection metadata, and multi-sensor event correlation).  
**Role:** Strictly **observation-only (`WARN` / `OBSERVED_ONLY`, `pre_execution_prevented=False`, `prevention_stage="OBSERVATION_ONLY"`)**. Zero new process kills, file quarantines/deletions, registry edits, ransomware enforcement, or custom kernel drivers were introduced in Phase 3B.  
**Precondition Verified:** Built on `phase-3a-closed` (`2012444`); local Windows host background service `\SpectreKernelBadUSBShield` paused by user during live verification (`Status: Ready`).

---

## 1. Implemented Architecture & Components

### Files Added / Modified
| File | Role | Scope Note |
| :--- | :--- | :--- |
| [windows_agent/runtime_behavior.py](../windows_agent/runtime_behavior.py) | Native Windows FS, Registry, Network sensors + `RuntimeBehaviorCorrelator` + `RuntimeBehaviorMonitor` | Observation-only; `METADATA_ONLY` default |
| [windows_agent/runtime_telemetry.py](../windows_agent/runtime_telemetry.py) | Refactored reusable `BoundedRingBuffer` + added `on_process_spawn` & `on_device_arrival_event` forwarding hooks | Preserves all Phase 3A APIs & contracts |
| [windows_agent/spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py) | Wired `RuntimeBehaviorMonitor` into `main()` and added `_on_runtime_behavior_alert()` | Sends `OBSERVED_ONLY` JSONL (`extra={"behavior_alert": ...}`) and daemon `/api/v1/event` |
| [windows_agent/process_guard.py](../windows_agent/process_guard.py) | Updated `_SPECTRE_OWN_FILES` to include Phase 1/2/3A/3B agent & test filenames | Prevents self-termination when shield runs updated code |
| [tests/test_phase3b_behavior.py](../tests/test_phase3b_behavior.py) | 9-case tri-state verification suite (`[SYNTHETIC]`, `[REAL]`, `[REAL_HTTP+MOCKED]`) | `9 run: 9 pass / 0 skip / 0 fail` on final hardened code |
| [tests/test_phase3_sast_dast_load.py](../tests/test_phase3_sast_dast_load.py) | 8-case Phase 3A+3B SAST, DAST fuzzing/bypass, and `50k`/`40k` load stress suite | `8 run: 8 pass / 0 skip / 0 fail` on final hardened code |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml) | Added `test_phase3b_behavior.py` and `test_phase3_sast_dast_load.py` to CI matrix | Validated locally via `yaml.safe_load` & live post-push CI |
| [docs/PHASE_3B_REPORT.md](./PHASE_3B_REPORT.md) | This verification report | Contains only directly observed post-edit results |

### Sensor Design & Key Reliability Fixes
1. **Windows Filesystem Watcher (`WindowsFileSystemWatcher` via overlapped `ReadDirectoryChangesW`):**
   - Watches scoped user/staging/Startup directories (`Desktop`, `Documents`, `Downloads`, `OneDrive\Desktop`, `OneDrive\Documents`, `Startup`, `%TEMP%/%TMP%`) asynchronously with `CancelIoEx + GetOverlappedResult(..., True)` teardown safety so stacked kernel IRPs complete before stack cleanup.
   - Parses variable-length `FILE_NOTIFY_INFORMATION` records and pairs `RENAMED_OLD` + `RENAMED_NEW` into unified `RENAMED` metadata (`ext_before`, `ext_after`, `zone`, `path_sha256`).
   - Ignores Spectre's own runtime log files via strict canonical path checks against `_SPECTRE_LOGS_DIR` (`logs/`) and `_SPECTRE_USER_VAULT_DIR` (`~/.spectre`), and counts kernel `ERROR_NOTIFY_ENUM_DIR` overflows in `fs_overflow_count`.
2. **Windows Registry Persistence Watcher (`WindowsRegistryMonitor` via `RegNotifyChangeKeyValue` + `winreg`):**
   - Event-driven notifications across `HKCU`/`HKLM` `Run`, `RunOnce`, `Policies\Explorer\Run`, `User Shell Folders` (`Startup`/`Common Startup`), and `Environment` (`UserInitMprLogonScript`/`ComSpec`).
   - Computes strict `METADATA_ONLY` value metadata (`value_sha256`, `value_length`, generic category `value_hint`) — never retains raw registry strings or secrets.
3. **Network Connection Metadata Collector (`NetworkMetadataCollector` via `psutil.net_connections`):**
   - Non-blocking `1.0 s` outbound socket snapshots (`include_loopback=False` by default, ignoring PID `0`/`4`/self).
   - Enforces audit rule: a destination port alone (`e.g., 4444`) NEVER triggers a standalone alert or kill; network metadata correlates only alongside independent untrusted HID arrivals or temp/staging drops.
4. **Multi-Sensor Behavior Correlator (`RuntimeBehaviorCorrelator`):**
   - `FS_BULK_ACTIVITY_BURST` (`>= 15` distinct files touched within `10 s` sliding window) & `FS_BULK_RENAME_BURST` (`>= 8` distinct extension-changing renames within `10 s`). Single extension renames (`.locked`) emit **0** alerts.
   - `FS_STARTUP_DROP`: executable/script artifacts created or renamed into Windows Startup folder.
   - `BEHAVIOR_HID_SCRIPT_DROP`: untrusted keyboard arrival (`<= 30 s`) followed by staging script/binary write (closes Phase 3A shell-only blind spots when scripts are dropped directly).
   - `BEHAVIOR_SHELL_PERSISTENCE`: bidirectional correlation (including `-0.5 s` jitter tolerance so `150 ms` ETW `ProcessStart` flush arriving slightly after `ReadDirectoryChangesW`/`RegNotifyChangeKeyValue` still correlates once within deduplication bounds).
   - `BEHAVIOR_SHELL_STAGING_NET`: shell/interpreter/downloader (`curl`, `powershell`, `python`, etc.) outbound socket corroborated chronologically (`0.0 <= delta_f <= window_sec`) by untrusted HID arrival and/or recent staging drop.

---

## 2. Measured Verification Results (Post-Final Edit)

### Phase 3B Suite (`python -u tests\test_phase3b_behavior.py`) — **`9 run: 9 pass / 0 skip / 0 fail`**
- **`fs_notify_parser_and_zones [SYNTHETIC]` (`1.6 ms`):** Binary `FILE_NOTIFY_INFORMATION` `CREATED` + paired `RENAMED_OLD`->`RENAMED_NEW` parsing (`ext_before=.txt`, `ext_after=.locked`, `zone=DESKTOP`, SHA-256).
- **`bulk_fs_single_signal_and_burst [SYNTHETIC]` (`0.7 ms`):** Single `.locked` rename=`0` alerts; `14` writes=`0`; `15` distinct writes=`FS_BULK_ACTIVITY_BURST` (`OBSERVATION_ONLY`) + dedupe suppression; `8` extension renames=`FS_BULK_RENAME_BURST`; writes spaced `11 s` apart=`0` alerts.
- **`registry_privacy_and_multi_sensor_corr [SYNTHETIC]` (`0.3 ms`):** Secret string redacted (`value_sha256` + `value_length` only); standalone port `4444` (even with benign `.txt` write) = `0` alerts; pre-arrival temp drop = `0` `HID_SCRIPT_DROP`; `ALLOW_INTERNAL` keyboard + drop = `0`; `UNTRUSTED` HID + temp drop + `curl` net + shell + `Run` key correlated cleanly including retroactive `-0.05 s` ETW flush ordering.
- **`startup_drop_hak5_curl_closure_and_ring [SYNTHETIC]` (`0.6 ms`):** Correlated non-shell Hak5 `curl.exe` staging drop + HTTPS socket (`BEHAVIOR_HID_SCRIPT_DROP` + `BEHAVIOR_SHELL_STAGING_NET`), `Startup` `.bat` drop (`FS_STARTUP_DROP`), and ring overflow accounting (`capacity=16`, `pushed=50`, `dropped=34`).
- **`real_win32_filesystem_watcher [REAL]` (`573.0 ms`):** Real temporary directory watched via `ReadDirectoryChangesW` captured **`40`** native Win32 events (`['CREATED', 'DELETED', 'MODIFIED', 'RENAMED']`), triggered `FS_BULK_ACTIVITY_BURST` and `FS_BULK_RENAME_BURST`, `overflow=0`, clean overlapped stop teardown in **`0.3 ms`**.
- **`real_win32_registry_notify [REAL]` (`653.2 ms`):** Isolated disposable `HKCU\Software\SpectreKernel_Phase3B_Unit_<pid>` key notified via `RegNotifyChangeKeyValue` in **`501.6 ms`**, `1` metadata-only alert, secret value completely redacted, subkey removed cleanly afterward.
- **`real_network_metadata_collector [REAL]` (`13.2 ms`):** Captured and deduplicated real local socket connection via `psutil.net_connections(kind="inet")`.
- **`real_shield_daemon_phase3b_http [REAL_HTTP+MOCKED]` (`684.8 ms`):** End-to-end `_on_runtime_behavior_alert` -> JSONL + live `daemon/spectre_engine.py` HTTP (`401` unauthenticated, `200` authenticated), verified `enforcement_status="OBSERVED_ONLY"`, `NEUTRALIZED_THREAT_COUNT == 0`, `ENFORCEMENT_ATTEMPTED_COUNT == 0`, and `source == "RuntimeBehaviorMonitor"`.
- **`real_live_host_30s_noise_and_overhead [REAL]` (`31250.0 ms`):**
  - **Active Sources:** `proc=PSUTIL_PID_DIFF_POLLING`, `fs=WIN32_READ_DIRECTORY_CHANGES (6 dirs)`, `reg=WIN32_REG_NOTIFY_CHANGE (6 keys watched, 2 skipped — non-existent optional Policy / non-configured AutoRun key)`, `net=PSUTIL_NET_CONNECTIONS`.
  - **30 s Live Host Activity Seen:** `fs=5`, `reg=0`, `net=37` -> **`bg_alerts = 0`** (`0` false positives), `ring_dropped=0`, `fs_overflow_count=0`.
  - **Resource Overhead:** **`host_cpu = 0.564%`** (`< 3%` target MET), **`rss_peak = +2.41 MB`** (`< 100 MB` target MET), `rss_end = +2.41 MB`.

### Full Regression Verification (Post-Final Hardened Edit)
- `python tests\test_phase3_sast_dast_load.py`: **`8 run: 8 pass / 0 skip / 0 fail`** (`50k` concurrent load `9191 ev/s`, `drops=0`, `rss_delta=+6.67 MB`; `40k` combined 3A+3B `134,635 ev/s`, `0 FP`)
- `python tests\test_phase3b_behavior.py`: **`9 run: 9 pass / 0 skip / 0 fail`**
- `python tests\test_phase3_extreme.py --max --policy`: **`19 selected | 19 pass / 0 skip / 0 fail`** (`1,000,000` mixed events `587k ev/s`, `200,000` replay `0 FP / 0 FN`)
- `.github/workflows/ci.yml` YAML validation (`yaml.safe_load`) + `python -m compileall -q daemon tests windows_agent`: exit `0`
- `python tests\test_phase3_corpus_daemon.py` (`SPECTRE_CORPUS_ZIP` unset): `3 run: 2 pass / 1 skip / 0 fail`
- `python tests\test_phase3_corpus_daemon.py` (with local Hak5 archive): **`3 run: 3 pass / 0 skip / 0 fail`** (`356` live host processes `0 FP`; Hak5 `171/211 = 81.0%`)
- `python tests\test_step3_guards.py`: **`3 run: 3 pass / 0 skip / 0 fail`**
- `python tests\test_phase2_static_ast.py`: **`10 run: 10 pass / 0 skip / 0 fail`**
- `python tests\test_device_trust.py`: **`9 run: 9 pass / 0 skip / 0 fail`**
- `python tests\test_payload_corpus.py`: **`8 run: 7 pass / 1 skip / 0 fail`**
- `python tests\test_phase1_reliability.py`: **`9/9` passed**
- `python tests\test_phase3_correlation.py` (Non-Admin): **`13 run: 13 pass / 0 skip / 0 fail`** (`host_cpu=0.036%`, `rss_peak_delta=+0.08 MB`)

---

## 3. SAST / DAST / Concurrency / Performance Flaws Caught & Fixed (`test_phase3_sast_dast_load.py`)

A dedicated adversarial audit across Phase 3A + Phase 3B found and fixed **6 genuine security/concurrency/performance defects**:

1. **Closed LOLBin Self-Marker Spoofing Bypass in `WindowsProcessGuard` ([windows_agent/process_guard.py](../windows_agent/process_guard.py)):** `_is_self_component()` previously checked substring matches across the entire `cmdline`, letting `powershell -c "... test_phase3b_behavior.py"` bypass spawn checks. Replaced with interpreter-aware entrypoint checks: LOLBins (`powershell`, `cmd`, `wscript`, etc.) are NEVER exempted by substring (except strict `-File ...\harden_windows.ps1` without command operators), and Python exemptions prohibit inline `-c` code and require a clean positional script path matching `_SPECTRE_OWN_FILES`.
2. **Closed Self-Artifact Directory Spoof Blind Spot ([windows_agent/runtime_behavior.py](../windows_agent/runtime_behavior.py)):** `_is_self_artifact_path()` previously matched `\\logs\\security_events.jsonl` anywhere on disk (allowing `Desktop\logs\badusb_shield.log` drops to go ignored). Replaced with strict canonical directory verification against Spectre's actual `_SPECTRE_LOGS_DIR` and `~/.spectre` vault.
3. **Hardened `FILE_NOTIFY_INFORMATION` Binary & Path Containment (`parse_file_notify_information`):** Added loop upper bounds (`total // 12 + 1`), even UTF-16 alignment clamping, NUL-truncation handling, and `_sanitize_notify_child_path` (`commonpath` enforcement preventing drive/`..`/UNC escapes outside watched `root_dir`). Verified against **500** randomized binary & traversal fuzz payloads alongside **500** malformed ETW `ProcessStart` payloads (`v0..v255`, `sub_auth_count=255`).
4. **Closed IEEE-754 `NaN` Window & Dedupe Bypass ([windows_agent/runtime_telemetry.py](../windows_agent/runtime_telemetry.py)):** Python `nan < 0 or nan > 30` evaluated `False`, permitting `NaN` process timestamps to bypass time windows and deduplication. Added `math.isfinite()` validation and bounded interval comparisons in both `HidProcessCorrelator` and `RuntimeBehaviorCorrelator`.
5. **Fixed Windows PID-Reuse Cache Poisoning & IPv6 Mapped Loopback ([windows_agent/runtime_behavior.py](../windows_agent/runtime_behavior.py), [windows_agent/runtime_telemetry.py](../windows_agent/runtime_telemetry.py)):** Keyed PID metadata caches (`NetworkMetadataCollector._pid_name_cache` and `RuntimeTelemetryMonitor._pid_meta_cache`) on `(pid, create_time)` rather than bare `pid` so reused OS PIDs resolve freshly (`notepad.exe -> curl.exe/powershell.exe`), and switched `_is_loopback_ip` to stdlib `ipaddress` (catching `::ffff:127.x.x.x`).
6. **Fixed `RuntimeBehaviorMonitor` Consumer Flush Barrier & `O(1)` Bulk Burst Accounting:** Added synchronized `_drain_lock` + `flush()` barrier eliminating in-flight drain races under `50k` concurrent 8-thread bursts, replaced per-event `O(W)` set rebuilds in `_bulk_ops`/`_bulk_renames` with exact manually evicted `O(1)` ref-counted dicts (`_bulk_path_counts`, `_bulk_rename_counts`), added `HKCU\Software\Microsoft\Command Processor` (`AutoRun`), and made repeated `start()` calls idempotent (`15` rapid double-start/double-stop cycles leaked `0` threads).

---

## 4. Remaining Limitations & Next Phase Boundary

1. **Process Attribution for Native Filesystem/Registry Events:** `ReadDirectoryChangesW` and `RegNotifyChangeKeyValue` do not directly identify which OS `PID` performed a file write or registry edit (unprivileged Win32 APIs lack file-operation `PID` attribution without ETW kernel File/Registry providers); Phase 3B correlates them temporally with ETW/polling `ProcessSpawnEvent` and HID arrival windows.
2. **Scoped Directory & Key Coverage:** Watches high-value user, staging, and persistence locations (`6` dirs, `6` existing Run/Environment/User Shell Folders keys on test host); modifications outside watched roots (e.g., Windows Services/Scheduled Tasks XML outside Explorer Startup, or `HKCU\...\Policies\Explorer\Run` if non-existent at startup) are not monitored in Phase 3B.
3. **Heavy Host Build / Sync Burst Noise:** Extracting large archives or syncing many files inside `Desktop`/`Documents`/`Downloads`/`%TEMP%` (`>= 15` distinct files / `10 s`) triggers an observation `WARN` (`FS_BULK_ACTIVITY_BURST`) cleanly without stopping processes; false-positive gating via entropy change + process ownership + multi-signal temporal scoring belongs to **Phase 4 (Ransomware Behaviour Detection)**.
4. **Observation-Only Boundary & Hardware Gate:** Zero ransomware containment is enabled yet (`Phase 4`), and **physical BadUSB hardware validation** remains **NOT MEASURED** until physical hardware is supplied.
