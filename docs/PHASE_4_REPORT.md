# SpectreKernel Phase 4 Report — Contextual Multi-Signal Ransomware Behaviour Detection

**Scope:** Phase 4 (Observation-first multi-signal ransomware behaviour detection combining file modification velocity, extension mutations, whole-file & block-level Shannon entropy deltas, directory spread, process context/attribution, and temporal corroboration).  
**Mode:** Strictly **observation-only (`WARN` / `OBSERVED_ONLY`, `pre_execution_prevented=False`, `prevention_stage="OBSERVATION_ONLY"`)**. Zero automatic process kills, zero file locks/quarantines, zero real ransomware execution, and zero user files touched.

---

## 1. Architecture & Files Added / Modified

| File | Role | Notes |
| :--- | :--- | :--- |
| [windows_agent/ransomware_detector.py](../windows_agent/ransomware_detector.py) | New Phase 4 engine (`EntropyProfile`, `measure_bytes_entropy_profile`, `measure_file_entropy_profile`, `classify_ransomware_tier`, `RansomwareDetector`) | Bounded sliding window (`15 s`), `O(1)` ref-counted maps, bounded LRU entropy baseline cache (`4096`), `METADATA_ONLY` path hashing |
| [windows_agent/runtime_behavior.py](../windows_agent/runtime_behavior.py) | Added optional `entropy_profile` on `FileSystemEvent`, bounded `64 KB` sampling in `WindowsFileSystemWatcher` (`CREATED`/`MODIFIED`/`RENAMED`), and `RansomwareDetector` forwarding in `RuntimeBehaviorMonitor` | Preserves all Phase 3B APIs & contracts |
| [windows_agent/spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py) | Wired `_on_ransomware_alert()` (`OBSERVED_ONLY` JSONL + daemon `/api/v1/event`) and startup banner line | Zero false increments to `NEUTRALIZED_THREAT_COUNT` |
| [windows_agent/process_guard.py](../windows_agent/process_guard.py) | Added `ransomware_detector.py` and `test_phase4_ransomware.py` to `_SPECTRE_OWN_FILES` | Prevents self-termination when shield runs updated code |
| [tests/test_phase4_ransomware.py](../tests/test_phase4_ransomware.py) | 6-case tri-state suite (`[SYNTHETIC]`, `[REAL]`, `[REAL_HTTP+MOCKED]`, `[LOAD]`) | `6 run: 6 pass / 0 skip / 0 fail` on Windows |
| [.github/workflows/ci.yml](../.github/workflows/ci.yml) | Added `python tests/test_phase4_ransomware.py` to platform-independent matrix | Verified on live post-push CI |

### Six Independent Signals & Anti-Single-Signal Gates
1. **`FILE_VELOCITY` (`0.20`):** Distinct non-noise files created/modified/renamed per `15 s` window (`>= 12` ramps to `1.0` at `30+`).
2. **`EXTENSION_MUTATION` (`0.20`):** Non-temp/non-browser extension-changing renames (`>= 3` ramps to `1.0` at `10+`; `.crdownload`/`.tmp` -> real extension ignored).
3. **`ENTROPY_ANOMALY` (`0.25`):** Whole-sample `ΔH >= 1.5` bits/byte **plus** `1 KB` block-level profiling (`chunk_max >= 7.2`, mixed low/high block evasion detection for **zero-padded headers** and **intermittent block-skip encryption**). Ignores naturally compressed container types (`.zip`, `.png`, `.jpg`, `.mp4`, `.docx`, `.xlsx`, `.pdf`, `.pyc`, etc.) on first-seen writes to prevent media/archive false positives.
4. **`DIRECTORY_SPREAD` (`0.15`):** Distinct affected parent directories (`1` dir = `0.0`, `2` = `0.40`, `3` = `0.70`, `4+` = `1.0`).
5. **`PROCESS_CONTEXT` (`0.15`):** Explicitly labels `pid_attribution` as `DIRECT` (only when caller/ETW supplies PID/image), `TEMPORAL_CORRELATION` (recent Phase 3A shell/LOLBin spawn `<= 30 s`), or `UNATTRIBUTED` (never fabricates ownership on `ReadDirectoryChangesW`).
6. **`TEMPORAL_CORRELATION` (`0.15`):** Identical small text/markup file written across `>= 2` directories (*only counted when corroborated by encryption, extension mutation, or shadow-copy tamper* — prevents benign template-copy FPs), high-entropy `CREATE + DELETE` pairing, untrusted `HID_ARRIVAL`, or shadow-copy tamper indicators.

**Hard Multi-Signal Gates (Gap-Free `[0.0, 1.0]` Partition):**
- `<= 1` active signal → ALWAYS **`BENIGN`** (score capped `<= 0.28`; single `.locked` rename, bulk low-entropy write, or high entropy alone never triggers ransomware).
- Benign bulk file copies (`FILE_VELOCITY + DIRECTORY_SPREAD [+ PROCESS_CONTEXT]` without entropy/mutation/corroboration) and single-directory low-entropy renames (`FILE_VELOCITY + EXTENSION_MUTATION` alone) → **`BENIGN`** (`<= 0.28`).
- `2` active signals → capped `<= 0.69` (never `RANSOMWARE_INDICATOR_HIGH`).
- `>= 3` active signals AND score `>= 0.75` → **`RANSOMWARE_INDICATOR_HIGH`** (`WARN` / `OBSERVED_ONLY`).

*Note: Heuristic scores are documented rule weights, NOT statistically calibrated probabilities.*

---

## 2. Measured Verification Results (`tests/test_phase4_ransomware.py` — Local Windows)

**Result:** **`6 run: 6 pass / 0 skip / 0 fail`**

| Test Case | Label | Measured Output |
| :--- | :---: | :--- |
| `entropy_profiles_and_evasion_vectors` | `SYNTHETIC` | `plain=3.9817`, `full=7.9892`, `padded=(whole=6.7743, max=7.8259, mixed=True)`, `intermittent=(whole=4.9645, max=7.8305, mixed=True)` |
| `single_signal_and_benign_bulk_zero_fp` | `SYNTHETIC` | `single_locked=0`, `lab_copy=0` (20 dummy `.txt`+`.locked`), `60_png_zip=0`, `25_browser_pyc=0`, `tamper_alone=0`, `high_ent_single=0` |
| `multi_signal_evasion_vectors_and_attribution` | `SYNTHETIC` | `full_random=(0.766, 6 signals)`, `header_padded=(0.804, 6 signals)`, `intermittent_skip=(0.804, 6 signals)`, `create_delete_temporal=(score=0.7675, attr=TEMPORAL_CORRELATION)` |
| `real_win32_fs_to_ransomware_detector_e2e` | `REAL` | Disposable temp vault (4 subdirs, header-padded random overwrite + `.simlock` rename + identical note): **`tier=RANSOMWARE_INDICATOR_HIGH`**, `score=0.761`, `signals=['FILE_VELOCITY', 'EXTENSION_MUTATION', 'ENTROPY_ANOMALY', 'DIRECTORY_SPREAD', 'TEMPORAL_CORRELATION']`, `attr=UNATTRIBUTED`, `fs_ov=0`, `rw_ops=128`, privacy verified (0 raw filenames/contents in alert) |
| `real_shield_daemon_phase4_http` | `REAL_HTTP+MOCKED` | `unauth=401`, `auth=200`, `enforcement_status="OBSERVED_ONLY"`, `NEUTRALIZED_THREAT_COUNT=0`, `ENFORCEMENT_ATTEMPTED_COUNT=0`, JSONL `source="RansomwareBehaviorDetector"`, `privacy_mode="METADATA_ONLY"` |
| `nan_bounded_cache_and_10k_throughput` | `LOAD` | `10,000` events in `0.20s` (**`49,155 ev/s`**), `p50=0.0205 ms`, `p95=0.0343 ms`, LRU cache capped `128/128`, `nan_dropped=2`, `fp=0` |

### Bugs Caught & Fixed During Phase 4 Testing
1. **LRU `KeyError` on renamed files:** When `_update_baseline_locked()` inherited a baseline from `prev_path_hash`, calling `move_to_end(path_hash)` threw `KeyError` because `path_hash` was not yet keyed. Fixed by storing the preserved earliest low-entropy baseline under `path_hash` too.
2. **Benign identical-template FP:** `multi_dir_identical_note` initially fired on 16 identical plaintext `.txt` setup files (`entropy=0, renames=0`). Fixed by requiring corroboration (`distinct_ent >= 1`, `distinct_mut >= 1`, shadow tamper, or create+delete pairing) before counting repeated identical text files.
3. **Single-dir low-entropy batch rename FP:** `30` low-entropy `.txt -> .locked` renames in `1` folder hit `0.30` (`SUSPICIOUS_LOW`). Fixed gate to keep pure `FILE_VELOCITY + EXTENSION_MUTATION` (no entropy jump, no multi-dir spread, no correlation, no process risk) capped at `<= 0.28` (`BENIGN`).

---

## 3. Extreme SAST / DAST / Fuzz / Concurrency / Load Audit (`tests/test_phase4_sast_dast_load.py`)

A dedicated adversarial audit uncovered and fixed **3 additional genuine defects**:

1. **`>64 KB` Head-Padding Evasion Blind Spot (`measure_file_entropy_profile`):** Previously read only the first `64 KB`, so an `80 KB` zero header + `48 KB` encrypted tail yielded `whole=0.0, max=0.0`. Fixed with bounded **multi-region sampling** (still capped at `64 KB` total I/O: head `50%`, middle `25%`, tail `25%`). Verified: `whole=2.799, max=7.8345, ratio=0.25, mixed=True`.
2. **Future-Skewed Timestamp Window Poisoning (`_is_valid_timestamp`):** A single bogus future timestamp (`ts=1e12`) previously stuck `self._ops[-1].ts` in the future and silently dropped all subsequent real events. Fixed by rejecting negative, non-finite, and absurdly future-skewed timestamps (`> time.time() + 300.0`) before entering `_ops` or `_dedupe_history`.
3. **Trailing Dot/Space & Null-Byte Normalization:** Stripped trailing dots/spaces on extensions (`.LOCKED.` / `.zip.`) and embedded `\x00` bytes in paths before classification/hashing.

*(Additional verified local results — **`7 run: 7 pass / 0 skip / 0 fail`**: `SAST` `0` violations / `0` hardcoded leaks / read-only `rb` opens; `1,000` randomized fuzz cases `0` crashes; `5,000`-op counter-drift torture drained back to `0` across all `8` ref-counted maps; `100` real Win32 benign disk ops `.zip`/`.png`/`.crdownload->.pdf`/`.pyc`/`.txt.locked` = `0` FP / `rw_ops=331` / `fs_ov=0`; `50,000` ops across `8` threads = `33,011 ev/s`, `p50=0.0291 ms`, `p95=0.0550 ms`, `p99=1.4932 ms`, `rss_delta=+4.84 MB`, `0` errors; **`30s` live host soak** with `6` watched dirs & `64 KB` entropy sampling = `rw_ops=11`, `rw_fp=0`, `beh_fp=0`, `fs_ov=0`, **`host_cpu=0.709%`**, **`rss_peak=+0.73 MB`**, **`rss_end=+0.07 MB`**.)*

---

## 4. NOT MEASURED & Remaining Limitations

1. **No Real-World Ransomware Samples Executed:** All validations use harmless random-byte overwrites, synthetic event sequences, and disposable temp files (mandatory safety rule).
2. **Direct File-Write PID Attribution on Windows:** `ReadDirectoryChangesW` does not expose which PID wrote a file; live Windows alerts honestly report `UNATTRIBUTED` or `TEMPORAL_CORRELATION` until/unless an elevated kernel ETW `Microsoft-Windows-Kernel-File` provider or driver is added in a future phase.
3. **Observation-Only Boundary:** Automated enforcement (suspending/killing a ransomware process or blocking writes) is **intentionally deferred** until longer live host observation confirms acceptable false-positive rates across real user workloads (e.g., archive tools encrypting password-protected backups or disk-encryption utilities).
4. **Already-High-Entropy Office/PDF Files & Slow-Burn Encryption:** First-seen `.docx`/`.xlsx`/`.pdf` overwrites stay suppressed on entropy alone when no prior baseline exists (though rename + velocity + spread + note signals still fire), and ultra-slow encryption spanning longer than `15 s` (`window_sec`) can evade short-window velocity scoring.
5. **Physical BadUSB Hardware & Phase 5 ML Overhaul:** Still pending (`NOT MEASURED` for physical BadUSB hardware; unbiased ML dataset/eval overhaul belongs to **Phase 5**).
6. **Live Host Local Suite Note:** During local verification, live `\SpectreKernelBadUSBShield` (`PID 18516`, pre-Phase 4 code) terminated `powershell.exe`-wrapped `test_phase3b_behavior.py` (exit `15`); Cloud CI runs all suites cleanly without interference.
