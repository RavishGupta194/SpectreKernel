# SpectreKernel — Phase 1 Reliability & Security Engineering Report

**Status:** Phase 1 Corrections Complete (Pending Final Review & Background Agent Refresh)  
**Scope:** Reliability, False-Positive Resolution (`WScript.Shell.Run` & `AppActivate`), Evidence Separation, Synchronized `AllowOnceBroker`, Privacy Minimization & Metadata-Only Audit Defaults, Daemon Hardening, Composite USB Isolation, Reproducible Benchmarking, and Honest UI/Telemetry Reporting  
**Git Policy:** Local working tree only (`git commit` and `git push` intentionally skipped pending review)

---

## 1. Original Issues & Targeted Corrections Resolved

1. **VBScript `WScript.Shell.Run` False Positive & `AppActivate` Classification:**
   - Separated visible desktop launches (`CAP_WSH_PROCESS_EXEC`, `ALLOW`) and window focus changes (`CAP_WSH_WINDOW_ACTIVATE`, `CAP_PS_WINDOW_ACTIVATE`, `ALLOW`) from hidden execution (`CAP_WSH_HIDDEN_EXEC`, `, 0`), shell/LOLBin spawning (`CAP_WSH_SHELL_EXEC`), and synthetic keystrokes (`CAP_WSH_SYNTHETIC_INPUT` / `CAP_PS_SYNTHETIC_INPUT` / `RULE_SYNTHETIC_INPUT` matching `.SendKeys` only).
   - Cleared invalid CLI logistic regression score (`ml_score=None`) on saved-script verdicts and exposed `LEXICAL_REGEX_PARTIAL` coverage honestly.
2. **Evidence-Based Process Termination & Port-Only Non-Termination:**
   - Removed `_TRUSTED_IDE_PARENTS` blanket skips in `WindowsProcessGuard`; required rule/script/AST/trigger corroboration for `KILL` so uncorroborated `ML_CLI_*` emits `decision="WARN"` (`terminated=False`).
   - Verified monitored network ports (`C2_PORTS = {4444, 1337, 8888, 9001, 9090}`) **never** authorize termination alone across `WindowsProcessGuard.evaluate_spawn()`, `_sweep_active_c2_sockets()`, `daemon/spectre_engine.start_c2_trap_listener()`, and `start_userspace_threat_scanner()` (`WARN (OBSERVED_ONLY)` / `NETWORK_PORT_REVIEW`, zero `NEUTRALIZED_THREAT_COUNT` inflation).
   - Stopped daemon Windows `MessageBox` PowerShell child spawning (`send_native_desktop_alert()`), breaking the self-alert kill loop.
3. **Synchronized & Context-Scoped `AllowOnceBroker`:**
   - Extracted shared `AllowOnceBroker` into `windows_agent/allow_once.py`, used by `PreEnterCommandGuard`, `WindowsProcessGuard`, and `daemon/spectre_engine.py`.
   - Enforced Pre-ENTER gating (`120s` TTL) -> single-use `15s` spawn grace promotion, live file SHA-256 verification before and after ENTER, HWND/CWD/parent-PID context attribution, and critical-flag rejection on `_file_grace_tokens`.
   - Added authenticated `POST /api/v1/allow-once/arm` (`X-Spectre-Token`, bounded `<=15s` grace) + pure `evaluate_userspace_process_snapshot()` in `daemon/spectre_engine.py`, invoked asynchronously when `consume_pre_enter()` promotes a command to spawn grace.
4. **Privacy Retention Minimization & Metadata-Only Audit Defaults:**
   - Set `DEFAULT_AUDIT_INCLUDE_COMMAND = False` (`emit_security_audit_event()` defaults to `privacy_mode="METADATA_ONLY"`, `command_logged=False`, omitting raw/redacted command strings unless explicitly enabled on non-sensitive commands).
   - Suppressed keystroke buffering whenever active window titles match sensitive credential/password prompts (`_SENSITIVE_WINDOW_RE`), capped non-sensitive per-HWND recall history to `5` entries, and redacted 8 secret formats across buffers, history, JSONL, text logs, telemetry, and daemon records.
5. **Composite USB Coalescing & Multi-Device Isolation:**
   - Added `get_usb_composite_root()` without any bare `VID:PID` fallback so distinct physical dongles sharing identical `VID:PID` on separate hub ports (or missing parent chains) stay strictly isolated, while single physical composite dongles (`MI_00` + `MI_01`) quarantine fail-closed, raise one `KEYBOARD`-prioritized prompt, and clean up cleanly upon detach/replug.
6. **Daemon Hardening, Thread Safety & Non-Fabricated Metrics:**
   - Bound HTTP API and C2 trap listener to `127.0.0.1` (`SPECTRE_BIND_HOST`), enforced constant-time token auth (`secrets.compare_digest`, removed spoofable `Origin` bypass on `/api/v1/telemetry` & `/events`), synchronized shared state with `STATE_LOCK`, added strict HTTP `400` validation without echoing raw payloads, hardened `node_auth.token` with Windows `icacls`, removed hardcoded `latency_us: 14.8` / UI `< 15 µs` / `100% ARMED` / `Math.random()` keys.

---

## 2. Changed Files & Key Functions

- [allow_once.py](../windows_agent/allow_once.py): `AllowOnceBroker` (`grant`, `arm_process_grace`, `consume_pre_enter`, `consume_process`, `has_any_pre_enter`, `_context_matches`).
- [file_capability_guard.py](../windows_agent/file_capability_guard.py): `_VBS_WSH_RULES`, `_PS_CAPABILITY_RULES`, `_WSH_INFO_WINDOW_ACTIVATE_RE`, `_PS_INFO_WINDOW_ACTIVATE_RE`, `_analyze_script_text`, `resolve_path`, `inspect_command_files`.
- [command_guard.py](../windows_agent/command_guard.py): `_SYNTHETIC_INPUT_RE`, `_SENSITIVE_WINDOW_RE`, `get_foreground_process_ids`, `sanitize_command_for_log`, `CommandVerdict`, `ForegroundContextTracker`, `PreEnterCommandGuard` (`allow_once`, `evaluate_command`, `handle_key_down`, `_push_history`, `_schedule_prewarm`).
- [process_guard.py](../windows_agent/process_guard.py): `WindowsProcessGuard` (`evaluate_spawn`, `_sweep_active_c2_sockets`, `_handle_threat`).
- [device_trust.py](../windows_agent/device_trust.py): `get_usb_composite_root`, `HardwareTrustMonitor` (`get_composite_siblings`, `_cleanup_composite_if_gone_locked`, `_handle_untrusted_found`, `apply_user_decision`).
- [spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py): `DEFAULT_AUDIT_INCLUDE_COMMAND`, `emit_security_audit_event`, `enqueue_security_audit_event`, `send_allow_once_arm_to_daemon`, `_on_command_evaluated`, `_on_rogue_process_warn`, `_on_rogue_process_killed`, `_command_alert_worker`, `_show_command_guard_dialog`.
- [spectre_engine.py](../daemon/spectre_engine.py): `DAEMON_ALLOW_ONCE`, `handle_c2_trap_connection`, `evaluate_userspace_port_observation`, `evaluate_userspace_process_snapshot`, `start_userspace_threat_scanner`, `record_threat_event`, `EnterpriseAPIHandler` (`/api/v1/allow-once/arm`, `_is_authenticated`), `start_api_server`, `_harden_windows_token_acl`.
- [test_payload.py](../windows_agent/test_payload.py), [frontend/src/App.jsx](../frontend/src/App.jsx), [website/src/App.jsx](../website/src/App.jsx).
- [test_phase1_reliability.py](../tests/test_phase1_reliability.py): 9 reliability, socket-review, Allow-Once sync, composite lifecycle, privacy, and concurrency suites.
- [benchmark_phase1.py](../tests/benchmark_phase1.py): Reproducible isolated callback, evaluator, cold-script, CPU, RAM, and `tracemalloc` benchmark.

---

## 3. Verified Post-Edit Test & Benchmark Results

All checks below ran after the final Python edit (`git diff tests/` empty — zero modifications to existing test assertions):

| Check / Suite | Provenance Tag | Outcome | Observed Summary |
|---|---|---|---|
| `python -m compileall -q daemon tests windows_agent` | `[REAL]` | **PASS (`exit 0`)** | Zero syntax errors across all packages |
| `python tests/test_phase1_reliability.py` | `[REAL]` / `[SYNTHETIC_TELEMETRY]` / `[MOCKED_ENFORCEMENT]` | **PASS (`9/9`)** | VBS/PS1 `AppActivate` `ALLOW` vs `SendKeys` `BLOCK`; PS1 `LEXICAL_REGEX_PARTIAL` (`ml_score=None`); dev-tool port warnings (`6/6` `WARN`, `0` kills); runtime `_sweep_active_c2_sockets` + daemon port observation (`0` kills); `AllowOnceBroker` expiry/tamper/attribution/8-thread race (`1` winner); daemon `/api/v1/allow-once/arm` sync (`401`/`400`/`200`, wrong PPID/CWD/tamper killed, intended `pid` allowed once); composite USB port isolation + partial/full removal/reconnect lifecycle; metadata-only JSONL default + 8 individual single-secret tests + exception privacy; exact `5/5` concurrent event retention & per-item latency attribution (`37.5` vs `"Not Measured"`) |
| `python tests/test_device_trust.py` | `[REAL]` + `[SYNTHETIC_PNP]` | **PASS (`9/9`)** | Live Win32 Raw Input found 3 internal keyboards (`alerts=0`, `all_internal=True`), 8-thread concurrency (`thread_errors=0`), CLI help/list/status `rc=0`, simulated mouse lock & replug states |
| `python tests/test_step3_guards.py` | `[REAL]` | **PASS** | 16 AST/capability/`cd`/Allow-Once checks, 6 `WindowsProcessGuard` checks, `harden_windows.ps1 -Status` (`exit 0`) |
| `python tests/test_payload_corpus.py` | `[REAL]` | **PASS (`7/7`)** | `benign=199/199`, `aug=20/20`, `max_lat=1.03ms`, Hak5 sec `197/200 (98.5%)`, Windows `154/156 (98.7%)`, redteam `13/13`, `padded_5kb=6.46ms` (`< 15.0ms`) |
| `python tests/run_verification_suite.py` | `[REAL_OFFLINE]` + `[PLATFORM_LINUX_DEFERRED]` | **PASS (`6/6` offline)** | ABI `184B`, Shannon entropy (`Zero=0.0`, `Random=7.96`), Rule Compiler (`1,000` events in `18.92ms`), FIM rollback, `compare_digest`, 3-tier `SIGKILL`; live `:5001` Linux daemon offline |
| `python tests/test_fim_tamper.py` | `[REAL]` | **PASS (`9/9`)** | Multi-target vaulting, backdoor/truncation/atomic-rename rollback, symlink guard, corrupted-vault rejection, permission lockdown, tamper storm |
| `python tests/test_extreme_adversarial.py` | `[REAL_STANDALONE]` | **PASS (`5/5`)** | Distributed burst (`H=7.96`), stride (`H=7.35`), Port 443 dup2 rule match, 3-tier orphan `SIGKILL`, TOCTOU symlink restore |
| Frontend & Website Vite Builds | `[REAL]` | **PASS (`exit 0`)** | `frontend` (`1470` modules, `3.13s`), `website` (`1472` modules, `3.86s`, built after final `.jsx` edits) |

### Reproducible Benchmark Output (`python tests/benchmark_phase1.py`)

Isolates `low_level_keyboard_handler` with `CallNextHookEx`, `GetForegroundWindow`, and `GetKeyState` stubbed:

| Metric | `N` | Median (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---|---|---|---|---|
| Hook callback — char keystroke | `500` | `0.0057` | `0.0079` | `0.0154` | `1.9632` |
| Hook callback — benign CLI `ENTER` | `200` | `0.1000` | `0.2109` | `0.5038` | `1.6301` |
| Hook callback — warm cached script `ENTER` | `200` | `0.4292` | `0.8064` | `0.9828` | `1.0709` |
| Hook callback — cold uncached script `ENTER` | `50` | `1.8997` | `2.9322` | `3.2450` | `3.9256` |
| Standalone `evaluate_command` | `500` | `0.0609` | `0.1811` | `0.2513` | `0.9299` |
| Cold saved-script `inspect_file` (all 4 types) | `200` | `0.2681` | `0.7520` | `2.4176` | `5.3555` |
| Cold `.py` AST (`sample_check.py`) | `50` | `0.3492` | `0.8425` | `0.8796` | `5.3555` |
| Cold `.vbs` regex (`sample_vis.vbs`) | `50` | `0.2607` | `0.6177` | `0.7510` | `3.1120` |
| Cold `.ps1` regex (`sample_copy.ps1`) | `50` | `0.2486` | `0.4330` | `0.5908` | `2.4176` |
| Cold `.bat` regex (`sample_echo.bat`) | `50` | `0.1624` | `0.4668` | `0.7520` | `1.3057` |

- **Process CPU / RAM / Stability:** Idle CPU `0.0%` (`3.6–5.7%` observed under earlier system load during active polling), Stress Active CPU `38.9%` (`2,000` evals + manual `scan_once()` stress loop), Idle RSS `36.93 MB`, Sustained RSS Delta `+0.148 MB` (`37.00 -> 37.15 MB`), `tracemalloc` net diff `+46.33 KB`.

---

## 4. Remaining Limitations & Unverified Boundaries

1. **Background Service Running Stale Build (`PID 8388`):** Scheduled task `\SpectreKernelBadUSBShield` (`pythonw.exe`, started `2026-12-17 13:25:32`, intentionally untouched) continues running the earlier Turn 79 snapshot in RAM and does not reflect post-verification edits until restarted by user/approval.
2. **Live OS Keyboard Hook Dispatch (`UNVERIFIED`):** End-to-end Win32 physical HID interrupt-to-hook chain dispatch latency without OS stubs remains **UNVERIFIED** on live desktop.
3. **Live Physical USB Dongle Arrival/Removal Timing (`UNVERIFIED`):** Composite dongle checks used deterministic mocked `DeviceDescriptor` objects without modifying physical host USB devices.
4. **Cold Large Script Pre-ENTER I/O:** While warm script `ENTER` (`0.43 ms` median) and char/CLI paths stay well below `3 ms`, cold uncached script scans without prior space/quote pre-warm can spike above `3 ms` (`p99 = 3.2450 ms`, `max = 3.9256 ms`).
5. **Uncalibrated ML COM Bias (`Phase 5` Scope):** Regex rules (`CAP_PS_WINDOW_ACTIVATE`, `_SYNTHETIC_INPUT_RE`) allow `AppActivate`, and `WindowsProcessGuard` degrades uncorroborated `ML_CLI_*` safely to `WARN`, but the legacy Logistic Regression model (`badusb_command_model.json`) still scores inline `$sh = New-Object -ComObject WScript.Shell; $sh.AppActivate(...)` at `0.883` (`ML_CLI_THRESHOLD`) when `allow_ml_only=True`.
6. **Legacy Linux eBPF Port Rule (`Phase 6` Scope):** `daemon/spectre_engine.py:process_kernel_event()` (`SUSPICIOUS_REVERSE_SHELL_PORTS`) and `rules/threat_rules.json` (`RULE_001_C2_PORT_TRAP`) remain deferred to Phase 6; Linux eBPF latency is **UNVERIFIED** on Windows.
7. **Inline Secrets Without Known Markers:** Free-form passwords typed interactively inside non-titled terminal windows (without credential/password in window title) traverse volatile `_buffer` transiently until `VK_RETURN`/`VK_ESCAPE`/focus change clears `_buffer`.
