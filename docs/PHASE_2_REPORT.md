# SpectreKernel — Phase 2 Static Analysis, Capability Context, Counter & Privacy Report

**Status:** Phase 2 Implemented & Isolated-Verified (Phase 1 remained sealed/closed; Phase 3 not started; background scheduled task `\SpectreKernelBadUSBShield` untouched; no `git commit`/`push`).

---

## 1. Executive Summary & Architectural Changes

Phase 2 replaces fragile regex-only saved-script matching across Windows script engines with structured AST/lexical inspection, separates analysis completeness from risk severity, fixes overlapping risk-decision boundaries, verifies process-termination outcomes before incrementing containment counters, and hardens live keystroke buffering via streaming secret masking and bounded history retention.

### Modified & Created Files
- **New:** [ps_ast_worker.ps1](../windows_agent/ps_ast_worker.ps1) — Read-only persistent Windows PowerShell `.NET` AST parser worker (`Parser::ParseInput(...)` only).
- **Modified:** [file_capability_guard.py](../windows_agent/file_capability_guard.py) — Gap-free `classify_risk_decision()`, `finalize_assessment()`, `PowerShellAstWorker`, `is_verified_ps_ast_worker()`, `_evaluate_ps_ast_payload()`, `_analyze_ps_structural_fallback()`, `_analyze_wsh_lexical()`, `_analyze_batch_tokens()`, upgraded `analyze_python_ast()`, and live SHA-256 cache validation in `SavedFileCapabilityGuard.inspect_file()`.
- **Modified:** [command_guard.py](../windows_agent/command_guard.py) — `_mask_streaming_secret_tail()` live keystroke redaction, `_history_by_hwnd` cap (`<= 3`) and `120s` TTL (`_prune_expired_history`), `CommandVerdict` completeness/prevention metadata (`analysis_completeness`, `verified_safe`, `pre_execution_prevented`, `prevention_stage`), and non-blocking PS-worker delegation inside `evaluate_command(..., allow_blocking_peb=False)`.
- **Modified:** [process_guard.py](../windows_agent/process_guard.py) — `TerminationOutcome`, `terminate_process_tree_detailed()`, verified `terminated=True` enforcement gating, post-spawn metadata (`pre_execution_prevented=False`), and cryptographic `is_verified_ps_ast_worker()` check before LOLBin evaluation.
- **Modified:** [spectre_engine.py](../daemon/spectre_engine.py) — Separated enforcement counters (`ENFORCEMENT_ATTEMPTED_COUNT`, `ENFORCEMENT_PARTIAL_COUNT`, `ENFORCEMENT_FAILED_COUNT`, `ALREADY_EXITED_COUNT`, `SIMULATED_ACTION_COUNT`, `DUPLICATE_ENFORCEMENT_SKIPPED_COUNT`), `10s` cross-source enforcement dedup (`_RECENT_ENFORCEMENT_KEYS`), `terminate_process_tree_detailed()`, `NEUTRALIZED_THREAT_COUNT` gated strictly to verified non-duplicate `SUCCESS`, and `is_verified_ps_ast_worker()` integration.
- **Modified:** [spectre_badusb_shield.py](../windows_agent/spectre_badusb_shield.py) — Propagates `analysis_completeness`, `verified_safe`, `pre_execution_prevented`, `prevention_stage`, `enforcement_status`, and `dedup_key` into JSONL audit logs and daemon alerts.
- **Modified:** [test_payload.py](../windows_agent/test_payload.py) — Exposes `analysis_completeness`, `verified_safe`, and `pre_execution_prevented` in static simulation output.
- **New:** [test_phase2_static_ast.py](../tests/test_phase2_static_ast.py) & [phase2_static_fixtures.json](../tests/fixtures/phase2_static_fixtures.json) — Automated unit, AST/lexical, counter, privacy, and 24-fixture Phase 1 vs Phase 2 comparison suite.

---

## 2. Risk Scoring & Completeness Separation

### 2.1 Non-Overlapping Gap-Free Decision Boundaries (`classify_risk_decision`)
- `[0.00, 0.30) -> "ALLOW"`
- `[0.30, 0.70) -> "WARN"`
- `[0.70, 1.00] -> "BLOCK"`
- Values outside `[0.0, 1.0]` clamp safely; `NaN`/non-numeric inputs fail safely to `"WARN"`.
- Heuristic risk scores explicitly reflect deterministic rule/capability weights and are **never** treated as statistically calibrated probabilities.

### 2.2 Orthogonal Completeness Axis (`finalize_assessment`)
- `FileCapabilityAssessment.analysis_completeness` and `CommandVerdict.analysis_completeness` report `"COMPLETE" | "PARTIAL" | "DEFERRED" | "UNSUPPORTED"` independently of severity.
- **Rule:** Incomplete, deferred, or unsupported analysis (`!= "COMPLETE"`) **never** sets `verified_safe=True`. Low-risk incomplete scans (`SKIPPED_OVER_SIZE_LIMIT`, `PS_AST_PARTIAL_PARSE_ERRORS`, `PS_AST_DEFERRED_REGEX_FALLBACK`, `PYTHON_SYNTAX_ERROR`, `BAT_TOKEN_DYNAMIC_PARTIAL`) are promoted to `"WARN"`.
- `UNREADABLE` (`OSError` on missing/unaccessible path) retains `heuristic_risk=0.0` (so severity stays separate from access errors), sets `analysis_completeness="UNSUPPORTED"` and `verified_safe=False`, and scrubs tokens from the OS error message.

---

## 3. PowerShell .NET AST Worker Safety & Verification

### 3.1 Strict Read-Only Parser (`ps_ast_worker.ps1`)
- Launched exclusively via explicit `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File <abs_path>` (never `-Command -` and never dot-sourced or invoked).
- Reads newline-delimited JSON `{id, op, b64}` from `stdin`, decodes Base64 as inert UTF-8 text, and parses solely with `[System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)`.
- Pure literal folding (`Fold-PureAstValue`) evaluates only constant `StringConstantExpressionAst`, `ConstantExpressionAst`, `[char]` numeric casts, constant `+`, and constant `-f` format strings in the AST tree without invoking `.Invoke()`, `IEX`, `ScriptBlock::Create`, or `Add-Type`.
- Extracts `commands`, `member_calls`, `member_reads`, `type_refs`, `assignments` (including LHS `MemberExpressionAst` writes vs RHS reads), `loops` line ranges, `functions`, `string_literals`, `folded_strings`, `comment_count`, `parse_errors`, and node-cap `truncated` (`$MAX_NODES = 12000`).

### 3.2 Worker Trust Verification (`is_verified_ps_ast_worker`)
- Zero blanket PowerShell exemptions exist in `WindowsProcessGuard` or `daemon/spectre_engine.py`.
- Trust model: **release-pinned hash + canonical path + Spectre PPID check**:
  1. Exact 7-element argv layout ending in `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script>`.
  2. `<script>` has no shell metacharacters and resolves canonically (`realpath`/`normcase`) to SpectreKernel's [ps_ast_worker.ps1](../windows_agent/ps_ast_worker.ps1).
  3. CRLF->LF normalized SHA-256 of `ps_ast_worker.ps1` matches the hardcoded release literal `PS_AST_WORKER_PINNED_SHA256` in constant time (`hmac.compare_digest`), enforced before `PowerShellAstWorker.start()` / `_spawn_locked()` as well as inside `is_verified_ps_ast_worker()`.
  4. Parent `ppid` is an authorized SpectreKernel owner (`self._self_pid` in `WindowsProcessGuard`, or Python running `spectre_badusb_shield.py` / `spectre_engine.py`).
- **Security Boundary Caveat:** Pin verification resists tampering only if the installation directory is admin-write-only (planned as the optional Phase 8 installer). Under the current user-writable Desktop/OneDrive workspace layout, an attacker with user-level write access can edit both [ps_ast_worker.ps1](../windows_agent/ps_ast_worker.ps1) and the hardcoded pin literal in [file_capability_guard.py](../windows_agent/file_capability_guard.py).

### 3.3 Hook Latency Isolation (`DEFERRED` Fallback)
- On the real-time `WH_KEYBOARD_LL` hook path (`allow_blocking_peb=False`), if the persistent worker is already warm, `.ps1` files receive synchronous `.NET` AST analysis; if still cold, `start_async()` begins background initialization while `_analyze_ps_structural_fallback()` runs in Python (comment-aware, backtick-normalizing) with `analysis_completeness="DEFERRED"`, `analysis_coverage="PS_AST_DEFERRED_REGEX_FALLBACK"`, and `verified_safe=False`.

---

## 4. Python AST, WSH Lexical, Batch Tokens & Cache Integrity

1. **Python AST (`analyze_python_ast`):**
   - `SyntaxError` now returns `"WARN"` (`PYTHON_SYNTAX_ERROR`, `COMPLETENESS_PARTIAL`, `verified_safe=False`).
   - Constant string folding (`_eval_py_const_str`) handles `+`, f-strings, `"".join(...)`, `chr(...)`, and `[::-1]` reversal, feeding dynamic `getattr(...)`, `__import__(...)`, `exec`/`eval`, and `subprocess.*`/`os.system`/`os.startfile`/`webbrowser.open`.
   - Fixed prior `re.compile` collision (`resolved in ("exec", "eval", "compile", "builtins.*")` replaces bare short-name match).
   - Inter-function/loop call graph (`_scope_reaches` tracking direct calls, `self.method()` calls, and `executor.submit`/`Thread(target=...)` callbacks) separates unlinked benign helpers (`ALLOW`) from loop/executor-coupled ransomware or wipers (`BLOCK`).
2. **WSH Lexical (`_analyze_wsh_lexical` for `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.hta`):**
   - Unwraps `<script>` and inline event handlers, strips VBS/JS comments outside quotes, joins `_` line continuations, and folds `Chr(n)` + literal `&`/`+` chains (`WSH_LEXICAL_FULL`, `COMPLETE`).
   - Microsoft Script Encoder (`#@~^`) blocks under `CAP_VBS_OBFUSCATED_EVAL` with `analysis_completeness="UNSUPPORTED"` (`WSH_ENCODED_UNSUPPORTED`).
3. **Batch Tokens (`_analyze_batch_tokens` for `.bat`, `.cmd`):**
   - Strips `REM`/`::` comments and `^` escape carets outside quotes, resolves static `set VAR=VAL` assignments, and marks substring slicing or unresolved dynamic command variables as `COMPLETENESS_PARTIAL` (`BAT_TOKEN_DYNAMIC_PARTIAL` -> `WARN`, never `verified_safe=True`).
4. **Live SHA-256 Cache Validation (`SavedFileCapabilityGuard.inspect_file`):**
   - Cache lookups compute live `hashlib.sha256` bytes and compare digest + `(file_hash, analysis_completeness == COMPLETE, mode)`, defeating same-`mtime_ns` and same-size file tampering and preventing cold-hook `DEFERRED` entries from shadowing full AST scans.

---

## 5. Threat Counter Correctness & Privacy Hardening

### 5.1 Threat Counter Correctness & Prevention Semantics
- `TerminationOutcome` verifies live PID/tree termination before returning `status="SUCCESS"`. `WindowsProcessGuard._handle_threat()` sets `terminated=True` **only** when `outcome.status == "SUCCESS" and outcome.primary_terminated`.
- `daemon/spectre_engine.py` tracks independent counters: `ENFORCEMENT_ATTEMPTED_COUNT` (`SUCCESS`/`PARTIAL`/`FAILED`), `NEUTRALIZED_THREAT_COUNT` (only non-duplicate `SUCCESS`), `ENFORCEMENT_PARTIAL_COUNT`, `ENFORCEMENT_FAILED_COUNT`, `ALREADY_EXITED_COUNT`, `SIMULATED_ACTION_COUNT`, and `DUPLICATE_ENFORCEMENT_SKIPPED_COUNT` (`10s` `proc_kill:<pid>` dedup window).
- `pre_execution_prevented=True` (`PRE_EXECUTION_ENTER_SWALLOWED`) is set strictly when `PreEnterCommandGuard.handle_key_down()` blocks ENTER/paste pre-execution; post-spawn containment always records `pre_execution_prevented=False` (`POST_SPAWN_PROCESS_TERMINATION`).

### 5.2 Privacy Hardening & Honest Limitations
- `_mask_streaming_secret_tail()` masks values after sensitive flags/assignments (`--password`, `password=`, `Authorization: Bearer/Basic`, `ConvertTo-SecureString`, `sshpass -p`, `net user`, and `sk-`/`ghp_`/`AIza` prefixes) directly inside `self._buffer` mid-typing before `VK_RETURN` while maintaining 1:1 cursor offsets.
- Non-sensitive per-HWND terminal history (`_history_by_hwnd`) is capped at `<= 3` entries with an automatic `120s` TTL (`_history_ts_by_hwnd`).
- Audit JSONL logging remains `METADATA_ONLY` (`raw_command=""`, `include_command=False`) by default.
- **Remaining Privacy Limitation:** Ad-hoc or unknown secret formats lacking recognized CLI flags, prefixes, headers, or password-window titles remain briefly in the transient RAM keystroke buffer (`self._buffer`) until `VK_RETURN`, `ESC`, `Ctrl+C`, window switch, or `180s` idle wipe.

---

## 6. Post-Final-Edit Test & Benchmark Evidence

All checks below ran after the final edit (`ps_ast_worker.ps1`, `file_capability_guard.py`, `command_guard.py`, `process_guard.py`, `spectre_engine.py`, `spectre_badusb_shield.py`, `test_payload.py`). The existing background scheduled task `\SpectreKernelBadUSBShield` (`PID 10864`, started `24-12-2026 02:27:23 PM`) was left untouched.

### 6.1 Regression & Verification Suite Summary

| Suite | Result | Scope & Notes |
| --- | --- | --- |
| `python -m compileall -q daemon tests windows_agent` | **PASS** (exit `0`) | Syntax/bytecode across all 3 directories |
| [test_phase2_static_ast.py](../tests/test_phase2_static_ast.py) | **8/8 PASS** (exit `0`) | Boundaries, PS worker zero-side-effects + crypto trust, PS context/AST, Python folding/scope, WSH/Batch + SHA cache, mocked counters/dedup, streaming masking/TTL, 24-fixture benchmark |
| [test_step3_guards.py](../tests/test_step3_guards.py) | **PASS** (exit `0`) | 16 AST/script checks (incl. `corpus_trainer.py` ALLOW & `test_ransomware.py` BLOCK), 6 `WindowsProcessGuard` checks, OS hardening `-Status` |
| [test_device_trust.py](../tests/test_device_trust.py) | **9/9 PASS** (exit `0`) | Hardware USB/BLE parsing, allowlist, composite locking, task XML checks (mocked descriptors) |
| [test_payload_corpus.py](../tests/test_payload_corpus.py) | **7/7 PASS** (exit `0`) | Benign `199/199` (0 FP, max `0.62ms`), Hak5 `197/200` (`98.5%`), Win `154/156` (`98.7%`), RedTeam `13/13`, 5KB pad `5.92ms` |
| [run_verification_suite.py](../tests/run_verification_suite.py) | **6/6 PASS** (exit `0`) | Offline deterministic unit assertions (daemon offline) |
| [test_fim_tamper.py](../tests/test_fim_tamper.py) | **9/9 PASS** (exit `0`) | Standalone FIM rollback & tamper concurrency assertions (daemon offline) |
| [test_extreme_adversarial.py](../tests/test_extreme_adversarial.py) | **5/5 PASS** (exit `0`) | Simulated adversarial vectors in standalone mode |
| [test_phase1_reliability.py](../tests/test_phase1_reliability.py) | **7/9 PASS** (exit `1`) | **Unmodified sealed Phase 1 test.** All 7 reliability/security/privacy/concurrency tests passed; Tests 1 & 2 failed *only* on lines 119/122/200 asserting Phase 1's superseded literal `"LEXICAL_REGEX_PARTIAL"` string (`obs`: `.vbs` now reports `"WSH_LEXICAL_FULL"` and `.ps1` now reports `"PS_AST_FULL"` with identical functional `ALLOW` & `ml_score=None`). |

### 6.2 Measured Phase 1 Regex Baseline vs Phase 2 AST/Lexical Comparison (24 Fixtures)

Evaluated on 12 harmless edge-case fixtures + 12 obfuscated/correlated threat-structure fixtures from [phase2_static_fixtures.json](../tests/fixtures/phase2_static_fixtures.json):

| Engine | Accuracy | False Positives | False Negatives | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| Phase 1 Regex Baseline | `66.7%` | `3` (`ben_py_unlinked_funcs.py`, `ben_vbs_comment_hidden.vbs`, `ben_bat_rem_certutil.bat`) | `5` (`mal_ps_concat_cradle.ps1`, `mal_ps_backtick_iex.ps1`, `mal_py_getattr_inject.py`, `mal_vbs_chr_hidden.vbs`, `mal_bat_caret_var.bat`) | `0.700` | `0.583` | `0.636` |
| **Phase 2 AST/Lexical** | **`100.0%`** | **`0`** | **`0`** | **`1.000`** | **`1.000`** | **`1.000`** |

*(Scope note: This 24-fixture set specifically targets Phase 2 parser edge cases cleanly without live malware; it is not an evaluation of arbitrary malware families or Phase 5 ML retraining.)*

### 6.3 Isolated Performance Benchmark (`tests/benchmark_phase1.py`, `BENCH=0`)

| Metric | Sample `n` | Median | p95 | p99 | Max |
| --- | --- | --- | --- | --- | --- |
| Hook callback (char keystroke) | `500` | `0.0421 ms` | `0.0688 ms` | `0.0860 ms` | `1.8416 ms` |
| Hook callback (CLI Enter) | `200` | `0.0969 ms` | `0.1230 ms` | `0.2592 ms` | `1.3962 ms` |
| Hook callback (warm script Enter) | `200` | `0.4249 ms` | `0.6675 ms` | `0.6987 ms` | `0.7492 ms` |
| Hook callback (cold script Enter) | `50` | `1.1933 ms` | `1.6461 ms` | `1.6948 ms` | `2.1141 ms` |
| Standalone CLI `evaluate_command` | `500` | `0.0401 ms` | `0.1100 ms` | `0.1670 ms` | `0.3171 ms` |
| Cold script inspect `.py` | `50` | `0.4027 ms` | `0.6380 ms` | `0.7408 ms` | `1.6730 ms` |
| Cold script inspect `.vbs` | `50` | `0.3028 ms` | `0.4618 ms` | `0.5770 ms` | `1.2102 ms` |
| Cold script inspect `.ps1` (incl. 1st worker boot) | `50` | `5.5839 ms` | `9.5870 ms` | `22.1663 ms` | `456.0539 ms` |
| Cold script inspect `.bat` | `50` | `0.3385 ms` | `0.4945 ms` | `0.5241 ms` | `2.2253 ms` |
| Cold script inspect combined | `200` | `0.3887 ms` | `6.5175 ms` | `18.6924 ms` | `456.0539 ms` |

- **Process footprint:** Idle CPU `0.0%`, active benchmark CPU `24.8%`, idle RSS `37.59 MB`, post-sustained RSS `37.79 MB` (`+0.137 MB` delta, `tracemalloc` net `+46.58 KB`).

---

## 7. Remaining Phase 2 Limitations (Honest Scope)

1. **Multi-hop / Arbitrary Dynamic PS Dataflow:** `ps_ast_worker.ps1` folds constant `+`, `-f`, `[char]` expressions and tracks simple single-hop `$var = ...` assignments; complex runtime loops constructing strings dynamically at runtime still fall outside pure static constant propagation (though `iex $var` flags obfuscated stunt rules when execution sinks appear).
2. **WSH / Batch Depth:** `_analyze_wsh_lexical` and `_analyze_batch_tokens` perform real comment stripping, encoding checks, and static `set`/concatenation expansion rather than full runtime COM emulation; dynamically generated Batch `%var%` sinks are marked `PARTIAL` -> `WARN`.
3. **Cold First-Boot `.ps1` Latency on Hook:** The very first synchronous `.ps1` PowerShell AST worker spawn takes ~456 ms, so cold `WH_KEYBOARD_LL` calls asynchronously boot the worker and return `DEFERRED` (`WARN`) within ~1–2 ms until warm (`~5.6 ms` median thereafter).
4. **Live Daemon / ETW / Physical BadUSB Hardware:** Daemon HTTP/telemetry endpoint paths (`test_phase1_reliability.py`) ran on local Ephemeral `127.0.0.1` test servers with mocked termination helpers; live Windows runtime filesystem/ETW behavioral correlation belongs to Phases 3 & 4 (not started).
5. **Running Legacy Background Agent:** Scheduled task `\SpectreKernelBadUSBShield` was left untouched (`Status: Ready` / stopped during cleanup testing per user request).

---

## 8. Phase 2 Cleanup Addendum

Following independent review, four cleanup fixes were applied without altering detection logic, thresholds, or the shipped [command_model.json](../windows_agent/command_model.json) (`SHA-256: a45717262350a79d2da7360b5039927d5651df3f0841a5ffebc41895a524a0f7`):

1. **Release-Pinned PS AST Worker Hash & Line-Ending Consistency ([.gitattributes](../.gitattributes), [file_capability_guard.py](../windows_agent/file_capability_guard.py)):**
   - Replaced import-time self-hashing with hardcoded hex literal `PS_AST_WORKER_PINNED_SHA256 = "4170073a0eadc7028780fb1d4bdf571f5cdfde7c54cb42e19a8d7dd05a21b24d"` computed over CRLF->LF normalized bytes, locked in `.gitattributes` via `windows_agent/ps_ast_worker.ps1 text eol=lf`.
   - Enforced before `PowerShellAstWorker.start()` / `_spawn_locked()` and inside `is_verified_ps_ast_worker()`; mismatch refuses worker launch, emits a single warning, grants no exemption, and falls back to `DEFERRED` / `WARN` (`verified_safe=False`).
   - Trust posture: **release-pinned hash + canonical path + Spectre PPID check** — resists worker tampering only if the installation directory is admin-write-only (planned Phase 8 optional installer). Under a user-writable Desktop/OneDrive layout, a user-level attacker can modify both the worker script and the pin constant.

2. **Payload-Grouped 80/20 Split & Honest Corpus Metrics ([corpus_trainer.py](../windows_agent/corpus_trainer.py), [CORPUS.md](CORPUS.md)):**
   - Added deterministic group IDs (`payload:<name>`, `aug:<idx>`, `benign:<sha256_prefix>`), `split_samples_by_group(seed=42)`, non-overwrite protection on existing model files unless `--force` is given, excluded empty-command payload tracking (`stats`), and `metadata["heldout"]` output on trained model files.
   - Running `corpus_trainer.py --corpus-zip <archive> --out %TEMP%\phase2_eval_command_model.json` measured:
     - **Archive Script Filtering:** `276` scripts loaded, **`37` excluded for having no terminal commands** (`1,102` extracted samples; `356` train groups / `90` held-out groups, `seed=42`).
     - **HELD-OUT (payload-grouped, `seed=42`):** `n_pos=143`, `n_neg=43`, `Precision=97.4%`, `Recall=78.3%`, `FPR=7.0%`, `CM={'tp': 112, 'fp': 3, 'tn': 40, 'fn': 31}`.
     - **IN-SAMPLE replay (shipped model evaluation criteria `"caught" = at least one command blocked`):** Benign `199/199` allowed (`FP=0`); Hak5 Security Corpus `197/200` scripts (`98.5%`); Windows Security `154/156` scripts (`98.7%`).
   - Section 6.2's 24-fixture table is strictly an **AST/Lexical regression suite (author-written, not an external benchmark)**.

3. **Archive Reproducibility & Workspace Link Hygiene ([test_payload_corpus.py](../tests/test_payload_corpus.py), [CORPUS.md](CORPUS.md)):**
   - Deleted hardcoded user-scratch `DEFAULT_CORPUS_ZIP` path; reads `SPECTRE_CORPUS_ZIP` env var and explicitly logs `[SKIP_ARCHIVE]` as `SKIP` (never `PASS`) when absent, labeling built-in `199`/`20` checks `[built-in only]`.
   - Replaced absolute `file:///C:/Users/...` document links across Phase 1 & Phase 2 reports with repo-relative markdown links; preserved false-alarm paths (`install.bat`, `LICENSE`, GitHub URLs, detection test fixtures, and runtime `logs/`). Documented archive SHA-256 and embedded zip commit hash in [CORPUS.md](CORPUS.md) (`source URL unconfirmed` until user confirms origin mirror).

4. **Tri-State Test Hygiene & CI Matrix ([test_phase2_static_ast.py](../tests/test_phase2_static_ast.py), [test_phase1_reliability.py](../tests/test_phase1_reliability.py), [test_step3_guards.py](../tests/test_step3_guards.py), [test_device_trust.py](../tests/test_device_trust.py), [ci.yml](../.github/workflows/ci.yml)):**
   - Converted non-Windows skips to explicit `PASS / SKIP / FAIL` (`N run: P pass / S skip / F fail`; exit `1` only on `FAIL`), updated the 3 Phase 1 expected coverage strings in `test_phase1_reliability.py` to `"WSH_LEXICAL_FULL"` / `"PS_AST_FULL"` (`9/9 PASS` on Windows), and added `[windows-latest, ubuntu-latest]` matrix (`fail-fast: false`, zero `continue-on-error` or `|| true`) in `.github/workflows/ci.yml`.
   - **Still Unverified After Phase 2 Cleanup:** Live execution of `.github/workflows/ci.yml` on GitHub `ubuntu-latest`/`windows-latest` runners (local check validated YAML syntax only), Ubuntu behavior of `test_phase2_static_ast.py`/`test_step3_guards.py` on an actual Linux runner, live Win32 physical HID hook & hardware latency, Phases 3–4 Windows runtime ETW/ransomware detection, Phase 5 dataset audit/calibration, and Phase 6 WSL2/Linux eBPF verification.
