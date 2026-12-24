# SpectreKernel — DuckyScript Corpus Provenance & Reproducibility

## 1. Archive Metadata (Observed from Local Archive)

| Property | Verified Value |
| --- | --- |
| Upstream Source URL | **source URL unconfirmed** *(top directory `usbrubberducky-payloads-master/` and GitHub zip comment commit SHA match the standard GitHub archive format, pending user confirmation of exact upstream URL)* |
| Embedded Zip Comment Commit SHA | `4fa639fd06972cd7efd9c48cc73136443f9cffb1` |
| Archive Entry Timestamp | `2026-08-31 17:57:22` *(zip member mtime metadata)* |
| Archive SHA-256 | `5c61a4372554d98814a541a434fb385083e7c7f88df4e957e0f7c28b04a1e306` |
| Total Zip Entries | `1256` |
| Payload `.txt` Files Under `/payloads/library/` (excluding `readme.txt`) | `313` (`276` loaded with terminal commands; `37` excluded for having no terminal commands) |

*Note: Exact loaded vs excluded counts are also printed at runtime (`Loaded DuckyScripts : 276 (excluded 37 for having no terminal commands)`) and recorded in [PHASE_2_REPORT.md](PHASE_2_REPORT.md) Addendum.*

---

## 2. Reproducing Evaluation & Training Without Modifying Shipped Model

Do **not** hardcode local machine paths. Supply the archive via environment variable (`SPECTRE_CORPUS_ZIP`) or CLI flag (`--corpus-zip`).

### Replay Benchmark Test
Windows PowerShell (built-in checks + archive replay when zip is present):
```powershell
$env:SPECTRE_CORPUS_ZIP = "<path-to>\rubber_1.zip"
python tests\test_payload_corpus.py
```

Without archive set (runs built-in checks only, explicitly logs `[SKIP_ARCHIVE]` as `SKIP`):
```powershell
Remove-Item Env:SPECTRE_CORPUS_ZIP -ErrorAction SilentlyContinue
python tests\test_payload_corpus.py
```

### Grouped Split Training & Held-Out Verification (Non-Overwriting)
Write to a temporary/custom `--out` JSON file so shipped [command_model.json](../windows_agent/command_model.json) remains unchanged unless `--force` is explicitly passed:
```powershell
python windows_agent\corpus_trainer.py --corpus-zip "<path-to>\rubber_1.zip" --out "%TEMP%\command_model_eval.json"
```
