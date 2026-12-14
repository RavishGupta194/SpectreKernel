# SpectreKernel

[![CI](https://github.com/RavishGupta194/SpectreKernel/actions/workflows/ci.yml/badge.svg)](https://github.com/RavishGupta194/SpectreKernel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**SpectreKernel** is an endpoint security monitor and reactive threat-containment project built with **Linux eBPF**, **Python**, and **React**. It watches system activity at the kernel level, stops high-entropy file encryption bursts and reverse shells, protects critical config files with SHA-256 rollback, and guards Windows against fast BadUSB keystroke bursts.

---

## What It Does (`v1.0`)

- **Linux Kernel Activity Monitoring (`kernel/`, `daemon/`):** Uses eBPF tracepoints (`execve`, `connect`, `openat`, `dup2`/`dup3`, `init_module`/`finit_module`) to watch processes, network connections, and file writes.
- **Ransomware & Reverse Shell Containment (`daemon/spectre_engine.py`):** Computes multi-chunk Shannon entropy ($H \ge 7.0$) on rapid file modifications and terminates matching process trees (`SIGKILL`).
- **File Integrity Rollback (`daemon/fim_engine.py`):** Tracks SHA-256 hashes of sensitive files and automatically restores them from a verified backup vault if tampered with.
- **Windows BadUSB Shield (`windows_agent/`):** Uses a `WH_KEYBOARD_LL` hook to block rapid keystroke bursts (`<30ms/key`) while ignoring normal key auto-repeat, closes the Windows Run dialog, and checks suspicious script processes.
- **Live Web Dashboards (`website/`, `frontend/`):** Two React UIs (`:3000` and `:5173`) displaying live telemetry, alerts, and SOAR incident snapshots from port `5001`.

---

## Quickstart

### 1. Start the Backend Daemon (Linux or Windows WSL2)

```bash
git clone https://github.com/RavishGupta194/SpectreKernel.git
cd SpectreKernel

# On Ubuntu / Debian / WSL2:
sudo apt-get update && sudo apt-get install -y bpfcc-tools python3-bcc linux-headers-$(uname -r)
pip install -r requirements.txt

# Run with root to attach eBPF probes:
sudo python3 daemon/spectre_engine.py
```

The API starts on port `5001` and creates a local auth token at `logs/node_auth.token` (`0o600`).

### 2. Start the Web Dashboards

```bash
# Main Website + Telemetry HUD -> http://localhost:3000
cd website && npm install && npm run dev

# SOC Fleet Console -> http://localhost:5173
cd frontend && npm install && npm run dev
```

### 3. Optional: Start the Windows BadUSB Shield

```powershell
pip install -r requirements.txt
python windows_agent\spectre_badusb_shield.py
```

---

## Running Tests

```bash
python tests/run_verification_suite.py
python tests/test_fim_tamper.py
python tests/test_ransomware.py
python tests/test_reverse_shell.py
python tests/test_extreme_adversarial.py
```

---

## Honest Limitations (`v1.0`)

To be transparent about what `v1.0` does **not** solve yet:

1. **BadUSB Delay & Signature Bypass:** `v1.0` relies on sub-30ms keystroke timing and known script markers (`psutil` scan). Attackers adding typing delays (`>30ms/key`) or using novel obfuscated commands can bypass timing/signature checks. Hardware USB device allowlisting is planned for `v2.0`.
2. **Post-Syscall Containment:** Kernel tracepoints run asynchronously and terminate processes from user space (`SIGKILL`), rather than blocking syscalls inline before execution (`bpf_lsm`).
3. **Linux `execve` Scope:** `v1.0` logs process names/PIDs without parsing full command-line `argv` arrays inside eBPF.

---

## Folder Overview

| Folder | Purpose |
|---|---|
| `kernel/` | eBPF C tracepoint programs |
| `daemon/` | Python eBPF loader, entropy & shell detectors, FIM vault, HTTP API |
| `windows_agent/` | Windows `WH_KEYBOARD_LL` BadUSB keystroke shield |
| `website/` | Landing page & telemetry HUD (`http://localhost:3000`) |
| `frontend/` | SOC operations dashboard (`http://localhost:5173`) |
| `tests/` | Unit assertions, API auth checks, and attack simulation harnesses |
| `docs/` | Detailed architecture specification and contributing guide |

---

## Documentation & License

- [Detailed Technical Architecture](docs/ARCHITECTURE.md)
- [Contributing Guide](docs/CONTRIBUTING.md)
- [Security Policy & API Auth Details](.github/SECURITY.md)
- Licensed under the [MIT License](LICENSE).
