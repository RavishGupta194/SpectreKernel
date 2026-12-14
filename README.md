# SpectreKernel

**Linux eBPF Host Telemetry, Reactive Intrusion Containment, File Integrity Rollback & Windows BadUSB Guard**

[![CI](https://github.com/RavishGupta194/SpectreKernel/actions/workflows/ci.yml/badge.svg)](https://github.com/RavishGupta194/SpectreKernel/actions/workflows/ci.yml)
[![Kernel](https://img.shields.io/badge/Kernel-Linux%20eBPF%20(5.4%2B)-0ea5e9.svg)](#architecture)
[![Runtime](https://img.shields.io/badge/Runtime-BCC%20JIT%20%7C%20Python%203.10%2B-10b981.svg)](#quickstart)
[![Frontend](https://img.shields.io/badge/UI-React%2018%20%7C%20Vite%20%7C%20Three.js-6366f1.svg)](#web-dashboards)
[![License](https://img.shields.io/badge/License-MIT-slate.svg)](LICENSE)

> **SpectreKernel (`v1.0`)** combines Ring-0 Linux eBPF tracepoint telemetry, multi-chunk Shannon entropy ransomware containment, SHA-256 File Integrity Monitoring (FIM) with verified rollback, automated SOAR forensic snapshots, a Windows `WH_KEYBOARD_LL` BadUSB keystroke shield, and dual React 18 SOC dashboards.

---

## Table of Contents
- [Architecture](#architecture)
- [Core Capabilities](#core-capabilities)
- [Repository Structure](#repository-structure)
- [Quickstart](#quickstart)
- [Web Dashboards](#web-dashboards)
- [Control Plane API & Authentication](#control-plane-api--authentication)
- [Verification & Adversarial Test Suite](#verification--adversarial-test-suite)
- [Honest Operational Boundaries (v1.0) & v2.0 Roadmap](#honest-operational-boundaries-v10--v20-roadmap)
- [Security & License](#security--license)

---

## Architecture

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel (Ring 0) - kernel/spectre_core.bpf.c"]
        TP["7 Tracepoint Probes<br/>execve | connect | openat<br/>init_module | finit_module | dup2 | dup3"]
        RB["Lockless BPF Perf Ring Buffer<br/>184-byte aligned kernel_event_t"]
        TP --> RB
    end

    subgraph Daemon["User-Space Engine (Ring 3) - daemon/spectre_engine.py"]
        ENT["Multi-Chunk Shannon Entropy (H >= 7.0)<br/>3.0s Sliding-Window Burst"]
        RS["Reverse Shell & Rootkit Heuristics<br/>C2 Ports | dup2 Stdio | LKM Checks"]
        FIM["Cryptographic FIM & Vault<br/>SHA-256 Pre-Rollback Verification"]
        SOAR["SOAR Incident Playbooks<br/>JSON Forensic Snapshots"]
        API["Hardened HTTP Control Plane<br/>0.0.0.0:5001 + 0o600 Token Auth"]
    end

    subgraph Win["Windows Host Agent - windows_agent/"]
        HID["WH_KEYBOARD_LL Hook<br/>Sub-30ms Burst Suppression<br/>Auto-Repeat Filter + psutil Watchdog"]
    end

    subgraph UI["Web SOC Interfaces"]
        WEB["website/ (http://localhost:3000)<br/>Landing + 3D WebGL Canvas + Telemetry HUD"]
        DASH["frontend/ (http://localhost:5173)<br/>SOC Fleet Console & SOAR Inspector"]
    end

    RB -->|20-80 us transit| ENT
    RB --> RS
    ENT -->|SIGKILL Process Tree| SOAR
    RS -->|SIGKILL Process Tree| SOAR
    FIM --> SOAR
    HID -->|X-Spectre-Token POST /api/v1/event| API
    API --> WEB
    API --> DASH
```

---

## Core Capabilities

1. **Ring-0 eBPF Tracepoint Telemetry (`kernel/spectre_core.bpf.c`):**
   - Attaches 7 unified kernel tracepoint probes (`sys_enter_execve`, `sys_enter_connect`, `sys_enter_openat`, `sys_enter_init_module`, `sys_enter_finit_module`, `sys_enter_dup2`, `sys_enter_dup3`).
   - Streams fixed **184-byte** naturally aligned `kernel_event_t` structs (explicit `u16 __pad` alignment verified in tests) across a lockless `BPF_PERF_OUTPUT` ring buffer.
2. **Anti-Padding Shannon Entropy Ransomware Detection (`daemon/spectre_engine.py`):**
   - Tracks unique file writes across a **3.0-second sliding window** per PID and parent process tree.
   - Samples multiple 4 KB strides (header, midpoint, tail, and up to 8 staggered chunks) and takes the **chunk-wise maximum entropy** ($H \ge 7.0$) so zero-padded headers do not dilute detection.
3. **Recursive Process Tree Containment (`terminate_process_tree`):**
   - Scans `/proc/<pid>/stat` to build the descendant PPID tree, sends `SIGKILL` to the process group (`os.killpg`) and child processes before killing the target PID (uses `taskkill /F /T` on Windows).
4. **Cryptographic File Integrity Monitor (`daemon/fim_engine.py`):**
   - Stores baseline SHA-256 hashes and isolated read-only vault backups (`0o700` vault / `0o400` backups).
   - Rejects symlink poisoning attacks, pre-verifies backup hashes before rollback, and restores canonical UNIX file permissions.
5. **Automated SOAR Forensics (`daemon/soar_playbook.py`):**
   - Captures structured incident snapshots (`INCIDENT_REPORT_*.json`) containing process metadata, active socket state (`ss` / `netstat`), and OS uptime.
6. **Windows BadUSB Keystroke Shield (`windows_agent/spectre_badusb_shield.py`):**
   - Installs a non-blocking Win32 `WH_KEYBOARD_LL` keyboard hook with key auto-repeat filtering to swallow sub-30ms keystroke bursts, closes Windows Run (`#32770`) dialogs on a background worker thread, inspects suspicious script processes via `psutil`, and reports authenticated alerts to the daemon via `X-Spectre-Token`.

---

## Repository Structure

```text
SpectreKernel/
├── kernel/
│   ├── spectre_core.bpf.c          # Unified 7-probe eBPF tracepoint engine
│   ├── process_monitor.bpf.c       # Standalone execve reference probe
│   ├── network_monitor.bpf.c       # Standalone connect reference probe
│   └── rootkit_hunter.bpf.c        # Standalone kernel module load reference probe
├── daemon/
│   ├── spectre_engine.py           # Main daemon: BCC loader, heuristics, FIM loop, HTTP API
│   ├── constants.py                # Event IDs, thresholds, and suspicious port definitions
│   ├── fim_engine.py               # SHA-256 baseline monitor and verified rollback vault
│   ├── rule_compiler.py            # JSON behavioral rule loader and evaluator
│   ├── soar_playbook.py            # Forensic incident snapshot collector
│   ├── threat_engine.py            # Unified entrypoint forwarder
│   ├── loader.py                   # Minimal eBPF development loader
│   ├── quick_test.py               # Tracepoint diagnostic verifier
│   └── rules/threat_rules.json     # Daemon behavioral rules config
├── rules/
│   └── threat_rules.json           # Canonical behavioral rule definitions
├── windows_agent/
│   └── spectre_badusb_shield.py    # Windows WH_KEYBOARD_LL shield & psutil watchdog
├── website/                        # React 18 + Three.js + Tailwind landing & HUD (port 3000)
├── frontend/                       # React 18 + Recharts SOC fleet console (port 5173)
├── tests/
│   ├── run_verification_suite.py   # Phase 1 unit assertions + Phase 2 live daemon checks
│   ├── test_fim_tamper.py          # 9-vector FIM tamper, symlink & rollback harness
│   ├── test_ransomware.py          # Multi-chunk entropy & block-skip evasion harness
│   ├── test_reverse_shell.py       # Socket handshake, dup2 & process-tree harness
│   ├── test_extreme_adversarial.py # Multi-process burst & TOCTOU race benchmark
│   ├── test_badusb_simulator.py    # Windows keybd_event 8ms burst simulator
│   └── test_reverse_shell.sh       # Linux socket & binary-rename shell simulator
├── .github/workflows/ci.yml        # Automated Python verification + Vite build CI
├── install.sh                      # Linux / WSL2 dependency & systemd service setup
├── install.bat                     # Windows + WSL2 automated setup script
├── launch_dashboard.bat            # Port detector & browser launcher
├── start_badusb_shield.bat         # Windows BadUSB Shield launcher
├── requirements.txt                # Python runtime dependencies
├── PROJECT_DOCUMENTATION.md        # Detailed technical architecture specification
├── SECURITY.md                     # Threat model, token auth & vulnerability disclosure
├── CONTRIBUTING.md                 # Developer workflow & verification checklist
└── LICENSE                         # MIT License
```

---

## Quickstart

### Prerequisites
- **Linux / WSL2 (for Ring-0 eBPF probes):** Linux Kernel `5.4+`, `python3-bcc`, `bpfcc-tools`, `linux-headers-$(uname -r)`, Python `3.10+`
- **Windows (optional BadUSB Shield & Dashboards):** Python `3.10+`, Node.js `18+`

### 1. Clone & Install Dependencies

```bash
git clone https://github.com/RavishGupta194/SpectreKernel.git
cd SpectreKernel
```

**Linux / WSL2 (Ubuntu/Debian):**
```bash
sudo apt-get update && sudo apt-get install -y bpfcc-tools python3-bcc linux-headers-$(uname -r)
pip install -r requirements.txt
```

*(Or run `sudo ./install.sh` on Linux / `install.bat` on Windows WSL2 for automated setup.)*

**Windows (for local tests & BadUSB Shield):**
```powershell
pip install -r requirements.txt
```

### 2. Start the eBPF Kernel Daemon
In Linux or WSL2 (root required to compile and attach eBPF tracepoints):
```bash
sudo python3 daemon/spectre_engine.py
```
The daemon binds the HTTP control plane on port `5001` and creates a root-only `0o600` authentication token at `logs/node_auth.token`.

### 3. Start the Web Dashboards
```bash
# Terminal 1: Landing & Live Telemetry HUD (http://localhost:3000)
cd website
npm install
npm run dev

# Terminal 2: SOC Fleet Console (http://localhost:5173)
cd frontend
npm install
npm run dev
```

### 4. Start the Windows BadUSB Shield (Optional, Windows Host)
```powershell
start_badusb_shield.bat
# or: python windows_agent\spectre_badusb_shield.py
```

---

## Control Plane API & Authentication

The daemon exposes a rate-limited, payload-capped (`10 KB`) HTTP JSON API on port `5001`:

| Endpoint | Method | Auth Requirement | Purpose |
|---|---|---|---|
| `/api/v1/auth/status` | `GET` | Public status check | Reports whether caller is authenticated and node UUID |
| `/api/v1/telemetry`, `/events` | `GET` | `Bearer` / `X-Spectre-Token` or registered localhost browser `Origin` | Live telemetry feed, FIM status, rules, SOAR history |
| `/api/v1/soar/reports` | `GET` | **Strict Token (`Bearer` / `X-Spectre-Token`)** | Full SOAR forensic JSON reports |
| `/api/v1/event`, `/api/v1/telemetry/submit` | `POST` | **Strict Token (`Bearer` / `X-Spectre-Token`)** | Ingest threat events from verified host agents |
| `/api/v1/node/enroll` | `POST` | **Strict Token (`Bearer` / `X-Spectre-Token`)** | Enroll a sensor node into `logs/fleet_enrollment.json` |
| `/api/v1/node/verify`, `/api/v1/license/verify` | `POST` | Public verification | Validates an enrolled node key |

Example authenticated CLI query:
```bash
TOKEN=$(cat logs/node_auth.token)
curl -H "X-Spectre-Token: $TOKEN" http://127.0.0.1:5001/api/v1/telemetry
```

---

## Verification & Adversarial Test Suite

Run the deterministic test suites offline (standalone) or with the live daemon running:

```bash
# Master verification suite (Phase 1 unit assertions + Phase 2 live API/token/eBPF checks)
python tests/run_verification_suite.py

# Individual adversarial verification harnesses
python tests/test_fim_tamper.py
python tests/test_ransomware.py
python tests/test_reverse_shell.py
python tests/test_extreme_adversarial.py
```

On Windows, with `start_badusb_shield.bat` running, simulate an 8 ms keystroke burst via:
```powershell
python tests\test_badusb_simulator.py
```

---

## Honest Operational Boundaries (v1.0) & v2.0 Roadmap

To maintain engineering transparency, `v1.0` explicitly documents its current limits:
- **Reactive Containment (not Inline LSM):** Kernel tracepoints (`TRACEPOINT_PROBE`) trigger asynchronously on syscall entry and terminate threats from user space (`SIGKILL`), rather than blocking syscalls inline via `bpf_lsm` (`-EPERM`).
- **Linux `execve` Scope:** `v1.0` captures `pid`, `ppid`, `uid`, and `comm` on `execve` without extracting full `argv` strings in-kernel; `RULE_COMPILER` rules are verified in unit tests and served to the UI, while live detection runs specialized handlers in `process_kernel_event()`.
- **Windows BadUSB Timing Guard (`v1.0`):** `spectre_badusb_shield.py` stops fast (`<30ms/key`) HID injection bursts and known suspicious PowerShell/WScript patterns. It **can** be bypassed by attacker-configured slow typing delays (`>30ms/key`) or obfuscated commands, and software hooks cannot block inline physical keyloggers or network-only RJ45 implants.

### Planned `v2.0` Upgrades
- **Hardware USB Device Trust & Quarantine (Windows):** Startup keyboard/NIC allowlist + `WM_DEVICECHANGE` + Raw Input `hDevice` (`VID`/`PID`) quarantine before keystrokes reach any terminal.
- **Pre-`ENTER` Command Buffer & Corpus Classifier:** Rolling keystroke buffer inside Run/Terminal focus evaluated before `ENTER` is forwarded, backed by a safe DuckyScript timing-trace replay benchmark harness.
- **Kernel & Lineage Upgrades:** Full `execve` `argv` capture and socket-verified `dup2`/`dup3` (`S_ISSOCK`) in `spectre_core.bpf.c`, plus WMI/ETW process creation events on Windows.

---

## Security & License

- Read [SECURITY.md](SECURITY.md) for threat model details and responsible vulnerability disclosure.
- Licensed under the [MIT License](LICENSE).
