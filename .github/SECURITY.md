# Security Policy

## Supported Versions

| Version | Status | Notes |
|---|---|---|
| `v1.x` | Active | Linux eBPF tracepoint engine, FIM rollback, Windows BadUSB timing/process guard, local token auth |

---

## Security Architecture & Honest Threat Model

SpectreKernel is engineered with clear, transparent operational boundaries:

1. **Reactive Kernel Containment (Linux Tracepoints vs. LSM):**
   - `kernel/spectre_core.bpf.c` uses Linux Kernel Tracepoints (`sys_enter_execve`, `sys_enter_connect`, `sys_enter_openat`, `sys_enter_init_module`, `sys_enter_finit_module`, `sys_enter_dup2`, `sys_enter_dup3`) for broad compatibility across Linux 5.4+ and WSL2 without requiring `CONFIG_BPF_LSM=y`.
   - Tracepoints are asynchronous: containment is performed from user space via `SIGKILL` across the process tree rather than inline `-EPERM` syscall blocking.

2. **Local Control Plane Authentication (`0o600` Token):**
   - On startup, `daemon/spectre_engine.py` generates a 256-bit token in `logs/node_auth.token` with owner-only `0o600` permissions (or reads `SPECTRE_NODE_TOKEN`).
   - Mutating and ingestion endpoints (`POST /api/v1/event`, `POST /api/v1/telemetry/submit`, `POST /api/v1/node/enroll`) as well as `GET /api/v1/soar/reports` strictly require `Authorization: Bearer <token>` or `X-Spectre-Token: <token>`.
   - `GET /api/v1/telemetry` and `GET /events` require either a valid token or a registered localhost browser `Origin` (`localhost:3000`, `localhost:5173`).

3. **Windows BadUSB Shield (`v1.x` Scope & Limits):**
   - `windows_agent/spectre_badusb_shield.py` intercepts sub-30ms keystroke bursts via `WH_KEYBOARD_LL` (filtering out physical key auto-repeat) and monitors suspicious script processes via `psutil`.
   - **Honest Boundary:** Timing-based detection can be evaded by attacker-configured typing delays (`>30ms/key`) or custom obfuscated commands, and inline hardware keyloggers or network-only implants (e.g., RJ45 drop-boxes) cannot be blocked by a software keystroke hook alone. Hardware USB device allowlisting (`WM_DEVICECHANGE` + Raw Input `hDevice`) and OS hardening are planned for `v2.0`.

4. **Secret Hygiene:**
   - Never commit `logs/node_auth.token`, `logs/forensic_incidents.json`, `logs/forensics_reports/`, or `.env` files. These paths are excluded by `.gitignore`.

---

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details against live systems. Instead:
- Open a private security advisory on GitHub (**Security -> Advisories -> Report a vulnerability**), or
- Contact the repository maintainer directly with reproduction steps and impact details.
