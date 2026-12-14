# Contributing to SpectreKernel

Thank you for your interest in contributing to SpectreKernel!

## Development Setup

### 1. Python Daemon & Tests (Linux / WSL2 / Windows)
```bash
pip install -r requirements.txt
# On Linux / WSL2 (for Ring-0 eBPF probes):
sudo apt-get update && sudo apt-get install -y bpfcc-tools python3-bcc linux-headers-$(uname -r)
```

### 2. Web Dashboards
```bash
# Primary Landing + Live Telemetry HUD (http://localhost:3000)
cd website && npm install && npm run dev

# SOC Fleet Dashboard (http://localhost:5173)
cd frontend && npm install && npm run dev
```

## Verification Checklist Before Opening a PR

Run the deterministic test suites and verify both frontend builds compile cleanly:

```bash
python tests/run_verification_suite.py
python tests/test_fim_tamper.py
python tests/test_ransomware.py
python tests/test_reverse_shell.py
python tests/test_extreme_adversarial.py

cd website && npm run build
cd ../frontend && npm run build
```

## Guidelines
- Keep documentation and benchmarks strictly accurate — never fabricate telemetry or claim capabilities not enforced in code.
- Never commit generated files under `logs/`, `.env`, tokens, or `node_modules/`.
- Prefer small, testable changes with matching assertions under `tests/`.
