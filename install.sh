#!/bin/bash
# ==============================================================================
# ☣️ SPECTREKERNEL ENTERPRISE EBPF SECURITY PLATFORM - AUTOMATED INSTALLER & SERVICE SETUP
# ==============================================================================

set -e

echo "========================================================================"
echo " ☣️  SPECTREKERNEL V4.0 ENTERPRISE EBPF PLATFORM INSTALLER"
echo "========================================================================"
echo "[*] Target Host OS: $(uname -s) | Kernel Version: $(uname -r)"

# 1. Automated Detection of Package Manager & Toolchain Installation
if command -v apt-get >/dev/null 2>&1; then
    echo "[*] Updating APT package repositories..."
    sudo apt-get update -y -q > /dev/null 2>&1 || true

    echo "[*] Resolving and installing eBPF runtime, compilers, headers, and Node.js..."
    # Attempt kernel headers install; fallback gracefully if matching headers aren't in repo
    sudo apt-get install -y -q linux-headers-$(uname -r) > /dev/null 2>&1 || {
        echo "[!] Specific kernel header package not found in apt repository. Falling back to generic headers..."
        sudo apt-get install -y -q linux-headers-generic > /dev/null 2>&1 || true
    }

    # Install BCC tools, compilers, Python bindings, and Node.js
    sudo apt-get install -y -q bpfcc-tools python3-bcc clang llvm libbpf-dev bpftool nodejs npm python3-pip > /dev/null 2>&1 || {
        echo "[*] Retrying essential packages installation..."
        sudo apt-get install -y bpfcc-tools python3-bcc python3-pip nodejs npm > /dev/null 2>&1 || true
    }
elif command -v dnf >/dev/null 2>&1; then
    echo "[*] Detected RHEL/Fedora environment. Installing eBPF dependencies via dnf..."
    sudo dnf install -y kernel-devel-$(uname -r) bcc-tools python3-bcc clang llvm bpftool nodejs npm > /dev/null 2>&1 || true
elif command -v pacman >/dev/null 2>&1; then
    echo "[*] Detected Arch Linux environment. Installing eBPF dependencies via pacman..."
    sudo pacman -S --noconfirm linux-headers bcc bcc-tools python-bcc clang llvm nodejs npm > /dev/null 2>&1 || true
fi

# 2. Kernel BTF Detection (CO-RE Readiness Check)
if [ -f "/sys/kernel/btf/vmlinux" ]; then
    echo "[✓] Kernel BTF Type Information (/sys/kernel/btf/vmlinux) verified. CO-RE runtime ready!"
else
    echo "[!] Kernel BTF information not present. System will run in Universal BCC JIT Runtime Mode."
fi

# 3. Install Frontend Dashboard Dependencies
if [ -d "frontend" ]; then
    echo "[*] Preparing React Cyber Command Center Frontend..."
    (cd frontend && npm install > /dev/null 2>&1)
fi

# 4. Create System Logs Directory
mkdir -p logs

# 5. Register System Background Auto-Start Daemon Service
echo "[*] Registering 24/7 Autostart System Background Daemon Service (spectre-kernel.service)..."
SERVICE_PATH="/etc/systemd/system/spectre-kernel.service"
CURRENT_DIR=$(pwd)

cat <<EOF | sudo tee $SERVICE_PATH > /dev/null
[Unit]
Description=SpectreKernel 24/7 eBPF Security Background Daemon Engine
After=network.target

[Service]
Type=simple
WorkingDirectory=$CURRENT_DIR
ExecStart=/usr/bin/python3 $CURRENT_DIR/daemon/spectre_engine.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Enable & Start Background Service across PC Boots
sudo systemctl daemon-reload > /dev/null 2>&1
sudo systemctl enable spectre-kernel > /dev/null 2>&1
sudo systemctl start spectre-kernel > /dev/null 2>&1

echo "------------------------------------------------------------------------"
echo " 🚀 LAUNCHING SPECTREKERNEL BACKGROUND DAEMON & DASHBOARD..."
echo "------------------------------------------------------------------------"

# Start React Dashboard Server in Background
if [ -d "frontend" ]; then
    (cd frontend && npm run dev -- --host > ../logs/frontend.log 2>&1 &)
fi

sleep 2

echo "========================================================================"
echo " ✅ SPECTREKERNEL PLATFORM INSTALLED & REGISTERED FOR 24/7 BOOT AUTO-START!"
echo " 🌐 Opening Command Center Website Link: http://localhost:5173"
echo "========================================================================"

# Auto-open Default Web Browser
if command -v xdg-open > /dev/null; then
    xdg-open http://localhost:5173 > /dev/null 2>&1 &
elif command -v sensible-browser > /dev/null; then
    sensible-browser http://localhost:5173 > /dev/null 2>&1 &
elif command -v cmd.exe > /dev/null; then
    cmd.exe /c start http://localhost:5173 > /dev/null 2>&1 &
fi
