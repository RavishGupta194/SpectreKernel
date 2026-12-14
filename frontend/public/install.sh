#!/bin/bash
# ==============================================================================
# ☣️ SPECTREKERNEL ENTERPRISE EBPF SECURITY PLATFORM - AUTOMATED INSTALLER & SERVICE SETUP
# ==============================================================================

echo "========================================================================"
echo " ☣️  SPECTREKERNEL V4.0 ENTERPRISE EBPF PLATFORM INSTALLER"
echo "========================================================================"
echo "[*] Target Host OS: $(uname -s) | Kernel Version: $(uname -r)"
echo "[*] Installing System Dependencies & Setting up Toolchains..."

# 1. Update Package Lists
sudo apt-get update -y > /dev/null 2>&1

# 2. Install Kernel eBPF Toolchain & Dependencies
echo "[*] Ensuring Kernel eBPF Compiler Toolchain & Node.js are installed..."
sudo apt-get install -y bpfcc-tools linux-headers-$(uname -r) python3-bcc clang llvm nodejs npm > /dev/null 2>&1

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
