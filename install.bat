@echo off
setlocal enabledelayedexpansion

echo ==============================================================================
echo 🛡️ SPECTREKERNEL ENTERPRISE FLEET SECURITY - AUTOMATED 1-CLICK INSTALLER
echo ==============================================================================
echo [!] Target Environment: Windows + WSL2 Linux Kernel Subsystem
echo.

rem 1. Check WSL Installation Status
wsl --status >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [*] WSL2 subsystem is not installed. Deploying Ubuntu subsystem automatically...
    wsl --install -d Ubuntu --no-launch
    echo [✓] Base WSL2 environment installed.
) else (
    echo [✓] WSL2 Subsystem Detected & Verified.
)

rem Ensure WSL2 Linux Kernel is up to date with BTF & eBPF capabilities
echo [*] Ensuring latest Microsoft Linux Kernel with eBPF support...
wsl --update >nul 2>&1 || true

rem 2. Create Desktop Shortcut Icon
echo [*] Generating Desktop Shortcut Icon...
set "DESKTOP_DIR=%USERPROFILE%\Desktop"
set "SHORTCUT_PATH=%DESKTOP_DIR%\SpectreKernel Cyber Command Center.url"

(
echo [InternetShortcut]
echo URL=file:///%CD:\=/%/launch_dashboard.bat
echo IconIndex=0
echo IconFile=C:\Windows\System32\shell32.dll
) > "%SHORTCUT_PATH%"

powershell -Command "$s=(New-Object -COM WScript.Shell).CreateShortcut('%USERPROFILE%\Desktop\SpectreKernel Cyber Command Center.lnk'); $s.TargetPath='%CD%\launch_dashboard.bat'; $s.WorkingDirectory='%CD%'; $s.IconLocation='C:\Windows\System32\shell32.dll,47'; $s.Save()" 2>nul

echo [✓] Desktop Shortcut Created: "%USERPROFILE%\Desktop\SpectreKernel Cyber Command Center.lnk"

rem 3. Launch Linux Kernel eBPF Daemon via WSL
echo [*] Starting SpectreKernel 24/7 eBPF Background Security Daemon...
wsl -d Ubuntu -- bash -c "cd '%CD:\=/%' 2>/dev/null || true; bash install.sh"

rem 4. Open Dynamic Dashboard Launcher
echo [*] Launching Cyber Command Center Dashboard...
call launch_dashboard.bat

echo ==============================================================================
echo ✅ INSTALLATION COMPLETE! SpectreKernel Engine Running in Background 24/7.
echo ==============================================================================
