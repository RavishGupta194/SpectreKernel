@echo off
title Spectre Host Shield v2.0 - Silent Background Protection Installer
color 0A
cls
echo =============================================================================
echo   SPECTRE HOST SHIELD v2.0 - SILENT BACKGROUND PROTECTION SETUP
echo =============================================================================
echo   [*] Installing silent auto-start service (RunLevel: Highest)...
echo   [*] Protecting USB/BT keyboards + USB network adapters + external mice.
echo =============================================================================
echo.

python "%~dp0windows_agent\spectre_badusb_shield.py" --install-service --monitor-mice

echo.
python "%~dp0windows_agent\spectre_badusb_shield.py" --status
pause
