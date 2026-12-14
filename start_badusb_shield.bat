@echo off
title Spectre Host Shield v2.0 - Silent Background Protection Installer
color 0A
cls
echo =============================================================================
echo   SPECTRE HOST SHIELD v2.0 - SILENT BACKGROUND PROTECTION SETUP
echo =============================================================================
echo   [*] Installing silent auto-start service (RunLevel: Highest)...
echo   [*] Protects normal & Admin windows with zero terminal window left open.
echo =============================================================================
echo.

python "%~dp0windows_agent\spectre_badusb_shield.py" --install-service

echo.
python "%~dp0windows_agent\spectre_badusb_shield.py" --status
pause
