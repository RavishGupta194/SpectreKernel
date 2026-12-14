@echo off
title Spectre Host Shield - Windows BadUSB Neutralizer
color 0A
cls
echo =============================================================================
echo   SPECTRE HOST SHIELD - WINDOWS BADUSB / HACKYPI NEUTRALIZER
echo =============================================================================
echo   [*] Starting Windows WH_KEYBOARD_LL Low-Level Shield...
echo   [*] Monitoring Inhuman Keystroke Injections (<30ms latency)
echo   [*] Auto-Swallowing Keystrokes ^& Closing Run Dialog
echo =============================================================================
echo.

python "%~dp0windows_agent\spectre_badusb_shield.py"

pause
