@echo off
echo ==============================================================================
echo 🛡️ SPECTREKERNEL CYBER COMMAND CENTER - DYNAMIC LAUNCHER
echo ==============================================================================
echo [*] Detecting active SpectreKernel Dashboard Port...

set PORT=5173

powershell -Command "$client = New-Object System.Net.Sockets.TcpClient; try { $client.Connect('127.0.0.1', 5173); exit 0 } catch { exit 1 }"
if %ERRORLEVEL% EQU 0 (
    set PORT=5173
    goto LAUNCH
)

powershell -Command "$client = New-Object System.Net.Sockets.TcpClient; try { $client.Connect('127.0.0.1', 5174); exit 0 } catch { exit 1 }"
if %ERRORLEVEL% EQU 0 (
    set PORT=5174
    goto LAUNCH
)

powershell -Command "$client = New-Object System.Net.Sockets.TcpClient; try { $client.Connect('127.0.0.1', 3000); exit 0 } catch { exit 1 }"
if %ERRORLEVEL% EQU 0 (
    set PORT=3000
    goto LAUNCH
)

:LAUNCH
echo [✓] Active Dashboard detected on http://localhost:%PORT%
echo [*] Opening default web browser...
start http://localhost:%PORT%
exit /b 0
