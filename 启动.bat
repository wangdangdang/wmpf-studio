@echo off
setlocal
cd /d "%~dp0"

rem Already running? Just open the browser instead of fighting for port 63000.
netstat -ano | findstr ":63000" | findstr "LISTENING" >nul
if not errorlevel 1 (
  echo [i] Already running, opening http://127.0.0.1:63000
  start "" http://127.0.0.1:63000
  exit /b 0
)

if not exist node.exe (
  echo [x] node.exe not found. Unzip the package completely.
  pause
  exit /b 1
)
if not exist app.cjs (
  echo [x] app.cjs not found. Unzip the package completely.
  pause
  exit /b 1
)

echo [i] Starting...
start "WMPFStudio" /min cmd /c "node.exe app.cjs > server.log 2>&1"

set /a wait=0
:wait
rem Do NOT use "timeout /t": if PATH contains Git's usr\bin, cmd resolves it to the
rem Unix timeout binary which rejects "/t" and the loop breaks. ping is built into
rem cmd and works the same everywhere.
ping -n 2 127.0.0.1 >nul 2>&1
netstat -ano | findstr ":63000" | findstr "LISTENING" >nul
if not errorlevel 1 goto up
set /a wait+=1
if %wait% lss 15 goto wait

echo.
echo [x] Failed: port 63000 did not come up in 15s. Last log lines:
echo ------------------------------------------------------------
if exist server.log (
  powershell -NoProfile -Command "Get-Content server.log -Tail 25"
) else (
  echo server.log missing - node.exe did not start
  echo Possible reason: antivirus blocked node.exe, or the package was not fully extracted.
)
echo ------------------------------------------------------------
pause
exit /b 1

:up
echo [i] Ready: http://127.0.0.1:63000
start "" http://127.0.0.1:63000
