@echo off
setlocal
cd /d "%~dp0"

curl.exe --silent --fail http://127.0.0.1:8766/ >nul 2>&1
if errorlevel 1 (
  where py >nul 2>&1
  if errorlevel 1 (
    start "VED-ID local demo" python server.py
  ) else (
    start "VED-ID local demo" py -3 server.py
  )
)

for /L %%I in (1,1,15) do (
  curl.exe --silent --fail http://127.0.0.1:8766/ >nul 2>&1
  if not errorlevel 1 goto ready
  timeout /t 1 /nobreak >nul
)

echo Could not start VED-ID. Check that Python 3 is installed and port 8766 is free.
pause
exit /b 1

:ready
start "" http://127.0.0.1:8766/
endlocal
