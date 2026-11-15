@echo off
rem RustWard - Rust test paketini Windows uzerinde dogrudan calistirir.
rem Runs the Rust test suite natively on Windows.
rem Read-only for Windows: no policy, registry, service, device or driver is
rem changed. Every test that could write uses an in-memory double; automatic
rem application is off in all others. Must NOT be run elevated.
setlocal
cd /d "%~dp0"
net session >nul 2>&1
if "%ERRORLEVEL%"=="0" (
  echo Bu betik yonetici olarak calistirilmamalidir. / Do not run this elevated.
  pause
  exit /b 2
)
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "TS=%%i"
if not exist build-logs mkdir build-logs
set "LOG=build-logs\native-tests-%TS%.log"
echo cargo test --workspace --all-features --locked
echo Gunluk / log: %LOG%
cargo test --workspace --all-features --locked > "%LOG%" 2>&1
set "RW_EXIT=%ERRORLEVEL%"
echo exit code %RW_EXIT%>> "%LOG%"
echo.
echo Bitti / finished: exit code %RW_EXIT%. Log: %LOG%
pause
exit /b %RW_EXIT%
