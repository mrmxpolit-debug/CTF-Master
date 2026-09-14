@echo off
REM CTF Master - run the full test suite (core + store + server + extension).
REM Usage:  tools\run-tests.bat   (or run start-dashboard, then just run tests)
REM NOTE: sync-extension-shared.js is an EXPLICIT maintenance command.
REM       It is NOT run here to avoid silently repairing drift.
setlocal
cd /d "%~dp0.."
set FAIL=0

echo ============================================
echo  CTF Master test suite
echo ============================================

echo.
echo [1/5] Core library tests (test-core.js)
node tools\test-core.js
if errorlevel 1 set FAIL=1

echo.
echo [2/5] Store safety tests (test-store.js)
node tools\test-store.js
if errorlevel 1 set FAIL=1

echo.
echo [3/5] Dashboard UI security tests (test-dashboard.js)
node tools\test-dashboard.js
if errorlevel 1 set FAIL=1

echo.
echo [4/5] Server security tests (test-server.js)
node tools\test-server.js
if errorlevel 1 set FAIL=1

echo.
echo [5/5] Extension runtime + shared sync verification
node tools\test-extension-shared-sync.js
if errorlevel 1 set FAIL=1
node tools\test-extension-runtime.js
if errorlevel 1 set FAIL=1

echo.
if "%FAIL%"=="1" (
  echo RESULT: SOME TESTS FAILED
  exit /b 1
) else (
  echo RESULT: ALL TESTS PASSED
  exit /b 0
)
