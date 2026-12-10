@echo off
REM CTF Master - full regression suite. Requires Node.js; no npm install needed.
REM Shared-file synchronization is explicit: run tools\sync-extension-shared.js manually.
setlocal
cd /d "%~dp0.."
set FAIL=0

echo ============================================
echo  CTF Master test suite
echo ============================================

echo.
echo [1/12] Core library tests
node tools\test-core.js
if errorlevel 1 set FAIL=1

echo.
echo [2/12] Store safety tests
node tools\test-store.js
if errorlevel 1 set FAIL=1

echo.
echo [3/12] Dashboard UI security and V44 view tests
node tools\test-dashboard.js
if errorlevel 1 set FAIL=1

echo.
echo [4/12] Timer widget tests
node tools\test-timer.js
if errorlevel 1 set FAIL=1

echo.
echo [5/12] Report export tests
node tools\test-report.js
if errorlevel 1 set FAIL=1

echo.
echo [6/12] Server security tests
node tools\test-server.js
if errorlevel 1 set FAIL=1

echo.
echo [7/12] Extension shared sync verification
node tools\test-extension-shared-sync.js
if errorlevel 1 set FAIL=1

echo.
echo [8/12] Extension runtime and Live Page Reader tests
node tools\test-extension-runtime.js
if errorlevel 1 set FAIL=1

echo.
echo [9/12] Auto solver tests
node tools\test-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [10/12] Challenge solver tests
node tools\test-challenge-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [11/12] Question solver tests
node tools\test-question-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [12/12] Live Solving Copilot and verification tests
node tools\test-live-copilot.js
if errorlevel 1 set FAIL=1

echo.
if "%FAIL%"=="1" (
  echo RESULT: SOME TESTS FAILED
  exit /b 1
) else (
  echo RESULT: ALL 12 TEST SUITES PASSED
  exit /b 0
)
