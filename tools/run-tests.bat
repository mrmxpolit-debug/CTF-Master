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
echo [1/11] Core library tests (93 checks)
node tools\test-core.js
if errorlevel 1 set FAIL=1

echo.
echo [2/11] Store safety tests (30 checks)
node tools\test-store.js
if errorlevel 1 set FAIL=1

echo.
echo [3/11] Dashboard UI security tests (53 checks)
node tools\test-dashboard.js
if errorlevel 1 set FAIL=1

echo.
echo [4/11] Timer widget tests (28 checks)
node tools\test-timer.js
if errorlevel 1 set FAIL=1

echo.
echo [5/11] Report export tests (32 checks)
node tools\test-report.js
if errorlevel 1 set FAIL=1

echo.
echo [6/11] Server security tests (27 checks)
node tools\test-server.js
if errorlevel 1 set FAIL=1

echo.
echo [7/11] Extension shared sync verification (28 checks)
node tools\test-extension-shared-sync.js
if errorlevel 1 set FAIL=1

echo.
echo [8/11] Extension runtime tests (66 checks)
node tools\test-extension-runtime.js
if errorlevel 1 set FAIL=1

echo.
echo [9/11] Auto solver tests (53 checks)
node tools\test-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [10/11] Challenge solver tests (63 checks)
node tools\test-challenge-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [11/11] Question solver tests (53 checks)
node tools\test-question-solver.js
if errorlevel 1 set FAIL=1

echo.
if "%FAIL%"=="1" (
  echo RESULT: SOME TESTS FAILED
  exit /b 1
) else (
  echo RESULT: ALL TESTS PASSED - 526 checks
  exit /b 0
)
