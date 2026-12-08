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
echo [1/9] Core library tests (93 checks)
node tools\test-core.js
if errorlevel 1 set FAIL=1

echo.
echo [2/9] Store safety tests (30 checks)
node tools\test-store.js
if errorlevel 1 set FAIL=1

echo.
echo [3/9] Dashboard UI security tests (13 checks)
node tools\test-dashboard.js
if errorlevel 1 set FAIL=1

echo.
echo [4/9] Server security tests (27 checks)
node tools\test-server.js
if errorlevel 1 set FAIL=1

echo.
echo [5/9] Extension shared sync verification (28 checks)
node tools\test-extension-shared-sync.js
if errorlevel 1 set FAIL=1

echo.
echo [6/9] Extension runtime tests (44 checks)
node tools\test-extension-runtime.js
if errorlevel 1 set FAIL=1

echo.
echo [7/9] Auto solver tests (53 checks)
node tools\test-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [8/9] Challenge solver tests (63 checks)
node tools\test-challenge-solver.js
if errorlevel 1 set FAIL=1

echo.
echo [9/9] Question solver tests (53 checks)
node tools\test-question-solver.js
if errorlevel 1 set FAIL=1

echo.
if "%FAIL%"=="1" (
  echo RESULT: SOME TESTS FAILED
  exit /b 1
) else (
  echo RESULT: ALL TESTS PASSED - 404 checks
  exit /b 0
)
