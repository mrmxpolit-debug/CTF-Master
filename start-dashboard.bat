@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem ============================================================================
rem  CTF Master Dashboard launcher (Windows)
rem  Prefers Node, falls back to Python. Binds to 127.0.0.1 only.
rem  Exit codes: 0 = launched OK, 1 = launch failed, 2 = bad usage/environment.
rem ============================================================================

rem Work from this script's own directory no matter where it is launched from.
cd /d "%~dp0" || (
    echo [CTF Master] ERROR: could not enter the script directory "%~dp0".
    echo [CTF Master] Move the whole repository to a valid path and try again.
    goto :fail
)

rem ---------------------------------------------------------------- checks ---
if not exist "dashboard\index.html" (
    echo [CTF Master] ERROR: dashboard\index.html not found next to this script.
    echo [CTF Master] Expected it at: %~dp0dashboard\index.html
    goto :fail
)

if not exist "tools\serve.js" (
    echo [CTF Master] ERROR: tools\serve.js not found.
    echo [CTF Master] The Node path needs this file; install or replace the repo and retry.
    goto :fail
)

rem Port. Allow override via a PORT environment variable; default 8788.
if "%PORT%"=="" set "PORT=8788"
rem Only accept digits (avoid ugly numeric errors later).
set "PORTNUM=0%PORT%"
set "PORTCHK=!PORTNUM!"
for /f "delims=0123456789" %%i in ("!PORTNUM!") do set "PORTCHK="
if not defined PORTCHK (
    echo [CTF Master] ERROR: PORT="%PORT%" is not numeric. Set it to a valid port like 8788.
    goto :fail
)
set /a PORT=!PORTNUM! 2>nul

echo [CTF Master] Dashboard will run at: http://localhost:%PORT%/dashboard/index.html
echo [CTF Master] (root URL redirects to canonical dashboard URL)
echo [CTF Master] ^(bound to 127.0.0.1 only - not exposed to your LAN^)
echo.

rem ------------------------------------------------------------------ node ---
where node >nul 2>nul
if %errorlevel% neq 0 goto :pynode

rem Do NOT open the browser yet - the server may not be up. We open it once the
rem server is listening (see below via a quick background-URL check).
echo [CTF Master] Starting with Node - tools\serve.js - on port %PORT% ...
call node "tools\serve.js"
set "NODEEXIT=!errorlevel!"
if "!NODEEXIT!"=="0" goto :ok
echo.
echo [CTF Master] Node server exited with code !NODEEXIT!.
echo [CTF Master] If it says the port is in use, stop the other instance or
echo [CTF Master] pick another port:  set PORT=8899  then rerun this launcher.
goto :fail

:pynode
echo [CTF Master] Node not found - trying Python fallback.

rem Prefer py.exe (modern launcher), then python.exe.
where py >nul 2>nul
if %errorlevel% equ 0 (
    call py -m http.server %PORT% --bind 127.0.0.1 --directory "!CD!\dashboard"
    goto :stopped
)

where python >nul 2>nul
if %errorlevel% equ 0 (
    call python -m http.server %PORT% --bind 127.0.0.1 --directory "!CD!\dashboard"
    goto :stopped
)

echo [CTF Master] ERROR: neither node.exe, py.exe nor python.exe was found on PATH.
echo [CTF Master] Install Node.js ^(https://nodejs.org^) or Python ^(https://python.org^),
echo [CTF Master] then re-run this launcher.
goto :fail

rem ------------------------------------------------------------------ paths ---
:stopped
set "EXITCODE=!errorlevel!"
if "!EXITCODE!"=="0" goto :ok
echo.
echo [CTF Master] The Python fallback exited with code !EXITCODE!.
echo [CTF Master] It usually means the port is in use. Stop the other instance or
echo [CTF Master] choose another port:  set PORT=8899  then rerun this launcher.
goto :fail

:ok
echo.
echo [CTF Master] Server stopped cleanly.
exit /b 0

:fail
echo.
echo [CTF Master] Dashboard did not start. Fix the message above and retry.
echo [CTF Master] The window will stay open for 15 seconds so you can read the error...
timeout /t 15 /nobreak >nul
exit /b 1
