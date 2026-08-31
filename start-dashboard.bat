@echo off
title CTF Master Dashboard
cd /d "%~dp0"

where node >nul 2>nul
if %errorlevel%==0 (
    echo Starting dashboard server on http://localhost:8788/ ...
    start "" http://localhost:8788/
    node tools\serve.js
    goto :eof
)

where python >nul 2>nul
if %errorlevel%==0 (
    echo Node not found - using Python http.server.
    echo Open http://localhost:8788/dashboard/index.html after it starts.
    start "" http://localhost:8788/dashboard/index.html
    python -m http.server 8788 --bind 127.0.0.1
    goto :eof
)

echo Neither node nor python found - opening files directly.
echo Note: SHA-384/512 hashing needs the local server; everything else works offline.
start "" dashboard\index.html
pause
