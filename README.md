# CTF Master

A master-level CTF solving toolkit: **browser extension** (works alongside any CTF site) + **local dashboard** (challenge tracker, full tool labs, forensics). Zero dependencies, zero build step, everything runs locally.

> For use on **authorized** CTF competitions and practice platforms only.

---

## Quick start

### Dashboard
```
Double-click  start-dashboard.bat        → http://localhost:8788/
```
(Uses Node if available, falls back to Python. You can also just open `dashboard/index.html` directly — only SHA-384/512 hashing needs the server.)

### Browser extension (Chrome / Edge / Brave)
1. Open `chrome://extensions` (or `edge://extensions`)
2. Enable **Developer mode** (toggle, top-right)
3. Click **Load unpacked** → select the `extension/` folder
4. Pin "CTF Master" to your toolbar

---

## What you get

### Extension
| Feature | How |
|---|---|
| Instant analysis | Select text on any page → right-click → *Analyze in CTF Master* |
| Page flag scanner | Right-click anywhere → *Scan page for flags* |
| Auto-detect | Base64/hex/binary/Base32/morse/Baconian/URL/HTML/Caesar + zero-width & whitespace stego |
| Codec toolbox | Base64/32/58/Ascii85, hex/bin/dec/oct, URL, HTML entities |
| Ciphers | Caesar sweep (scored), ROT47, Atbash, Vigenère, Rail fence, A1Z26, Baconian, Morse |
| Hashes | MD5/SHA-1/SHA-256 compute + wordlist cracking + hash type identification |
| JWT | Decode header/payload, expiry check, vuln hints (alg=none, kid injection…) |
| XOR | Keyed XOR + scored single-byte brute force |
| Payloads | SQLi/XSS/SSTI/LFI/NoSQL/XXE/SSRF/cmd-injection quick copy |

Right-click menu also works with no selection: *Scan page for flags* grabs page text and hunts flag patterns (`flag{}`, `picoCTF{}`, custom regex from Settings).

### Dashboard
- **Smart Analyzer** — paste a challenge description: get instant categorization (Web/Crypto/Forensics/Rev/Pwn/OSINT/Misc), difficulty estimate (Easy → Master), suggested tools, prioritized attack plan with one-click log to tracker.
- **Challenge Tracker** — every challenge by event/category/difficulty/status with notes, flags, links, search/filters, progress bars per difficulty, JSON export/import.
- **Command Builder** — describe your target → auto-generated, categorized shell commands for nmap, gobuster, ffuf, sqlmap, steghide, zsteg, volatility, hashcat, pwntools and more. Platform presets (HTB, THM, Pico).
- **Guided Playbooks** — ordered methodology checklists for 7 categories × 4 difficulties (28 paths). Check steps off as you clear them; state is saved.
- **Decoder Lab** — auto-detect + every codec + Caesar sweep + frequency analysis with Index of Coincidence.
- **Hash/JWT Lab**, **XOR Lab**, **Stego Tools** (zero-width + whitespace encode/decode).
- **Hex Viewer** — interactive byte inspector: offset/hex/ASCII grid, search (hex or ASCII), jump-to-offset, known-signature highlighting, per-byte inspector (decimal/hex/binary/LE32/char), file drop.
- **Forensics** — drop any file: magic-byte ID, binwalk-style embedded signature scan with extraction, PNG chunk/JPEG segment parsers, ZIP entry listing, entropy profile, strings with suspicious-match highlighting.
- **Payloads & Cheatsheets** — privesc one-liners, ports table, hash format ID card, workflow discipline.

---

## Project layout
```
ctf-master/
├── extension/          # MV3 browser extension (load unpacked)
│   ├── manifest.json
│   ├── background.js   # context menus + page scanning
│   ├── popup.html/js   # quick toolbox (6 tabs)
│   ├── analyzer.html   # full-page version for big inputs
│   └── options.html    # custom flag regexes + dashboard URL
├── dashboard/          # local web app
│   ├── index.html
│   └── js/             # store + views (analyzer, commands, hex, labs, forensics…)
├── shared/             # core engine used by BOTH
│   ├── ctf-core.js     # codecs/ciphers/hashes/xor/stego/detection
│   ├── magics.js       # file signatures + forensics parsers
│   ├── payloads.js     # payload reference
│   ├── playbooks.js    # guided solving paths data
│   └── wordlists.js    # built-in crack wordlist
├── tools/serve.js      # tiny static server (port 8788)
└── tools/test-core.js  # 83 unit tests (run: node tools/test-core.js)
```

## Notes & limits
- Hash cracking is dictionary-based against the built-in list (or paste your own) — for real work pipe hashes into `hashcat`/`john` with rockyou.
- SHA-384/512 need WebCrypto: open the dashboard through `start-dashboard.bat`, or use the extension pages.
- All challenge data stays in your browser's localStorage — use Settings → Export before clearing browser data.
