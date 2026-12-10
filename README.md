# CTF Master

A master-level CTF solving toolkit: **browser extension** (works alongside any CTF site) + **local dashboard** (challenge tracker, full tool labs, forensics). Zero dependencies, zero build step, everything runs locally.

> For use on **authorized** CTF competitions and practice platforms only.

---

## Quick start

### Dashboard
```
Double-click  start-dashboard.bat        → http://localhost:8788/dashboard/index.html
# or with npm:
npm run dev                              → http://localhost:3000/dashboard/index.html
```
(Root URL `/` redirects to the canonical dashboard URL. You can also just open `dashboard/index.html` directly — only SHA-384/512 hashing needs the server.)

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
| Automatic Live Challenge Reader | Detects supported or user-approved CTF challenge pages (including dynamic SPA routes/modals), extracts visible titles, descriptions, categories, points, difficulty, hints, flag formats, code blocks, and file links, deduplicates revisits, and auto-populates Dashboard `#live` (with per-site consent via `optional_host_permissions`, enable/pause toggles, and manual `Read This Page` + paste fallback) |
| Codec toolbox | Base64/32/58/Ascii85, hex/bin/dec/oct, URL, HTML entities |
| Ciphers | Caesar sweep (scored), ROT47, Atbash, Vigenère, Rail fence, A1Z26, Baconian, Morse |
| Hashes | MD5/SHA-1/SHA-256 compute + wordlist cracking + hash type identification |
| JWT | Decode header/payload, expiry check, vuln hints (alg=none, kid injection…) |
| XOR | Keyed XOR + scored single-byte brute force |
| Auto Solver | Recursive detection and solving of chained encodings |
| Question Solver | Parses challenge questions, extracts candidate answers and ranks them using evidence |
| Payloads | SQLi/XSS/SSTI/LFI/NoSQL/XXE/SSRF/cmd-injection quick copy |

Right-click menu also works with no selection: *Scan page for flags* grabs page text and hunts flag patterns (`flag{}`, `picoCTF{}`, custom regex from Settings).

### Dashboard
- **4-Panel Live CTF Workspace (`#live`)** — dedicated live competition workspace featuring a top 4-area quick-navigation strip, auto-import status banner, **Challenge Context** (editable fields, captured code blocks, file byte attachment, hash/JSON import), **Solving Copilot** (local deterministic engine across all 9 CTF categories with gap detection, step-by-step plans, follow-up clues, and recommended CLI commands), **Evidence & Verification** (explicit 4-state lifecycle: `Candidate`, `Format checked`, `Evidence supported`, `Verified by competition platform`), and **Technical Workspace** (tool outputs, file forensics/strings, investigation logs & history).
- **Category Statistics Chart & Live Search/Filter Bar** — SVG donut + interactive category distribution bars on Command Center (`#home`), plus a real-time search & category chip filter bar directly above the Challenge Tracker list.
- **Live Countdown Timer & Stopwatch** — timestamp-accurate countdown timer (15m–4h presets, custom duration, `+5m`, optional Web Audio chime) and challenge stopwatch (lap splits, challenge linking, one-click log to challenge notes) on Command Center + persistent sidebar live monitor.
- **Auto Solver & Question Solver** — recursively solve encoding chains; parse structured challenge questions, extract answer candidates and rank results with evidence.
- **Smart Analyzer** — paste a challenge description: get instant categorization (Web/Crypto/Forensics/Rev/Pwn/OSINT/Misc), difficulty estimate (Easy → Master), suggested tools, prioritized attack plan with one-click log to tracker.
- **Challenge Tracker & Writeup Reports** — every challenge by event/category/difficulty/status with notes, flags, links, search/filters, progress bars per difficulty, JSON export/import, plus **Markdown (`.md`) and multi-page PDF (`.pdf`) report export** with live preview and flag redaction.
- **Futuristic Cyber-Intelligence Glass UI (V45)** — dark midnight-navy glassmorphism workspace with explicit dark-themed native inputs/dropdowns (`color-scheme: dark`), subtle ambient glow (`prefers-reduced-motion` compliant), non-blocking toast notifications, and accessible modal dialogs (`Tab`/`Shift+Tab` focus trap, background `inert`/`aria-hidden`, focus restoration, `Escape` dismissal, and zero native `alert()`/`confirm()` dependencies across both the dashboard and MV3 extension).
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
│   ├── background.js   # context menus + automatic challenge reader routing
│   ├── popup.html/js   # Auto-Read controls, Live Page Reader + quick toolbox (9 tabs)
│   ├── analyzer.html   # full-page version for big inputs
│   ├── options.html    # auto-reader origin approvals, custom flag regexes + dashboard URL
│   └── js/
│       ├── auto-observer.js  # SPA & dynamic modal mutation observer (approved sites only)
│       ├── live-reader.js    # safe challenge extractor, duplicate check + manual fallback
│       └── shared/           # packaged copies of canonical shared/ (auto-synced)
├── dashboard/          # local web app
│   ├── index.html
│   ├── css/style.css   # Cyber-Intelligence Glass UI V45 + dark native controls + responsive rules
│   └── js/             # store, timer-widget, report-export, live-workspace, views…
├── shared/             # core engine used by BOTH (canonical source)
│   ├── ctf-core.js          # codecs/ciphers/hashes/xor/stego/detection
│   ├── ctf-live-copilot.js  # local solving copilot, 9 categories, flag verification
│   ├── magics.js            # file signatures + forensics parsers
│   ├── payloads.js          # payload reference
│   ├── playbooks.js         # guided solving paths data
│   └── wordlists.js         # built-in crack wordlist
├── server.js           # Node entry point (0.0.0.0:3000 with iframe preview support)
├── package.json        # npm scripts (dev, start, build, lint, test)
└── tools/
    ├── serve.js                   # local-only static server (bound to 127.0.0.1 by default)
    ├── sync-extension-shared.js   # copies shared/ -> extension/js/shared/
    ├── test-core.js               # core/magics regression + security tests
    ├── test-store.js              # localStorage store safety tests
    ├── test-dashboard.js          # dashboard UI, chart, search & live workspace tests
    ├── test-timer.js              # countdown timer & stopwatch widget tests
    ├── test-report.js             # Markdown & PDF report export tests
    ├── test-server.js             # end-to-end server security tests
    ├── test-extension-runtime.js  # extension dependency + Live Page Reader tests
    ├── test-extension-shared-sync.js  # byte-for-byte sync verification
    ├── test-solver.js             # recursive auto-solver tests
    ├── test-challenge-solver.js   # challenge solver tests
    ├── test-question-solver.js    # question solver tests
    └── test-live-copilot.js       # live solving copilot & flag verification tests
```

Run the full suite with `npm test` or `tools\run-tests.bat` (no npm install needed — zero external dependencies):

```
93 core  +  30 store  +  69 dashboard-UI  +  28 timer  +  32 report  +  27 server-security  +  28 extension-shared-sync  +  94 extension-runtime  +  53 auto-solver  +  63 challenge-solver  +  53 question-solver  +  36 live-copilot  =  606 checks
```

Sync extension shared files manually (explicit maintenance command):
```
node tools\sync-extension-shared.js
```
Verify sync integrity (runs during normal test suite):
```
node tools\test-extension-shared-sync.js
```

## Notes & limits
- Hash cracking is dictionary-based against the built-in list (or paste your own) — for real work pipe hashes into `hashcat`/`john` with rockyou.
- SHA-384/512 need WebCrypto: open the dashboard through `start-dashboard.bat`, or use the extension pages.
- All challenge data stays in your browser's localStorage — use Settings → Export before clearing browser data.

## Security & responsible use
- **Authorization only.** These are offensive tooling (scanning, cracking, payloads, command builder). Only ever use them against systems you own or have explicit written authorization to test. Verify authorization before engaging any target.
- **Local-only server.** `tools/serve.js` binds to `127.0.0.1` by default and is not exposed to your network. LAN binding is opt-in via an explicit `HOST=<ip>` only — intended for isolated lab networks.
- **No telemetry / no network.** Everything runs locally in your browser; no analytics, no SaaS, no outbound calls. User-supplied data never leaves your machine.
- **Input treated as untrusted.** Page text, uploaded files, wordlists, challenge URLs and regex patterns are handled as data, never executed:
  - Challenge links only open for `http`/`https` URLs (`noopener noreferrer`).
  - Payload references and crack results are rendered as text (no `innerHTML`) — no stored/reflected XSS.
  - Stored JSON is sanitized against prototype-pollution (`__proto__`/`constructor`) and schema-validated on import (with confirmation + accepted/rejected counts); corrupt data is backed up, never silently destroyed.
  - Flag-scan regexes from Settings are checked for catastrophic-backtracking (ReDoS) shapes and the scanner caps input length and match count.
  - In-browser file parsing is capped (64 MB) so huge/malformed files can't freeze or exhaust the browser; file parsers are bounds-checked (PNG/JPEG/ZIP).
- **Warnings surfaced in-app** for hostile files, quota/private-mode save failures, and shell-metacharacters in the command builder target fields. The command builder only *copies* commands — it never executes them on your behalf.
