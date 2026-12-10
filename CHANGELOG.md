# Changelog

All notable changes to **CTF Master** are documented in this file.

## Unreleased (V45: Automatic Live Challenge Reader + Cyber-Intelligence UI Upgrade)

### Added
- **Automatic Live Challenge Reader** (`extension/manifest.json`, `extension/background.js`, `extension/js/live-reader.js`, `extension/js/auto-observer.js`, `extension/js/popup.js`, `extension/options.html`, `extension/js/options.js`):
  - Added user-consented `optional_host_permissions` (`https://*/*`, `http://*/*`) while preserving minimal install-time MV3 `permissions` (`contextMenus`, `activeTab`, `scripting`, `storage`) and zero permanent `host_permissions`.
  - Added SPA route/modal mutation detection (`extension/js/auto-observer.js`) and bounded dynamic extraction (`MutationObserver` wait up to 1.5s) for supported CTF platforms (`CTFd`, `C3iHub`, `HCL`, `DSCI`, `PicoCTF`, `HackTheBox`, `TryHackMe`, `CyberTalents`, `Root-Me`, `CTFtime`, `OverTheWire`, `rCTF`) and user-approved sites.
  - Added visible metadata + attachment + `<pre>`/`<code>` extraction (`codeBlocks`), sensitive URL token stripping, deterministic duplicate import prevention (`shouldSkipDuplicateImport`), automatic `#live?ctx=...` tab reuse/population, enable/pause toggles, per-site Approve/Revoke controls, and manual **Read This Page** + paste fallback.
- **Live Workspace Discoverability & Code Block Support** (`dashboard/js/live-workspace.js`, `shared/ctf-live-copilot.js`):
  - Added 4-area quick-status & jump navigation (`1. Challenge Context`, `2. Solving Copilot`, `3. Evidence & Verification`, `4. Technical Workspace`), explicit auto-import status banner, loading indicator during local file analysis, and captured `codeBlocks` snippet cards with one-click **Send to Artifact**.

### Changed
- **Cyber-Intelligence Dark Glass Redesign & Dark Native Inputs** (`dashboard/css/style.css`, `extension/css/popup.css`, `dashboard/js/app.js`):
  - Enforced `color-scheme: dark` and explicit dark styling across `<select>`, `<option>`, `<optgroup>`, numeric/file inputs, placeholders, and scrollbars across both dashboard and extension surfaces.
  - Upgraded the backdrop with subtle restrained ambient aura (`prefers-reduced-motion` guarded), electric cyan/violet/emerald accents, and synced Home category chart colors.
- **Regression Coverage** (`tools/test-extension-runtime.js`, `tools/test-dashboard.js`, `tools/test-live-copilot.js`):
  - Expanded automated coverage to `606` checks across `12` suites in parity between `npm test` and `tools/run-tests.bat`.

## Unreleased (Live CTF Solving Platform & Glassy Dashboard V44)

### Added
- **Live Solving Copilot & Flag Verification Engine** (`shared/ctf-live-copilot.js`):
  - Local deterministic engine built atop `CTFCore`, `CTFMagic`, `CTFSolver`, `CTFChallengeSolver`, and `CTFPlaybooks` with explicit local-only transparency (no external AI calls or automatic flag submission).
  - Supports 9 CTF categories (`Cryptography`, `Digital Forensics`, `Steganography`, `Web Security`, `Reverse Engineering`, `OSINT`, `Binary Exploitation`, `Network Analysis`, `Miscellaneous`), gap detection, follow-up prompts, file-byte summarization, and strict 4-state flag verification (`Candidate`, `Format checked`, `Evidence supported`, `Verified by competition platform`).
- **4-Panel Live CTF Workspace (`#live`)** (`dashboard/js/live-workspace.js`, `dashboard/index.html`):
  - Left: **Challenge Context** (editable metadata, attached file magic/string inspection, clipboard/JSON/`#live?ctx=...` import).
  - Center: **Solving Copilot** (classification signals, missing-info prompts, step-by-step progress checklist, recommended CLI commands, follow-up clues).
  - Right: **Evidence & Verification** (format & evidence scoring, manual candidate tester, explicit user-controlled platform verification toggle, collected evidence feed, Save to Challenge Tracker).
  - Bottom: **Technical Workspace** tabs for Decoder & Tool Outputs, File Forensics & Strings, and Investigation Logs & History.
- **Category Statistics Chart & Real-Time Challenge Search/Filter** (`dashboard/js/app.js`, `dashboard/css/style.css`):
  - Pure-SVG donut + proportional category breakdown chart on Command Center (`#home`) with honest empty state and click-to-filter navigation.
  - Real-time search input, category quick-filter chips, difficulty/status filters, live result counter, and clear-filters control directly above the Challenge Tracker list.
- **Extension Live Page Reader** (`extension/js/live-reader.js`, `extension/popup.html`, `extension/js/popup.js`, `extension/css/popup.css`):
  - User-initiated active-tab extraction of visible challenge context (title, competition cues, points, difficulty, flag format, hints, file links) without touching cookies, tokens, storage, or password inputs; retains minimal MV3 permissions (`contextMenus`, `activeTab`, `scripting`, `storage`), gracefully refuses restricted browser URLs, and includes manual text fallback + direct `#live?ctx=...` handoff.
- **Regression Coverage** (`tools/test-live-copilot.js`, `tools/test-dashboard.js`, `tools/test-extension-runtime.js`, `package.json`, `tools/run-tests.bat`):
  - Expanded test coverage to `585` checks across `12` suites in strict parity between `npm test` and `tools/run-tests.bat`.

## Unreleased (V1.2 Hardening)

### Added
- **Accessible Modal Focus Management & Strict ARIA** (`dashboard/js/app.js`, `dashboard/js/report-export.js`, `dashboard/css/style.css`, `dashboard/index.html`):
  - Added cyclic `Tab` / `Shift+Tab` focus trapping, `focusin` escape guard, automatic saving and restoration of triggering `document.activeElement`, and background `#app` `inert` + `aria-hidden="true"` locking while modals are open (including safe handling for zero-focusable modals, replaced modals, `dismissible: false`, and detached trigger nodes).
  - Enforced strict WAI-ARIA dialog/alertdialog semantics (`role="alertdialog"` + `aria-describedby` on `showConfirmDialog`, `aria-describedby` live summary linkage + keyboard-scrollable preview on `openReportModal`, mutually exclusive `aria-labelledby` vs `aria-label`, per-toast `aria-live="assertive|polite"` + `aria-atomic="true"`, `.modal-dialog:focus-visible` ring, and `lang="en"` + nav landmark label).
- **Safe Download Resource Cleanup** (`dashboard/js/app.js`, `dashboard/js/forensics-view.js`, `dashboard/js/report-export.js`):
  - Added centralized `UI.downloadBlob` helper for Settings JSON backups, Forensics offset extractions, and Markdown/PDF exports with temporary anchor cleanup, delayed `URL.revokeObjectURL` (avoiding premature revocation), and non-blocking error reporting.
- **Regression Coverage** (`tools/test-dashboard.js`, `tools/test-report.js`, `tools/test-extension-runtime.js`, `tools/run-tests.bat`):
  - Expanded test coverage to `526` automated checks across `11` suites (`dashboard-UI` `53`, `report` `32`, `extension-runtime` `66`), mirrored across `npm test` and `tools/run-tests.bat`.

### Changed
- **Extension Non-Blocking Notifications, ARIA & Clipboard Safety** (`extension/js/options.js`, `extension/js/toolkit.js`, `extension/popup.html`, `extension/analyzer.html`, `extension/options.html`):
  - Replaced all native `alert()` calls in `options.js` with accessible inline `.flash` banners (`role="alert"` / `role="status"`, assertive/polite `aria-live`, `aria-atomic="true"`) and `chrome.runtime.lastError` handling.
  - Replaced `alert(JSON.stringify(result, null, 2))` in Question Solver and Challenge Solver with an inline collapsible raw-JSON `.card` (`pre.out` + `Copy JSON`) and `aria-expanded` toggle, added `tablist`/`tab`/`aria-selected`/`tabpanel` ARIA roles, `lang="en"` / popup `<title>`, and async clipboard rejection handling (`Failed` indicator without unhandled promise rejections).

## V1.1 (V43 Baseline)

### Added
- **Countdown Timer & Stopwatch Widget** (`dashboard/js/timer-widget.js`):
  - Timestamp-accurate countdown timer (`15m`, `30m`, `1h`, `2h`, `4h` presets, custom H/M/S duration, `+5m` extension, optional Web Audio completion chime) and challenge stopwatch (lap/split recording, challenge linking, one-click solve-time logging to challenge notes).
  - Persistent `localStorage` state (`ctfm_timer_v1`) immune to tab throttling and page reloads, plus a compact **Live Timers** sidebar monitor visible across all dashboard tabs.
- **Solved Challenges Markdown & PDF Report Export** (`dashboard/js/report-export.js`):
  - Zero-dependency `.md` writeup generator and standards-compliant multi-page PDF 1.4 binary generator (`CTFReport.buildMarkdown`, `CTFReport.buildPdfBytes`).
  - Scope selector (`Solved only` / `All`), event filter, flag redaction toggle, Markdown table/fence escaping, `http(s)` URL validation, and live preview modal accessible from **Challenges** and **Settings & Data**.
- **Iframe-Safe Non-Blocking UI** (`dashboard/js/app.js`, `dashboard/js/hex-viewer.js`):
  - Added reusable `UI.showToast`, `UI.showSuccess`, `UI.showError`, `UI.showWarning`, `UI.dismissNotification`, `UI.showModal`, and `UI.showConfirmDialog`.
  - Replaced all native `alert()` and `confirm()` calls in the dashboard (`app.js` and `hex-viewer.js`).
- **Node Runtime & Test Parity**:
  - Added `server.js`, `package.json`, `metadata.json`, `.env.example`, and `ALLOW_IFRAME` opt-in support in `tools/serve.js`.
  - Added `tools/test-timer.js` (`28` checks) and `tools/test-report.js` (`27` checks), expanded `tools/test-dashboard.js` (`28` checks), and updated `tools/run-tests.bat` to match `npm test` (`11` suites, `474` checks).

### Changed
- **Glassy Dashboard V43** (`dashboard/css/style.css`):
  - Upgraded the dashboard stylesheet to frosted dark glassmorphism with `backdrop-filter` blur, luminous hairline borders, subtle compositor-only card/modal entry animations, restrained cyan/blue/violet/emerald accents, and `@media (prefers-reduced-motion: reduce)` support.

## v1.0.0 — 2026-09-10

- Initial release of CTF Master browser extension (MV3) and local zero-dependency dashboard (`tools/serve.js`, `shared/`, `dashboard/`, `extension/`).
- Included Smart Analyzer, Challenge Tracker, Command Builder, Guided Playbooks, Decoder/Hash/JWT/XOR/Stego Labs, Hex Viewer, File Forensics, Auto Solver, Question Solver, and 404 automated checks.
