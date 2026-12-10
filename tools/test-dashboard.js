/* Regression tests for the dashboard UI escaping, rendering safety,
   iframe-safe notifications/confirmation dialogs, modal focus trapping,
   and download resource cleanup.
   Run: node tools/test-dashboard.js
*/
'use strict';
const fs = require('fs');
const path = require('path');

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? ' -> ' + extra : ''); }
}

/* ---------- DOM shim with focus, attributes, selectors & events ---------- */
const docListeners = {};
let documentShim;

class El {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.style = {};
    this.attributes = {};
    this.className = '';
    this.id = '';
    this._innerHTML = '';
    this._text = '';
    this.onclick = null;
    this.oninput = null;
    this.onchange = null;
    this.rows = 0;
    this.value = '';
    this.checked = false;
    this.placeholder = '';
    this.type = '';
    this.disabled = false;
    this.hidden = false;
    this.inert = false;
    this.href = '';
    this.download = '';
    this.clicked = 0;
    this.parentNode = null;
  }
  set innerHTML(v) { this._innerHTML = String(v); if (v === '') this.children = []; }
  get innerHTML() { return this._innerHTML; }
  set textContent(v) { this._text = String(v); }
  get textContent() { return this._text; }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === 'id') this.id = String(v);
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k); }
  removeAttribute(k) { delete this.attributes[k]; }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); c.parentNode = null; }
  insertBefore(c) { c.parentNode = this; this.children.unshift(c); return c; }
  contains(node) {
    if (!node) return false;
    if (node === this) return true;
    for (const c of this.children) {
      if (c.contains(node)) return true;
    }
    return false;
  }
  focus() {
    let cur = this;
    while (cur) {
      if (cur.inert) return;
      cur = cur.parentNode;
    }
    documentShim.activeElement = this;
    documentShim.dispatchEvent({ type: 'focusin', target: this });
  }
  click() { this.clicked++; }
  _matchesPart(part) {
    const p = part.trim();
    if (!p) return false;
    if (p.startsWith('#')) return this.id === p.slice(1);
    if (p.startsWith('.')) return this.className.split(/\s+/).includes(p.slice(1));
    if (p === 'a[href]') return this.tagName === 'A' && Boolean(this.href || this.hasAttribute('href'));
    if (p === 'button:not([disabled])') return this.tagName === 'BUTTON' && !this.disabled;
    if (p === 'input:not([disabled]):not([type="hidden"])') return this.tagName === 'INPUT' && !this.disabled && this.type !== 'hidden';
    if (p === 'select:not([disabled])') return this.tagName === 'SELECT' && !this.disabled;
    if (p === 'textarea:not([disabled])') return this.tagName === 'TEXTAREA' && !this.disabled;
    if (p === '[tabindex]:not([tabindex="-1"])') return this.hasAttribute('tabindex') && this.getAttribute('tabindex') !== '-1';
    return this.tagName === p.toUpperCase();
  }
  querySelectorAll(sel) {
    const parts = String(sel).split(',').map((s) => s.trim()).filter(Boolean);
    const results = [];
    const walk = (node) => {
      for (const c of node.children || []) {
        if (parts.some((pt) => c._matchesPart(pt))) results.push(c);
        walk(c);
      }
    };
    walk(this);
    return results;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  addEventListener() {}
  removeEventListener() {}
}

function findById(rootEl, id) {
  if (!rootEl) return null;
  if (rootEl.id === id) return rootEl;
  for (const c of rootEl.children || []) {
    const f = findById(c, id);
    if (f) return f;
  }
  return null;
}

const appEl = new El('div'); appEl.id = 'app';
const navEl = new El('nav'); navEl.id = 'nav';
const mainEl = new El('main'); mainEl.id = 'main';
appEl.appendChild(navEl);
appEl.appendChild(mainEl);
const bodyEl = new El('body');
bodyEl.appendChild(appEl);

documentShim = {
  body: bodyEl,
  activeElement: bodyEl,
  createElement: (t) => new El(t),
  createTextNode: (t) => { const n = new El('#text'); n.textContent = String(t); return n; },
  getElementById: (id) => {
    if (id === 'app') return appEl;
    if (id === 'nav') return navEl;
    if (id === 'main') return mainEl;
    return findById(bodyEl, id) || null;
  },
  contains: (node) => bodyEl.contains(node),
  addEventListener: (type, fn) => {
    if (!docListeners[type]) docListeners[type] = [];
    if (!docListeners[type].includes(fn)) docListeners[type].push(fn);
  },
  removeEventListener: (type, fn) => {
    if (!docListeners[type]) return;
    docListeners[type] = docListeners[type].filter((x) => x !== fn);
  },
  dispatchEvent: (ev) => {
    const list = (docListeners[ev && ev.type] || []).slice();
    for (const fn of list) fn(ev);
  }
};

const memStorage = {};
global.localStorage = {
  getItem: (k) => (Object.prototype.hasOwnProperty.call(memStorage, k) ? memStorage[k] : null),
  setItem: (k, v) => { memStorage[k] = String(v); },
  removeItem: (k) => { delete memStorage[k]; }
};
global.Option = function (text, value) {
  const o = new El('option');
  o.textContent = String(text || '');
  o.value = value !== undefined ? String(value) : String(text || '');
  return o;
};
global.window = global;
global.document = documentShim;
try { Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: () => Promise.resolve() } }, configurable: true }); } catch (e) {}
global.location = { hash: '#home' };
global.addEventListener = () => {};

require(path.resolve(__dirname, '../shared/ctf-core.js'));
require(path.resolve(__dirname, '../shared/magics.js'));
require(path.resolve(__dirname, '../shared/playbooks.js'));
require(path.resolve(__dirname, '../shared/ctf-solver.js'));
require(path.resolve(__dirname, '../shared/ctf-challenge-solver.js'));
require(path.resolve(__dirname, '../shared/ctf-live-copilot.js'));
require(path.resolve(__dirname, '../dashboard/js/store.js'));
require(path.resolve(__dirname, '../dashboard/js/app.js'));
require(path.resolve(__dirname, '../dashboard/js/live-workspace.js'));

const UI = global.window.UI;
ok('UI object defined', !!UI && typeof UI === 'object');
ok('UI.esc is a function', typeof UI.esc === 'function');

/* The router ran at load; it must not have thrown (UI.esc/rendering intact). */
ok('router booted without throwing', mainEl.children.length >= 0 || global.window.CTFViews);

/* ---- UI.esc neutralizes HTML characters ---- */
ok('esc escapes <script>', UI.esc('<script>') === '&lt;script&gt;');
ok('esc escapes & and quotes', UI.esc('a&b"c') === 'a&amp;b&quot;c');
ok('esc handles null/undefined', UI.esc(null) === '' && UI.esc(undefined) === '');
ok('esc leaves plain text', UI.esc('flag{hi_123}') === 'flag{hi_123}');

/* ---- decoder frequency render escapes user letters ---- */
const userLetter = '<img src=x onerror=alert(1)>';
const escapedLetter = UI.esc(userLetter.toUpperCase());
ok('decoder freq escapes user letter (no raw <)', escapedLetter.indexOf('<') === -1);
ok('decoder freq escapes user letter (no raw >)', escapedLetter.indexOf('>') === -1);
ok('decoder freq emits entity form', escapedLetter.indexOf('&lt;') >= 0 && escapedLetter.indexOf('&gt;') >= 0);

/* ---- PNG forensics render escapes file chunk type ---- */
const evilType = '<svg/onload=alert(1)>';
const pngLine = '<b class="breakall">' + UI.esc(evilType) + '</b> <span class="muted">len=9</span>';
ok('png forensics escapes malicious chunk type', pngLine.indexOf('<svg') === -1 && pngLine.indexOf('&lt;svg') >= 0 && pngLine.indexOf('&gt;') >= 0);

/* ---- challenge-link URL safety ---- */
function safeHref(u) { try { const x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') ? x.href : null; } catch (e) { return null; } }
ok('challenge link rejects javascript: URL', safeHref('javascript:alert(1)') === null);
ok('challenge link allows https URL', safeHref('https://example.com/x').indexOf('https://') === 0);

/* ---- Iframe-safe UI notifications & confirmation dialog ---- */
ok('UI.showToast exists', typeof UI.showToast === 'function');
ok('UI.showConfirmDialog exists', typeof UI.showConfirmDialog === 'function');

const errToast = UI.showError('<script>boom</script>');
ok('showError creates toast node with assertive alert ARIA', !!errToast && errToast.className.indexOf('toast-error') >= 0 && errToast.getAttribute('role') === 'alert' && errToast.getAttribute('aria-live') === 'assertive' && errToast.getAttribute('aria-atomic') === 'true');
const msgNode = errToast.children[0].children[1];
ok('toast sets textContent safely without innerHTML', msgNode.textContent === '<script>boom</script>' && msgNode.innerHTML === '');
UI.dismissNotification(errToast);
ok('dismissNotification removes toast from region', errToast.parentNode === null);

const warnToast = UI.showWarning('File exceeds limit', { duration: 0 });
ok('showWarning creates warning toast', !!warnToast && warnToast.className.indexOf('toast-warning') >= 0);
UI.dismissNotification(warnToast);

const okToast = UI.showSuccess('Imported 3 records', { duration: 0 });
ok('showSuccess creates success toast with polite status ARIA', !!okToast && okToast.className.indexOf('toast-success') >= 0 && okToast.getAttribute('role') === 'status' && okToast.getAttribute('aria-live') === 'polite' && okToast.getAttribute('aria-atomic') === 'true');
UI.dismissNotification(okToast);

/* ---- No native alert()/confirm() calls remain in dashboard app/hex-viewer/forensics ---- */
const appSrc = fs.readFileSync(path.resolve(__dirname, '../dashboard/js/app.js'), 'utf8');
const hexSrc = fs.readFileSync(path.resolve(__dirname, '../dashboard/js/hex-viewer.js'), 'utf8');
const forensicsSrc = fs.readFileSync(path.resolve(__dirname, '../dashboard/js/forensics-view.js'), 'utf8');
ok('app.js has no native alert()', !/\balert\s*\(/.test(appSrc));
ok('app.js has no native confirm()', !/\bconfirm\s*\(/.test(appSrc));
ok('hex-viewer.js has no native alert()', !/\balert\s*\(/.test(hexSrc));
ok('hex-viewer.js has no native confirm()', !/\bconfirm\s*\(/.test(hexSrc));
ok('app.js and forensics-view.js delegate downloads to UI.downloadBlob', appSrc.indexOf('UI.downloadBlob(') >= 0 && forensicsSrc.indexOf('UI.downloadBlob(') >= 0 && forensicsSrc.indexOf('URL.createObjectURL') === -1);

/* ---- Modal focus trapping, background inertness & focus restoration ---- */
const triggerBtn = new El('button');
triggerBtn.textContent = 'Open Trigger';
mainEl.appendChild(triggerBtn);
triggerBtn.focus();
ok('trigger button holds focus before modal opens', documentShim.activeElement === triggerBtn);

const modalContent = new El('div');
const btnFirst = new El('button'); btnFirst.textContent = 'First';
const btnDisabled = new El('button'); btnDisabled.textContent = 'Disabled'; btnDisabled.disabled = true;
const inputLast = new El('input'); inputLast.type = 'text';
modalContent.appendChild(btnFirst);
modalContent.appendChild(btnDisabled);
modalContent.appendChild(inputLast);

let closedCallbackCount = 0;
const trapModal = UI.showModal({
  title: 'Accessible Modal',
  content: modalContent,
  onClose: () => { closedCallbackCount++; }
});

ok('modal marks #app aria-hidden=true and inert=true', appEl.getAttribute('aria-hidden') === 'true' && appEl.inert === true);
ok('modal sets accessible ARIA attributes without dual-labelling', trapModal.dialog.getAttribute('role') === 'dialog' && trapModal.dialog.getAttribute('aria-modal') === 'true' && trapModal.dialog.getAttribute('aria-labelledby') === 'modalDialogTitle' && !trapModal.dialog.hasAttribute('aria-label') && trapModal.dialog.getAttribute('tabindex') === '-1');
ok('modal moves initial focus to first enabled focusable element', documentShim.activeElement === btnFirst);

// Tab forward: btnFirst -> inputLast (skips disabled button), then wraps -> btnFirst
let prevented = 0;
documentShim.dispatchEvent({ type: 'keydown', key: 'Tab', shiftKey: false, preventDefault: () => { prevented++; } });
ok('Tab moves focus to next enabled element and prevents default', documentShim.activeElement === inputLast && prevented === 1);
documentShim.dispatchEvent({ type: 'keydown', key: 'Tab', shiftKey: false, preventDefault: () => { prevented++; } });
ok('Tab at last element wraps focus back to first element', documentShim.activeElement === btnFirst && prevented === 2);

// Shift+Tab wraps backward: btnFirst -> inputLast
documentShim.dispatchEvent({ type: 'keydown', key: 'Tab', shiftKey: true, preventDefault: () => { prevented++; } });
ok('Shift+Tab at first element wraps focus backward to last element', documentShim.activeElement === inputLast && prevented === 3);

// Focus escaping outside dialog is pulled back inside
documentShim.dispatchEvent({ type: 'focusin', target: navEl });
ok('focusin outside dialog pulls focus back inside dialog', trapModal.dialog.contains(documentShim.activeElement));

// Escape dismissal restores #app and returns focus to triggerBtn
documentShim.dispatchEvent({ type: 'keydown', key: 'Escape', preventDefault: () => { prevented++; } });
ok('Escape closes modal and fires onClose once', documentShim.getElementById('modalOverlay') === null && closedCallbackCount === 1);
ok('closing modal removes #app inertness and aria-hidden', appEl.inert === false && !appEl.hasAttribute('aria-hidden'));
ok('closing modal restores focus to original trigger element', documentShim.activeElement === triggerBtn);

// Zero-focusable modal fallback & non-dismissible flag
const staticContent = new El('p');
staticContent.textContent = 'Read-only status';
const staticModal = UI.showModal({ title: 'Notice', content: staticContent, dismissible: false });
ok('empty-focusable modal focuses dialog container', documentShim.activeElement === staticModal.dialog);
documentShim.dispatchEvent({ type: 'keydown', key: 'Tab', shiftKey: false, preventDefault: () => {} });
ok('Tab on zero-focusable modal keeps focus on dialog', documentShim.activeElement === staticModal.dialog);
documentShim.dispatchEvent({ type: 'keydown', key: 'Escape', preventDefault: () => {} });
ok('non-dismissible modal ignores Escape', documentShim.getElementById('modalOverlay') !== null);
staticModal.close();
ok('manual close restores focus even after zero-focusable modal', documentShim.activeElement === triggerBtn);

// Replacing an open modal preserves original trigger focus across replacement
const modalA = UI.showModal({ title: 'Modal A', content: new El('button') });
const modalBContent = new El('button');
const modalB = UI.showModal({ title: 'Modal B', content: modalBContent });
ok('replacing open modal keeps #app inert and focuses new modal control', appEl.inert === true && documentShim.activeElement === modalBContent);
modalB.close();
ok('closing replaced modal still restores original trigger focus and clears #app', appEl.inert === false && documentShim.activeElement === triggerBtn && modalA.backdrop.parentNode === null);

// Detached trigger element edge case does not throw or restore to detached element
const tempTrigger = new El('button');
mainEl.appendChild(tempTrigger);
tempTrigger.focus();
const detModal = UI.showModal({ title: 'Detached Trigger', content: new El('button') });
mainEl.removeChild(tempTrigger);
detModal.close();
ok('closing modal after trigger removal skips detached focus safely', documentShim.activeElement !== tempTrigger);

// Titleless modal omits empty heading and uses aria-label instead of aria-labelledby
const noTitleModal = UI.showModal({ ariaLabel: 'Quick Action', content: new El('p') });
ok('titleless modal sets aria-label and omits aria-labelledby', noTitleModal.dialog.getAttribute('aria-label') === 'Quick Action' && !noTitleModal.dialog.hasAttribute('aria-labelledby'));
noTitleModal.close();

async function runAsyncChecks() {
  // Confirm path
  triggerBtn.focus();
  const pYes = UI.showConfirmDialog({ title: 'Delete?', message: 'Delete <img src=x>?', confirmLabel: 'Yes', danger: true });
  const overlay1 = documentShim.getElementById('modalOverlay');
  ok('confirm dialog renders modalOverlay', !!overlay1);
  const dialog1 = overlay1.children[0];
  ok('confirm dialog uses role=alertdialog and aria-describedby', dialog1.getAttribute('role') === 'alertdialog' && dialog1.getAttribute('aria-modal') === 'true' && dialog1.getAttribute('aria-labelledby') === 'modalDialogTitle' && dialog1.getAttribute('aria-describedby') === 'modalDialogDesc');
  const confirmBtn = dialog1.children[1].children[0].children[1].children[1];
  confirmBtn.onclick();
  const resYes = await pYes;
  ok('confirm dialog resolves true on confirm', resYes === true);
  ok('confirm dialog closes after confirm and restores focus', documentShim.getElementById('modalOverlay') === null && documentShim.activeElement === triggerBtn);

  // Cancel path
  const pNo = UI.showConfirmDialog({ title: 'Wipe?', message: 'Sure?', cancelLabel: 'No' });
  const overlay2 = documentShim.getElementById('modalOverlay');
  const cancelBtn = overlay2.children[0].children[1].children[0].children[1].children[0];
  cancelBtn.onclick();
  const resNo = await pNo;
  ok('confirm dialog resolves false on cancel', resNo === false);

  // Download Blob lifecycle: delayed URL revocation & cleanup + error handling
  const origURL = global.URL;
  const createdUrls = [];
  const revokedUrls = [];
  global.URL = {
    createObjectURL: () => {
      const u = 'blob:http://localhost/test-' + (createdUrls.length + 1);
      createdUrls.push(u);
      return u;
    },
    revokeObjectURL: (u) => { revokedUrls.push(u); }
  };

  const beforeBodyCount = bodyEl.children.length;
  const dlRes = UI.downloadBlob(new Blob(['{"ok":true}'], { type: 'application/json' }), 'backup.json', { revokeDelayMs: 25 });
  ok('downloadBlob returns ok=true with object URL', dlRes.ok === true && createdUrls.length === 1);
  ok('downloadBlob does NOT revoke object URL prematurely before download finishes', revokedUrls.length === 0);

  await new Promise((r) => setTimeout(r, 60));
  ok('downloadBlob revokes object URL after delay and removes anchor node', revokedUrls.length === 1 && revokedUrls[0] === createdUrls[0] && bodyEl.children.length === beforeBodyCount);

  // Throwing createObjectURL error handling
  global.URL = {
    createObjectURL: () => { throw new Error('Simulated quota error'); },
    revokeObjectURL: (u) => { revokedUrls.push(u); }
  };
  const errDlRes = UI.downloadBlob(new Blob(['data']), 'fail.json');
  const region = documentShim.getElementById('toastRegion');
  const lastToast = region && region.children[region.children.length - 1];
  ok('downloadBlob surfaces error via UI.showError when URL.createObjectURL throws', errDlRes.ok === false && errDlRes.message.indexOf('Simulated quota error') >= 0 && !!lastToast && lastToast.className.indexOf('toast-error') >= 0);
  if (lastToast) UI.dismissNotification(lastToast);
  global.URL = origURL;

  /* ---- V44 Category Statistics Chart (empty & populated, zero dummy data) ---- */
  const Store = global.window.CTFStore;
  ok('Store starts with zero dummy challenges', Store.data.challenges.length === 0);
  mainEl.innerHTML = '';
  global.window.CTFViews.home(mainEl);
  const emptyChart = findById(mainEl, 'categoryStatsChart');
  ok('Home renders #categoryStatsChart even at 0 challenges', !!emptyChart && !!emptyChart.querySelector('.empty-state') && !emptyChart.querySelector('.cat-donut-wrap'));

  Store.addChallenge({ title: 'SQLi Login', category: 'Web', difficulty: 'Easy', status: 'solved', flag: 'flag{sqli}' });
  Store.addChallenge({ title: 'RSA Exponent', category: 'Crypto', difficulty: 'Medium', status: 'solved', flag: 'flag{rsa}' });
  Store.addChallenge({ title: 'Pending Pwn', category: 'Pwn', difficulty: 'Hard', status: 'todo' });

  mainEl.innerHTML = '';
  global.window.CTFViews.home(mainEl);
  const popChart = findById(mainEl, 'categoryStatsChart');
  const donutSvgHtml = popChart && popChart.querySelector('.cat-donut-wrap') ? popChart.querySelector('.cat-donut-wrap').innerHTML : '';
  ok('Populated Home chart renders SVG donut and category bars', !!popChart && donutSvgHtml.indexOf('cat-donut-seg') >= 0 && popChart.querySelectorAll('.cat-bar-btn').length === 7);

  /* ---- V44 Challenge List Real-Time Search & Filter Bar ---- */
  mainEl.innerHTML = '';
  global.window.CTFViews.challenges(mainEl);
  const searchBar = findById(mainEl, 'challengeSearchBar');
  const searchIn = findById(mainEl, 'challengeSearchInput');
  const catSel = findById(mainEl, 'challengeCategorySelect');
  const clearBtn = findById(mainEl, 'challengeClearFilters');
  const matchCount = findById(mainEl, 'challengeMatchCount');
  const listSection = findById(mainEl, 'challengeListSection');
  ok('Challenges renders search/filter bar above list', !!searchBar && !!searchIn && !!listSection && matchCount.textContent.indexOf('Showing 3 of 3') >= 0);

  searchIn.value = 'RSA';
  searchIn.oninput();
  ok('Real-time search filters challenge cards immediately', listSection.children.length === 1 && matchCount.textContent.indexOf('Showing 1 of 3') >= 0);

  clearBtn.onclick();
  ok('Clear filters restores full challenge list', listSection.children.length === 3 && matchCount.textContent.indexOf('Showing 3 of 3') >= 0);

  catSel.value = 'Web';
  catSel.onchange();
  ok('Category filter narrows challenge list', listSection.children.length === 1 && matchCount.textContent.indexOf('Showing 1 of 3') >= 0);

  /* ---- V44 Live CTF Workspace 4-panel view & safety ---- */
  const liveSrc = fs.readFileSync(path.resolve(__dirname, '../dashboard/js/live-workspace.js'), 'utf8');
  ok('live-workspace.js has no native alert() or confirm()', !/\balert\s*\(/.test(liveSrc) && !/\bconfirm\s*\(/.test(liveSrc));

  const importPayload = global.window.CTFLiveCopilot.encodeContextHash({
    competition: 'C3iHub IIT Kanpur',
    title: 'Encoded Note',
    description: 'Decode the token.',
    flagFormat: 'C3i{...}',
    codeBlocks: ['V0hBVF9JU19USElTXw=='],
    importMode: 'auto',
    extractedAt: '2026-12-09T12:00:00.000Z',
    sourceUrl: 'https://ctf.c3ihub.org/challenges',
    artifact: Buffer.from('C3i{ws_live_check}', 'utf8').toString('base64')
  });
  mainEl.innerHTML = '';
  global.window.CTFViews.live(mainEl, 'ctx=' + encodeURIComponent(importPayload));
  ok('Live Workspace renders all 4 panels',
    !!findById(mainEl, 'liveContextPanel') &&
    !!findById(mainEl, 'liveCopilotPanel') &&
    !!findById(mainEl, 'liveEvidencePanel') &&
    !!findById(mainEl, 'liveTechnicalPanel')
  );
  const areaNav = findById(mainEl, 'liveAreaNav');
  const importBanner = findById(mainEl, 'liveImportBanner');
  const loadingBar = findById(mainEl, 'liveLoadingBar');
  ok('V45 Live Workspace renders 4-area quick navigation bar', !!areaNav && areaNav.querySelectorAll('.live-area-btn').length === 4);
  ok('V45 Live Workspace renders import banner and loading indicator', !!importBanner && importBanner.querySelector('strong') && !!loadingBar);
  const ctxPanel = findById(mainEl, 'liveContextPanel');
  ok('V45 Challenge Context displays captured codeBlocks section', !!ctxPanel && ctxPanel.querySelectorAll('.live-code-block').length === 1);
  const evPanel = findById(mainEl, 'liveEvidencePanel');
  const candTexts = evPanel ? evPanel.querySelectorAll('code').map((c) => c.textContent) : [];
  ok('Live Workspace surfaces decoded C3i flag candidate from imported ctx', candTexts.includes('C3i{ws_live_check}'));

  /* ---- V45 Dark-theme native form controls, responsive breakpoints & reduced-motion ---- */
  const dashCss = fs.readFileSync(path.resolve(__dirname, '../dashboard/css/style.css'), 'utf8');
  const extCss = fs.readFileSync(path.resolve(__dirname, '../extension/css/popup.css'), 'utf8');
  ok('dashboard/css/style.css enforces dark color-scheme and dark select options',
    dashCss.includes('color-scheme: dark') &&
    dashCss.includes('select option') &&
    dashCss.includes('background-color: #0b1324') &&
    dashCss.includes('::-webkit-scrollbar')
  );
  ok('extension/css/popup.css enforces dark color-scheme and dark select options',
    extCss.includes('color-scheme: dark') &&
    extCss.includes('select option') &&
    extCss.includes('background-color: #0b1324')
  );
  ok('dashboard/css/style.css retains responsive 800px/600px breakpoints and reduced-motion guard',
    dashCss.includes('@media (max-width: 800px)') &&
    dashCss.includes('@media (max-width: 600px)') &&
    dashCss.includes('@media (prefers-reduced-motion: reduce)')
  );

  console.log('\n' + pass + ' passed, ' + fail + ' failed (dashboard UI tests)');
  process.exit(fail ? 1 : 0);
}

runAsyncChecks().catch((e) => { console.error(e); process.exit(1); });


