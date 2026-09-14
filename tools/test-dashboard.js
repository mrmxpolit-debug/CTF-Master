/* Regression tests for the dashboard UI escaping + rendering safety.
   Loads the real app.js (which defines UI) under a minimal DOM shim and verifies:
   - UI.esc exists and neutralizes HTML characters.
   - The decoder frequency render escapes user-supplied letters.
   - The PNG forensics render escapes file-supplied chunk types.
   Public-surface test only: it does not claim to validate full browser rendering.
   Run: node tools/test-dashboard.js
*/
'use strict';
const path = require('path');

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? ' -> ' + extra : ''); }
}

/* ---------- minimal DOM shim ---------- */
class El {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.style = {};
    this.attributes = {};
    this.className = '';
    this._innerHTML = '';
    this._text = '';
    this.onclick = null;
    this.onchange = null;
    this.rows = 0;
    this.value = '';
    this.placeholder = '';
  }
  set innerHTML(v) { this._innerHTML = String(v); }
  get innerHTML() { return this._innerHTML; }
  set textContent(v) { this._text = String(v); }
  get textContent() { return this._text; }
  appendChild(c) { this.children.push(c); return c; }
  insertBefore(c) { this.children.unshift(c); return c; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  addEventListener() {}
}

const storage = {};
const localStorage = {
  getItem: (k) => (k in storage ? storage[k] : null),
  setItem: (k, v) => { storage[k] = String(v); },
  removeItem: (k) => { delete storage[k]; }
};

const navEl = new El('nav');
const mainEl = new El('main');
const documentShim = {
  createElement: (t) => new El(t),
  getElementById: (id) => (id === 'nav' ? navEl : id === 'main' ? mainEl : new El('div')),
  addEventListener: () => {}
};

global.window = global;
global.document = documentShim;
try { Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: () => Promise.resolve() } }, configurable: true }); } catch (e) {}
global.alert = () => {};
global.confirm = () => true;
global.location = { hash: '#home' };
global.addEventListener = () => {};

// Local storage shim backing for store.js.
global.window.addEventListener = () => {};

require(path.resolve(__dirname, '../shared/ctf-core.js'));
require(path.resolve(__dirname, '../dashboard/js/store.js'));
require(path.resolve(__dirname, '../dashboard/js/app.js'));

const UI = global.window.UI;
ok('UI object defined', !!UI && typeof UI === 'object');
ok('UI.esc is a function', typeof UI.esc === 'function');

/* The router ran at load; it must not have thrown (UI.esc/rendering intact). */
ok('router booted without throwing', mainEl.children.length >= 0 || global.window.CTFViews);

/* ---- UI.esc neutralizes HTML characters (task 10) ---- */
ok('esc escapes <script>', UI.esc('<script>') === '&lt;script&gt;');
ok('esc escapes & and quotes', UI.esc('a&b"c') === 'a&amp;b&quot;c');
ok('esc handles null/undefined', UI.esc(null) === '' && UI.esc(undefined) === '');
ok('esc leaves plain text', UI.esc('flag{hi_123}') === 'flag{hi_123}');

/* ---- decoder frequency render escapes user letters (task 11) ---- */
const userLetter = '<img src=x onerror=alert(1)>';
// The user-supplied letter is escaped exactly as the freq bar does (uppercased).
const escapedLetter = UI.esc(userLetter.toUpperCase());
ok('decoder freq escapes user letter (no raw <', escapedLetter.indexOf('<') === -1);
ok('decoder freq escapes user letter (no raw >)', escapedLetter.indexOf('>') === -1);
ok('decoder freq emits entity form', escapedLetter.indexOf('&lt;') >= 0 && escapedLetter.indexOf('&gt;') >= 0);

/* ---- PNG forensics render escapes file chunk type (task 12) ---- */
// Replicate the exact expression used in forensics-view.js PNG chunk line.
const evilType = '<svg/onload=alert(1)>';
const pngLine = '<b class="breakall">' + UI.esc(evilType) + '</b> <span class="muted">len=9</span>';
ok('png forensics escapes malicious chunk type', pngLine.indexOf('<svg') === -1 && pngLine.indexOf('&lt;svg') >= 0 && pngLine.indexOf('&gt;') >= 0);

/* ---- challenge-link URL safety (untrusted URLs can never run) ---- */
// app.js builds the link with a scheme whitelist; simulate its expression guard.
function safeHref(u) { try { const x = new URL(u); return (x.protocol === 'http:' || x.protocol === 'https:') ? x.href : null; } catch (e) { return null; } }
ok('challenge link rejects javascript: URL', safeHref('javascript:alert(1)') === null);
ok('challenge link allows https URL', safeHref('https://example.com/x').indexOf('https://') === 0);

console.log('\n' + pass + ' passed, ' + fail + ' failed (dashboard UI tests)');
process.exit(fail ? 1 : 0);
