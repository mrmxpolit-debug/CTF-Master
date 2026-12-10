/* Regression and unit tests for the Countdown Timer & Stopwatch widget.
   Tests formatting, timestamp-accurate countdown/stopwatch math, laps,
   persistence, prototype-pollution safety, and DOM rendering with app.js.
   Run: node tools/test-timer.js
*/
'use strict';
const path = require('path');

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? ' -> ' + extra : ''); }
}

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
    this.value = '';
    this.placeholder = '';
    this.disabled = false;
    this.parentNode = null;
  }
  set innerHTML(v) { this._innerHTML = String(v); if (v === '') this.children = []; }
  get innerHTML() { return this._innerHTML; }
  set textContent(v) { this._text = String(v); }
  get textContent() { return this._text; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); c.parentNode = null; }
  insertBefore(c) { c.parentNode = this; this.children.unshift(c); return c; }
  querySelector(sel) {
    if (sel.startsWith('.')) {
      const cls = sel.slice(1);
      for (const c of this.children) {
        if ((c.className || '').split(/\s+/).includes(cls)) return c;
        const found = c.querySelector ? c.querySelector(sel) : null;
        if (found) return found;
      }
    }
    return null;
  }
  querySelectorAll() { return []; }
  addEventListener() {}
}

let storage = {};
const localStorage = {
  getItem: (k) => (k in storage ? storage[k] : null),
  setItem: (k, v) => { storage[k] = String(v); },
  removeItem: (k) => { delete storage[k]; }
};

const navEl = new El('nav');
const mainEl = new El('main');
global.window = global;
global.localStorage = localStorage;
global.document = {
  createElement: (t) => new El(t),
  getElementById: (id) => (id === 'nav' ? navEl : id === 'main' ? mainEl : new El('div')),
  addEventListener: () => {}
};
try { Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: () => Promise.resolve() } }, configurable: true }); } catch (e) {}
global.location = { hash: '#home' };
global.addEventListener = () => {};

require(path.resolve(__dirname, '../shared/ctf-core.js'));
require(path.resolve(__dirname, '../dashboard/js/store.js'));
require(path.resolve(__dirname, '../dashboard/js/timer-widget.js'));
require(path.resolve(__dirname, '../dashboard/js/app.js'));

const Timer = global.window.CTFTimer;
ok('CTFTimer global defined', !!Timer && typeof Timer.renderWidget === 'function');

// ---- formatDuration ----
ok('formatDuration 0s', Timer.formatDuration(0, false) === '00:00:00');
ok('formatDuration 90s', Timer.formatDuration(90000, false) === '00:01:30');
ok('formatDuration 3661s', Timer.formatDuration(3661000, false) === '01:01:01');
ok('formatDuration tenths', Timer.formatDuration(12500, true) === '00:00:12.5');
ok('formatDuration ceils partial countdown second', Timer.formatDuration(1200, false) === '00:00:02');

// ---- Countdown lifecycle ----
Timer.setCountdownDuration(60000, 'Web Pwn Sprint');
ok('countdown duration set', Timer.getCountdownRemaining(1000) === 60000);
ok('countdown status ready', Timer.getCountdownStatus(1000).key === 'ready');

Timer.startCountdown(10000);
ok('countdown remaining after 15s', Timer.getCountdownRemaining(25000) === 45000);
ok('countdown status running', Timer.getCountdownStatus(25000).key === 'running');
ok('countdown status low under threshold', Timer.getCountdownStatus(65000).key === 'low');
ok('countdown status expired at end', Timer.getCountdownStatus(70000).key === 'expired');
ok('countdown clamps at 0', Timer.getCountdownRemaining(90000) === 0);

Timer.pauseCountdown(30000);
ok('countdown paused preserves remaining', Timer.getCountdownRemaining(50000) === 40000);
ok('countdown status paused', Timer.getCountdownStatus(50000).key === 'paused');

Timer.addCountdownTime(300000, 50000);
ok('addCountdownTime adds 5m', Timer.getCountdownRemaining(50000) === 340000);

Timer.resetCountdown();
ok('resetCountdown restores duration', Timer.getCountdownRemaining() === 340000);

// ---- Stopwatch lifecycle + laps ----
Timer.resetStopwatch();
ok('stopwatch starts at 0', Timer.getStopwatchElapsed(1000) === 0);
Timer.startStopwatch(1000);
ok('stopwatch advances by elapsed', Timer.getStopwatchElapsed(6500) === 5500);
const lap1 = Timer.lapStopwatch('Found SQLi', 6500);
ok('lap 1 split and total', lap1.id === 1 && lap1.elapsedMs === 5500 && lap1.splitMs === 5500);
const lap2 = Timer.lapStopwatch('Extracted flag', 10000);
ok('lap 2 split delta', lap2.id === 2 && lap2.elapsedMs === 9000 && lap2.splitMs === 3500);

Timer.pauseStopwatch(12000);
ok('stopwatch paused freezes elapsed', Timer.getStopwatchElapsed(99000) === 11000);
Timer.startStopwatch(200000);
ok('stopwatch resumes from paused elapsed', Timer.getStopwatchElapsed(204000) === 15000);

// ---- Persistence & prototype pollution safety ----
const savedRaw = localStorage.getItem('ctfm_timer_v1');
ok('timer state persisted to localStorage', typeof savedRaw === 'string' && savedRaw.indexOf('Extracted flag') >= 0);

storage.ctfm_timer_v1 = JSON.stringify({
  countdown: { durationMs: 120000, remainingMs: 60000, running: false, label: '<img src=x>', __proto__: { polluted: true } },
  stopwatch: { elapsedMs: 5000, running: false, laps: [{ id: 1, elapsedMs: 5000, splitMs: 5000, note: '<script>alert(1)</script>' }] }
});
Timer.reload();
ok('prototype pollution stripped on reload', ({}).polluted === undefined);
ok('reloaded remainingMs preserved', Timer.getCountdownRemaining() === 60000);

// ---- DOM mounting via app.js ----
ok('sidebar mini timer mounted in nav', !!navEl.querySelector('.nav-timer'));
ok('home timer grid mounted in main', !!mainEl.querySelector('.timer-grid'));

console.log('\n' + pass + ' passed, ' + fail + ' failed (timer widget tests)');
process.exit(fail ? 1 : 0);
