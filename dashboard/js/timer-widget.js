/* CTF Master — Countdown Timer & Stopwatch Widget
   Timestamp-based timing (immune to tab throttling and page reloads) with
   localStorage persistence, lap splits, quick presets, challenge linking,
   and a compact sidebar live monitor. */
'use strict';

(function (root) {
  var STORAGE_KEY = 'ctfm_timer_v1';
  var MAX_LABEL_LEN = 120;
  var MAX_NOTE_LEN = 160;
  var MAX_LAPS = 100;
  var MAX_DURATION_MS = 99 * 3600 * 1000 + 59 * 60 * 1000 + 59 * 1000;
  var DEFAULT_DURATION_MS = 30 * 60 * 1000;

  var PRESETS = [
    { label: '15m', ms: 15 * 60 * 1000 },
    { label: '30m', ms: 30 * 60 * 1000 },
    { label: '1h', ms: 60 * 60 * 1000 },
    { label: '2h', ms: 2 * 60 * 60 * 1000 },
    { label: '4h', ms: 4 * 60 * 60 * 1000 }
  ];

  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function stripDangerousKeys(obj) {
    if (Array.isArray(obj)) {
      for (var i = 0; i < obj.length; i++) obj[i] = stripDangerousKeys(obj[i]);
      return obj;
    }
    if (!isPlainObject(obj)) return obj;
    var out = {};
    for (var k in obj) {
      if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
      if (k === '__proto__' || k === 'prototype' || k === 'constructor') continue;
      out[k] = stripDangerousKeys(obj[k]);
    }
    return out;
  }

  function clampInt(n, min, max, fallback) {
    if (typeof n !== 'number' || !isFinite(n)) return fallback;
    var v = Math.floor(n);
    if (v < min) return min;
    if (v > max) return max;
    return v;
  }

  function cleanStr(s, maxLen) {
    return typeof s === 'string' ? s.slice(0, maxLen) : '';
  }

  function defaultState() {
    return {
      countdown: {
        durationMs: DEFAULT_DURATION_MS,
        remainingMs: DEFAULT_DURATION_MS,
        running: false,
        endAt: null,
        label: 'Challenge Sprint',
        challengeId: '',
        sound: true,
        expired: false
      },
      stopwatch: {
        elapsedMs: 0,
        running: false,
        startedAt: null,
        label: '',
        challengeId: '',
        laps: []
      }
    };
  }

  function normalizeState(raw) {
    var def = defaultState();
    var obj = stripDangerousKeys(isPlainObject(raw) ? raw : {});
    var cdRaw = isPlainObject(obj.countdown) ? obj.countdown : {};
    var swRaw = isPlainObject(obj.stopwatch) ? obj.stopwatch : {};

    var dur = clampInt(cdRaw.durationMs, 1000, MAX_DURATION_MS, def.countdown.durationMs);
    var rem = clampInt(cdRaw.remainingMs, 0, MAX_DURATION_MS, dur);
    var cdRunning = Boolean(cdRaw.running);
    var endAt = (cdRunning && typeof cdRaw.endAt === 'number' && isFinite(cdRaw.endAt)) ? cdRaw.endAt : null;
    if (cdRunning && endAt === null) cdRunning = false;

    var swElapsed = clampInt(swRaw.elapsedMs, 0, MAX_DURATION_MS * 10, 0);
    var swRunning = Boolean(swRaw.running);
    var startedAt = (swRunning && typeof swRaw.startedAt === 'number' && isFinite(swRaw.startedAt)) ? swRaw.startedAt : null;
    if (swRunning && startedAt === null) swRunning = false;

    var laps = [];
    if (Array.isArray(swRaw.laps)) {
      for (var i = 0; i < swRaw.laps.length && laps.length < MAX_LAPS; i++) {
        var l = swRaw.laps[i];
        if (!isPlainObject(l)) continue;
        laps.push({
          id: clampInt(l.id, 1, 1000000, laps.length + 1),
          elapsedMs: clampInt(l.elapsedMs, 0, MAX_DURATION_MS * 10, 0),
          splitMs: clampInt(l.splitMs, 0, MAX_DURATION_MS * 10, 0),
          note: cleanStr(l.note, MAX_NOTE_LEN)
        });
      }
    }

    return {
      countdown: {
        durationMs: dur,
        remainingMs: rem,
        running: cdRunning,
        endAt: endAt,
        label: cleanStr(cdRaw.label, MAX_LABEL_LEN) || 'Challenge Sprint',
        challengeId: cleanStr(cdRaw.challengeId, 80),
        sound: cdRaw.sound === undefined ? true : Boolean(cdRaw.sound),
        expired: Boolean(cdRaw.expired)
      },
      stopwatch: {
        elapsedMs: swElapsed,
        running: swRunning,
        startedAt: startedAt,
        label: cleanStr(swRaw.label, MAX_LABEL_LEN),
        challengeId: cleanStr(swRaw.challengeId, 80),
        laps: laps
      }
    };
  }

  function getStorage() {
    try {
      return root.localStorage || null;
    } catch (e) {
      return null;
    }
  }

  function loadState() {
    var ls = getStorage();
    if (!ls) return defaultState();
    try {
      var raw = ls.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      return normalizeState(JSON.parse(raw));
    } catch (e) {
      return defaultState();
    }
  }

  function saveState(st) {
    var ls = getStorage();
    if (!ls) return false;
    try {
      ls.setItem(STORAGE_KEY, JSON.stringify(st));
      return true;
    } catch (e) {
      return false;
    }
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function formatDuration(ms, showTenths) {
    var safe = Math.max(0, Math.floor(ms || 0));
    var totalSeconds = showTenths ? Math.floor(safe / 1000) : Math.ceil(safe / 1000);
    if (!showTenths && safe === 0) totalSeconds = 0;
    var hours = Math.floor(totalSeconds / 3600);
    var mins = Math.floor((totalSeconds % 3600) / 60);
    var secs = totalSeconds % 60;
    var base = pad2(hours) + ':' + pad2(mins) + ':' + pad2(secs);
    if (showTenths) {
      var tenths = Math.floor((safe % 1000) / 100);
      return base + '.' + tenths;
    }
    return base;
  }

  function playChime() {
    try {
      var Ctx = root.AudioContext || root.webkitAudioContext;
      if (!Ctx) return;
      var ctx = new Ctx();
      var now = ctx.currentTime;
      [660, 880, 1100].forEach(function (freq, idx) {
        var osc = ctx.createOscillator();
        var gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, now + idx * 0.14);
        gain.gain.setValueAtTime(0.08, now + idx * 0.14);
        gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.14 + 0.25);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + idx * 0.14);
        osc.stop(now + idx * 0.14 + 0.26);
      });
      setTimeout(function () {
        try { if (ctx.close) ctx.close(); } catch (e) {}
      }, 900);
    } catch (e) { /* audio optional */ }
  }

  var state = loadState();
  var subscribers = [];
  var tickHandle = null;

  function notify() {
    for (var i = 0; i < subscribers.length; i++) {
      try { subscribers[i](state); } catch (e) {}
    }
  }

  function syncTickLoop() {
    var active = state.countdown.running || state.stopwatch.running;
    if (active && !tickHandle) {
      tickHandle = setInterval(function () {
        var now = Date.now();
        if (state.countdown.running && state.countdown.endAt !== null) {
          var rem = state.countdown.endAt - now;
          if (rem <= 0) {
            state.countdown.remainingMs = 0;
            state.countdown.running = false;
            state.countdown.endAt = null;
            state.countdown.expired = true;
            saveState(state);
            if (state.countdown.sound) playChime();
            syncTickLoop();
          }
        }
        notify();
      }, 200);
      if (tickHandle && typeof tickHandle.unref === 'function') tickHandle.unref();
    } else if (!active && tickHandle) {
      clearInterval(tickHandle);
      tickHandle = null;
    }
  }

  function commit(skipNotify) {
    saveState(state);
    syncTickLoop();
    if (!skipNotify) notify();
  }

  var Timer = {
    PRESETS: PRESETS,

    getState: function () {
      return state;
    },

    reload: function () {
      state = loadState();
      syncTickLoop();
      return state;
    },

    formatDuration: formatDuration,

    getCountdownRemaining: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      var cd = state.countdown;
      if (cd.running && cd.endAt !== null) {
        return Math.max(0, cd.endAt - ts);
      }
      return Math.max(0, cd.remainingMs);
    },

    getCountdownStatus: function (now) {
      var cd = state.countdown;
      var rem = this.getCountdownRemaining(now);
      if (rem <= 0) return { key: 'expired', text: 'Time up' };
      if (cd.running) {
        var warnThreshold = Math.min(5 * 60 * 1000, Math.max(15000, Math.floor(cd.durationMs * 0.1)));
        if (rem <= warnThreshold) return { key: 'low', text: 'Low time' };
        return { key: 'running', text: 'Running' };
      }
      if (rem < cd.durationMs) return { key: 'paused', text: 'Paused' };
      return { key: 'ready', text: 'Ready' };
    },

    setCountdownDuration: function (ms, label) {
      var dur = clampInt(ms, 1000, MAX_DURATION_MS, DEFAULT_DURATION_MS);
      state.countdown.durationMs = dur;
      state.countdown.remainingMs = dur;
      state.countdown.running = false;
      state.countdown.endAt = null;
      state.countdown.expired = false;
      if (typeof label === 'string') {
        state.countdown.label = cleanStr(label, MAX_LABEL_LEN) || 'Challenge Sprint';
      }
      commit();
    },

    addCountdownTime: function (deltaMs, now) {
      var ts = typeof now === 'number' ? now : Date.now();
      var current = this.getCountdownRemaining(ts);
      var next = clampInt(current + deltaMs, 1000, MAX_DURATION_MS, current);
      if (next > state.countdown.durationMs) state.countdown.durationMs = next;
      state.countdown.remainingMs = next;
      state.countdown.expired = false;
      if (state.countdown.running) {
        state.countdown.endAt = ts + next;
      }
      commit();
    },

    startCountdown: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      var rem = this.getCountdownRemaining(ts);
      if (rem <= 0) {
        rem = state.countdown.durationMs;
      }
      state.countdown.remainingMs = rem;
      state.countdown.endAt = ts + rem;
      state.countdown.running = true;
      state.countdown.expired = false;
      commit();
    },

    pauseCountdown: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      if (!state.countdown.running) return;
      state.countdown.remainingMs = this.getCountdownRemaining(ts);
      state.countdown.running = false;
      state.countdown.endAt = null;
      commit();
    },

    resetCountdown: function () {
      state.countdown.remainingMs = state.countdown.durationMs;
      state.countdown.running = false;
      state.countdown.endAt = null;
      state.countdown.expired = false;
      commit();
    },

    setCountdownLabel: function (label, challengeId) {
      state.countdown.label = cleanStr(label, MAX_LABEL_LEN) || 'Challenge Sprint';
      if (challengeId !== undefined) state.countdown.challengeId = cleanStr(challengeId, 80);
      commit();
    },

    setCountdownSound: function (enabled) {
      state.countdown.sound = Boolean(enabled);
      commit();
    },

    getStopwatchElapsed: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      var sw = state.stopwatch;
      if (sw.running && sw.startedAt !== null) {
        return Math.max(0, ts - sw.startedAt);
      }
      return Math.max(0, sw.elapsedMs);
    },

    getStopwatchStatus: function () {
      var sw = state.stopwatch;
      if (sw.running) return { key: 'running', text: 'Running' };
      if (sw.elapsedMs > 0) return { key: 'paused', text: 'Paused' };
      return { key: 'ready', text: 'Ready' };
    },

    startStopwatch: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      if (state.stopwatch.running) return;
      state.stopwatch.startedAt = ts - state.stopwatch.elapsedMs;
      state.stopwatch.running = true;
      commit();
    },

    pauseStopwatch: function (now) {
      var ts = typeof now === 'number' ? now : Date.now();
      if (!state.stopwatch.running) return;
      state.stopwatch.elapsedMs = this.getStopwatchElapsed(ts);
      state.stopwatch.running = false;
      state.stopwatch.startedAt = null;
      commit();
    },

    resetStopwatch: function () {
      state.stopwatch.elapsedMs = 0;
      state.stopwatch.running = false;
      state.stopwatch.startedAt = null;
      state.stopwatch.laps = [];
      commit();
    },

    lapStopwatch: function (note, now) {
      var ts = typeof now === 'number' ? now : Date.now();
      var total = this.getStopwatchElapsed(ts);
      var prevTotal = state.stopwatch.laps.length ? state.stopwatch.laps[0].elapsedMs : 0;
      var split = Math.max(0, total - prevTotal);
      var nextId = state.stopwatch.laps.length ? state.stopwatch.laps[0].id + 1 : 1;
      state.stopwatch.laps.unshift({
        id: nextId,
        elapsedMs: total,
        splitMs: split,
        note: cleanStr(note, MAX_NOTE_LEN)
      });
      if (state.stopwatch.laps.length > MAX_LAPS) state.stopwatch.laps.pop();
      commit();
      return state.stopwatch.laps[0];
    },

    clearLaps: function () {
      state.stopwatch.laps = [];
      commit();
    },

    setStopwatchLabel: function (label, challengeId) {
      state.stopwatch.label = cleanStr(label, MAX_LABEL_LEN);
      if (challengeId !== undefined) state.stopwatch.challengeId = cleanStr(challengeId, 80);
      commit();
    },

    subscribe: function (fn) {
      if (typeof fn !== 'function') return function () {};
      subscribers.push(fn);
      return function () {
        subscribers = subscribers.filter(function (f) { return f !== fn; });
      };
    },

    /* ---------- UI rendering helpers ---------- */
    renderMiniWidget: function (navContainer) {
      if (!navContainer) return null;
      var UI = root.UI;
      var existing = navContainer.querySelector ? navContainer.querySelector('.nav-timer') : null;
      if (existing && existing.parentNode) existing.parentNode.removeChild(existing);

      var box = UI.el('div', 'nav-timer');
      var head = UI.el('div', 'nav-timer-head');
      head.appendChild(UI.el('span', 'nav-timer-title', 'Live Timers'));
      var openBtn = UI.el('button', 'nav-timer-open', 'Open');
      openBtn.type = 'button';
      openBtn.onclick = function () { root.location.hash = '#home'; };
      head.appendChild(openBtn);
      box.appendChild(head);

      // Countdown mini row
      var cdRow = UI.el('div', 'nav-timer-row');
      cdRow.appendChild(UI.el('span', 'nav-timer-tag', 'Timer'));
      var cdReadout = UI.el('span', 'nav-timer-val', '');
      var cdBtn = UI.el('button', 'nav-timer-btn', '');
      cdBtn.type = 'button';
      cdBtn.onclick = function () {
        if (state.countdown.running) Timer.pauseCountdown();
        else Timer.startCountdown();
      };
      cdRow.appendChild(cdReadout);
      cdRow.appendChild(cdBtn);
      box.appendChild(cdRow);

      // Stopwatch mini row
      var swRow = UI.el('div', 'nav-timer-row');
      swRow.appendChild(UI.el('span', 'nav-timer-tag', 'Watch'));
      var swReadout = UI.el('span', 'nav-timer-val', '');
      var swBtn = UI.el('button', 'nav-timer-btn', '');
      swBtn.type = 'button';
      swBtn.onclick = function () {
        if (state.stopwatch.running) Timer.pauseStopwatch();
        else Timer.startStopwatch();
      };
      swRow.appendChild(swReadout);
      swRow.appendChild(swBtn);
      box.appendChild(swRow);

      function updateMini() {
        var now = Date.now();
        var cdRem = Timer.getCountdownRemaining(now);
        var cdStatus = Timer.getCountdownStatus(now);
        cdReadout.textContent = formatDuration(cdRem, false);
        cdReadout.className = 'nav-timer-val status-' + cdStatus.key;
        cdBtn.textContent = state.countdown.running ? 'Pause' : 'Start';

        var swElapsed = Timer.getStopwatchElapsed(now);
        var swStatus = Timer.getStopwatchStatus();
        swReadout.textContent = formatDuration(swElapsed, false);
        swReadout.className = 'nav-timer-val status-' + swStatus.key;
        swBtn.textContent = state.stopwatch.running ? 'Pause' : 'Start';
      }

      updateMini();
      if (navContainer._ctfmUnsub) {
        try { navContainer._ctfmUnsub(); } catch (e) {}
      }
      navContainer._ctfmUnsub = Timer.subscribe(updateMini);
      navContainer.appendChild(box);
      return box;
    },

    renderWidget: function (parent) {
      if (!parent) return null;
      var UI = root.UI;
      var Store = root.CTFStore;
      var grid = UI.el('div', 'grid2 timer-grid');

      /* ===== COUNTDOWN CARD ===== */
      var cdCard = UI.el('div', 'card timer-card');
      var cdTop = UI.el('div', 'timer-head');
      cdTop.appendChild(UI.el('h3', '', 'Countdown Timer'));
      var cdStatusEl = UI.el('span', 'timer-status', 'Ready');
      cdTop.appendChild(cdStatusEl);
      cdCard.appendChild(cdTop);

      var cdLabelView = UI.el('div', 'timer-label-line', '');
      cdCard.appendChild(cdLabelView);

      var cdDisplay = UI.el('div', 'timer-display', '00:30:00');
      cdCard.appendChild(cdDisplay);

      var cdBar = UI.el('div', 'bar small');
      var cdBarFill = UI.el('i', '', '');
      cdBarFill.style.width = '100%';
      cdBar.appendChild(cdBarFill);
      cdCard.appendChild(cdBar);

      // Presets
      var presetRow = UI.el('div', 'btnrow timer-presets');
      PRESETS.forEach(function (p) {
        var b = UI.el('button', 'btn btn-xs', p.label);
        b.type = 'button';
        b.onclick = function () {
          Timer.setCountdownDuration(p.ms);
          syncCustomInputs();
        };
        presetRow.appendChild(b);
      });
      cdCard.appendChild(presetRow);

      // Custom H / M / S + Label
      var customRow = UI.el('div', 'timer-custom');
      var inH = document.createElement('input');
      inH.type = 'number'; inH.min = '0'; inH.max = '99'; inH.setAttribute('aria-label', 'Hours');
      var inM = document.createElement('input');
      inM.type = 'number'; inM.min = '0'; inM.max = '59'; inM.setAttribute('aria-label', 'Minutes');
      var inS = document.createElement('input');
      inS.type = 'number'; inS.min = '0'; inS.max = '59'; inS.setAttribute('aria-label', 'Seconds');
      var setCustomBtn = UI.el('button', 'btn btn-xs', 'Set');
      setCustomBtn.type = 'button';

      function syncCustomInputs() {
        var totalSec = Math.floor(state.countdown.durationMs / 1000);
        inH.value = String(Math.floor(totalSec / 3600));
        inM.value = String(Math.floor((totalSec % 3600) / 60));
        inS.value = String(totalSec % 60);
      }
      syncCustomInputs();

      setCustomBtn.onclick = function () {
        var h = clampInt(Number(inH.value), 0, 99, 0);
        var m = clampInt(Number(inM.value), 0, 59, 0);
        var s = clampInt(Number(inS.value), 0, 59, 0);
        var ms = (h * 3600 + m * 60 + s) * 1000;
        if (ms < 1000) ms = 1000;
        Timer.setCountdownDuration(ms);
        syncCustomInputs();
      };

      customRow.appendChild(UI.fld('Hr', inH));
      customRow.appendChild(UI.fld('Min', inM));
      customRow.appendChild(UI.fld('Sec', inS));
      customRow.appendChild(setCustomBtn);
      cdCard.appendChild(customRow);

      // Label + optional challenge picker
      var cdMeta = UI.el('div', 'timer-meta');
      var cdLabelIn = document.createElement('input');
      cdLabelIn.type = 'text';
      cdLabelIn.placeholder = 'Event or challenge label (e.g. Round 1 Window)';
      cdLabelIn.value = state.countdown.label || '';
      cdLabelIn.onchange = function () {
        Timer.setCountdownLabel(cdLabelIn.value.trim(), '');
      };
      cdMeta.appendChild(cdLabelIn);

      var challenges = (Store && Store.data && Array.isArray(Store.data.challenges)) ? Store.data.challenges : [];
      if (challenges.length) {
        var cdPick = document.createElement('select');
        cdPick.setAttribute('aria-label', 'Link countdown to challenge');
        var opt0 = document.createElement('option');
        opt0.value = '';
        opt0.textContent = 'Link challenge...';
        cdPick.appendChild(opt0);
        challenges.forEach(function (ch) {
          var o = document.createElement('option');
          o.value = ch.id;
          o.textContent = ch.title;
          cdPick.appendChild(o);
        });
        cdPick.value = state.countdown.challengeId || '';
        cdPick.onchange = function () {
          var found = challenges.find(function (c) { return c.id === cdPick.value; });
          if (found) {
            cdLabelIn.value = found.title;
            Timer.setCountdownLabel(found.title, found.id);
          } else {
            Timer.setCountdownLabel(cdLabelIn.value.trim(), '');
          }
        };
        cdMeta.appendChild(cdPick);
      }
      cdCard.appendChild(cdMeta);

      // Action buttons
      var cdActions = UI.el('div', 'btnrow');
      var cdStartBtn = UI.el('button', 'btn primary', 'Start');
      cdStartBtn.type = 'button';
      cdStartBtn.onclick = function () {
        if (state.countdown.running) Timer.pauseCountdown();
        else Timer.startCountdown();
      };
      var cdPlus5Btn = UI.el('button', 'btn', '+5m');
      cdPlus5Btn.type = 'button';
      cdPlus5Btn.onclick = function () { Timer.addCountdownTime(5 * 60 * 1000); };
      var cdResetBtn = UI.el('button', 'btn', 'Reset');
      cdResetBtn.type = 'button';
      cdResetBtn.onclick = function () { Timer.resetCountdown(); };
      var cdSoundBtn = UI.el('button', 'btn ghost btn-xs', '');
      cdSoundBtn.type = 'button';
      cdSoundBtn.onclick = function () { Timer.setCountdownSound(!state.countdown.sound); };

      cdActions.appendChild(cdStartBtn);
      cdActions.appendChild(cdPlus5Btn);
      cdActions.appendChild(cdResetBtn);
      cdActions.appendChild(cdSoundBtn);
      cdCard.appendChild(cdActions);

      /* ===== STOPWATCH CARD ===== */
      var swCard = UI.el('div', 'card timer-card');
      var swTop = UI.el('div', 'timer-head');
      swTop.appendChild(UI.el('h3', '', 'Challenge Stopwatch'));
      var swStatusEl = UI.el('span', 'timer-status', 'Ready');
      swTop.appendChild(swStatusEl);
      swCard.appendChild(swTop);

      var swLabelView = UI.el('div', 'timer-label-line', '');
      swCard.appendChild(swLabelView);

      var swDisplay = UI.el('div', 'timer-display', '00:00:00.0');
      swCard.appendChild(swDisplay);

      var swMeta = UI.el('div', 'timer-meta');
      var swLabelIn = document.createElement('input');
      swLabelIn.type = 'text';
      swLabelIn.placeholder = 'Active challenge or split label...';
      swLabelIn.value = state.stopwatch.label || '';
      swLabelIn.onchange = function () {
        Timer.setStopwatchLabel(swLabelIn.value.trim(), state.stopwatch.challengeId || '');
      };
      swMeta.appendChild(swLabelIn);

      if (challenges.length) {
        var swPick = document.createElement('select');
        swPick.setAttribute('aria-label', 'Link stopwatch to challenge');
        var swOpt0 = document.createElement('option');
        swOpt0.value = '';
        swOpt0.textContent = 'Link challenge...';
        swPick.appendChild(swOpt0);
        challenges.forEach(function (ch) {
          var o = document.createElement('option');
          o.value = ch.id;
          o.textContent = ch.title;
          swPick.appendChild(o);
        });
        swPick.value = state.stopwatch.challengeId || '';
        swPick.onchange = function () {
          var found = challenges.find(function (c) { return c.id === swPick.value; });
          if (found) {
            swLabelIn.value = found.title;
            Timer.setStopwatchLabel(found.title, found.id);
          } else {
            Timer.setStopwatchLabel(swLabelIn.value.trim(), '');
          }
        };
        swMeta.appendChild(swPick);
      }
      swCard.appendChild(swMeta);

      var swActions = UI.el('div', 'btnrow');
      var swStartBtn = UI.el('button', 'btn primary', 'Start');
      swStartBtn.type = 'button';
      swStartBtn.onclick = function () {
        if (state.stopwatch.running) Timer.pauseStopwatch();
        else Timer.startStopwatch();
      };
      var swLapBtn = UI.el('button', 'btn', 'Lap');
      swLapBtn.type = 'button';
      swLapBtn.onclick = function () {
        Timer.lapStopwatch(swLabelIn.value.trim());
        renderLaps();
      };
      var swResetBtn = UI.el('button', 'btn', 'Reset');
      swResetBtn.type = 'button';
      swResetBtn.onclick = function () {
        Timer.resetStopwatch();
        renderLaps();
      };
      var swLogBtn = UI.el('button', 'btn btn-xs', 'Log to notes');
      swLogBtn.type = 'button';
      swLogBtn.onclick = function () {
        if (!Store || !Store.data || !state.stopwatch.challengeId) return;
        var target = Store.data.challenges.find(function (c) { return c.id === state.stopwatch.challengeId; });
        if (!target) return;
        var elapsed = formatDuration(Timer.getStopwatchElapsed(), false);
        var stamp = '[' + new Date().toISOString().slice(0, 16).replace('T', ' ') + '] Solve time logged: ' + elapsed;
        var nextNotes = target.notes ? (target.notes + '\n' + stamp) : stamp;
        Store.updateChallenge(target.id, { notes: nextNotes });
        UI.flash(swLogBtn, 'Logged!');
      };

      swActions.appendChild(swStartBtn);
      swActions.appendChild(swLapBtn);
      swActions.appendChild(swResetBtn);
      swActions.appendChild(swLogBtn);
      swCard.appendChild(swActions);

      var lapsWrap = UI.el('div', 'timer-laps-wrap');
      swCard.appendChild(lapsWrap);

      function renderLaps() {
        lapsWrap.innerHTML = '';
        var laps = state.stopwatch.laps;
        if (!laps.length) {
          lapsWrap.appendChild(UI.el('div', 'muted', 'No laps recorded yet — use Lap to mark solve milestones.'));
          return;
        }
        var lHead = UI.el('div', 'timer-laps-head');
        lHead.appendChild(UI.el('span', 'muted', laps.length + ' lap' + (laps.length === 1 ? '' : 's')));
        var clr = UI.el('button', 'btn ghost btn-xs', 'Clear laps');
        clr.type = 'button';
        clr.onclick = function () { Timer.clearLaps(); renderLaps(); };
        lHead.appendChild(clr);
        lapsWrap.appendChild(lHead);

        var list = UI.el('ul', 'timer-laps');
        laps.forEach(function (lap) {
          var li = UI.el('li', 'timer-lap-row');
          li.appendChild(UI.el('span', 'timer-lap-id', '#' + String(lap.id).padStart(2, '0')));
          li.appendChild(UI.el('span', 'timer-lap-split', '+' + formatDuration(lap.splitMs, true)));
          li.appendChild(UI.el('span', 'timer-lap-total', formatDuration(lap.elapsedMs, true)));
          if (lap.note) {
            var noteEl = UI.el('span', 'muted timer-lap-note');
            noteEl.textContent = lap.note;
            li.appendChild(noteEl);
          }
          list.appendChild(li);
        });
        lapsWrap.appendChild(list);
      }

      var lastLapSignature = '';

      function updateView() {
        var now = Date.now();
        // Countdown display
        var rem = Timer.getCountdownRemaining(now);
        var cdStat = Timer.getCountdownStatus(now);
        cdDisplay.textContent = formatDuration(rem, false);
        cdDisplay.className = 'timer-display status-' + cdStat.key;
        cdStatusEl.textContent = cdStat.text;
        cdStatusEl.className = 'timer-status status-' + cdStat.key;
        cdLabelView.textContent = state.countdown.label || 'Challenge Sprint';

        var pct = state.countdown.durationMs > 0
          ? Math.max(0, Math.min(100, Math.round((rem / state.countdown.durationMs) * 100)))
          : 0;
        cdBarFill.style.width = pct + '%';
        cdBarFill.className = 'timer-fill-' + cdStat.key;

        cdStartBtn.textContent = state.countdown.running ? 'Pause' : (rem > 0 && rem < state.countdown.durationMs ? 'Resume' : 'Start');
        cdSoundBtn.textContent = state.countdown.sound ? 'Chime: On' : 'Chime: Off';

        // Stopwatch display
        var elapsed = Timer.getStopwatchElapsed(now);
        var swStat = Timer.getStopwatchStatus();
        swDisplay.textContent = formatDuration(elapsed, true);
        swDisplay.className = 'timer-display status-' + swStat.key;
        swStatusEl.textContent = swStat.text;
        swStatusEl.className = 'timer-status status-' + swStat.key;
        swLabelView.textContent = state.stopwatch.label || 'No challenge linked';

        swStartBtn.textContent = state.stopwatch.running ? 'Pause' : (elapsed > 0 ? 'Resume' : 'Start');
        swLapBtn.disabled = elapsed === 0 && !state.stopwatch.running;
        swLogBtn.style.display = (state.stopwatch.challengeId && elapsed > 0) ? '' : 'none';

        var lapSig = state.stopwatch.laps.length + ':' + (state.stopwatch.laps[0] ? state.stopwatch.laps[0].id : 0);
        if (lapSig !== lastLapSignature) {
          lastLapSignature = lapSig;
          renderLaps();
        }
      }

      renderLaps();
      updateView();

      if (parent._ctfmWidgetUnsub) {
        try { parent._ctfmWidgetUnsub(); } catch (e) {}
      }
      parent._ctfmWidgetUnsub = Timer.subscribe(updateView);

      grid.appendChild(cdCard);
      grid.appendChild(swCard);
      parent.appendChild(grid);
      return grid;
    }
  };

  syncTickLoop();
  root.CTFTimer = Timer;
})(typeof window !== 'undefined' ? window : global);
