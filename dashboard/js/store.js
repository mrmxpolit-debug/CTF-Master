/* CTF Master — localStorage store
   Handles: schema versioning + migration, prototype-pollution-safe load and
   import, corrupt-data backup (never silently destroys records), storage-quota
   errors, and size limits. All entry points validate and sanitize their input.
*/
(function (root) {
  'use strict';

  var STORAGE_KEY = 'ctfm_data_v1';          // keep legacy key so user data is preserved
  var BACKUP_KEY = 'ctfm_data_corrupt_backup';
  var SCHEMA_VERSION = 2;

  // Hard limits (defensive; UI also limits input lengths).
  var MAX_IMPORT_CHARS = 2 * 1024 * 1024;    // reject oversized imports
  var MAX_CHALLENGES = 10000;
  var MAX_FIELD = 100000;                    // per-string field cap on load

  var DEFAULTS = { schemaVersion: SCHEMA_VERSION, challenges: [], playbookState: {}, patterns: [] };

  /* ---------- safe deep helpers ---------- */
  function isPlainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

  // Recursively remove dangerous prototype-polluting keys.
  function stripDangerousKeys(obj) {
    if (Array.isArray(obj)) { for (var i = 0; i < obj.length; i++) obj[i] = stripDangerousKeys(obj[i]); return obj; }
    if (!isPlainObject(obj)) return obj;
    var out = {};
    for (var k in obj) {
      if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
      if (k === '__proto__' || k === 'prototype' || k === 'constructor') continue;
      out[k] = stripDangerousKeys(obj[k]);
    }
    return out;
  }

  function clampString(s) {
    return typeof s === 'string' ? s.slice(0, MAX_FIELD) : '';
  }

  var CATS = ['Web', 'Crypto', 'Forensics', 'Reversing', 'Pwn', 'OSINT', 'Misc'];
  var DIFFS = ['Easy', 'Medium', 'Hard', 'Master'];
  var STATUSES = ['todo', 'progress', 'solved'];

  function normalizeChallenge(c) {
    if (!isPlainObject(c)) return null;
    var id = typeof c.id === 'string' && c.id ? c.id : null;
    if (!id) return null;
    return {
      id: id,
      title: clampString(c.title).slice(0, 200) || 'Untitled challenge',
      event: clampString(c.event).slice(0, 200),
      category: CATS.indexOf(c.category) >= 0 ? c.category : 'Misc',
      difficulty: DIFFS.indexOf(c.difficulty) >= 0 ? c.difficulty : 'Easy',
      status: STATUSES.indexOf(c.status) >= 0 ? c.status : 'todo',
      url: clampString(c.url).slice(0, 2000),
      flag: clampString(c.flag).slice(0, 2000),
      notes: clampString(c.notes).slice(0, 30000),
      created: typeof c.created === 'string' ? c.created : '',
      updated: typeof c.updated === 'string' ? c.updated : ''
    };
  }

  function normalizePatterns(patterns) {
    var hasSafe = typeof window !== 'undefined' && window.CTFCore && typeof window.CTFCore.isSafeFlagRegex === 'function';
    if (!Array.isArray(patterns)) return [];
    var out = [];
    for (var i = 0; i < patterns.length && out.length < 500; i++) {
      var s = typeof patterns[i] === 'string' ? patterns[i].slice(0, 200) : '';
      if (!s) continue;
      // Reject patterns that are invalid OR match a dangerous ReDoS shape, so a
      // bad saved/imported pattern can never break flag scanning.
      var safe = hasSafe ? window.CTFCore.isSafeFlagRegex(s) : (function () { try { new RegExp(s, 'gi'); return true; } catch (e) { return false; } })();
      if (safe) out.push(s);
    }
    return out;
  }

  function normalizePlaybookState(state) {
    if (!isPlainObject(state)) return {};
    var out = {};
    for (var k in state) {
      if (!Object.prototype.hasOwnProperty.call(state, k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (Array.isArray(state[k])) out[String(k).slice(0, 200)] = state[k].slice(0, 1000).map(Boolean);
    }
    return out;
  }

  function normalizeData(d) {
    d = stripDangerousKeys(isPlainObject(d) ? d : {});
    var challenges = d.challenges;
    if (!Array.isArray(challenges)) challenges = [];
    var clean = [];
    for (var i = 0; i < challenges.length && clean.length < MAX_CHALLENGES; i++) {
      var nc = normalizeChallenge(challenges[i]);
      if (nc) clean.push(nc);
    }
    return {
      schemaVersion: SCHEMA_VERSION,
      challenges: clean,
      playbookState: normalizePlaybookState(d.playbookState),
      patterns: normalizePatterns(d.patterns)
    };
  }

  /* ---------- persistence ---------- */
  function load() {
    var raw = null;
    try { raw = root.localStorage.getItem(STORAGE_KEY); } catch (e) { return JSON.parse(JSON.stringify(DEFAULTS)); }
    if (!raw) return JSON.parse(JSON.stringify(DEFAULTS));
    try {
      var parsed = JSON.parse(raw);
      return normalizeData(parsed);
    } catch (e) {
      // Corrupt data: back it up so it is never irretrievably lost, then start fresh.
      try { root.localStorage.setItem(BACKUP_KEY, raw); } catch (e2) { /* ignore */ }
      return JSON.parse(JSON.stringify(DEFAULTS));
    }
  }

  function save(data) {
    try {
      root.localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
      return true;
    } catch (e) {
      // Quota exceeded / private mode etc. Surface via onSaveError so the UI
      // can warn the user instead of failing silently.
      if (Store.onSaveError) Store.onSaveError(e);
      return false;
    }
  }

  var listeners = [];
  var Store = {
    schemaVersion: SCHEMA_VERSION,
    onSaveError: null,
    data: null,
    init: function () { this.data = load(); return this; },

    onChange: function (fn) { listeners.push(fn); },
    _emit: function () {
      var ok = save(this.data);
      listeners.forEach(function (fn) { fn(); });
      return ok;
    },

    addChallenge: function (c) {
      var rec = normalizeChallenge(Object.assign({}, c, {
        id: 'c' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
        created: (c && c.created) || new Date().toISOString(),
        updated: new Date().toISOString()
      }));
      if (!rec) return null;
      this.data.challenges.unshift(rec);
      if (this.data.challenges.length > MAX_CHALLENGES) this.data.challenges.pop();
      this._emit();
      return rec.id;
    },
    updateChallenge: function (id, patch) {
      var self = this;
      this.data.challenges = this.data.challenges.map(function (c) {
        if (c.id === id) {
          var merged = normalizeChallenge(Object.assign({}, c, patch, { updated: new Date().toISOString() }));
          return merged || c;
        }
        return c;
      });
      this._emit();
    },
    removeChallenge: function (id) {
      this.data.challenges = this.data.challenges.filter(function (c) { return c.id !== id; });
      this._emit();
    },
    setPatterns: function (arr) { this.data.patterns = normalizePatterns(arr); this._emit(); },
    toggleStep: function (key, idx) {
      key = String(key).slice(0, 200);
      var st = this.data.playbookState[key] || [];
      st[idx] = !st[idx];
      this.data.playbookState[key] = st;
      this._emit();
    },
    resetSteps: function (key) { delete this.data.playbookState[String(key).slice(0, 200)]; this._emit(); },

    // Export wraps data with schema version + timestamp for safe round-tripping.
    exportJSON: function () {
      return JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        exportedAt: new Date().toISOString(),
        data: this.data
      }, null, 2);
    },

    // Import validates against an explicit schema, rejects oversized input and
    // dangerous keys, and reports how many records were accepted.
    // Returns { ok, accepted, rejected, message } and only mutates state on ok.
    importJSON: function (txt) {
      if (typeof txt !== 'string' || txt.length > MAX_IMPORT_CHARS) {
        return { ok: false, accepted: 0, rejected: 0, message: 'Import is empty or too large.' };
      }
      var parsed;
      try { parsed = JSON.parse(txt); }
      catch (e) { return { ok: false, accepted: 0, rejected: 0, message: 'Not valid JSON.' }; }

      // Accept the new wrapped format or the legacy bare-data format.
      var incoming = (isPlainObject(parsed) && Array.isArray(parsed.data) === false && isPlainObject(parsed.data) && Array.isArray(parsed.data.challenges))
        ? parsed.data
        : parsed;
      if (!isPlainObject(incoming) || !Array.isArray(incoming.challenges)) {
        return { ok: false, accepted: 0, rejected: 0, message: 'Missing a "challenges" array — not a CTF Master export.' };
      }

      var incomingChallenges = incoming.challenges;
      if (incomingChallenges.length > MAX_CHALLENGES) {
        return { ok: false, accepted: 0, rejected: 0, message: 'Too many challenges (max ' + MAX_CHALLENGES + ').' };
      }

      var sanitized = normalizeData(incoming);
      var accepted = sanitized.challenges.length;
      var rejected = incomingChallenges.length - accepted;

      this.data = sanitized;
      this._emit();
      return { ok: true, accepted: accepted, rejected: rejected, message: 'Imported ' + accepted + ' challenge(s).' + (rejected ? ' Skipped ' + rejected + ' invalid record(s).' : '') };
    },

    wipe: function () {
      this.data = JSON.parse(JSON.stringify(DEFAULTS));
      this._emit();
    }
  };

  Store.init();
  root.CTFStore = Store;
})(window);
