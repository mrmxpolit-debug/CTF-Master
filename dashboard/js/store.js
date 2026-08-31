/* CTF Master — localStorage store */
(function (root) {
  'use strict';
  var KEY = 'ctfm_data_v1';
  var DEFAULTS = { challenges: [], playbookState: {}, patterns: [] };

  function load() {
    try {
      var raw = localStorage.getItem(KEY);
      if (!raw) return JSON.parse(JSON.stringify(DEFAULTS));
      var d = JSON.parse(raw);
      return Object.assign(JSON.parse(JSON.stringify(DEFAULTS)), d);
    } catch (e) { return JSON.parse(JSON.stringify(DEFAULTS)); }
  }
  function save(data) { localStorage.setItem(KEY, JSON.stringify(data)); }

  var listeners = [];
  var Store = {
    data: load(),
    onChange: function (fn) { listeners.push(fn); },
    _emit: function () { save(this.data); listeners.forEach(function (fn) { fn(); }); },
    addChallenge: function (c) {
      c.id = 'c' + Date.now() + Math.random().toString(36).slice(2, 6);
      c.created = new Date().toISOString();
      c.updated = c.created;
      this.data.challenges.unshift(c);
      this._emit();
      return c.id;
    },
    updateChallenge: function (id, patch) {
      this.data.challenges = this.data.challenges.map(function (c) {
        if (c.id === id) { Object.assign(c, patch); c.updated = new Date().toISOString(); }
        return c;
      });
      this._emit();
    },
    removeChallenge: function (id) {
      this.data.challenges = this.data.challenges.filter(function (c) { return c.id !== id; });
      this._emit();
    },
    setPatterns: function (arr) { this.data.patterns = arr; this._emit(); },
    toggleStep: function (key, idx) {
      var st = this.data.playbookState[key] || [];
      st[idx] = !st[idx];
      this.data.playbookState[key] = st;
      this._emit();
    },
    resetSteps: function (key) { delete this.data.playbookState[key]; this._emit(); },
    exportJSON: function () { return JSON.stringify(this.data, null, 2); },
    importJSON: function (txt) {
      var d = JSON.parse(txt);
      if (!Array.isArray(d.challenges)) throw new Error('Missing challenges array');
      this.data = Object.assign(JSON.parse(JSON.stringify(DEFAULTS)), d);
      this._emit();
    },
    wipe: function () { this.data = JSON.parse(JSON.stringify(DEFAULTS)); this._emit(); }
  };
  root.CTFStore = Store;
})(window);
