/* Safety tests for the dashboard localStorage store.
   Uses a minimal window/localStorage shim so the browser-only store.js can be
   exercised headlessly in Node. Covers prototype-pollution resistance, import
   validation, corrupt-data backup and schema preservation.
   Run: node tools/test-store.js
*/
'use strict';
const path = require('path');

const STORE_PATH = path.resolve(__dirname, '../dashboard/js/store.js');
let storage = {};
let storeListeners;
const localStorage = {
  getItem: (k) => (k in storage ? storage[k] : null),
  setItem: (k, v) => { storage[k] = String(v); },
  removeItem: (k) => { delete storage[k]; }
};

global.window = global;
global.localStorage = localStorage;

require(path.resolve(__dirname, '../shared/ctf-core.js'));

// Force fresh execution of the store module (bust node's require cache) so any
// pre-seeded storage contents are picked up on init.
function loadStore() {
  delete require.cache[STORE_PATH];
  require(STORE_PATH);
  return global.window.CTFStore;
}

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? '-> ' + extra : ''); }
}

// ---- challenge add/edit/remove ----
let Store = loadStore();
const id = Store.addChallenge({ title: 'First flag', category: 'Web', difficulty: 'Easy', url: 'https://example.com' });
ok('addChallenge returns id', typeof id === 'string' && id.length > 0);
ok('challenge stored', Store.data.challenges.length === 1 && Store.data.challenges[0].title === 'First flag');
Store.updateChallenge(id, { status: 'solved' });
ok('updateChallenge sets status', Store.data.challenges[0].status === 'solved');
Store.removeChallenge(id);
ok('removeChallenge removes', Store.data.challenges.length === 0);

// ---- prototype pollution resistance on load ----
storage = {};
storage.ctfm_data_v1 = JSON.stringify({ challenges: [{ id: 'c1', title: 'ok', __proto__: { polluted: true }, constructor: {} }] });
Store = loadStore();
ok('polluted __proto__ stripped on load', Object.prototype.hasOwnProperty.call(Store.data.challenges[0], '__proto__') === false);
ok('constructor key stripped / no pollution', ({}).polluted === undefined && ({}).constructor === Object);

// ---- import: wrapped + legacy, dangerous keys removed, invalid normalized ----
storage = {};
Store = loadStore();
const wrap = { schemaVersion: 2, exportedAt: '2026-01-01T00:00:00Z', data: { challenges: [
  { id: 'a', title: 'good', category: 'Crypto', difficulty: 'Hard' },
  { id: 'b', title: '', category: 'NOPE', difficulty: 'X' },
  { id: 'c', title: 'bad', hacked: 1, __proto__: { polluted: true } }
] } };
const r = Store.importJSON(JSON.stringify(wrap));
ok('wrapped import ok', r.ok === true);
ok('wrapped import accepted 3', r.accepted === 3, 'accepted=' + r.accepted);
ok('keeps valid challenge a', Store.data.challenges.some((c) => c.id === 'a'));
ok('normalizes invalid category to Misc', Store.data.challenges.find((c) => c.id === 'b').category === 'Misc');
ok('strips dangerous keys (c).hacked', Store.data.challenges.find((c) => c.id === 'c').hacked === undefined);
ok('no prototype pollution after import', ({}).polluted === undefined);

// legacy bare-data import (no wrapper)
storage = {};
Store = loadStore();
const legacy = Store.importJSON(JSON.stringify({ challenges: [{ id: 'l1', title: 'Legacy', category: 'Pwn', status: 'todo' }] }));
ok('legacy bare import ok', legacy.ok === true && Store.data.challenges.some((c) => c.id === 'l1'));

// rejected imports
ok('rejects non-export JSON', Store.importJSON('{"foo":1}').ok === false);
ok('rejects garbage', Store.importJSON('not json').ok === false);
ok('rejects oversized', Store.importJSON('x'.repeat(3 * 1024 * 1024)).ok === false);

// ---- ReDoS-unsafe pattern dropped by store (defensive) ----
  storage = {};
  Store = loadStore();
  Store.setPatterns(['(a+)+$', 'SECRET\\{[^}]+\\}', 'ok']);
  ok('unsafe ReDoS pattern dropped', Store.data.patterns.indexOf('(a+)+$') === -1);
  ok('valid pattern kept', Store.data.patterns.some((p) => p.indexOf('SECRET') === 0));

  // ---- rejected imports do NOT erase existing valid challenge data ----
  storage = {};
  Store = loadStore();
  const existingId = Store.addChallenge({ title: 'Existing', category: 'Web' });
  ok('pre-existing challenge exists', Store.data.challenges.some((c) => c.id === existingId));
  const badImport = Store.importJSON('not json at all');
  ok('import of garbage rejected', badImport.ok === false);
  ok('pre-existing challenge still exists after rejected import', Store.data.challenges.some((c) => c.id === existingId));
  const wrongSchema = Store.importJSON('{"foo":1}');
  ok('import of wrong schema rejected', wrongSchema.ok === false);
  ok('pre-existing challenge still exists after wrong schema import', Store.data.challenges.some((c) => c.id === existingId));
  const oversized = Store.importJSON('x'.repeat(3 * 1024 * 1024));
  ok('oversized import rejected', oversized.ok === false);
  ok('pre-existing challenge still exists after oversized import', Store.data.challenges.some((c) => c.id === existingId));

  // ---- corrupt data backed up, not silently destroyed ----
storage = {};
storage.ctfm_data_v1 = '{corrupt json!!!';
Store = loadStore();
ok('corrupt data loads as defaults', Array.isArray(Store.data.challenges) && Store.data.challenges.length === 0);
ok('corrupt raw preserved in backup key', typeof localStorage.getItem('ctfm_data_corrupt_backup') === 'string');

// ---- export/import round-trip ----
storage = {};
Store = loadStore();
Store.addChallenge({ title: 'RT', category: 'Misc' });
const exp = JSON.parse(Store.exportJSON());
ok('export has schemaVersion', exp.schemaVersion === Store.schemaVersion);
ok('export has exportedAt timestamp', typeof exp.exportedAt === 'string' && exp.exportedAt.length > 0);
const rt = Store.importJSON(Store.exportJSON());
ok('export/import round-trip', rt.ok === true && Store.data.challenges.length === 1);

console.log('\n' + pass + ' passed, ' + fail + ' failed (store tests)');
process.exit(fail ? 1 : 0);
