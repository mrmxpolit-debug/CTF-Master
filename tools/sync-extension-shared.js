/* Synchronize canonical shared/ files into extension/js/shared/
   Run: node tools/sync-extension-shared.js
   Canonical source: shared/
   Packaged target: extension/js/shared/
*/
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const CANONICAL = path.join(ROOT, 'shared');
const TARGET = path.join(ROOT, 'extension', 'js', 'shared');

const FILES = [
  'ctf-core.js',
  'wordlists.js',
  'payloads.js',
  'magics.js',
  'playbooks.js',
  'ctf-solver.js',
  'ctf-challenge-solver.js'
];

console.log('Syncing shared/ -> extension/js/shared/');
console.log('');

let allOk = true;
FILES.forEach(function (file) {
  var src = path.join(CANONICAL, file);
  var dst = path.join(TARGET, file);

  if (!fs.existsSync(src)) {
    console.log('MISSING CANONICAL:', file);
    allOk = false;
    return;
  }

  var content = fs.readFileSync(src);
  fs.writeFileSync(dst, content);
  console.log('COPIED:', file, '(' + content.length + ' bytes)');
});

console.log('');
if (allOk) {
  console.log('SYNC COMPLETE: all ' + FILES.length + ' files synchronized.');
  process.exit(0);
} else {
  console.log('SYNC FAILED: one or more canonical files missing.');
  process.exit(1);
}