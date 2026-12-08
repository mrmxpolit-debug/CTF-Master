/* Verify extension/js/shared/ files are byte-for-byte identical to canonical shared/
   Run: node tools/test-extension-shared-sync.js
   Fails if any packaged file drifts from its canonical source.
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

var pass = 0, fail = 0;
function ok(name, cond) {
  if (cond) { pass++; } else { fail++; console.log('FAIL', name); }
}

console.log('Verifying extension shared sync...');
console.log('');

FILES.forEach(function (file) {
  var src = path.join(CANONICAL, file);
  var dst = path.join(TARGET, file);

  ok('canonical exists: ' + file, fs.existsSync(src));
  ok('packaged exists: ' + file, fs.existsSync(dst));

  if (fs.existsSync(src) && fs.existsSync(dst)) {
    var srcContent = fs.readFileSync(src);
    var dstContent = fs.readFileSync(dst);

    ok('same size: ' + file, srcContent.length === dstContent.length);
    ok('byte-for-byte identical: ' + file, srcContent.equals(dstContent));

    if (!srcContent.equals(dstContent)) {
      console.log('  canonical size:', srcContent.length);
      console.log('  packaged size: ', dstContent.length);
      // Find first difference
      for (var i = 0; i < Math.min(srcContent.length, dstContent.length); i++) {
        if (srcContent[i] !== dstContent[i]) {
          console.log('  first diff at byte', i, ':', srcContent[i], 'vs', dstContent[i]);
          var ctx = 20;
          console.log('  canonical context:', srcContent.slice(Math.max(0, i - ctx), i + ctx));
          console.log('  packaged context: ', dstContent.slice(Math.max(0, i - ctx), i + ctx));
          break;
        }
      }
      if (srcContent.length === dstContent.length) {
        console.log('  (same length but content differs)');
      }
    }
  }
});

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);