/* Regression tests for extension runtime dependencies. Run: node tools/test-extension-runtime.js */
'use strict';
const fs = require('fs');
const path = require('path');

require('../extension/js/shared/ctf-core.js');
require('../extension/js/shared/wordlists.js');
require('../extension/js/shared/payloads.js');
require('../extension/js/shared/magics.js');
require('../extension/js/shared/playbooks.js');

var C = globalThis.CTFCore;
var P = globalThis.CTFPayloads;
var W = globalThis.CTFWordlist;
var M = globalThis.CTFMagic;
var PB = globalThis.CTFPlaybooks;

var pass = 0, fail = 0;
function eq(name, got, want) {
  if (got === want) { pass++; }
  else { fail++; console.log('FAIL', name, '\n  got :', JSON.stringify(got), '\n  want:', JSON.stringify(want)); }
}
function ok(name, cond) {
  if (cond) { pass++; } else { fail++; console.log('FAIL', name); }
}

/* 1. Core dependency initializes */
ok('CTFCore exists', typeof C === 'object' && C !== null);
ok('CTFCore has detectEncodings', typeof C.detectEncodings === 'function');
ok('CTFCore has flagScan', typeof C.flagScan === 'function');
ok('CTFCore has DEFAULT_FLAG_PATTERNS', Array.isArray(C.DEFAULT_FLAG_PATTERNS) && C.DEFAULT_FLAG_PATTERNS.length > 0);
ok('CTFCore has b64Decode', typeof C.b64Decode === 'function');
ok('CTFCore has b64Encode', typeof C.b64Encode === 'function');
ok('CTFCore has identifyHash', typeof C.identifyHash === 'function');
ok('CTFCore has crackHash', typeof C.crackHash === 'function');
ok('CTFCore has caesarAll', typeof C.caesarAll === 'function');
ok('CTFCore has englishScore', typeof C.englishScore === 'function');
ok('CTFCore has xorWithKey', typeof C.xorWithKey === 'function');
ok('CTFCore has hashAll', typeof C.hashAll === 'function');
ok('CTFCore has jwtDecode', typeof C.jwtDecode === 'function');
ok('CTFCore has zwDecode', typeof C.zwDecode === 'function');

/* 2. Payload dataset exists */
ok('CTFPayloads exists', typeof P === 'object' && P !== null);
ok('CTFPayloads has categories', Object.keys(P).length >= 10);
ok('CTFPayloads.SQL Injection - Auth Bypass exists', Array.isArray(P['SQL Injection - Auth Bypass']) && P['SQL Injection - Auth Bypass'].length > 0);
ok('CTFPayloads.XSS exists', Array.isArray(P.XSS) && P.XSS.length > 0);
ok('CTFPayloads.SSTI exists', Array.isArray(P['SSTI (Template Injection)']) && P['SSTI (Template Injection)'].length > 0);

/* 3. Wordlist exists */
ok('CTFWordlist exists', Array.isArray(W) && W.length > 150);

/* 4. Base64 Analyze works */
var b64Input = 'SGVsbG8gQ1RG'; // "Hello CTF" in base64
var decoded = C.b64Decode(b64Input);
eq('Base64 decode SGVsbG8gQ1RG', decoded, 'Hello CTF');

/* 5. flagScan works */
var flagText = 'Page containing flag{competition_test} and picoCTF{another_one}';
var flags = C.flagScan(flagText);
ok('flagScan finds flag{}', flags.some(function(f) { return f === 'flag{competition_test}'; }));
ok('flagScan finds picoCTF{}', flags.some(function(f) { return f === 'picoCTF{another_one}'; }));

/* 6. detectEncodings works */
var det = C.detectEncodings(b64Input);
ok('detectEncodings returns array', Array.isArray(det));
ok('detectEncodings finds Base64', det.some(function(d) { return d.name.indexOf('Base64') === 0; }));

/* 7. Extension HTML files reference local paths only (no ../shared/) */
var popupHtml = fs.readFileSync(path.join(__dirname, '../extension/popup.html'), 'utf8');
var analyzerHtml = fs.readFileSync(path.join(__dirname, '../extension/analyzer.html'), 'utf8');
var optionsHtml = fs.readFileSync(path.join(__dirname, '../extension/options.html'), 'utf8');

ok('popup.html no ../shared/', !popupHtml.includes('../shared/'));
ok('analyzer.html no ../shared/', !analyzerHtml.includes('../shared/'));
ok('options.html no ../shared/', !optionsHtml.includes('../shared/'));

ok('popup.html references js/shared/ctf-core.js', popupHtml.includes('js/shared/ctf-core.js'));
ok('popup.html references js/shared/wordlists.js', popupHtml.includes('js/shared/wordlists.js'));
ok('popup.html references js/shared/payloads.js', popupHtml.includes('js/shared/payloads.js'));
ok('popup.html references js/toolkit.js after shared', popupHtml.indexOf('js/shared/payloads.js') < popupHtml.indexOf('js/toolkit.js'));

ok('analyzer.html references js/shared/ctf-core.js', analyzerHtml.includes('js/shared/ctf-core.js'));
ok('analyzer.html references js/shared/payloads.js', analyzerHtml.includes('js/shared/payloads.js'));
ok('analyzer.html references js/toolkit.js after shared', analyzerHtml.indexOf('js/shared/payloads.js') < analyzerHtml.indexOf('js/toolkit.js'));

ok('options.html references js/shared/ctf-core.js', optionsHtml.includes('js/shared/ctf-core.js'));
ok('options.html references js/shared/payloads.js', optionsHtml.includes('js/shared/payloads.js'));

/* 8. Toolkit initialization test (simulated) - verify toolkit.js syntax and exports */
var toolkitJs = fs.readFileSync(path.join(__dirname, '../extension/js/toolkit.js'), 'utf8');
ok('toolkit.js exports initToolkit', toolkitJs.includes('window.initToolkit = initToolkit;') || toolkitJs.includes('window.initToolkit=initToolkit'));
ok('toolkit.js references C.detectEncodings', toolkitJs.includes('C.detectEncodings'));
ok('toolkit.js references C.flagScan', toolkitJs.includes('C.flagScan'));
ok('toolkit.js references P for payloads', toolkitJs.includes('Object.keys(P)'));
ok('toolkit.js references C.DEFAULT_FLAG_PATTERNS', toolkitJs.includes('C.DEFAULT_FLAG_PATTERNS'));

/* 9. Options page uses CTFCore.isSafeFlagRegex */
var optionsJs = fs.readFileSync(path.join(__dirname, '../extension/js/options.js'), 'utf8');
ok('options.js uses CTFCore.isSafeFlagRegex', optionsJs.includes('CTFCore.isSafeFlagRegex'));

/* 10. Background service worker loads without shared dependencies */
var backgroundJs = fs.readFileSync(path.join(__dirname, '../extension/background.js'), 'utf8');
ok('background.js has no shared requires', !backgroundJs.includes('require(') && !backgroundJs.includes('../shared/'));

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);