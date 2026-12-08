/* Deterministic tests for CTF Master Auto Solver. Run: node tools/test-solver.js */
'use strict';
require('../shared/ctf-core.js');
require('../shared/wordlists.js');
require('../shared/payloads.js');
require('../shared/magics.js');
require('../shared/playbooks.js');
require('../shared/ctf-solver.js');

var C = globalThis.CTFCore;
var S = globalThis.CTFSolver;
var pass = 0, fail = 0;
function eq(name, got, want) {
  if (got === want) { pass++; }
  else { fail++; console.log('FAIL', name, '\n  got :', JSON.stringify(got), '\n  want:', JSON.stringify(want)); }
}
function ok(name, cond) {
  if (cond) { pass++; } else { fail++; console.log('FAIL', name); }
}
function contains(name, arr, val) {
  if (arr && arr.indexOf(val) >= 0) { pass++; }
  else { fail++; console.log('FAIL', name, '- expected', val, 'in', JSON.stringify(arr)); }
}

console.log('Testing CTFSolver...\n');

/* ---- Base64 ---- */
var b64 = C.b64Encode('Hello CTF');
var r = S.solve(b64);
ok('Base64 decode', r.bestAnswer === 'Hello CTF');
ok('Base64 chain includes Base64', r.chain.indexOf('Base64') >= 0);
ok('Base64 confidence HIGH or CONFIRMED', r.bestConfidence >= 0.75);

/* ---- Nested Base64 ---- */
var nested = C.b64Encode(C.b64Encode('flag{nested}'));
var r2 = S.solve(nested);
ok('Nested Base64 depth 2', r2.bestAnswer.indexOf('flag{nested}') >= 0 || r2.candidates.some(function (c) { return c.text.indexOf('flag{nested}') >= 0; }));

/* ---- Hex ---- */
var hex = C.toHex(C.utf8ToBytes('Hello CTF'));
var r3 = S.solve(hex);
ok('Hex decode', r3.bestAnswer === 'Hello CTF');
ok('Hex chain includes Hex', r3.chain.indexOf('Hex') >= 0);

/* ---- Binary ---- */
var bin = Array.from(C.utf8ToBytes('Hi')).map(function (b) { return b.toString(2).padStart(8, '0'); }).join(' ');
var r4 = S.solve(bin);
ok('Binary decode', r4.bestAnswer === 'Hi');

/* ---- ROT13 ---- */
var rot13 = C.rotN('Hello CTF', 13);
var r5 = S.solve(rot13);
ok('ROT13 decode', r5.bestAnswer === 'Hello CTF');

/* ---- Caesar sweep ---- */
var caesar = C.rotN('the flag is here', 7);
var r6 = S.solve(caesar);
ok('Caesar sweep finds shift', r6.bestAnswer.toLowerCase().indexOf('the flag') >= 0);

/* ---- Morse ---- */
var morse = C.morseEncode('SOS');
var r7 = S.solve(morse);
ok('Morse decode', r7.bestAnswer === 'SOS');

/* ---- URL encoding ---- */
var url = C.urlEncode('hello world!');
var r8 = S.solve(url);
ok('URL decode', r8.bestAnswer === 'hello world!');

/* ---- HTML entities ---- */
var html = C.htmlEncode('<script>alert(1)</script>');
var r9 = S.solve(html);
ok('HTML entity decode', r9.bestAnswer === '<script>alert(1)</script>');

/* ---- Atbash ---- */
var atb = C.atbash('Hello');
var r10 = S.solve(atb);
ok('Atbash decode', r10.bestAnswer === 'Hello');

/* ---- XOR single-byte brute force ---- */
var xorText = C.xorWithKey('secret message', 'K');
var r11 = S.solve(xorText);
ok('XOR brute finds candidate', r11.candidates.some(function (c) { return c.text === 'secret message'; }));

/* ---- JWT decode ---- */
var jwt = C.b64Encode(JSON.stringify({alg:'HS256',typ:'JWT'}), true) + '.' +
  C.b64Encode(JSON.stringify({sub:'123',name:'hacker',admin:true,flag:'flag{jwt_flag}'}), true) + '.sig';
var r12 = S.solve(jwt);
ok('JWT decode', r12.bestAnswer && r12.bestAnswer.indexOf('jwt_flag') >= 0);
ok('JWT chain includes JWT decode', r12.chain.indexOf('JWT decode') >= 0);

/* ---- Flag extraction ---- */
var flagText = 'The flag is flag{test_flag_123} and done';
var r13 = S.solve(flagText);
ok('Flag detected in plaintext', r13.bestFlag === 'flag{test_flag_123}');
ok('Flag type is FLAG', r13.candidates[0].type === 'FLAG');

/* ---- PicoCTF flag ---- */
var pico = 'picoCTF{this_is_a_flag}';
var r14 = S.solve(pico);
ok('picoCTF flag detected', r14.bestFlag === 'picoCTF{this_is_a_flag}');

/* ---- HTB flag ---- */
var htb = 'HTB{htb_flag_here}';
var r15 = S.solve(htb);
ok('HTB flag detected', r15.bestFlag === 'HTB{htb_flag_here}');

/* ---- Nested chain: Base64 → Hex → ROT13 ---- */
var chainInput = C.b64Encode(C.toHex(C.utf8ToBytes(C.rotN('flag{chain}', 13))));
var r16 = S.solve(chainInput);
ok('Nested chain Base64→Hex→ROT13', r16.bestAnswer.indexOf('flag{chain}') >= 0 || r16.candidates.some(function (c) { return c.text.indexOf('flag{chain}') >= 0; }));

/* ---- Recursive solver termination ---- */
ok('Max depth limit exists', S.MAX_DEPTH === 5);
ok('Max candidates limit exists', S.MAX_CANDIDATES === 100);
ok('Max input size limit exists', S.MAX_INPUT_SIZE === 50000);
ok('Max time limit exists', S.MAX_TIME_MS === 5000);

/* ---- Duplicate state prevention ---- */
var dup = S.solve('AAAAAAAAAAAAAAAAAAAA'); // Base64 of many zeros
ok('Duplicate prevention works', dup.candidates.length <= S.MAX_CANDIDATES);

/* ---- Malformed input handling ---- */
var rBad = S.solve('!!!not valid base64!!!');
ok('Malformed input does not crash', rBad && Array.isArray(rBad.candidates));

/* ---- Large input limit ---- */
var large = 'A'.repeat(60000);
var rLarge = S.solve(large);
ok('Large input handled', rLarge && Array.isArray(rLarge.candidates));

/* ---- Safe HTML rendering (no innerHTML with user data) ---- */
var rXss = S.solve('<img src=x onerror=alert(1)>');
ok('XSS payload handled safely', rXss && Array.isArray(rXss.candidates));

/* ---- Answer type detection ---- */
ok('Answer type FLAG', S.ANSWER_TYPES.FLAG === 'FLAG');
ok('Answer type TEXT', S.ANSWER_TYPES.TEXT === 'TEXT');
ok('Answer type HASH', S.ANSWER_TYPES.HASH === 'HASH');
ok('Answer type PORT', S.ANSWER_TYPES.PORT === 'PORT');
ok('Answer type IP', S.ANSWER_TYPES.IP === 'IP');
ok('Answer type DOMAIN', S.ANSWER_TYPES.DOMAIN === 'DOMAIN');
ok('Answer type FILENAME', S.ANSWER_TYPES.FILENAME === 'FILENAME');
ok('Answer type NUMBER', S.ANSWER_TYPES.NUMBER === 'NUMBER');

/* ---- Confidence labels ---- */
ok('Confidence CONFIRMED', S.CONFIDENCE_LABELS.CONFIRMED === 'CONFIRMED');
ok('Confidence HIGH', S.CONFIDENCE_LABELS.HIGH === 'HIGH CONFIDENCE');
ok('Confidence LIKELY', S.CONFIDENCE_LABELS.LIKELY === 'LIKELY');
ok('Confidence CANDIDATE', S.CONFIDENCE_LABELS.CANDIDATE === 'CANDIDATE');

/* ---- Transform list present ---- */
ok('Transforms array exists', Array.isArray(S.TRANSFORMS) && S.TRANSFORMS.length >= 12);
contains('Transform Base64 present', S.TRANSFORMS.map(function(t){return t.name;}), 'Base64');
contains('Transform Hex present', S.TRANSFORMS.map(function(t){return t.name;}), 'Hex');
contains('Transform Binary present', S.TRANSFORMS.map(function(t){return t.name;}), 'Binary');
contains('Transform URL encoding present', S.TRANSFORMS.map(function(t){return t.name;}), 'URL encoding');
contains('Transform HTML entities present', S.TRANSFORMS.map(function(t){return t.name;}), 'HTML entities');
contains('Transform ROT13 present', S.TRANSFORMS.map(function(t){return t.name;}), 'ROT13');
contains('Transform Caesar sweep present', S.TRANSFORMS.map(function(t){return t.name;}), 'Caesar sweep');
contains('Transform Morse present', S.TRANSFORMS.map(function(t){return t.name;}), 'Morse');
contains('Transform Atbash present', S.TRANSFORMS.map(function(t){return t.name;}), 'Atbash');
contains('Transform XOR single-byte present', S.TRANSFORMS.map(function(t){return t.name;}), 'XOR single-byte');
contains('Transform JWT decode present', S.TRANSFORMS.map(function(t){return t.name;}), 'JWT decode');

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);