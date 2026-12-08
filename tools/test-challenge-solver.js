/* Deterministic tests for CTF Master Challenge Solver. Run: node tools/test-challenge-solver.js */
'use strict';
require('../shared/ctf-core.js');
require('../shared/wordlists.js');
require('../shared/payloads.js');
require('../shared/magics.js');
require('../shared/playbooks.js');
require('../shared/ctf-solver.js');
require('../shared/ctf-challenge-solver.js');

var C = globalThis.CTFCore;
var S = globalThis.CTFSolver;
var CS = globalThis.CTFChallengeSolver;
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

console.log('Testing CTFChallengeSolver...\n');

/* ---- Question Parser ---- */
var p1 = CS.parseQuestion('What port is SSH running on?', '', '');
ok('Question parser: port', p1.answerType === 'PORT' && p1.confidence >= 0.8);

var p2 = CS.parseQuestion('What is the attacker IP address?', '', '');
ok('Question parser: IP', p2.answerType === 'IP' && p2.confidence >= 0.8);

var p3 = CS.parseQuestion('Find the flag.', '', '');
ok('Question parser: flag', p3.answerType === 'FLAG' && p3.confidence >= 0.9);

var p4 = CS.parseQuestion('What is the username?', '', '');
ok('Question parser: username', p4.answerType === 'USERNAME' && p4.confidence >= 0.8);

var p5 = CS.parseQuestion('What file contains the password?', '', '');
ok('Question parser: filename', p5.answerType === 'FILENAME' && p5.confidence >= 0.7);

var p6 = CS.parseQuestion('What is the domain?', '', '');
ok('Question parser: domain', p6.answerType === 'DOMAIN' && p6.confidence >= 0.8);

var p7 = CS.parseQuestion('What is the hash?', '', '');
ok('Question parser: hash', p7.answerType === 'HASH' && p7.confidence >= 0.8);

var p8 = CS.parseQuestion('Decode the message.', '', '');
ok('Question parser: text', p8.answerType === 'TEXT' && p8.confidence >= 0.6);

/* ---- Candidate Extraction ---- */
var text = 'The flag is flag{test_123} and IP is 10.0.0.1 and port 22/tcp open ssh';
var candidates = CS.extractCandidates(text, 'Auto Detect', 'Auto Detect');
var types = candidates.map(function(c) { return c.type; });
ok('Extract: FLAG', types.indexOf('FLAG') >= 0);
ok('Extract: IP', types.indexOf('IP') >= 0);
ok('Extract: PORT', types.indexOf('PORT') >= 0);

var flagCand = candidates.find(function(c) { return c.type === 'FLAG'; });
ok('Flag candidate value', flagCand && flagCand.value === 'flag{test_123}');
ok('Flag candidate evidence', flagCand && flagCand.evidence.indexOf('Flag pattern') >= 0);

var portCand = candidates.find(function(c) { return c.type === 'PORT'; });
ok('Port candidate value', portCand && portCand.value === '22');
ok('Port candidate evidence', portCand && portCand.evidence.indexOf('22/tcp') >= 0);

/* ---- Deduplication ---- */
var text2 = 'flag{test} flag{test} 10.0.0.1 10.0.0.1';
var cands2 = CS.extractCandidates(text2, 'Auto Detect', 'Auto Detect');
var flagCount = cands2.filter(function(c) { return c.type === 'FLAG' && c.value === 'flag{test}'; }).length;
var ipCount = cands2.filter(function(c) { return c.type === 'IP' && c.value === '10.0.0.1'; }).length;
ok('Deduplication works', flagCount === 1 && ipCount === 1);

/* ---- Category Transform Routing ---- */
ok('Crypto transforms exist', CS.CATEGORY_TRANSFORMS.Crypto && CS.CATEGORY_TRANSFORMS.Crypto.length >= 10);
ok('Forensics transforms exist', CS.CATEGORY_TRANSFORMS.Forensics && CS.CATEGORY_TRANSFORMS.Forensics.length >= 5);
ok('Web transforms exist', CS.CATEGORY_TRANSFORMS.Web && CS.CATEGORY_TRANSFORMS.Web.length >= 3);
ok('Auto Detect uses all', CS.CATEGORY_TRANSFORMS['Auto Detect'] === undefined);

/* ---- Solve Challenge: Flag from artifact ---- */
var artifact1 = C.b64Encode(C.b64Encode('flag{nested}'));
var r1 = CS.solveChallenge({
  category: 'Crypto',
  question: 'What is the flag?',
  description: 'Double encoded flag',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: artifact1,
  customPatterns: null
});
ok('Challenge: nested base64 flag', r1.bestAnswer && r1.bestAnswer.indexOf('flag{nested}') >= 0);
ok('Challenge: chain Base64->Base64', r1.chain && r1.chain.join(' ').indexOf('Base64') >= 0);
ok('Challenge: answer type FLAG', r1.answerType === 'FLAG');
ok('Challenge: confidence HIGH', r1.confidence >= 0.75);
ok('Challenge: evidence present', r1.evidence && r1.evidence.length > 0);

/* ---- Solve Challenge: Port from description ---- */
var r2 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What port is SSH running on?',
  description: 'Nmap shows 22/tcp open ssh and 80/tcp open http.',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: port from description', r2.bestAnswer === '22');
ok('Challenge: answer type PORT', r2.answerType === 'PORT');
ok('Challenge: evidence mentions 22/tcp', r2.evidence && r2.evidence.indexOf('22/tcp') >= 0);

/* ---- Solve Challenge: IP from description ---- */
var r3 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the attacker IP?',
  description: 'Connection received from 10.10.14.23 on port 4444.',
  requiredAnswerType: 'IP Address',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: IP from description', r3.bestAnswer === '10.10.14.23');
ok('Challenge: answer type IP', r3.answerType === 'IP');
ok('Challenge: evidence present', r3.evidence && r3.evidence.length > 0);

/* ---- Solve Challenge: Username ---- */
var r4 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the username?',
  description: 'Login failed for user: admin',
  requiredAnswerType: 'Username',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: username from description', r4.bestAnswer === 'admin');
ok('Challenge: answer type USERNAME', r4.answerType === 'USERNAME');

/* ---- Solve Challenge: Filename ---- */
var r5 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What file contains the secret?',
  description: 'The secret is in secret.txt',
  requiredAnswerType: 'Filename',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: filename from description', r5.bestAnswer === 'secret.txt');
ok('Challenge: answer type FILENAME', r5.answerType === 'FILENAME');

/* ---- Solve Challenge: Hash ---- */
var r6 = CS.solveChallenge({
  category: 'Hash / Password',
  question: 'Identify and crack this hash: 5f4dcc3b5aa765d61d8327deb882cf99',
  description: 'MD5 hash',
  requiredAnswerType: 'Hash',
  hints: '',
  target: '',
  artifact: '5f4dcc3b5aa765d61d8327deb882cf99',
  customPatterns: null
});
ok('Challenge: hash as best answer', r6.bestAnswer === '5f4dcc3b5aa765d61d8327deb882cf99' && r6.answerType === 'HASH');
ok('Challenge: hash candidate extracted', r6.alternatives.some(function(a) { return a.type === 'HASH' && a.value === '5f4dcc3b5aa765d61d8327deb882cf99'; }) || r6.bestAnswer === '5f4dcc3b5aa765d61d8327deb882cf99');

/* ---- Solve Challenge: No reliable answer ---- */
var r7 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the meaning of life?',
  description: 'Just a philosophical question.',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: 'random garbage text',
  customPatterns: null
});
ok('Challenge: low confidence -> no reliable answer', r7.noReliableAnswer === true || r7.confidence < 0.3);

/* ---- Solve Challenge: Text answer ---- */
var r8 = CS.solveChallenge({
  category: 'Crypto',
  question: 'Decode the message.',
  description: 'ROT13 encoded',
  requiredAnswerType: 'Text',
  hints: '',
  target: '',
  artifact: C.rotN('Hello World', 13),
  customPatterns: null
});
ok('Challenge: ROT13 decode', r8.bestAnswer === 'Hello World');
ok('Challenge: answer type TEXT', r8.answerType === 'TEXT');

/* ---- Solve Challenge: Domain ---- */
var r9 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the C2 domain?',
  description: 'Malware connects to evil.com',
  requiredAnswerType: 'Domain',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: domain from description', r9.bestAnswer === 'evil.com');
ok('Challenge: answer type DOMAIN', r9.answerType === 'DOMAIN');

/* ---- Solve Challenge: URL ---- */
var r10 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the phishing URL?',
  description: 'Visit http://phishingsite.com/login',
  requiredAnswerType: 'URL',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: URL from description', r10.bestAnswer && r10.bestAnswer.indexOf('http://phishingsite.com/login') >= 0);
ok('Challenge: answer type URL', r10.answerType === 'URL');

/* ---- Solve Challenge: Email ---- */
var r11 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the contact email?',
  description: 'Email us at admin@example.com',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: email as best answer', r11.bestAnswer === 'admin@example.com' && r11.answerType === 'EMAIL');
ok('Challenge: email from description', r11.alternatives.some(function(a) { return a.type === 'EMAIL' && a.value === 'admin@example.com'; }) || r11.bestAnswer === 'admin@example.com');

/* ---- Conflicting candidates ---- */
var r12 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the port?',
  description: 'Ports found: 22, 80, 443',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: conflicting ports', r12.alternatives.length >= 2);
var ports = r12.alternatives.filter(function(a) { return a.type === 'PORT'; });
ok('Challenge: multiple port candidates', ports.length >= 2);

/* ---- File-derived candidate (simulated) ---- */
var fileText = 'flag{from_file}';
var r13 = CS.solveChallenge({
  category: 'Forensics',
  question: 'Find the flag in the file.',
  description: 'File contains flag',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: 'FILE ANALYSIS:\nFile type: PNG image\nSuspicious strings: flag{from_file}\nFILE CONTENT:\n' + fileText,
  customPatterns: null
});
ok('Challenge: file-derived flag', r13.bestAnswer && r13.bestAnswer.indexOf('flag{from_file}') >= 0);

/* ---- Malformed question ---- */
var r14 = CS.solveChallenge({
  category: 'Auto Detect',
  question: '???',
  description: 'No clear question',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: C.b64Encode('Hello'),
  customPatterns: null
});
ok('Challenge: malformed question still solves artifact', r14.bestAnswer === 'Hello' || r14.alternatives.some(function(a) { return a.value === 'Hello'; }));

/* ---- Empty fields ---- */
var r15 = CS.solveChallenge({
  category: 'Auto Detect',
  question: '',
  description: '',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: empty input handled', r15.noReliableAnswer === true);

/* ---- XSS-safe rendering ---- */
var r16 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: '<img src=x onerror=alert(1)>',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: XSS payload handled', r16 && typeof r16 === 'object');

/* ---- Huge input safety ---- */
var huge = 'A'.repeat(60000);
var r17 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is this?',
  description: huge,
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: huge input handled', r17 && typeof r17 === 'object');

/* ---- Duplicate candidate removal ---- */
var r18 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: 'flag{test} flag{test} flag{test}',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
var flags = r18.alternatives.filter(function(a) { return a.type === 'FLAG' && a.value === 'flag{test}'; });
ok('Challenge: duplicate flag removed', flags.length <= 1);

/* ---- Category-specific transforms ---- */
var cryptoTransforms = CS.CATEGORY_TRANSFORMS.Crypto;
ok('Crypto has Base64', cryptoTransforms.indexOf('Base64') >= 0);
ok('Crypto has Hex', cryptoTransforms.indexOf('Hex') >= 0);
ok('Crypto has Caesar', cryptoTransforms.indexOf('Caesar sweep') >= 0);
ok('Crypto has XOR', cryptoTransforms.indexOf('XOR single-byte') >= 0);

var forensicsTransforms = CS.CATEGORY_TRANSFORMS.Forensics;
ok('Forensics has magic-bytes', forensicsTransforms.indexOf('magic-bytes') >= 0);
ok('Forensics has strings', forensicsTransforms.indexOf('strings') >= 0);

/* ---- Alternative candidates structure ---- */
var r19 = CS.solveChallenge({
  category: 'Crypto',
  question: 'What is the flag?',
  description: 'Base64: ' + C.b64Encode('flag{alt1}') + ' or ' + C.b64Encode('flag{alt2}'),
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: alternatives array exists', Array.isArray(r19.alternatives));
ok('Challenge: alternatives have structure', r19.alternatives.every(function(a) { return a.value && a.type && a.confidenceLabel && a.evidence; }));

/* ---- Confidence labels ---- */
var r20 = CS.solveChallenge({
  category: 'Crypto',
  question: 'What is the flag?',
  description: 'flag{high_conf}',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Challenge: confidence label CONFIRMED', r20.confidenceLabel === 'CONFIRMED' || r20.confidenceLabel === 'HIGH CONFIDENCE');

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);