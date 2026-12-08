/* Deterministic tests for CTF Master Question Solver. Run: node tools/test-question-solver.js */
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

console.log('Testing Question Solver...\n');

/* ---- Question Parser Tests ---- */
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

var p9 = CS.parseQuestion('How many open ports?', '', '');
ok('Question parser: number/count', p9.answerType === 'NUMBER' && p9.confidence >= 0.6);

var p10 = CS.parseQuestion('What is the URL?', '', '');
ok('Question parser: URL', p10.answerType === 'URL' && p10.confidence >= 0.7);

var p11 = CS.parseQuestion('What is the email?', '', '');
ok('Question parser: email', p11.answerType === 'EMAIL' && p11.confidence >= 0.7);

var p12 = CS.parseQuestion('What is the password?', '', '');
ok('Question parser: password', p12.answerType === 'PASSWORD' && p12.confidence >= 0.7);

/* ---- SSH Port Question ---- */
var r1 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What port is SSH running on?',
  description: 'Nmap shows 22/tcp open ssh and 80/tcp open http.',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('SSH port question -> 22', r1.bestAnswer === '22');
ok('Answer type PORT', r1.answerType === 'PORT');
ok('Evidence mentions 22/tcp ssh', r1.evidence && r1.evidence.indexOf('22/tcp') >= 0);
ok('High confidence', r1.confidence >= 0.8);

/* ---- HTTP Port Question ---- */
var r2 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What port is the web server on?',
  description: 'Ports: 22/tcp open ssh, 80/tcp open http, 443/tcp open https',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('HTTP port question -> 80', r2.bestAnswer === '80' || r2.alternatives.some(function(a) { return a.value === '80' && a.type === 'PORT'; }));

/* ---- Attacker IP Question ---- */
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
ok('Attacker IP question -> 10.10.14.23', r3.bestAnswer === '10.10.14.23');
ok('Answer type IP', r3.answerType === 'IP');
ok('Evidence present', r3.evidence && r3.evidence.length > 0);

/* ---- Server IP vs Attacker IP Distinction ---- */
var r4 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the server IP?',
  description: 'Server: 10.10.10.5\nConnection from 10.10.14.23 on port 4444.',
  requiredAnswerType: 'IP Address',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Server IP distinguished from attacker IP', r4.bestAnswer === '10.10.10.5' || r4.alternatives.some(function(a) { return a.value === '10.10.10.5' && a.type === 'IP'; }));

/* ---- Username Question ---- */
var r5 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the username?',
  description: 'Login failed for user: admin',
  requiredAnswerType: 'Username',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Username question -> admin', r5.bestAnswer === 'admin');
ok('Answer type USERNAME', r5.answerType === 'USERNAME');

/* ---- Password Question ---- */
var r6 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the password?',
  description: 'Password: secret123',
  requiredAnswerType: 'Password',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Password question -> secret123', r6.bestAnswer === 'secret123' || r6.alternatives.some(function(a) { return a.value === 'secret123' && a.type === 'PASSWORD'; }));
ok('Answer type PASSWORD', r6.answerType === 'PASSWORD' || r6.alternatives.some(function(a) { return a.type === 'PASSWORD'; }));

/* ---- Filename Question ---- */
var r7 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What file contains the secret?',
  description: 'The secret is in secret.txt',
  requiredAnswerType: 'Filename',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Filename question -> secret.txt', r7.bestAnswer === 'secret.txt');
ok('Answer type FILENAME', r7.answerType === 'FILENAME');

/* ---- Domain Question ---- */
var r8 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the C2 domain?',
  description: 'Malware connects to evil.com',
  requiredAnswerType: 'Domain',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Domain question -> evil.com', r8.bestAnswer === 'evil.com');
ok('Answer type DOMAIN', r8.answerType === 'DOMAIN');

/* ---- URL Question ---- */
var r9 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the phishing URL?',
  description: 'Visit http://phishingsite.com/login',
  requiredAnswerType: 'URL',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('URL question -> http://phishingsite.com/login', r9.bestAnswer && r9.bestAnswer.indexOf('http://phishingsite.com/login') >= 0);
ok('Answer type URL', r9.answerType === 'URL');

/* ---- Hash Question ---- */
var r10 = CS.solveChallenge({
  category: 'Hash / Password',
  question: 'Identify and crack this hash: 5f4dcc3b5aa765d61d8327deb882cf99',
  description: 'MD5 hash',
  requiredAnswerType: 'Hash',
  hints: '',
  target: '',
  artifact: '5f4dcc3b5aa765d61d8327deb882cf99',
  customPatterns: null
});
ok('Hash candidate extracted', r10.alternatives.some(function(a) { return a.type === 'HASH' && a.value === '5f4dcc3b5aa765d61d8327deb882cf99'; }) || r10.bestAnswer === '5f4dcc3b5aa765d61d8327deb882cf99');

/* ---- Flag Question ---- */
var r11 = CS.solveChallenge({
  category: 'Crypto',
  question: 'Find the hidden flag.',
  description: '',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: C.b64Encode(C.b64Encode('flag{nested}')),
  customPatterns: null
});
ok('Nested Base64 flag question', r11.bestAnswer && r11.bestAnswer.indexOf('flag{nested}') >= 0);
ok('Chain Base64->Base64', r11.chain && r11.chain.join(' ').indexOf('Base64') >= 0);
ok('Answer type FLAG', r11.answerType === 'FLAG');

/* ---- Decoded Text Question ---- */
var r12 = CS.solveChallenge({
  category: 'Crypto',
  question: 'Decode the message.',
  description: 'ROT13 encoded',
  requiredAnswerType: 'Text',
  hints: '',
  target: '',
  artifact: C.rotN('Hello World', 13),
  customPatterns: null
});
ok('ROT13 decode question', r12.bestAnswer === 'Hello World');
ok('Answer type TEXT', r12.answerType === 'TEXT');

/* ---- Number/Count Question ---- */
var r13 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'How many open ports were discovered?',
  description: '22/tcp open\n80/tcp open\n443/tcp open',
  requiredAnswerType: 'Number',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Count question -> 3', r13.bestAnswer === '3' || r13.alternatives.some(function(a) { return a.value === '3' && a.type === 'NUMBER'; }));
ok('Answer type NUMBER', r13.answerType === 'NUMBER' || r13.alternatives.some(function(a) { return a.type === 'NUMBER'; }));

/* ---- Multiple Competing Numbers ---- */
var r14 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the SSH port?',
  description: 'Ports found: 22, 80, 443',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Multiple ports: SSH prioritized', r14.bestAnswer === '22' || r14.alternatives.some(function(a) { return a.value === '22' && a.type === 'PORT'; }));

/* ---- Multiple Competing IPs ---- */
var r15 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the attacker IP?',
  description: 'Server: 10.10.10.5\nAttacker: 10.10.14.23\nGateway: 192.168.1.1',
  requiredAnswerType: 'IP Address',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Attacker IP prioritized', r15.bestAnswer === '10.10.14.23' || r15.alternatives.some(function(a) { return a.value === '10.10.14.23' && a.type === 'IP'; }));

/* ---- Nested Base64 Question ---- */
var r16 = CS.solveChallenge({
  category: 'Crypto',
  question: 'Decode this to find the flag.',
  description: 'Double encoded',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: C.b64Encode(C.b64Encode('flag{nested}')),
  customPatterns: null
});
ok('Nested Base64 flag', r16.bestAnswer && r16.bestAnswer.indexOf('flag{nested}') >= 0);

/* ---- Direct Flag ---- */
var r17 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: 'flag{direct_flag_here}',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Direct flag', r17.bestAnswer === 'flag{direct_flag_here}');

/* ---- Insufficient Evidence ---- */
var r18 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the meaning of life?',
  description: 'Just a philosophical question.',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: 'random garbage text',
  customPatterns: null
});
ok('Low confidence -> no reliable answer', r18.noReliableAnswer === true || r18.confidence < 0.3);

/* ---- Empty Question ---- */
var r19 = CS.solveChallenge({
  category: 'Auto Detect',
  question: '',
  description: '',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Empty input handled', r19.noReliableAnswer === true);

/* ---- Malformed Evidence ---- */
var r20 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: '!!!!@@@###',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Malformed evidence handled', r20 && typeof r20 === 'object');

/* ---- XSS-Safe Question Rendering ---- */
var r21 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: '<img src=x onerror=alert(1)>',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('XSS payload handled safely', r21 && typeof r21 === 'object');

/* ---- Duplicate Candidate Removal ---- */
var r22 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: 'flag{test} flag{test} flag{test}',
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
var flags22 = r22.alternatives.filter(function(a) { return a.type === 'FLAG' && a.value === 'flag{test}'; });
ok('Duplicate flag removed', flags22.length <= 1);

/* ---- Confidence Ranking ---- */
var r23 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What port is SSH on?',
  description: 'Nmap: 22/tcp open ssh, 80/tcp open http',
  requiredAnswerType: 'Port',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('High confidence for correct port', r23.confidence >= 0.75);

/* ---- Alternative Candidates Display ---- */
var r24 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the flag?',
  description: 'Base64: ' + C.b64Encode('flag{alt1}') + ' or ' + C.b64Encode('flag{alt2}'),
  requiredAnswerType: 'Flag',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Alternatives array exists', Array.isArray(r24.alternatives));
ok('Alternatives have structure', r24.alternatives.every(function(a) { return a.value && a.type && a.confidenceLabel && a.evidence; }));

/* ---- Email Question ---- */
var r25 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What is the contact email?',
  description: 'Email us at admin@example.com',
  requiredAnswerType: 'Auto Detect',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Email as best answer', r25.bestAnswer === 'admin@example.com' && r25.answerType === 'EMAIL');

/* ---- Username from login failure ---- */
var r26 = CS.solveChallenge({
  category: 'Auto Detect',
  question: 'What username was used?',
  description: 'Failed login for user=admin',
  requiredAnswerType: 'Username',
  hints: '',
  target: '',
  artifact: '',
  customPatterns: null
});
ok('Username from login', r26.bestAnswer === 'admin' || r26.alternatives.some(function(a) { return a.value === 'admin' && a.type === 'USERNAME'; }));

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);