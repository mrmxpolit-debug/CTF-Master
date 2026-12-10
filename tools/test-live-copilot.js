/* Regression tests for CTFLiveCopilot (shared/ctf-live-copilot.js)
   Run: node tools/test-live-copilot.js
*/
'use strict';
const path = require('path');

require(path.resolve(__dirname, '../shared/ctf-core.js'));
require(path.resolve(__dirname, '../shared/magics.js'));
require(path.resolve(__dirname, '../shared/playbooks.js'));
require(path.resolve(__dirname, '../shared/ctf-solver.js'));
require(path.resolve(__dirname, '../shared/ctf-challenge-solver.js'));
require(path.resolve(__dirname, '../shared/ctf-live-copilot.js'));

const Copilot = globalThis.CTFLiveCopilot;

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? '-> ' + extra : ''); }
}

ok('CTFLiveCopilot initialized', !!Copilot && typeof Copilot.analyzeContext === 'function');
ok('Exposes all 9 live categories', Array.isArray(Copilot.LIVE_CATEGORIES) && Copilot.LIVE_CATEGORIES.length === 9);
ok('Exposes exact 4 flag verification statuses',
  JSON.stringify(Copilot.FLAG_STATUSES) === JSON.stringify([
    'Candidate',
    'Format checked',
    'Evidence supported',
    'Verified by competition platform'
  ])
);

/* 1. Category classification across all 9 categories */
const catCases = [
  [{ title: 'RSA Oracle', description: 'Decrypt ciphertext using modulus n and exponent e=3' }, 'Cryptography'],
  [{ title: 'Corrupt Disk', description: 'Memory dump volatility filescan and carved deleted ZIP header' }, 'Digital Forensics'],
  [{ title: 'Hidden Pixel', description: 'Check PNG LSB with zsteg and steghide spectrogram' }, 'Steganography'],
  [{ title: 'Admin Panel', description: 'Test login cookie JWT and SQL injection on https endpoint' }, 'Web Security'],
  [{ title: 'Crackme ELF', description: 'Decompile ELF binary in Ghidra to recover license key' }, 'Reverse Engineering'],
  [{ title: 'Shadow Handle', description: 'OSINT username geolocation and whois crt.sh recon' }, 'OSINT'],
  [{ title: 'Stack Smash', description: 'Buffer overflow ROP chain ret2win via nc chall.ctf 1337' }, 'Binary Exploitation'],
  [{ title: 'Wire Trace', description: 'Analyze pcapng capture in Wireshark and tshark HTTP stream' }, 'Network Analysis'],
  [{ title: 'Mystery Box', description: 'Strange puzzle with weird symbols' }, 'Miscellaneous']
];
catCases.forEach(([ctx, expected]) => {
  const res = Copilot.detectCategory(Copilot.normalizeContext(ctx), []);
  ok('Category classification: ' + expected, res.category === expected, 'got ' + res.category);
});

/* 2. Missing-information gap detection (no hallucination) */
const emptyRes = Copilot.analyzeContext({});
ok('Empty context triggers missing-context gap', emptyRes.missingInfo.some((g) => g.id === 'missing-context'));
ok('Empty context yields 0 fabricated candidates', emptyRes.candidates.length === 0);

const binNoFileRes = Copilot.analyzeContext({
  title: 'Packet Mystery',
  description: 'Inspect the pcapng capture for hidden data.',
  category: 'Network Analysis'
});
ok('Missing file bytes flagged when Network Analysis file not attached',
  binNoFileRes.missingInfo.some((g) => g.id === 'missing-file-bytes')
);
ok('Missing flag format flagged when flagFormat omitted',
  binNoFileRes.missingInfo.some((g) => g.id === 'missing-flag-format')
);

/* 3. Real decoding + evidence + flag status evaluation (never auto-platform-verified) */
// Encode C3i{live_test_flag} -> Hex -> Base64
const secretFlag = 'C3i{live_test_flag}';
const hexInner = Buffer.from(secretFlag, 'utf8').toString('hex');
const b64Outer = Buffer.from(hexInner, 'utf8').toString('base64');

const cryptoRes = Copilot.analyzeContext({
  competition: 'C3iHub IIT Kanpur',
  title: 'Layered Cipher',
  description: 'Decode this payload carefully.',
  flagFormat: 'C3i{...}',
  artifact: b64Outer
});

ok('Crypto context detects Cryptography', cryptoRes.category === 'Cryptography');
ok('Crypto solver uncovers C3i{live_test_flag}', cryptoRes.candidates.some((c) => c.value === secretFlag));
const topCand = cryptoRes.candidates.find((c) => c.value === secretFlag);
ok('Matching format + transform chain yields Evidence supported', topCand && topCand.status === 'Evidence supported', topCand && topCand.status);
ok('Engine NEVER auto-marks Verified by competition platform', cryptoRes.candidates.every((c) => c.status !== 'Verified by competition platform'));

/* 4. Format mismatch vs Format checked vs user platform confirmation */
const wrongFmtVer = Copilot.evaluateCandidateVerification('flag{wrong_prefix}', { flagFormat: 'C3i{...}' }, 'Matched directly');
ok('Mismatched prefix does not reach Format checked', wrongFmtVer.formatCheck.matches === false && wrongFmtVer.status === 'Candidate');

const directFmtVer = Copilot.evaluateCandidateVerification('HCL{manual_check}', { flagFormat: 'HCL{...}' }, 'Observed in prompt');
ok('Direct format match reaches Format checked', directFmtVer.formatCheck.matches === true && directFmtVer.status === 'Format checked');

const denyAutoPlatform = Copilot.updateFlagStatus(topCand, 'Verified by competition platform', {});
ok('Refuses Verified by competition platform without explicit userConfirmed', denyAutoPlatform.ok === false);

const allowUserPlatform = Copilot.updateFlagStatus(topCand, 'Verified by competition platform', { userConfirmed: true });
ok('Allows Verified by competition platform when userConfirmed=true', allowUserPlatform.ok === true && allowUserPlatform.candidate.status === 'Verified by competition platform');

/* 5. Prototype pollution & URL sanitization on import */
const evilJson = '{"title":"Evil","sourceUrl":"javascript:alert(1)","__proto__":{"polluted":true},"constructor":{"bad":1},"files":[{"name":"a.png","url":"javascript:evil()"}]}';
const impEvil = Copilot.parseImportedContext(evilJson);
ok('Evil context import succeeds with sanitization', impEvil.ok === true);
ok('javascript: sourceUrl stripped', impEvil.context.sourceUrl === '');
ok('javascript: file url stripped', impEvil.context.files[0].url === '');
ok('Prototype pollution key stripped', Object.prototype.hasOwnProperty.call(impEvil.context, '__proto__') === false && ({}).polluted === undefined);

/* 6. Hash round-trip encodeContextHash -> parseImportedContext */
const sampleCtx = {
  competition: 'HCL CTF',
  title: 'PNG Mystery',
  category: 'Steganography',
  points: '300',
  flagFormat: 'HCL{...}',
  hints: ['Check chunks'],
  sourceUrl: 'https://ctf.example.com/challenges/12'
};
const hashVal = '#live?ctx=' + encodeURIComponent(Copilot.encodeContextHash(sampleCtx));
const decodedHash = Copilot.parseImportedContext(hashVal);
ok('Hash context round-trips competition & title', decodedHash.ok === true && decodedHash.context.competition === 'HCL CTF' && decodedHash.context.title === 'PNG Mystery');
ok('Hash context preserves points & flagFormat', decodedHash.context.points === '300' && decodedHash.context.flagFormat === 'HCL{...}');

/* 7. File byte summarization (PNG signature + strings + flag) */
const pngBytes = new Uint8Array(Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
  Buffer.from('IHDR_test_DSCI{png_strings_hit}_end', 'utf8')
]));
const fSum = Copilot.summarizeFileBytes('evidence.png', pngBytes);
ok('summarizeFileBytes identifies PNG magic', fSum.detectedTypes.some((t) => /PNG/i.test(t.name)));
ok('summarizeFileBytes extracts printable strings with DSCI flag', fSum.strings.some((s) => s.indexOf('DSCI{png_strings_hit}') >= 0));

const fileRes = Copilot.analyzeContext({
  title: 'Image Triage',
  flagFormat: 'DSCI{...}'
}, { fileAnalyses: [fSum] });
ok('Attached PNG file analysis extracts DSCI flag as Evidence supported',
  fileRes.candidates.some((c) => c.value === 'DSCI{png_strings_hit}' && (c.status === 'Evidence supported' || c.status === 'Format checked'))
);

/* 8. V45 codeBlocks normalization, category cues & solver execution */
const codeSecret = 'HCL{code_block_solved}';
const codeB64 = Buffer.from(codeSecret, 'utf8').toString('base64');
const codeBlockRes = Copilot.analyzeContext({
  competition: 'HCL',
  title: 'Code Block Decode',
  description: 'Inspect the snippet below.',
  flagFormat: 'HCL{...}',
  codeBlocks: [codeB64, 'aes xor rsa cipher']
});
ok('normalizeContext preserves codeBlocks array', Array.isArray(codeBlockRes.context.codeBlocks) && codeBlockRes.context.codeBlocks.length === 2);
ok('analyzeContext detects Cryptography from codeBlocks cues', codeBlockRes.category === 'Cryptography');
ok('analyzeContext solves encoded flag inside codeBlocks', codeBlockRes.candidates.some((c) => c.value === codeSecret));

console.log('\n' + pass + ' passed, ' + fail + ' failed (live copilot tests)');
process.exit(fail ? 1 : 0);

