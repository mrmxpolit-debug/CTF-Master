/* Sanity tests for CTF Master core libs. Run: node tools/test-core.js */
'use strict';
require('../shared/ctf-core.js');
require('../shared/magics.js');
require('../shared/wordlists.js');
require('../shared/payloads.js');
require('../shared/playbooks.js');

var C = globalThis.CTFCore;
var M = globalThis.CTFMagic;
var pass = 0, fail = 0;
function eq(name, got, want) {
  if (got === want) { pass++; }
  else { fail++; console.log('FAIL', name, '\n  got :', JSON.stringify(got), '\n  want:', JSON.stringify(want)); }
}
function ok(name, cond) {
  if (cond) { pass++; } else { fail++; console.log('FAIL', name); }
}

/* ---- hashes vs RFC vectors ---- */
eq('md5 empty', C.md5(''), 'd41d8cd98f00b204e9800998ecf8427e');
eq('md5 abc', C.md5('abc'), '900150983cd24fb0d6963f7d28e17f72');
eq('md5 fox', C.md5('The quick brown fox jumps over the lazy dog'), '9e107d9d372bb6826bd81d3542a419d6');
eq('sha1 empty', C.sha1(''), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
eq('sha1 abc', C.sha1('abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
eq('sha1 fox', C.sha1('The quick brown fox jumps over the lazy dog'), '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12');
eq('sha256 abc', C.sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
eq('sha256 fox', C.sha256('The quick brown fox jumps over the lazy dog'), 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592');
// long input crossing many blocks
var long = 'A'.repeat(1000);
var nc = require('crypto');
eq('sha1 long vs node', C.sha1(long), nc.createHash('sha1').update(long).digest('hex'));
eq('sha256 long vs node', C.sha256(long), nc.createHash('sha256').update(long).digest('hex'));
eq('md5 long vs node', C.md5(long), nc.createHash('md5').update(long).digest('hex'));

/* ---- encodings ---- */
var uni = 'héllo wörld 你好 flag{test_123}';
eq('b64 roundtrip', C.b64Decode(C.b64Encode(uni)), uni);
ok('b64 urlsafe no pad', C.b64Encode(uni, true).indexOf('=') < 0 && C.b64Encode(uni, true).indexOf('+') < 0);
eq('b32 roundtrip', C.b32Decode(C.b32Encode(uni)), uni);
eq('b58 roundtrip', C.b58Decode(C.b58Encode(uni)), uni);
eq('b58 zeros', C.b58Decode(C.b58Encode(new Uint8Array([0, 0, 255]))), C.bytesToUtf8(new Uint8Array([0, 0, 255])));
for (var n = 0; n <= 12; n++) {
  var buf = new Uint8Array(n);
  for (var j = 0; j < n; j++) buf[j] = (j * 37 + n) & 0xff;
  eq('a85 roundtrip len' + n, C.a85Decode(C.a85Encode(buf)), C.bytesToUtf8(buf));
}
eq('hex roundtrip', C.bytesToUtf8(C.fromHex(C.toHex(C.utf8ToBytes(uni)))), uni);
eq('binary roundtrip', C.decodeRadix(C.encodeRadix('flag{bin}', 2, ' '), 2), 'flag{bin}');
eq('dec roundtrip', C.decodeRadix(C.encodeRadix('CTF!', 10, ','), 10), 'CTF!');
var urlOrig = 'a b&c=d+e%20f';
eq('url roundtrip', C.urlDecode(C.urlEncode(urlOrig)), urlOrig);
eq('url plus-as-space', C.urlDecode('a+b+c'), 'a b c');
eq('html roundtrip', C.htmlDecode(C.htmlEncode('<script>&"\'')), '<script>&"\'');

/* ---- classical ciphers ---- */
eq('rot13 involution', C.rotN(C.rotN('Hello, World! xyz', 13), 13), 'Hello, World! xyz');
eq('rotN identity', C.rotN('abcXYZ', 26), 'abcXYZ');
eq('rot47 roundtrip', C.rot47(C.rot47('ABC abc 123 !@#')), 'ABC abc 123 !@#');
eq('atbash involution', C.atbash(C.atbash('Attack at Dawn')), 'Attack at Dawn');
eq('vig roundtrip', C.vigenereDecode(C.vigenereEncode('ATTACKATDAWN', 'LEMON'), 'LEMON'), 'ATTACKATDAWN');
// classic vector: ATTACKATDAWN + LEMON -> LXFOPVEFRNHR
eq('vig known', C.vigenereEncode('ATTACKATDAWN', 'LEMON'), 'LXFOPVEFRNHR');
eq('rail enc known', C.railFenceEncode('WEAREDISCOVEREDFLEEATONCE', 3), 'WECRLTEERDSOEEFEAOCAIVDEN');
eq('rail dec known', C.railFenceDecode('WECRLTEERDSOEEFEAOCAIVDEN', 3), 'WEAREDISCOVEREDFLEEATONCE');
for (var r = 2; r <= 6; r++) {
  var t = 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG123';
  eq('rail roundtrip r=' + r, C.railFenceDecode(C.railFenceEncode(t, r), r), t);
}
eq('a1z26 simple', C.a1z26Decode('8-5-12-12-15'), 'HELLO');
eq('a1z26 encode', C.a1z26Encode('hi'), '8-9');
eq('morse known', C.morseDecode('.... .. / - .... . .-. .'), 'HI THERE');
eq('morse roundtrip', C.morseDecode(C.morseEncode('SOS 911')), 'SOS 911');
eq('bacon known', C.baconianDecode('AAAAA AAAAB AAABA AAABB AABAA'), 'ABCDE');
eq('bacon roundtrip', C.baconianDecode(C.baconianEncode('secret')).trim(), 'SECRET');

/* ---- xor ---- */
eq('xor roundtrip', C.xorWithKey(C.xorWithKey('attack at dawn', 'KEY'), 'KEY'), 'attack at dawn');
var bruteTarget = C.latin1ToBytes(C.xorWithKey('the quick brown fox says hello world', '\x42'));
ok('xorBrute finds key', C.xorBruteSingle(bruteTarget, 3)[0].key === 0x42);

/* ---- hash id + crack ---- */
ok('identify md5', C.identifyHash('5f4dcc3b5aa765d61d8327deb882cf99').indexOf('MD5') >= 0);
ok('identify bcrypt', C.identifyHash('$2y$10$abcdefghijklmnopqrstuv').indexOf('bcrypt') >= 0);
ok('identify sha512crypt', C.identifyHash('$6$salt$somesaltvalue').some(function (x) { return x.indexOf('sha512crypt') >= 0; }));
ok('identify sha256 len64', C.identifyHash('a'.repeat(64)).indexOf('SHA-256') >= 0);
var cracked = null;
C.crackHash(C.md5('letmein'), globalThis.CTFWordlist, 'md5').then(function (r) {
  eq('crackHash md5 letmein', r.found, 'letmein');
  finish();
});
function finish() {
  /* ---- jwt ---- */
  function b64u(o) { return C.b64Encode(JSON.stringify(o), true); }
  var jwt = b64u({ alg: 'HS256', typ: 'JWT' }) + '.' + b64u({ sub: '1234', name: 'hacker', admin: false }) + '.sig';
  var jd = C.jwtDecode(jwt);
  eq('jwt payload', jd.payload.name, 'hacker');
  ok('jwt notes', jd.notes.length > 0);
  try { C.jwtDecode('not-a-jwt'); ok('jwt rejects garbage', false); } catch (e) { ok('jwt rejects garbage', true); }

  /* ---- flags + detection ---- */
  var text = 'nothing here picoCTF{f4ke_fl4g} and FLAG{Another_One} plus ZmxhZ3tiYXNlNjR9 end';
  var flags = C.flagScan(text);
  ok('flagScan finds pico', flags.indexOf('picoCTF{f4ke_fl4g}') >= 0);
  ok('flagScan finds FLAG{}', flags.indexOf('FLAG{Another_One}') >= 0);
  var det = C.detectEncodings('picoCTF{f4ke_fl4g} and ' + C.b64Encode('hello secret world'));
  ok('detect b64', det.some(function (d) { return d.name.indexOf('Base64') === 0; }));
  var detHex = C.detectEncodings(C.toHex(C.utf8ToBytes('decode me please')));
  ok('detect hex', detHex.some(function (d) { return d.name === 'Hex'; }));
  var detBin = C.detectEncodings(Array.from(C.utf8ToBytes('OK')).map(function (b) { return b.toString(2).padStart(8, '0'); }).join(' '));
  ok('detect binary', detBin.some(function (d) { return d.name === 'Binary'; }));
  ok('caesarAll ranks shift', C.caesarAll('wkh iodj lv klghqkhuh')[0].text.toLowerCase().indexOf('the flag') >= 0);
  var fr = C.charFrequency('aaaaab');
  ok('frequency IC', typeof fr.indexOfCoincidence === 'number' && fr.totalLetters === 6);

  /* ---- stego ---- */
  eq('zw roundtrip', C.zwDecode(C.zwEncode('hidden message here', '')), 'hidden message here');
  eq('zw carrier keeps text', C.zwDecode('visible words' + C.zwEncode('sneaky', '') + 'tail'), 'sneaky');
  var wsCover = 'line one\nline two\nline three';
  eq('ws stego roundtrip', C.wsStegoDecode(C.wsStegoEncode(wsCover, 'tab tab space')), 'tab tab space');

  /* ---- forensics ---- */
  var pngHead = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  ok('identify png', M.identifyBytes(pngHead).some(function (h) { return h.name === 'PNG image'; }));
  // build fake png with tEXt chunk
  var chunk = [0, 0, 0, 9]; // length 9
  chunk = chunk.concat([0x74, 0x45, 0x58, 0x74]); // tEXt
  var dataStr = 'Flag\x00flag{x_in_text}';
  for (var k2 = 0; k2 < dataStr.length; k2++) chunk.push(dataStr.charCodeAt(k2));
  chunk = chunk.concat([0, 0, 0, 0]); // crc
  chunk = chunk.concat([0, 0, 0, 0]); // IEND len
  chunk = chunk.concat([0x49, 0x45, 0x4e, 0x44]);
  chunk = chunk.concat([0xae, 0x42, 0x60, 0x82]);
  chunk = chunk.concat([0x41, 0x41]); // trailing
  var fakePng = new Uint8Array(pngHead.length + chunk.length);
  fakePng.set(pngHead, 0); fakePng.set(chunk, pngHead.length);
  var chunks = M.parsePngChunks(fakePng);
  ok('png chunks parsed', chunks && chunks.some(function (c) { return c.type === 'tEXt'; }));
  ok('png trailing found', M.scanEmbedded(fakePng).some(function (f) { return f.offset >= fakePng.length - 2; }));
  var zipBlob = new Uint8Array(200); zipBlob[0] = 0x50; zipBlob[1] = 0x4b;
  ok('entropy sane const', M.entropyOfChunk(new Uint8Array(64)) === 0);
  var rnd = new Uint8Array(1024); nc.webcrypto.getRandomValues(rnd);
  ok('entropy sane random', M.entropyOfChunk(rnd) > 7);
  ok('strings extract', M.extractStrings(C.utf8ToBytes('\x00\x01flag_is_here\x02more strings here')).some(function (s) { return s.indexOf('flag_is_here') === 0; }));

  /* ---- misc lib shape ---- */
  ok('payloads loaded', Object.keys(globalThis.CTFPayloads).length >= 10);
  ok('wordlist size', globalThis.CTFWordlist.length > 150);
  var pb = globalThis.CTFPlaybooks;
  ok('playbooks complete', pb.categories.every(function (cat) { return pb.difficulties.every(function (d) { return pb.data[cat] && Array.isArray(pb.data[cat][d]) && pb.data[cat][d].length > 0; }); }));

  /* ---- security: ReDoS guard + flagScan budget ---- */
  // Unsafe patterns are skipped (not thrown), and valid patterns still work.
  ok('skip nested quantifier (a+)+', C.flagScan('aaaaaa', [new RegExp('(a+)+$', 'g')]).length === 0);
  ok('skip nested quantifier ([a-z]+)*', C.flagScan('abc', [new RegExp('([a-z]+)*x$', 'g')]).length === 0);
  ok('skip nested digit group (\\d+)*', C.flagScan('abc', [new RegExp('(\\d+)*$', 'g')]).length === 0);
  ok('allow quantified group (ab)+', C.flagScan('ababc', [new RegExp('(ab)+', 'g')]).join(',') === 'abab');
  ok('legit regex still scans', C.flagScan('picoCTF{hi}', [new RegExp('picoCTF\\{[^}]+\\}', 'g')]).join(',') === 'picoCTF{hi}');
  // Mixed list: one unsafe + one safe; unsafe skipped, safe still works.
  var mixed = C.flagScan('xxSECRET{yes}xx', [new RegExp('(a+)+$', 'g'), new RegExp('SECRET\\{[^}]+\\}', 'g')]);
  ok('unsafe pattern skipped, valid still found', mixed.join(',') === 'SECRET{yes}');
  var bigText = 'picoCTF{x}'.repeat(60000); // ~660k chars > 300k budget
  var bigFlags = C.flagScan(bigText);
  ok('flagScan handles >budget input without hanging', bigFlags.indexOf('picoCTF{x}') >= 0);

  /* ---- security: malformed binary parsers must not loop or over-read ---- */
  // PNG with a declared chunk length far beyond the file (truncated file).
  var evilPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0xff, 0xff, 0xff, 0xff, 0x74, 0x45, 0x58, 0x74, 0x41, 0x42]); // len=0xffffffff tEXt
  var evilChunks = M.parsePngChunks(evilPng);
  ok('png huge-length chunk terminates safely', Array.isArray(evilChunks));
  // JPEG with huge segment length (len 0xffff) and truncated body.
  var evilJpg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xff, 0xff, 0x00, 0x01]);
  var evilSegs = M.parseJpegSegments(evilJpg);
  ok('jpeg huge segment terminates safely', Array.isArray(evilSegs));
  // ZIP entry with a huge declared filename length (truncated) must terminate.
  var evilZip = new Uint8Array(80); evilZip[0] = 0x50; evilZip[1] = 0x4b; evilZip[2] = 0x03; evilZip[3] = 0x04;
  evilZip[26] = 0xff; evilZip[27] = 0xff; // fnLen 0xffff
  var evilNames = M.listZipEntries(evilZip);
  ok('zip huge-name entry terminates safely', Array.isArray(evilNames));

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
}
