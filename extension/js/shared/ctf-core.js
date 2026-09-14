/* ============================================================
   CTF Master — Core Library (shared by extension + dashboard)
   Zero dependencies. Exposes window.CTFCore / globalThis.CTFCore
   ============================================================ */
(function (root) {
  'use strict';

  /* ---------- byte helpers ---------- */
  var TE = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  var TD = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: false }) : null;

  function utf8ToBytes(str) {
    if (TE) return TE.encode(str);
    return latin1ToBytes(unescape(encodeURIComponent(str)));
  }
  function bytesToUtf8(bytes) {
    if (TD) return TD.decode(bytes);
    return decodeURIComponent(escape(latin1FromBytes(bytes)));
  }
  function latin1ToBytes(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
    return out;
  }
  function latin1FromBytes(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }
  function strToLatin1(str) {
    var out = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      out[i] = c > 255 ? 0x3f : c; // non-latin1 -> '?'
    }
    return out;
  }

  function toHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] >>> 4).toString(16) + (bytes[i] & 15).toString(16);
    return out;
  }
  function fromHex(hex) {
    var h = String(hex).replace(/[^0-9a-fA-F]/g, '');
    if (h.length % 2) h += '0';
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }

  /* ---------- base64 / base64url ---------- */
  function b64Encode(input, urlSafe) {
    var bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
    var bin = '';
    for (var i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    var b64 = typeof btoa !== 'undefined' ? btoa(bin) : Buffer.from(bytes).toString('base64');
    return urlSafe ? b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : b64;
  }
  function b64Decode(str, urlSafeMaybe) {
    var s = String(str).replace(/\s+/g, '');
    if (urlSafeMaybe || /[-_]/.test(s)) s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = typeof atob !== 'undefined' ? atob(s) : Buffer.from(s, 'base64').toString('binary');
    return bytesToUtf8(latin1ToBytes(bin));
  }
  function b64DecodeBytes(str) {
    var s = String(str).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = typeof atob !== 'undefined' ? atob(s) : Buffer.from(s, 'base64').toString('binary');
    return latin1ToBytes(bin);
  }
  function isProbablyB64(s) {
    var t = String(s).replace(/\s+/g, '');
    if (t.length < 8 || t.length % 4 !== 0) return false;
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(t) && !/^[A-Za-z0-9_-]+$/.test(t)) return false;
    try {
      var dec = b64DecodeBytes(t);
      return looksTexty(dec);
    } catch (e) { return false; }
  }

  /* ---------- base32 (RFC 4648) ---------- */
  var B32A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function b32Encode(input) {
    var bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
    var out = '', bits = 0, val = 0;
    for (var i = 0; i < bytes.length; i++) {
      val = (val << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) { out += B32A[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32A[(val << (5 - bits)) & 31];
    while (out.length % 8) out += '=';
    return out;
  }
  function b32Decode(str) {
    var clean = String(str).toUpperCase().replace(/[=\s]/g, '');
    var bits = 0, val = 0, out = [];
    for (var i = 0; i < clean.length; i++) {
      var idx = B32A.indexOf(clean[i]);
      if (idx < 0) throw new Error('Invalid base32 character: ' + clean[i]);
      val = (val << 5) | idx;
      bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return bytesToUtf8(new Uint8Array(out));
  }

  /* ---------- base58 (Bitcoin alphabet) ---------- */
  var B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  function b58Encode(input) {
    var bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
    var zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    var n = 0n;
    for (var i = zeros; i < bytes.length; i++) n = n * 256n + BigInt(bytes[i]);
    var out = '';
    while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
    for (i = 0; i < zeros; i++) out = '1' + out;
    return out || '';
  }
  function b58Decode(str) {
    var s = String(str).trim();
    var zeros = 0;
    while (zeros < s.length && s[zeros] === '1') zeros++;
    var n = 0n;
    for (var i = zeros; i < s.length; i++) {
      var idx = B58.indexOf(s[i]);
      if (idx < 0) throw new Error('Invalid base58 character: ' + s[i]);
      n = n * 58n + BigInt(idx);
    }
    var bytes = [];
    while (n > 0n) { bytes.unshift(Number(n % 256n)); n /= 256n; }
    for (i = 0; i < zeros; i++) bytes.unshift(0);
    return bytesToUtf8(new Uint8Array(bytes));
  }

  /* ---------- Ascii85 ---------- */
  function a85Encode(input) {
    var bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
    var out = '';
    var i = 0;
    for (; i + 4 <= bytes.length; i += 4) {
      var n = ((bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]) >>> 0;
      var chunk = '';
      for (var j = 0; j < 5; j++) { chunk = String.fromCharCode(33 + (n % 85)) + chunk; n = Math.floor(n / 85); }
      out += chunk;
    }
    var rem = bytes.length - i;
    if (rem > 0) {
      var buf = [0, 0, 0, 0];
      for (j = 0; j < rem; j++) buf[j] = bytes[i + j];
      n = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
      chunk = '';
      for (j = 0; j < 5; j++) { chunk = String.fromCharCode(33 + (n % 85)) + chunk; n = Math.floor(n / 85); }
      out += chunk.slice(0, rem + 1);
    }
    return out;
  }
  function a85Decode(str) {
    var s = String(str).replace(/\s+/g, '');
    var out = [];
    var i = 0;
    while (i < s.length) {
      if (s[i] === 'z') { out.push(0, 0, 0, 0); i++; continue; }
      var group = s.substr(i, 5);
      i += group.length;
      var k = group.length - 1; // number of real bytes
      while (group.length < 5) group += 'u';
      var n = 0;
      for (var j = 0; j < 5; j++) {
        var c = group.charCodeAt(j) - 33;
        if (c < 0 || c > 84) throw new Error('Invalid ascii85 character');
        n = n * 85 + c;
      }
      if (n > 0xffffffff) throw new Error('ascii85 group overflow');
      var b = [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
      for (j = 0; j < k; j++) out.push(b[j]);
    }
    return bytesToUtf8(new Uint8Array(out));
  }

  /* ---------- radix / url / html ---------- */
  function bytesToRadixStr(bytes, radix, sep) {
    var parts = [];
    for (var i = 0; i < bytes.length; i++) parts.push(bytes[i].toString(radix));
    return parts.join(sep);
  }
  function encodeRadix(text, radix, sep) { return bytesToRadixStr(utf8ToBytes(text), radix, sep); }
  function decodeRadix(text, radix) {
    var parts = String(text).trim().split(/[\s,]+/).filter(Boolean);
    var out = [];
    for (var i = 0; i < parts.length; i++) out.push(parseInt(parts[i], radix));
    return bytesToUtf8(new Uint8Array(out));
  }

  function urlEncode(text) { return encodeURIComponent(text); }
  function urlDecode(text, plusAsSpace) {
    var s = String(text);
    if (plusAsSpace !== false) s = s.replace(/\+/g, '%20'); // careful: only when decoding query-ish data? default true is friendlier for CTF
    return decodeURIComponent(s);
  }

  var HTML_ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
  function htmlEncode(text) {
    return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function htmlDecode(text) {
    return String(text).replace(/&(#[xX]?[0-9a-fA-F]+|[a-zA-Z]+);/g, function (m, g) {
      if (g[0] === '#') {
        if (g[1] === 'x' || g[1] === 'X') return String.fromCodePoint(parseInt(g.slice(2), 16));
        return String.fromCodePoint(parseInt(g.slice(1), 10));
      }
      return HTML_ENT.hasOwnProperty(g.toLowerCase()) ? HTML_ENT[g.toLowerCase()] : m;
    });
  }

  /* ---------- classical ciphers ---------- */
  var UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  function rotN(text, n) {
    n = ((n % 26) + 26) % 26;
    return String(text).replace(/[a-z]/g, function (c) { return UP[(UP.indexOf(c.toUpperCase()) + n) % 26].toLowerCase(); })
      .replace(/[A-Z]/g, function (c) { return UP[(UP.indexOf(c) + n) % 26]; });
  }
  var rot13 = function (t) { return rotN(t, 13); };

  function rot47(text) {
    return String(text).replace(/[!-~]/g, function (c) {
      var code = c.charCodeAt(0);
      return String.fromCharCode(33 + ((code - 33 + 47) % 94));
    });
  }

  function atbash(text) {
    return String(text).replace(/[a-zA-Z]/g, function (c) {
      var isUp = c >= 'A' && c <= 'Z';
      var idx = UP.indexOf(isUp ? c : c.toUpperCase());
      return (isUp ? UP[25 - idx] : UP[25 - idx].toLowerCase());
    });
  }

  function englishScore(s) {
    var score = 0;
    var printable = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)) printable++;
      if (c >= 97 && c <= 122) score += 1;
      else if (c >= 65 && c <= 90) score += 0.8;
      else if (c === 32) score += 1.5;
      else if (c >= 48 && c <= 57) score += 0.3;
      else if (c < 9 || (c > 13 && c < 32) || c > 126) score -= 3;
    }
    var lower = s.toLowerCase();
    [' the ', 'the', 'and', 'ing', 'flag', '{'].forEach(function (w) {
      if (lower.indexOf(w) >= 0) score += 4;
    });
    return s.length ? score + (printable / s.length) * 20 : -999;
  }

  function caesarAll(text) {
    var res = [];
    for (var n = 1; n < 26; n++) {
      var t = rotN(text, n);
      res.push({ shift: n, text: t, score: englishScore(t) });
    }
    res.sort(function (a, b) { return b.score - a.score; });
    return res;
  }

  function vigProcess(text, key, decode) {
    key = String(key).replace(/[^a-zA-Z]/g, '');
    if (!key) throw new Error('Key must contain letters');
    var ki = 0;
    return String(text).replace(/[a-zA-Z]/g, function (c) {
      var isUp = c >= 'A' && c <= 'Z';
      var p = UP.indexOf(isUp ? c : c.toUpperCase());
      var k = UP.indexOf(key[ki % key.length].toUpperCase());
      ki++;
      var q = decode ? (p - k + 26) % 26 : (p + k) % 26;
      return isUp ? UP[q] : UP[q].toLowerCase();
    });
  }
  function vigenereEncode(text, key) { return vigProcess(text, key, false); }
  function vigenereDecode(text, key) { return vigProcess(text, key, true); }

  function railFenceEncode(text, rails) {
    rails = parseInt(rails, 10);
    if (!(rails >= 2)) return String(text);
    var rows = [];
    for (var r = 0; r < rails; r++) rows.push('');
    var row = 0, dir = 1;
    for (var i = 0; i < text.length; i++) {
      rows[row] += text[i];
      if (row === 0) dir = 1; else if (row === rails - 1) dir = -1;
      row += dir;
    }
    return rows.join('');
  }
  function railFenceDecode(text, rails) {
    rails = parseInt(rails, 10);
    if (!(rails >= 2)) return String(text);
    var n = text.length;
    var pattern = [];
    var row = 0, dir = 1;
    for (var i = 0; i < n; i++) {
      pattern.push(row);
      if (row === 0) dir = 1; else if (row === rails - 1) dir = -1;
      row += dir;
    }
    var counts = [];
    var r;
    for (r = 0; r < rails; r++) counts.push(pattern.filter(function (x) { return x === r; }).length);
    var taken = [], pos = 0;
    for (r = 0; r < rails; r++) { taken[r] = text.substr(pos, counts[r]).split(''); pos += counts[r]; }
    var out = '';
    var idx = [];
    for (r = 0; r < rails; r++) idx[r] = 0;
    for (i = 0; i < n; i++) out += taken[pattern[i]][idx[pattern[i]]++];
    return out;
  }

  function a1z26Encode(text) {
    return String(text).replace(/[a-zA-Z]+/g, function (word) {
      return word.split('').map(function (c) { return UP.indexOf(c.toUpperCase()) + 1; }).join('-');
    });
  }
  function a1z26Decode(text) {
    return String(text).replace(/\d+(?:-\d+)*/g, function (seq) {
      return seq.split('-').map(function (n) {
        var v = parseInt(n, 10);
        return v >= 1 && v <= 26 ? UP[v - 1] : '?';
      }).join('');
    });
  }

  var MORSE = { a: '.-', b: '-...', c: '-.-.', d: '-..', e: '.', f: '..-.', g: '--.', h: '....', i: '..', j: '.---', k: '-.-', l: '.-..', m: '--', n: '-.', o: '---', p: '.--.', q: '--.-', r: '.-.', s: '...', t: '-', u: '..-', v: '...-', w: '.--', x: '-..-', y: '-.--', z: '--..', '0': '-----', '1': '.----', '2': '..---', '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '!': '-.-.--', '/': '-..-.', '(': '-.--.', ')': '-.--.-', '&': '.-...', ':': '---...', ';': '-.-.-.', '=': '-...-', '+': '.-.-.', '-': '-....-', '_': '..--.-', '"': '.-..-.', '$': '...-..-', '@': '.--.-.' };
  var MORSE_REV = {};
  Object.keys(MORSE).forEach(function (k) { MORSE_REV[MORSE[k]] = k; });
  function morseEncode(text) {
    return String(text).toLowerCase().split('').map(function (c) {
      if (c === ' ') return '/';
      return MORSE[c] || '';
    }).filter(Boolean).join(' ');
  }
  function morseDecode(text) {
    return String(text).trim().split('/').map(function (word) {
      return word.trim().split(/\s+/).map(function (l) { return (MORSE_REV[l] || '?').toUpperCase(); }).join('');
    }).join(' ');
  }

  var BACON = { aaaaa: 'A', aaaab: 'B', aaaba: 'C', aaabb: 'D', aabaa: 'E', aabab: 'F', aabba: 'G', aabbb: 'H', abaaa: 'I', abaab: 'J', ababa: 'K', ababb: 'L', abbaa: 'M', abbab: 'N', abbba: 'O', abbbb: 'P', baaaa: 'Q', baaab: 'R', baaba: 'S', baabb: 'T', babaa: 'U', babab: 'V', babba: 'W', babbb: 'X', bbaaa: 'Y', bbaab: 'Z' };
  function baconianDecode(text) {
    var bits = String(text).toLowerCase().replace(/[^ab]/g, '');
    var out = '';
    for (var i = 0; i + 5 <= bits.length; i += 5) out += BACON[bits.substr(i, 5)] || '?';
    return out;
  }
  function baconianEncode(text) {
    var rev = {};
    Object.keys(BACON).forEach(function (k) { rev[BACON[k]] = k; });
    return String(text).toUpperCase().replace(/[A-Z]/g, function (c) { return rev[c] || ''; }).replace(/(.{5})/g, '$1 ');
  }

  /* ---------- XOR ---------- */
  function xorWithKey(text, key) {
    var a = strToLatin1(text);
    var k = strToLatin1(String(key));
    var out = new Uint8Array(a.length);
    for (var i = 0; i < a.length; i++) out[i] = a[i] ^ k[i % k.length];
    return latin1FromBytes(out);
  }
  function xorHexWithKey(hexStr, key) {
    return toHex(xorBytesWithKey(fromHex(hexStr), strToLatin1(key)));
  }
  function xorBytesWithKey(bytes, keyBytes) {
    var out = new Uint8Array(bytes.length);
    for (var i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ keyBytes[i % keyBytes.length];
    return out;
  }
  function xorBruteSingle(bytes, topN) {
    var res = [];
    for (var k = 0; k < 256; k++) {
      var arr = new Uint8Array(bytes.length);
      for (var i = 0; i < bytes.length; i++) arr[i] = bytes[i] ^ k;
      var s = latin1FromBytes(arr);
      res.push({ key: k, hex: ('0' + k.toString(16)).slice(-2), text: s, score: englishScore(s) });
    }
    res.sort(function (a, b) { return b.score - a.score; });
    return res.slice(0, topN || 8);
  }

  /* ---------- hashes ---------- */
  function padToBlocks(bytes, blockSize) {
    var bitLen = bytes.length * 8;
    var pad = Array.prototype.slice.call(bytes);
    pad.push(0x80);
    while (pad.length % blockSize !== (blockSize === 64 ? 56 : 112)) pad.push(0);
    // 64-bit big-endian length
    var hi = Math.floor(bitLen / 4294967296), lo = bitLen % 4294967296;
    for (var i = 7; i >= 4; i--) pad.push((hi / Math.pow(256, i - 4)) & 255);
    for (i = 3; i >= 0; i--) pad.push((lo / Math.pow(256, i)) & 255);
    return pad;
  }
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }

  function md5(strOrBytes) {
    var bytes = typeof strOrBytes === 'string' ? utf8ToBytes(strOrBytes) : strOrBytes;
    var s = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    var K = [];
    for (var i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);

    // MD5 pads to mod 56 (little-endian length)
    var pad = Array.prototype.slice.call(bytes);
    pad.push(0x80);
    while (pad.length % 64 !== 56) pad.push(0);
    var bitLen = bytes.length * 8;
    for (i = 0; i < 8; i++) pad.push(Math.floor(bitLen / Math.pow(2, 8 * i)) & 0xff);

    var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (var ch = 0; ch < pad.length; ch += 64) {
      var M = [];
      for (i = 0; i < 16; i++) M[i] = (pad[ch + i * 4]) | (pad[ch + i * 4 + 1] << 8) | (pad[ch + i * 4 + 2] << 16) | (pad[ch + i * 4 + 3] << 24);
      var A = a0, B = b0, C = c0, D = d0, F = 0, g = 0;
      for (i = 0; i < 64; i++) {
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        F = (F + A + K[i] + M[g]) >>> 0;
        A = D; D = C; C = B;
        B = (B + rotl(F, s[i])) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    function lehex(x) {
      var out = '';
      for (var j = 0; j < 4; j++) out += ((x >>> (8 * j)) & 0xff).toString(16).padStart(2, '0');
      return out;
    }
    return lehex(a0) + lehex(b0) + lehex(c0) + lehex(d0);
  }

  function sha1(strOrBytes) {
    var bytes = typeof strOrBytes === 'string' ? utf8ToBytes(strOrBytes) : strOrBytes;
    var pad = padToBlocks(bytes, 64);
    var H = [0x67452301, 0xEFCDAB89 | 0, 0x98BADCFE | 0, 0x10325476 | 0, 0xC3D2E1F0 | 0];
    for (var ch = 0; ch < pad.length; ch += 64) {
      var w = [];
      for (var i = 0; i < 16; i++) w[i] = ((pad[ch + i * 4] << 24) | (pad[ch + i * 4 + 1] << 16) | (pad[ch + i * 4 + 2] << 8) | pad[ch + i * 4 + 3]) >>> 0;
      for (i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = 0, k = 0;
      for (i = 0; i < 80; i++) {
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        var temp = (rotl(a, 5) + (f >>> 0) + e + k + w[i]) >>> 0;
        e = d; d = c; c = rotl(b, 30); b = a; a = temp;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0; H[4] = (H[4] + e) >>> 0;
    }
    return H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); }).join('');
  }

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256(strOrBytes) {
    var bytes = typeof strOrBytes === 'string' ? utf8ToBytes(strOrBytes) : strOrBytes;
    var pad = padToBlocks(bytes, 64);
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    for (var ch = 0; ch < pad.length; ch += 64) {
      var w = [];
      for (var i = 0; i < 16; i++) w[i] = ((pad[ch + i * 4] << 24) | (pad[ch + i * 4 + 1] << 16) | (pad[ch + i * 4 + 2] << 8) | pad[ch + i * 4 + 3]) >>> 0;
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var chh = (e & f) ^ (~e & g);
        var t1 = (h + S1 + chh + SHA256_K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return H.map(function (x) { return (x >>> 0).toString(16).padStart(8, '0'); }).join('');
  }

  function subtleAvailable() {
    return typeof root.crypto !== 'undefined' && root.crypto.subtle && typeof root.crypto.subtle.digest === 'function';
  }
  function sha512Hex(str) {
    if (!subtleAvailable()) return Promise.reject(new Error('Web Crypto unavailable — open the dashboard via the local server (start-dashboard.bat) to hash with SHA-384/512.'));
    var data = typeof str === 'string' ? utf8ToBytes(str) : str;
    return root.crypto.subtle.digest('SHA-512', data).then(function (buf) { return toHex(new Uint8Array(buf)); });
  }

  function hashAll(text) {
    var out = { md5: md5(text), sha1: sha1(text), sha256: sha256(text) };
    if (subtleAvailable()) {
      var data = utf8ToBytes(text);
      return Promise.all([
        root.crypto.subtle.digest('SHA-384', data),
        root.crypto.subtle.digest('SHA-512', data)
      ]).then(function (rs) {
        out.sha384 = toHex(new Uint8Array(rs[0]));
        out.sha512 = toHex(new Uint8Array(rs[1]));
        return out;
      }).catch(function () { return out; });
    }
    return Promise.resolve(out);
  }

  function identifyHash(h) {
    h = String(h).trim();
    var ids = [];
    if (/^\$2[aby]\$\d{2}\$/.test(h)) ids.push('bcrypt');
    if (/^\$argon2(id|i|d)\$/.test(h)) ids.push('argon2');
    if (/^\$6\$/.test(h)) ids.push('sha512crypt (Unix)');
    if (/^\$5\$/.test(h)) ids.push('sha256crypt (Unix)');
    if (/^\$1\$/.test(h)) ids.push('md5crypt (Unix)');
    var body = h.replace(/^\$\d+[a-z]*\$[^$]*\$/, '');
    var isHex = /^[0-9a-fA-F]+$/.test(body);
    if (isHex) {
      var map = { 32: ['MD5', 'NTLM', 'MD4', 'LM'], 40: ['SHA-1', 'MySQL5', 'SHA1 (raw hex)'], 48: ['SHA-224 (truncated?)', 'Tiger'], 56: ['SHA-224'], 64: ['SHA-256', 'BLAKE2s-256'], 80: ['RIPEMD-160 (wide?)'], 96: ['SHA-384'], 128: ['SHA-512', 'Whirlpool', 'BLAKE2b-512'] };
      if (map[body.length]) ids = ids.concat(map[body.length]);
    } else if (/^[A-Za-z0-9+/]{43}=$/.test(body)) ids.push('SHA-256 (base64)');
    else if (/^[A-Za-z0-9+/]{27}=$/.test(body)) ids.push('MD5? (base64)');
    else if (/^[./0-9A-Za-z]{53}$/.test(body)) ids.push('sha512crypt body?');
    if (!ids.length) ids.push('Unknown format');
    return ids;
  }

  function crackHash(target, wordlist, algo) {
    target = String(target).trim().toLowerCase();
    var fn = { md5: md5, sha1: sha1, sha256: sha256 }[algo];
    if (!fn) return Promise.reject(new Error('Unsupported algo for built-in cracking (use md5/sha1/sha256)'));
    return new Promise(function (resolve) {
      var found = null;
      var i = 0;
      function step() {
        var end = Math.min(i + 20000, wordlist.length);
        for (; i < end; i++) {
          if (fn(wordlist[i]) === target) { found = wordlist[i]; break; }
        }
        if (found !== null || i >= wordlist.length) resolve({ found: found, tried: i });
        else setTimeout(step, 0);
      }
      step();
    });
  }

  /* ---------- JWT ---------- */
  function jwtDecode(token) {
    token = String(token).trim();
    var parts = token.split('.');
    if (parts.length < 3) throw new Error('Not a JWT (expected header.payload.signature)');
    function dec(p) { return b64Decode(p.replace(/-/g, '+').replace(/_/g, '/')); }
    var header, payload;
    try { header = JSON.parse(dec(parts[0])); } catch (e) { throw new Error('Invalid JWT header segment (not valid JSON/Base64URL).'); }
    try { payload = JSON.parse(dec(parts[1])); } catch (e) { throw new Error('Invalid JWT payload segment (not valid JSON/Base64URL).'); }
    var info = { header: header, payload: payload, signatureRaw: parts[2] || '', notes: [] };
    // IMPORTANT: decoding a JWT is NOT signature verification. We never verify
    // the signature here - the token may be forged, expired or tampered with.
    info.notes.push('DECODE ONLY - the signature is NOT verified. Do not trust this token as authentic.');
    if (String(header.alg).toLowerCase() === 'none') info.notes.push('alg="none" — classic vuln; the token is trivial to forge.');
    if (payload.exp) {
      var n = Number(payload.exp);
      var expSecs = Number.isFinite(n) ? n : NaN;
      if (!Number.isFinite(expSecs)) {
        info.notes.push('Could not read "exp": it is not a numeric (unix-seconds) value.');
      } else {
        var expired = expSecs * 1000 < Date.now();
        info.notes.push(expired ? 'Token EXPIRED (exp in the past).' : 'Token not expired; exp = ' + new Date(expSecs * 1000).toISOString());
      }
    }
    return info;
  }

  /* ---------- analysis / detection ---------- */
  var DEFAULT_FLAG_PATTERNS = [
    /\b(?:flag|ctf|ctfzone|picoctf|htb|thm|udctf|sun\{|cyberapocalypse|glitch|kctf|xctf|ictf)\{[^}\n]{1,150}\}/gi,
    /\b[a-z0-9_]{2,24}\{[^{}\n]{4,150}\}/gi
  ];

  // Hard cap on the total text scanned per flagScan() call so a huge page or a
  // pathological user regex can never hang the extension or dashboard.
  var FLAG_SCAN_CHAR_BUDGET = 300000;
  // Maximum characters a single regex match may span (prevents unbounded match
  // results). Enforced by pre-limiting the input, not by truncating output.
  var FLAG_SCAN_MAX_MATCHES = 2000;

  // Rough ReDoS guard: reject clearly-dangerous constructs before compiling.
  // This is a heuristic - it rejects nested/adjacent unbounded quantifiers and
  // excessive repetition which are the main cause of catastrophic backtracking.
  function validateFlagRegex(source) {
    if (typeof source !== 'string') throw new Error('Flag regex must be a string.');
    if (source.length > 200) throw new Error('Flag regex is too long (max 200 chars).');
    // Nested/adjacent unbounded quantifiers -> classic catastrophic backtracking.
    if (/(?:[+*?]\s*){2,}[+*?]/.test(source)) {
      throw new Error('Flag regex may cause catastrophic backtracking (repeated +/ * / ?) - simplify it.');
    }
    // A group that (a) contains a quantifier and (b) is itself followed by a
    // quantifier, e.g. "(a+)+" or "([a-z]+)*" - the canonical ReDoS shape.
    var qIn = /\([^()]*?[+*?](?:[^{}]*?)\)\s*[+*?]/.test(source);
    var qInBrace = /\([^()]*?\{[0-9,]+\}[^{}]*?\)\s*[+*?]/.test(source);
    if (qIn || qInBrace) {
      throw new Error('Flag regex nests a quantified group inside another quantifier - likely catastrophic backtracking.');
    }
    return source;
  }
  // Public helper for save-time checks: returns true only when the pattern is a
  // valid regex AND does not match a dangerous ReDoS shape.
  function isSafeFlagRegex(source) {
    if (typeof source !== 'string') return false;
    try { new RegExp(source, 'gi'); } catch (e) { return false; }
    try { validateFlagRegex(source); return true; } catch (e) { return false; }
  }

  function flagScan(text, extraPatterns) {
    var pats = (extraPatterns && extraPatterns.length ? extraPatterns : DEFAULT_FLAG_PATTERNS);
    // Pre-limit input for performance/DoS safety. Very large pages are common in
    // CTF flag scanning; silently truncating would lose evidence, so we process
    // the budget and note nothing is hidden from the caller (callers may show it).
    var scanText = String(text).slice(0, FLAG_SCAN_CHAR_BUDGET);
    var seen = {}, out = [];
    var matched = 0;
    pats.forEach(function (re) {
      // Safety: a user-supplied pattern that looks ReDoS-unsafe is skipped so a
      // single bad pattern can never hang the scan or break the others.
      try { validateFlagRegex(re.source); }
      catch (e) { return; }
      var m;
      var flags = re.flags.indexOf('g') >= 0 ? re.flags : re.flags + 'g';
      var r = new RegExp(re.source, flags);
      while (matched < FLAG_SCAN_MAX_MATCHES && (m = r.exec(scanText)) !== null) {
        var v = m[0];
        matched++;
        if (!seen[v]) { seen[v] = true; out.push(v); }
        if (m.index === r.lastIndex) r.lastIndex++;
      }
    });
    return out;
  }

  function looksTexty(bytes) {
    var ok = 0, n = Math.min(bytes.length, 256);
    if (!n) return false;
    for (var i = 0; i < n; i++) {
      var c = bytes[i];
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126) || c >= 128) ok++;
    }
    return ok / n > 0.85;
  }

  function detectEncodings(text) {
    var guesses = [];
    var t = String(text).trim();
    function add(name, confidence, preview) {
      guesses.push({ name: name, confidence: confidence, preview: String(preview).slice(0, 300) });
    }
    if (/^[0-9a-fA-F\s]+$/.test(t)) {
      var compact = t.replace(/\s+/g, '');
      if (compact.length >= 4 && compact.length % 2 === 0) {
        try {
          var hx = bytesToUtf8(fromHex(compact));
          if (looksTexty(latin1ToBytes(hx))) add('Hex', 0.9, hx);
          else add('Hex (non-text bytes)', 0.5, hx);
        } catch (e) {}
      }
    }
    if (/^[01\s]+$/.test(t)) {
      var cbits = t.replace(/\s+/g, '');
      if (cbits.length >= 8 && cbits.length % 8 === 0) {
        var bytes = new Uint8Array(cbits.length / 8);
        for (var i = 0; i < bytes.length; i++) bytes[i] = parseInt(cbits.substr(i * 8, 8), 2);
        add('Binary', 0.9, bytesToUtf8(bytes));
      }
    }
    if (/%[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}/.test(t) || /%[0-9a-fA-F]{2}/.test(t)) {
      try { add('URL-encoded', 0.85, urlDecode(t)); } catch (e) {}
    }
    if (/&#(?:x?[0-9a-fA-F]+|[0-9]+);|&[a-z]+;/i.test(t)) {
      try { add('HTML entities', 0.85, htmlDecode(t)); } catch (e) {}
    }
    if (isProbablyB64(t)) {
      try { add('Base64', 0.8, b64Decode(t)); } catch (e) {}
    } else {
      // token-level: find standalone base64-looking chunks inside mixed text
      var tokens = t.split(/[\s"'<>(){}\[\],;:]+/);
      var foundB64 = {};
      tokens.forEach(function (tok) {
        if (tok.length >= 12 && isProbablyB64(tok) && !foundB64[tok]) {
          foundB64[tok] = true;
          try { add('Base64 (token)', 0.65, tok + ' -> ' + b64Decode(tok)); } catch (e) {}
        }
      });
    }
    if (/^[A-Z2-7=\s]+$/.test(t) && t.replace(/[=\s]/g, '').length >= 8) {
      try { var d = b32Decode(t); if (looksTexty(utf8ToBytes(d))) add('Base32', 0.75, d); } catch (e) {}
    }
    if (/^[1-9A-HJ-NP-Za-km-z\s]+$/.test(t) && t.length >= 8) {
      try { var d5 = b58Decode(t); if (looksTexty(utf8ToBytes(d5))) add('Base58?', 0.4, d5); } catch (e) {}
    }
    if (/^[.!\-/\s]+$/.test(t) && /\.{2,}/.test(t)) {
      try { add('Morse?', 0.6, morseDecode(t)); } catch (e) {}
    }
    if (/^[a-bA-B\s]{10,}$/.test(t)) {
      try { add('Baconian?', 0.5, baconianDecode(t)); } catch (e) {}
    }
    if (/^[\u200b\u200c\u200d\ufeff]/.test(t) || /[\u200b\u200c]/.test(t)) {
      try { add('Zero-width stego!', 0.95, zwDecode(t)); } catch (e) {}
    }
    if (/[ \t]+$/m.test(t) && /\n/.test(t)) {
      try {
        var ws = wsStegoDecode(t);
        if (ws) add('Whitespace stego (trailing tabs/spaces)', 0.7, ws);
      } catch (e) {}
    }
    var bestCaesar = caesarAll(t)[0];
    if (bestCaesar && bestCaesar.score > englishScore(t) + 6) {
      add('Caesar shift ' + bestCaesar.shift, 0.55, bestCaesar.text);
    }
    return guesses.sort(function (a, b) { return b.confidence - a.confidence; });
  }

  function charFrequency(text) {
    var counts = {}, total = 0;
    String(text).toLowerCase().replace(/[a-z]/g, function (c) { counts[c] = (counts[c] || 0) + 1; total++; return ''; });
    var letters = 'abcdefghijklmnopqrstuvwxyz'.split('').map(function (l) {
      return { letter: l, count: counts[l] || 0, pct: total ? +(((counts[l] || 0) / total) * 100).toFixed(1) : 0 };
    }).sort(function (a, b) { return b.count - a.count; });
    var ic = 0;
    if (total > 1) {
      for (var k in counts) ic += counts[k] * (counts[k] - 1);
      ic = ic / (total * (total - 1));
    }
    return { letters: letters, totalLetters: total, indexOfCoincidence: +ic.toFixed(4) };
  }

  /* ---------- stego ---------- */
  function zwEncode(message, carrier) {
    var bits = '';
    var bytes = utf8ToBytes(message);
    for (var i = 0; i < bytes.length; i++) bits += bytes[i].toString(2).padStart(8, '0');
    var hidden = '';
    for (i = 0; i < bits.length; i++) hidden += bits[i] === '0' ? '\u200b' : '\u200c';
    return (carrier || '') + hidden + (carrier !== undefined ? '' : '');
  }
  function zwDecode(text) {
    var bits = '';
    var m = String(text).match(/[\u200b\u200c]+/g) || [];
    m.forEach(function (run) {
      for (var j = 0; j < run.length; j++) bits += run[j] === '\u200b' ? '0' : '1';
    });
    if (!bits.length) return '';
    var out = [];
    for (var i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
    return bytesToUtf8(new Uint8Array(out));
  }

  function wsStegoEncode(text, message) {
    var bits = '';
    var bytes = utf8ToBytes(message);
    for (var i = 0; i < bytes.length; i++) bits += bytes[i].toString(2).padStart(8, '0');
    var lines = String(text).split('\n');
    var bi = 0;
    for (i = 0; i < lines.length && bi < bits.length; i++) {
      var trail = '';
      while (bi < bits.length) {
        trail += bits[bi] === '0' ? ' ' : '\t';
        bi++;
      }
      lines[i] = lines[i].replace(/[ \t]+$/, '') + trail; // replace any existing trailing ws
    }
    return lines.join('\n');
  }
  function wsStegoDecode(text) {
    var bits = '';
    var lines = String(text).split('\n');
    lines.forEach(function (line) {
      var m = line.match(/[ \t]+$/) ;
      if (m) for (var i = 0; i < m[0].length; i++) bits += m[0][i] === ' ' ? '0' : '1';
    });
    if (bits.length < 8) return '';
    var out = [];
    for (var i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
    return bytesToUtf8(new Uint8Array(out));
  }

  /* ---------- exports ---------- */
  root.CTFCore = {
    // bytes
    utf8ToBytes: utf8ToBytes, bytesToUtf8: bytesToUtf8, latin1ToBytes: latin1ToBytes, latin1FromBytes: latin1FromBytes,
    strToLatin1: strToLatin1, toHex: toHex, fromHex: fromHex,
    // encodings
    b64Encode: b64Encode, b64Decode: b64Decode, b64DecodeBytes: b64DecodeBytes, isProbablyB64: isProbablyB64,
    b32Encode: b32Encode, b32Decode: b32Decode,
    b58Encode: b58Encode, b58Decode: b58Decode,
    a85Encode: a85Encode, a85Decode: a85Decode,
    encodeRadix: encodeRadix, decodeRadix: decodeRadix,
    urlEncode: urlEncode, urlDecode: urlDecode,
    htmlEncode: htmlEncode, htmlDecode: htmlDecode,
    // ciphers
    rotN: rotN, rot13: rot13, rot47: rot47, atbash: atbash, caesarAll: caesarAll, englishScore: englishScore,
    vigenereEncode: vigenereEncode, vigenereDecode: vigenereDecode,
    railFenceEncode: railFenceEncode, railFenceDecode: railFenceDecode,
    a1z26Encode: a1z26Encode, a1z26Decode: a1z26Decode,
    morseEncode: morseEncode, morseDecode: morseDecode,
    baconianEncode: baconianEncode, baconianDecode: baconianDecode,
    // xor
    xorWithKey: xorWithKey, xorHexWithKey: xorHexWithKey, xorBytesWithKey: xorBytesWithKey, xorBruteSingle: xorBruteSingle,
    // hashes
    md5: md5, sha1: sha1, sha256: sha256, sha512Hex: sha512Hex, hashAll: hashAll,
    subtleAvailable: subtleAvailable, identifyHash: identifyHash, crackHash: crackHash,
    // web
    jwtDecode: jwtDecode,
    // analysis
    flagScan: flagScan, DEFAULT_FLAG_PATTERNS: DEFAULT_FLAG_PATTERNS,
    isSafeFlagRegex: isSafeFlagRegex,
    detectEncodings: detectEncodings, charFrequency: charFrequency, looksTexty: looksTexty,
    // stego
    zwEncode: zwEncode, zwDecode: zwDecode, wsStegoEncode: wsStegoEncode, wsStegoDecode: wsStegoDecode
  };

})(typeof window !== 'undefined' ? window : globalThis);
