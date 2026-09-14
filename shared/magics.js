/* CTF Master — file signature (magic bytes) database + forensics helpers */
(function (root) {
  'use strict';

  var MAGICS = [
    { name: 'PNG image', ext: '.png', hex: '89504e470d0a1a0a' },
    { name: 'JPEG image', ext: '.jpg', hex: 'ffd8ffe0' },
    { name: 'JPEG image', ext: '.jpg', hex: 'ffd8ffe1' },
    { name: 'JPEG image', ext: '.jpg', hex: 'ffd8ffdb' },
    { name: 'JPEG image (bare)', ext: '.jpg', hex: 'ffd8ff' },
    { name: 'GIF87a', ext: '.gif', hex: '474946383761' },
    { name: 'GIF89a', ext: '.gif', hex: '474946383961' },
    { name: 'BMP image', ext: '.bmp', hex: '424d' },
    { name: 'WEBP (RIFF)', ext: '.webp', hex: '52494646' },
    { name: 'ICO icon', ext: '.ico', hex: '00000100' },
    { name: 'TIFF (little endian)', ext: '.tif', hex: '49492a00' },
    { name: 'PDF document', ext: '.pdf', hex: '255044462d' },
    { name: 'ZIP archive / JAR / docx / xlsx / apk', ext: '.zip', hex: '504b0304' },
    { name: 'ZIP (empty)', ext: '.zip', hex: '504b0506' },
    { name: 'ZIP (spanned)', ext: '.zip', hex: '504b0708' },
    { name: 'RAR archive v5', ext: '.rar', hex: '526172211a070100' },
    { name: 'RAR archive v4', ext: '.rar', hex: '526172211a07' },
    { name: '7-Zip archive', ext: '.7z', hex: '377abcaf271c' },
    { name: 'GZIP archive', ext: '.gz', hex: '1f8b08' },
    { name: 'BZIP2 archive', ext: '.bz2', hex: '425a68' },
    { name: 'XZ archive', ext: '.xz', hex: 'fd377a585a00' },
    { name: 'ZSTD archive', ext: '.zst', hex: '28b52ffd' },
    { name: 'LZ4 frame', ext: '.lz4', hex: '04224d18' },
    { name: 'TAR (ustar @257)', ext: '.tar', hex: '7573746172', offset: 257 },
    { name: 'ELF executable (Linux)', ext: '', hex: '7f454c46' },
    { name: 'PE executable / DLL (Windows)', ext: '.exe', hex: '4d5a9000' },
    { name: 'Mach-O binary (macOS)', ext: '', hex: 'feedface' },
    { name: 'Java class file', ext: '.class', hex: 'cafebabe' },
    { name: 'WASM module', ext: '.wasm', hex: '0061736d' },
    { name: 'SQLite database', ext: '.db', hex: '53514c697465' },
    { name: 'PCAP capture', ext: '.pcap', hex: 'd4c3b2a1' },
    { name: 'PCAPNG capture', ext: '.pcapng', hex: '0a0d0d0a' },
    { name: 'ISO disk image', ext: '.iso', hex: '4344303031', offset: 32769 },
    { name: 'OGG media', ext: '.ogg', hex: '4f676753' },
    { name: 'MP3 with ID3', ext: '.mp3', hex: '494433' },
    { name: 'FLAC audio', ext: '.flac', hex: '664c6143' },
    { name: 'WAV/AVI (RIFF)', ext: '.wav', hex: '52494646' },
    { name: 'MIDI audio', ext: '.mid', hex: '4d546864' },
    { name: 'Windows shortcut', ext: '.lnk', hex: '4c000000' },
    { name: 'Registry hive', ext: '.hiv', hex: '72656766' },
    { name: 'Apple disk image', ext: '.dmg', hex: '786b6f6c' },
    { name: 'VBA macro (OLE)', ext: '.doc', hex: 'd0cf11e0a1b11ae1' }
  ];

  function hexAt(bytes, offset, len) {
    var out = '';
    for (var i = offset; i < Math.min(offset + len, bytes.length); i++) {
      out += (bytes[i] >>> 4).toString(16) + (bytes[i] & 15).toString(16);
    }
    return out;
  }

  function identifyBytes(bytes) {
    var hits = [];
    MAGICS.forEach(function (m) {
      if (m.offset !== undefined && m.offset >= bytes.length) return;
      var sig = m.hex;
      if (hexAt(bytes, m.offset || 0, sig.length / 2).toLowerCase() === sig.toLowerCase()) hits.push(m);
    });
    // RIFF container subtype
    for (var i = 0; i < hits.length; i++) {
      if (hits[i].name.indexOf('RIFF') >= 0 && bytes.length > 12) {
        var t = String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]);
        if (t === 'WAVE') hits.unshift({ name: 'WAV audio', ext: '.wav' });
        else if (t === 'AVI ') hits.unshift({ name: 'AVI video', ext: '.avi' });
        else if (t === 'WEBP') hits.unshift({ name: 'WEBP image', ext: '.webp' });
      }
    }
    return hits;
  }

  /* binwalk-lite: find known signatures at ANY offset */
  function scanEmbedded(bytes, opts) {
    opts = opts || {};
    var maxOffset = opts.maxOffset || 4 * 1024 * 1024;
    var found = [];
    var targets = [
      { name: 'embedded ZIP local file header', hex: '504b0304' },
      { name: 'embedded PNG image', hex: '89504e470d0a1a0a' },
      { name: 'embedded JPEG image', hex: 'ffd8ff' },
      { name: 'embedded GZIP stream', hex: '1f8b08' },
      { name: 'embedded PDF', hex: '255044462d' },
      { name: 'embedded 7z', hex: '377abcaf271c' },
      { name: 'embedded RAR', hex: '526172211a07' },
      { name: 'embedded ELF', hex: '7f454c46' },
      { name: 'embedded SQLite', hex: '53514c697465' },
      { name: 'embedded PCAP', hex: 'd4c3b2a1' }
    ];
    targets.forEach(function (t) {
      var pat = [];
      for (var i = 0; i < t.hex.length; i += 2) pat.push(parseInt(t.hex.substr(i, 2), 16));
      var limit = Math.min(bytes.length - pat.length, maxOffset);
      for (var off = 0; off <= limit; off++) {
        var ok = true;
        for (var j = 0; j < pat.length; j++) { if (bytes[off + j] !== pat[j]) { ok = false; break; } }
        if (ok) {
          found.push({ type: t.name, offset: off, hex: t.hex });
          break; // first hit per type is enough
        }
      }
    });
    // JPEG end-of-image trailing data
    for (var k = bytes.length - 2; k > 0; k--) {
      if (bytes[k] === 0xff && bytes[k + 1] === 0xd9) {
        if (k + 2 < bytes.length && !(k + 2 === 0)) found.push({ type: 'data after JPEG EOI marker', offset: k + 2, hex: '' });
        break;
      }
    }
    // PNG IEND trailing data
    var iendPos = -1;
    for (var p = 0; p + 4 <= bytes.length; p++) {
      if (bytes[p] === 0x49 && bytes[p + 1] === 0x45 && bytes[p + 2] === 0x4e && bytes[p + 3] === 0x44) iendPos = p;
    }
    if (iendPos >= 0 && iendPos + 8 < bytes.length) {
      found.push({ type: 'data after PNG IEND chunk', offset: iendPos + 8, hex: '' });
    }
    found.sort(function (a, b) { return a.offset - b.offset; });
    return found;
  }

  function extractStrings(bytes, minLen) {
    minLen = minLen || 5;
    var out = [], cur = '';
    for (var i = 0; i < bytes.length; i++) {
      var c = bytes[i];
      if ((c >= 32 && c <= 126) || c === 9) cur += String.fromCharCode(c);
      else {
        if (cur.length >= minLen) out.push(cur);
        cur = '';
      }
    }
    if (cur.length >= minLen) out.push(cur);
    return out;
  }

  function entropyOfChunk(bytes) {
    if (!bytes.length) return 0;
    var freq = new Array(256).fill(0);
    for (var i = 0; i < bytes.length; i++) freq[bytes[i]]++;
    var e = 0;
    for (i = 0; i < 256; i++) {
      if (!freq[i]) continue;
      var p = freq[i] / bytes.length;
      e -= p * Math.log2(p);
    }
    return e;
  }

  function chunkEntropyMap(bytes, chunks) {
    chunks = chunks || 16;
    var size = Math.ceil(bytes.length / chunks) || 1;
    var map = [];
    for (var i = 0; i < bytes.length; i += size) map.push({ from: i, to: Math.min(i + size, bytes.length), entropy: +entropyOfChunk(bytes.subarray(i, i + size)).toFixed(2) });
    return map;
  }

  /* PNG chunk parser — surfaces tEXt/zTXt/iTXt metadata (common CTF hiding spot).
     Bounds-safe: every advance is validated so malformed lengths can never read
     out of bounds or loop forever. */
  function parsePngChunks(bytes) {
    var magic = [0x89, 0x50, 0x4e, 0x47];
    for (var i = 0; i < 4; i++) if (bytes[i] !== magic[i]) return null;
    var off = 8, chunks = [], maxChunks = 200000;
    while (off + 8 <= bytes.length) {
      if (chunks.length >= maxChunks) break;
      var len = (bytes[off] << 24 | bytes[off + 1] << 16 | bytes[off + 2] << 8 | bytes[off + 3]) >>> 0;
      var type = String.fromCharCode(bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]);
      var dataStart = off + 8;
      var dataEnd = dataStart + len;
      // Malformed: declared length runs past the end of the file.
      if (dataEnd + 4 > bytes.length) break;
      chunks.push({ type: type, length: len, offset: dataStart });
      if (type === 'tEXt' || type === 'iTXt') {
        var dataEndCap = Math.min(dataEnd, dataStart + 500);
        chunks[chunks.length - 1].preview = bytesToLatin(bytes.subarray(dataStart, dataEndCap));
      }
      if (type === 'IEND') break;
      off = dataEnd + 4; // skip data + CRC
    }
    return chunks;
  }

  /* JPEG segment parser — surfaces APPn comments/markers. Bounds-safe. */
  function parseJpegSegments(bytes) {
    if (bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
    var off = 2, segs = [], maxSegs = 50000;
    while (off + 4 <= bytes.length) {
      if (segs.length >= maxSegs) break;
      if (bytes[off] !== 0xff) break;
      var marker = bytes[off + 1];
      if (marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7)) { off += 2; continue; }
      var len = (bytes[off + 2] << 8) | bytes[off + 3];
      var name = marker === 0xfe ? 'COM (comment!)' : marker >= 0xe0 && marker <= 0xef ? ('APP' + (marker - 0xe0)) : ('marker 0x' + marker.toString(16));
      var seg = { marker: name, offset: off, length: len };
      if (marker === 0xfe || (marker >= 0xe0 && marker <= 0xef)) {
        var segEnd = off + 2 + len;
        if (segEnd <= bytes.length) {
          seg.preview = bytesToLatin(bytes.subarray(off + 4, Math.min(segEnd, off + 4 + 400)));
        }
      }
      segs.push(seg);
      off += 2 + len;
      if (marker === 0xda) break; // start of scan
    }
    return segs;
  }

  /* ZIP central directory listing (names only, no decompression). Bounds-safe
     and never decompresses — a ZIP bomb can therefore not expand in memory. */
  function listZipEntries(bytes) {
    var names = [];
    var i = 0;
    var maxEntries = 100000;
    while (i < bytes.length - 4) {
      if (names.length >= maxEntries) break;
      if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x03 && bytes[i + 3] === 0x04) {
        var fnLen = (bytes[i + 26] | (bytes[i + 27] << 8)) & 0xffff;
        var exLen = (bytes[i + 28] | (bytes[i + 29] << 8)) & 0xffff;
        var nameStart = i + 30;
        if (nameStart + fnLen > bytes.length) break; // malformed name length
        var name = bytesToLatin(bytes.subarray(nameStart, nameStart + fnLen));
        // Unsigned 32-bit compressed size (fixes prior sign/precedence bug).
        var compSize = ((bytes[i + 20] >>> 0) | (bytes[i + 21] << 8) | (bytes[i + 22] << 16) | (bytes[i + 23] << 24)) >>> 0;
        names.push({ name: name, offset: i, compressedSize: compSize, flagEncrypted: !!(bytes[i + 6] & 1) });
        i += 30 + fnLen + exLen;
      } else i++;
    }
    return names;
  }

  function bytesToLatin(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  root.CTFMagic = {
    MAGICS: MAGICS,
    identifyBytes: identifyBytes,
    scanEmbedded: scanEmbedded,
    extractStrings: extractStrings,
    entropyOfChunk: entropyOfChunk,
    chunkEntropyMap: chunkEntropyMap,
    parsePngChunks: parsePngChunks,
    parseJpegSegments: parseJpegSegments,
    listZipEntries: listZipEntries
  };
})(typeof window !== 'undefined' ? window : globalThis);
