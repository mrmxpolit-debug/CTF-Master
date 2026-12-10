/* CTF Master — Live Solving Copilot & Evidence Verification Engine
   Pure deterministic/local analysis built on CTFCore, CTFMagic, CTFSolver,
   CTFChallengeSolver, and CTFPlaybooks. No external network or AI calls.
   Exposes window.CTFLiveCopilot / globalThis.CTFLiveCopilot
*/
(function (root) {
  'use strict';

  var C = root.CTFCore;
  var M = root.CTFMagic;
  var S = root.CTFSolver;
  var CS = root.CTFChallengeSolver;
  var PB = root.CTFPlaybooks;

  var LIVE_CATEGORIES = [
    'Cryptography',
    'Digital Forensics',
    'Steganography',
    'Web Security',
    'Reverse Engineering',
    'OSINT',
    'Binary Exploitation',
    'Network Analysis',
    'Miscellaneous'
  ];

  var FLAG_STATUSES = [
    'Candidate',
    'Format checked',
    'Evidence supported',
    'Verified by competition platform'
  ];

  var CATEGORY_TO_LEGACY = {
    'Cryptography': 'Crypto',
    'Digital Forensics': 'Forensics',
    'Steganography': 'Misc',
    'Web Security': 'Web',
    'Reverse Engineering': 'Reversing',
    'OSINT': 'OSINT',
    'Binary Exploitation': 'Pwn',
    'Network Analysis': 'Forensics',
    'Miscellaneous': 'Misc'
  };

  var LEGACY_TO_LIVE = {
    'Crypto': 'Cryptography',
    'Cryptography': 'Cryptography',
    'Forensics': 'Digital Forensics',
    'Digital Forensics': 'Digital Forensics',
    'Stego': 'Steganography',
    'Steganography': 'Steganography',
    'Web': 'Web Security',
    'Web Security': 'Web Security',
    'Reversing': 'Reverse Engineering',
    'Reverse Engineering': 'Reverse Engineering',
    'OSINT': 'OSINT',
    'Pwn': 'Binary Exploitation',
    'Binary Exploitation': 'Binary Exploitation',
    'Network': 'Network Analysis',
    'Network Analysis': 'Network Analysis',
    'Misc': 'Miscellaneous',
    'Miscellaneous': 'Miscellaneous'
  };

  var MAX_CTX_CHARS = 200000;
  var MAX_FIELD_CHARS = 30000;

  /* ---------- Safe Object & Sanitizing Helpers ---------- */
  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function stripDangerousKeys(obj) {
    if (Array.isArray(obj)) {
      var arr = [];
      for (var i = 0; i < obj.length; i++) arr.push(stripDangerousKeys(obj[i]));
      return arr;
    }
    if (!isPlainObject(obj)) return obj;
    var out = {};
    var keys = Object.keys(obj);
    for (var j = 0; j < keys.length; j++) {
      var k = keys[j];
      if (k === '__proto__' || k === 'prototype' || k === 'constructor') continue;
      out[k] = stripDangerousKeys(obj[k]);
    }
    return out;
  }

  function clampStr(v, maxLen) {
    if (v == null) return '';
    return String(v).slice(0, maxLen || MAX_FIELD_CHARS);
  }

  function safeHttpUrl(u) {
    if (!u || typeof u !== 'string') return '';
    var trimmed = u.trim();
    if (!trimmed) return '';
    try {
      var parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.href;
    } catch (e) {}
    return '';
  }

  function normalizeCategory(cat) {
    if (!cat) return 'Miscellaneous';
    var key = String(cat).trim();
    if (LIVE_CATEGORIES.indexOf(key) >= 0) return key;
    if (LEGACY_TO_LIVE[key]) return LEGACY_TO_LIVE[key];
    var lower = key.toLowerCase();
    for (var i = 0; i < LIVE_CATEGORIES.length; i++) {
      if (LIVE_CATEGORIES[i].toLowerCase() === lower) return LIVE_CATEGORIES[i];
    }
    if (lower.indexOf('crypto') >= 0 || lower.indexOf('cipher') >= 0) return 'Cryptography';
    if (lower.indexOf('steg') >= 0) return 'Steganography';
    if (lower.indexOf('pcap') >= 0 || lower.indexOf('network') >= 0 || lower.indexOf('packet') >= 0) return 'Network Analysis';
    if (lower.indexOf('forens') >= 0 || lower.indexOf('dfir') >= 0) return 'Digital Forensics';
    if (lower.indexOf('web') >= 0) return 'Web Security';
    if (lower.indexOf('rev') >= 0) return 'Reverse Engineering';
    if (lower.indexOf('pwn') >= 0 || lower.indexOf('binexp') >= 0 || lower.indexOf('exploit') >= 0) return 'Binary Exploitation';
    if (lower.indexOf('osint') >= 0 || lower.indexOf('recon') >= 0) return 'OSINT';
    return 'Miscellaneous';
  }

  function normalizeContext(raw) {
    var clean = stripDangerousKeys(isPlainObject(raw) ? raw : {});
    var files = [];
    if (Array.isArray(clean.files)) {
      for (var i = 0; i < clean.files.length && files.length < 30; i++) {
        var f = clean.files[i];
        if (typeof f === 'string' && f.trim()) {
          files.push({ name: clampStr(f.trim(), 260), url: '', size: 0, mime: '' });
        } else if (isPlainObject(f) && (f.name || f.url)) {
          files.push({
            name: clampStr(f.name || 'attachment', 260),
            url: safeHttpUrl(f.url || ''),
            size: typeof f.size === 'number' && f.size >= 0 ? f.size : 0,
            mime: clampStr(f.mime || '', 120)
          });
        }
      }
    }
    var hints = [];
    if (Array.isArray(clean.hints)) {
      for (var h = 0; h < clean.hints.length && hints.length < 20; h++) {
        var hs = clampStr(clean.hints[h], 2000).trim();
        if (hs) hints.push(hs);
      }
    } else if (typeof clean.hints === 'string' && clean.hints.trim()) {
      hints = clean.hints.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean).slice(0, 20);
    }

    var diffRaw = clampStr(clean.difficulty, 40).trim();
    var difficulty = diffRaw || '';
    var points = '';
    if (typeof clean.points === 'number' && isFinite(clean.points) && clean.points >= 0) {
      points = String(Math.round(clean.points));
    } else if (typeof clean.points === 'string') {
      var pm = clean.points.match(/\d{1,6}/);
      if (pm) points = pm[0];
    }

    var codeBlocks = [];
    if (Array.isArray(clean.codeBlocks)) {
      for (var cb = 0; cb < clean.codeBlocks.length && codeBlocks.length < 15; cb++) {
        var cbs = clampStr(clean.codeBlocks[cb], 12000).trim();
        if (cbs) codeBlocks.push(cbs);
      }
    }

    return {
      competition: clampStr(clean.competition, 160).trim(),
      title: clampStr(clean.title, 200).trim(),
      description: clampStr(clean.description, MAX_FIELD_CHARS).trim(),
      category: clean.category ? normalizeCategory(clean.category) : '',
      difficulty: difficulty,
      points: points,
      flagFormat: clampStr(clean.flagFormat, 160).trim(),
      hints: hints,
      files: files,
      codeBlocks: codeBlocks,
      artifact: clampStr(clean.artifact, MAX_FIELD_CHARS).trim(),
      target: clampStr(clean.target, 500).trim(),
      sourceUrl: safeHttpUrl(clean.sourceUrl || clean.url || ''),
      sourceHost: clampStr(clean.sourceHost, 260).trim(),
      extractedAt: clampStr(clean.extractedAt, 64).trim(),
      rawText: clampStr(clean.rawText, MAX_FIELD_CHARS).trim()
    };
  }

  /* ---------- Base64URL Hash Import / Export ---------- */
  function b64UrlEncodeUtf8(str) {
    var bytes = C ? C.utf8ToBytes(str) : new TextEncoder().encode(str);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    var b64 = typeof btoa === 'function'
      ? btoa(bin)
      : Buffer.from(bytes).toString('base64');
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function b64UrlDecodeUtf8(str) {
    var norm = String(str).replace(/-/g, '+').replace(/_/g, '/');
    while (norm.length % 4) norm += '=';
    if (typeof atob === 'function') {
      var bin = atob(norm);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return C ? C.bytesToUtf8(bytes) : new TextDecoder().decode(bytes);
    }
    return Buffer.from(norm, 'base64').toString('utf8');
  }

  function encodeContextHash(ctx) {
    var normalized = normalizeContext(ctx);
    return b64UrlEncodeUtf8(JSON.stringify(normalized));
  }

  function parseImportedContext(input) {
    if (input == null) return { ok: false, error: 'No context data provided.' };
    if (isPlainObject(input)) {
      return { ok: true, context: normalizeContext(input) };
    }
    var str = String(input).trim();
    if (!str) return { ok: false, error: 'Context input is empty.' };
    if (str.length > MAX_CTX_CHARS) return { ok: false, error: 'Context payload exceeds safety limit.' };

    // Handle URL fragment forms like "#live?ctx=..." or "ctx=..."
    var ctxParam = null;
    if (str.indexOf('ctx=') >= 0) {
      var idx = str.indexOf('ctx=');
      ctxParam = str.slice(idx + 4).split('&')[0];
    }

    if (ctxParam !== null) {
      try {
        var decodedJson = b64UrlDecodeUtf8(decodeURIComponent(ctxParam));
        if (decodedJson.length > MAX_CTX_CHARS) {
          return { ok: false, error: 'Decoded context exceeds safety limit.' };
        }
        var parsedObj = JSON.parse(decodedJson);
        if (!isPlainObject(parsedObj)) return { ok: false, error: 'Decoded context must be a JSON object.' };
        return { ok: true, context: normalizeContext(parsedObj) };
      } catch (e) {
        return { ok: false, error: 'Could not decode context hash payload.' };
      }
    }

    // Try JSON string
    if (str.charAt(0) === '{') {
      try {
        var jsonObj = JSON.parse(str);
        if (!isPlainObject(jsonObj)) return { ok: false, error: 'JSON context must be an object.' };
        return { ok: true, context: normalizeContext(jsonObj) };
      } catch (e2) {
        return { ok: false, error: 'Invalid JSON context: ' + e2.message };
      }
    }

    // Fallback: treat raw pasted challenge page text as rawText + description
    return {
      ok: true,
      context: normalizeContext({
        title: str.split(/\r?\n/)[0].slice(0, 120),
        description: str,
        rawText: str
      })
    };
  }

  /* ---------- Category Detection across 9 Categories ---------- */
  var CATEGORY_RULES = [
    {
      cat: 'Cryptography',
      re: /\b(rsa|aes|des|ecb|cbc|xor|cipher|caesar|vigenere|rot13|rot47|base64|base32|base58|hex|modulo|modulus|prime|exponent|gcd|hash|md5|sha1|sha256|hmac|diffie|hellman|ecdsa|elliptic|oracle|padding|encrypt|decrypt|plaintext|ciphertext|jwt)\b/gi
    },
    {
      cat: 'Steganography',
      re: /\b(stego|steganography|lsb|zsteg|steghide|stegsolve|exif|hidden\s+message|zero.?width|whitespace|audio\s+spectrum|spectrogram|morse|sstv|palette|alpha\s+channel)\b/gi
    },
    {
      cat: 'Network Analysis',
      re: /\b(pcap|pcapng|wireshark|tshark|tcpdump|packet|packets|capture|tcp\s+stream|udp|dns\s+exfil|http\s+traffic|icmp|arp|tls|sslkeylog|smb|netflow|socket\s+trace)\b/gi
    },
    {
      cat: 'Digital Forensics',
      re: /\b(forensic|dfir|volatility|memory\s+dump|memdump|disk\s+image|raw\s+image|carving|binwalk|foremost|registry|evtx|mft|prefetch|deleted\s+file|zip\s+repair|corrupt\s+header|magic\s+bytes|usb|pdf|docx|ole|dd)\b/gi
    },
    {
      cat: 'Web Security',
      re: /\b(http|https|web|xss|sqli|sql\s+injection|ssti|ssrf|csrf|idor|lfi|rfi|traversal|cookie|session|jwt|graphql|api|endpoint|login|admin|robots\.txt|cors|csp|deserializ|prototype\s+pollution|curl|burp)\b/gi
    },
    {
      cat: 'Reverse Engineering',
      re: /\b(reverse|reversing|ghidra|ida|radare2|r2|cutter|binary\s+ninja|decompil|disassembl|elf|pe32|apk|dex|jadx|wasm|pyc|bytecode|keygen|crackme|obfuscat|anti.?debug|angr|z3)\b/gi
    },
    {
      cat: 'Binary Exploitation',
      re: /\b(pwn|bof|buffer\s+overflow|stack\s+overflow|rop|ropgadget|ret2win|ret2libc|format\s+string|heap|tcache|uaf|use.?after.?free|shellcode|canary|nx|pie|aslr|got|plt|nc\s+[\w.-]+\s+\d+|pwntools|checksec)\b/gi
    },
    {
      cat: 'OSINT',
      re: /\b(osint|geolocation|geoloc|username|whois|crt\.sh|wayback|archive\.org|social\s+media|exif\s+gps|coordinates|satellite|flight|vessel|handle|dork|shodan|censys|open\s+source\s+intelligence)\b/gi
    }
  ];

  var FILE_EXT_CATEGORY = {
    '.pcap': 'Network Analysis',
    '.pcapng': 'Network Analysis',
    '.cap': 'Network Analysis',
    '.png': 'Steganography',
    '.jpg': 'Steganography',
    '.jpeg': 'Steganography',
    '.bmp': 'Steganography',
    '.wav': 'Steganography',
    '.mp3': 'Steganography',
    '.mem': 'Digital Forensics',
    '.raw': 'Digital Forensics',
    '.dd': 'Digital Forensics',
    '.e01': 'Digital Forensics',
    '.ad1': 'Digital Forensics',
    '.evtx': 'Digital Forensics',
    '.pdf': 'Digital Forensics',
    '.zip': 'Digital Forensics',
    '.tar': 'Digital Forensics',
    '.gz': 'Digital Forensics',
    '.elf': 'Reverse Engineering',
    '.exe': 'Reverse Engineering',
    '.dll': 'Reverse Engineering',
    '.so': 'Reverse Engineering',
    '.apk': 'Reverse Engineering',
    '.pyc': 'Reverse Engineering',
    '.wasm': 'Reverse Engineering',
    '.pem': 'Cryptography',
    '.pub': 'Cryptography',
    '.enc': 'Cryptography',
    '.c': 'Binary Exploitation'
  };

  function detectCategory(ctx, fileAnalyses) {
    var text = [ctx.title, ctx.description, (ctx.hints || []).join('\n'), (ctx.codeBlocks || []).join('\n'), ctx.artifact, ctx.rawText].join('\n');
    var scores = {};
    LIVE_CATEGORIES.forEach(function (c) { scores[c] = 0; });
    var signals = [];

    if (ctx.category && LIVE_CATEGORIES.indexOf(ctx.category) >= 0 && ctx.category !== 'Miscellaneous') {
      scores[ctx.category] += 4;
      signals.push('Declared challenge category: ' + ctx.category);
    }

    CATEGORY_RULES.forEach(function (rule) {
      var m = text.match(rule.re);
      if (m && m.length) {
        var uniq = [];
        m.forEach(function (tok) {
          var low = tok.toLowerCase();
          if (uniq.indexOf(low) < 0) uniq.push(low);
        });
        scores[rule.cat] += uniq.length * 1.5;
        signals.push(rule.cat + ' cues: ' + uniq.slice(0, 5).join(', '));
      }
    });

    // Check file extensions from attached filenames and fileAnalyses
    var allFiles = (ctx.files || []).map(function (f) { return f.name; });
    if (Array.isArray(fileAnalyses)) {
      fileAnalyses.forEach(function (fa) { if (fa && fa.name) allFiles.push(fa.name); });
    }
    allFiles.forEach(function (fname) {
      var dot = String(fname).lastIndexOf('.');
      if (dot >= 0) {
        var ext = String(fname).slice(dot).toLowerCase();
        var mapped = FILE_EXT_CATEGORY[ext];
        if (mapped) {
          scores[mapped] += 2.5;
          signals.push('File extension ' + ext + ' suggests ' + mapped);
        }
      }
    });

    // Check Binary Exploitation vs Reverse Engineering disambiguation if target host:port exists
    if (/\b(?:nc|netcat|ncat)\s+[a-zA-Z0-9._-]+\s+\d{2,5}\b/i.test(text) || (ctx.target && /:\d{2,5}/.test(ctx.target))) {
      scores['Binary Exploitation'] += 2;
      signals.push('Remote service endpoint cue detected');
    }

    // Check high-confidence Web URL inside text
    if (/https?:\/\/[^\s"'<>]+/i.test(ctx.description + ' ' + ctx.target) && !scores['OSINT']) {
      scores['Web Security'] += 1.5;
    }

    var bestCat = ctx.category && LIVE_CATEGORIES.indexOf(ctx.category) >= 0 ? ctx.category : 'Miscellaneous';
    var bestScore = scores[bestCat] || 0;
    LIVE_CATEGORIES.forEach(function (cat) {
      if (scores[cat] > bestScore) {
        bestScore = scores[cat];
        bestCat = cat;
      }
    });

    return {
      category: bestScore > 0 ? bestCat : (ctx.category || 'Miscellaneous'),
      scores: scores,
      signals: signals
    };
  }

  /* ---------- Flag Format Parsing & Verification ---------- */
  function buildExpectedFormatMatcher(flagFormat) {
    var raw = String(flagFormat || '').trim();
    if (!raw) return null;

    // Example inputs: "C3i{...}", "HCL{...}", "flag{...}", "DSCI{example}", or regex "MYCTF\\{[^}]+\\}"
    var prefixMatch = raw.match(/^([A-Za-z0-9_-]{1,32})\{.*\}$/);
    if (prefixMatch) {
      var escaped = prefixMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return {
        label: prefixMatch[1] + '{...}',
        regex: new RegExp('^' + escaped + '\\{[^\\r\\n{}]{1,256}\\}$', 'i'),
        scanRegex: new RegExp(escaped + '\\{[^\\r\\n{}]{1,256}\\}', 'gi')
      };
    }

    // Bare prefix like "C3i" or "HCL"
    if (/^[A-Za-z0-9_-]{2,24}$/.test(raw)) {
      var escPrefix = raw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return {
        label: raw + '{...}',
        regex: new RegExp('^' + escPrefix + '\\{[^\\r\\n{}]{1,256}\\}$', 'i'),
        scanRegex: new RegExp(escPrefix + '\\{[^\\r\\n{}]{1,256}\\}', 'gi')
      };
    }

    // Explicit regex string validated via CTFCore.isSafeFlagRegex if available
    var isSafe = C && typeof C.isSafeFlagRegex === 'function' ? C.isSafeFlagRegex(raw) : true;
    if (isSafe) {
      try {
        return {
          label: raw,
          regex: new RegExp('^' + raw.replace(/^\^/, '').replace(/\$$/, '') + '$', 'i'),
          scanRegex: new RegExp(raw, 'gi')
        };
      } catch (e) {}
    }
    return null;
  }

  function evaluateCandidateVerification(value, ctx, evidenceText) {
    var val = String(value || '').trim();
    var matcher = buildExpectedFormatMatcher(ctx && ctx.flagFormat);
    var matchesExpected = matcher ? matcher.regex.test(val) : false;

    var defaultMatches = false;
    if (C && C.DEFAULT_FLAG_PATTERNS) {
      for (var i = 0; i < C.DEFAULT_FLAG_PATTERNS.length; i++) {
        var r = new RegExp('^' + C.DEFAULT_FLAG_PATTERNS[i].source + '$', 'i');
        if (r.test(val)) { defaultMatches = true; break; }
      }
    }
    // Also recognize generic PREFIX{body} format if no explicit expected format was supplied
    var genericBraceFormat = /^[A-Za-z0-9_-]{2,24}\{[^\r\n{}]{2,240}\}$/.test(val);

    var formatMatched = matcher ? matchesExpected : (defaultMatches || genericBraceFormat);
    var formatReason;
    if (matcher) {
      formatReason = matchesExpected
        ? 'Matches expected competition format (' + matcher.label + ')'
        : 'Does NOT match expected format (' + matcher.label + ')';
    } else if (defaultMatches) {
      formatReason = 'Matches standard CTF flag pattern';
    } else if (genericBraceFormat) {
      formatReason = 'Matches generic PREFIX{...} brace format (set expected format to verify prefix)';
    } else {
      formatReason = 'Unstructured string / partial artifact — verify against competition flag rules';
    }

    var evStr = String(evidenceText || '');
    var hasStrongEvidence = /(base64|hex|binary|rot|caesar|vigenere|xor|jwt|zero-width|whitespace|magic|carved|png|zip|decoded|extracted)/i.test(evStr) && val.length >= 6;
    var hasSupportingText = evStr.length > 0;

    var status = 'Candidate';
    var confidenceScore = 0.35;
    if (formatMatched && hasStrongEvidence) {
      status = 'Evidence supported';
      confidenceScore = 0.88;
    } else if (formatMatched) {
      status = 'Format checked';
      confidenceScore = 0.72;
    } else if (hasStrongEvidence) {
      status = 'Candidate';
      confidenceScore = 0.52;
    }

    var confidenceReason = 'Status "' + status + '": ' + formatReason +
      (hasSupportingText ? '; ' + evStr : '.');

    return {
      formatCheck: {
        matches: formatMatched,
        expectedPattern: matcher ? matcher.label : 'Standard CTF brace format',
        reason: formatReason
      },
      status: status,
      confidenceScore: confidenceScore,
      confidence: Math.round(confidenceScore * 100) + '%',
      confidenceReason: confidenceReason
    };
  }

  function updateFlagStatus(candidate, nextStatus, opts) {
    opts = opts || {};
    if (FLAG_STATUSES.indexOf(nextStatus) < 0) {
      return { ok: false, error: 'Invalid verification status: ' + nextStatus };
    }
    if (nextStatus === 'Verified by competition platform' && !opts.userConfirmed) {
      return {
        ok: false,
        error: 'Platform verification requires explicit user confirmation after manual submission.'
      };
    }
    var updated = Object.assign({}, candidate, {
      status: nextStatus,
      verifiedByUser: nextStatus === 'Verified by competition platform'
    });
    return { ok: true, candidate: updated };
  }

  /* ---------- Missing Information & Follow-up Prompts ---------- */
  function detectMissingInfo(ctx, category, fileAnalyses) {
    var gaps = [];
    var hasFiles = (ctx.files && ctx.files.length > 0) || (Array.isArray(fileAnalyses) && fileAnalyses.length > 0);
    var hasUploadedFile = Array.isArray(fileAnalyses) && fileAnalyses.length > 0;
    var combined = [ctx.description, ctx.artifact, ctx.target, ctx.rawText].join(' ').trim();

    if (!ctx.title && !combined) {
      gaps.push({
        id: 'missing-context',
        label: 'No challenge description or artifact loaded',
        severity: 'high',
        prompt: 'Paste the challenge prompt or import page context from the extension.',
        why: 'At least a description, target, artifact, or file is required to begin analysis.'
      });
      return gaps;
    }

    if (!ctx.flagFormat) {
      gaps.push({
        id: 'missing-flag-format',
        label: 'Expected flag format unspecified',
        severity: 'medium',
        prompt: 'Enter the competition flag format (e.g. C3i{...}, HCL{...}, DSCI{...}).',
        why: 'Prevents false-positive candidates and enables exact format validation.'
      });
    }

    if ((category === 'Digital Forensics' || category === 'Steganography' || category === 'Reverse Engineering' || category === 'Network Analysis') && !hasUploadedFile) {
      gaps.push({
        id: 'missing-file-bytes',
        label: hasFiles ? 'File listed (' + ctx.files[0].name + ') but bytes not attached locally' : 'No challenge file attached',
        severity: 'high',
        prompt: 'Attach the downloaded challenge file in Challenge Context for local byte inspection.',
        why: 'Magic headers, embedded files, metadata chunks, and strings cannot be verified from filenames alone.'
      });
    }

    if ((category === 'Web Security' || category === 'Binary Exploitation') && !ctx.target && !/https?:\/\/[^\s]+/i.test(combined) && !/\b(?:nc|netcat)\s+[\w.-]+\s+\d+/i.test(combined)) {
      gaps.push({
        id: 'missing-target',
        label: 'Target URL or host:port missing',
        severity: 'high',
        prompt: 'Add the authorized challenge URL or host:port (e.g. http://host:8080 or host 1337).',
        why: 'Needed to tailor reconnaissance and service-interaction commands.'
      });
    }

    if (category === 'Cryptography' && !ctx.artifact && !hasUploadedFile && combined.length < 40) {
      gaps.push({
        id: 'missing-ciphertext',
        label: 'Ciphertext / hash / parameters missing',
        severity: 'high',
        prompt: 'Paste the ciphertext, hash, JWT, or modulus/exponent snippet into Artifact.',
        why: 'Local codec, hash identifier, and classical cipher sweeps operate on the artifact text.'
      });
    }

    return gaps;
  }

  function buildFollowUpQuestions(ctx, category, missingInfo, toolSummary) {
    var questions = [];
    missingInfo.forEach(function (g) {
      questions.push(g.prompt);
    });
    if (category === 'Web Security') {
      questions.push('Have you inspected the HTTP response headers, page source comments, cookies, and /robots.txt?');
    } else if (category === 'Cryptography') {
      questions.push('Are any parameters (public key, IV, nonce, hint word) provided in accompanying challenge files?');
    } else if (category === 'Digital Forensics' || category === 'Network Analysis') {
      questions.push('Did the file contain trailing/embedded payloads after EOF or readable protocol strings?');
    } else if (category === 'Steganography') {
      questions.push('Does the prompt or filename hint at a passphrase, color channel (LSB), or audio spectrum?');
    } else if (category === 'Reverse Engineering' || category === 'Binary Exploitation') {
      questions.push('What architecture/protections did `file` and `checksec` report on the binary?');
    } else if (category === 'OSINT') {
      questions.push('Are there exact usernames, domains, timestamps, or EXIF GPS tags to pivot from?');
    }
    if (toolSummary && toolSummary.needsKey) {
      questions.push('A keyed cipher (Vigenere/XOR) may be involved — do you have a hint or likely key word?');
    }
    return questions.slice(0, 5);
  }

  /* ---------- Strategy & Playbook Mapping ---------- */
  function buildStrategy(ctx, category, fileAnalyses) {
    var legacy = CATEGORY_TO_LEGACY[category] || 'Misc';
    var diff = (ctx.difficulty && PB && PB.difficulties && PB.difficulties.indexOf(ctx.difficulty) >= 0) ? ctx.difficulty : 'Easy';
    var baseSteps = (PB && PB.data && PB.data[legacy] && PB.data[legacy][diff]) ? PB.data[legacy][diff] : [];

    var categoryFocus = {
      'Cryptography': 'Fingerprint encoding layers, identify hashes/tokens, test classical shifts/XOR, and inspect mathematical parameters.',
      'Digital Forensics': 'Verify file magic bytes against extension, carve embedded signatures, inspect container chunks/headers, and filter extracted strings.',
      'Steganography': 'Check hidden Unicode/whitespace encodings locally, inspect image chunk/EXIF boundaries, and run zsteg/steghide/binwalk checklists.',
      'Web Security': 'Inspect client source, response headers, JWTs/cookies, hidden routes, and test injection vectors only on the authorized target.',
      'Reverse Engineering': 'Identify binary format and strings, inspect control-flow/key checks in Ghidra/objdump, and trace runtime comparisons.',
      'OSINT': 'Extract exact pivots (handles, domains, image hashes/EXIF) and cross-verify across public archives without guessing.',
      'Binary Exploitation': 'Inspect mitigations (NX/PIE/canary/RELRO), locate vulnerable input sinks, calculate offsets locally, and verify remote interaction.',
      'Network Analysis': 'Inspect capture headers/streams, filter HTTP/DNS/TCP payloads, export transferred objects, and decode encapsulated data.',
      'Miscellaneous': 'Combine encoding detection, file signature checks, and careful re-reading of prompt hints to isolate the hidden mechanism.'
    };

    var steps = [];
    if (Array.isArray(fileAnalyses) && fileAnalyses.length) {
      steps.push({
        id: 'step-file-triage',
        title: 'Inspect attached file signature & embedded streams',
        detail: 'Check detected magic header, size, entropy/preview, and extracted ASCII strings in Technical Workspace.',
        toolHint: 'File Forensics + Hex'
      });
    }
    if (ctx.artifact || ctx.description) {
      steps.push({
        id: 'step-auto-decode',
        title: 'Run local encoding & artifact solver chain',
        detail: 'Verify any base64/hex/cipher/JWT/zero-width transforms found in the artifact or prompt.',
        toolHint: 'Local Solver + Decoder'
      });
    }
    baseSteps.slice(0, 5).forEach(function (s, idx) {
      steps.push({
        id: 'pb-' + idx,
        title: s,
        detail: legacy + ' (' + diff + ' playbook)',
        toolHint: legacy
      });
    });

    var fname = (ctx.files && ctx.files[0] && ctx.files[0].name) ? ctx.files[0].name : 'challenge_file';
    var targetHost = ctx.target || ctx.sourceHost || 'TARGET_HOST';
    var cmds = [];
    if (category === 'Cryptography') {
      cmds.push({ label: 'OpenSSL / Python inspect', cmd: 'file ' + fname + ' && strings -n 6 ' + fname });
    } else if (category === 'Digital Forensics') {
      cmds.push({ label: 'File triage & carving', cmd: 'file ' + fname + ' && binwalk -e ' + fname + ' && strings -n 8 ' + fname });
    } else if (category === 'Steganography') {
      cmds.push({ label: 'Image / file stego check', cmd: 'exiftool ' + fname + ' && zsteg -a ' + fname + ' && steghide info ' + fname });
    } else if (category === 'Network Analysis') {
      cmds.push({ label: 'Tshark stream & HTTP export', cmd: 'tshark -r ' + fname + ' -q -z io,phs && tshark -r ' + fname + ' --export-objects http,exported/' });
    } else if (category === 'Web Security') {
      cmds.push({ label: 'Header & common path check', cmd: 'curl -i -s ' + targetHost + ' && curl -s ' + targetHost + '/robots.txt' });
    } else if (category === 'Reverse Engineering') {
      cmds.push({ label: 'Binary triage & strings', cmd: 'file ' + fname + ' && checksec --file=' + fname + ' && strings -n 8 ' + fname });
    } else if (category === 'Binary Exploitation') {
      cmds.push({ label: 'Binary mitigations & symbols', cmd: 'checksec --file=' + fname + ' && objdump -d ' + fname + ' | head -120' });
    } else if (category === 'OSINT') {
      cmds.push({ label: 'Domain / DNS / archive check', cmd: 'whois ' + targetHost + ' && dig ' + targetHost + ' ANY' });
    } else {
      cmds.push({ label: 'Quick file triage', cmd: 'file ' + fname + ' && xxd ' + fname + ' | head -30' });
    }

    return {
      summary: categoryFocus[category] || categoryFocus['Miscellaneous'],
      playbookUsed: legacy + ' / ' + diff,
      steps: steps,
      commands: cmds
    };
  }

  /* ---------- Printable String Extractor (for file bytes) ---------- */
  function extractStringsFromBytes(bytes, minLen, limit) {
    if (!bytes || !bytes.length) return [];
    minLen = minLen || 6;
    limit = limit || 120;
    var out = [];
    var seen = {};
    var cur = '';
    var maxBytes = Math.min(bytes.length, 512 * 1024);
    for (var i = 0; i < maxBytes; i++) {
      var b = bytes[i];
      if ((b >= 32 && b <= 126) || b === 9) {
        cur += String.fromCharCode(b);
      } else {
        if (cur.length >= minLen && !seen[cur]) {
          seen[cur] = true;
          out.push(cur);
          if (out.length >= limit) break;
        }
        cur = '';
      }
    }
    if (cur.length >= minLen && out.length < limit && !seen[cur]) {
      out.push(cur);
    }
    return out;
  }

  function summarizeFileBytes(name, bytes) {
    var arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    var info = (M && typeof M.identifyBytes === 'function') ? M.identifyBytes(arr) : [];
    var embedded = (M && typeof M.scanEmbedded === 'function') ? M.scanEmbedded(arr) : [];
    var strings = extractStringsFromBytes(arr, 5, 150);
    var pngChunks = (info.length && info[0].name === 'PNG image' && M && M.parsePngChunks) ? M.parsePngChunks(arr) : [];
    var zipEntries = (info.length && /ZIP/.test(info[0].name) && M && M.listZipEntries) ? M.listZipEntries(arr) : [];
    var asciiPreview = '';
    var textStrings = strings.join('\n');
    if (textStrings) asciiPreview = textStrings.slice(0, 4000);
    var flagMatches = C ? C.flagScan(textStrings) : [];

    return {
      name: clampStr(name || 'file.bin', 260),
      size: arr.length,
      detectedTypes: info.map(function (t) { return { name: t.name, ext: t.ext || '', note: t.ext ? ('ext ' + t.ext) : 'signature match' }; }),
      embeddedSignatures: embedded.slice(0, 30),
      pngChunks: pngChunks.slice(0, 30),
      zipEntries: zipEntries.slice(0, 40),
      strings: strings,
      flagsFound: flagMatches,
      asciiPreview: asciiPreview
    };
  }

  /* ---------- Main Context Analysis Orchestrator ---------- */
  function analyzeContext(rawCtx, options) {
    options = options || {};
    var ctx = normalizeContext(rawCtx);
    var fileAnalyses = Array.isArray(options.fileAnalyses) ? options.fileAnalyses : [];
    var nowIso = new Date().toISOString();
    var logs = [];
    function addLog(stage, message) {
      logs.push({ ts: nowIso, stage: stage, message: message });
    }

    addLog('context', 'Normalized challenge context' + (ctx.title ? ' for "' + ctx.title + '"' : '') + '.');

    var catResult = detectCategory(ctx, fileAnalyses);
    var category = catResult.category;
    addLog('classify', 'Selected category "' + category + '"' + (catResult.signals.length ? ' (' + catResult.signals[0] + ')' : ' (default)') + '.');

    var missingInfo = detectMissingInfo(ctx, category, fileAnalyses);
    if (missingInfo.length) {
      addLog('gaps', 'Identified ' + missingInfo.length + ' information gap(s) requiring user input or attachment.');
    }

    var strategy = buildStrategy(ctx, category, fileAnalyses);
    var toolRuns = [];
    var evidence = [];
    var extractedStrings = [];
    var rawCandidates = [];

    var matcher = buildExpectedFormatMatcher(ctx.flagFormat);
    var customPatterns = [];
    if (Array.isArray(options.customPatterns)) {
      customPatterns = options.customPatterns.slice();
    }
    if (matcher && matcher.scanRegex) {
      customPatterns.unshift(matcher.scanRegex);
    }

    var primaryText = [ctx.artifact, ctx.description, (ctx.hints || []).join('\n'), (ctx.codeBlocks || []).join('\n'), ctx.rawText].filter(Boolean).join('\n');

    // 1. Direct Flag Scan across text & attached files
    if (C && primaryText.trim()) {
      var directFlags = C.flagScan(primaryText, customPatterns.length ? customPatterns : null);
      toolRuns.push({
        id: 'tool-flag-scan',
        tool: 'CTFCore.flagScan',
        status: directFlags.length ? 'match' : 'clean',
        summary: directFlags.length ? 'Found ' + directFlags.length + ' flag-pattern string(s) in challenge text' : 'No raw flag pattern in provided text',
        output: directFlags.length ? directFlags.join('\n') : '(no direct match)',
        ts: nowIso
      });
      directFlags.forEach(function (f) {
        evidence.push({
          id: 'ev-flag-' + evidence.length,
          kind: 'flag-pattern',
          source: 'Challenge context text',
          value: f,
          explanation: 'Matched flag scan regex directly inside visible text/artifact',
          ts: nowIso
        });
        rawCandidates.push({
          value: f,
          source: 'Direct context scan',
          supportingEvidence: 'Matched directly in provided challenge context'
        });
      });
    }

    // 2. Stego text checks (zero-width / whitespace)
    if (C && primaryText) {
      var zw = C.zwDecode ? C.zwDecode(primaryText) : '';
      if (zw) {
        toolRuns.push({
          id: 'tool-zw',
          tool: 'CTFCore.zwDecode',
          status: 'match',
          summary: 'Extracted hidden zero-width Unicode payload',
          output: zw,
          ts: nowIso
        });
        evidence.push({
          id: 'ev-zw-' + evidence.length,
          kind: 'stego',
          source: 'Zero-width Unicode characters',
          value: zw,
          explanation: 'Decoded hidden zero-width steganography sequence',
          ts: nowIso
        });
        rawCandidates.push({
          value: zw,
          source: 'Zero-width stego decoder',
          supportingEvidence: 'Decoded from zero-width Unicode characters in context'
        });
      }
      var ws = C.wsStegoDecode ? C.wsStegoDecode(primaryText) : '';
      if (ws) {
        toolRuns.push({
          id: 'tool-ws',
          tool: 'CTFCore.wsStegoDecode',
          status: 'match',
          summary: 'Extracted trailing whitespace stego payload',
          output: ws,
          ts: nowIso
        });
        evidence.push({
          id: 'ev-ws-' + evidence.length,
          kind: 'stego',
          source: 'Trailing whitespace tabs/spaces',
          value: ws,
          explanation: 'Decoded trailing space/tab bit sequence',
          ts: nowIso
        });
        rawCandidates.push({
          value: ws,
          source: 'Whitespace stego decoder',
          supportingEvidence: 'Decoded from trailing space/tab sequences'
        });
      }
    }

    // 3. Encoding Detection & Auto-Solver on artifact (or high-signal tokens in description)
    var artifactToSolve = ctx.artifact || '';
    if (!artifactToSolve && ctx.codeBlocks && ctx.codeBlocks.length) {
      for (var cbi = 0; cbi < ctx.codeBlocks.length; cbi++) {
        var blk = ctx.codeBlocks[cbi].trim();
        if (/^[A-Za-z0-9+/=_-]{12,}$|^[0-9a-fA-F\s]{12,}$|^eyJ[A-Za-z0-9_-]+\./.test(blk)) {
          artifactToSolve = blk;
          break;
        }
      }
    }
    if (!artifactToSolve && primaryText) {
      // Check if description contains an obvious JWT or Base64/Hex token
      var jwtMatch = primaryText.match(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/);
      if (jwtMatch) artifactToSolve = jwtMatch[0];
    }

    if (artifactToSolve && C) {
      var encGuesses = C.detectEncodings ? C.detectEncodings(artifactToSolve) : [];
      if (encGuesses.length) {
        toolRuns.push({
          id: 'tool-detect-enc',
          tool: 'CTFCore.detectEncodings',
          status: 'match',
          summary: 'Detected ' + encGuesses.length + ' candidate encoding(s): ' + encGuesses.map(function (g) { return g.name; }).slice(0, 4).join(', '),
          output: encGuesses.map(function (g) { return g.name + ' (' + Math.round(g.confidence * 100) + '%): ' + g.preview; }).join('\n'),
          ts: nowIso
        });
        encGuesses.slice(0, 4).forEach(function (g) {
          evidence.push({
            id: 'ev-enc-' + evidence.length,
            kind: 'decode',
            source: g.name,
            value: g.preview,
            explanation: 'Auto-detected encoding (' + Math.round(g.confidence * 100) + '% confidence)',
            ts: nowIso
          });
        });
      }

      if (/^[0-9a-fA-F]{32,128}$/.test(artifactToSolve.trim()) && C.identifyHash) {
        var hTypes = C.identifyHash(artifactToSolve.trim());
        toolRuns.push({
          id: 'tool-hash-id',
          tool: 'CTFCore.identifyHash',
          status: 'info',
          summary: 'Hash format matches: ' + hTypes.join(', '),
          output: artifactToSolve.trim() + '\nPossible types: ' + hTypes.join(', '),
          ts: nowIso
        });
        evidence.push({
          id: 'ev-hash-' + evidence.length,
          kind: 'hash',
          source: 'CTFCore.identifyHash',
          value: hTypes.join(', '),
          explanation: 'Hex length (' + artifactToSolve.trim().length + ') matches ' + hTypes.join(', '),
          ts: nowIso
        });
      }

      if (S && S.solve) {
        var solveRes = S.solve(artifactToSolve, { customPatterns: customPatterns.length ? customPatterns : null });
        var solverFlagsFound = [];
        var scanPatterns = customPatterns.length
          ? customPatterns.concat(C.DEFAULT_FLAG_PATTERNS || [])
          : null;

        if (solveRes.bestFlag) {
          solverFlagsFound.push({
            value: solveRes.bestFlag,
            chain: solveRes.chain || []
          });
        }
        (solveRes.candidates || []).forEach(function (cand) {
          if (!cand || !cand.text) return;
          var scanned = C.flagScan ? C.flagScan(cand.text, scanPatterns) : [];
          if (!scanned.length && /^[A-Za-z0-9_-]{2,20}\{[^\r\n{}]{2,200}\}$/.test(cand.text.trim())) {
            scanned = [cand.text.trim()];
          }
          scanned.forEach(function (f) {
            if (!solverFlagsFound.some(function (x) { return x.value === f; })) {
              solverFlagsFound.push({ value: f, chain: cand.chain || [] });
            }
          });
        });

        toolRuns.push({
          id: 'tool-auto-solver',
          tool: 'CTFSolver.solve',
          status: solverFlagsFound.length ? 'match' : (solveRes.candidates.length > 1 ? 'info' : 'clean'),
          summary: solverFlagsFound.length
            ? 'Solved chain (' + (solverFlagsFound[0].chain.join(' -> ') || 'direct') + ') yielded ' + solverFlagsFound.length + ' flag candidate(s)'
            : 'Explored ' + solveRes.candidates.length + ' transform state(s) in ' + solveRes.elapsedMs + 'ms',
          output: solveRes.candidates.slice(0, 6).map(function (c) {
            return '[' + c.confidenceLabel + '] ' + (c.chain.length ? c.chain.join(' -> ') : 'input') + ': ' + c.text;
          }).join('\n'),
          ts: nowIso
        });
        addLog('solver', 'CTFSolver evaluated ' + solveRes.candidates.length + ' state(s) on artifact.');

        solverFlagsFound.forEach(function (sf) {
          var chainLabel = sf.chain.length ? sf.chain.join(' -> ') : 'Direct artifact';
          evidence.push({
            id: 'ev-solver-flag-' + evidence.length,
            kind: 'solver',
            source: chainLabel,
            value: sf.value,
            explanation: 'Transform chain uncovered flag pattern',
            ts: nowIso
          });
          rawCandidates.push({
            value: sf.value,
            source: 'CTFSolver (' + chainLabel + ')',
            supportingEvidence: 'Decoded via ' + chainLabel
          });
        });
      }

      // ChallengeSolver structured extraction if question/description also present
      if (CS && CS.solveChallenge) {
        var csRes = CS.solveChallenge({
          artifact: artifactToSolve,
          description: ctx.description,
          hints: (ctx.hints || []).join('\n'),
          category: CATEGORY_TO_LEGACY[category] || 'Auto Detect',
          target: ctx.target,
          customPatterns: customPatterns.length ? customPatterns : null
        });
        if (csRes && !csRes.noReliableAnswer && csRes.bestAnswer) {
          toolRuns.push({
            id: 'tool-chal-solver',
            tool: 'CTFChallengeSolver',
            status: 'match',
            summary: 'ChallengeSolver candidate (' + csRes.answerType + ', ' + csRes.confidenceLabel + ')',
            output: csRes.bestAnswer + '\nEvidence: ' + csRes.evidence,
            ts: nowIso
          });
          if (csRes.bestFlag) {
            rawCandidates.push({
              value: csRes.bestFlag,
              source: 'CTFChallengeSolver',
              supportingEvidence: csRes.evidence || 'Supported by ChallengeSolver context analysis'
            });
          }
        }
      }
    }

    // 4. Process Attached File Analyses (from CTFMagic)
    fileAnalyses.forEach(function (fa, idx) {
      if (!fa) return;
      var typesLabel = (fa.detectedTypes || []).map(function (t) { return t.name; }).join(', ') || 'Unknown / raw data';
      toolRuns.push({
        id: 'tool-file-' + idx,
        tool: 'CTFMagic (' + fa.name + ')',
        status: (fa.flagsFound && fa.flagsFound.length) || (fa.embeddedSignatures && fa.embeddedSignatures.length) ? 'match' : 'info',
        summary: fa.name + ' (' + fa.size + ' bytes) — ' + typesLabel + (fa.embeddedSignatures && fa.embeddedSignatures.length ? '; ' + fa.embeddedSignatures.length + ' embedded sig(s)' : ''),
        output: [
          'File: ' + fa.name + ' (' + fa.size + ' bytes)',
          'Magic match: ' + typesLabel,
          fa.embeddedSignatures && fa.embeddedSignatures.length ? 'Embedded signatures: ' + fa.embeddedSignatures.map(function (e) { return e.name + ' @ 0x' + e.offset.toString(16); }).join(', ') : 'Embedded signatures: none',
          fa.zipEntries && fa.zipEntries.length ? 'ZIP entries: ' + fa.zipEntries.map(function (z) { return z.name; }).join(', ') : '',
          fa.pngChunks && fa.pngChunks.length ? 'PNG chunks: ' + fa.pngChunks.map(function (p) { return p.type + '(' + p.length + ')'; }).join(', ') : ''
        ].filter(Boolean).join('\n'),
        ts: nowIso
      });
      evidence.push({
        id: 'ev-file-' + evidence.length,
        kind: 'file',
        source: fa.name,
        value: typesLabel,
        explanation: 'File magic & container inspection (' + fa.size + ' bytes)',
        ts: nowIso
      });
      if (Array.isArray(fa.strings)) {
        fa.strings.forEach(function (s) {
          if (extractedStrings.indexOf(s) < 0 && extractedStrings.length < 150) extractedStrings.push(s);
        });
      }
      if (Array.isArray(fa.flagsFound)) {
        fa.flagsFound.forEach(function (ff) {
          evidence.push({
            id: 'ev-file-flag-' + evidence.length,
            kind: 'flag-pattern',
            source: 'Extracted strings (' + fa.name + ')',
            value: ff,
            explanation: 'Matched flag scan inside printable strings extracted from attached file',
            ts: nowIso
          });
          rawCandidates.push({
            value: ff,
            source: 'File strings (' + fa.name + ')',
            supportingEvidence: 'Extracted from printable byte strings inside ' + fa.name
          });
        });
      }
      // Also inspect extracted strings for custom competition flag format if provided
      if (matcher && matcher.scanRegex && Array.isArray(fa.strings)) {
        var joined = fa.strings.join('\n');
        var customHits = C && C.flagScan ? C.flagScan(joined, [matcher.scanRegex]) : [];
        customHits.forEach(function (ch) {
          rawCandidates.push({
            value: ch,
            source: 'File strings (' + fa.name + ')',
            supportingEvidence: 'Extracted from ' + fa.name + ' matching expected competition format'
          });
        });
      }
    });

    // Also pull notable lines/tokens into extractedStrings from artifact/description
    if (primaryText) {
      var notable = primaryText.match(/[A-Za-z0-9+/=_-]{16,}|\b(?:\d{1,3}\.){3}\d{1,3}\b|https?:\/\/[^\s"'<>]+/g) || [];
      notable.slice(0, 40).forEach(function (tok) {
        if (extractedStrings.indexOf(tok) < 0 && extractedStrings.length < 150) extractedStrings.push(tok);
      });
    }

    // 5. Deduplicate & evaluate Verification Status for Flag Candidates
    var seenCand = {};
    var candidates = [];
    rawCandidates.forEach(function (rc) {
      var val = String(rc.value || '').trim();
      if (!val || seenCand[val]) return;
      seenCand[val] = true;
      var ver = evaluateCandidateVerification(val, ctx, rc.supportingEvidence);
      candidates.push({
        id: 'cand-' + candidates.length,
        value: val,
        source: rc.source,
        supportingEvidence: rc.supportingEvidence,
        formatCheck: ver.formatCheck,
        status: ver.status,
        confidence: ver.confidence,
        confidenceScore: ver.confidenceScore,
        confidenceReason: ver.confidenceReason,
        verifiedByUser: false,
        checklist: [
          { label: 'Matches expected flag format', checked: ver.formatCheck.matches },
          { label: 'Backed by reproducible decode/file evidence', checked: ver.status === 'Evidence supported' },
          { label: 'Submitted & accepted on competition platform', checked: false }
        ]
      });
    });

    candidates.sort(function (a, b) { return b.confidenceScore - a.confidenceScore; });

    var followUpQuestions = buildFollowUpQuestions(ctx, category, missingInfo, {
      needsKey: category === 'Cryptography' && !candidates.length
    });

    var understandingParts = [];
    if (ctx.competition || ctx.title) {
      understandingParts.push((ctx.competition ? '[' + ctx.competition + '] ' : '') + (ctx.title || 'Untitled Challenge'));
    }
    if (ctx.points || ctx.difficulty) {
      understandingParts.push([ctx.difficulty, ctx.points ? ctx.points + ' pts' : ''].filter(Boolean).join(' · '));
    }
    understandingParts.push('Classified as ' + category + (catResult.signals.length ? ' based on ' + catResult.signals.slice(0, 2).join('; ') : ' (general triage)') + '.');
    if (ctx.flagFormat) understandingParts.push('Expected flag format: ' + ctx.flagFormat + '.');
    if (candidates.length) {
      understandingParts.push('Identified ' + candidates.length + ' candidate flag(s); highest local status: ' + candidates[0].status + '.');
    } else {
      understandingParts.push('No verified flag candidate extracted yet — follow the investigation plan and attach artifacts/evidence as you uncover them.');
    }

    addLog('complete', 'Local copilot pass finished: ' + toolRuns.length + ' tool run(s), ' + evidence.length + ' evidence item(s), ' + candidates.length + ' candidate(s).');

    return {
      context: ctx,
      category: category,
      categoryScores: catResult.scores,
      categorySignals: catResult.signals,
      understanding: understandingParts.join(' '),
      missingInfo: missingInfo,
      followUpQuestions: followUpQuestions,
      strategy: strategy,
      toolRuns: toolRuns,
      evidence: evidence,
      extractedStrings: extractedStrings,
      candidates: candidates,
      logs: logs,
      engineNotice: 'Local Deterministic Copilot — runs offline on CTFCore, CTFMagic, CTFSolver, and CTFPlaybooks. No external AI API or auto-submission.'
    };
  }

  root.CTFLiveCopilot = {
    LIVE_CATEGORIES: LIVE_CATEGORIES,
    FLAG_STATUSES: FLAG_STATUSES,
    CATEGORY_TO_LEGACY: CATEGORY_TO_LEGACY,
    normalizeCategory: normalizeCategory,
    normalizeContext: normalizeContext,
    encodeContextHash: encodeContextHash,
    parseImportedContext: parseImportedContext,
    detectCategory: detectCategory,
    buildExpectedFormatMatcher: buildExpectedFormatMatcher,
    evaluateCandidateVerification: evaluateCandidateVerification,
    updateFlagStatus: updateFlagStatus,
    summarizeFileBytes: summarizeFileBytes,
    extractStringsFromBytes: extractStringsFromBytes,
    analyzeContext: analyzeContext
  };
})(typeof window !== 'undefined' ? window : globalThis);
