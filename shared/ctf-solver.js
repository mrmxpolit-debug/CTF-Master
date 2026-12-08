/* CTF Master — Auto Solver (recursive encoding chain solver)
   Zero dependencies. Exposes window.CTFSolver / globalThis.CTFSolver
*/
(function (root) {
  'use strict';

  var C = root.CTFCore;
  if (!C) {
    console.error('CTFSolver: CTFCore not loaded');
    return;
  }

  /* ---------- Constants & Limits ---------- */
  var MAX_DEPTH = 5;
  var MAX_CANDIDATES = 100;
  var MAX_INPUT_SIZE = 50000;
  var MAX_TIME_MS = 5000;

  /* ---------- Answer Types ---------- */
  var ANSWER_TYPES = {
    FLAG: 'FLAG',
    TEXT: 'TEXT',
    NUMBER: 'NUMBER',
    PORT: 'PORT',
    IP: 'IP',
    DOMAIN: 'DOMAIN',
    HASH: 'HASH',
    FILENAME: 'FILENAME'
  };

  /* ---------- Confidence Labels ---------- */
  var CONFIDENCE_LABELS = {
    CONFIRMED: 'CONFIRMED',
    HIGH: 'HIGH CONFIDENCE',
    LIKELY: 'LIKELY',
    CANDIDATE: 'CANDIDATE'
  };

  /* ---------- Transform Definitions ---------- */
  var TRANSFORMS = [
    {
      name: 'Base64',
      detect: function (s) { return C.isProbablyB64(s); },
      apply: function (s) { return C.b64Decode(s); },
      confidence: 0.9,
      producesText: true,
      priority: 10
    },
    {
      name: 'Base64 (token)',
      detect: function (s) {
        var tokens = s.split(/[\s"'<>(){}\[\],;:]+/);
        return tokens.some(function (tok) { return tok.length >= 12 && C.isProbablyB64(tok); });
      },
      apply: function (s) {
        var tokens = s.split(/[\s"'<>(){}\[\],;:]+/);
        for (var i = 0; i < tokens.length; i++) {
          if (tokens[i].length >= 12 && C.isProbablyB64(tokens[i])) {
            return C.b64Decode(tokens[i]);
          }
        }
        return null;
      },
      confidence: 0.65,
      producesText: true,
      priority: 10
    },
    {
      name: 'Base32',
      detect: function (s) { return /^[A-Z2-7=\s]+$/.test(s) && s.replace(/[=\s]/g, '').length >= 8; },
      apply: function (s) { return C.b32Decode(s); },
      confidence: 0.75,
      producesText: true,
      priority: 10
    },
    {
      name: 'Hex',
      detect: function (s) { return /^[0-9a-fA-F\s]+$/.test(s) && s.replace(/\s+/g, '').length >= 4 && s.replace(/\s+/g, '').length % 2 === 0; },
      apply: function (s) { return C.bytesToUtf8(C.fromHex(s.replace(/\s+/g, ''))); },
      confidence: 0.9,
      producesText: true,
      priority: 10
    },
    {
      name: 'Binary',
      detect: function (s) { return /^[01\s]+$/.test(s) && s.replace(/\s+/g, '').length >= 8 && s.replace(/\s+/g, '').length % 8 === 0; },
      apply: function (s) {
        var bits = s.replace(/\s+/g, '');
        var bytes = new Uint8Array(bits.length / 8);
        for (var i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.substr(i * 8, 8), 2);
        return C.bytesToUtf8(bytes);
      },
      confidence: 0.9,
      producesText: true,
      priority: 10
    },
    {
      name: 'URL encoding',
      detect: function (s) { return /%[0-9a-fA-F]{2}/.test(s); },
      apply: function (s) { return C.urlDecode(s); },
      confidence: 0.85,
      producesText: true,
      priority: 10
    },
    {
      name: 'HTML entities',
      detect: function (s) { return /&#(?:x?[0-9a-fA-F]+|[0-9]+);|&[a-z]+;/i.test(s); },
      apply: function (s) { return C.htmlDecode(s); },
      confidence: 0.85,
      producesText: true,
      priority: 10
    },
    {
      name: 'Caesar sweep',
      detect: function (s) { return /^[a-zA-Z\s\{\}\[\]]+$/.test(s) && s.length > 3; },
      apply: function (s) {
        var results = C.caesarAll(s);
        var out = [];
        for (var i = 0; i < Math.min(results.length, 5); i++) {
          if (results[i].score > C.englishScore(s) + 6) {
            out.push({ text: results[i].text, shift: results[i].shift, score: results[i].score });
          }
        }
        return out.length ? out : null;
      },
      confidence: 0.75,
      producesText: true,
      multiResult: true,
      priority: 8
    },
    {
      name: 'ROT13',
      detect: function (s) { return /^[a-zA-Z\s\{\}\[\]]+$/.test(s) && s.length > 3; },
      apply: function (s) { return C.rotN(s, 13); },
      confidence: 0.65,
      producesText: true,
      priority: 8
    },
    {
      name: 'Atbash',
      detect: function (s) { return /^[a-zA-Z\s\{\}\[\]]+$/.test(s) && s.length > 3; },
      apply: function (s) { return C.atbash(s); },
      confidence: 0.6,
      producesText: true,
      priority: 7,
      // Boost confidence for single-word inputs (common Atbash use case)
      confidenceBoost: function (s) { return s.indexOf(' ') === -1 ? 0.1 : 0; }
    },
    {
      name: 'ROT47',
      detect: function (s) {
        // Only apply ROT47 to strings that look like ROT47 ciphertext:
        // mixed case, punctuation, not purely alphanumeric
        return /^[!-~]+$/.test(s) && s.length > 3
          && /[a-z]/.test(s) && /[A-Z]/.test(s)  // mixed case
          && /[!-/:-@\[-`\{-~]/.test(s)  // has punctuation
          && !/^[a-zA-Z0-9\s\{\}\[\]]+$/.test(s); // not just alphanumeric
      },
      apply: function (s) { return C.rot47(s); },
      confidence: 0.2,
      producesText: true,
      priority: 3
    },
    {
      name: 'Morse',
      detect: function (s) { return /^[.\-\s\/]+$/.test(s) && s.length > 3; },
      apply: function (s) { return C.morseDecode(s); },
      confidence: 0.7,
      producesText: true,
      priority: 8
    },
    {
      name: 'XOR single-byte',
      detect: function (s) { return s.length > 0 && s.length < 2000 && /[^a-zA-Z0-9\s]/.test(s) && !/^[a-zA-Z\s\{\}\[\]]+$/.test(s); },
      apply: function (s) {
        var data = C.strToLatin1(s);
        var tops = C.xorBruteSingle(data, 8);
        return tops.map(function (r) { return { text: r.text, key: r.key, hex: r.hex, score: r.score }; });
      },
      confidence: 0.3,
      producesText: true,
      multiResult: true,
      priority: 3
    },
    {
      name: 'JWT decode',
      detect: function (s) { return s.split('.').length === 3 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s); },
      apply: function (s) {
        try {
          var jd = C.jwtDecode(s);
          return { header: jd.header, payload: jd.payload, notes: jd.notes };
        } catch (e) {
          return null;
        }
      },
      confidence: 0.95,
      producesText: false,
      isJWT: true,
      priority: 10
    }
  ];

  /* ---------- Flag Detection ---------- */
  function extractFlags(text, customPatterns) {
    return C.flagScan(text, customPatterns);
  }

  function looksLikeFlag(text) {
    var flags = extractFlags(text);
    return flags.length > 0;
  }

  function getBestFlag(text, customPatterns) {
    var flags = extractFlags(text, customPatterns);
    if (flags.length === 0) return null;
    // Prefer common CTF flag formats - require complete flag match
    var prefOrder = ['picoCTF', 'flag', 'CTF', 'HTB', 'THM'];
    for (var i = 0; i < prefOrder.length; i++) {
      for (var j = 0; j < flags.length; j++) {
        if (flags[j].indexOf(prefOrder[i] + '{') === 0) return flags[j];
      }
    }
    // Only return flags that start with known prefixes
    for (var j = 0; j < flags.length; j++) {
      if (/^(picoCTF|flag|CTF|HTB|THM)\{/.test(flags[j])) return flags[j];
    }
    return null;
  }

  /* ---------- Answer Type Detection ---------- */
  function detectAnswerType(text) {
    var t = String(text).trim();
    if (!t) return ANSWER_TYPES.TEXT;

    // FLAG
    if (looksLikeFlag(t)) return ANSWER_TYPES.FLAG;

    // HASH (hex, 32+ chars)
    if (/^[0-9a-fA-F]{32,128}$/.test(t)) return ANSWER_TYPES.HASH;

    // IP address
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(t)) return ANSWER_TYPES.IP;

    // PORT (1-65535)
    if (/^\d{1,5}$/.test(t) && parseInt(t, 10) <= 65535 && parseInt(t, 10) > 0) return ANSWER_TYPES.PORT;

    // DOMAIN
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t) && !/^\d+\.\d+\.\d+\.\d+$/.test(t)) return ANSWER_TYPES.DOMAIN;

    // FILENAME (contains path separators or common extensions)
    if (/[\/\\]/.test(t) || /\.(txt|exe|dll|pdf|jpg|png|gif|zip|tar|gz|log|xml|json|html|js|php|py|sh)$/i.test(t)) return ANSWER_TYPES.FILENAME;

    // NUMBER (pure digits)
    if (/^\d+$/.test(t)) return ANSWER_TYPES.NUMBER;

    return ANSWER_TYPES.TEXT;
  }

  /* ---------- Confidence Scoring ---------- */
  function scoreCandidate(candidate, originalInput, depth) {
    var score = candidate.confidence || 0.5;
    var text = candidate.text || '';
    var type = detectAnswerType(text);

    // MASSIVE boost for flags - this is the primary goal
    if (type === ANSWER_TYPES.FLAG) score += 0.8;

    // English readability scoring
    var engScore = C.englishScore(text);
    var origEngScore = C.englishScore(originalInput);

    // Heavy penalty for garbage output (low English score)
    if (engScore < 0) score -= 0.7;
    else if (engScore < 5) score -= 0.5;
    else if (engScore < 15) score -= 0.2;

    // Boost for readable English text (improvement over original)
    if (type === ANSWER_TYPES.TEXT && engScore > origEngScore + 10) {
      score += 0.3;
    }

    // Boost for JWT with interesting payload
    if (candidate.isJWT && candidate.payload) {
      var payload = candidate.payload;
      if (payload.flag || payload.ctf || payload.admin === true || payload.secret) score += 0.3;
    }

    // Penalty for depth
    score -= depth * 0.05;

    // Penalty for very long output
    if (text.length > 500) score -= 0.1;

    // Clamp
    return Math.max(0.05, Math.min(1.0, score));
  }

  function confidenceLabel(score) {
    if (score >= 0.9) return CONFIDENCE_LABELS.CONFIRMED;
    if (score >= 0.75) return CONFIDENCE_LABELS.HIGH;
    if (score >= 0.5) return CONFIDENCE_LABELS.LIKELY;
    return CONFIDENCE_LABELS.CANDIDATE;
  }

  /* ---------- Duplicate State Detection ---------- */
  function normalizeState(text) {
    return String(text).trim().toLowerCase();
  }

  /* ---------- Recursive Solver ---------- */
  function solve(input, opts) {
    opts = opts || {};
    var customPatterns = opts.customPatterns || null;
    var startTime = Date.now();

    var seen = new Set();
    var candidates = [];
    var bestFlag = null;
    var bestAnswer = null;
    var bestScore = 0;

    // Sort transforms by priority (highest first) for consistent ordering
    var sortedTransforms = TRANSFORMS.slice().sort(function (a, b) { return (b.priority || 0) - (a.priority || 0); });

    function addCandidate(text, chain, depth, transformName, extra) {
      var norm = normalizeState(text);
      if (seen.has(norm)) return;
      seen.add(norm);

      var type = detectAnswerType(text);
      var flag = getBestFlag(text, customPatterns);
      var conf = scoreCandidate({ text: text, confidence: extra && extra.confidence, isJWT: extra && extra.isJWT, payload: extra && extra.payload }, input, depth);
      var label = confidenceLabel(conf);

      var cand = {
        text: text,
        chain: chain.slice(),
        depth: depth,
        type: type,
        flag: flag,
        confidence: conf,
        confidenceLabel: label,
        transform: transformName
      };

      candidates.push(cand);

      // Track best flag - MASSIVE boost for flags
      if (flag && conf > bestScore) {
        bestScore = conf;
        bestFlag = flag;
        bestAnswer = text;
      }

      // Track best non-flag answer
      if (!flag && conf > bestScore) {
        bestScore = conf;
        bestAnswer = text;
      }
    }

    // Breadth-first recursion: at each depth, apply all transforms, then recurse
    function recurse(text, chain, depth) {
      if (depth >= MAX_DEPTH) return;
      if (candidates.length >= MAX_CANDIDATES) return;
      if (Date.now() - startTime > MAX_TIME_MS) return;
      if (text.length > MAX_INPUT_SIZE) return;

      // Stop if we already found a high-confidence flag
      if (bestFlag && bestScore >= 0.9) return;

      // Add current text as candidate (but don't block transforms with seen check)
      var extra = depth === 0 ? { confidence: 0.1 } : undefined;
      addCandidate(text, chain, depth, depth === 0 ? 'input' : chain[chain.length - 1] || 'input', extra);

      // Try transforms in priority order, limit per level to prevent explosion
      var applied = 0;
      var maxPerLevel = depth === 0 ? 8 : 5;
      var resultsToRecurse = [];

      for (var i = 0; i < sortedTransforms.length && applied < maxPerLevel; i++) {
        var tf = sortedTransforms[i];
        if (!tf.detect(text)) continue;

        var result;
        try {
          result = tf.apply(text);
        } catch (e) {
          continue;
        }
        if (!result) continue;

        applied++;
        var newChain = chain.concat(tf.name);

        if (tf.multiResult && Array.isArray(result)) {
          // Multiple results (Caesar, XOR brute)
          for (var j = 0; j < Math.min(result.length, 3); j++) {
            var r = result[j];
            if (!r.text) continue;
            // For Caesar: score is English score (higher=better), normalize to 0-1
            // For XOR: score is English score (higher=better), normalize to 0-1
            var scoreFactor = 1;
            if (r.score !== undefined) {
              // English scores typically range from -100 to +100, normalize
              scoreFactor = Math.min(1, Math.max(0, (r.score + 50) / 100));
            }
            addCandidate(r.text, newChain, depth + 1, tf.name + (r.shift ? ' (shift ' + r.shift + ')' : r.key ? ' (key 0x' + r.hex + ')' : ''), { confidence: tf.confidence * scoreFactor });
            resultsToRecurse.push({ text: r.text, chain: newChain, depth: depth + 1 });
          }
        } else if (tf.isJWT && result) {
          // JWT decode - treat specially
          addCandidate(JSON.stringify(result.payload, null, 2), newChain, depth + 1, tf.name, { confidence: tf.confidence, isJWT: true, payload: result.payload });
          // Also recurse on payload fields
          if (result.payload) {
            for (var key in result.payload) {
              var val = result.payload[key];
              if (typeof val === 'string' && val.length > 0) {
                resultsToRecurse.push({ text: val, chain: newChain + ' → ' + key, depth: depth + 1 });
              }
            }
          }
        } else if (typeof result === 'string') {
          var conf = tf.confidence + (tf.confidenceBoost ? tf.confidenceBoost(text) : 0);
          addCandidate(result, newChain, depth + 1, tf.name, { confidence: conf });
          // Don't recurse further if this result contains a high-confidence flag
          var flag = getBestFlag(result, customPatterns);
          if (!flag || bestScore < 0.9) {
            resultsToRecurse.push({ text: result, chain: newChain, depth: depth + 1 });
          }
        }
      }

      // Now recurse on all results (breadth-first at this level)
      for (var k = 0; k < resultsToRecurse.length; k++) {
        var r = resultsToRecurse[k];
        recurse(r.text, r.chain, r.depth);
      }
    }

    // Start recursion (handles initial candidate internally)
    recurse(input, [], 0);

    // Sort by confidence desc
    candidates.sort(function (a, b) { return b.confidence - a.confidence; });

    // Limit candidates
    candidates = candidates.slice(0, 20);

    return {
      input: input,
      candidates: candidates,
      bestFlag: bestFlag,
      bestAnswer: bestAnswer,
      bestConfidence: bestScore,
      bestConfidenceLabel: confidenceLabel(bestScore),
      chain: bestAnswer ? candidates.find(function (c) { return c.text === bestAnswer; }) ? candidates.find(function (c) { return c.text === bestAnswer; }).chain : [] : [],
      elapsedMs: Date.now() - startTime
    };
  }

  /* ---------- Public API ---------- */
  root.CTFSolver = {
    solve: solve,
    solveArtifact: function(input, options) {
      return solve(input, options);
    },
    ANSWER_TYPES: ANSWER_TYPES,
    CONFIDENCE_LABELS: CONFIDENCE_LABELS,
    MAX_DEPTH: MAX_DEPTH,
    MAX_CANDIDATES: MAX_CANDIDATES,
    MAX_INPUT_SIZE: MAX_INPUT_SIZE,
    MAX_TIME_MS: MAX_TIME_MS,
    TRANSFORMS: TRANSFORMS
  };

})(typeof window !== 'undefined' ? window : globalThis);