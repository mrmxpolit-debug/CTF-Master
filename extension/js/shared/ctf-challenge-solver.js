/* CTF Master — Challenge Solver (question-aware, category-routing)
   Extends CTFSolver with structured input, answer-type parsing, candidate extraction, evidence-based ranking.
   Zero dependencies. Exposes window.CTFChallengeSolver / globalThis.CTFChallengeSolver
*/
(function (root) {
  'use strict';

  var C = root.CTFCore;
  var M = root.CTFMagic;
  var S = root.CTFSolver;
  if (!C || !S) {
    console.error('CTFChallengeSolver: CTFCore or CTFSolver not loaded');
    return;
  }

  /* ---------- Extended Answer Types ---------- */
  var ANSWER_TYPES = Object.assign({}, S.ANSWER_TYPES, {
    USERNAME: 'USERNAME',
    PASSWORD: 'PASSWORD',
    URL: 'URL',
    EMAIL: 'EMAIL',
    DOMAIN: 'DOMAIN',
    IP: 'IP',
    PORT: 'PORT',
    HASH: 'HASH',
    FILENAME: 'FILENAME',
    NUMBER: 'NUMBER',
    TEXT: 'TEXT',
    FLAG: 'FLAG'
  });

  /* ---------- Question Parser ---------- */
  function parseQuestion(question, description, hints) {
    var text = (question + ' ' + description + ' ' + hints).toLowerCase();
    var answerType = 'Auto Detect';
    var confidence = 0.5;

    var keywords = {
      PORT: ['port', 'ports'],
      IP: ['ip address', 'ipv4', 'ipv6', ' ip ', 'ip?', 'ip.'],
      DOMAIN: ['domain', 'hostname', 'fqdn'],
      URL: ['url', 'uri', 'link'],
      USERNAME: ['username', 'user name', 'login', 'account'],
      PASSWORD: ['password', 'passwd', 'secret', 'key'],
      FILENAME: ['file', 'filename', 'path'],
      HASH: ['hash', 'md5', 'sha1', 'sha256', 'sha512'],
      FLAG: ['flag', 'ctf'],
      NUMBER: ['number', 'count', 'value', 'how many'],
      EMAIL: ['email', 'e-mail', 'mail address'],
      TEXT: ['message', 'text', 'string', 'content', 'decode', 'decrypt', 'read']
    };

    // Priority order for matching (more specific first)
    var priorityOrder = ['FILENAME', 'PORT', 'IP', 'DOMAIN', 'URL', 'USERNAME', 'PASSWORD', 'HASH', 'FLAG', 'NUMBER', 'EMAIL', 'TEXT'];

    var hasQuestion = /(?:what|which|find|get|capture|identify|crack|decode|decrypt|read|how many|how much|how)\b/i.test(text);

    // Special case: "how many" / "how much" strongly indicates NUMBER
    var forceNumber = /how (many|much)/i.test(text);

    if (hasQuestion) {
      var matched = false;
      for (var p = 0; p < priorityOrder.length && !matched; p++) {
        var type = priorityOrder[p];
        // Force NUMBER for "how many"/"how much" questions
        if (forceNumber && type !== 'NUMBER') continue;
        for (var i = 0; i < keywords[type].length; i++) {
          if (text.indexOf(keywords[type][i]) >= 0) {
            var weights = { PORT: 0.9, IP: 0.9, DOMAIN: 0.85, URL: 0.85, USERNAME: 0.9, PASSWORD: 0.9, FILENAME: 0.8, HASH: 0.85, FLAG: 1.0, NUMBER: 0.6, EMAIL: 0.7, TEXT: 0.7 };
            if (weights[type] > confidence) {
              answerType = type;
              confidence = weights[type];
            }
            matched = true;
            break;
          }
        }
      }
    }

    return { answerType: answerType, confidence: confidence };
  }

  /* ---------- Category Router ---------- */
  var CATEGORY_TRANSFORMS = {
    'Crypto': ['Base64', 'Base64 (token)', 'Base32', 'Hex', 'Binary', 'URL encoding', 'HTML entities', 'Caesar sweep', 'ROT13', 'ROT47', 'Atbash', 'Morse', 'XOR single-byte', 'JWT decode'],
    'Forensics': ['magic-bytes', 'strings', 'entropy', 'png-chunks', 'jpeg-segments', 'zip-entries', 'embedded-signatures'],
    'Steganography': ['zero-width', 'whitespace', 'lsb', 'metadata'],
    'Web': ['url-analysis', 'parameter-extraction', 'cookie-analysis', 'header-analysis', 'technology-detection'],
    'OSINT': ['entity-extraction', 'domain-extraction', 'username-extraction', 'email-extraction', 'coordinate-extraction'],
    'Reverse Engineering': ['string-extraction', 'constant-extraction', 'function-name-extraction', 'hex-analysis'],
    'Pwn': ['address-extraction', 'protection-analysis', 'string-extraction', 'port-extraction'],
    'Hash / Password': ['hash-identification', 'hash-cracking', 'wordlist-analysis']
  };

  function getTransformsForCategory(category) {
    if (category === 'Auto Detect' || !CATEGORY_TRANSFORMS[category]) {
      return S.TRANSFORMS.map(function(t) { return t.name; });
    }
    return CATEGORY_TRANSFORMS[category];
  }

  /* ---------- Candidate Extractors ---------- */
  function extractCandidates(text, category, requiredAnswerType) {
    var candidates = [];

    // FLAG
    var flags = C.flagScan(text);
    flags.forEach(function(f) {
      candidates.push({
        value: f,
        type: 'FLAG',
        confidence: 0.95,
        source: 'flag-scan',
        transformChain: [],
        evidence: 'Flag pattern match'
      });
    });

    // IPv4
    var ipv4Matches = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    ipv4Matches.forEach(function(ip) {
      var parts = ip.split('.').map(Number);
      if (parts.every(function(p) { return p >= 0 && p <= 255; })) {
        candidates.push({
          value: ip,
          type: 'IP',
          confidence: 0.8,
          source: 'regex',
          transformChain: [],
          evidence: 'IPv4 pattern in text'
        });
      }
    });

    // PORT (extract after IP to avoid matching IP octets, but filter out any that are part of IPs)
    var portMatches = text.match(/\b(\d{1,5})(?:\/tcp|\/udp)?\s*(?:open|filtered|closed)?\s*(\w+)?/gi) || [];
    var ipCandidates = candidates.filter(function(c) { return c.type === 'IP'; });
    var ipOctets = new Set();
    ipCandidates.forEach(function(ip) {
      ip.value.split('.').forEach(function(octet) { ipOctets.add(octet); });
    });
    portMatches.forEach(function(m) {
      var portMatch = m.match(/\b(\d{1,5})(?:\/tcp|\/udp)?\s*(?:open|filtered|closed)?\s*(\w+)?/i);
      if (portMatch) {
        var port = parseInt(portMatch[1], 10);
        var service = portMatch[2] || '';
        if (port > 0 && port <= 65535 && !ipOctets.has(String(port))) {
          candidates.push({
            value: String(port),
            type: 'PORT',
            confidence: 0.75,
            source: 'regex',
            transformChain: [],
            evidence: 'Port pattern in text: ' + m,
            service: service.toLowerCase()
          });
        }
      }
    });

    // DOMAIN
    var domainMatches = text.match(/\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [];
    domainMatches.forEach(function(d) {
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(d)) {
        candidates.push({
          value: d,
          type: 'DOMAIN',
          confidence: 0.6,
          source: 'regex',
          transformChain: [],
          evidence: 'Domain pattern in text'
        });
      }
    });

    // URL
    var urlMatches = text.match(/\bhttps?:\/\/[^\s<>"{}|\\^`[\]]+/gi) || [];
    urlMatches.forEach(function(u) {
      candidates.push({
        value: u,
        type: 'URL',
        confidence: 0.8,
        source: 'regex',
        transformChain: [],
        evidence: 'URL pattern in text'
      });
    });

    // USERNAME
    var userMatches = text.match(/\b(?:user|username|login|account)\s*[:=]\s*([a-zA-Z0-9_.-]{3,})\b/gi) || [];
    userMatches.forEach(function(m) {
      var val = m.split(/[:=]/).pop().trim();
      candidates.push({
        value: val,
        type: 'USERNAME',
        confidence: 0.7,
        source: 'regex',
        transformChain: [],
        evidence: 'Username pattern in text'
      });
    });

    // EMAIL
    var emailMatches = text.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [];
    emailMatches.forEach(function(e) {
      candidates.push({
        value: e,
        type: 'EMAIL',
        confidence: 0.9,
        source: 'regex',
        transformChain: [],
        evidence: 'Email pattern in text'
      });
    });

    // PASSWORD (simple pattern: password=, pass=, pwd=, or "password: value")
    var passwordMatches = text.match(/(?:password|passwd|pass|pwd)\s*[:=]\s*([^\s\n\r]{3,})/gi) || [];
    passwordMatches.forEach(function(m) {
      var val = m.split(/[:=]/).pop().trim();
      if (val.length >= 3) {
        candidates.push({
          value: val,
          type: 'PASSWORD',
          confidence: 0.7,
          source: 'regex',
          transformChain: [],
          evidence: 'Password pattern in text'
        });
      }
    });

    // HASH
    var hashMatches = text.match(/\b[0-9a-fA-F]{32,128}\b/g) || [];
    hashMatches.forEach(function(h) {
      candidates.push({
        value: h,
        type: 'HASH',
        confidence: 0.7,
        source: 'regex',
        transformChain: [],
        evidence: 'Hex hash pattern in text'
      });
    });

    // FILENAME
    var fileMatches = text.match(/[\w\-_.\/]+\.(?:txt|exe|dll|pdf|jpg|png|gif|zip|tar|gz|log|xml|json|html|js|php|py|sh|pcap|pcapng)\b/gi) || [];
    fileMatches.forEach(function(f) {
      candidates.push({
        value: f,
        type: 'FILENAME',
        confidence: 0.65,
        source: 'regex',
        transformChain: [],
        evidence: 'Filename pattern in text'
      });
    });

    // NUMBER
    var numMatches = text.match(/\b\d{1,10}\b/g) || [];
    numMatches.forEach(function(n) {
      if (n.length >= 1 && n.length <= 10) {
        candidates.push({
          value: n,
          type: 'NUMBER',
          confidence: 0.3,
          source: 'regex',
          transformChain: [],
          evidence: 'Number in text'
        });
      }
    });

    // Deduplicate
    var seen = new Set();
    var unique = [];
    candidates.forEach(function(c) {
      var key = c.type + ':' + c.value;
      if (!seen.has(key)) {
        seen.add(key);
        unique.push(c);
      }
    });

    return unique;
  }

  /* ---------- Artifact Type Detection ---------- */
  function detectArtifactType(text) {
    var t = String(text).trim();
    if (!t) return 'TEXT';
    // Flag detection inline
    var flags = C.flagScan(t);
    if (flags.length > 0) return 'FLAG';
    if (/^[0-9a-fA-F]{32,128}$/.test(t)) return 'HASH';
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(t)) return 'IP';
    if (/^\d{1,5}$/.test(t) && parseInt(t, 10) <= 65535 && parseInt(t, 10) > 0) return 'PORT';
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t) && !/^\d+\.\d+\.\d+\.\d+$/.test(t)) return 'DOMAIN';
    if (/[\/\\]/.test(t) || /\.(txt|exe|dll|pdf|jpg|png|gif|zip|tar|gz|log|xml|json|html|js|php|py|sh)$/i.test(t)) return 'FILENAME';
    if (/^\d+$/.test(t)) return 'NUMBER';
    if (/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(t)) return 'EMAIL';
    if (/^https?:\/\//.test(t)) return 'URL';
    return 'TEXT';
  }

  /* ---------- Recursive Solver with Category Filter ---------- */
  function solveWithCategory(input, category, customPatterns) {
    // Use the core solver directly with category-filtered transforms
    var allowedTransforms = getTransformsForCategory(category);
    var filteredTransforms = S.TRANSFORMS.filter(function(t) { return allowedTransforms.indexOf(t.name) >= 0; });

    var originalTransforms = S.TRANSFORMS;
    S.TRANSFORMS = filteredTransforms;
    var result = S.solve(input, { customPatterns: customPatterns });
    S.TRANSFORMS = originalTransforms;
    return result;
  }

  /* ---------- Main Challenge Solver ---------- */
  function solveChallenge(input) {
    var artifact = input.artifact || '';
    var question = input.question || '';
    var description = input.description || '';
    var hints = input.hints || '';
    var category = input.category || 'Auto Detect';
    var requiredAnswerType = input.requiredAnswerType || 'Auto Detect';
    var customPatterns = input.customPatterns || null;
    var target = input.target || '';
    var file = input.file || null;

    var parsed = parseQuestion(question, description, hints);
    var effectiveAnswerType = requiredAnswerType === 'Auto Detect' ? parsed.answerType : requiredAnswerType;
    // Normalize answer type for comparison
    var normalizedAnswerType = String(effectiveAnswerType).toUpperCase().replace(' ADDRESS', '').replace(' ', '_');

    // Check for count questions
    var forceNumber = /how (many|much)/i.test(question + ' ' + description + ' ' + hints);

    var searchText = artifact + '\n' + description + '\n' + hints + '\n' + target;
    var directCandidates = extractCandidates(searchText, category, effectiveAnswerType);

    // Also add artifact itself as candidate if it looks like a structured value
    if (artifact.trim()) {
      var artifactType = detectArtifactType(artifact);
      if (artifactType !== 'TEXT') {
        directCandidates.push({
          value: artifact,
          type: artifactType,
          confidence: 0.8,
          source: 'artifact',
          transformChain: [],
          evidence: 'Direct artifact input'
        });
      }
    }

    var solverResult = { candidates: [], chain: [], bestAnswer: null, bestFlag: null, bestConfidence: 0, bestConfidenceLabel: 'CANDIDATE' };
    if (artifact.trim()) {
      solverResult = solveWithCategory(artifact, category, customPatterns);
    }

    var allCandidates = directCandidates.concat(solverResult.candidates.map(function(c) {
      return {
        value: c.text,
        type: c.type,
        confidence: c.confidence,
        source: 'solver',
        transformChain: c.chain,
        evidence: 'Solver: ' + c.chain.join(' -> ')
      };
    }));

    var seen = new Set();
    var merged = [];
    allCandidates.forEach(function(c) {
      var key = c.type + ':' + c.value.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        merged.push(c);
      }
    });

    merged.forEach(function(c) {
      var baseConf = c.confidence;
      var boost = 0;

      if (effectiveAnswerType !== 'Auto Detect' && c.type === effectiveAnswerType) {
        boost += 0.4;
      }

      if (category === 'Crypto' && ['FLAG', 'TEXT', 'HASH'].indexOf(c.type) >= 0) boost += 0.1;
      if (category === 'Forensics' && ['FLAG', 'FILENAME', 'HASH', 'IP', 'DOMAIN'].indexOf(c.type) >= 0) boost += 0.1;
      if (category === 'Web' && ['URL', 'DOMAIN', 'IP', 'PORT', 'USERNAME'].indexOf(c.type) >= 0) boost += 0.1;
      if (category === 'OSINT' && ['DOMAIN', 'EMAIL', 'USERNAME', 'IP'].indexOf(c.type) >= 0) boost += 0.1;
      if (category === 'Pwn' && ['PORT', 'IP', 'ADDRESS'].indexOf(c.type) >= 0) boost += 0.1;

      var searchLower = (description + ' ' + hints).toLowerCase();
      if (c.value && searchLower.indexOf(c.value.toLowerCase()) >= 0) {
        boost += 0.15;
      }

      // Boost PORT candidates when service matches question context
      if (c.type === 'PORT' && c.service) {
        var qLower = (question + ' ' + description + ' ' + hints).toLowerCase();
        var service = c.service.toLowerCase();
        // Web server -> http/https
        if ((/web|http|https/.test(qLower)) && (/http|https/.test(service))) boost += 0.3;
        // SSH server -> ssh
        if ((/ssh/.test(qLower)) && (/ssh/.test(service))) boost += 0.3;
        // FTP server -> ftp
        if ((/ftp/.test(qLower)) && (/ftp/.test(service))) boost += 0.3;
        // DNS server -> dns
        if ((/dns/.test(qLower)) && (/dns/.test(service))) boost += 0.3;
        // SMTP/mail server -> smtp
        if ((/mail|smtp/.test(qLower)) && (/smtp/.test(service))) boost += 0.3;
        // Database -> mysql/postgres/mongo/redis
        if ((/database|db|sql/.test(qLower)) && (/mysql|postgres|postgresql|mongo|redis|sql/.test(service))) boost += 0.3;
      }

      if (c.type === 'FLAG') boost += 0.3;

      if (c.value.length < 2) boost -= 0.3;
      if (c.value.length > 500) boost -= 0.1;

      c.rawConfidence = baseConf + boost;
      c.confidence = Math.max(0.05, Math.min(1.0, c.rawConfidence));
      if (c.confidence >= 0.9) c.confidenceLabel = S.CONFIDENCE_LABELS.CONFIRMED;
      else if (c.confidence >= 0.75) c.confidenceLabel = S.CONFIDENCE_LABELS.HIGH;
      else if (c.confidence >= 0.5) c.confidenceLabel = S.CONFIDENCE_LABELS.LIKELY;
      else c.confidenceLabel = S.CONFIDENCE_LABELS.CANDIDATE;
    });

    // Special handling for count questions: "how many" / "count" with NUMBER answer type
    var isCountQuestion = forceNumber && String(effectiveAnswerType).toUpperCase() === 'NUMBER';
    if (isCountQuestion) {
      // Count relevant items in evidence based on question context
      var count = 0;
      var searchLower = (description + ' ' + hints).toLowerCase();

      // Count ports if question mentions ports
      if (/port/i.test(question + ' ' + description)) {
        var portMatches = (description + '\n' + hints + '\n' + artifact).match(/\b\d{1,5}(?:\/tcp|\/udp)?\s*(?:open|filtered|closed)?/gi) || [];
        count = portMatches.length;
      }
      // Count IPs if question mentions IP/address
      else if (/ip|address/i.test(question + ' ' + description)) {
        var ipMatches = (description + '\n' + hints + '\n' + artifact).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
        // Filter valid IPs
        count = ipMatches.filter(function(ip) {
          var parts = ip.split('.').map(Number);
          return parts.every(function(p) { return p >= 0 && p <= 255; });
        }).length;
      }
      // Count domains
      else if (/domain|host/i.test(question + ' ' + description)) {
        var domainMatches = (description + '\n' + hints + '\n' + artifact).match(/\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g) || [];
        count = domainMatches.filter(function(d) { return !/^\d+\.\d+\.\d+\.\d+$/.test(d); }).length;
      }
      // Count files
      else if (/file/i.test(question + ' ' + description)) {
        var fileMatches = (description + '\n' + hints + '\n' + artifact).match(/[\w\-_.\/]+\.(?:txt|exe|dll|pdf|jpg|png|gif|zip|tar|gz|log|xml|json|html|js|php|py|sh|pcap|pcapng)\b/gi) || [];
        count = fileMatches.length;
      }
      // Generic: count lines with relevant content
      else {
        var lines = (description + '\n' + hints + '\n' + artifact).split('\n').filter(function(l) { return l.trim().length > 0; });
        count = lines.length;
      }

      if (count > 0) {
        var countStr = String(count);
        // Add or update count candidate
        var existingCount = merged.find(function(c) { return c.type === 'NUMBER' && c.value === countStr; });
        if (existingCount) {
          existingCount.confidence = Math.max(existingCount.confidence, 0.95);
          existingCount.evidence = 'Count of relevant items in evidence: ' + count;
        } else {
          merged.push({
            value: countStr,
            type: 'NUMBER',
            confidence: 0.95,
            source: 'count',
            transformChain: [],
            evidence: 'Count of relevant items in evidence: ' + count
          });
        }
      }
    }

    merged.sort(function(a, b) { return b.rawConfidence - a.rawConfidence; });

    var best = merged[0] || null;
    var bestFlag = solverResult.bestFlag;
    var alternatives = merged.slice(1, 6).map(function(c) {
      return {
        value: c.value,
        type: c.type,
        confidence: c.confidence,
        confidenceLabel: c.confidenceLabel,
        evidence: c.evidence
      };
    });

    var evidence = '';
    if (best) {
      var parts = [];
      if (effectiveAnswerType !== 'Auto Detect') parts.push('Question requests ' + effectiveAnswerType);
      if (best.evidence) parts.push(best.evidence);
      if (best.transformChain && best.transformChain.length) parts.push('Transforms: ' + best.transformChain.join(' -> '));
      if (best.source === 'regex' && description.toLowerCase().indexOf(best.value.toLowerCase()) >= 0) parts.push('Value appears in challenge description');
      if (best.source === 'artifact') parts.push('Value provided as artifact');
      evidence = parts.join('. ');
    }

    var detectedArtifacts = [];
    if (solverResult.candidates.length) {
      var transforms = solverResult.candidates.filter(function(c) { return c.transform && c.transform !== 'input'; }).map(function(c) { return c.transform; });
      detectedArtifacts = Array.from(new Set(transforms));
    }

    // Determine if we have a reliable answer
    var hasReliableAnswer = best && best.confidence >= 0.5;
    if (effectiveAnswerType !== 'Auto Detect' && best) {
      var normEffective = String(normalizedAnswerType).toUpperCase().replace(' ADDRESS', '').replace(' ', '_');
      var normBest = String(best.type).toUpperCase().replace(' ADDRESS', '').replace(' ', '_');
      if (normBest !== normEffective) {
        hasReliableAnswer = false;
      }
    }
    // Check for garbage output (low English score)
    if (best && C.englishScore(best.value) < 0) {
      hasReliableAnswer = false;
    }
    // Stricter check for auto-detect mode: if best candidate is not a flag and confidence is low, reject
    if (effectiveAnswerType === 'Auto Detect' && best && best.type !== 'FLAG' && best.confidence < 0.7) {
      hasReliableAnswer = false;
    }
    // If the best candidate is the original artifact (no transform applied) and confidence is low, reject
    if (best && best.source === 'artifact' && best.confidence < 0.7) {
      hasReliableAnswer = false;
    }
    // If the best candidate comes from solver but chain only has cipher transforms and confidence is low, reject
    if (best && best.source === 'solver' && best.confidence < 0.7) {
      var cipherTransforms = ['ROT13', 'Atbash', 'Caesar sweep', 'ROT47'];
      var hasOnlyCiphers = best.transformChain.every(function(t) { return cipherTransforms.indexOf(t) >= 0; });
      if (hasOnlyCiphers) {
        hasReliableAnswer = false;
      }
    }

    return {
      category: category,
      question: question,
      requiredAnswerType: effectiveAnswerType,
      detectedArtifacts: detectedArtifacts,
      chain: solverResult.chain || [],
      bestAnswer: hasReliableAnswer ? best.value : null,
      bestFlag: hasReliableAnswer ? bestFlag : null,
      answerType: hasReliableAnswer ? best.type : null,
      confidence: hasReliableAnswer ? best.confidence : 0,
      confidenceLabel: hasReliableAnswer ? best.confidenceLabel : 'NO RELIABLE ANSWER FOUND',
      evidence: hasReliableAnswer ? (evidence || 'Insufficient evidence for reliable answer') : 'No reliable answer found for the given inputs',
      alternatives: alternatives,
      noReliableAnswer: !hasReliableAnswer
    };
  }

  /* ---------- Public API ---------- */
  root.CTFChallengeSolver = {
    solveChallenge: solveChallenge,
    parseQuestion: parseQuestion,
    extractCandidates: extractCandidates,
    ANSWER_TYPES: ANSWER_TYPES,
    CATEGORY_TRANSFORMS: CATEGORY_TRANSFORMS
  };

})(typeof window !== 'undefined' ? window : globalThis);