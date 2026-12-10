/* CTF Master — Extension Live Page Reader & Platform Detector
   User-consented automatic and manual active-tab extraction of visible
   challenge context ONLY. Never reads cookies, tokens, passwords, or storage.
   Never submits forms, clicks challenge buttons, or transmits data externally.
*/
(function (root) {
  'use strict';

  var BLOCKED_PREFIXES = [
    'chrome://',
    'chrome-extension://',
    'edge://',
    'about:',
    'devtools://',
    'view-source:',
    'moz-extension://',
    'safari-extension://'
  ];

  var BLOCKED_HOSTS = [
    'chrome.google.com',
    'chromewebstore.google.com',
    'microsoftedge.microsoft.com',
    'addons.mozilla.org'
  ];

  var SUPPORTED_PLATFORM_PATTERNS = [
    { name: 'C3iHub IIT Kanpur', hostRe: /c3ihub|iitk/i },
    { name: 'PicoCTF', hostRe: /picoctf\.org$/i },
    { name: 'HackTheBox', hostRe: /(?:app|ctf)\.hackthebox\.com$/i },
    { name: 'TryHackMe', hostRe: /tryhackme\.com$/i },
    { name: 'CTFd', hostRe: /ctfd\.io$/i },
    { name: 'CyberTalents', hostRe: /cybertalents\.com$/i },
    { name: 'Root-Me', hostRe: /root-me\.org$/i },
    { name: 'CTFtime', hostRe: /ctftime\.org$/i },
    { name: 'OverTheWire', hostRe: /overthewire\.org$/i },
    { name: 'rCTF / CTF Portal', hostRe: /(?:^|\.)(?:ctf|chall|challenges|hacking|cyber)\./i }
  ];

  function toOriginPattern(rawUrl) {
    try {
      var u = new URL(String(rawUrl || '').trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      return u.origin + '/*';
    } catch (e) {
      return null;
    }
  }

  function isDashboardUrl(rawUrl, configuredDashboardUrl) {
    try {
      var u = new URL(String(rawUrl || ''));
      if (u.pathname.indexOf('/dashboard/') >= 0) return true;
      if (configuredDashboardUrl) {
        var d = new URL(configuredDashboardUrl);
        if (u.origin === d.origin && (u.pathname === '/' || u.pathname.indexOf('/dashboard') === 0)) {
          return true;
        }
      }
    } catch (e) {}
    return false;
  }

  function checkReadableUrl(rawUrl, opts) {
    opts = opts || {};
    var urlStr = String(rawUrl || '').trim();
    if (!urlStr) {
      return {
        readable: false,
        reason: 'No active page URL available. Use Manual Fallback instead.'
      };
    }
    var lower = urlStr.toLowerCase();
    for (var i = 0; i < BLOCKED_PREFIXES.length; i++) {
      if (lower.indexOf(BLOCKED_PREFIXES[i]) === 0) {
        return {
          readable: false,
          reason: 'Restricted browser page (' + BLOCKED_PREFIXES[i] + '). Browser security prevents reading internal pages — paste challenge text manually instead.'
        };
      }
    }
    try {
      var parsed = new URL(urlStr);
      if (parsed.protocol === 'file:') {
        return {
          readable: false,
          reason: 'Local file:// page detected. Use Manual Fallback or serve over local HTTP.'
        };
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
          readable: false,
          reason: 'Unsupported URL scheme (' + parsed.protocol + '). Only http(s) pages can be read.'
        };
      }
      var host = (parsed.hostname || '').toLowerCase();
      if (BLOCKED_HOSTS.indexOf(host) >= 0) {
        return {
          readable: false,
          reason: 'Browser extension store pages are protected against content reading. Paste challenge text manually instead.'
        };
      }
      if (opts.excludeDashboard && isDashboardUrl(urlStr, opts.dashboardUrl)) {
        return {
          readable: false,
          isDashboard: true,
          reason: 'CTF Master Dashboard page — skipping self-import.'
        };
      }
      return {
        readable: true,
        url: parsed.origin + parsed.pathname,
        origin: parsed.origin,
        originPattern: parsed.origin + '/*',
        host: parsed.host
      };
    } catch (e) {
      return {
        readable: false,
        reason: 'Invalid active tab URL. Use Manual Fallback instead.'
      };
    }
  }

  function detectSupportedPlatform(rawUrl, snapshot, approvedOrigins) {
    var urlStr = String(rawUrl || '').trim();
    var check = checkReadableUrl(urlStr);
    if (!check.readable) return { supported: false, platform: '', reason: check.reason };

    var host = (check.host || '').toLowerCase();
    for (var i = 0; i < SUPPORTED_PLATFORM_PATTERNS.length; i++) {
      if (SUPPORTED_PLATFORM_PATTERNS[i].hostRe.test(host)) {
        return { supported: true, platform: SUPPORTED_PLATFORM_PATTERNS[i].name, reason: 'Matched supported CTF platform host' };
      }
    }

    var snap = snapshot || {};
    var domHints = snap.platformHints || {};
    if (domHints.ctfd) return { supported: true, platform: 'CTFd', reason: 'Detected CTFd challenge DOM markers' };
    if (domHints.rctf) return { supported: true, platform: 'rCTF', reason: 'Detected rCTF challenge DOM markers' };
    if (domHints.c3ihub) return { supported: true, platform: 'C3iHub', reason: 'Detected C3iHub competition markers' };

    var approved = Array.isArray(approvedOrigins) ? approvedOrigins : [];
    if (approved.indexOf(check.originPattern) >= 0 || approved.indexOf(check.origin) >= 0) {
      return { supported: true, platform: check.host, reason: 'User-approved CTF site' };
    }

    // Check challenge-like URL path + challenge content cues when user granted optional permission
    if (/\/challenges?(?:\/|#|$|\?)/i.test(urlStr) && snap.visibleText && snap.visibleText.length >= 40) {
      return { supported: true, platform: check.host, reason: 'Challenge route & visible challenge content detected' };
    }

    return {
      supported: false,
      platform: '',
      reason: 'Site is not in approved CTF origins yet. Approve this site or use manual "Read This Page".'
    };
  }

  function sanitizeSafePageUrl(rawUrl) {
    try {
      var u = new URL(String(rawUrl || ''));
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
      // Strip sensitive auth/token query parameters while keeping safe challenge id params
      var safeParams = [];
      u.searchParams.forEach(function (val, key) {
        if (/^(?:token|auth|session|jwt|key|secret|password|pass|code|ticket)$/i.test(key)) return;
        if (safeParams.length < 5) safeParams.push(key + '=' + val.slice(0, 80));
      });
      var qs = safeParams.length ? ('?' + safeParams.join('&')) : '';
      var hash = (u.hash && u.hash.length <= 80 && !/token|auth|ctx=/i.test(u.hash)) ? u.hash : '';
      return u.origin + u.pathname + qs + hash;
    } catch (e) {
      return '';
    }
  }

  /* Executed inside the active tab via chrome.scripting.executeScript.
     Self-contained (zero outer closure references). Extracts ONLY visible
     non-sensitive challenge DOM content. Waits briefly for dynamic SPA/modal content. */
  function extractPageChallengeScript() {
    function collectSnapshotNow() {
      var MAX_TEXT = 14000;
      var headings = [];
      var hNodes = document.querySelectorAll
        ? document.querySelectorAll('h1, h2, h3, .challenge-name, .challenge-title, [class*="challenge" i] [class*="title" i], [role="dialog"] h1, [role="dialog"] h2, [role="dialog"] h3')
        : [];
      for (var i = 0; i < hNodes.length && headings.length < 15; i++) {
        var ht = (hNodes[i].innerText || hNodes[i].textContent || '').replace(/\s+/g, ' ').trim();
        if (ht && ht.length >= 2 && ht.length <= 180 && headings.indexOf(ht) < 0) {
          headings.push(ht);
        }
      }

      var codeBlocks = [];
      var cNodes = document.querySelectorAll ? document.querySelectorAll('pre, code') : [];
      for (var c = 0; c < cNodes.length && codeBlocks.length < 12; c++) {
        var ct = (cNodes[c].innerText || cNodes[c].textContent || '').trim();
        if (ct && ct.length >= 4 && ct.length <= 3000 && codeBlocks.indexOf(ct) < 0) {
          codeBlocks.push(ct);
        }
      }

      var links = [];
      var seenHref = {};
      var aNodes = document.querySelectorAll ? document.querySelectorAll('a[href]') : [];
      var fileExtRe = /\.(zip|tar|gz|tgz|bz2|xz|7z|rar|png|jpe?g|gif|bmp|webp|wav|mp3|ogg|pcap|pcapng|cap|txt|log|csv|json|xml|py|c|cpp|h|rs|go|js|elf|bin|exe|dll|so|apk|pdf|pem|pub|enc|raw|mem|dd)(?:$|\?)/i;
      for (var j = 0; j < aNodes.length && links.length < 15; j++) {
        var a = aNodes[j];
        var href = a.href || '';
        if (!/^https?:\/\//i.test(href)) continue;
        if (seenHref[href]) continue;
        var label = (a.innerText || a.textContent || a.getAttribute('download') || '').replace(/\s+/g, ' ').trim();
        var pathOnly = href.split('#')[0].split('?')[0];
        var hasDlAttr = a.hasAttribute && a.hasAttribute('download');
        var looksLikeFile = hasDlAttr || fileExtRe.test(pathOnly) || /\/(files|uploads|download|attachments)\//i.test(pathOnly);
        if (!looksLikeFile) continue;
        seenHref[href] = true;
        var fname = (a.getAttribute && a.getAttribute('download')) ? a.getAttribute('download') : (pathOnly.split('/').pop() || label || 'attachment');
        links.push({ name: String(fname).slice(0, 180), url: pathOnly.slice(0, 500) });
      }

      // Extract visible hints separately if present in hint containers
      var domHints = [];
      var hintNodes = document.querySelectorAll
        ? document.querySelectorAll('[class*="hint" i], details, .challenge-hints li')
        : [];
      for (var h = 0; h < hintNodes.length && domHints.length < 10; h++) {
        var hText = (hintNodes[h].innerText || hintNodes[h].textContent || '').replace(/\s+/g, ' ').trim();
        if (hText && hText.length >= 4 && hText.length <= 600 && !/^view\s+hint$/i.test(hText) && domHints.indexOf(hText) < 0) {
          domHints.push(hText);
        }
      }

      // Prefer active challenge modal/dialog/container first
      var selectors = [
        '.challenge-window .modal-body',
        '.challenge-window',
        '[role="dialog"]',
        '.modal.show .modal-body',
        '.modal-body',
        '[class*="challenge-detail" i]',
        '[class*="challenge" i]',
        'main',
        'article'
      ];
      var rawText = '';
      for (var s = 0; s < selectors.length; s++) {
        var candidates = document.querySelectorAll ? document.querySelectorAll(selectors[s]) : [];
        for (var k = 0; k < candidates.length; k++) {
          var el = candidates[k];
          var txt = (el.innerText || el.textContent || '').trim();
          if (txt && txt.length >= 30 && txt.length <= MAX_TEXT) {
            if (!rawText || (selectors[s].indexOf('challenge') >= 0 && rawText.length < 200)) {
              rawText = txt;
              break;
            }
            if (txt.length > rawText.length) rawText = txt;
          }
        }
        if (rawText && rawText.length >= 60 && selectors[s].indexOf('challenge') >= 0) break;
      }
      if (!rawText && document.body) {
        rawText = (document.body.innerText || document.body.textContent || '').trim();
      }
      rawText = rawText.replace(/\n{3,}/g, '\n\n').slice(0, MAX_TEXT);

      var htmlProbe = (document.documentElement && document.documentElement.className ? document.documentElement.className : '') +
        ' ' + (document.title || '');
      var platformHints = {
        ctfd: Boolean(document.querySelector && (document.querySelector('.challenge-window, #challenge-window, .ctfd-container, meta[name="generator"][content*="CTFd" i]') || /CTFd/i.test(htmlProbe))),
        rctf: Boolean(document.querySelector && document.querySelector('[class*="rctf" i]')),
        c3ihub: /c3ihub|iit\s*kanpur/i.test((document.title || '') + ' ' + rawText.slice(0, 500))
      };

      // Safe URL without raw query tokens
      var safePath = (typeof location !== 'undefined' && location.protocol && location.host)
        ? (location.protocol + '//' + location.host + (location.pathname || '/'))
        : '';

      return {
        pageTitle: String(document.title || '').slice(0, 200),
        sourceUrl: safePath,
        sourceHost: typeof location !== 'undefined' ? String(location.host || '').slice(0, 200) : '',
        headings: headings,
        codeBlocks: codeBlocks,
        domHints: domHints,
        visibleText: rawText,
        links: links,
        platformHints: platformHints,
        extractedAt: new Date().toISOString()
      };
    }

    var immediate = collectSnapshotNow();
    // If dynamic SPA content already present or MutationObserver unavailable (e.g. unit test), return cleanly
    if ((immediate.visibleText && immediate.visibleText.length >= 60) || typeof MutationObserver === 'undefined' || !document.body) {
      return immediate;
    }

    // Bounded wait (max 1500ms) for SPA challenge modal/card to render
    return new Promise(function (resolve) {
      var settled = false;
      var debounceId = null;
      var maxTimer = null;
      var observer = null;

      function finish() {
        if (settled) return;
        settled = true;
        if (debounceId) clearTimeout(debounceId);
        if (maxTimer) clearTimeout(maxTimer);
        if (observer) { try { observer.disconnect(); } catch (e) {} }
        resolve(collectSnapshotNow());
      }

      observer = new MutationObserver(function () {
        var cur = collectSnapshotNow();
        if (cur.visibleText && cur.visibleText.length >= 60) {
          if (debounceId) clearTimeout(debounceId);
          debounceId = setTimeout(finish, 220);
        }
      });
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
      maxTimer = setTimeout(finish, 1500);
    });
  }

  function inferCategoryCue(text) {
    var t = String(text || '').toLowerCase();
    if (/\b(stego|steganography|lsb|zsteg|steghide|spectrogram)\b/.test(t)) return 'Steganography';
    if (/\b(pcap|pcapng|wireshark|tshark|packet\s*capture|network\s*analysis)\b/.test(t)) return 'Network Analysis';
    if (/\b(forensic|dfir|volatility|memory\s*dump|disk\s*image|binwalk|carving)\b/.test(t)) return 'Digital Forensics';
    if (/\b(crypto|cryptography|rsa|aes|xor|cipher|modulus|hash|decrypt)\b/.test(t)) return 'Cryptography';
    if (/\b(web|sqli|xss|ssti|ssrf|csrf|idor|http|cookie|jwt|endpoint)\b/.test(t)) return 'Web Security';
    if (/\b(reverse|reversing|ghidra|ida|decompile|crackme|binary\s*analysis)\b/.test(t)) return 'Reverse Engineering';
    if (/\b(pwn|binary\s*exploit|buffer\s*overflow|rop|shellcode|heap|format\s*string)\b/.test(t)) return 'Binary Exploitation';
    if (/\b(osint|geolocation|whois|crt\.sh|social\s*media|recon)\b/.test(t)) return 'OSINT';
    return '';
  }

  function extractChallengeContextFromSnapshot(snapshot) {
    var snap = snapshot || {};
    var visibleText = String(snap.visibleText || '').trim();
    var pageTitle = String(snap.pageTitle || '').trim();
    var headings = Array.isArray(snap.headings) ? snap.headings : [];
    var codeBlocks = Array.isArray(snap.codeBlocks) ? snap.codeBlocks : [];
    var domHints = Array.isArray(snap.domHints) ? snap.domHints : [];
    var lines = visibleText.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);

    // Competition name guess from page title, visible cues, or host
    var competition = '';
    if (/\b(C3iHub|C3i|HCL|DSCI|CTFd|PicoCTF|HackTheBox|HTB|TryHackMe|CyberTalents)\b/i.test(pageTitle + ' ' + visibleText.slice(0, 500))) {
      var compMatch = (pageTitle + ' ' + visibleText.slice(0, 500)).match(/\b(C3iHub(?:\s+IIT\s+Kanpur)?|HCL\s+CTF|HCL|DSCI|CTFd|PicoCTF|HackTheBox|TryHackMe|CyberTalents)\b/i);
      if (compMatch) competition = compMatch[1].trim();
    } else if (snap.platformHints && snap.platformHints.ctfd) {
      competition = snap.sourceHost ? ('CTFd (' + snap.sourceHost.replace(/^www\./i, '') + ')') : 'CTFd';
    } else if (snap.sourceHost) {
      competition = snap.sourceHost.replace(/^www\./i, '');
    }

    // Best title: first meaningful heading that is not generic nav/dialog chrome
    var genericHeading = /^(challenges?|scoreboard|home|login|register|notifications?|menu|profile|dashboard|solves?|hints?|close)$/i;
    var title = '';
    for (var i = 0; i < headings.length; i++) {
      if (!genericHeading.test(headings[i])) {
        title = headings[i];
        break;
      }
    }
    if (!title && pageTitle) title = pageTitle.split(/\s[|\-–]\s/)[0].trim();
    if (!title && lines.length) title = lines[0].slice(0, 120);

    // Points cue
    var points = '';
    var ptsMatch = visibleText.match(/\b(\d{1,5})\s*(?:points?|pts?)\b/i);
    if (ptsMatch) points = ptsMatch[1];

    // Difficulty cue
    var difficulty = '';
    var diffMatch = visibleText.match(/\b(?:difficulty\s*[:\-]?\s*)?(Easy|Medium|Hard|Insane|Master)\b/i);
    if (diffMatch) {
      var dNorm = diffMatch[1].charAt(0).toUpperCase() + diffMatch[1].slice(1).toLowerCase();
      difficulty = dNorm === 'Insane' ? 'Master' : dNorm;
    }

    // Flag format cue
    var flagFormat = '';
    var fmtExplicit = visibleText.match(/flag\s*format\s*[:\-]\s*([^\r\n]{3,64})/i);
    if (fmtExplicit) {
      flagFormat = fmtExplicit[1].trim();
    } else {
      var braceFmt = visibleText.match(/\b([A-Za-z0-9_-]{2,20}\{[^}\r\n]{1,40}\})/);
      if (braceFmt) flagFormat = braceFmt[1];
    }

    // Hints from text lines + DOM hint elements
    var hints = [];
    lines.forEach(function (line) {
      var hm = line.match(/^hints?\s*\d*\s*[:\-]\s*(.+)$/i);
      if (hm && hm[1] && hints.indexOf(hm[1].trim()) < 0 && hints.length < 12) hints.push(hm[1].trim());
    });
    domHints.forEach(function (dh) {
      var cleanDh = String(dh || '').trim();
      if (cleanDh && hints.indexOf(cleanDh) < 0 && hints.length < 12) hints.push(cleanDh);
    });

    // Category cue
    var category = inferCategoryCue(headings.join(' ') + '\n' + visibleText.slice(0, 2000));

    // Target URL or netcat endpoint inside prompt
    var target = '';
    var ncMatch = visibleText.match(/\b(?:nc|netcat|ncat)\s+([a-zA-Z0-9._-]+)\s+(\d{2,5})\b/i);
    if (ncMatch) {
      target = ncMatch[1] + ':' + ncMatch[2];
    } else {
      var urlMatches = visibleText.match(/https?:\/\/[^\s"'<>)]+/gi) || [];
      for (var u = 0; u < urlMatches.length; u++) {
        if (!snap.sourceHost || urlMatches[u].indexOf(snap.sourceHost) < 0) {
          target = urlMatches[u];
          break;
        }
      }
    }

    // Select strongest code block or cipher-like snippet as initial artifact if helpful
    var artifact = '';
    for (var cb = 0; cb < codeBlocks.length; cb++) {
      var blk = codeBlocks[cb];
      if (/^[A-Za-z0-9+/=]{12,}$|^[0-9a-fA-F\s]{12,}$|^eyJ[A-Za-z0-9_-]+\./.test(blk.trim())) {
        artifact = blk.trim();
        break;
      }
    }

    // Description (clean bounded body, appending codeBlocks if not already included)
    var description = visibleText.slice(0, 3500);
    if (codeBlocks.length) {
      var extraCodes = codeBlocks.filter(function (c) { return description.indexOf(c) < 0; });
      if (extraCodes.length) {
        description = (description + '\n\nCode blocks:\n' + extraCodes.join('\n---\n')).slice(0, 4200);
      }
    }

    var files = Array.isArray(snap.links) ? snap.links.slice(0, 15) : [];

    return {
      competition: competition,
      title: title,
      description: description,
      category: category,
      difficulty: difficulty,
      points: points,
      flagFormat: flagFormat,
      hints: hints,
      files: files,
      codeBlocks: codeBlocks.slice(0, 10),
      artifact: artifact,
      target: target,
      sourceUrl: sanitizeSafePageUrl(snap.sourceUrl || ''),
      sourceHost: snap.sourceHost || '',
      extractedAt: snap.extractedAt || new Date().toISOString(),
      rawText: visibleText.slice(0, 6000)
    };
  }

  /* Checks if extracted context represents a genuine challenge rather than blank/nav chrome */
  function isMeaningfulChallengeContext(ctx) {
    if (!ctx || typeof ctx !== 'object') return false;
    var hasTitle = Boolean(ctx.title && ctx.title.length >= 2);
    var descLen = ctx.description ? ctx.description.length : 0;
    var hasSignals = Boolean(
      ctx.points ||
      ctx.flagFormat ||
      (ctx.files && ctx.files.length) ||
      (ctx.hints && ctx.hints.length) ||
      (ctx.codeBlocks && ctx.codeBlocks.length) ||
      ctx.category ||
      ctx.target
    );
    return hasTitle && (descLen >= 35 || hasSignals);
  }

  /* Deterministic non-cryptographic FNV-1a fingerprint for duplicate prevention */
  function computeContextFingerprint(ctx) {
    var c = ctx || {};
    var normalized = [
      String(c.sourceUrl || '').toLowerCase(),
      String(c.title || '').trim().toLowerCase(),
      String(c.points || ''),
      String(c.flagFormat || ''),
      String(c.description || '').slice(0, 800).replace(/\s+/g, ' ').trim(),
      (c.files || []).map(function (f) { return f.name; }).join(','),
      (c.hints || []).join('|')
    ].join('::');

    var h = 2166136261;
    for (var i = 0; i < normalized.length; i++) {
      h ^= normalized.charCodeAt(i);
      h = (h + (h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24)) >>> 0;
    }
    return 'fp_' + h.toString(16) + '_' + normalized.length;
  }

  function shouldSkipDuplicateImport(ctx, recentMap, ttlMs) {
    var fp = computeContextFingerprint(ctx);
    var map = (recentMap && typeof recentMap === 'object') ? recentMap : {};
    var prevTs = map[fp];
    if (typeof prevTs !== 'number') return { skip: false, fingerprint: fp };
    var maxAge = typeof ttlMs === 'number' ? ttlMs : (6 * 60 * 60 * 1000);
    if (Date.now() - prevTs <= maxAge) {
      return { skip: true, fingerprint: fp, lastImportedAt: prevTs };
    }
    return { skip: false, fingerprint: fp };
  }

  function encodePayloadBase64Url(obj) {
    var json = JSON.stringify(obj);
    if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
      var bytes = new TextEncoder().encode(json);
      var bin = '';
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }
    return Buffer.from(json, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function buildDashboardLiveUrl(dashboardUrl, context) {
    var base = String(dashboardUrl || 'http://localhost:8788/').trim();
    var parsed;
    try {
      parsed = new URL(base);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        parsed = new URL('http://localhost:8788/');
      }
    } catch (e) {
      parsed = new URL('http://localhost:8788/');
    }
    var compact = Object.assign({}, context || {});
    if (compact.rawText && compact.rawText.length > 2500) compact.rawText = compact.rawText.slice(0, 2500);
    if (compact.description && compact.description.length > 2500) compact.description = compact.description.slice(0, 2500);
    if (Array.isArray(compact.codeBlocks)) compact.codeBlocks = compact.codeBlocks.slice(0, 6).map(function (b) { return String(b).slice(0, 800); });
    var encoded = encodePayloadBase64Url(compact);
    parsed.hash = '#live?ctx=' + encodeURIComponent(encoded);
    return parsed.href;
  }

  root.CTFLiveReader = {
    BLOCKED_PREFIXES: BLOCKED_PREFIXES,
    BLOCKED_HOSTS: BLOCKED_HOSTS,
    SUPPORTED_PLATFORM_PATTERNS: SUPPORTED_PLATFORM_PATTERNS,
    toOriginPattern: toOriginPattern,
    isDashboardUrl: isDashboardUrl,
    checkReadableUrl: checkReadableUrl,
    detectSupportedPlatform: detectSupportedPlatform,
    extractPageChallengeScript: extractPageChallengeScript,
    extractChallengeContextFromSnapshot: extractChallengeContextFromSnapshot,
    isMeaningfulChallengeContext: isMeaningfulChallengeContext,
    computeContextFingerprint: computeContextFingerprint,
    shouldSkipDuplicateImport: shouldSkipDuplicateImport,
    buildDashboardLiveUrl: buildDashboardLiveUrl
  };
})(typeof window !== 'undefined' ? window : globalThis);
