/* CTF Master — Extension Live Page Reader
   User-initiated active-tab extraction of visible challenge context ONLY.
   Never reads cookies, tokens, storage, or password inputs. Gracefully refuses
   restricted browser URLs and provides safe transfer payloads to #live.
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

  function checkReadableUrl(rawUrl) {
    var urlStr = String(rawUrl || '').trim();
    if (!urlStr) {
      return {
        readable: false,
        reason: 'No active page URL available. Use manual challenge text fallback below.'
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
          reason: 'Local file:// page detected. Use manual text fallback or host via local HTTP server.'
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
      return { readable: true, url: parsed.origin + parsed.pathname, host: parsed.host };
    } catch (e) {
      return {
        readable: false,
        reason: 'Invalid active tab URL. Use manual challenge text fallback instead.'
      };
    }
  }

  /* Executed inside the active tab via chrome.scripting.executeScript.
     Must remain completely self-contained (zero outer closure references).
     Extracts ONLY visible non-sensitive text & file links. */
  function extractPageChallengeScript() {
    var MAX_TEXT = 12000;
    var headings = [];
    var hNodes = document.querySelectorAll ? document.querySelectorAll('h1, h2, h3, [class*="challenge" i] [class*="title" i]') : [];
    for (var i = 0; i < hNodes.length && headings.length < 12; i++) {
      var ht = (hNodes[i].innerText || hNodes[i].textContent || '').replace(/\s+/g, ' ').trim();
      if (ht && ht.length >= 2 && ht.length <= 180 && headings.indexOf(ht) < 0) {
        headings.push(ht);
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
      var fname = a.getAttribute && a.getAttribute('download') ? a.getAttribute('download') : (pathOnly.split('/').pop() || label || 'attachment');
      links.push({ name: String(fname).slice(0, 180), url: pathOnly.slice(0, 500) });
    }

    // Prefer dedicated challenge modal/container if present, else visible body innerText.
    var containers = document.querySelectorAll ? document.querySelectorAll('[role="dialog"], .modal-body, main, article, [class*="challenge" i]') : [];
    var rawText = '';
    for (var k = 0; k < containers.length; k++) {
      var txt = (containers[k].innerText || containers[k].textContent || '').trim();
      if (txt && txt.length >= 30 && txt.length > rawText.length && txt.length <= MAX_TEXT) {
        rawText = txt;
      }
    }
    if (!rawText && document.body) {
      rawText = (document.body.innerText || document.body.textContent || '').trim();
    }
    rawText = rawText.replace(/\n{3,}/g, '\n\n').slice(0, MAX_TEXT);

    // Explicitly avoid reading password inputs, cookies, tokens, or storage.
    var safePath = (typeof location !== 'undefined' && location.protocol && location.host)
      ? (location.protocol + '//' + location.host + (location.pathname || '/'))
      : '';

    return {
      pageTitle: String(document.title || '').slice(0, 200),
      sourceUrl: safePath,
      sourceHost: typeof location !== 'undefined' ? String(location.host || '').slice(0, 200) : '',
      headings: headings,
      visibleText: rawText,
      links: links,
      extractedAt: new Date().toISOString()
    };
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
    var lines = visibleText.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);

    // Competition name guess from page title or host
    var competition = '';
    if (/\b(C3iHub|C3i|HCL|DSCI|CTFd|PicoCTF|HackTheBox|HTB|TryHackMe)\b/i.test(pageTitle + ' ' + visibleText.slice(0, 400))) {
      var compMatch = (pageTitle + ' ' + visibleText.slice(0, 400)).match(/\b(C3iHub(?:\s+IIT\s+Kanpur)?|HCL\s+CTF|HCL|DSCI|CTFd|PicoCTF|HackTheBox|TryHackMe)\b/i);
      if (compMatch) competition = compMatch[1].trim();
    } else if (snap.sourceHost) {
      competition = snap.sourceHost.replace(/^www\./i, '');
    }

    // Best title: first meaningful heading that is not generic nav words
    var genericHeading = /^(challenges?|scoreboard|home|login|register|notifications?|menu|profile|dashboard)$/i;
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

    // Hints
    var hints = [];
    lines.forEach(function (line) {
      var hm = line.match(/^hints?\s*\d*\s*[:\-]\s*(.+)$/i);
      if (hm && hm[1] && hints.length < 10) hints.push(hm[1].trim());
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

    // Description (clean bounded body)
    var description = visibleText.slice(0, 3500);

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
      target: target,
      sourceUrl: snap.sourceUrl || '',
      sourceHost: snap.sourceHost || '',
      extractedAt: snap.extractedAt || new Date().toISOString(),
      rawText: visibleText.slice(0, 6000)
    };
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
    // Keep URL hash comfortably compact if visible page text is very large
    var compact = Object.assign({}, context || {});
    if (compact.rawText && compact.rawText.length > 2500) compact.rawText = compact.rawText.slice(0, 2500);
    if (compact.description && compact.description.length > 2500) compact.description = compact.description.slice(0, 2500);
    var encoded = encodePayloadBase64Url(compact);
    parsed.hash = '#live?ctx=' + encodeURIComponent(encoded);
    return parsed.href;
  }

  root.CTFLiveReader = {
    BLOCKED_PREFIXES: BLOCKED_PREFIXES,
    BLOCKED_HOSTS: BLOCKED_HOSTS,
    checkReadableUrl: checkReadableUrl,
    extractPageChallengeScript: extractPageChallengeScript,
    extractChallengeContextFromSnapshot: extractChallengeContextFromSnapshot,
    buildDashboardLiveUrl: buildDashboardLiveUrl
  };
})(typeof window !== 'undefined' ? window : globalThis);
