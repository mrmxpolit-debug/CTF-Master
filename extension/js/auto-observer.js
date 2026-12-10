/* CTF Master — Privacy-Preserving Dynamic/SPA Challenge Observer
   Injected ONLY into user-consented/approved CTF origins when Automatic Reader
   is enabled and not paused. Watches URL/SPA changes and dynamic challenge
   modals, extracts visible non-sensitive text only, and notifies background.js.
   Zero access to cookies, tokens, passwords, or private inputs.
*/
(function (root) {
  'use strict';

  if (root.__ctfmAutoObserverInstalled) return;
  root.__ctfmAutoObserverInstalled = true;

  var DEBOUNCE_MS = 650;
  var timerId = null;
  var lastEmittedKey = '';

  function collectVisibleSnapshot() {
    var MAX_TEXT = 14000;
    var headings = [];
    var hNodes = document.querySelectorAll
      ? document.querySelectorAll('h1, h2, h3, .challenge-name, .challenge-title, [class*="challenge" i] [class*="title" i], [role="dialog"] h1, [role="dialog"] h2, [role="dialog"] h3')
      : [];
    for (var i = 0; i < hNodes.length && headings.length < 15; i++) {
      var ht = (hNodes[i].innerText || hNodes[i].textContent || '').replace(/\s+/g, ' ').trim();
      if (ht && ht.length >= 2 && ht.length <= 180 && headings.indexOf(ht) < 0) headings.push(ht);
    }

    var codeBlocks = [];
    var cNodes = document.querySelectorAll ? document.querySelectorAll('pre, code') : [];
    for (var c = 0; c < cNodes.length && codeBlocks.length < 12; c++) {
      var ct = (cNodes[c].innerText || cNodes[c].textContent || '').trim();
      if (ct && ct.length >= 4 && ct.length <= 3000 && codeBlocks.indexOf(ct) < 0) codeBlocks.push(ct);
    }

    var links = [];
    var seenHref = {};
    var aNodes = document.querySelectorAll ? document.querySelectorAll('a[href]') : [];
    var fileExtRe = /\.(zip|tar|gz|tgz|bz2|xz|7z|rar|png|jpe?g|gif|bmp|webp|wav|mp3|ogg|pcap|pcapng|cap|txt|log|csv|json|xml|py|c|cpp|h|rs|go|js|elf|bin|exe|dll|so|apk|pdf|pem|pub|enc|raw|mem|dd)(?:$|\?)/i;
    for (var j = 0; j < aNodes.length && links.length < 15; j++) {
      var a = aNodes[j];
      var href = a.href || '';
      if (!/^https?:\/\//i.test(href) || seenHref[href]) continue;
      var pathOnly = href.split('#')[0].split('?')[0];
      var hasDlAttr = a.hasAttribute && a.hasAttribute('download');
      if (!hasDlAttr && !fileExtRe.test(pathOnly) && !/\/(files|uploads|download|attachments)\//i.test(pathOnly)) continue;
      seenHref[href] = true;
      var label = (a.innerText || a.textContent || a.getAttribute('download') || '').replace(/\s+/g, ' ').trim();
      var fname = (a.getAttribute && a.getAttribute('download')) ? a.getAttribute('download') : (pathOnly.split('/').pop() || label || 'attachment');
      links.push({ name: String(fname).slice(0, 180), url: pathOnly.slice(0, 500) });
    }

    var domHints = [];
    var hintNodes = document.querySelectorAll ? document.querySelectorAll('[class*="hint" i], details, .challenge-hints li') : [];
    for (var h = 0; h < hintNodes.length && domHints.length < 10; h++) {
      var hText = (hintNodes[h].innerText || hintNodes[h].textContent || '').replace(/\s+/g, ' ').trim();
      if (hText && hText.length >= 4 && hText.length <= 600 && !/^view\s+hint$/i.test(hText) && domHints.indexOf(hText) < 0) domHints.push(hText);
    }

    var selectors = ['.challenge-window .modal-body', '.challenge-window', '[role="dialog"]', '.modal.show .modal-body', '.modal-body', '[class*="challenge-detail" i]', '[class*="challenge" i]', 'main', 'article'];
    var rawText = '';
    for (var s = 0; s < selectors.length; s++) {
      var nodes = document.querySelectorAll ? document.querySelectorAll(selectors[s]) : [];
      for (var k = 0; k < nodes.length; k++) {
        var txt = (nodes[k].innerText || nodes[k].textContent || '').trim();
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
    if (!rawText && document.body) rawText = (document.body.innerText || document.body.textContent || '').trim();
    rawText = rawText.replace(/\n{3,}/g, '\n\n').slice(0, MAX_TEXT);

    var safePath = (typeof location !== 'undefined' && location.protocol && location.host)
      ? (location.protocol + '//' + location.host + (location.pathname || '/'))
      : '';

    var platformHints = {
      ctfd: Boolean(document.querySelector && document.querySelector('.challenge-window, #challenge-window, .ctfd-container, meta[name="generator"][content*="CTFd" i]')),
      rctf: Boolean(document.querySelector && document.querySelector('[class*="rctf" i]')),
      c3ihub: /c3ihub|iit\s*kanpur/i.test((document.title || '') + ' ' + rawText.slice(0, 500))
    };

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

  function emitIfChanged() {
    var snap = collectVisibleSnapshot();
    if (!snap.visibleText || snap.visibleText.length < 35) return;
    var key = snap.sourceUrl + '::' + (snap.headings[0] || '') + '::' + snap.visibleText.slice(0, 300);
    if (key === lastEmittedKey) return;
    lastEmittedKey = key;
    if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
      try {
        chrome.runtime.sendMessage({ type: 'ctfm_auto_snapshot', snapshot: snap }, function () {
          void (chrome.runtime && chrome.runtime.lastError);
        });
      } catch (e) {}
    }
  }

  function scheduleEmit() {
    if (timerId) clearTimeout(timerId);
    timerId = setTimeout(emitIfChanged, DEBOUNCE_MS);
  }

  if (typeof history !== 'undefined' && typeof history.pushState === 'function') {
    var origPush = history.pushState;
    var origReplace = history.replaceState;
    history.pushState = function () {
      var res = origPush.apply(this, arguments);
      scheduleEmit();
      return res;
    };
    history.replaceState = function () {
      var res = origReplace.apply(this, arguments);
      scheduleEmit();
      return res;
    };
  }
  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('popstate', scheduleEmit);
    window.addEventListener('hashchange', scheduleEmit);
  }
  if (typeof MutationObserver !== 'undefined' && document.body) {
    var mo = new MutationObserver(scheduleEmit);
    mo.observe(document.body, { childList: true, subtree: true });
  }

  scheduleEmit();
  root.__ctfmAutoObserver = { collectVisibleSnapshot: collectVisibleSnapshot, emitIfChanged: emitIfChanged };
})(typeof window !== 'undefined' ? window : globalThis);
