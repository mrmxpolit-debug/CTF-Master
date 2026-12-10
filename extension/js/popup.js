/* CTF Master — popup bootstrap & Live Page Reader UI */
'use strict';

document.addEventListener('DOMContentLoaded', function () {
  var lrMount = document.getElementById('liveReaderSection');
  var tkMount = document.getElementById('toolkitBody') || document.getElementById('toolkit');

  chrome.storage.local.get(['ctfm_pending'], function (r) {
    var initial = r.ctfm_pending || '';
    if (initial) chrome.storage.local.remove('ctfm_pending');
    initToolkit(tkMount, { initialText: initial, canScanPage: true });
  });

  if (lrMount && window.CTFLiveReader) {
    initLiveReaderBar(lrMount, tkMount);
  }

  document.getElementById('openAnalyzer').onclick = function (e) {
    e.preventDefault();
    chrome.storage.local.set({ ctfm_pending: window.__tkText ? window.__tkText() : '' }, function () {
      chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html') });
    });
  };
  document.getElementById('openOptions').onclick = function (e) {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  };
  document.getElementById('openDashboard').onclick = function (e) {
    e.preventDefault();
    openDashboardUrl('#home');
  };
});

function openDashboardUrl(hashTarget, contextObj) {
  chrome.storage.local.get('ctfm_dashboard_url', function (r2) {
    var url = (r2 && r2.ctfm_dashboard_url) || 'http://localhost:8788/';
    try {
      var u = new URL(url);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') url = 'http://localhost:8788/';
    } catch (err) { url = 'http://localhost:8788/'; }

    var finalUrl = url;
    if (contextObj && window.CTFLiveReader) {
      finalUrl = window.CTFLiveReader.buildDashboardLiveUrl(url, contextObj);
    } else if (hashTarget) {
      try {
        var parsed = new URL(url);
        parsed.hash = hashTarget;
        finalUrl = parsed.href;
      } catch (e) {}
    }
    chrome.tabs.create({ url: finalUrl });
  });
}

function initLiveReaderBar(mount, tkMount) {
  var LR = window.CTFLiveReader;
  var state = { extracted: null, showManual: false };

  var card = document.createElement('div');
  card.className = 'card live-reader-card';

  var head = document.createElement('div');
  head.className = 'lr-head';
  var titleEl = document.createElement('h3');
  titleEl.textContent = 'Live Page Reader';
  var subHint = document.createElement('span');
  subHint.className = 'muted';
  subHint.textContent = 'Visible challenge context only (no cookies/tokens)';
  head.appendChild(titleEl);
  head.appendChild(subHint);
  card.appendChild(head);

  var actions = document.createElement('div');
  actions.className = 'btnrow';
  var readBtn = document.createElement('button');
  readBtn.type = 'button';
  readBtn.className = 'btn primary';
  readBtn.id = 'lrReadBtn';
  readBtn.textContent = 'Read Challenge Page';

  var manualBtn = document.createElement('button');
  manualBtn.type = 'button';
  manualBtn.className = 'btn';
  manualBtn.id = 'lrManualBtn';
  manualBtn.textContent = 'Manual Fallback';

  var openLiveBtn = document.createElement('button');
  openLiveBtn.type = 'button';
  openLiveBtn.className = 'btn';
  openLiveBtn.textContent = 'Open #live Workspace';
  openLiveBtn.onclick = function () { openDashboardUrl('#live', state.extracted); };

  actions.appendChild(readBtn);
  actions.appendChild(manualBtn);
  actions.appendChild(openLiveBtn);
  card.appendChild(actions);

  var noticeBox = document.createElement('div');
  noticeBox.id = 'lrNotice';
  card.appendChild(noticeBox);

  var manualBox = document.createElement('div');
  manualBox.style.display = 'none';
  var manualTa = document.createElement('textarea');
  manualTa.id = 'lrManualText';
  manualTa.placeholder = 'Paste challenge title, description, hints, points, or flag format here...';
  var parseManualBtn = document.createElement('button');
  parseManualBtn.type = 'button';
  parseManualBtn.className = 'btn btn-sm';
  parseManualBtn.textContent = 'Parse Manual Context';
  manualBox.appendChild(manualTa);
  manualBox.appendChild(parseManualBtn);
  card.appendChild(manualBox);

  var previewBox = document.createElement('div');
  previewBox.id = 'lrPreview';
  card.appendChild(previewBox);

  mount.innerHTML = '';
  mount.appendChild(card);

  function showNotice(kind, text) {
    noticeBox.innerHTML = '';
    if (!text) return;
    var f = document.createElement('div');
    f.className = 'flash ' + kind;
    f.setAttribute('role', kind === 'error' || kind === 'warning' ? 'alert' : 'status');
    f.setAttribute('aria-live', kind === 'error' || kind === 'warning' ? 'assertive' : 'polite');
    var msg = document.createElement('span');
    msg.textContent = text;
    msg.style.flex = '1';
    var dis = document.createElement('button');
    dis.type = 'button';
    dis.className = 'btn btn-xs ghost';
    dis.textContent = 'Dismiss';
    dis.onclick = function () { noticeBox.innerHTML = ''; };
    f.appendChild(msg);
    f.appendChild(dis);
    noticeBox.appendChild(f);
  }

  function renderPreview() {
    previewBox.innerHTML = '';
    var ctx = state.extracted;
    if (!ctx) return;

    var box = document.createElement('div');
    box.className = 'lr-preview';

    var metaParts = [];
    if (ctx.competition) metaParts.push(ctx.competition);
    if (ctx.category) metaParts.push(ctx.category);
    if (ctx.difficulty) metaParts.push(ctx.difficulty);
    if (ctx.points) metaParts.push(ctx.points + ' pts');
    if (ctx.flagFormat) metaParts.push('Format: ' + ctx.flagFormat);

    var hdr = document.createElement('div');
    hdr.className = 'lr-preview-title';
    hdr.textContent = ctx.title || '(Untitled challenge context)';
    box.appendChild(hdr);

    if (metaParts.length) {
      var meta = document.createElement('div');
      meta.className = 'muted';
      meta.textContent = metaParts.join(' · ');
      box.appendChild(meta);
    }

    if (ctx.files && ctx.files.length) {
      var filesLine = document.createElement('div');
      filesLine.className = 'muted';
      filesLine.textContent = 'Files: ' + ctx.files.map(function (f) { return f.name; }).join(', ');
      box.appendChild(filesLine);
    }

    if (ctx.description) {
      var snip = document.createElement('pre');
      snip.className = 'out';
      snip.textContent = ctx.description.slice(0, 320) + (ctx.description.length > 320 ? '…' : '');
      box.appendChild(snip);
    }

    var row = document.createElement('div');
    row.className = 'btnrow';

    var sendBtn = document.createElement('button');
    sendBtn.type = 'button';
    sendBtn.className = 'btn primary btn-sm';
    sendBtn.id = 'lrSendBtn';
    sendBtn.textContent = 'Send to Live Workspace';
    sendBtn.onclick = function () { openDashboardUrl('#live', ctx); };

    var copyJsonBtn = document.createElement('button');
    copyJsonBtn.type = 'button';
    copyJsonBtn.className = 'btn btn-sm';
    copyJsonBtn.textContent = 'Copy Context JSON';
    copyJsonBtn.onclick = function () {
      var payload = JSON.stringify(ctx, null, 2);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(payload).then(function () {
          copyJsonBtn.textContent = 'Copied!';
          setTimeout(function () { copyJsonBtn.textContent = 'Copy Context JSON'; }, 1000);
        }, function () {
          showNotice('warning', 'Clipboard access denied — use Send to Live Workspace instead.');
        });
      }
    };

    var fillTkBtn = document.createElement('button');
    fillTkBtn.type = 'button';
    fillTkBtn.className = 'btn btn-sm';
    fillTkBtn.textContent = 'Load into Toolkit';
    fillTkBtn.onclick = function () {
      var ta = tkMount && tkMount.querySelector('#tkMain');
      if (ta) {
        ta.value = ctx.description || ctx.rawText || '';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        showNotice('success', 'Loaded extracted text into Toolkit input.');
      }
    };

    row.appendChild(sendBtn);
    row.appendChild(copyJsonBtn);
    row.appendChild(fillTkBtn);
    box.appendChild(row);
    previewBox.appendChild(box);
  }

  manualBtn.onclick = function () {
    state.showManual = !state.showManual;
    manualBox.style.display = state.showManual ? '' : 'none';
    if (state.showManual) manualTa.focus();
  };

  parseManualBtn.onclick = function () {
    var txt = manualTa.value.trim();
    if (!txt) {
      showNotice('warning', 'Paste challenge text into the Manual Fallback box first.');
      return;
    }
    state.extracted = LR.extractChallengeContextFromSnapshot({
      pageTitle: 'Manual Challenge Context',
      sourceUrl: '',
      sourceHost: '',
      headings: [txt.split(/\r?\n/)[0].slice(0, 120)],
      visibleText: txt,
      links: []
    });
    showNotice('success', 'Parsed manual challenge context. Review preview and send to Live Workspace.');
    renderPreview();
  };

  readBtn.onclick = function () {
    if (!chrome.tabs || !chrome.tabs.query || !chrome.scripting || !chrome.scripting.executeScript) {
      showNotice('error', 'Browser scripting API unavailable. Use Manual Fallback instead.');
      state.showManual = true;
      manualBox.style.display = '';
      return;
    }
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var tab = tabs && tabs[0];
      if (!tab) {
        showNotice('warning', 'No active tab detected. Paste challenge text manually instead.');
        return;
      }
      var check = LR.checkReadableUrl(tab.url);
      if (!check.readable) {
        showNotice('warning', check.reason);
        state.showManual = true;
        manualBox.style.display = '';
        return;
      }
      readBtn.disabled = true;
      chrome.scripting.executeScript(
        { target: { tabId: tab.id }, func: LR.extractPageChallengeScript },
        function (results) {
          readBtn.disabled = false;
          if (chrome.runtime && chrome.runtime.lastError) {
            showNotice('warning', 'Could not read page (' + chrome.runtime.lastError.message + '). Use Manual Fallback.');
            state.showManual = true;
            manualBox.style.display = '';
            return;
          }
          var snap = results && results[0] && results[0].result;
          if (!snap || (!snap.visibleText && !snap.pageTitle)) {
            showNotice('warning', 'No visible challenge text extracted from this page. Try Manual Fallback.');
            return;
          }
          state.extracted = LR.extractChallengeContextFromSnapshot(snap);
          showNotice('success', 'Extracted visible challenge context from ' + (state.extracted.sourceHost || 'active tab') + '.');
          renderPreview();
        }
      );
    });
  };
}

// expose current text for the expand button
var _origInit = window.initToolkit;
window.initToolkit = function (root, opts) {
  _origInit(root, opts);
  var ta = root.querySelector('#tkMain');
  if (ta) ta.addEventListener('input', function () { window.__tkText = function () { return ta.value; }; });
  window.__tkText = function () { return ta ? ta.value : ''; };
};
