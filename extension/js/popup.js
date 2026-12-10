/* CTF Master — popup bootstrap & Automatic + Manual Live Page Reader UI */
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
  var state = {
    extracted: null,
    showManual: false,
    activeTab: null,
    activeCheck: null,
    hasPermission: false
  };

  var card = document.createElement('div');
  card.className = 'card live-reader-card';

  var head = document.createElement('div');
  head.className = 'lr-head';
  var titleEl = document.createElement('h3');
  titleEl.textContent = 'Live Challenge Reader';
  var subHint = document.createElement('span');
  subHint.className = 'muted';
  subHint.textContent = 'Visible challenge context only — zero cookies, passwords, or auto-submit';
  head.appendChild(titleEl);
  head.appendChild(subHint);
  card.appendChild(head);

  // Auto-reader controls bar
  var controlsBar = document.createElement('div');
  controlsBar.className = 'lr-controls';

  var toggles = document.createElement('div');
  toggles.className = 'lr-toggles';

  var autoLabel = document.createElement('label');
  autoLabel.className = 'lr-check';
  var autoChk = document.createElement('input');
  autoChk.type = 'checkbox';
  autoChk.id = 'lrAutoToggle';
  autoChk.checked = true;
  autoLabel.appendChild(autoChk);
  autoLabel.appendChild(document.createTextNode('Auto-Read Approved Sites'));

  var pauseLabel = document.createElement('label');
  pauseLabel.className = 'lr-check';
  var pauseChk = document.createElement('input');
  pauseChk.type = 'checkbox';
  pauseChk.id = 'lrPauseToggle';
  pauseChk.checked = false;
  pauseLabel.appendChild(pauseChk);
  pauseLabel.appendChild(document.createTextNode('Pause'));

  toggles.appendChild(autoLabel);
  toggles.appendChild(pauseLabel);

  var statusLine = document.createElement('span');
  statusLine.id = 'lrLiveStatus';
  statusLine.className = 'lr-status-line';
  statusLine.textContent = 'Status: Ready';

  controlsBar.appendChild(toggles);
  controlsBar.appendChild(statusLine);
  card.appendChild(controlsBar);

  // Site permission explanation & grant/revoke row
  var siteBar = document.createElement('div');
  siteBar.className = 'lr-site-bar';
  var siteText = document.createElement('span');
  siteText.id = 'lrSiteStatus';
  siteText.textContent = 'Checking active site access...';
  var approveBtn = document.createElement('button');
  approveBtn.type = 'button';
  approveBtn.id = 'lrApproveSiteBtn';
  approveBtn.className = 'btn btn-xs';
  approveBtn.textContent = 'Approve Site';
  approveBtn.style.display = 'none';
  siteBar.appendChild(siteText);
  siteBar.appendChild(approveBtn);
  card.appendChild(siteBar);

  // Primary action buttons
  var actions = document.createElement('div');
  actions.className = 'btnrow';
  var readBtn = document.createElement('button');
  readBtn.type = 'button';
  readBtn.className = 'btn primary';
  readBtn.id = 'lrReadBtn';
  readBtn.textContent = 'Read This Page';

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
  manualTa.placeholder = 'Paste challenge title, description, hints, points, code, or flag format here...';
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

  function formatStatusBadge(st) {
    if (!st || !st.state) return 'Status: Ready';
    if (st.state === 'imported') return 'Imported: ' + (st.title || 'Challenge') + (st.mode === 'auto' ? ' (auto)' : '');
    if (st.state === 'duplicate_skipped') return 'Skipped duplicate: ' + (st.title || 'Challenge');
    if (st.state === 'paused') return 'Auto-Read Paused';
    if (st.state === 'disabled') return 'Auto-Read Disabled';
    if (st.state === 'permission_needed') return 'Site approval needed for auto-read';
    if (st.state === 'unsupported') return 'Page not marked as CTF site (manual ready)';
    return 'Status: ' + st.state;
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

    if (ctx.codeBlocks && ctx.codeBlocks.length) {
      var codeLine = document.createElement('div');
      codeLine.className = 'muted';
      codeLine.textContent = 'Code blocks captured: ' + ctx.codeBlocks.length;
      box.appendChild(codeLine);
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

  function refreshSiteAccess() {
    if (!chrome.tabs || !chrome.tabs.query) {
      siteText.textContent = 'Tab inspection unavailable — use Manual Fallback.';
      return;
    }
    chrome.storage.local.get('ctfm_dashboard_url', function (cfg) {
      var dashUrl = (cfg && cfg.ctfm_dashboard_url) || 'http://localhost:8788/';
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        var tab = tabs && tabs[0];
        state.activeTab = tab || null;
        if (!tab || !tab.url) {
          siteText.textContent = 'No active challenge page URL.';
          approveBtn.style.display = 'none';
          return;
        }
        var chk = LR.checkReadableUrl(tab.url, { excludeDashboard: true, dashboardUrl: dashUrl });
        state.activeCheck = chk;
        if (!chk.readable) {
          siteText.textContent = chk.isDashboard ? 'CTF Master Dashboard tab (auto-import skipped).' : 'Restricted page — use Manual Fallback.';
          approveBtn.style.display = 'none';
          return;
        }
        if (chrome.permissions && typeof chrome.permissions.contains === 'function') {
          chrome.permissions.contains({ origins: [chk.originPattern] }, function (granted) {
            state.hasPermission = Boolean(granted);
            if (granted) {
              siteText.textContent = 'Auto-read approved for ' + chk.host;
              approveBtn.textContent = 'Revoke Access';
              approveBtn.className = 'btn btn-xs danger';
            } else {
              siteText.textContent = 'Site not yet approved for auto-read (' + chk.host + ')';
              approveBtn.textContent = 'Approve Site Auto-Read';
              approveBtn.className = 'btn btn-xs';
            }
            approveBtn.style.display = '';
          });
        } else {
          siteText.textContent = 'Active page: ' + chk.host + ' (manual Read This Page ready)';
          approveBtn.style.display = 'none';
        }
      });
    });
  }

  // Load saved auto-reader settings & latest imported challenge
  chrome.storage.local.get([
    'ctfm_auto_read_enabled',
    'ctfm_auto_read_paused',
    'ctfm_live_status',
    'ctfm_live_latest'
  ], function (r) {
    var data = r || {};
    autoChk.checked = data.ctfm_auto_read_enabled !== false;
    pauseChk.checked = data.ctfm_auto_read_paused === true;
    statusLine.textContent = formatStatusBadge(data.ctfm_live_status);
    if (data.ctfm_live_latest && data.ctfm_live_latest.title) {
      state.extracted = data.ctfm_live_latest;
      renderPreview();
    }
  });
  refreshSiteAccess();

  autoChk.onchange = function () {
    chrome.storage.local.set({ ctfm_auto_read_enabled: autoChk.checked }, function () {
      statusLine.textContent = autoChk.checked ? (pauseChk.checked ? 'Auto-Read Paused' : 'Auto-Read Enabled') : 'Auto-Read Disabled';
    });
  };
  pauseChk.onchange = function () {
    chrome.storage.local.set({ ctfm_auto_read_paused: pauseChk.checked }, function () {
      statusLine.textContent = pauseChk.checked ? 'Auto-Read Paused' : (autoChk.checked ? 'Auto-Read Active' : 'Auto-Read Disabled');
    });
  };

  approveBtn.onclick = function () {
    if (!state.activeCheck || !state.activeCheck.originPattern || !chrome.permissions) return;
    var originPattern = state.activeCheck.originPattern;
    if (state.hasPermission) {
      chrome.permissions.remove({ origins: [originPattern] }, function (removed) {
        if (removed) {
          chrome.storage.local.get('ctfm_approved_origins', function (d) {
            var arr = (Array.isArray(d.ctfm_approved_origins) ? d.ctfm_approved_origins : []).filter(function (o) { return o !== originPattern; });
            chrome.storage.local.set({ ctfm_approved_origins: arr });
          });
          showNotice('info', 'Revoked automatic reading access for ' + state.activeCheck.host + '. Manual "Read This Page" still works.');
          refreshSiteAccess();
        }
      });
    } else {
      chrome.permissions.request({ origins: [originPattern] }, function (granted) {
        if (!granted) {
          showNotice('warning', 'Site access permission declined. You can still use "Read This Page" manually anytime.');
          return;
        }
        chrome.storage.local.get('ctfm_approved_origins', function (d) {
          var arr = Array.isArray(d.ctfm_approved_origins) ? d.ctfm_approved_origins : [];
          if (arr.indexOf(originPattern) < 0) arr.push(originPattern);
          chrome.storage.local.set({ ctfm_approved_origins: arr }, function () {
            showNotice('success', 'Approved automatic challenge reading for ' + state.activeCheck.host + '.');
            refreshSiteAccess();
            if (state.activeTab && state.activeTab.id && chrome.scripting) {
              chrome.scripting.executeScript({ target: { tabId: state.activeTab.id }, files: ['js/auto-observer.js'] }, function () {
                void (chrome.runtime && chrome.runtime.lastError);
              });
            }
          });
        });
      });
    }
  };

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
          statusLine.textContent = 'Extracted: ' + (state.extracted.title || state.extracted.sourceHost || 'Active page');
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
