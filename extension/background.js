/* CTF Master — MV3 service worker:
   Context menus + Privacy-preserving Automatic Live Challenge Reader.
   Only reads visible challenge DOM on user-approved/supported CTF origins when
   enabled & not paused. Never reads cookies, tokens, passwords, or private inputs.
   Never clicks challenge/submit buttons or transmits data externally. */
'use strict';

if (typeof importScripts === 'function' && typeof CTFLiveReader === 'undefined') {
  try {
    importScripts('js/live-reader.js');
  } catch (e) {
    // Ignored in non-worker test environments where CTFLiveReader is required separately
  }
}

function getLR() {
  return (typeof CTFLiveReader !== 'undefined' && CTFLiveReader) ||
    (typeof globalThis !== 'undefined' && globalThis.CTFLiveReader) ||
    null;
}

function storageGet(keys) {
  return new Promise(function (resolve) {
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
      resolve({});
      return;
    }
    chrome.storage.local.get(keys, function (res) {
      resolve(res || {});
    });
  });
}

function storageSet(obj) {
  return new Promise(function (resolve) {
    if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
      resolve();
      return;
    }
    chrome.storage.local.set(obj, function () {
      resolve();
    });
  });
}

function hasOriginPermission(originPattern) {
  return new Promise(function (resolve) {
    if (!originPattern || typeof chrome === 'undefined' || !chrome.permissions || typeof chrome.permissions.contains !== 'function') {
      resolve(false);
      return;
    }
    try {
      chrome.permissions.contains({ origins: [originPattern] }, function (granted) {
        if (chrome.runtime && chrome.runtime.lastError) {
          resolve(false);
          return;
        }
        resolve(Boolean(granted));
      });
    } catch (e) {
      resolve(false);
    }
  });
}

function getValidatedDashboardUrl(storedUrl) {
  var raw = String(storedUrl || 'http://localhost:8788/').trim();
  try {
    var u = new URL(raw);
    if (u.protocol === 'http:' || u.protocol === 'https:') return u.href;
  } catch (e) {}
  return 'http://localhost:8788/';
}

function setBadgeSafe(text, color) {
  if (typeof chrome === 'undefined' || !chrome.action || typeof chrome.action.setBadgeText !== 'function') return;
  try {
    chrome.action.setBadgeText({ text: String(text || '') });
    if (color && typeof chrome.action.setBadgeBackgroundColor === 'function') {
      chrome.action.setBadgeBackgroundColor({ color: color });
    }
  } catch (e) {}
}

async function routeContextToDashboard(ctx, openIfMissing, focusTab) {
  var LR = getLR();
  if (!LR || typeof chrome === 'undefined' || !chrome.tabs) return { routed: false };
  var data = await storageGet(['ctfm_dashboard_url', 'ctfm_dashboard_tab_id']);
  var baseUrl = getValidatedDashboardUrl(data.ctfm_dashboard_url);
  var liveUrl = LR.buildDashboardLiveUrl(baseUrl, ctx);

  // Try tracked dashboard tab first
  var targetTabId = null;
  if (typeof data.ctfm_dashboard_tab_id === 'number' && typeof chrome.tabs.get === 'function') {
    var existing = await new Promise(function (resolve) {
      chrome.tabs.get(data.ctfm_dashboard_tab_id, function (t) {
        if (chrome.runtime && chrome.runtime.lastError) resolve(null);
        else resolve(t || null);
      });
    });
    if (existing && (!existing.url || LR.isDashboardUrl(existing.url, baseUrl))) {
      targetTabId = existing.id;
    }
  }

  // Fallback scan of open tabs whose URL matches dashboard
  if (targetTabId === null && typeof chrome.tabs.query === 'function') {
    var allTabs = await new Promise(function (resolve) {
      chrome.tabs.query({}, function (tabs) { resolve(Array.isArray(tabs) ? tabs : []); });
    });
    for (var i = 0; i < allTabs.length; i++) {
      if (allTabs[i].url && LR.isDashboardUrl(allTabs[i].url, baseUrl)) {
        targetTabId = allTabs[i].id;
        break;
      }
    }
  }

  if (targetTabId !== null && typeof chrome.tabs.update === 'function') {
    await new Promise(function (resolve) {
      chrome.tabs.update(targetTabId, { url: liveUrl, active: Boolean(focusTab) }, function () {
        void (chrome.runtime && chrome.runtime.lastError);
        resolve();
      });
    });
    await storageSet({ ctfm_dashboard_tab_id: targetTabId });
    return { routed: true, reused: true, tabId: targetTabId };
  }

  if (openIfMissing && typeof chrome.tabs.create === 'function') {
    var created = await new Promise(function (resolve) {
      chrome.tabs.create({ url: liveUrl, active: Boolean(focusTab) }, function (t) {
        resolve(t || null);
      });
    });
    if (created && typeof created.id === 'number') {
      await storageSet({ ctfm_dashboard_tab_id: created.id });
    }
    return { routed: true, reused: false, tabId: created && created.id };
  }

  return { routed: false };
}

function pruneRecentImports(recentMap) {
  var entries = Object.keys(recentMap || {}).map(function (k) {
    return [k, Number(recentMap[k]) || 0];
  });
  entries.sort(function (a, b) { return b[1] - a[1]; });
  var next = {};
  for (var i = 0; i < entries.length && i < 40; i++) {
    next[entries[i][0]] = entries[i][1];
  }
  return next;
}

async function processSnapshot(snapshot, opts) {
  opts = opts || {};
  var LR = getLR();
  if (!LR || !snapshot) return { status: 'unavailable' };

  var cfg = await storageGet([
    'ctfm_auto_read_enabled',
    'ctfm_auto_read_paused',
    'ctfm_auto_open_dashboard',
    'ctfm_approved_origins',
    'ctfm_recent_imports',
    'ctfm_dashboard_url'
  ]);

  var enabled = cfg.ctfm_auto_read_enabled !== false;
  var paused = cfg.ctfm_auto_read_paused === true;
  var autoOpen = cfg.ctfm_auto_open_dashboard !== false;
  var approvedOrigins = Array.isArray(cfg.ctfm_approved_origins) ? cfg.ctfm_approved_origins : [];
  var recentMap = (cfg.ctfm_recent_imports && typeof cfg.ctfm_recent_imports === 'object') ? cfg.ctfm_recent_imports : {};
  var dashboardUrl = getValidatedDashboardUrl(cfg.ctfm_dashboard_url);

  if (!opts.manual) {
    if (!enabled) {
      await storageSet({
        ctfm_live_status: {
          state: 'disabled',
          detail: 'Automatic Live Reader is disabled in settings.',
          timestamp: new Date().toISOString()
        }
      });
      setBadgeSafe('', null);
      return { status: 'disabled' };
    }
    if (paused) {
      await storageSet({
        ctfm_live_status: {
          state: 'paused',
          detail: 'Automatic Live Reader is paused.',
          timestamp: new Date().toISOString()
        }
      });
      setBadgeSafe('II', '#fbbf24');
      return { status: 'paused' };
    }
  }

  var urlCheck = LR.checkReadableUrl(snapshot.sourceUrl, {
    excludeDashboard: !opts.allowDashboard,
    dashboardUrl: dashboardUrl
  });
  if (!urlCheck.readable) {
    if (!urlCheck.isDashboard) {
      await storageSet({
        ctfm_live_status: {
          state: 'unsupported',
          detail: urlCheck.reason,
          sourceUrl: snapshot.sourceUrl || '',
          timestamp: new Date().toISOString()
        }
      });
    }
    return { status: urlCheck.isDashboard ? 'dashboard_skipped' : 'unsupported', reason: urlCheck.reason };
  }

  if (!opts.manual) {
    var permitted = await hasOriginPermission(urlCheck.originPattern);
    if (!permitted) {
      await storageSet({
        ctfm_live_status: {
          state: 'permission_needed',
          originPattern: urlCheck.originPattern,
          sourceUrl: urlCheck.url,
          detail: 'Site access permission required for automatic reading on ' + urlCheck.host,
          timestamp: new Date().toISOString()
        }
      });
      return { status: 'permission_needed', originPattern: urlCheck.originPattern };
    }

    var plat = LR.detectSupportedPlatform(snapshot.sourceUrl, snapshot, approvedOrigins);
    if (!plat.supported) {
      await storageSet({
        ctfm_live_status: {
          state: 'unsupported',
          sourceUrl: urlCheck.url,
          detail: plat.reason,
          timestamp: new Date().toISOString()
        }
      });
      return { status: 'unsupported', reason: plat.reason };
    }
  }

  var ctx = LR.extractChallengeContextFromSnapshot(snapshot);
  if (!LR.isMeaningfulChallengeContext(ctx)) {
    return { status: 'ignored_not_challenge' };
  }
  ctx.importMode = opts.manual ? 'manual' : 'auto';

  if (!opts.manual) {
    var dup = LR.shouldSkipDuplicateImport(ctx, recentMap);
    if (dup.skip) {
      await storageSet({
        ctfm_live_status: {
          state: 'duplicate_skipped',
          title: ctx.title,
          platform: ctx.competition,
          sourceUrl: ctx.sourceUrl,
          detail: 'Skipped duplicate challenge import for "' + ctx.title + '".',
          timestamp: new Date().toISOString()
        }
      });
      return { status: 'duplicate_skipped', fingerprint: dup.fingerprint, context: ctx };
    }
    recentMap[dup.fingerprint] = Date.now();
  } else {
    var manualFp = LR.computeContextFingerprint(ctx);
    recentMap[manualFp] = Date.now();
  }

  var pruned = pruneRecentImports(recentMap);
  var nowIso = new Date().toISOString();
  await storageSet({
    ctfm_recent_imports: pruned,
    ctfm_live_latest: ctx,
    ctfm_live_status: {
      state: 'imported',
      title: ctx.title,
      platform: ctx.competition,
      category: ctx.category,
      points: ctx.points,
      sourceUrl: ctx.sourceUrl,
      mode: ctx.importMode,
      detail: 'Imported "' + ctx.title + '" into Live Workspace.',
      timestamp: nowIso
    }
  });
  setBadgeSafe('LIVE', '#22d3ee');

  var routeResult = { routed: false };
  if (opts.openDashboard !== false && (opts.manual || autoOpen)) {
    routeResult = await routeContextToDashboard(ctx, true, Boolean(opts.focusTab));
  }
  return { status: 'imported', context: ctx, routed: routeResult.routed };
}

async function handleTabUpdated(tabId, changeInfo, tab) {
  var LR = getLR();
  if (!LR || !tab || typeof chrome === 'undefined' || !chrome.scripting) return { status: 'unavailable' };
  var tabUrl = (changeInfo && changeInfo.url) || tab.url || '';
  if (!tabUrl) return { status: 'no_url' };
  if (changeInfo && changeInfo.status && changeInfo.status !== 'complete' && !changeInfo.url) {
    return { status: 'loading' };
  }

  var cfg = await storageGet(['ctfm_auto_read_enabled', 'ctfm_auto_read_paused', 'ctfm_dashboard_url']);
  if (cfg.ctfm_auto_read_enabled === false || cfg.ctfm_auto_read_paused === true) {
    return { status: cfg.ctfm_auto_read_paused ? 'paused' : 'disabled' };
  }

  var dashboardUrl = getValidatedDashboardUrl(cfg.ctfm_dashboard_url);
  var check = LR.checkReadableUrl(tabUrl, { excludeDashboard: true, dashboardUrl: dashboardUrl });
  if (!check.readable) return { status: check.isDashboard ? 'dashboard_skipped' : 'unsupported' };

  var permitted = await hasOriginPermission(check.originPattern);
  if (!permitted) return { status: 'permission_needed', originPattern: check.originPattern };

  try {
    // Inject SPA/dynamic mutation observer so modal/route challenge switches auto-emit
    await chrome.scripting.executeScript({
      target: { tabId: tabId },
      files: ['js/auto-observer.js']
    });
    // Also perform immediate extraction with bounded dynamic wait
    var results = await chrome.scripting.executeScript({
      target: { tabId: tabId },
      func: LR.extractPageChallengeScript
    });
    var snap = results && results[0] && results[0].result;
    if (snap) {
      return await processSnapshot(snap, { manual: false });
    }
  } catch (e) {
    // Non-sensitive error handling
  }
  return { status: 'observer_injected' };
}

function registerMenus() {
  if (typeof chrome === 'undefined' || !chrome.contextMenus) return;
  chrome.contextMenus.removeAll(function () {
    chrome.contextMenus.create(
      { id: 'ctfm-analyze', title: 'Analyze "%s" in CTF Master', contexts: ['selection'] },
      function () { void chrome.runtime.lastError; }
    );
    chrome.contextMenus.create(
      { id: 'ctfm-scanpage', title: 'Scan page for flags (CTF Master)', contexts: ['page'] },
      function () { void chrome.runtime.lastError; }
    );
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  if (chrome.runtime.onInstalled && chrome.contextMenus) chrome.runtime.onInstalled.addListener(registerMenus);
  if (chrome.runtime.onStartup && chrome.contextMenus) chrome.runtime.onStartup.addListener(registerMenus);

  if (chrome.contextMenus && chrome.contextMenus.onClicked) {
    chrome.contextMenus.onClicked.addListener(async function (info, tab) {
      try {
        if (info.menuItemId === 'ctfm-analyze') {
          var selection = typeof info.selectionText === 'string' ? info.selectionText.slice(0, 200000) : '';
          await storageSet({ ctfm_pending: selection });
          chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html') });
        } else if (info.menuItemId === 'ctfm-scanpage') {
          if (!tab || !tab.id) return;
          var results = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: function () {
              var body = document.body;
              var text = (body && (body.innerText || body.textContent)) || '';
              return text.slice(0, 300000);
            }
          });
          var text = (results && results[0] && results[0].result) || '';
          await storageSet({ ctfm_pending: text });
          chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html?scanned=1') });
        }
      } catch (e) {
        console.error('CTF Master error:', e && e.message ? e.message : String(e));
      }
    });
  }

  if (chrome.tabs && chrome.tabs.onUpdated) {
    chrome.tabs.onUpdated.addListener(function (tabId, changeInfo, tab) {
      if (changeInfo.status === 'complete' || changeInfo.url) {
        void handleTabUpdated(tabId, changeInfo, tab);
      }
    });
  }

  if (chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
      if (!msg || typeof msg !== 'object') return false;
      if (msg.type === 'ctfm_auto_snapshot' && msg.snapshot) {
        processSnapshot(msg.snapshot, { manual: false }).then(sendResponse, function () { sendResponse({ status: 'error' }); });
        return true;
      }
      if (msg.type === 'ctfm_manual_import_context' && msg.snapshot) {
        processSnapshot(msg.snapshot, { manual: true, openDashboard: msg.openDashboard !== false, focusTab: Boolean(msg.focusTab) })
          .then(sendResponse, function () { sendResponse({ status: 'error' }); });
        return true;
      }
      if (msg.type === 'ctfm_get_live_status') {
        storageGet([
          'ctfm_live_status',
          'ctfm_live_latest',
          'ctfm_auto_read_enabled',
          'ctfm_auto_read_paused',
          'ctfm_auto_open_dashboard',
          'ctfm_approved_origins'
        ]).then(sendResponse, function () { sendResponse({}); });
        return true;
      }
      return false;
    });
  }
}

if (typeof globalThis !== 'undefined') {
  globalThis.CTFBackground = {
    processSnapshot: processSnapshot,
    handleTabUpdated: handleTabUpdated,
    routeContextToDashboard: routeContextToDashboard,
    hasOriginPermission: hasOriginPermission,
    getValidatedDashboardUrl: getValidatedDashboardUrl
  };
}
