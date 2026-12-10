/* CTF Master — options page */
'use strict';

function safeDashboardUrl(raw) {
  var v = String(raw || '').trim();
  try {
    var u = new URL(v);
    if (u.protocol === 'http:' || u.protocol === 'https:') return u.href;
  } catch (e) { /* fallthrough */ }
  return null;
}

function normalizeOriginPattern(raw) {
  if (typeof window !== 'undefined' && window.CTFLiveReader && typeof window.CTFLiveReader.toOriginPattern === 'function') {
    return window.CTFLiveReader.toOriginPattern(raw);
  }
  try {
    var u = new URL(String(raw || '').trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin + '/*';
  } catch (e) {
    return null;
  }
}

function clearNotice(container) {
  if (!container) return;
  if (container._noticeTimer) {
    clearTimeout(container._noticeTimer);
    container._noticeTimer = null;
  }
  var existing = container.querySelector ? container.querySelector('.flash') : null;
  if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
}

function showNotice(container, message, kind, autoHideMs) {
  if (!container) return null;
  clearNotice(container);
  var type = (kind === 'error' || kind === 'warning' || kind === 'success' || kind === 'info') ? kind : 'info';
  var isUrgent = (type === 'error' || type === 'warning');
  var box = document.createElement('div');
  box.className = 'flash ' + type;
  if (box.setAttribute) {
    box.setAttribute('role', isUrgent ? 'alert' : 'status');
    box.setAttribute('aria-live', isUrgent ? 'assertive' : 'polite');
    box.setAttribute('aria-atomic', 'true');
  }
  var textEl = document.createElement('span');
  textEl.textContent = String(message == null ? '' : message);
  box.appendChild(textEl);

  var closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn btn-xs ghost';
  closeBtn.textContent = 'Dismiss';
  if (closeBtn.setAttribute) closeBtn.setAttribute('aria-label', 'Dismiss notice');
  closeBtn.onclick = function () { clearNotice(container); };
  box.appendChild(closeBtn);

  container.appendChild(box);
  if (typeof autoHideMs === 'number' && autoHideMs > 0) {
    container._noticeTimer = setTimeout(function () { clearNotice(container); }, autoHideMs);
  }
  return box;
}

document.addEventListener('DOMContentLoaded', function () {
  var pat = document.getElementById('patterns');
  var dash = document.getElementById('dashUrl');
  var saveBtn = document.getElementById('save');
  var saveDashBtn = document.getElementById('saveDash');
  var patCard = (saveBtn && saveBtn.parentNode) || document.body;
  var dashCard = (saveDashBtn && saveDashBtn.parentNode) || document.body;
  var savedMsg = document.getElementById('savedMsg');
  var savedDash = document.getElementById('savedDash');

  var autoCard = document.getElementById('autoReaderCard');
  var autoEnabled = document.getElementById('autoReadEnabled');
  var autoPaused = document.getElementById('autoReadPaused');
  var autoOpenDash = document.getElementById('autoOpenDashboard');
  var saveAutoBtn = document.getElementById('saveAutoReader');
  var newOriginInput = document.getElementById('newOriginInput');
  var grantOriginBtn = document.getElementById('grantOriginBtn');
  var originsListEl = document.getElementById('approvedOriginsList');

  function renderApprovedOrigins(list) {
    if (!originsListEl) return;
    originsListEl.innerHTML = '';
    var arr = Array.isArray(list) ? list : [];
    if (!arr.length) {
      var empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No sites approved for background auto-reading yet. Approve a site here or from the popup.';
      originsListEl.appendChild(empty);
      return;
    }
    arr.forEach(function (originPattern) {
      var row = document.createElement('div');
      row.className = 'origin-row';
      var code = document.createElement('code');
      code.textContent = originPattern;
      var revokeBtn = document.createElement('button');
      revokeBtn.type = 'button';
      revokeBtn.className = 'btn btn-xs danger';
      revokeBtn.textContent = 'Revoke';
      revokeBtn.onclick = function () {
        var removeFromStorage = function () {
          chrome.storage.local.get('ctfm_approved_origins', function (cur) {
            var updated = (Array.isArray(cur && cur.ctfm_approved_origins) ? cur.ctfm_approved_origins : [])
              .filter(function (o) { return o !== originPattern; });
            chrome.storage.local.set({ ctfm_approved_origins: updated }, function () {
              renderApprovedOrigins(updated);
              showNotice(autoCard, 'Revoked auto-read access for ' + originPattern, 'info', 2500);
            });
          });
        };
        if (chrome.permissions && typeof chrome.permissions.remove === 'function') {
          chrome.permissions.remove({ origins: [originPattern] }, removeFromStorage);
        } else {
          removeFromStorage();
        }
      };
      row.appendChild(code);
      row.appendChild(revokeBtn);
      originsListEl.appendChild(row);
    });
  }

  chrome.storage.local.get([
    'ctfm_patterns',
    'ctfm_dashboard_url',
    'ctfm_auto_read_enabled',
    'ctfm_auto_read_paused',
    'ctfm_auto_open_dashboard',
    'ctfm_approved_origins'
  ], function (r) {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) {
      showNotice(patCard, 'Could not load saved settings: ' + chrome.runtime.lastError.message, 'error');
      return;
    }
    var data = r || {};
    if (pat && Array.isArray(data.ctfm_patterns)) pat.value = data.ctfm_patterns.join('\n');
    if (dash) dash.value = data.ctfm_dashboard_url || 'http://localhost:8788/';
    if (autoEnabled) autoEnabled.checked = data.ctfm_auto_read_enabled !== false;
    if (autoPaused) autoPaused.checked = data.ctfm_auto_read_paused === true;
    if (autoOpenDash) autoOpenDash.checked = data.ctfm_auto_open_dashboard !== false;
    renderApprovedOrigins(data.ctfm_approved_origins || []);
  });

  if (saveAutoBtn && autoCard) {
    saveAutoBtn.onclick = function () {
      clearNotice(autoCard);
      chrome.storage.local.set({
        ctfm_auto_read_enabled: autoEnabled ? Boolean(autoEnabled.checked) : true,
        ctfm_auto_read_paused: autoPaused ? Boolean(autoPaused.checked) : false,
        ctfm_auto_open_dashboard: autoOpenDash ? Boolean(autoOpenDash.checked) : true
      }, function () {
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) {
          showNotice(autoCard, 'Could not save reader settings: ' + chrome.runtime.lastError.message, 'error');
          return;
        }
        showNotice(autoCard, 'Automatic Live Reader preferences saved.', 'success', 2500);
      });
    };
  }

  if (grantOriginBtn && newOriginInput && autoCard) {
    grantOriginBtn.onclick = function () {
      clearNotice(autoCard);
      var originPattern = normalizeOriginPattern(newOriginInput.value);
      if (!originPattern) {
        showNotice(autoCard, 'Enter a valid http:// or https:// site URL (e.g. https://ctf.c3ihub.org).', 'error');
        return;
      }
      var saveOrigin = function () {
        chrome.storage.local.get('ctfm_approved_origins', function (cur) {
          var arr = Array.isArray(cur && cur.ctfm_approved_origins) ? cur.ctfm_approved_origins : [];
          if (arr.indexOf(originPattern) < 0) arr.push(originPattern);
          chrome.storage.local.set({ ctfm_approved_origins: arr }, function () {
            newOriginInput.value = '';
            renderApprovedOrigins(arr);
            showNotice(autoCard, 'Approved ' + originPattern + ' for automatic challenge reading.', 'success', 2800);
          });
        });
      };
      if (chrome.permissions && typeof chrome.permissions.request === 'function') {
        chrome.permissions.request({ origins: [originPattern] }, function (granted) {
          if (!granted) {
            showNotice(autoCard, 'Browser site permission was declined for ' + originPattern + '.', 'warning');
            return;
          }
          saveOrigin();
        });
      } else {
        saveOrigin();
      }
    };
  }

  saveBtn.onclick = function () {
    clearNotice(patCard);
    if (savedMsg) savedMsg.textContent = '';
    var arr = pat.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    for (var i = 0; i < arr.length; i++) {
      try {
        new RegExp(arr[i], 'gi');
      } catch (e) {
        showNotice(patCard, 'Invalid regex "' + arr[i] + '": ' + e.message, 'error');
        return;
      }
      if (window.CTFCore && CTFCore.isSafeFlagRegex && !CTFCore.isSafeFlagRegex(arr[i])) {
        showNotice(patCard, 'Regex rejected — invalid or could cause a hang (nested quantified groups like (a+)+). Simplify: ' + arr[i], 'warning');
        return;
      }
    }
    chrome.storage.local.set({ ctfm_patterns: arr }, function () {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) {
        showNotice(patCard, 'Could not save patterns: ' + chrome.runtime.lastError.message, 'error');
        return;
      }
      if (savedMsg) {
        savedMsg.textContent = 'Saved!';
        setTimeout(function () { savedMsg.textContent = ''; }, 1500);
      }
      showNotice(patCard, 'Saved ' + arr.length + ' custom flag pattern(s).', 'success', 2500);
    });
  };

  saveDashBtn.onclick = function () {
    clearNotice(dashCard);
    if (savedDash) savedDash.textContent = '';
    var okUrl = safeDashboardUrl(dash.value);
    if (!okUrl) {
      showNotice(dashCard, 'Dashboard URL must start with http:// or https://', 'error');
      return;
    }
    chrome.storage.local.set({ ctfm_dashboard_url: okUrl }, function () {
      if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.lastError) {
        showNotice(dashCard, 'Could not save Dashboard URL: ' + chrome.runtime.lastError.message, 'error');
        return;
      }
      if (savedDash) {
        savedDash.textContent = 'Saved!';
        setTimeout(function () { savedDash.textContent = ''; }, 1500);
      }
      showNotice(dashCard, 'Dashboard URL saved.', 'success', 2500);
    });
  };
});
