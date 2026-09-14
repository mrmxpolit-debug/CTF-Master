/* CTF Master — popup bootstrap */
'use strict';

document.addEventListener('DOMContentLoaded', function () {
  chrome.storage.local.get(['ctfm_pending'], function (r) {
    var initial = r.ctfm_pending || '';
    if (initial) chrome.storage.local.remove('ctfm_pending');
    initToolkit(document.getElementById('toolkit'), { initialText: initial, canScanPage: true });
  });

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
    chrome.storage.local.get('ctfm_dashboard_url', function (r2) {
      var url = r2.ctfm_dashboard_url || 'http://localhost:8788/';
      // Only ever open http(s) URLs.
      try {
        var u = new URL(url);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') url = 'http://localhost:8788/';
      } catch (err) { url = 'http://localhost:8788/'; }
      chrome.tabs.create({ url: url });
    });
  };
});

// expose current text for the expand button
var _origInit = window.initToolkit;
window.initToolkit = function (root, opts) {
  _origInit(root, opts);
  var ta = root.querySelector('#tkMain');
  if (ta) ta.addEventListener('input', function () { window.__tkText = function () { return ta.value; }; });
  window.__tkText = function () { return ta ? ta.value : ''; };
};
