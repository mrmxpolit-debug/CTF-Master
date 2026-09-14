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

document.addEventListener('DOMContentLoaded', function () {
  var pat = document.getElementById('patterns');
  var dash = document.getElementById('dashUrl');
  chrome.storage.local.get(['ctfm_patterns', 'ctfm_dashboard_url'], function (r) {
    if (Array.isArray(r.ctfm_patterns)) pat.value = r.ctfm_patterns.join('\n');
    dash.value = r.ctfm_dashboard_url || 'http://localhost:8788/';
  });
  document.getElementById('save').onclick = function () {
    var arr = pat.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    for (var i = 0; i < arr.length; i++) {
      try {
        new RegExp(arr[i], 'gi');
      } catch (e) {
        alert('Invalid regex: ' + arr[i] + '\n' + e.message);
        return;
      }
      if (window.CTFCore && CTFCore.isSafeFlagRegex && !CTFCore.isSafeFlagRegex(arr[i])) {
        alert('Regex rejected — invalid or could cause a hang (nested quantified groups like (a+)+). Simplify: ' + arr[i]);
        return;
      }
    }
    chrome.storage.local.set({ ctfm_patterns: arr }, function () {
      var m = document.getElementById('savedMsg');
      m.textContent = 'Saved!';
      setTimeout(function () { m.textContent = ''; }, 1500);
    });
  };
  document.getElementById('saveDash').onclick = function () {
    var okUrl = safeDashboardUrl(dash.value);
    if (!okUrl) {
      alert('Dashboard URL must start with http:// or https://');
      return;
    }
    chrome.storage.local.set({ ctfm_dashboard_url: okUrl }, function () {
      var m = document.getElementById('savedDash');
      m.textContent = 'Saved!';
      setTimeout(function () { m.textContent = ''; }, 1500);
    });
  };
});
