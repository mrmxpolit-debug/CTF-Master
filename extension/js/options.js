/* CTF Master — options page */
'use strict';
document.addEventListener('DOMContentLoaded', function () {
  var pat = document.getElementById('patterns');
  var dash = document.getElementById('dashUrl');
  chrome.storage.local.get(['ctfm_patterns', 'ctfm_dashboard_url'], function (r) {
    if (r.ctfm_patterns) pat.value = r.ctfm_patterns.join('\n');
    dash.value = r.ctfm_dashboard_url || 'http://localhost:8788/';
  });
  document.getElementById('save').onclick = function () {
    var arr = pat.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    for (var i = 0; i < arr.length; i++) {
      try { new RegExp(arr[i]); } catch (e) { alert('Invalid regex: ' + arr[i] + '\n' + e.message); return; }
    }
    chrome.storage.local.set({ ctfm_patterns: arr }, function () {
      var m = document.getElementById('savedMsg');
      m.textContent = 'Saved!';
      setTimeout(function () { m.textContent = ''; }, 1500);
    });
  };
  document.getElementById('saveDash').onclick = function () {
    chrome.storage.local.set({ ctfm_dashboard_url: dash.value.trim() }, function () {
      var m = document.getElementById('savedDash');
      m.textContent = 'Saved!';
      setTimeout(function () { m.textContent = ''; }, 1500);
    });
  };
});
