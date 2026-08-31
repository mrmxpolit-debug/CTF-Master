/* CTF Master — analyzer page bootstrap */
'use strict';
document.addEventListener('DOMContentLoaded', function () {
  chrome.storage.local.get('ctfm_pending', function (r) {
    var initial = r.ctfm_pending || '';
    if (initial) chrome.storage.local.remove('ctfm_pending');
    initToolkit(document.getElementById('toolkit'), { initialText: initial, canScanPage: false });
  });
  document.getElementById('openOptions').onclick = function (e) {
    e.preventDefault();
    chrome.runtime.openOptionsPage();
  };
});
