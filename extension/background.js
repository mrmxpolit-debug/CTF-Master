/* CTF Master — MV3 service worker: context menus + page flag scanning */
'use strict';

// Define the menu items once. Calling this on both onInstalled and onStartup
// keeps menus alive across browser restarts and avoids duplicates (removeAll
// first makes it idempotent).
function registerMenus() {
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

chrome.runtime.onInstalled.addListener(registerMenus);
chrome.runtime.onStartup.addListener(registerMenus);

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  try {
    if (info.menuItemId === 'ctfm-analyze') {
      // selectionText is untrusted page text; it is only stored locally and
      // rendered as text in the analyzer page (never executed or transmitted).
      const selection = typeof info.selectionText === 'string' ? info.selectionText.slice(0, 200000) : '';
      await chrome.storage.local.set({ ctfm_pending: selection });
      chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html') });
    } else if (info.menuItemId === 'ctfm-scanpage') {
      if (!tab || !tab.id) return;
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        // Fixed, self-contained function — no page-provided code runs.
        func: () => {
          const body = document.body;
          const text = (body && (body.innerText || body.textContent)) || '';
          return text.slice(0, 300000);
        }
      });
      const text = (results && results[0] && results[0].result) || '';
      await chrome.storage.local.set({ ctfm_pending: text });
      chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html?scanned=1') });
    }
  } catch (e) {
    // Log only a generic, non-sensitive message (never page content).
    console.error('CTF Master error:', e && e.message ? e.message : String(e));
  }
});
