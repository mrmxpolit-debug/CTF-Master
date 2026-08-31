/* CTF Master — MV3 service worker: context menus + page flag scanning */
'use strict';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'ctfm-analyze', title: 'Analyze "%s" in CTF Master', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'ctfm-scanpage', title: 'Scan page for flags (CTF Master)', contexts: ['page'] });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  try {
    if (info.menuItemId === 'ctfm-analyze') {
      await chrome.storage.local.set({ ctfm_pending: info.selectionText || '' });
      chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html') });
    } else if (info.menuItemId === 'ctfm-scanpage') {
      if (!tab || !tab.id) return;
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => (document.body ? document.body.innerText.slice(0, 300000) : '')
      });
      const text = (results && results[0] && results[0].result) || '';
      await chrome.storage.local.set({ ctfm_pending: text });
      chrome.tabs.create({ url: chrome.runtime.getURL('analyzer.html?scanned=1') });
    }
  } catch (e) {
    console.error('CTF Master error:', e);
  }
});
