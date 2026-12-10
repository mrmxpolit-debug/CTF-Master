/* Regression tests for extension runtime dependencies. Run: node tools/test-extension-runtime.js */
'use strict';
const fs = require('fs');
const path = require('path');

require('../extension/js/shared/ctf-core.js');
require('../extension/js/shared/wordlists.js');
require('../extension/js/shared/payloads.js');
require('../extension/js/shared/magics.js');
require('../extension/js/shared/playbooks.js');

var C = globalThis.CTFCore;
var P = globalThis.CTFPayloads;
var W = globalThis.CTFWordlist;
var M = globalThis.CTFMagic;
var PB = globalThis.CTFPlaybooks;

var pass = 0, fail = 0;
function eq(name, got, want) {
  if (got === want) { pass++; }
  else { fail++; console.log('FAIL', name, '\n  got :', JSON.stringify(got), '\n  want:', JSON.stringify(want)); }
}
function ok(name, cond) {
  if (cond) { pass++; } else { fail++; console.log('FAIL', name); }
}

/* 1. Core dependency initializes */
ok('CTFCore exists', typeof C === 'object' && C !== null);
ok('CTFCore has detectEncodings', typeof C.detectEncodings === 'function');
ok('CTFCore has flagScan', typeof C.flagScan === 'function');
ok('CTFCore has DEFAULT_FLAG_PATTERNS', Array.isArray(C.DEFAULT_FLAG_PATTERNS) && C.DEFAULT_FLAG_PATTERNS.length > 0);
ok('CTFCore has b64Decode', typeof C.b64Decode === 'function');
ok('CTFCore has b64Encode', typeof C.b64Encode === 'function');
ok('CTFCore has identifyHash', typeof C.identifyHash === 'function');
ok('CTFCore has crackHash', typeof C.crackHash === 'function');
ok('CTFCore has caesarAll', typeof C.caesarAll === 'function');
ok('CTFCore has englishScore', typeof C.englishScore === 'function');
ok('CTFCore has xorWithKey', typeof C.xorWithKey === 'function');
ok('CTFCore has hashAll', typeof C.hashAll === 'function');
ok('CTFCore has jwtDecode', typeof C.jwtDecode === 'function');
ok('CTFCore has zwDecode', typeof C.zwDecode === 'function');

/* 2. Payload dataset exists */
ok('CTFPayloads exists', typeof P === 'object' && P !== null);
ok('CTFPayloads has categories', Object.keys(P).length >= 10);
ok('CTFPayloads.SQL Injection - Auth Bypass exists', Array.isArray(P['SQL Injection - Auth Bypass']) && P['SQL Injection - Auth Bypass'].length > 0);
ok('CTFPayloads.XSS exists', Array.isArray(P.XSS) && P.XSS.length > 0);
ok('CTFPayloads.SSTI exists', Array.isArray(P['SSTI (Template Injection)']) && P['SSTI (Template Injection)'].length > 0);

/* 3. Wordlist exists */
ok('CTFWordlist exists', Array.isArray(W) && W.length > 150);

/* 4. Base64 Analyze works */
var b64Input = 'SGVsbG8gQ1RG'; // "Hello CTF" in base64
var decoded = C.b64Decode(b64Input);
eq('Base64 decode SGVsbG8gQ1RG', decoded, 'Hello CTF');

/* 5. flagScan works */
var flagText = 'Page containing flag{competition_test} and picoCTF{another_one}';
var flags = C.flagScan(flagText);
ok('flagScan finds flag{}', flags.some(function(f) { return f === 'flag{competition_test}'; }));
ok('flagScan finds picoCTF{}', flags.some(function(f) { return f === 'picoCTF{another_one}'; }));

/* 6. detectEncodings works */
var det = C.detectEncodings(b64Input);
ok('detectEncodings returns array', Array.isArray(det));
ok('detectEncodings finds Base64', det.some(function(d) { return d.name.indexOf('Base64') === 0; }));

/* 7. Extension HTML files reference local paths only (no ../shared/) */
var popupHtml = fs.readFileSync(path.join(__dirname, '../extension/popup.html'), 'utf8');
var analyzerHtml = fs.readFileSync(path.join(__dirname, '../extension/analyzer.html'), 'utf8');
var optionsHtml = fs.readFileSync(path.join(__dirname, '../extension/options.html'), 'utf8');

ok('popup.html no ../shared/', !popupHtml.includes('../shared/'));
ok('analyzer.html no ../shared/', !analyzerHtml.includes('../shared/'));
ok('options.html no ../shared/', !optionsHtml.includes('../shared/'));

ok('popup.html references js/shared/ctf-core.js', popupHtml.includes('js/shared/ctf-core.js'));
ok('popup.html references js/shared/wordlists.js', popupHtml.includes('js/shared/wordlists.js'));
ok('popup.html references js/shared/payloads.js', popupHtml.includes('js/shared/payloads.js'));
ok('popup.html references js/toolkit.js after shared', popupHtml.indexOf('js/shared/payloads.js') < popupHtml.indexOf('js/toolkit.js'));

ok('analyzer.html references js/shared/ctf-core.js', analyzerHtml.includes('js/shared/ctf-core.js'));
ok('analyzer.html references js/shared/payloads.js', analyzerHtml.includes('js/shared/payloads.js'));
ok('analyzer.html references js/toolkit.js after shared', analyzerHtml.indexOf('js/shared/payloads.js') < analyzerHtml.indexOf('js/toolkit.js'));

ok('options.html references js/shared/ctf-core.js', optionsHtml.includes('js/shared/ctf-core.js'));
ok('options.html references js/shared/payloads.js', optionsHtml.includes('js/shared/payloads.js'));

/* 8. Toolkit initialization test (simulated) - verify toolkit.js syntax and exports */
var toolkitJs = fs.readFileSync(path.join(__dirname, '../extension/js/toolkit.js'), 'utf8');
ok('toolkit.js exports initToolkit', toolkitJs.includes('window.initToolkit = initToolkit;') || toolkitJs.includes('window.initToolkit=initToolkit'));
ok('toolkit.js references C.detectEncodings', toolkitJs.includes('C.detectEncodings'));
ok('toolkit.js references C.flagScan', toolkitJs.includes('C.flagScan'));
ok('toolkit.js references P for payloads', toolkitJs.includes('Object.keys(P)'));
ok('toolkit.js references C.DEFAULT_FLAG_PATTERNS', toolkitJs.includes('C.DEFAULT_FLAG_PATTERNS'));

/* 9. Options page uses CTFCore.isSafeFlagRegex and has zero native alert/confirm/prompt */
var optionsJs = fs.readFileSync(path.join(__dirname, '../extension/js/options.js'), 'utf8');
ok('options.js uses CTFCore.isSafeFlagRegex', optionsJs.includes('CTFCore.isSafeFlagRegex'));
ok('options.js has no native alert/confirm/prompt', !/\b(alert|confirm|prompt)\s*\(/.test(optionsJs));
ok('toolkit.js has no native alert/confirm/prompt', !/\b(alert|confirm|prompt)\s*\(/.test(toolkitJs));

/* 10. Background service worker loads without shared dependencies */
var backgroundJs = fs.readFileSync(path.join(__dirname, '../extension/background.js'), 'utf8');
ok('background.js has no shared requires', !backgroundJs.includes('require(') && !backgroundJs.includes('../shared/'));

/* 11. Simulate extension/js/options.js non-blocking .flash notifications */
(function testOptionsNotifications() {
  function MiniEl(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.style = {};
    this.attributes = {};
    this.className = '';
    this.id = '';
    this._innerHTML = '';
    this._text = '';
    this.value = '';
    this.onclick = null;
    this.parentNode = null;
  }
  Object.defineProperty(MiniEl.prototype, 'innerHTML', {
    get: function () { return this._innerHTML; },
    set: function (v) { this._innerHTML = String(v); if (v === '') this.children = []; }
  });
  Object.defineProperty(MiniEl.prototype, 'textContent', {
    get: function () { return this._text; },
    set: function (v) { this._text = String(v); }
  });
  MiniEl.prototype.setAttribute = function (k, v) { this.attributes[k] = String(v); };
  MiniEl.prototype.getAttribute = function (k) { return this.attributes[k] || null; };
  MiniEl.prototype.appendChild = function (c) { c.parentNode = this; this.children.push(c); return c; };
  MiniEl.prototype.removeChild = function (c) { this.children = this.children.filter(function (x) { return x !== c; }); c.parentNode = null; };
  MiniEl.prototype.querySelector = function (sel) {
    var wantClass = sel.startsWith('.') ? sel.slice(1) : null;
    var wantId = sel.startsWith('#') ? sel.slice(1) : null;
    var wantTag = (!wantClass && !wantId) ? sel.toUpperCase() : null;
    for (var i = 0; i < this.children.length; i++) {
      var c = this.children[i];
      if (wantId && c.id === wantId) return c;
      if (wantClass && c.className.split(/\s+/).indexOf(wantClass) >= 0) return c;
      if (wantTag && c.tagName === wantTag) return c;
      var nested = c.querySelector(sel);
      if (nested) return nested;
    }
    return null;
  };
  MiniEl.prototype.querySelectorAll = function (sel) {
    var wantClass = sel.startsWith('.') ? sel.slice(1) : null;
    var out = [];
    for (var i = 0; i < this.children.length; i++) {
      var c = this.children[i];
      if (wantClass && c.className.split(/\s+/).indexOf(wantClass) >= 0) out.push(c);
      out = out.concat(c.querySelectorAll(sel));
    }
    return out;
  };

  var body = new MiniEl('body');
  var patCard = new MiniEl('div'); patCard.className = 'card';
  var patternsEl = new MiniEl('textarea'); patternsEl.id = 'patterns';
  var saveBtn = new MiniEl('button'); saveBtn.id = 'save';
  var savedMsg = new MiniEl('span'); savedMsg.id = 'savedMsg';
  patCard.appendChild(patternsEl); patCard.appendChild(saveBtn); patCard.appendChild(savedMsg);

  var dashCard = new MiniEl('div'); dashCard.className = 'card';
  var dashUrlEl = new MiniEl('input'); dashUrlEl.id = 'dashUrl';
  var saveDashBtn = new MiniEl('button'); saveDashBtn.id = 'saveDash';
  var savedDash = new MiniEl('span'); savedDash.id = 'savedDash';
  dashCard.appendChild(dashUrlEl); dashCard.appendChild(saveDashBtn); dashCard.appendChild(savedDash);
  body.appendChild(patCard); body.appendChild(dashCard);

  var domListeners = {};
  var storageData = {};
  var origWindow = global.window;
  var origDoc = global.document;
  var origChrome = global.chrome;
  var origAlert = global.alert;

  var nativeAlertCalled = 0;
  global.alert = function () { nativeAlertCalled++; };
  global.window = global;
  global.document = {
    body: body,
    createElement: function (t) { return new MiniEl(t); },
    getElementById: function (id) { return body.querySelector('#' + id); },
    addEventListener: function (ev, fn) { if (!domListeners[ev]) domListeners[ev] = []; domListeners[ev].push(fn); }
  };
  global.chrome = {
    runtime: {},
    storage: {
      local: {
        get: function (keys, cb) { cb(Object.assign({}, storageData)); },
        set: function (obj, cb) { Object.assign(storageData, obj); if (cb) cb(); }
      }
    }
  };

  require('../extension/js/options.js');
  (domListeners.DOMContentLoaded || []).forEach(function (fn) { fn(); });

  // Invalid regex notice + dismiss control
  patternsEl.value = '[unclosed';
  saveBtn.onclick();
  var errFlash = patCard.querySelector('.flash');
  ok('options invalid regex renders inline .flash.error alert with assertive aria-live', !!errFlash && errFlash.className.indexOf('error') >= 0 && errFlash.getAttribute('role') === 'alert' && errFlash.getAttribute('aria-live') === 'assertive' && errFlash.getAttribute('aria-atomic') === 'true');
  var errDismiss = errFlash && errFlash.querySelector('.btn');
  if (errDismiss && errDismiss.onclick) errDismiss.onclick();
  ok('options dismiss control removes inline .flash notice', patCard.querySelector('.flash') === null);
  ok('options invalid regex does not call native alert', nativeAlertCalled === 0);

  // ReDoS regex notice
  patternsEl.value = '(a+)+';
  saveBtn.onclick();
  var warnFlash = patCard.querySelector('.flash');
  ok('options ReDoS regex renders inline .flash.warning alert', !!warnFlash && warnFlash.className.indexOf('warning') >= 0 && warnFlash.getAttribute('role') === 'alert' && warnFlash.getAttribute('aria-live') === 'assertive');

  // Valid regex save clears error and saves
  patternsEl.value = 'MYCTF\\{[^}]+\\}';
  saveBtn.onclick();
  var okFlash = patCard.querySelector('.flash');
  ok('options valid regex saves and renders polite .flash.success', Array.isArray(storageData.ctfm_patterns) && storageData.ctfm_patterns.length === 1 && !!okFlash && okFlash.className.indexOf('success') >= 0 && okFlash.getAttribute('role') === 'status' && okFlash.getAttribute('aria-live') === 'polite');

  // Invalid dashboard URL notice
  dashUrlEl.value = 'javascript:alert(1)';
  saveDashBtn.onclick();
  var dashErr = dashCard.querySelector('.flash');
  ok('options invalid Dashboard URL renders .flash.error', !!dashErr && dashErr.className.indexOf('error') >= 0);

  // Valid dashboard URL saves
  dashUrlEl.value = 'http://localhost:3000/dashboard/index.html';
  saveDashBtn.onclick();
  var dashOk = dashCard.querySelector('.flash');
  ok('options valid Dashboard URL saves and renders .flash.success', storageData.ctfm_dashboard_url === 'http://localhost:3000/dashboard/index.html' && !!dashOk && dashOk.className.indexOf('success') >= 0);
  ok('options notices never invoke native alert()', nativeAlertCalled === 0);

  /* 12. Simulate extension/js/toolkit.js inline analysis toggles without alert() */
  require('../extension/js/shared/ctf-solver.js');
  require('../extension/js/shared/ctf-challenge-solver.js');
  require('../extension/js/toolkit.js');

  function makeTkNode(tag) {
    var n = new MiniEl(tag);
    n.files = [];
    Object.defineProperty(n, 'innerHTML', {
      configurable: true,
      get: function () { return this._innerHTML; },
      set: function (v) {
        this._innerHTML = String(v);
        if (v === '') { this.children = []; this._text = ''; }
        else if (this._innerHTML.indexOf('<code class="breakall">') >= 0) {
          var c = makeTkNode('code'); c.className = 'breakall';
          var sp = makeTkNode('span'); sp.className = 'muted';
          this.children = [c, sp];
        } else if (this._innerHTML.indexOf('<') === -1) { this._text = this._innerHTML; }
      }
    });
    return n;
  }
  var tkRoot = makeTkNode('div');
  var tkTabs = makeTkNode('div'); tkTabs.id = 'tkTabs';
  var tkBody = makeTkNode('div'); tkBody.id = 'tkBody';
  Object.defineProperty(tkRoot, 'innerHTML', {
    configurable: true,
    get: function () { return this._innerHTML; },
    set: function (v) {
      this._innerHTML = String(v);
      this.children = [tkTabs, tkBody];
    }
  });
  global.document.createElement = function (t) { return makeTkNode(t); };

  return (async function () {
    if (typeof global.initToolkit === 'function') {
      global.initToolkit(tkRoot, { initialText: 'ZmxhZ3t0ZXN0X3Rvb2xraXR9' });
      ok('toolkit sets ARIA tablist and tabpanel roles', tkTabs.getAttribute('role') === 'tablist' && tkBody.getAttribute('role') === 'tabpanel');

      // Question Solver tab -> Show Analysis inline toggle
      var qTabBtn = tkTabs.children.find(function (b) { return b.textContent === 'Question Solver'; });
      if (qTabBtn && qTabBtn.onclick) qTabBtn.onclick();
      var selectedTabs = tkTabs.children.filter(function (b) { return b.getAttribute('aria-selected') === 'true'; });
      ok('toolkit tab selection updates aria-selected on active tab', selectedTabs.length === 1 && selectedTabs[0].textContent === 'Question Solver');
      var qArt = tkBody.querySelector('#qsArtifact');
      if (qArt) qArt.value = 'ZmxhZ3txdWVzdGlvbl90ZXN0fQ==';
      var qSolveBtn = tkBody.querySelectorAll('.btn').find(function (b) { return b.textContent === 'Solve Question'; });
      ok('toolkit Question Solver tab renders Solve Question button', !!qSolveBtn);
      if (qSolveBtn && qSolveBtn.onclick) {
        qSolveBtn.onclick();
        await new Promise(function (r) { setTimeout(r, 25); });
        var qShowBtn = tkBody.querySelectorAll('.btn').find(function (b) { return b.textContent === 'Show Analysis'; });
        ok('Question Solver renders Show Analysis button', !!qShowBtn);
        if (qShowBtn) {
          qShowBtn.onclick();
          ok('Question Solver Show Analysis opens inline JSON pre without alert()', nativeAlertCalled === 0 && qShowBtn.getAttribute('aria-expanded') === 'true' && qShowBtn.textContent === 'Hide Analysis' && !!tkBody.querySelector('.out'));
          var cpJsonBtn = tkBody.querySelectorAll('.btn').find(function (b) { return b.textContent === 'Copy JSON'; });
          ok('inline JSON analysis card includes Copy JSON button', !!cpJsonBtn);
          if (cpJsonBtn) {
            var origNav = global.navigator;
            try {
              Object.defineProperty(global, 'navigator', { value: { clipboard: { writeText: function () { return Promise.reject(new Error('Clipboard denied')); } } }, configurable: true });
            } catch (e) {}
            cpJsonBtn.onclick();
            await new Promise(function (r) { setTimeout(r, 15); });
            ok('Copy JSON surfaces Failed cleanly when clipboard rejects', cpJsonBtn.textContent === 'Failed');
            try {
              Object.defineProperty(global, 'navigator', { value: origNav, configurable: true });
            } catch (e) {}
          }
          qShowBtn.onclick();
          ok('Question Solver Hide Analysis collapses inline JSON cleanly', qShowBtn.getAttribute('aria-expanded') === 'false' && qShowBtn.textContent === 'Show Analysis');
        }
      }

      // Challenge tab -> Show Full Analysis inline toggle
      var cTabBtn = tkTabs.children.find(function (b) { return b.textContent === 'Challenge'; });
      if (cTabBtn && cTabBtn.onclick) cTabBtn.onclick();
      var chalArt = tkBody.querySelector('#chalArtifact');
      if (chalArt) chalArt.value = 'ZmxhZ3t0ZXN0X3Rvb2xraXR9';
      var analyzeBtn = tkBody.querySelectorAll('.btn').find(function (b) { return b.textContent === 'Analyze Challenge'; });
      ok('toolkit Challenge tab renders Analyze Challenge button', !!analyzeBtn);
      if (analyzeBtn && analyzeBtn.onclick) {
        analyzeBtn.onclick();
        await new Promise(function (r) { setTimeout(r, 25); });
        var showFullBtn = tkBody.querySelectorAll('.btn').find(function (b) { return b.textContent === 'Show Full Analysis'; });
        ok('toolkit Challenge analysis renders Show Full Analysis button', !!showFullBtn);
        if (showFullBtn) {
          showFullBtn.onclick();
          var preOut = tkBody.querySelector('.out');
          var expanded = showFullBtn.getAttribute('aria-expanded');
          ok('Show Full Analysis opens inline JSON pre without native alert()', nativeAlertCalled === 0 && expanded === 'true' && showFullBtn.textContent === 'Hide Full Analysis' && !!preOut);
          showFullBtn.onclick();
          ok('Hide Full Analysis collapses inline JSON cleanly', showFullBtn.getAttribute('aria-expanded') === 'false' && showFullBtn.textContent === 'Show Full Analysis');
        }
      }
    }

    global.window = origWindow;
    global.document = origDoc;
    global.chrome = origChrome;
    global.alert = origAlert;
  })();
})().then(function () {
  /* 13. Extension manifest minimal permissions & Live Page Reader checks */
  var manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '../extension/manifest.json'), 'utf8'));
  var perms = manifest.permissions || [];
  ok('manifest.json keeps minimal MV3 permissions only',
    perms.length === 4 &&
    perms.indexOf('contextMenus') >= 0 &&
    perms.indexOf('activeTab') >= 0 &&
    perms.indexOf('scripting') >= 0 &&
    perms.indexOf('storage') >= 0 &&
    !manifest.host_permissions
  );

  var popupHtml2 = fs.readFileSync(path.join(__dirname, '../extension/popup.html'), 'utf8');
  var popupJsSrc = fs.readFileSync(path.join(__dirname, '../extension/js/popup.js'), 'utf8');
  var liveReaderSrc = fs.readFileSync(path.join(__dirname, '../extension/js/live-reader.js'), 'utf8');
  ok('popup.html loads js/live-reader.js', popupHtml2.includes('js/live-reader.js'));
  ok('popup.js and live-reader.js have zero native alert/confirm/prompt', !/\b(alert|confirm|prompt)\s*\(/.test(popupJsSrc) && !/\b(alert|confirm|prompt)\s*\(/.test(liveReaderSrc));
  ok('live-reader.js never accesses document.cookie or localStorage', !/document\.cookie|localStorage|sessionStorage/.test(liveReaderSrc));

  require('../extension/js/live-reader.js');
  var LR = globalThis.CTFLiveReader;
  ok('CTFLiveReader exports expected functions', !!LR && typeof LR.checkReadableUrl === 'function' && typeof LR.extractChallengeContextFromSnapshot === 'function' && typeof LR.buildDashboardLiveUrl === 'function');

  ok('checkReadableUrl allows https challenge page', LR.checkReadableUrl('https://ctf.c3ihub.org/challenges#12').readable === true);
  ok('checkReadableUrl refuses chrome://settings', LR.checkReadableUrl('chrome://settings').readable === false);
  ok('checkReadableUrl refuses edge://flags', LR.checkReadableUrl('edge://flags').readable === false);
  ok('checkReadableUrl refuses about:blank', LR.checkReadableUrl('about:blank').readable === false);
  ok('checkReadableUrl refuses Chrome Web Store', LR.checkReadableUrl('https://chromewebstore.google.com/detail/xyz').readable === false);
  ok('checkReadableUrl refuses file:// without fallback permission', LR.checkReadableUrl('file:///tmp/test.html').readable === false);

  var parsedCtx = LR.extractChallengeContextFromSnapshot({
    pageTitle: 'Challenges | C3iHub IIT Kanpur',
    sourceUrl: 'https://ctf.c3ihub.org/challenges',
    sourceHost: 'ctf.c3ihub.org',
    headings: ['Layer Cake'],
    visibleText: 'Layer Cake\n300 pts · Medium\nDecode the attached archive.\nFlag format: C3i{...}\nHint 1: Check trailing bytes.\nConnect: nc chal.c3ihub.org 9001',
    links: [{ name: 'layer.zip', url: 'https://ctf.c3ihub.org/files/layer.zip' }]
  });
  ok('extractChallengeContextFromSnapshot parses competition and title', parsedCtx.competition.indexOf('C3iHub') >= 0 && parsedCtx.title === 'Layer Cake');
  ok('extractChallengeContextFromSnapshot parses points, difficulty, and flagFormat', parsedCtx.points === '300' && parsedCtx.difficulty === 'Medium' && parsedCtx.flagFormat === 'C3i{...}');
  ok('extractChallengeContextFromSnapshot parses hints, files, and nc target', parsedCtx.hints.length === 1 && parsedCtx.files.length === 1 && parsedCtx.target === 'chal.c3ihub.org:9001');

  var liveDashUrl = LR.buildDashboardLiveUrl('http://127.0.0.1:3000/dashboard/index.html', parsedCtx);
  ok('buildDashboardLiveUrl targets #live?ctx= safely', liveDashUrl.indexOf('http://127.0.0.1:3000/dashboard/index.html#live?ctx=') === 0);
  var safeFallbackUrl = LR.buildDashboardLiveUrl('javascript:alert(1)', parsedCtx);
  ok('buildDashboardLiveUrl rejects non-http dashboard URL', safeFallbackUrl.indexOf('http://localhost:8788/#live?ctx=') === 0);

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
}).catch(function (e) {
  console.error(e);
  process.exit(1);
});