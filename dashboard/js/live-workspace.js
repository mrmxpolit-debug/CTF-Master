/* CTF Master — Live CTF Solving Workspace (#live)
   4-panel competition solving interface:
   Left: Challenge Context | Center: Solving Copilot | Right: Evidence & Flag Verification | Bottom: Technical Workspace
   Runs purely locally using CTFLiveCopilot, CTFCore, CTFMagic, CTFSolver, CTFChallengeSolver, CTFPlaybooks.
*/
'use strict';
(function () {
  var UI = window.UI;
  var Store = window.CTFStore;
  var Copilot = window.CTFLiveCopilot;
  var C = window.CTFCore;

  var LIVE_STORAGE_KEY = 'ctfm_live_v1';

  var defaultState = function () {
    return {
      context: {
        competition: '',
        title: '',
        description: '',
        category: '',
        difficulty: '',
        points: '',
        flagFormat: '',
        hints: [],
        files: [],
        codeBlocks: [],
        artifact: '',
        target: '',
        sourceUrl: '',
        sourceHost: '',
        extractedAt: '',
        rawText: ''
      },
      fileAnalyses: [],
      completedSteps: {},
      manualCandidates: [],
      statusOverrides: {},
      history: [],
      lastImport: null,
      activeTechTab: 'outputs'
    };
  };

  function loadSession() {
    try {
      var raw = window.localStorage ? window.localStorage.getItem(LIVE_STORAGE_KEY) : null;
      if (!raw) return defaultState();
      var parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object') return defaultState();
      var st = defaultState();
      if (parsed.context && Copilot) st.context = Copilot.normalizeContext(parsed.context);
      if (Array.isArray(parsed.fileAnalyses)) st.fileAnalyses = parsed.fileAnalyses.slice(0, 10);
      if (parsed.completedSteps && typeof parsed.completedSteps === 'object') st.completedSteps = parsed.completedSteps;
      if (Array.isArray(parsed.manualCandidates)) st.manualCandidates = parsed.manualCandidates.slice(0, 40);
      if (parsed.statusOverrides && typeof parsed.statusOverrides === 'object') st.statusOverrides = parsed.statusOverrides;
      if (Array.isArray(parsed.history)) st.history = parsed.history.slice(0, 60);
      if (parsed.lastImport && typeof parsed.lastImport === 'object') st.lastImport = parsed.lastImport;
      if (typeof parsed.activeTechTab === 'string') st.activeTechTab = parsed.activeTechTab;
      return st;
    } catch (e) {
      return defaultState();
    }
  }

  function saveSession(st) {
    try {
      if (!window.localStorage) return;
      var compact = Object.assign({}, st, {
        // Keep stored file analyses compact (skip massive raw string arrays if huge)
        fileAnalyses: (st.fileAnalyses || []).map(function (fa) {
          return Object.assign({}, fa, { strings: (fa.strings || []).slice(0, 80) });
        })
      });
      window.localStorage.setItem(LIVE_STORAGE_KEY, JSON.stringify(compact));
    } catch (e) {}
  }

  function pushHistory(st, action, detail) {
    st.history = st.history || [];
    st.history.unshift({
      ts: new Date().toISOString(),
      action: String(action || 'update'),
      detail: String(detail || '')
    });
    if (st.history.length > 50) st.history = st.history.slice(0, 50);
  }

  function statusBadgeClass(status) {
    if (status === 'Verified by competition platform') return 's-verified';
    if (status === 'Evidence supported') return 's-evidence';
    if (status === 'Format checked') return 's-format';
    return 's-candidate';
  }

  function cardStatusClass(status) {
    if (status === 'Verified by competition platform') return 'status-verified';
    if (status === 'Evidence supported') return 'status-evidence';
    return '';
  }

  window.CTFViews.live = function (main, queryStr) {
    if (!Copilot) {
      main.appendChild(UI.el('p', 'bad', 'CTFLiveCopilot library is not loaded.'));
      return;
    }

    var state = loadSession();

    // Check if incoming query string carries context from Browser Extension Live Page Reader
    if (queryStr && queryStr.indexOf('ctx=') >= 0) {
      var imported = Copilot.parseImportedContext(queryStr);
      if (imported.ok) {
        state.context = imported.context;
        state.completedSteps = {};
        state.statusOverrides = {};
        state.lastImport = {
          mode: imported.context.importMode === 'auto' ? 'auto' : 'extension',
          title: imported.context.title || 'Challenge',
          competition: imported.context.competition || '',
          extractedAt: imported.context.extractedAt || new Date().toISOString(),
          codeBlocksCount: (imported.context.codeBlocks || []).length,
          filesCount: (imported.context.files || []).length,
          hintsCount: (imported.context.hints || []).length
        };
        pushHistory(state, 'extension-import', 'Loaded visible challenge context for "' + (imported.context.title || 'Untitled') + '" from Live Challenge Reader.');
        saveSession(state);
        if (typeof history !== 'undefined' && typeof history.replaceState === 'function') {
          try { history.replaceState(null, '', '#live'); } catch (e) {}
        }
        if (UI.showSuccess) {
          UI.showSuccess((state.lastImport.mode === 'auto' ? 'Auto-imported "' : 'Imported "') + (imported.context.title || 'Challenge') + '" into Live Workspace.');
        }
      } else if (UI.showWarning) {
        UI.showWarning(imported.error || 'Could not parse imported challenge context.');
      }
    }

    main.appendChild(UI.el('h1', '', 'Live CTF Workspace'));
    main.appendChild(UI.el('p', 'sub', 'Four-panel local challenge workspace for live CTF competitions — context intake, deterministic solving copilot, evidence verification, and technical inspection.'));

    var customPatterns = (Store && Store.data && Array.isArray(Store.data.patterns))
      ? Store.data.patterns.map(function (p) { try { return new RegExp(p, 'gi'); } catch (e) { return null; } }).filter(Boolean)
      : [];

    var analysis = Copilot.analyzeContext(state.context, {
      fileAnalyses: state.fileAnalyses,
      customPatterns: customPatterns
    });

    function reAnalyze(reason) {
      if (reason) pushHistory(state, 'analyze', reason);
      saveSession(state);
      analysis = Copilot.analyzeContext(state.context, {
        fileAnalyses: state.fileAnalyses,
        customPatterns: customPatterns
      });
      renderWorkspace();
    }

    // Top bar
    var topbar = UI.el('div', 'live-topbar');
    var note = UI.el('div', 'live-engine-note');
    note.textContent = analysis.engineNotice;
    topbar.appendChild(note);

    var topBtns = UI.el('div', 'btnrow');
    topBtns.style.margin = '0';

    var runBtn = UI.el('button', 'btn primary btn-sm', 'Re-run Analysis');
    runBtn.type = 'button';
    runBtn.id = 'liveRunBtn';
    runBtn.onclick = function () { reAnalyze('Manual local copilot re-analysis triggered.'); };

    var importBtn = UI.el('button', 'btn btn-sm', 'Import Context / JSON');
    importBtn.type = 'button';
    importBtn.id = 'liveImportBtn';
    importBtn.onclick = openImportModal;

    var saveTrackerBtn = UI.el('button', 'btn btn-sm', 'Save to Tracker');
    saveTrackerBtn.type = 'button';
    saveTrackerBtn.id = 'liveSaveTrackerBtn';
    saveTrackerBtn.onclick = saveToTracker;

    var clearBtn = UI.el('button', 'btn danger btn-sm', 'Clear Session');
    clearBtn.type = 'button';
    clearBtn.id = 'liveClearBtn';
    clearBtn.onclick = function () {
      UI.showConfirmDialog({
        title: 'Clear Live Workspace session',
        message: 'Clear the current challenge context, attached file summaries, and candidate flags in this Live Workspace? Saved Challenge Tracker entries are not affected.',
        confirmLabel: 'Clear workspace',
        danger: true
      }).then(function (yes) {
        if (!yes) return;
        state = defaultState();
        saveSession(state);
        reAnalyze();
        if (UI.showSuccess) UI.showSuccess('Live Workspace cleared.');
      });
    };

    topBtns.appendChild(runBtn);
    topBtns.appendChild(importBtn);
    topBtns.appendChild(saveTrackerBtn);
    topBtns.appendChild(clearBtn);
    topbar.appendChild(topBtns);
    main.appendChild(topbar);

    var bannerSlot = UI.el('div');
    bannerSlot.id = 'liveImportBannerSlot';
    main.appendChild(bannerSlot);

    var loadingBar = UI.el('div', 'live-loading-bar');
    loadingBar.id = 'liveLoadingBar';
    loadingBar.style.display = 'none';
    if (loadingBar.setAttribute) loadingBar.setAttribute('role', 'status');
    loadingBar.textContent = 'Analyzing local context and artifacts...';
    main.appendChild(loadingBar);

    var areaNav = UI.el('div', 'live-area-nav');
    areaNav.id = 'liveAreaNav';
    if (areaNav.setAttribute) {
      areaNav.setAttribute('role', 'navigation');
      areaNav.setAttribute('aria-label', 'Live Workspace sections');
    }
    main.appendChild(areaNav);

    var grid = UI.el('div', 'live-grid');
    var bottomWrap = UI.el('div', 'live-bottom');
    main.appendChild(grid);
    main.appendChild(bottomWrap);

    function openImportModal() {
      var wrap = UI.el('div');
      wrap.appendChild(UI.el('p', 'muted', 'Paste extracted Extension Context JSON, a #live?ctx=... link, or raw visible challenge page text.'));
      var ta = document.createElement('textarea');
      ta.rows = 8;
      ta.placeholder = '{"title":"Challenge","competition":"C3iHub","description":"...","flagFormat":"C3i{...}"}';
      wrap.appendChild(ta);
      var actions = UI.el('div', 'btnrow confirm-actions');
      var cancel = UI.el('button', 'btn', 'Cancel');
      cancel.type = 'button';
      var apply = UI.el('button', 'btn primary', 'Load into Workspace');
      apply.type = 'button';
      actions.appendChild(cancel);
      actions.appendChild(apply);
      wrap.appendChild(actions);

      var modal = UI.showModal({
        title: 'Import Challenge Context',
        content: wrap,
        initialFocus: ta
      });
      cancel.onclick = function () { modal.close(); };
      apply.onclick = function () {
        var res = Copilot.parseImportedContext(ta.value);
        if (!res.ok) {
          if (UI.showError) UI.showError(res.error);
          return;
        }
        state.context = res.context;
        state.completedSteps = {};
        state.statusOverrides = {};
        modal.close();
        reAnalyze('Imported challenge context via modal.');
        if (UI.showSuccess) UI.showSuccess('Context loaded and analyzed.');
      };
    }

    function saveToTracker() {
      var ctx = state.context;
      if (!ctx.title && !ctx.description && !ctx.artifact) {
        if (UI.showWarning) UI.showWarning('Add a challenge title or description before saving to Challenge Tracker.');
        return;
      }
      var mergedCands = getAllCandidates();
      var verified = mergedCands.find(function (c) { return c.status === 'Verified by competition platform'; });
      var chosen = verified || mergedCands[0] || null;
      var legacyCat = Copilot.CATEGORY_TO_LEGACY[analysis.category] || 'Misc';
      var diff = (['Easy', 'Medium', 'Hard', 'Master'].indexOf(ctx.difficulty) >= 0) ? ctx.difficulty : 'Medium';
      var status = verified ? 'solved' : 'progress';
      var notesParts = [];
      if (ctx.description) notesParts.push(ctx.description.slice(0, 1500));
      if (ctx.flagFormat) notesParts.push('Flag format: ' + ctx.flagFormat);
      if (analysis.evidence.length) {
        notesParts.push('Observed evidence:\n- ' + analysis.evidence.slice(0, 5).map(function (e) { return e.source + ': ' + e.value; }).join('\n- '));
      }
      Store.addChallenge({
        title: ctx.title || 'Live Challenge',
        event: ctx.competition || '',
        category: legacyCat,
        difficulty: diff,
        status: status,
        url: ctx.sourceUrl || '',
        flag: chosen ? chosen.value : '',
        notes: notesParts.join('\n\n')
      });
      pushHistory(state, 'tracker-save', 'Saved "' + (ctx.title || 'Live Challenge') + '" to Challenge Tracker (' + status + ').');
      saveSession(state);
      if (UI.showSuccess) UI.showSuccess('Saved challenge to Challenge Tracker.');
    }

    function getAllCandidates() {
      var seen = {};
      var combined = [];
      (analysis.candidates || []).forEach(function (c) {
        seen[c.value] = true;
        var override = state.statusOverrides[c.value];
        var copy = Object.assign({}, c);
        if (override && Copilot.FLAG_STATUSES.indexOf(override) >= 0) {
          copy.status = override;
          copy.verifiedByUser = (override === 'Verified by competition platform');
        }
        combined.push(copy);
      });
      (state.manualCandidates || []).forEach(function (mc) {
        if (!mc || !mc.value || seen[mc.value]) return;
        seen[mc.value] = true;
        var ver = Copilot.evaluateCandidateVerification(mc.value, state.context, mc.supportingEvidence || 'Manually added flag candidate');
        var override = state.statusOverrides[mc.value];
        var stVal = (override && Copilot.FLAG_STATUSES.indexOf(override) >= 0) ? override : ver.status;
        combined.push({
          id: mc.id || ('manual-' + combined.length),
          value: mc.value,
          source: mc.source || 'Manual candidate entry',
          supportingEvidence: mc.supportingEvidence || 'Added by user for format verification',
          formatCheck: ver.formatCheck,
          status: stVal,
          confidence: ver.confidence,
          confidenceScore: ver.confidenceScore,
          confidenceReason: ver.confidenceReason,
          verifiedByUser: stVal === 'Verified by competition platform',
          checklist: [
            { label: 'Matches expected flag format', checked: ver.formatCheck.matches },
            { label: 'Backed by reproducible decode/file evidence', checked: stVal === 'Evidence supported' || stVal === 'Verified by competition platform' },
            { label: 'Submitted & accepted on competition platform', checked: stVal === 'Verified by competition platform' }
          ]
        });
      });
      return combined;
    }

    function renderWorkspace() {
      bannerSlot.innerHTML = '';
      areaNav.innerHTML = '';
      grid.innerHTML = '';
      bottomWrap.innerHTML = '';

      if (state.context && (state.context.extractedAt || state.lastImport)) {
        var b = UI.el('div', 'live-import-banner');
        b.id = 'liveImportBanner';
        var leftMeta = UI.el('div');
        var modeLbl = (state.lastImport && state.lastImport.mode === 'auto') ? 'Auto-imported from extension' : 'Imported challenge context';
        var titleLbl = state.context.title || 'Untitled Challenge';
        leftMeta.appendChild(UI.el('strong', '', UI.esc(modeLbl) + ': ' + UI.esc(titleLbl)));
        var subParts = [];
        if (state.context.competition) subParts.push(state.context.competition);
        if (state.context.points) subParts.push(state.context.points + ' pts');
        if ((state.context.files || []).length) subParts.push(state.context.files.length + ' file(s)');
        if ((state.context.codeBlocks || []).length) subParts.push(state.context.codeBlocks.length + ' code block(s)');
        if ((state.context.hints || []).length) subParts.push(state.context.hints.length + ' hint(s)');
        if (state.context.extractedAt) subParts.push('Captured ' + String(state.context.extractedAt).slice(11, 19) + ' UTC');
        var metaSpan = UI.el('div', 'live-import-meta', subParts.join(' · ') || 'Local copilot analysis ready');
        leftMeta.appendChild(metaSpan);
        b.appendChild(leftMeta);

        if (state.context.sourceUrl) {
          var srcSpan = UI.el('span', 'live-import-meta');
          srcSpan.textContent = 'Source: ' + state.context.sourceUrl;
          b.appendChild(srcSpan);
        }
        bannerSlot.appendChild(b);
      }

      var liveCands = getAllCandidates();
      var copSteps = (analysis.strategy && analysis.strategy.steps) || [];
      var copDone = copSteps.filter(function (s) { return !!state.completedSteps[s.id]; }).length;
      var areaDefs = [
        { targetId: 'liveContextPanel', title: '1. Challenge Context', stat: (state.context.title ? 'Loaded' : 'Empty') + ((state.fileAnalyses || []).length ? ' · ' + state.fileAnalyses.length + ' file' : '') },
        { targetId: 'liveCopilotPanel', title: '2. Solving Copilot', stat: analysis.category + ' · ' + copDone + '/' + copSteps.length },
        { targetId: 'liveEvidencePanel', title: '3. Evidence & Verification', stat: liveCands.length + ' cand · ' + analysis.evidence.length + ' ev' },
        { targetId: 'liveTechnicalPanel', title: '4. Technical Workspace', stat: analysis.toolRuns.length + ' runs · ' + analysis.extractedStrings.length + ' str' }
      ];
      areaDefs.forEach(function (ad) {
        var btn = UI.el('button', 'live-area-btn');
        btn.type = 'button';
        btn.appendChild(UI.el('span', 'live-area-title', ad.title));
        btn.appendChild(UI.el('span', 'live-area-count', ad.stat));
        btn.onclick = function () {
          var el = document.getElementById(ad.targetId);
          if (el && typeof el.scrollIntoView === 'function') {
            el.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }
        };
        areaNav.appendChild(btn);
      });

      /* ================================================================
         1. LEFT PANEL — CHALLENGE CONTEXT
         ================================================================ */
      var left = UI.el('section', 'live-panel live-panel-context');
      left.id = 'liveContextPanel';
      var lHead = UI.el('div', 'live-panel-head');
      lHead.appendChild(UI.el('h2', '', '1. Challenge Context'));
      lHead.appendChild(UI.el('span', 'live-panel-tag', state.context.extractedAt ? 'Captured' : 'Local Draft'));
      left.appendChild(lHead);

      var ctx = state.context;

      function bindField(key, el) {
        el.value = ctx[key] || '';
        el.oninput = function () {
          state.context[key] = el.value;
          saveSession(state);
        };
        el.onchange = function () {
          state.context[key] = el.value;
          saveSession(state);
        };
        return el;
      }

      var compIn = bindField('competition', document.createElement('input'));
      compIn.placeholder = 'e.g. C3iHub IIT Kanpur, HCL, DSCI';
      var titleIn = bindField('title', document.createElement('input'));
      titleIn.placeholder = 'Challenge title';

      var catSel = document.createElement('select');
      catSel.id = 'liveCategorySelect';
      catSel.appendChild(new Option('Auto-detect category', ''));
      Copilot.LIVE_CATEGORIES.forEach(function (c) { catSel.appendChild(new Option(c, c)); });
      catSel.value = ctx.category || '';
      catSel.onchange = function () {
        state.context.category = catSel.value;
        reAnalyze('Category updated to ' + (catSel.value || 'Auto-detect') + '.');
      };

      var diffSel = document.createElement('select');
      ['', 'Easy', 'Medium', 'Hard', 'Master'].forEach(function (d) {
        diffSel.appendChild(new Option(d || 'Unspecified', d));
      });
      diffSel.value = ctx.difficulty || '';
      diffSel.onchange = function () { state.context.difficulty = diffSel.value; saveSession(state); };

      var ptsIn = bindField('points', document.createElement('input'));
      ptsIn.placeholder = 'e.g. 250';
      var fmtIn = bindField('flagFormat', document.createElement('input'));
      fmtIn.placeholder = 'e.g. C3i{...} or HCL{...}';
      var targetIn = bindField('target', document.createElement('input'));
      targetIn.placeholder = 'http://host:port or nc host 1337';

      var descTa = document.createElement('textarea');
      descTa.rows = 4;
      descTa.placeholder = 'Paste visible challenge description...';
      bindField('description', descTa);

      var hintsTa = document.createElement('textarea');
      hintsTa.rows = 2;
      hintsTa.placeholder = 'One hint per line (optional)';
      hintsTa.value = (ctx.hints || []).join('\n');
      hintsTa.oninput = function () {
        state.context.hints = hintsTa.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        saveSession(state);
      };

      var artTa = document.createElement('textarea');
      artTa.rows = 3;
      artTa.placeholder = 'Paste ciphertext, hash, JWT, hex, or suspicious string...';
      bindField('artifact', artTa);

      left.appendChild(UI.fld('Competition', compIn));
      left.appendChild(UI.fld('Challenge Title', titleIn));
      var gCat = UI.el('div', 'grid2');
      gCat.appendChild(UI.fld('Category', catSel));
      gCat.appendChild(UI.fld('Difficulty', diffSel));
      left.appendChild(gCat);

      var gMeta = UI.el('div', 'grid2');
      gMeta.appendChild(UI.fld('Points', ptsIn));
      gMeta.appendChild(UI.fld('Expected Flag Format', fmtIn));
      left.appendChild(gMeta);

      left.appendChild(UI.fld('Target Endpoint / URL', targetIn));
      left.appendChild(UI.fld('Description', descTa));
      left.appendChild(UI.fld('Hints', hintsTa));
      left.appendChild(UI.fld('Ciphertext / Artifact', artTa));

      // Supplied / Attached files
      var fileSec = UI.el('div', 'live-section');
      fileSec.appendChild(UI.el('h3', '', 'Supplied & Attached Files'));
      if (ctx.files && ctx.files.length) {
        var ul = UI.el('ul', 'hits');
        ctx.files.forEach(function (f) {
          var li = UI.el('li');
          li.appendChild(UI.el('code', '', UI.esc(f.name)));
          if (f.url) li.appendChild(UI.el('span', 'muted', '(linked from challenge page)'));
          ul.appendChild(li);
        });
        fileSec.appendChild(ul);
      }
      if (state.fileAnalyses && state.fileAnalyses.length) {
        var ful = UI.el('ul', 'hits');
        state.fileAnalyses.forEach(function (fa, idx) {
          var li = UI.el('li');
          var typ = (fa.detectedTypes && fa.detectedTypes[0]) ? fa.detectedTypes[0].name : 'Raw';
          li.appendChild(UI.el('code', '', UI.esc(fa.name)));
          li.appendChild(UI.el('span', 'muted', fa.size + 'B · ' + typ));
          var rm = UI.el('button', 'btn btn-xs ghost', 'Remove');
          rm.type = 'button';
          rm.onclick = function () {
            state.fileAnalyses.splice(idx, 1);
            reAnalyze('Removed attached file "' + fa.name + '".');
          };
          li.appendChild(rm);
          ful.appendChild(li);
        });
        fileSec.appendChild(ful);
      }

      var fileInput = document.createElement('input');
      fileInput.type = 'file';
      fileInput.multiple = true;
      fileInput.style.display = 'none';
      var attachBtn = UI.el('button', 'btn btn-sm', 'Attach File for Local Analysis');
      attachBtn.type = 'button';
      attachBtn.onclick = function () { fileInput.click(); };
      fileInput.onchange = function () {
        var files = Array.prototype.slice.call(fileInput.files || []);
        fileInput.value = '';
        if (!files.length) return;
        loadingBar.textContent = 'Reading ' + files.length + ' local challenge file(s)...';
        loadingBar.style.display = 'flex';
        Promise.all(files.map(function (file) {
          return new Promise(function (resolve) {
            var reader = new FileReader();
            reader.onload = function () {
              var bytes = new Uint8Array(reader.result || new ArrayBuffer(0));
              resolve(Copilot.summarizeFileBytes(file.name, bytes));
            };
            reader.onerror = function () { resolve(null); };
            reader.readAsArrayBuffer(file);
          });
        })).then(function (summaries) {
          loadingBar.style.display = 'none';
          summaries.filter(Boolean).forEach(function (sum) {
            state.fileAnalyses.push(sum);
          });
          reAnalyze('Attached and inspected ' + summaries.filter(Boolean).length + ' local file(s).');
        });
      };

      var ctxRow = UI.el('div', 'btnrow');
      ctxRow.appendChild(attachBtn);
      ctxRow.appendChild(fileInput);

      var pasteBtn = UI.el('button', 'btn btn-sm', 'Paste Clipboard');
      pasteBtn.type = 'button';
      pasteBtn.onclick = function () {
        if (!navigator.clipboard || !navigator.clipboard.readText) {
          if (UI.showWarning) UI.showWarning('Clipboard read unavailable here — paste directly into Description or Artifact.');
          return;
        }
        navigator.clipboard.readText().then(function (txt) {
          if (!txt) return;
          var parsed = Copilot.parseImportedContext(txt);
          if (parsed.ok) {
            state.context = Object.assign({}, state.context, parsed.context);
            reAnalyze('Loaded clipboard content into Challenge Context.');
          }
        }, function () {
          if (UI.showWarning) UI.showWarning('Clipboard read permission denied — paste manually instead.');
        });
      };
      ctxRow.appendChild(pasteBtn);
      fileSec.appendChild(ctxRow);
      left.appendChild(fileSec);

      // Captured code blocks (from automatic or manual page reader)
      if (ctx.codeBlocks && ctx.codeBlocks.length) {
        var cbSec = UI.el('div', 'live-section');
        cbSec.appendChild(UI.el('h3', '', 'Captured Code Blocks (' + ctx.codeBlocks.length + ')'));
        ctx.codeBlocks.forEach(function (blk, idx) {
          var wrap = UI.el('div', 'live-code-block');
          var bar = UI.el('div', 'btnrow');
          bar.style.margin = '0';
          bar.appendChild(UI.el('span', 'muted', 'Snippet #' + (idx + 1)));
          var useArtBtn = UI.el('button', 'btn btn-xs', 'Send to Artifact');
          useArtBtn.type = 'button';
          useArtBtn.onclick = function () {
            state.context.artifact = blk;
            reAnalyze('Loaded code snippet #' + (idx + 1) + ' into Artifact.');
          };
          bar.appendChild(useArtBtn);
          bar.appendChild(UI.copyBtn(blk));
          wrap.appendChild(bar);
          wrap.appendChild(UI.pre(blk, '120px'));
          cbSec.appendChild(wrap);
        });
        left.appendChild(cbSec);
      }

      grid.appendChild(left);

      /* ================================================================
         2. CENTER PANEL — SOLVING COPILOT
         ================================================================ */
      var center = UI.el('section', 'live-panel live-panel-copilot');
      center.id = 'liveCopilotPanel';
      var cHead = UI.el('div', 'live-panel-head');
      cHead.appendChild(UI.el('h2', '', '2. Solving Copilot'));
      cHead.appendChild(UI.el('span', 'live-panel-tag', analysis.category));
      center.appendChild(cHead);

      // Understanding & Category Signals
      var undP = UI.el('p', '');
      undP.style.margin = '0 0 8px';
      undP.textContent = analysis.understanding;
      center.appendChild(undP);

      if (analysis.categorySignals && analysis.categorySignals.length) {
        var sigP = UI.el('p', 'muted');
        sigP.style.margin = '0 0 8px';
        sigP.textContent = 'Classification signals: ' + analysis.categorySignals.join(' | ');
        center.appendChild(sigP);
      }

      // Missing Information Gaps
      if (analysis.missingInfo && analysis.missingInfo.length) {
        var gapSec = UI.el('div', 'live-section');
        gapSec.appendChild(UI.el('h3', '', 'Missing Information & Prompts'));
        analysis.missingInfo.forEach(function (g) {
          var box = UI.el('div', 'live-gap-item ' + (g.severity === 'high' ? 'high' : ''));
          box.appendChild(UI.el('strong', '', UI.esc(g.label)));
          box.appendChild(document.createTextNode(g.prompt + ' (' + g.why + ')'));
          gapSec.appendChild(box);
        });
        center.appendChild(gapSec);
      }

      // Strategy & Step-by-Step Plan with Progress
      var stratSec = UI.el('div', 'live-section');
      var steps = (analysis.strategy && analysis.strategy.steps) || [];
      var doneCount = steps.filter(function (s) { return !!state.completedSteps[s.id]; }).length;
      stratSec.appendChild(UI.el('h3', '', 'Solving Strategy · ' + doneCount + '/' + steps.length + ' steps'));
      var stratSum = UI.el('p', 'muted');
      stratSum.style.margin = '0 0 8px';
      stratSum.textContent = analysis.strategy.summary;
      stratSec.appendChild(stratSum);

      var progBar = UI.el('div', 'bar small');
      var progPct = steps.length ? Math.round((doneCount / steps.length) * 100) : 0;
      progBar.innerHTML = '<i style="width:' + progPct + '%"></i>';
      stratSec.appendChild(progBar);

      var stepList = UI.el('div');
      stepList.style.marginTop = '8px';
      steps.forEach(function (step) {
        var row = UI.el('label', 'live-step-row');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = !!state.completedSteps[step.id];
        cb.onchange = function () {
          state.completedSteps[step.id] = cb.checked;
          saveSession(state);
          renderWorkspace();
        };
        var txtWrap = UI.el('div');
        var titleSpan = UI.el('span', cb.checked ? 'done-step' : '');
        titleSpan.textContent = step.title;
        var detSpan = UI.el('span', 'live-step-meta');
        detSpan.textContent = step.detail + (step.toolHint ? ' · Tool: ' + step.toolHint : '');
        txtWrap.appendChild(titleSpan);
        txtWrap.appendChild(detSpan);
        row.appendChild(cb);
        row.appendChild(txtWrap);
        stepList.appendChild(row);
      });
      stratSec.appendChild(stepList);
      center.appendChild(stratSec);

      // Suggested Commands & Follow-Up Questions
      if (analysis.strategy.commands && analysis.strategy.commands.length) {
        var cmdSec = UI.el('div', 'live-section');
        cmdSec.appendChild(UI.el('h3', '', 'Recommended CLI Checks'));
        analysis.strategy.commands.forEach(function (cmdObj) {
          var row = UI.el('div', 'kv');
          var code = UI.el('code', 'breakall');
          code.textContent = cmdObj.cmd;
          row.appendChild(code);
          row.appendChild(UI.copyBtn(cmdObj.cmd));
          cmdSec.appendChild(row);
        });
        center.appendChild(cmdSec);
      }

      if (analysis.followUpQuestions && analysis.followUpQuestions.length) {
        var fqSec = UI.el('div', 'live-section');
        fqSec.appendChild(UI.el('h3', '', 'Follow-up Questions & Clues'));
        var qUl = UI.el('ul', 'hits');
        analysis.followUpQuestions.forEach(function (q) {
          var li = UI.el('li');
          li.textContent = q;
          qUl.appendChild(li);
        });
        fqSec.appendChild(qUl);

        var clueIn = document.createElement('input');
        clueIn.type = 'text';
        clueIn.placeholder = 'Add clue, key, decoded snippet, or observation...';
        var addClueBtn = UI.el('button', 'btn btn-sm', 'Apply Clue & Re-analyze');
        addClueBtn.type = 'button';
        addClueBtn.onclick = function () {
          var val = clueIn.value.trim();
          if (!val) return;
          state.context.hints = (state.context.hints || []).concat([val]);
          if (!state.context.artifact && val.length >= 6) state.context.artifact = val;
          reAnalyze('Applied follow-up clue: "' + val.slice(0, 60) + '".');
        };
        var clueRow = UI.el('div', 'btnrow');
        clueRow.appendChild(clueIn);
        clueRow.appendChild(addClueBtn);
        fqSec.appendChild(clueRow);
        center.appendChild(fqSec);
      }

      grid.appendChild(center);

      /* ================================================================
         3. RIGHT PANEL — EVIDENCE & FLAG VERIFICATION
         ================================================================ */
      var right = UI.el('section', 'live-panel live-panel-evidence');
      right.id = 'liveEvidencePanel';
      var rHead = UI.el('div', 'live-panel-head');
      rHead.appendChild(UI.el('h2', '', '3. Evidence & Verification'));
      var candidates = getAllCandidates();
      rHead.appendChild(UI.el('span', 'live-panel-tag', candidates.length + ' candidate(s)'));
      right.appendChild(rHead);

      // Manual candidate test input
      var addCandRow = UI.el('div', 'btnrow');
      addCandRow.style.marginTop = '0';
      var manualFlagIn = document.createElement('input');
      manualFlagIn.type = 'text';
      manualFlagIn.id = 'liveManualCandidateInput';
      manualFlagIn.placeholder = 'Test candidate flag (e.g. C3i{...})';
      var addCandBtn = UI.el('button', 'btn btn-sm', 'Check Candidate');
      addCandBtn.type = 'button';
      addCandBtn.onclick = function () {
        var val = manualFlagIn.value.trim();
        if (!val) return;
        state.manualCandidates.push({
          id: 'mc-' + Date.now().toString(36),
          value: val,
          source: 'User manual candidate',
          supportingEvidence: 'Submitted to format & evidence checker by user'
        });
        pushHistory(state, 'candidate-add', 'Checked manual flag candidate "' + val + '".');
        saveSession(state);
        renderWorkspace();
      };
      addCandRow.appendChild(manualFlagIn);
      addCandRow.appendChild(addCandBtn);
      right.appendChild(addCandRow);

      if (!candidates.length) {
        var noCand = UI.el('p', 'muted');
        noCand.textContent = 'No flag candidates identified yet. Attach files, paste encoded artifacts, or test a manual candidate above.';
        right.appendChild(noCand);
      } else {
        candidates.forEach(function (cand) {
          var box = UI.el('div', 'live-cand-item ' + cardStatusClass(cand.status));
          var top = UI.el('div', 'live-cand-top');
          var stSpan = UI.el('span', 'live-status-text ' + statusBadgeClass(cand.status), cand.status);
          top.appendChild(stSpan);
          top.appendChild(UI.el('span', 'muted', cand.confidence));
          box.appendChild(top);

          var codeRow = UI.el('div', 'kv');
          var code = UI.el('code', 'breakall');
          code.textContent = cand.value;
          codeRow.appendChild(code);
          codeRow.appendChild(UI.copyBtn(cand.value, 'Copy Flag'));
          box.appendChild(codeRow);

          var evP = UI.el('p', 'muted');
          evP.style.margin = '4px 0';
          evP.textContent = 'Source: ' + cand.source + ' — ' + cand.supportingEvidence;
          box.appendChild(evP);

          var fmtP = UI.el('p', cand.formatCheck.matches ? 'good' : 'warn');
          fmtP.style.margin = '4px 0';
          fmtP.style.fontSize = '12px';
          fmtP.textContent = cand.formatCheck.reason;
          box.appendChild(fmtP);

          var reasonP = UI.el('p', 'muted');
          reasonP.style.margin = '4px 0 8px';
          reasonP.style.fontSize = '12px';
          reasonP.textContent = cand.confidenceReason;
          box.appendChild(reasonP);

          // Explicit user-controlled verification status selector
          var selRow = UI.el('div', 'btnrow');
          var stSel = document.createElement('select');
          if (stSel.setAttribute) stSel.setAttribute('aria-label', 'Verification status for ' + cand.value);
          Copilot.FLAG_STATUSES.forEach(function (sName) {
            stSel.appendChild(new Option(sName, sName));
          });
          stSel.value = cand.status;
          stSel.onchange = function () {
            var res = Copilot.updateFlagStatus(cand, stSel.value, { userConfirmed: true });
            if (res.ok) {
              state.statusOverrides[cand.value] = stSel.value;
              pushHistory(state, 'verify-status', 'Marked "' + cand.value + '" as "' + stSel.value + '".');
              saveSession(state);
              renderWorkspace();
            }
          };

          var verifyBtn = UI.el('button', cand.status === 'Verified by competition platform' ? 'btn btn-xs' : 'btn primary btn-xs',
            cand.status === 'Verified by competition platform' ? 'Verified on Platform' : 'Confirm Platform Verified'
          );
          verifyBtn.type = 'button';
          verifyBtn.disabled = cand.status === 'Verified by competition platform';
          verifyBtn.onclick = function () {
            var res = Copilot.updateFlagStatus(cand, 'Verified by competition platform', { userConfirmed: true });
            if (res.ok) {
              state.statusOverrides[cand.value] = 'Verified by competition platform';
              pushHistory(state, 'platform-verified', 'User confirmed "' + cand.value + '" accepted by competition platform.');
              saveSession(state);
              renderWorkspace();
              if (UI.showSuccess) UI.showSuccess('Flag marked Verified by competition platform.');
            }
          };

          selRow.appendChild(stSel);
          selRow.appendChild(verifyBtn);
          box.appendChild(selRow);
          right.appendChild(box);
        });
      }

      // Observed Evidence section
      var evSec = UI.el('div', 'live-section');
      evSec.appendChild(UI.el('h3', '', 'Collected Evidence (' + analysis.evidence.length + ')'));
      if (!analysis.evidence.length) {
        evSec.appendChild(UI.el('p', 'muted', 'No decoded or extracted evidence recorded yet.'));
      } else {
        var evUl = UI.el('ul', 'hits');
        analysis.evidence.slice(0, 12).forEach(function (ev) {
          var li = UI.el('li');
          li.appendChild(UI.el('b', '', UI.esc(ev.source)));
          var valCode = UI.el('code', 'breakall');
          valCode.textContent = String(ev.value).slice(0, 140);
          li.appendChild(valCode);
          evUl.appendChild(li);
        });
        evSec.appendChild(evUl);
      }
      right.appendChild(evSec);

      grid.appendChild(right);

      /* ================================================================
         4. BOTTOM PANEL — TECHNICAL WORKSPACE
         ================================================================ */
      var bottomCard = UI.el('section', 'card');
      bottomCard.id = 'liveTechnicalPanel';
      var bHead = UI.el('div', 'live-panel-head');
      bHead.appendChild(UI.el('h2', '', '4. Technical Workspace'));
      bHead.appendChild(UI.el('span', 'live-panel-tag',
        analysis.toolRuns.length + ' tool runs · ' + analysis.extractedStrings.length + ' strings'
      ));
      bottomCard.appendChild(bHead);

      var tabs = UI.el('div', 'tk-tabs');
      if (tabs.setAttribute) {
        tabs.setAttribute('role', 'tablist');
        tabs.setAttribute('aria-label', 'Technical workspace views');
      }
      var tabBody = UI.el('div');
      if (tabBody.setAttribute) tabBody.setAttribute('role', 'tabpanel');

      var TECH_TABS = [
        { id: 'outputs', label: 'Decoder & Tool Outputs (' + analysis.toolRuns.length + ')' },
        { id: 'forensics', label: 'File Forensics & Strings (' + (state.fileAnalyses || []).length + ')' },
        { id: 'logs', label: 'Investigation Logs & History (' + ((analysis.logs || []).length + (state.history || []).length) + ')' }
      ];

      TECH_TABS.forEach(function (tb) {
        var btn = UI.el('button', 'tk-tab' + (state.activeTechTab === tb.id ? ' active' : ''), tb.label);
        btn.type = 'button';
        if (btn.setAttribute) {
          btn.setAttribute('role', 'tab');
          btn.setAttribute('aria-selected', state.activeTechTab === tb.id ? 'true' : 'false');
        }
        btn.onclick = function () {
          state.activeTechTab = tb.id;
          saveSession(state);
          renderWorkspace();
        };
        tabs.appendChild(btn);
      });
      bottomCard.appendChild(tabs);

      if (state.activeTechTab === 'outputs') {
        if (!analysis.toolRuns.length) {
          tabBody.appendChild(UI.el('p', 'muted', 'No automated local tool runs triggered yet. Paste an artifact or attach a file to inspect output here.'));
        } else {
          analysis.toolRuns.forEach(function (run) {
            var block = UI.el('div', 'guess');
            var h = UI.el('div', 'guess-head');
            h.appendChild(UI.el('b', '', UI.esc(run.tool)));
            h.appendChild(UI.el('span', 'muted', run.summary));
            h.appendChild(UI.copyBtn(run.output));
            block.appendChild(h);
            block.appendChild(UI.pre(run.output, '180px'));
            tabBody.appendChild(block);
          });
        }
      } else if (state.activeTechTab === 'forensics') {
        if (!state.fileAnalyses.length && !analysis.extractedStrings.length) {
          tabBody.appendChild(UI.el('p', 'muted', 'Attach a challenge binary, PCAP, image, or archive in Challenge Context to inspect magic bytes and strings here.'));
        } else {
          state.fileAnalyses.forEach(function (fa) {
            var fBox = UI.el('div', 'guess');
            var fh = UI.el('div', 'guess-head');
            fh.appendChild(UI.el('b', '', UI.esc(fa.name)));
            fh.appendChild(UI.el('span', 'muted', fa.size + ' bytes'));
            fBox.appendChild(fh);
            var lines = [];
            lines.push('Magic types: ' + ((fa.detectedTypes || []).map(function (t) { return t.name + ' (' + t.note + ')'; }).join('; ') || 'None'));
            if (fa.embeddedSignatures && fa.embeddedSignatures.length) {
              lines.push('Embedded signatures: ' + fa.embeddedSignatures.map(function (e) { return e.name + ' @ 0x' + e.offset.toString(16); }).join(', '));
            }
            if (fa.zipEntries && fa.zipEntries.length) {
              lines.push('ZIP entries: ' + fa.zipEntries.map(function (z) { return z.name; }).join(', '));
            }
            if (fa.pngChunks && fa.pngChunks.length) {
              lines.push('PNG chunks: ' + fa.pngChunks.map(function (c) { return c.type + '(' + c.length + ')'; }).join(', '));
            }
            fBox.appendChild(UI.pre(lines.join('\n'), '150px'));
            tabBody.appendChild(fBox);
          });

          if (analysis.extractedStrings.length) {
            tabBody.appendChild(UI.el('h3', '', 'Extracted Notable Strings'));
            tabBody.appendChild(UI.pre(analysis.extractedStrings.join('\n'), '200px'));
          }
        }
      } else {
        var allLogs = [];
        (analysis.logs || []).forEach(function (l) {
          allLogs.push({ ts: l.ts, stage: l.stage, msg: l.message });
        });
        (state.history || []).forEach(function (h) {
          allLogs.push({ ts: h.ts, stage: h.action, msg: h.detail });
        });
        if (!allLogs.length) {
          tabBody.appendChild(UI.el('p', 'muted', 'No investigation logs recorded yet.'));
        } else {
          allLogs.forEach(function (row) {
            var r = UI.el('div', 'live-log-row');
            r.appendChild(UI.el('span', 'live-log-ts', String(row.ts).slice(11, 19)));
            r.appendChild(UI.el('span', 'live-log-stage', UI.esc(row.stage)));
            r.appendChild(UI.el('span', '', UI.esc(row.msg)));
            tabBody.appendChild(r);
          });
        }
      }

      bottomCard.appendChild(tabBody);
      bottomWrap.appendChild(bottomCard);
    }

    renderWorkspace();
  };
})();
