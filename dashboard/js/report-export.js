/* CTF Master — Solved Challenges Markdown & PDF Report Exporter
   Zero-dependency report generator. Produces formatted Markdown (.md) and
   standards-compliant multi-page PDF 1.4 (.pdf) downloads locally in-browser. */
'use strict';

(function (root) {
  function sanitizeUrl(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return '';
    try {
      var u = new URL(raw.trim());
      if (u.protocol === 'http:' || u.protocol === 'https:') return u.href;
    } catch (e) {}
    return '';
  }

  function escapeMdCell(s) {
    return String(s == null ? '' : s)
      .replace(/\r?\n/g, ' ')
      .replace(/\|/g, '\\|')
      .trim();
  }

  function escapeCodeFence(s) {
    return String(s == null ? '' : s).replace(/```/g, '` ` `');
  }

  function filterChallenges(challenges, opts) {
    var list = Array.isArray(challenges) ? challenges.slice() : [];
    var scope = (opts && opts.scope) || 'solved';
    var eventFilter = opts && opts.eventFilter ? String(opts.eventFilter).trim().toLowerCase() : '';

    list = list.filter(function (c) {
      if (!c || typeof c !== 'object') return false;
      if (scope === 'solved' && c.status !== 'solved') return false;
      if (eventFilter && String(c.event || '').toLowerCase().indexOf(eventFilter) < 0) return false;
      return true;
    });

    list.sort(function (a, b) {
      var ev = String(a.event || '').localeCompare(String(b.event || ''));
      if (ev !== 0) return ev;
      var cat = String(a.category || '').localeCompare(String(b.category || ''));
      if (cat !== 0) return cat;
      return String(a.title || '').localeCompare(String(b.title || ''));
    });

    return list;
  }

  function summarize(list) {
    var byCategory = {};
    var byDifficulty = {};
    var solved = 0;
    list.forEach(function (c) {
      if (c.status === 'solved') solved++;
      var cat = c.category || 'Misc';
      var diff = c.difficulty || 'Easy';
      byCategory[cat] = (byCategory[cat] || 0) + 1;
      byDifficulty[diff] = (byDifficulty[diff] || 0) + 1;
    });
    return { total: list.length, solved: solved, byCategory: byCategory, byDifficulty: byDifficulty };
  }

  function formatSummaryLine(map) {
    var keys = Object.keys(map);
    if (!keys.length) return 'None';
    return keys.map(function (k) { return k + ': ' + map[k]; }).join(' · ');
  }

  function buildMarkdown(challenges, opts) {
    opts = opts || {};
    var includeFlags = opts.includeFlags !== false;
    var scope = opts.scope || 'solved';
    var list = filterChallenges(challenges, opts);
    var title = (opts.title && String(opts.title).trim()) || (scope === 'solved' ? 'CTF Master — Solved Challenges Report' : 'CTF Master — Challenges Report');
    var generatedAt = opts.generatedAt || new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    var sum = summarize(list);

    var lines = [];
    lines.push('# ' + title);
    lines.push('');
    lines.push('- **Generated:** ' + generatedAt);
    lines.push('- **Scope:** ' + (scope === 'solved' ? 'Solved challenges only' : 'All selected challenges'));
    lines.push('- **Challenges included:** ' + sum.total + ' (Solved: ' + sum.solved + ')');
    lines.push('- **By category:** ' + formatSummaryLine(sum.byCategory));
    lines.push('- **By difficulty:** ' + formatSummaryLine(sum.byDifficulty));
    lines.push('- **Flags:** ' + (includeFlags ? 'Included' : 'Redacted'));
    lines.push('');

    if (!list.length) {
      lines.push('_No matching challenges found._');
      lines.push('');
      return lines.join('\n');
    }

    lines.push('## Summary Index');
    lines.push('');
    lines.push('| # | Challenge | Event | Category | Difficulty | Status | Flag |');
    lines.push('|---:|---|---|---|---|---|---|');
    list.forEach(function (c, i) {
      var flagCell = !includeFlags ? '[REDACTED]' : (c.flag ? '`' + escapeMdCell(c.flag).replace(/`/g, "'") + '`' : '—');
      lines.push('| ' + (i + 1) + ' | ' + escapeMdCell(c.title) + ' | ' + escapeMdCell(c.event || '—') + ' | ' +
        escapeMdCell(c.category) + ' | ' + escapeMdCell(c.difficulty) + ' | ' + escapeMdCell(c.status) + ' | ' + flagCell + ' |');
    });
    lines.push('');
    lines.push('## Challenge Writeups & Notes');
    lines.push('');

    list.forEach(function (c, i) {
      lines.push('### ' + (i + 1) + '. ' + (c.title || 'Untitled challenge'));
      lines.push('');
      lines.push('- **Category:** ' + (c.category || 'Misc'));
      lines.push('- **Difficulty:** ' + (c.difficulty || 'Easy'));
      lines.push('- **Status:** ' + (c.status || 'todo'));
      if (c.event) lines.push('- **Event:** ' + c.event);
      if (c.updated) lines.push('- **Updated:** ' + c.updated);
      var safeUrl = sanitizeUrl(c.url);
      if (safeUrl) lines.push('- **Target URL:** <' + safeUrl + '>');
      if (includeFlags) {
        lines.push('- **Flag:** ' + (c.flag ? '`' + escapeCodeFence(c.flag).replace(/`/g, "'") + '`' : '_Not recorded_'));
      } else {
        lines.push('- **Flag:** `[REDACTED]`');
      }
      lines.push('');
      lines.push('**Notes:**');
      lines.push('');
      if (c.notes && String(c.notes).trim()) {
        lines.push('```text');
        lines.push(escapeCodeFence(String(c.notes).trim()));
        lines.push('```');
      } else {
        lines.push('_No notes recorded._');
      }
      lines.push('');
    });

    return lines.join('\n');
  }

  /* ---------- Pure JS PDF 1.4 generator (Helvetica + Courier, multi-page) ---------- */
  function toPdfSafeAscii(str) {
    return String(str == null ? '' : str)
      .replace(/\r\n/g, '\n')
      .replace(/\r/g, '\n')
      .replace(/\t/g, '  ')
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201C\u201D]/g, '"')
      .replace(/[\u2013\u2014]/g, '-')
      .replace(/\u2022/g, '*')
      .replace(/\u00b7/g, '|')
      .replace(/[^\x20-\x7E\n]/g, '?');
  }

  function pdfEscapeString(s) {
    return toPdfSafeAscii(s)
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  function wrapLine(text, maxChars) {
    var safe = toPdfSafeAscii(text);
    if (!safe.length) return [''];
    var out = [];
    var paragraphs = safe.split('\n');
    for (var p = 0; p < paragraphs.length; p++) {
      var line = paragraphs[p];
      if (!line.length) {
        out.push('');
        continue;
      }
      while (line.length > maxChars) {
        var cut = line.lastIndexOf(' ', maxChars);
        if (cut < Math.floor(maxChars * 0.4)) cut = maxChars;
        out.push(line.slice(0, cut));
        line = line.slice(cut).replace(/^\s+/, '');
      }
      out.push(line);
    }
    return out;
  }

  function buildPdfBytes(challenges, opts) {
    opts = opts || {};
    var includeFlags = opts.includeFlags !== false;
    var scope = opts.scope || 'solved';
    var list = filterChallenges(challenges, opts);
    var title = (opts.title && String(opts.title).trim()) || (scope === 'solved' ? 'CTF Master - Solved Challenges Report' : 'CTF Master - Challenges Report');
    var generatedAt = opts.generatedAt || new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    var sum = summarize(list);

    // Build styled line stream: { text, font: 'F1'|'F2'|'F3', size, lead, gapBefore }
    // F1 = Helvetica, F2 = Helvetica-Bold, F3 = Courier
    var blocks = [];
    function pushWrapped(text, font, size, lead, maxChars, gapBefore) {
      var wrapped = wrapLine(text, maxChars);
      for (var i = 0; i < wrapped.length; i++) {
        blocks.push({
          text: wrapped[i],
          font: font,
          size: size,
          lead: lead,
          gapBefore: i === 0 ? (gapBefore || 0) : 0
        });
      }
    }

    pushWrapped(title, 'F2', 17, 22, 62, 0);
    pushWrapped('Generated: ' + generatedAt + '  |  Scope: ' + (scope === 'solved' ? 'Solved only' : 'All selected'), 'F1', 9.5, 14, 88, 2);
    pushWrapped('Included: ' + sum.total + '  |  Solved: ' + sum.solved + '  |  Categories: ' + formatSummaryLine(sum.byCategory), 'F1', 9.5, 14, 88, 0);
    pushWrapped('Difficulty: ' + formatSummaryLine(sum.byDifficulty) + '  |  Flags: ' + (includeFlags ? 'Included' : 'Redacted'), 'F1', 9.5, 14, 88, 0);
    pushWrapped('------------------------------------------------------------------------------------', 'F3', 9, 13, 86, 4);

    if (!list.length) {
      pushWrapped('No matching challenges found.', 'F1', 11, 16, 84, 8);
    } else {
      list.forEach(function (c, i) {
        pushWrapped((i + 1) + '. ' + (c.title || 'Untitled challenge'), 'F2', 12, 16, 72, 10);
        var meta = 'Category: ' + (c.category || 'Misc') + '  |  Difficulty: ' + (c.difficulty || 'Easy') + '  |  Status: ' + (c.status || 'todo');
        if (c.event) meta += '  |  Event: ' + c.event;
        pushWrapped(meta, 'F1', 9.5, 13, 88, 2);
        var safeUrl = sanitizeUrl(c.url);
        if (safeUrl) pushWrapped('URL: ' + safeUrl, 'F1', 9, 13, 88, 0);
        var flagText = !includeFlags ? '[REDACTED]' : (c.flag || 'Not recorded');
        pushWrapped('Flag: ' + flagText, 'F3', 9.5, 13, 82, 2);
        if (c.notes && String(c.notes).trim()) {
          pushWrapped('Notes:', 'F2', 9.5, 13, 88, 2);
          pushWrapped(String(c.notes).trim(), 'F3', 9, 12.5, 84, 0);
        } else {
          pushWrapped('Notes: (none)', 'F1', 9, 12.5, 88, 2);
        }
        pushWrapped('------------------------------------------------------------------------------------', 'F3', 9, 12, 86, 4);
      });
    }

    // Paginate onto US Letter (612 x 792 pt)
    var PAGE_W = 612;
    var PAGE_H = 792;
    var MARGIN_X = 48;
    var TOP_Y = 744;
    var BOTTOM_Y = 54;

    var pages = [[]];
    var y = TOP_Y;
    for (var b = 0; b < blocks.length; b++) {
      var blk = blocks[b];
      var step = blk.lead + blk.gapBefore;
      if (y - step < BOTTOM_Y) {
        pages.push([]);
        y = TOP_Y;
        step = blk.lead;
      }
      y -= blk.gapBefore;
      pages[pages.length - 1].push({ x: MARGIN_X, y: y, font: blk.font, size: blk.size, text: blk.text });
      y -= blk.lead;
    }

    // Build PDF objects:
    // 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold, 5: Courier
    // Then pairs per page: (Page obj, Content stream obj)
    var objects = [];
    objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');

    var pageObjIds = [];
    var firstPageId = 6;
    for (var p = 0; p < pages.length; p++) {
      pageObjIds.push((firstPageId + p * 2) + ' 0 R');
    }
    objects.push('2 0 obj\n<< /Type /Pages /Kids [ ' + pageObjIds.join(' ') + ' ] /Count ' + pages.length + ' >>\nendobj\n');
    objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
    objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');
    objects.push('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n');

    for (var pi = 0; pi < pages.length; pi++) {
      var pageId = firstPageId + pi * 2;
      var contentId = pageId + 1;
      var streamLines = [];
      var entries = pages[pi];
      for (var ei = 0; ei < entries.length; ei++) {
        var it = entries[ei];
        streamLines.push('BT /' + it.font + ' ' + it.size + ' Tf 1 0 0 1 ' + it.x + ' ' + it.y.toFixed(1) + ' Tm (' + pdfEscapeString(it.text) + ') Tj ET');
      }
      // Footer page number
      streamLines.push('BT /F1 8.5 Tf 1 0 0 1 ' + MARGIN_X + ' 30 Tm (CTF Master Report - Page ' + (pi + 1) + ' of ' + pages.length + ') Tj ET');

      var streamContent = streamLines.join('\n') + '\n';
      objects.push(
        pageId + ' 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + PAGE_W + ' ' + PAGE_H + '] ' +
        '/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ' + contentId + ' 0 R >>\nendobj\n'
      );
      objects.push(
        contentId + ' 0 obj\n<< /Length ' + streamContent.length + ' >>\nstream\n' + streamContent + 'endstream\nendobj\n'
      );
    }

    var chunks = ['%PDF-1.4\n'];
    var offsets = [0];
    var cursor = chunks[0].length;
    for (var oi = 0; oi < objects.length; oi++) {
      offsets.push(cursor);
      chunks.push(objects[oi]);
      cursor += objects[oi].length;
    }

    var xrefStart = cursor;
    var xref = ['xref\n0 ' + (objects.length + 1) + '\n0000000000 65535 f \n'];
    for (var xi = 1; xi < offsets.length; xi++) {
      xref.push(String(offsets[xi]).padStart(10, '0') + ' 00000 n \n');
    }
    chunks.push(xref.join(''));
    chunks.push('trailer\n<< /Size ' + (objects.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xrefStart + '\n%%EOF\n');

    var full = chunks.join('');
    var bytes = new Uint8Array(full.length);
    for (var bi = 0; bi < full.length; bi++) {
      bytes[bi] = full.charCodeAt(bi) & 0xff;
    }
    return bytes;
  }

  function triggerDownload(blob, fileName) {
    if (root.UI && typeof root.UI.downloadBlob === 'function') {
      return root.UI.downloadBlob(blob, fileName, { silent: true });
    }
    if (typeof document === 'undefined' || !root.URL || typeof root.URL.createObjectURL !== 'function') {
      return { ok: false, message: 'Browser download API is unavailable in this environment.' };
    }
    var url = null;
    var a = null;
    try {
      url = root.URL.createObjectURL(blob);
      a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      if (a.style) a.style.display = 'none';
      if (document.body) document.body.appendChild(a);
      if (typeof a.click === 'function') a.click();
      setTimeout(function () {
        try { if (a && a.parentNode) a.parentNode.removeChild(a); } catch (e) {}
        try { if (url && typeof root.URL.revokeObjectURL === 'function') root.URL.revokeObjectURL(url); } catch (e) {}
      }, 1500);
      return { ok: true, fileName: fileName };
    } catch (e) {
      try { if (a && a.parentNode) a.parentNode.removeChild(a); } catch (e2) {}
      try { if (url && typeof root.URL.revokeObjectURL === 'function') root.URL.revokeObjectURL(url); } catch (e3) {}
      return { ok: false, message: 'Download failed' + (e && e.message ? ': ' + e.message : '.') };
    }
  }

  function makeFileName(ext, opts) {
    var date = new Date().toISOString().slice(0, 10);
    var prefix = (opts && opts.scope === 'all') ? 'ctf-master-all-report-' : 'ctf-master-solved-report-';
    return prefix + date + '.' + ext;
  }

  function downloadMarkdown(challenges, opts) {
    var list = filterChallenges(challenges, opts);
    if (!list.length) {
      return { ok: false, count: 0, message: 'No matching challenges to export. Mark challenges as solved or switch scope to All.' };
    }
    try {
      var md = buildMarkdown(challenges, opts);
      var fileName = makeFileName('md', opts);
      var blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      var dl = triggerDownload(blob, fileName);
      if (!dl || !dl.ok) {
        return { ok: false, count: list.length, fileName: fileName, message: (dl && dl.message) || 'Could not trigger Markdown download.' };
      }
      return { ok: true, count: list.length, fileName: fileName, message: 'Exported ' + list.length + ' challenge(s) to ' + fileName };
    } catch (e) {
      return { ok: false, count: list.length, message: 'Markdown export failed: ' + (e && e.message ? e.message : 'unknown error') };
    }
  }

  function downloadPdf(challenges, opts) {
    var list = filterChallenges(challenges, opts);
    if (!list.length) {
      return { ok: false, count: 0, message: 'No matching challenges to export. Mark challenges as solved or switch scope to All.' };
    }
    try {
      var pdfBytes = buildPdfBytes(challenges, opts);
      var fileName = makeFileName('pdf', opts);
      var blob = new Blob([pdfBytes], { type: 'application/pdf' });
      var dl = triggerDownload(blob, fileName);
      if (!dl || !dl.ok) {
        return { ok: false, count: list.length, fileName: fileName, message: (dl && dl.message) || 'Could not trigger PDF download.' };
      }
      return { ok: true, count: list.length, fileName: fileName, message: 'Exported ' + list.length + ' challenge(s) to ' + fileName };
    } catch (e) {
      return { ok: false, count: list.length, message: 'PDF export failed: ' + (e && e.message ? e.message : 'unknown error') };
    }
  }

  function openReportModal(challenges, initialOpts) {
    var UI = root.UI;
    if (!UI || typeof UI.showModal !== 'function') return;
    var opts = Object.assign({ scope: 'solved', includeFlags: true, eventFilter: '', title: '' }, initialOpts || {});

    var wrap = UI.el('div', 'report-modal-body');

    var controls = UI.el('div', 'report-controls');
    var scopeSel = document.createElement('select');
    scopeSel.appendChild(new Option('Solved challenges only', 'solved'));
    scopeSel.appendChild(new Option('All challenges', 'all'));
    scopeSel.value = opts.scope;

    var flagChk = document.createElement('input');
    flagChk.type = 'checkbox';
    flagChk.checked = opts.includeFlags !== false;
    var flagLbl = UI.el('label', 'inline report-flag-toggle');
    flagLbl.appendChild(flagChk);
    flagLbl.appendChild(document.createTextNode(' Include flags'));

    var eventIn = document.createElement('input');
    eventIn.type = 'search';
    eventIn.placeholder = 'Filter by event name (optional)';
    eventIn.value = opts.eventFilter || '';

    controls.appendChild(UI.fld('Scope', scopeSel));
    controls.appendChild(UI.fld('Event filter', eventIn));
    controls.appendChild(flagLbl);
    wrap.appendChild(controls);

    var statsLine = UI.el('div', 'muted report-stats');
    statsLine.id = 'reportExportSummary';
    if (statsLine.setAttribute) {
      statsLine.setAttribute('role', 'status');
      statsLine.setAttribute('aria-live', 'polite');
    }
    wrap.appendChild(statsLine);

    var previewPre = UI.el('pre', 'out report-preview');
    if (previewPre.setAttribute) {
      previewPre.setAttribute('tabindex', '0');
      previewPre.setAttribute('aria-label', 'Markdown report preview');
    }
    wrap.appendChild(previewPre);

    var actions = UI.el('div', 'btnrow');
    var dlMdBtn = UI.el('button', 'btn primary', 'Download .md');
    dlMdBtn.type = 'button';
    var dlPdfBtn = UI.el('button', 'btn primary', 'Download .pdf');
    dlPdfBtn.type = 'button';
    var cpBtn = UI.copyBtn(function () { return buildMarkdown(challenges, currentOpts()); }, 'Copy Markdown');
    var closeBtn = UI.el('button', 'btn ghost', 'Close');
    closeBtn.type = 'button';

    actions.appendChild(dlMdBtn);
    actions.appendChild(dlPdfBtn);
    actions.appendChild(cpBtn);
    actions.appendChild(closeBtn);
    wrap.appendChild(actions);

    function currentOpts() {
      return {
        scope: scopeSel.value,
        includeFlags: flagChk.checked,
        eventFilter: eventIn.value.trim(),
        title: opts.title
      };
    }

    function refreshPreview() {
      var o = currentOpts();
      var list = filterChallenges(challenges, o);
      statsLine.textContent = list.length + ' challenge(s) selected for export.';
      previewPre.textContent = buildMarkdown(challenges, o);
      dlMdBtn.disabled = list.length === 0;
      dlPdfBtn.disabled = list.length === 0;
    }

    scopeSel.onchange = refreshPreview;
    flagChk.onchange = refreshPreview;
    eventIn.oninput = refreshPreview;
    refreshPreview();

    var modal = UI.showModal({
      title: 'Export CTF Writeup Report',
      describedBy: statsLine.id,
      content: wrap,
      wide: true
    });

    dlMdBtn.onclick = function () {
      var res = downloadMarkdown(challenges, currentOpts());
      if (res.ok && UI.showSuccess) UI.showSuccess(res.message);
      else if (!res.ok && UI.showWarning) UI.showWarning(res.message);
    };
    dlPdfBtn.onclick = function () {
      var res = downloadPdf(challenges, currentOpts());
      if (res.ok && UI.showSuccess) UI.showSuccess(res.message);
      else if (!res.ok && UI.showWarning) UI.showWarning(res.message);
    };
    closeBtn.onclick = function () {
      if (modal && modal.close) modal.close();
    };
  }

  root.CTFReport = {
    filterChallenges: filterChallenges,
    summarize: summarize,
    buildMarkdown: buildMarkdown,
    buildPdfBytes: buildPdfBytes,
    downloadMarkdown: downloadMarkdown,
    downloadPdf: downloadPdf,
    openReportModal: openReportModal
  };
})(typeof window !== 'undefined' ? window : global);
