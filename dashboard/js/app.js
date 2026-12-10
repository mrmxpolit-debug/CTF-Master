/* CTF Master — dashboard shell, router, shared helpers, Home/Challenges/Settings */
'use strict';

var UI = {
  el: function (tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html !== undefined) e.innerHTML = html;
    return e;
  },
  esc: function (s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  },
  copyBtn: function (getText, label) {
    var b = UI.el('button', 'btn btn-xs', label || 'Copy');
    b.onclick = function () {
      var v = typeof getText === 'function' ? getText() : getText;
      navigator.clipboard.writeText(String(v)).then(function () { UI.flash(b, 'Copied!'); }, function () { UI.flash(b, 'Failed'); });
    };
    return b;
  },
  flash: function (btn, msg) {
    var old = btn.textContent;
    btn.textContent = msg;
    setTimeout(function () { btn.textContent = old; }, 900);
  },
  pre: function (text, maxH) {
    var p = UI.el('pre', 'out');
    p.textContent = String(text);
    if (maxH) p.style.maxHeight = maxH;
    return p;
  },
  fld: function (labelText, control, hint) {
    var l = UI.el('label', 'fld');
    l.appendChild(UI.el('span', '', labelText));
    l.appendChild(control);
    if (hint) l.appendChild(UI.el('span', 'muted', hint));
    return l;
  },
  section: function (parent, title, cls) {
    var s = UI.el('div', 'card' + (cls ? ' ' + cls : ''));
    s.appendChild(UI.el('h3', '', title));
    parent.appendChild(s);
    return s;
  },

  /* ---------- iframe-safe notifications & dialogs ---------- */
  _ensureToastRegion: function () {
    var existing = document.getElementById ? document.getElementById('toastRegion') : null;
    if (existing) return existing;
    var host = document.body || document.getElementById('main');
    if (!host) return null;
    var region = UI.el('div', 'toast-region');
    region.id = 'toastRegion';
    if (region.setAttribute) {
      region.setAttribute('role', 'region');
      region.setAttribute('aria-label', 'Notifications');
    }
    host.appendChild(region);
    return region;
  },

  dismissNotification: function (el) {
    if (!el) return;
    if (el._timerId) { clearTimeout(el._timerId); el._timerId = null; }
    if (el.parentNode) el.parentNode.removeChild(el);
  },

  showToast: function (message, type, opts) {
    var kind = (type === 'success' || type === 'error' || type === 'warning' || type === 'info') ? type : 'info';
    opts = opts || {};
    var region = UI._ensureToastRegion();
    if (!region) return null;

    var labels = { success: 'Success', error: 'Error', warning: 'Warning', info: 'Notice' };
    var isUrgent = (kind === 'error' || kind === 'warning');
    var toast = UI.el('div', 'toast toast-' + kind);
    if (toast.setAttribute) {
      toast.setAttribute('role', isUrgent ? 'alert' : 'status');
      toast.setAttribute('aria-live', isUrgent ? 'assertive' : 'polite');
      toast.setAttribute('aria-atomic', 'true');
    }

    var body = UI.el('div', 'toast-body');
    var tag = UI.el('span', 'toast-kind');
    tag.textContent = labels[kind];
    var msgEl = UI.el('div', 'toast-msg');
    msgEl.textContent = String(message == null ? '' : message);
    body.appendChild(tag);
    body.appendChild(msgEl);

    var closeBtn = UI.el('button', 'toast-close');
    closeBtn.type = 'button';
    closeBtn.textContent = 'Dismiss';
    if (closeBtn.setAttribute) closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.onclick = function () { UI.dismissNotification(toast); };

    toast.appendChild(body);
    toast.appendChild(closeBtn);
    region.appendChild(toast);

    var defaultDur = kind === 'error' ? 0 : (kind === 'warning' ? 8000 : 4500);
    var duration = typeof opts.duration === 'number' ? opts.duration : defaultDur;
    if (duration > 0) {
      toast._timerId = setTimeout(function () { UI.dismissNotification(toast); }, duration);
    }
    return toast;
  },

  showSuccess: function (message, opts) { return UI.showToast(message, 'success', opts); },
  showError: function (message, opts) { return UI.showToast(message, 'error', opts); },
  showWarning: function (message, opts) { return UI.showToast(message, 'warning', opts); },

  _activeModal: null,

  _getFocusableElements: function (container) {
    if (!container || typeof container.querySelectorAll !== 'function') return [];
    var selector = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    var raw = container.querySelectorAll(selector) || [];
    var out = [];
    for (var i = 0; i < raw.length; i++) {
      var el = raw[i];
      if (!el || el.disabled || el.hidden) continue;
      if (el.getAttribute && el.getAttribute('aria-hidden') === 'true') continue;
      if (el.getAttribute && el.getAttribute('tabindex') === '-1') continue;
      if (el.style && (el.style.display === 'none' || el.style.visibility === 'hidden')) continue;
      if (out.indexOf(el) === -1) out.push(el);
    }
    return out;
  },

  downloadBlob: function (blob, fileName, opts) {
    opts = opts || {};
    if (!blob || typeof document === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
      var unsupportedMsg = 'File downloads are not supported in this environment.';
      if (!opts.silent && UI.showError) UI.showError(unsupportedMsg);
      return { ok: false, fileName: String(fileName || ''), message: unsupportedMsg };
    }
    var url = null;
    var anchor = null;
    var revokeDelay = (typeof opts.revokeDelayMs === 'number' && opts.revokeDelayMs >= 0) ? opts.revokeDelayMs : 1500;
    try {
      url = URL.createObjectURL(blob);
      anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = String(fileName || 'download');
      if (anchor.style) anchor.style.display = 'none';
      if (document.body && typeof document.body.appendChild === 'function') {
        document.body.appendChild(anchor);
      }
      if (typeof anchor.click === 'function') {
        anchor.click();
      }
      setTimeout(function () {
        try {
          if (anchor && anchor.parentNode) anchor.parentNode.removeChild(anchor);
        } catch (e) {}
        try {
          if (url && typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(url);
        } catch (e) {}
      }, revokeDelay);
      return { ok: true, fileName: anchor.download, url: url };
    } catch (e) {
      try {
        if (anchor && anchor.parentNode) anchor.parentNode.removeChild(anchor);
      } catch (e2) {}
      try {
        if (url && typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(url);
      } catch (e3) {}
      var errMsg = 'Download failed' + (e && e.message ? ': ' + e.message : '.');
      if (!opts.silent && UI.showError) UI.showError(errMsg);
      return { ok: false, fileName: String(fileName || ''), message: errMsg, error: e };
    }
  },

  showModal: function (opts) {
    opts = opts || {};
    var host = document.body || document.getElementById('main');
    if (!host) return { close: function () {} };

    var prevModal = UI._activeModal || null;
    var triggerEl = prevModal ? prevModal.triggerEl : ((document && document.activeElement) ? document.activeElement : null);
    var preservedAppState = prevModal ? prevModal.appState : null;
    if (prevModal && typeof prevModal.dispose === 'function') {
      prevModal.dispose(false);
    }

    var prevOverlay = document.getElementById ? document.getElementById('modalOverlay') : null;
    if (prevOverlay && prevOverlay.parentNode) prevOverlay.parentNode.removeChild(prevOverlay);

    var appEl = document.getElementById ? document.getElementById('app') : null;
    var appState = preservedAppState;
    if (!appState && appEl) {
      var hadAriaHidden = appEl.hasAttribute
        ? appEl.hasAttribute('aria-hidden')
        : Boolean(appEl.attributes && Object.prototype.hasOwnProperty.call(appEl.attributes, 'aria-hidden'));
      var prevAriaHidden = appEl.getAttribute
        ? appEl.getAttribute('aria-hidden')
        : (appEl.attributes ? appEl.attributes['aria-hidden'] : null);
      appState = {
        el: appEl,
        hadAriaHidden: hadAriaHidden,
        prevAriaHidden: prevAriaHidden,
        prevInert: Boolean(appEl.inert)
      };
      if (appEl.setAttribute) appEl.setAttribute('aria-hidden', 'true');
      try { appEl.inert = true; } catch (e) {}
    }

    var backdrop = UI.el('div', 'modal-backdrop');
    backdrop.id = 'modalOverlay';
    var dialog = UI.el('div', 'modal-dialog' + (opts.wide ? ' modal-wide' : ''));
    var titleText = opts.title != null ? String(opts.title).trim() : '';
    var dialogRole = opts.role === 'alertdialog' ? 'alertdialog' : 'dialog';
    if (dialog.setAttribute) {
      dialog.setAttribute('role', dialogRole);
      dialog.setAttribute('aria-modal', 'true');
      dialog.setAttribute('tabindex', '-1');
      if (opts.describedBy) {
        dialog.setAttribute('aria-describedby', String(opts.describedBy));
      }
    }

    if (titleText) {
      var head = UI.el('div', 'modal-head');
      var titleEl = UI.el('h2', 'modal-title');
      titleEl.id = 'modalDialogTitle';
      titleEl.textContent = titleText;
      if (dialog.setAttribute) dialog.setAttribute('aria-labelledby', titleEl.id);
      head.appendChild(titleEl);
      dialog.appendChild(head);
    } else if (dialog.setAttribute) {
      dialog.setAttribute('aria-label', String(opts.ariaLabel || 'Dialog'));
    }

    var body = UI.el('div', 'modal-body');
    if (opts.content) body.appendChild(opts.content);
    dialog.appendChild(body);
    backdrop.appendChild(dialog);
    host.appendChild(backdrop);

    var closed = false;
    function onKeyDown(e) {
      if (!e || closed) return;
      if (e.key === 'Escape') {
        if (opts.dismissible === false) return;
        if (typeof e.preventDefault === 'function') e.preventDefault();
        close();
        return;
      }
      if (e.key === 'Tab') {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        var focusables = UI._getFocusableElements(dialog);
        if (!focusables.length) {
          if (typeof dialog.focus === 'function') { try { dialog.focus(); } catch (err) {} }
          return;
        }
        var active = document.activeElement;
        var idx = focusables.indexOf(active);
        var nextIdx = e.shiftKey
          ? (idx <= 0 ? focusables.length - 1 : idx - 1)
          : (idx === -1 || idx >= focusables.length - 1 ? 0 : idx + 1);
        var nextEl = focusables[nextIdx];
        if (nextEl && typeof nextEl.focus === 'function') {
          try { nextEl.focus(); } catch (err2) {}
        }
      }
    }
    function onFocusIn(e) {
      if (closed || !e || !e.target) return;
      if (e.target === dialog || (dialog.contains && dialog.contains(e.target))) return;
      var toastRegion = document.getElementById ? document.getElementById('toastRegion') : null;
      if (toastRegion && (e.target === toastRegion || (toastRegion.contains && toastRegion.contains(e.target)))) return;
      var focusables = UI._getFocusableElements(dialog);
      var target = focusables[0] || dialog;
      if (target && typeof target.focus === 'function') {
        try { target.focus(); } catch (err) {}
      }
    }
    function dispose(restore) {
      if (closed) return;
      closed = true;
      if (UI._activeModal && UI._activeModal.backdrop === backdrop) {
        UI._activeModal = null;
      }
      if (document.removeEventListener) {
        document.removeEventListener('keydown', onKeyDown);
        document.removeEventListener('focusin', onFocusIn);
      }
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
      if (restore && appState && appState.el) {
        var stEl = appState.el;
        try { stEl.inert = appState.prevInert; } catch (e) {}
        if (appState.hadAriaHidden && appState.prevAriaHidden != null) {
          if (stEl.setAttribute) stEl.setAttribute('aria-hidden', appState.prevAriaHidden);
        } else {
          if (stEl.removeAttribute) stEl.removeAttribute('aria-hidden');
          else if (stEl.attributes) delete stEl.attributes['aria-hidden'];
        }
      }
      if (typeof opts.onClose === 'function') opts.onClose();
      if (restore && triggerEl && typeof triggerEl.focus === 'function') {
        var stillInDoc = !document.contains || !document.body || document.contains(triggerEl);
        if (stillInDoc) {
          try { triggerEl.focus(); } catch (e) {}
        }
      }
    }
    function close() { dispose(true); }

    UI._activeModal = {
      backdrop: backdrop,
      dialog: dialog,
      triggerEl: triggerEl,
      appState: appState,
      dispose: dispose,
      close: close
    };

    backdrop.onclick = function (e) {
      if (opts.dismissible === false) return;
      if (e && e.target === backdrop) close();
    };
    if (document.addEventListener) {
      document.addEventListener('keydown', onKeyDown);
      document.addEventListener('focusin', onFocusIn);
    }

    var initialFocusables = UI._getFocusableElements(dialog);
    var firstFocus = (opts.initialFocus && typeof opts.initialFocus.focus === 'function')
      ? opts.initialFocus
      : (initialFocusables[0] || dialog);
    if (firstFocus && typeof firstFocus.focus === 'function') {
      try { firstFocus.focus(); } catch (e) {}
    }
    return { close: close, backdrop: backdrop, dialog: dialog };
  },

  showConfirmDialog: function (opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var settled = false;
      function finish(val) {
        if (settled) return;
        settled = true;
        resolve(val);
      }

      var content = UI.el('div', 'confirm-content');
      var msgEl = UI.el('p', 'confirm-msg');
      msgEl.id = 'modalDialogDesc';
      msgEl.textContent = String(opts.message || 'Are you sure?');
      content.appendChild(msgEl);

      var actions = UI.el('div', 'btnrow confirm-actions');
      var cancelBtn = UI.el('button', 'btn');
      cancelBtn.type = 'button';
      cancelBtn.textContent = String(opts.cancelLabel || 'Cancel');

      var confirmBtn = UI.el('button', 'btn ' + (opts.danger ? 'danger' : 'primary'));
      confirmBtn.type = 'button';
      confirmBtn.textContent = String(opts.confirmLabel || 'Confirm');

      actions.appendChild(cancelBtn);
      actions.appendChild(confirmBtn);
      content.appendChild(actions);

      var modal = UI.showModal({
        role: 'alertdialog',
        title: String(opts.title || 'Confirm action'),
        describedBy: msgEl.id,
        content: content,
        onClose: function () { finish(false); }
      });

      cancelBtn.onclick = function () {
        finish(false);
        modal.close();
      };
      confirmBtn.onclick = function () {
        finish(true);
        modal.close();
      };
    });
  }
};
window.UI = UI;

(function () {
  var C = window.CTFCore;
  var Store = window.CTFStore;

  // Surface localStorage write failures (quota/private mode) instead of failing
  // silently. Show once per load.
  Store.onSaveError = function () {
    if (window.__ctfm_warned_save) return;
    window.__ctfm_warned_save = true;
    var note = UI.el('div', 'bad', 'Warning: could not save to localStorage (quota full or private mode). Your latest changes may not persist.');
    note.style.margin = '8px 0';
    var main = document.getElementById('main');
    if (main) main.insertBefore(note, main.firstChild);
  };

  /* ---------- shell ---------- */
  var NAV = [
    { id: 'home', label: 'Home', section: null },
    { id: 'live', label: 'Live Workspace', section: null },
    { id: 'analyzer', label: 'Analyzer', section: 'work' },
    { id: 'challenges', label: 'Challenges', section: 'work' },
    { id: 'playbooks', label: 'Playbooks', section: 'work' },
    { id: 'commands', label: 'Commands', section: 'tools' },
    { id: 'decoder', label: 'Decoder Lab', section: 'tools' },
    { id: 'hashlab', label: 'Hash / JWT Lab', section: 'tools' },
    { id: 'xorlab', label: 'XOR Lab', section: 'tools' },
    { id: 'forensics', label: 'Forensics', section: 'tools' },
    { id: 'hexviewer', label: 'Hex Viewer', section: 'tools' },
    { id: 'stego', label: 'Stego Tools', section: 'tools' },
    { id: 'payloads', label: 'Payloads', section: 'ref' },
    { id: 'cheatsheets', label: 'Cheatsheets', section: 'ref' },
    { id: 'settings', label: 'Settings', section: 'ref' }
  ];
  var Views = {};

  function buildNav(current) {
    var nav = document.getElementById('nav');
    nav.innerHTML = '<div class="brand"><span class="logo">{&nbsp;}</span><span><b>CTF</b> Master</span></div>';
    var lastSection = '__';
    NAV.forEach(function (item) {
      if (item.section && item.section !== lastSection) {
        nav.appendChild(UI.el('div', 'nav-section', item.section));
        lastSection = item.section;
      } else if (!item.section) lastSection = '__';
      var b = UI.el('button', 'nav-item' + (current === item.id ? ' active' : ''), item.label);
      b.onclick = function () { location.hash = '#' + item.id; };
      nav.appendChild(b);
    });
    if (window.CTFTimer && typeof window.CTFTimer.renderMiniWidget === 'function') {
      window.CTFTimer.renderMiniWidget(nav);
    }
  }

  function route() {
    var rawHash = (location.hash || '#home').slice(1);
    var qIdx = rawHash.indexOf('?');
    var id = qIdx >= 0 ? rawHash.slice(0, qIdx) : rawHash;
    var queryStr = qIdx >= 0 ? rawHash.slice(qIdx + 1) : '';
    if (!Views[id]) id = 'home';
    buildNav(id);
    var main = document.getElementById('main');
    if (main._ctfmWidgetUnsub) {
      try { main._ctfmWidgetUnsub(); } catch (e) {}
      main._ctfmWidgetUnsub = null;
    }
    main.innerHTML = '';
    try { Views[id](main, queryStr); }
    catch (e) {
      main.appendChild(UI.el('p', 'bad', 'View error: ' + e.message));
      console.error(e);
    }
  }

  window.CTFViews = Views;
  window.CTFRouter = { start: function () { window.addEventListener('hashchange', route); route(); } };

  var CATEGORY_META = [
    { name: 'Web', color: '#22d3ee' },
    { name: 'Crypto', color: '#818cf8' },
    { name: 'Forensics', color: '#34d399' },
    { name: 'Reversing', color: '#fbbf24' },
    { name: 'Pwn', color: '#f87171' },
    { name: 'OSINT', color: '#60a5fa' },
    { name: 'Misc', color: '#94a3b8' }
  ];

  function renderCategoryStatsChart(parent, challenges) {
    var card = UI.el('section', 'card chart-card');
    card.id = 'categoryStatsChart';
    if (card.setAttribute) card.setAttribute('aria-label', 'Solved challenges by category');

    var solvedList = challenges.filter(function (c) { return c.status === 'solved'; });
    var totalSolved = solvedList.length;
    var activeCategories = 0;

    var rows = CATEGORY_META.map(function (meta) {
      var catAll = challenges.filter(function (c) { return c.category === meta.name; }).length;
      var catSolved = solvedList.filter(function (c) { return c.category === meta.name; }).length;
      if (catSolved > 0) activeCategories++;
      return {
        name: meta.name,
        color: meta.color,
        solved: catSolved,
        total: catAll,
        sharePct: totalSolved ? Math.round((catSolved / totalSolved) * 100) : 0
      };
    });

    var head = UI.el('div', 'cat-chart-head');
    head.appendChild(UI.el('h3', '', 'Solved challenges by category'));
    head.appendChild(UI.el('span', 'cat-chart-summary',
      totalSolved
        ? (totalSolved + ' solved across ' + activeCategories + ' ' + (activeCategories === 1 ? 'category' : 'categories'))
        : '0 solved challenges yet'
    ));
    card.appendChild(head);

    if (!totalSolved) {
      var empty = UI.el('div', 'empty-state');
      empty.style.padding = '20px 12px';
      empty.appendChild(UI.el('h3', '', 'No solved challenges logged yet'));
      empty.appendChild(UI.el('p', '', 'Mark challenges solved in the Challenge Tracker or Live Workspace to view your category breakdown.'));
      var emptyBtnRow = UI.el('div', 'btnrow empty-action');
      emptyBtnRow.style.justifyContent = 'center';
      var openLive = UI.el('button', 'btn primary btn-sm', 'Open Live Workspace');
      openLive.type = 'button';
      openLive.onclick = function () { location.hash = '#live'; };
      var openChal = UI.el('button', 'btn btn-sm', 'Go to Challenge Tracker');
      openChal.type = 'button';
      openChal.onclick = function () { location.hash = '#challenges'; };
      emptyBtnRow.appendChild(openLive);
      emptyBtnRow.appendChild(openChal);
      empty.appendChild(emptyBtnRow);
      card.appendChild(empty);
      parent.appendChild(card);
      return;
    }

    var layout = UI.el('div', 'cat-chart-layout');

    // Pure-SVG Donut chart
    var radius = 44;
    var circumference = 2 * Math.PI * radius;
    var offset = 0;
    var svgParts = [
      '<svg class="cat-donut-svg" viewBox="0 0 120 120" role="img" aria-label="Solved challenge distribution donut chart">',
      '<circle class="cat-donut-track" cx="60" cy="60" r="' + radius + '"></circle>'
    ];
    rows.forEach(function (r) {
      if (!r.solved) return;
      var dashLen = (r.solved / totalSolved) * circumference;
      svgParts.push(
        '<circle class="cat-donut-seg" cx="60" cy="60" r="' + radius + '" stroke="' + r.color + '" ' +
        'stroke-dasharray="' + dashLen.toFixed(2) + ' ' + circumference.toFixed(2) + '" ' +
        'stroke-dashoffset="' + (-offset).toFixed(2) + '" data-cat="' + esc(r.name) + '">' +
        '<title>' + esc(r.name) + ': ' + r.solved + ' solved (' + r.sharePct + '%)</title></circle>'
      );
      offset += dashLen;
    });
    svgParts.push('</svg>');

    var donutWrap = UI.el('div', 'cat-donut-wrap');
    donutWrap.innerHTML = svgParts.join('');
    var center = UI.el('div', 'cat-donut-center');
    center.appendChild(UI.el('b', '', String(totalSolved)));
    center.appendChild(UI.el('span', '', 'Solved'));
    donutWrap.appendChild(center);
    layout.appendChild(donutWrap);

    // Interactive category bars
    var barList = UI.el('div', 'cat-bar-list');
    rows.forEach(function (r) {
      var btn = UI.el('button', 'cat-bar-btn');
      btn.type = 'button';
      if (btn.setAttribute) btn.setAttribute('aria-label', 'Filter ' + r.name + ' challenges: ' + r.solved + ' solved of ' + r.total);
      btn.onclick = function () { location.hash = '#challenges?category=' + encodeURIComponent(r.name); };

      var lbl = UI.el('span', 'cat-bar-label');
      var sw = UI.el('i', 'cat-swatch');
      sw.style.background = r.color;
      lbl.appendChild(sw);
      lbl.appendChild(document.createTextNode(r.name));

      var track = UI.el('span', 'cat-bar-track');
      var fill = UI.el('i', 'cat-bar-fill');
      fill.style.width = (r.solved ? Math.max(4, r.sharePct) : 0) + '%';
      fill.style.background = r.color;
      track.appendChild(fill);

      var meta = UI.el('span', 'cat-bar-meta', r.solved + '/' + r.total + ' · ' + r.sharePct + '%');
      btn.appendChild(lbl);
      btn.appendChild(track);
      btn.appendChild(meta);
      barList.appendChild(btn);
    });
    layout.appendChild(barList);
    card.appendChild(layout);
    parent.appendChild(card);
  }

  /* ================= HOME ================= */
  Views.home = function (main) {
    main.appendChild(UI.el('h1', '', 'Command Center'));
    main.appendChild(UI.el('p', 'sub', 'Live CTF Solving Platform — track progress, analyze active competition challenges, and verify evidence locally.'));

    var d = Store.data;
    var total = d.challenges.length;
    var solved = d.challenges.filter(function (c) { return c.status === 'solved'; }).length;
    var inprog = d.challenges.filter(function (c) { return c.status === 'progress'; }).length;
    var cards = UI.el('div', 'cards');
    [['Total challenges', total], ['Solved', solved], ['In progress', inprog],
     ['Solve rate', total ? Math.round(solved / total * 100) + '%' : '—']].forEach(function (s) {
      var st = UI.el('div', 'stat');
      st.appendChild(UI.el('b', '', String(s[1])));
      st.appendChild(UI.el('span', '', s[0]));
      cards.appendChild(st);
    });
    main.appendChild(cards);

    if (window.CTFTimer && typeof window.CTFTimer.renderWidget === 'function') {
      window.CTFTimer.renderWidget(main);
    }

    renderCategoryStatsChart(main, d.challenges);

    // progress by difficulty
    var diffs = ['Easy', 'Medium', 'Hard', 'Master'];
    var pc = UI.section(main, 'Progress by difficulty');
    diffs.forEach(function (df) {
      var all = d.challenges.filter(function (c) { return c.difficulty === df; });
      var ok = all.filter(function (c) { return c.status === 'solved'; });
      var pct = all.length ? Math.round(ok.length / all.length * 100) : 0;
      var line = UI.el('div', '');
      line.style.marginBottom = '10px';
      line.innerHTML = '<span class="badge ' + df.toLowerCase() + '">' + df + '</span> ' +
        ok.length + '/' + all.length + ' <span class="muted">(' + pct + '%)</span>' +
        '<div class="bar"><i style="width:' + pct + '%"></i></div>';
      pc.appendChild(line);
    });

    // recent
    var rc = UI.section(main, 'Recent challenges');
    var recent = d.challenges.slice(0, 6);
    if (!recent.length) rc.appendChild(UI.el('p', 'muted', 'No challenges yet — open Live Workspace or add your first challenge in Challenges.'));
    else {
      var t = UI.el('table', 'tbl');
      t.innerHTML = '<tr><th>Title</th><th>Category</th><th>Difficulty</th><th>Status</th></tr>';
      recent.forEach(function (c) {
        var tr = UI.el('tr');
        tr.innerHTML = '<td>' + esc(c.title) + '</td><td><span class="badge cat">' + esc(c.category) + '</span></td>' +
          '<td><span class="badge ' + c.difficulty.toLowerCase() + '">' + esc(c.difficulty) + '</span></td>' +
          '<td><span class="badge ' + (c.status === 'solved' ? 'solved' : c.status === 'progress' ? 'progress' : 'todo') + '">' + esc(c.status) + '</span></td>';
        t.appendChild(tr);
      });
      rc.appendChild(t);
    }

    var quick = UI.section(main, 'Quick actions');
    var row = UI.el('div', 'btnrow');
    [['Open Live Workspace', '#live', true], ['+ Add challenge', '#challenges', false], ['Open a playbook', '#playbooks', false], ['Decode something', '#decoder', false]].forEach(function (q) {
      var b = UI.el('button', q[2] ? 'btn primary' : 'btn', q[0]);
      b.onclick = function () { location.hash = q[1]; };
      row.appendChild(b);
    });
    quick.appendChild(row);
  };

  // Single escaping source lives on the UI object; internal callers use esc().
  function esc(s) { return UI.esc(s); }

  /* ================= CHALLENGES ================= */
  Views.challenges = function (main, queryStr) {
    main.appendChild(UI.el('h1', '', 'Challenge Tracker'));
    main.appendChild(UI.el('p', 'sub', 'Log every challenge. Search and filter live; notes persist locally until exported.'));

    var CATS = ['Web', 'Crypto', 'Forensics', 'Reversing', 'Pwn', 'OSINT', 'Misc'];
    var DIFFS = ['Easy', 'Medium', 'Hard', 'Master'];
    var STATUSES = ['todo', 'progress', 'solved'];

    var initialCat = '';
    if (queryStr && queryStr.indexOf('category=') >= 0) {
      try {
        var params = new URLSearchParams(queryStr);
        var qCat = params.get('category');
        if (qCat && CATS.indexOf(qCat) >= 0) initialCat = qCat;
      } catch (e) {}
    }

    // --- add form ---
    var formCard = UI.section(main, 'Add challenge');
    var title = document.createElement('input'); title.placeholder = 'challenge title';
    var event_ = document.createElement('input'); event_.placeholder = 'CTF event name';
    var cat = document.createElement('select'); CATS.forEach(function (c) { var o = document.createElement('option'); o.textContent = c; cat.appendChild(o); });
    var diff = document.createElement('select'); DIFFS.forEach(function (c) { var o = document.createElement('option'); o.textContent = c; diff.appendChild(o); });
    var url = document.createElement('input'); url.placeholder = 'https://... (optional link)';
    var flag = document.createElement('input'); flag.placeholder = 'flag (once found)';
    var g1 = UI.el('div', 'grid3');
    g1.appendChild(UI.fld('Title', title)); g1.appendChild(UI.fld('Event', event_));
    var cd = UI.el('div'); cd.style.display = 'flex'; cd.style.gap = '8px'; cd.appendChild(cat); cd.appendChild(diff);
    g1.appendChild(UI.fld('Category / difficulty', cd));
    formCard.appendChild(g1);
    var g2 = UI.el('div', 'grid2');
    g2.appendChild(UI.fld('URL', url)); g2.appendChild(UI.fld('Flag', flag));
    formCard.appendChild(g2);
    var addBtn = UI.el('button', 'btn primary', '+ Add challenge');
    addBtn.type = 'button';
    addBtn.onclick = function () {
      if (!title.value.trim()) { flashEl(addBtn, 'Title needed!'); return; }
      Store.addChallenge({ title: title.value.trim(), event: event_.value.trim(), category: cat.value, difficulty: diff.value, status: 'todo', url: url.value.trim(), flag: flag.value.trim(), notes: '' });
      title.value = ''; event_.value = ''; url.value = ''; flag.value = '';
      renderTable();
    };
    formCard.appendChild(addBtn);

    function flashEl(btn, m) { var o = btn.textContent; btn.textContent = m; setTimeout(function () { btn.textContent = o; }, 1200); }

    // --- real-time search & filter bar directly above the challenge list ---
    var filtCard = UI.section(main, 'Search & filter challenges', 'chal-search-bar');
    filtCard.id = 'challengeSearchBar';
    var headRow = filtCard.querySelector('h3');
    if (headRow) headRow.style.marginBottom = '0';
    var searchHead = UI.el('div', 'chal-search-head');
    if (headRow && headRow.parentNode === filtCard) filtCard.removeChild(headRow);
    searchHead.appendChild(headRow || UI.el('h3', '', 'Search & filter challenges'));
    var matchCountEl = UI.el('span', 'chal-count');
    matchCountEl.id = 'challengeMatchCount';
    searchHead.appendChild(matchCountEl);
    filtCard.appendChild(searchHead);

    var fg = UI.el('div', 'chal-filter-grid');
    var fq = document.createElement('input');
    fq.type = 'search';
    fq.id = 'challengeSearchInput';
    fq.placeholder = 'Search by title, category, event, flag, notes...';
    if (fq.setAttribute) fq.setAttribute('aria-label', 'Search challenges');

    var fcat = document.createElement('select');
    fcat.id = 'challengeCategorySelect';
    fcat.appendChild(new Option('All categories', ''));
    CATS.forEach(function (c) { fcat.appendChild(new Option(c, c)); });
    if (initialCat) fcat.value = initialCat;

    var fdiff = document.createElement('select');
    fdiff.id = 'challengeDifficultySelect';
    fdiff.appendChild(new Option('All difficulties', ''));
    DIFFS.forEach(function (c) { fdiff.appendChild(new Option(c, c)); });

    var fstat = document.createElement('select');
    fstat.id = 'challengeStatusSelect';
    fstat.appendChild(new Option('All statuses', ''));
    STATUSES.forEach(function (c) { fstat.appendChild(new Option(c, c)); });

    var clearBtn = UI.el('button', 'btn btn-sm', 'Clear filters');
    clearBtn.type = 'button';
    clearBtn.id = 'challengeClearFilters';

    [ [fq,'Search'], [fcat,'Category'], [fdiff,'Difficulty'], [fstat,'Status'] ].forEach(function(p){ fg.appendChild(UI.fld(p[1], p[0])); });
    fg.appendChild(clearBtn);
    filtCard.appendChild(fg);

    // Quick-filter category buttons
    var chipRow = UI.el('div', 'chal-chip-row');
    chipRow.id = 'challengeCategoryChips';
    if (chipRow.setAttribute) {
      chipRow.setAttribute('role', 'group');
      chipRow.setAttribute('aria-label', 'Quick filter by category');
    }
    var chipButtons = [];
    function buildChip(label, val) {
      var b = UI.el('button', 'filter-chip', label);
      b.type = 'button';
      b._catVal = val;
      b.onclick = function () {
        fcat.value = val;
        renderTable();
      };
      chipButtons.push(b);
      chipRow.appendChild(b);
    }
    buildChip('All', '');
    CATS.forEach(function (c) { buildChip(c, c); });
    filtCard.appendChild(chipRow);

    function resetFilters() {
      fq.value = '';
      fcat.value = '';
      fdiff.value = '';
      fstat.value = '';
      renderTable();
    }
    clearBtn.onclick = resetFilters;
    [fq, fcat, fdiff, fstat].forEach(function (ctl) { ctl.oninput = renderTable; ctl.onchange = renderTable; });

    if (window.CTFReport) {
      var repRow = UI.el('div', 'btnrow report-toolbar');
      repRow.appendChild(UI.el('span', 'muted', 'Solved writeup report:'));
      var repPrev = UI.el('button', 'btn btn-xs', 'Preview report');
      repPrev.type = 'button';
      repPrev.onclick = function () { window.CTFReport.openReportModal(Store.data.challenges, { scope: 'solved' }); };
      var repMd = UI.el('button', 'btn btn-xs', 'Download .md');
      repMd.type = 'button';
      repMd.onclick = function () {
        var r = window.CTFReport.downloadMarkdown(Store.data.challenges, { scope: 'solved' });
        if (r.ok) UI.showSuccess(r.message); else UI.showWarning(r.message);
      };
      var repPdf = UI.el('button', 'btn btn-xs primary', 'Export .pdf');
      repPdf.type = 'button';
      repPdf.onclick = function () {
        var r = window.CTFReport.downloadPdf(Store.data.challenges, { scope: 'solved' });
        if (r.ok) UI.showSuccess(r.message); else UI.showWarning(r.message);
      };
      repRow.appendChild(repPrev);
      repRow.appendChild(repMd);
      repRow.appendChild(repPdf);
      filtCard.appendChild(repRow);
    }

    // --- challenge list ---
    var tableHolder = UI.el('div');
    tableHolder.id = 'challengeListSection';
    main.appendChild(tableHolder);

    function renderTable() {
      tableHolder.innerHTML = '';
      var q = (fq.value || '').trim().toLowerCase();
      var totalCount = Store.data.challenges.length;

      chipButtons.forEach(function (b) {
        var isActive = (b._catVal || '') === (fcat.value || '');
        b.className = 'filter-chip' + (isActive ? ' active' : '');
        if (b.setAttribute) b.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      });

      var hasFilter = Boolean(q || fcat.value || fdiff.value || fstat.value);
      clearBtn.disabled = !hasFilter;

      var list = Store.data.challenges.filter(function (c) {
        if (fcat.value && c.category !== fcat.value) return false;
        if (fdiff.value && c.difficulty !== fdiff.value) return false;
        if (fstat.value && c.status !== fstat.value) return false;
        if (q) {
          var hay = (c.title + ' ' + c.category + ' ' + c.difficulty + ' ' + c.event + ' ' + c.flag + ' ' + c.notes + ' ' + c.url).toLowerCase();
          if (hay.indexOf(q) < 0) return false;
        }
        return true;
      });

      matchCountEl.textContent = 'Showing ' + list.length + ' of ' + totalCount + (totalCount === 1 ? ' challenge' : ' challenges');

      if (!totalCount) {
        var emptyAll = UI.el('div', 'card empty-state');
        emptyAll.appendChild(UI.el('h3', '', 'No challenges logged yet'));
        emptyAll.appendChild(UI.el('p', '', 'Add a challenge above or capture one from an active CTF page via the Live Workspace.'));
        tableHolder.appendChild(emptyAll);
        return;
      }

      if (!list.length) {
        var noMatch = UI.el('div', 'card empty-state');
        noMatch.appendChild(UI.el('h3', '', 'No matching challenges'));
        noMatch.appendChild(UI.el('p', '', 'No records matched your current search or filters.'));
        var rstWrap = UI.el('div', 'btnrow empty-action');
        rstWrap.style.justifyContent = 'center';
        var rstBtn = UI.el('button', 'btn btn-sm', 'Clear active filters');
        rstBtn.type = 'button';
        rstBtn.onclick = resetFilters;
        rstWrap.appendChild(rstBtn);
        noMatch.appendChild(rstWrap);
        tableHolder.appendChild(noMatch);
        return;
      }

      list.forEach(function (c) { tableHolder.appendChild(challengeRow(c)); });
    }

    function challengeRow(c) {
      var card = UI.el('div', 'card');
      var head = UI.el('div', 'btnrow');
      head.style.marginBottom = '4px';
      head.appendChild(UI.el('b', '', esc(c.title)));
      head.appendChild(UI.el('span', 'badge cat', esc(c.category)));
      head.appendChild(UI.el('span', 'badge ' + c.difficulty.toLowerCase(), esc(c.difficulty)));
      head.appendChild(UI.el('span', 'badge ' + (c.status === 'solved' ? 'solved' : c.status === 'progress' ? 'progress' : 'todo'), c.status));
      var sp = UI.el('span', 'muted', c.event ? '@ ' + esc(c.event) : ''); sp.style.flex = '1';
      head.appendChild(sp);

      var statSel = document.createElement('select');
      statSel.style.width = 'auto';
      STATUSES.forEach(function (s) { statSel.appendChild(new Option(s, s)); });
      statSel.value = c.status;
      statSel.onchange = function () { Store.updateChallenge(c.id, { status: statSel.value }); renderTable(); };
      head.appendChild(statSel);
      card.appendChild(head);

      if (c.flag) {
        var fl = UI.el('div', 'kv');
        fl.appendChild(UI.el('b', '', 'FLAG'));
        var code = UI.el('code', 'breakall'); code.textContent = c.flag;
        fl.appendChild(code);
        fl.appendChild(UI.copyBtn(c.flag));
        card.appendChild(fl);
      }
      if (c.url) {
        // Only render safe http(s) links; other schemes (javascript:, data:)
        // are treated as plain text and never made clickable.
        var safeUrl = null;
        try {
          var u = new URL(c.url);
          if (u.protocol === 'http:' || u.protocol === 'https:') safeUrl = u.href;
        } catch (e) { /* not a valid URL */ }
        if (safeUrl) {
          var ur = UI.el('div', '');
          var a = UI.el('a', '', esc(safeUrl)); a.href = safeUrl; a.target = '_blank'; a.rel = 'noopener noreferrer';
          a.style.color = 'var(--accent2)';
          ur.appendChild(a);
          card.appendChild(ur);
        } else {
          var ur2 = UI.el('div', '');
          var sp = UI.el('span', 'muted', 'link: ' + esc(c.url));
          ur2.appendChild(sp);
          card.appendChild(ur2);
        }
      }
      var det = UI.el('details', 'note-box');
      det.appendChild(UI.el('summary', '', 'notes'));
      var notes = document.createElement('textarea');
      notes.rows = 3; notes.value = c.notes || '';
      notes.placeholder = 'recon notes, creds, ideas, commands tried...';
      var saveN = UI.el('button', 'btn btn-xs', 'Save notes');
      saveN.onclick = function () { Store.updateChallenge(c.id, { notes: notes.value }); flashEl(saveN, 'Saved!'); };
      det.appendChild(notes);
      var nr = UI.el('div', 'btnrow'); nr.appendChild(saveN); det.appendChild(nr);
      card.appendChild(det);

      var foot = UI.el('div', 'btnrow');
      if (c.difficulty !== 'Master') {
        var pbBtn = UI.el('button', 'btn btn-xs', 'Open playbook for this');
        pbBtn.onclick = function () { sessionStorage.setItem('ctfm_pb', JSON.stringify({ category: c.category, difficulty: c.difficulty })); location.hash = '#playbooks'; };
        foot.appendChild(pbBtn);
      }
      var del = UI.el('button', 'btn danger btn-xs', 'Delete');
      del.type = 'button';
      del.onclick = function () {
        UI.showConfirmDialog({
          title: 'Delete challenge',
          message: 'Delete "' + c.title + '"? This action cannot be undone.',
          confirmLabel: 'Delete',
          danger: true
        }).then(function (yes) {
          if (!yes) return;
          Store.removeChallenge(c.id);
          renderTable();
          UI.showSuccess('Deleted "' + c.title + '".');
        });
      };
      foot.appendChild(del);
      card.appendChild(foot);
      return card;
    }
    renderTable();
  };

  /* ================= SETTINGS ================= */
  Views.settings = function (main) {
    main.appendChild(UI.el('h1', '', 'Settings & Data'));

    if (window.CTFReport) {
      var repCard = UI.section(main, 'Solved challenges report (Markdown / PDF)');
      repCard.appendChild(UI.el('p', 'muted', 'Export solved challenges, flags, and notes as a formatted Markdown writeup or multi-page PDF report.'));
      var rRep = UI.el('div', 'btnrow');
      var prevBtn = UI.el('button', 'btn', 'Preview & configure...');
      prevBtn.type = 'button';
      prevBtn.onclick = function () { window.CTFReport.openReportModal(Store.data.challenges, { scope: 'solved' }); };
      var mdBtn = UI.el('button', 'btn', 'Download .md');
      mdBtn.type = 'button';
      mdBtn.onclick = function () {
        var r = window.CTFReport.downloadMarkdown(Store.data.challenges, { scope: 'solved' });
        if (r.ok) UI.showSuccess(r.message); else UI.showWarning(r.message);
      };
      var pdfBtn = UI.el('button', 'btn primary', 'Download .pdf');
      pdfBtn.type = 'button';
      pdfBtn.onclick = function () {
        var r = window.CTFReport.downloadPdf(Store.data.challenges, { scope: 'solved' });
        if (r.ok) UI.showSuccess(r.message); else UI.showWarning(r.message);
      };
      rRep.appendChild(prevBtn);
      rRep.appendChild(mdBtn);
      rRep.appendChild(pdfBtn);
      repCard.appendChild(rRep);
    }

    var exp = UI.section(main, 'Export / import');
    var ta = document.createElement('textarea');
    ta.rows = 8; ta.readOnly = true; ta.value = Store.exportJSON();
    exp.appendChild(ta);
    var r1 = UI.el('div', 'btnrow');
    var cp = UI.copyBtn(function () { return Store.exportJSON(); }, 'Copy to clipboard');
    var dl = UI.el('button', 'btn', 'Download .json');
    dl.type = 'button';
    dl.onclick = function () {
      try {
        var blob = new Blob([Store.exportJSON()], { type: 'application/json' });
        var fileName = 'ctf-master-data-' + new Date().toISOString().slice(0, 10) + '.json';
        var res = UI.downloadBlob(blob, fileName);
        if (res.ok) UI.showSuccess('Exported backup to ' + fileName);
      } catch (e) {
        UI.showError('Could not prepare JSON export: ' + (e && e.message ? e.message : 'unknown error'));
      }
    };
    var fi = document.createElement('input'); fi.type = 'file'; fi.accept = '.json,application/json'; fi.style.display = 'none';
    var imp = UI.el('button', 'btn', 'Import from file...');
    imp.type = 'button';
    imp.onclick = function () { fi.click(); };
    fi.onchange = function () {
      var f = fi.files[0]; if (!f) return;
      fi.value = '';
      var rd = new FileReader();
      rd.onerror = function () { UI.showError('Could not read the selected JSON file.'); };
      rd.onload = function () {
        var txt = rd.result;
        var preview;
        try { var p = JSON.parse(txt); preview = (p && p.challenges ? p.challenges.length : (p && p.data && p.data.challenges ? p.data.challenges.length : 0)); } catch (e) { preview = -1; }
        // Explicit confirmation before a destructive overwrite, plus backup guidance.
        var msg = 'Importing will REPLACE current challenges and notes.\n\n' +
          (preview < 0 ? 'Warning: this does not look like a valid JSON export.' : 'The file contains ~' + preview + ' challenge record(s).') +
          '\n\nTip: use Download .json first to back up current data.';
        UI.showConfirmDialog({
          title: 'Replace local data?',
          message: msg,
          confirmLabel: 'Import & replace',
          danger: true
        }).then(function (yes) {
          if (!yes) return;
          try {
            var r = Store.importJSON(txt);
            if (r.ok) {
              UI.showSuccess(r.message);
              route();
            } else {
              UI.showError('Import failed: ' + r.message);
            }
          } catch (e) {
            UI.showError('Import error: ' + e.message);
          }
        });
      };
      rd.readAsText(f);
    };
    r1.appendChild(cp); r1.appendChild(dl); r1.appendChild(imp); r1.appendChild(fi);
    exp.appendChild(r1);

    var pat = UI.section(main, 'Extra flag regex patterns');
    pat.appendChild(UI.el('p', 'muted', 'One per line. Used by flag scanners here and can be mirrored into the extension settings.'));
    var pta = document.createElement('textarea');
    pta.rows = 4; pta.value = (Store.data.patterns || []).join('\n');
    pta.placeholder = 'MYCTF\\{[^}]+\\}';
    pat.appendChild(pta);
    var psave = UI.el('button', 'btn primary', 'Save patterns');
    psave.type = 'button';
    psave.onclick = function () {
      var arr = pta.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      for (var i = 0; i < arr.length; i++) {
        try { new RegExp(arr[i]); } catch (e) {
          UI.showError('Invalid regex pattern: ' + arr[i]);
          return;
        }
        if (C.isSafeFlagRegex && !C.isSafeFlagRegex(arr[i])) {
          UI.showWarning('Regex rejected (invalid or could cause a hang / ReDoS): ' + arr[i] + ' — simplify it and avoid nested quantified groups like (a+)+.');
          return;
        }
      }
      Store.setPatterns(arr);
      UI.flash(psave, 'Saved!');
      UI.showSuccess('Saved ' + arr.length + ' flag pattern(s).');
    };
    pat.appendChild(psave);

    var wipe = UI.section(main, 'Danger zone', '');
    var wb = UI.el('button', 'btn danger', 'Wipe ALL local data');
    wb.type = 'button';
    wb.onclick = function () {
      UI.showConfirmDialog({
        title: 'Wipe all local data',
        message: 'Really delete every challenge, note, and custom pattern? This cannot be undone.',
        confirmLabel: 'Wipe all data',
        danger: true
      }).then(function (yes) {
        if (!yes) return;
        Store.wipe();
        location.hash = '#home';
        UI.showSuccess('All local data cleared.');
      });
    };
    wipe.appendChild(wb);
  };

  CTFRouter.start();
})();
