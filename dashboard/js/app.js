/* CTF Master — dashboard shell, router, shared helpers, Home/Challenges/Settings */
'use strict';

var UI = {
  el: function (tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html !== undefined) e.innerHTML = html;
    return e;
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
  }
};

(function () {
  var C = window.CTFCore;
  var Store = window.CTFStore;

  /* ---------- shell ---------- */
  var NAV = [
    { id: 'home', label: 'Home', section: null },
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
  }

  function route() {
    var id = (location.hash || '#home').slice(1);
    if (!Views[id]) id = 'home';
    buildNav(id);
    var main = document.getElementById('main');
    main.innerHTML = '';
    try { Views[id](main); }
    catch (e) {
      main.appendChild(UI.el('p', 'bad', 'View error: ' + e.message));
      console.error(e);
    }
  }

  window.CTFViews = Views;
  window.CTFRouter = { start: function () { window.addEventListener('hashchange', route); route(); } };

  /* ================= HOME ================= */
  Views.home = function (main) {
    main.appendChild(UI.el('h1', '', 'Command Center'));
    main.appendChild(UI.el('p', 'sub', 'Your master-level CTF workspace — track challenges, decode anything, follow playbooks.'));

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
    if (!recent.length) rc.appendChild(UI.el('p', 'muted', 'No challenges yet — add your first one in the Challenges tab.'));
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
    [['+ Add challenge', '#challenges'], ['Open a playbook', '#playbooks'], ['Decode something', '#decoder']].forEach(function (q) {
      var b = UI.el('button', 'btn', q[0]);
      b.onclick = function () { location.hash = q[1]; };
      row.appendChild(b);
    });
    quick.appendChild(row);
  };

  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  UI.esc = esc;

  /* ================= CHALLENGES ================= */
  Views.challenges = function (main) {
    main.appendChild(UI.el('h1', '', 'Challenge Tracker'));
    main.appendChild(UI.el('p', 'sub', 'Log every challenge. Notes persist locally; export before switching machines.'));

    var CATS = ['Web', 'Crypto', 'Forensics', 'Reversing', 'Pwn', 'OSINT', 'Misc'];
    var DIFFS = ['Easy', 'Medium', 'Hard', 'Master'];
    var STATUSES = ['todo', 'progress', 'solved'];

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
    addBtn.onclick = function () {
      if (!title.value.trim()) { flashEl(addBtn, 'Title needed!'); return; }
      Store.addChallenge({ title: title.value.trim(), event: event_.value.trim(), category: cat.value, difficulty: diff.value, status: 'todo', url: url.value.trim(), flag: flag.value.trim(), notes: '' });
      title.value = ''; event_.value = ''; url.value = ''; flag.value = '';
      renderTable();
    };
    formCard.appendChild(addBtn);

    function flashEl(btn, m) { var o = btn.textContent; btn.textContent = m; setTimeout(function () { btn.textContent = o; }, 1200); }

    // --- filters ---
    var filtCard = UI.section(main, 'Filter');
    var fg = UI.el('div', 'grid3');
    var fq = document.createElement('input'); fq.type = 'search'; fq.placeholder = 'search title/event/flag/notes...';
    var fcat = document.createElement('select'); fcat.appendChild(new Option('all categories', '')); CATS.forEach(function (c) { fcat.appendChild(new Option(c, c)); });
    var fdiff = document.createElement('select'); fdiff.appendChild(new Option('all difficulties', '')); DIFFS.forEach(function (c) { fdiff.appendChild(new Option(c, c)); });
    var fstat = document.createElement('select'); fstat.appendChild(new Option('all statuses', '')); STATUSES.forEach(function (c) { fstat.appendChild(new Option(c, c)); });
    [ [fq,'Search'], [fcat,'Category'], [fdiff,'Difficulty'] ].forEach(function(p){ fg.appendChild(UI.fld(p[1], p[0])); });
    fg.appendChild(UI.fld('Status', fstat));
    filtCard.appendChild(fg);
    [fq, fcat, fdiff, fstat].forEach(function (ctl) { ctl.oninput = renderTable; ctl.onchange = renderTable; });

    // --- table ---
    var tableHolder = UI.el('div');
    main.appendChild(tableHolder);

    function renderTable() {
      tableHolder.innerHTML = '';
      var list = Store.data.challenges.filter(function (c) {
        if (fcat.value && c.category !== fcat.value) return false;
        if (fdiff.value && c.difficulty !== fdiff.value) return false;
        if (fstat.value && c.status !== fstat.value) return false;
        if (fq.value) {
          var hay = (c.title + ' ' + c.event + ' ' + c.flag + ' ' + c.notes + ' ' + c.url).toLowerCase();
          if (hay.indexOf(fq.value.toLowerCase()) < 0) return false;
        }
        return true;
      });
      if (!list.length) { tableHolder.appendChild(UI.el('p', 'muted', 'Nothing matches.')); return; }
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
        var ur = UI.el('div', '');
        var a = UI.el('a', '', esc(c.url)); a.href = c.url; a.target = '_blank'; a.rel = 'noopener';
        a.style.color = 'var(--accent2)';
        ur.appendChild(a);
        card.appendChild(ur);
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
      del.onclick = function () {
        if (confirm('Delete "' + c.title + '"?')) { Store.removeChallenge(c.id); renderTable(); }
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

    var exp = UI.section(main, 'Export / import');
    var ta = document.createElement('textarea');
    ta.rows = 8; ta.readOnly = true; ta.value = Store.exportJSON();
    exp.appendChild(ta);
    var r1 = UI.el('div', 'btnrow');
    var cp = UI.copyBtn(function () { return Store.exportJSON(); }, 'Copy to clipboard');
    var dl = UI.el('button', 'btn', 'Download .json');
    dl.onclick = function () {
      var blob = new Blob([Store.exportJSON()], { type: 'application/json' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'ctf-master-data-' + new Date().toISOString().slice(0, 10) + '.json';
      a.click();
    };
    var fi = document.createElement('input'); fi.type = 'file'; fi.accept = '.json,application/json'; fi.style.display = 'none';
    var imp = UI.el('button', 'btn', 'Import from file...');
    imp.onclick = function () { fi.click(); };
    fi.onchange = function () {
      var f = fi.files[0]; if (!f) return;
      var rd = new FileReader();
      rd.onload = function () {
        try { Store.importJSON(rd.result); alert('Imported!'); location.reload(); }
        catch (e) { alert('Import failed: ' + e.message); }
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
    psave.onclick = function () {
      var arr = pta.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      for (var i = 0; i < arr.length; i++) { try { new RegExp(arr[i]); } catch (e) { alert('Bad regex: ' + arr[i]); return; } }
      Store.setPatterns(arr);
      UI.flash(psave, 'Saved!');
    };
    pat.appendChild(psave);

    var wipe = UI.section(main, 'Danger zone', '');
    var wb = UI.el('button', 'btn danger', 'Wipe ALL local data');
    wb.onclick = function () {
      if (confirm('Really delete every challenge, note and pattern?')) { Store.wipe(); location.hash = '#home'; }
    };
    wipe.appendChild(wb);
  };

  CTFRouter.start();
})();
