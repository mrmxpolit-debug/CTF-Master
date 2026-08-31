/* CTF Master — Payloads / Playbooks / Cheatsheets views */
'use strict';
(function () {
  var UI = window.UI;
  var Store = window.CTFStore;
  var Views = window.CTFViews;

  /* ============ PAYLOADS ============ */
  Views.payloads = function (main) {
    main.appendChild(UI.el('h1', '', 'Payload Reference'));
    main.appendChild(UI.el('p', 'sub', 'For authorized CTF challenges only. Replace YOUR_IP / PORT placeholders.'));

    var P = window.CTFPayloads;
    var grid = UI.el('div');
    Object.keys(P).forEach(function (cat) {
      var card = UI.section(grid, cat);
      var filter = document.createElement('input');
      filter.type = 'search'; filter.placeholder = 'filter...';
      filter.style.marginBottom = '8px';
      card.appendChild(filter);
      var listWrap = UI.el('div');
      card.appendChild(listWrap);
      card.appendChild(UI.copyBtn(P[cat].join('\n'), 'Copy category'));
      function render() {
        listWrap.innerHTML = '';
        P[cat].forEach(function (p) {
          if (filter.value && p.toLowerCase().indexOf(filter.value.toLowerCase()) < 0) return;
          var item = UI.el('div', 'kv');
          var code = UI.el('code', 'breakall'); code.textContent = p;
          item.style.borderBottom = '1px dashed #1d2940';
          item.appendChild(code);
          item.appendChild(UI.copyBtn(p));
          listWrap.appendChild(item);
        });
      }
      filter.oninput = render;
      render();
    });
    main.appendChild(grid);
  };

  /* ============ PLAYBOOKS ============ */
  Views.playbooks = function (main) {
    var PB = window.CTFPlaybooks;
    main.appendChild(UI.el('h1', '', 'Guided Playbooks'));
    main.appendChild(UI.el('p', 'sub', 'Pick a lane. Check steps off as you clear them — progress is saved.'));

    var preset = null;
    try { preset = JSON.parse(sessionStorage.getItem('ctfm_pb') || 'null'); sessionStorage.removeItem('ctfm_pb'); } catch (e) {}
    var state = {
      category: (preset && preset.category) || 'Web',
      difficulty: (preset && preset.difficulty) || 'Easy'
    };
    if (preset && PB.categories.indexOf(state.category) < 0) state.category = 'Web';

    // matrix selector
    var selCard = UI.section(main, 'Choose path');
    PB.difficulties.forEach(function (d) {
      selCard.appendChild(UI.el('div', 'nav-section', d));
      var g = UI.el('div', 'pb-grid');
      PB.categories.forEach(function (cat) {
        var b = UI.el('button', 'pb-cell', cat);
        b.onclick = function () {
          state.category = cat; state.difficulty = d; render();
        };
        b.dataset.cat = cat; b.dataset.diff = d;
        g.appendChild(b);
      });
      selCard.appendChild(g);
    });

    var body = UI.el('div');
    main.appendChild(body);

    function key() { return state.category + '/' + state.difficulty; }
    function render() {
      body.innerHTML = '';
      // highlight active cell
      selCard.querySelectorAll('.pb-cell').forEach(function (b) {
        b.classList.toggle('active', b.dataset.cat === state.category && b.dataset.diff === state.difficulty);
      });
      var steps = PB.data[state.category][state.difficulty];
      var done = Store.data.playbookState[key()] || [];
      var solvedCount = steps.filter(function (_, i) { return done[i]; }).length;

      var card = UI.el('div', 'card');
      card.appendChild(UI.el('h3', '', state.category + ' · ' + state.difficulty + ' — ' + solvedCount + '/' + steps.length + ' cleared'));
      var bar = UI.el('div', 'bar');
      bar.innerHTML = '<i style="width:' + Math.round(solvedCount / steps.length * 100) + '%"></i>';
      card.appendChild(bar);

      var list = UI.el('div', 'checklist');
      steps.forEach(function (step, i) {
        var lbl = UI.el('label');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = !!done[i];
        cb.onchange = function () { Store.toggleStep(key(), i); render(); };
        lbl.appendChild(cb);
        lbl.appendChild(UI.el('span', 'stepnum', String(i + 1).padStart(2, '0')));
        var txt = UI.el('span', done[i] ? 'done-step' : '');
        txt.textContent = step;
        lbl.appendChild(txt);
        list.appendChild(lbl);
      });
      card.appendChild(list);
      var reset = UI.el('button', 'btn btn-xs danger', 'Reset checklist');
      reset.onclick = function () { Store.resetSteps(key()); render(); };
      card.appendChild(reset);

      // next-difficulty teaser
      var di = PB.difficulties.indexOf(state.difficulty);
      if (di < PB.difficulties.length - 1) {
        var nxt = PB.difficulties[di + 1];
        var teaser = UI.el('p', 'muted');
        teaser.innerHTML = 'Cleared them all? Next stop: <a href="#playbooks" id="pbNext" style="color:var(--accent2)">' +
          esc(state.category) + ' · ' + nxt + '</a> — ' + PB.data[state.category][nxt].length + ' steps.';
        card.appendChild(teaser);
        setTimeout(function () {
          var a = card.querySelector('#pbNext');
          if (a) a.onclick = function (e) { e.preventDefault(); state.difficulty = nxt; render(); };
        }, 0);
      }
      body.appendChild(card);
    }

    function esc(s) { return UI.esc(s); }
    render();
  };

  /* ============ CHEATSHEETS ============ */
  Views.cheatsheets = function (main) {
    main.appendChild(UI.el('h1', '', 'Cheatsheets'));
    main.appendChild(UI.el('p', 'sub', 'Fast reference for the moments between "what now?" and flag submission.'));

    var SHEETS = {
      'Linux privesc quick wins': [
        'sudo -l                          # what can I run as root?',
        'find / -perm -4000 -type f 2>/dev/null   # SUID binaries',
        'getcap -r / 2>/dev/null          # capabilities',
        'cat /etc/crontab; ls -la /etc/cron*      # cron jobs',
        'ls -la /home /opt /tmp /var/backups      # loot spots',
        'env; history; cat ~/.bashrc      # creds in env/history',
        'pspy64                           # watch hidden processes',
        'linpeas.sh / linenum             # automate all of it'
      ],
      'Windows privesc quick wins': [
        'whoami /priv                     # check SeImpersonate etc.',
        'systeminfo | findstr /B /C:"OS" /C:"Hotfix"   # kernel version → potato/MS exploits',
        'reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated',
        'icacls "C:\\Path\\To\\Service.exe" # weak service perms',
        'winPEASany.exe                   # automate enumeration',
        'PowerUp.ps1: Invoke-AllChecks'
      ],
      'Useful one-liners': [
        'nc -lvnp PORT                    # listener',
        'python3 -m http.server PORT      # quick file server',
        'base64 -d file.b64 > out         # decode',
        'xxd file | head                  # hexdump peek',
        'file *; strings -n 8 *           # triage folder',
        'steghide extract -sf img.jpg     # try empty password first!',
        'zsteg -a img.png                 # PNG/BMP LSB all channels',
        'ffmpeg -i in.mp4 frame_%04d.png  # video frames → stego hunt'
      ],
      'Common ports & services': [
        '21 FTP — anonymous login? writable?',
        '22 SSH — user enum? old versions?',
        '80/443 HTTP(S) — dir bust, robots.txt, CMS fingerprint',
        '139/445 SMB — enum4linux, smbclient -L, NullSession',
        '3306 MySQL — default creds, version exploits',
        '3389 RDP — BlueKeep on old boxes',
        '5432 Postgres — default postgres:postgres',
        '6379 Redis — unauthenticated write → webshell/cron',
        '8080/8443 Tomcat/Jenkins — manager default creds',
        '27017 MongoDB — no auth?'
      ],
      'Hash format cheat sheet': [
        '32 hex  = MD5 (often passwords, NTLM too)',
        '40 hex  = SHA-1',
        '56 hex  = SHA-224',
        '64 hex  = SHA-256',
        '96 hex  = SHA-384',
        '128 hex = SHA-512 / Whirlpool',
        '$2y$…   = bcrypt (slow — john/hashcat only)',
        '$6$…    = sha512crypt (Unix /etc/shadow)',
        'hashcat -m 0 / -m 100 / -m 1400 / -m 1800'
      ],
      'CTF workflow discipline': [
        'Read the challenge description TWICE — hints hide in flavor text',
        'Name/title puns usually name the technique',
        'Keep notes per challenge (use this tracker!) with every command tried',
        'Stuck 30 min? Switch category, come back fresh',
        'Check for hidden params (?debug=1), source maps, .git, .DS_Store',
        'When you find ANY artifact, ask: what else references this?'
      ]
    };

    Object.keys(SHEETS).forEach(function (name) {
      var card = UI.section(main, name);
      var pre = UI.pre(SHEETS[name].join('\n'));
      card.appendChild(pre);
      card.appendChild(UI.copyBtn(SHEETS[name].join('\n')));
    });
  };
})();
