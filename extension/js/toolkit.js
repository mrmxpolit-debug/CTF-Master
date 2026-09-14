/* CTF Master — Toolkit UI (shared by popup + analyzer page) */
'use strict';

function initToolkit(root, opts) {
  opts = opts || {};
  var C = window.CTFCore, P = window.CTFPayloads;
  var state = { text: opts.initialText || '' };

  root.innerHTML =
    '<div class="tk">' +
      '<div class="tk-tabs" id="tkTabs"></div>' +
      '<div class="tk-body" id="tkBody"></div>' +
    '</div>';

  var tabsEl = root.querySelector('#tkTabs');
  var bodyEl = root.querySelector('#tkBody');
  var TABS = ['Auto', 'Codec', 'Ciphers', 'Hash / JWT', 'XOR', 'Payloads'];

  function renderTabs() {
    tabsEl.innerHTML = '';
    TABS.forEach(function (t) {
      var b = document.createElement('button');
      b.className = 'tk-tab' + (state.tab === t ? ' active' : '');
      b.textContent = t;
      b.onclick = function () { state.tab = t; renderTabs(); renderBody(); };
      tabsEl.appendChild(b);
    });
  }

  /* ---------- helpers ---------- */
  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html !== undefined) e.innerHTML = html;
    return e;
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function copyBtn(getText, label) {
    var b = el('button', 'btn btn-xs', label || 'Copy');
    b.onclick = function () {
      var v = typeof getText === 'function' ? getText() : getText;
      try { navigator.clipboard.writeText(String(v)); flash(b, 'Copied!'); }
      catch (e) { flash(b, 'Failed'); }
    };
    return b;
  }
  function flash(btn, msg) {
    var old = btn.textContent;
    btn.textContent = msg;
    setTimeout(function () { btn.textContent = old; }, 900);
  }
  function section(title, node) {
    var s = el('div', 'card');
    s.appendChild(el('h3', '', title));
    if (node) s.appendChild(node);
    bodyEl.appendChild(s);
    return s;
  }
  function ta(id, placeholder, value) {
    var t = document.createElement('textarea');
    t.id = id; t.placeholder = placeholder || ''; t.value = value || '';
    t.spellcheck = false;
    return t;
  }
  function inputRow(labelText, control) {
    var d = el('label', 'row');
    var sp = el('span', 'lbl', labelText);
    d.appendChild(sp); d.appendChild(control);
    return d;
  }
  function pre(text) {
    var p = el('pre', 'out');
    p.textContent = String(text);
    return p;
  }
  function getCustomPatterns(cb) {
    chrome.storage.local.get('ctfm_patterns', function (r) {
      var arr = r.ctfm_patterns;
      cb(arr && arr.length ? arr.map(function (p) { try { return new RegExp(p, 'gi'); } catch (e) { return null; } }).filter(Boolean) : null);
    });
  }

  /* ---------- AUTO tab ---------- */
  function runAuto() {
    var text = state.text;
    var wrap = el('div');
    if (!text.trim()) { wrap.appendChild(el('p', 'muted', 'Paste data above or right-click selected text → "Analyze in CTF Master".')); return wrap; }

    // flags
    var flagWrap = el('div');
    getCustomPatterns(function (patterns) {
      var flags = C.flagScan(text, patterns && patterns.length ? patterns.concat(C.DEFAULT_FLAG_PATTERNS) : null);
      if (flags.length) {
        var ul = el('ul', 'hits');
        flags.forEach(function (f) {
          var li = el('li', '', '<code></code> ');
          li.firstChild.textContent = f;
          li.appendChild(copyBtn(f));
          ul.appendChild(li);
        });
        flagWrap.appendChild(ul);
      } else flagWrap.appendChild(el('p', 'muted', 'No flag-like strings found.'));
    });
    section('Flag-like strings', flagWrap);

    // encoding guesses
    var guesses = C.detectEncodings(text);
    var gw = el('div');
    if (!guesses.length) gw.appendChild(el('p', 'muted', 'No obvious encodings detected.'));
    guesses.forEach(function (g) {
      var row = el('div', 'guess');
      var head = el('div', 'guess-head');
      head.appendChild(el('b', '', g.name + ' (' + Math.round(g.confidence * 100) + '%)'));
      head.appendChild(copyBtn(g.preview));
      row.appendChild(head);
      row.appendChild(pre(g.preview));
      gw.appendChild(row);
    });
    section('Encoding detection', gw);

    // hashes present in text
    var hashRe = /\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{56}\b|\b[0-9a-f]{64}\b|\b[0-9a-f]{96}\b|\b[0-9a-f]{128}\b/gi;
    var found = text.match(hashRe) || [];
    var hw = el('div');
    if (!found.length) hw.appendChild(el('p', 'muted', 'No raw hashes spotted.'));
    else {
      var ul2 = el('ul', 'hits');
      found.forEach(function (h) {
        var li = el('li', '', '<code></code> <span class="muted"></span> ');
        li.firstChild.textContent = h;
        li.querySelector('.muted').textContent = '[' + C.identifyHash(h).join(', ') + ']';
        li.appendChild(copyBtn(h));
        ul2.appendChild(li);
      });
      hw.appendChild(ul2);
      var crackBtn = el('button', 'btn', 'Try cracking against built-in wordlist');
      crackBtn.onclick = function () {
        crackBtn.disabled = true; crackBtn.textContent = 'Cracking...';
        Promise.all(found.map(function (h) { return tryCrackAll(h); })).then(function (rs) {
          crackBtn.disabled = false; crackBtn.textContent = 'Try cracking against built-in wordlist';
          rs.forEach(function (r) {
            hw.appendChild(el('p', r.found ? 'good' : 'muted',
              r.hash.slice(0, 20) + '… → ' + (r.found ? ('CRACKED: ' + r.found) : 'no match in wordlist')));
          });
        });
      };
      hw.appendChild(crackBtn);
    }
    section('Hashes in text', hw);

    // caesar top-3
    var top3 = C.caesarAll(text).slice(0, 3).filter(function (x) { return x.score > C.englishScore(text); });
    if (top3.length) {
      var cw = el('div');
      top3.forEach(function (cand) {
        var row = el('div', 'guess');
        row.appendChild(el('div', 'guess-head', '<b>ROT' + cand.shift + '</b>'));
        var p = pre(cand.text); row.appendChild(p);
        row.lastChild.style.maxHeight = '70px';
        cw.appendChild(row);
      });
      section('Caesar sweep — best shifts', cw);
    }

    // zero-width
    var zw = '';
    try { zw = C.zwDecode(text); } catch (e) {}
    if (zw && /[\u200b\u200c]/.test(text)) {
      var zwr = section('Hidden zero-width message!', el('div'));
      zwr.querySelector('div').appendChild(pre(zw));
      zwr.querySelector('div').appendChild(copyBtn(zw));
      zwr.classList.add('hot');
    }
  }
  function tryCrackAll(hashHex) {
    var ids = C.identifyHash(hashHex);
    var algo = ids.indexOf('SHA-1') >= 0 ? 'sha1' : ids.indexOf('SHA-256') >= 0 ? 'sha256' : 'md5';
    return C.crackHash(hashHex, window.CTFWordlist, algo).then(function (r) { r.hash = hashHex; return r; });
  }

  /* ---------- CODEC tab ---------- */
  var CODECS = [
    ['', '-- choose --'],
    ['b64d', 'Base64 → text'], ['b64e', 'text → Base64'],
    ['b32d', 'Base32 → text'], ['b32e', 'text → Base32'],
    ['b58d', 'Base58 → text'], ['b58e', 'text → Base58'],
    ['a85d', 'Ascii85 → text'], ['a85e', 'text → Ascii85'],
    ['hexd', 'Hex → text'], ['hexe', 'text → Hex'],
    ['bind', 'Binary → text'], ['bine', 'text → Binary'],
    ['decd', 'Decimal → text'], ['dece', 'text → Decimal'],
    ['octd', 'Octal → text'], ['octe', 'text → Octal'],
    ['urld', 'URL-decode'], ['urle', 'URL-encode'],
    ['htmld', 'HTML entities decode'], ['htmle', 'HTML entities encode'],
    ['rotd', 'ROT-N (N below)', 'n'],
    ['rot47', 'ROT47'],
    ['atbash', 'Atbash'],
    ['vigd', 'Vigenère decode (key below)', 'key'],
    ['vige', 'Vigenère encode (key below)', 'key'],
    ['raild', 'Rail fence decode (rails below)', 'rails'],
    ['raile', 'Rail fence encode (rails below)', 'rails'],
    ['morsed', 'Morse → text'], ['morsee', 'text → Morse'],
    ['a1z26d', 'A1Z26 → text'], ['a1z26e', 'text → A1Z26'],
    ['bacond', 'Baconian → text'], ['bacone', 'text → Baconian'],
    ['xork', 'XOR with key (key below)', 'key']
  ];
  function runCodec() {
    var op = root.querySelector('#codecSel').value;
    var src = root.querySelector('#codecIn').value;
    var param = (root.querySelector('#codecParam').value || '').trim();
    var out;
    try {
      switch (op) {
        case 'b64d': out = C.b64Decode(src); break;
        case 'b64e': out = C.b64Encode(src); break;
        case 'b32d': out = C.b32Decode(src); break;
        case 'b32e': out = C.b32Encode(src); break;
        case 'b58d': out = C.b58Decode(src); break;
        case 'b58e': out = C.b58Encode(src); break;
        case 'a85d': out = C.a85Decode(src); break;
        case 'a85e': out = C.a85Encode(src); break;
        case 'hexd': out = C.bytesToUtf8(C.fromHex(src)); break;
        case 'hexe': out = C.toHex(C.utf8ToBytes(src)); break;
        case 'bind': out = C.decodeRadix(src, 2); break;
        case 'bine': out = C.encodeRadix(src, 2, ' '); break;
        case 'decd': out = C.decodeRadix(src, 10); break;
        case 'dece': out = C.encodeRadix(src, 10, ' '); break;
        case 'octd': out = C.decodeRadix(src, 8); break;
        case 'octe': out = C.encodeRadix(src, 8, ' '); break;
        case 'urld': out = C.urlDecode(src); break;
        case 'urle': out = C.urlEncode(src); break;
        case 'htmld': out = C.htmlDecode(src); break;
        case 'htmle': out = C.htmlEncode(src); break;
        case 'rotd': out = C.rotN(src, parseInt(param || '13', 10)); break;
        case 'rot47': out = C.rot47(src); break;
        case 'atbash': out = C.atbash(src); break;
        case 'vigd': out = C.vigenereDecode(src, param); break;
        case 'vige': out = C.vigenereEncode(src, param); break;
        case 'raild': out = C.railFenceDecode(src, parseInt(param || '3', 10)); break;
        case 'raile': out = C.railFenceEncode(src, parseInt(param || '3', 10)); break;
        case 'morsed': out = C.morseDecode(src); break;
        case 'morsee': out = C.morseEncode(src); break;
        case 'a1z26d': out = C.a1z26Decode(src); break;
        case 'a1z26e': out = C.a1z26Encode(src); break;
        case 'bacond': out = C.baconianDecode(src); break;
        case 'bacone': out = C.baconianEncode(src); break;
        case 'xork': out = C.xorWithKey(src, param || 'key'); break;
        default: out = '';
      }
    } catch (e) { out = '[error] ' + e.message; }
    var box = root.querySelector('#codecOutBox');
    box.innerHTML = '';
    var bar = el('div', 'out-bar');
    bar.appendChild(el('span', 'muted', 'Output (' + String(out).length + ' chars)'));
    var swap = el('button', 'btn btn-xs', '↑ Use as input');
    swap.onclick = function () { root.querySelector('#codecIn').value = out; };
    bar.appendChild(swap);
    bar.appendChild(copyBtn(out));
    box.appendChild(bar);
    box.appendChild(pre(out));
  }
  function codecTab() {
    var w = el('div');
    var sel = el('select'); sel.id = 'codecSel';
    CODECS.forEach(function (cd) {
      var o = document.createElement('option');
      o.value = cd[0]; o.textContent = cd[1];
      sel.appendChild(o);
    });
    var param = el('input'); param.type = 'text'; param.id = 'codecParam'; param.placeholder = 'param';
    var run = el('button', 'btn primary', 'Run');
    run.onclick = runCodec;
    var grid = el('div', 'grid2');
    grid.appendChild(inputRow('Operation', sel));
    grid.appendChild(inputRow('Param', param));
    w.appendChild(grid);
    w.appendChild(ta('codecIn', 'input text...', state.text));
    w.appendChild(run);
    var box = el('div'); box.id = 'codecOutBox'; w.appendChild(box);

    sel.onchange = function () {
      var need = (CODECS.find(function (c) { return c[0] === sel.value; }) || [])[2];
      param.style.display = need ? '' : 'none';
      param.placeholder = need === 'n' ? 'shift N (default 13)' : need === 'rails' ? 'number of rails (default 3)' : need || '';
    };
    param.style.display = 'none';
    return w;
  }

  /* ---------- CIPHERS tab ---------- */
  function ciphersTab() {
    var w = el('div');
    w.appendChild(el('p', 'muted', 'Full Caesar sweep of current input — ranked by English-likeness.'));
    var btn = el('button', 'btn primary', 'Sweep all 25 Caesar shifts');
    var res = el('div');
    btn.onclick = function () {
      res.innerHTML = '';
      var text = state.text || root.querySelector('#cipherIn').value;
      if (!text.trim()) { res.appendChild(el('p', 'muted', 'Enter text first.')); return; }
      C.caesarAll(text).slice(0, 8).forEach(function (cand) {
        var row = el('div', 'guess');
        var h = el('div', 'guess-head', 'ROT<b>' + cand.shift + '</b> · score ' + Math.round(cand.score));
        h.appendChild(copyBtn(cand.text));
        row.appendChild(h);
        var p = pre(cand.text); p.style.maxHeight = '60px'; row.appendChild(p);
        res.appendChild(row);
      });
    };
    var freqBtn = el('button', 'btn', 'Letter frequency + IC');
    freqBtn.onclick = function () {
      var fr = C.charFrequency(state.text || root.querySelector('#cipherIn').value);
      res.innerHTML = '';
      var info = el('p', '', 'Total letters: ' + fr.totalLetters + ' · Index of Coincidence: ' + fr.indexOfCoincidence +
        ' <span class="muted">(English ≈ 0.0667, random ≈ 0.0385)</span>');
      res.appendChild(info);
      fr.letters.filter(function (l) { return l.count; }).forEach(function (l) {
        var bar = el('div', 'freqbar');
        bar.innerHTML = '<span>' + esc(l.letter.toUpperCase()) + '</span><i style="width:' + Math.min(100, l.pct * 6) + '%"></i><em>' + l.count + '</em>';
        res.appendChild(bar);
      });
    };
    var rowBtns = el('div', 'btnrow');
    rowBtns.appendChild(btn); rowBtns.appendChild(freqBtn);
    w.appendChild(rowBtns);
    w.appendChild(ta('cipherIn', 'ciphertext...', state.text));
    w.appendChild(res);
    return w;
  }

  /* ---------- HASH/JWT tab ---------- */
  function hashTab() {
    var w = el('div');

    var computeBtn = el('button', 'btn primary', 'Hash input');
    var hashOut = el('div');
    computeBtn.onclick = function () {
      var t = state.text || root.querySelector('#hashIn').value;
      hashOut.innerHTML = '';
      C.hashAll(t).then(function (hs) {
        Object.keys(hs).forEach(function (k) {
          if (!hs[k]) return;
          var line = el('div', 'kv');
          line.appendChild(el('b', '', k.toUpperCase()));
          var code = el('code', '', hs[k]); code.className = 'breakall';
          line.appendChild(code);
          line.appendChild(copyBtn(hs[k]));
          hashOut.appendChild(line);
        });
        if (!C.subtleAvailable()) hashOut.appendChild(el('p', 'muted', 'SHA-384/512 need a secure context — open via dashboard server or extension page.'));
      });
    };
    w.appendChild(computeBtn);
    w.appendChild(ta('hashIn', 'text to hash...', state.text));
    w.appendChild(hashOut);

    w.appendChild(el('hr'));
    w.appendChild(el('h3', '', 'Identify & crack a hash'));
    var target = el('input'); target.placeholder = 'paste hash...';
    var ident = el('p', 'muted', '');
    target.oninput = function () {
      var v = target.value.trim();
      ident.textContent = v ? 'Likely: ' + C.identifyHash(v).join(', ') : '';
    };
    var wlSel = el('select');
    ['Built-in common passwords'].forEach(function (o) { var x = document.createElement('option'); x.textContent = o; wlSel.appendChild(x); });
    var customWl = ta('wlIn', 'optional: paste custom wordlist, one per line...');
    var goBtn = el('button', 'btn', 'Crack it');
    var crackOut = el('div');
    goBtn.onclick = function () {
      var h = target.value.trim();
      crackOut.innerHTML = '';
      if (!/^[0-9a-f]{32,128}$/i.test(h)) { crackOut.appendChild(el('p', 'bad', 'Not a plain hex hash: ' + C.identifyHash(h).join(', '))); return; }
      var words = customWl.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      if (!words.length) words = window.CTFWordlist;
      var algo = h.length === 40 ? 'sha1' : h.length === 64 ? 'sha256' : h.length === 32 ? 'md5' : null;
      if (!algo) { crackOut.appendChild(el('p', 'bad', 'Built-in cracking supports MD5/SHA-1/SHA-256 only. Use hashcat/john for the rest.')); return; }
      goBtn.disabled = true; goBtn.textContent = 'Trying ' + words.length + ' candidates...';
      C.crackHash(h, words, algo).then(function (r) {
        goBtn.disabled = false; goBtn.textContent = 'Crack it';
        var msg = document.createElement('p');
        // r.found comes from the (possibly user-supplied) wordlist - render as
        // text to avoid DOM-XSS.
        msg.textContent = r.found
          ? 'CRACKED → "' + r.found + '" after ' + r.tried + ' tries.'
          : 'No match after ' + r.tried + ' tries. Bigger wordlist needed (rockyou + rules).';
        msg.className = r.found ? 'good' : 'muted';
        crackOut.appendChild(msg);
      });
    };
    w.appendChild(inputRow('Target hash', target));
    w.appendChild(ident);
    w.appendChild(inputRow('Wordlist', wlSel));
    w.appendChild(customWl);
    w.appendChild(goBtn);
    w.appendChild(crackOut);

    w.appendChild(el('hr'));
    w.appendChild(el('h3', '', 'JWT inspector'));
    var jwtBtn = el('button', 'btn', 'Decode JWT from input');
    var jwtOut = el('div');
    jwtBtn.onclick = function () {
      jwtOut.innerHTML = '';
      try {
        var jd = C.jwtDecode(state.text || root.querySelector('#hashIn').value);
        var hd = el('pre', 'out'); hd.textContent = JSON.stringify(jd.header, null, 2);
        var pd = el('pre', 'out'); pd.textContent = JSON.stringify(jd.payload, null, 2);
        jwtOut.appendChild(el('b', '', 'Header')); jwtOut.appendChild(hd);
        jwtOut.appendChild(el('b', '', 'Payload')); jwtOut.appendChild(pd);
        jd.notes.forEach(function (nn) { jwtOut.appendChild(el('p', 'hint', '• ' + nn)); });
      } catch (e) { jwtOut.appendChild(el('p', 'bad', e.message)); }
    };
    w.appendChild(jwtBtn);
    w.appendChild(jwtOut);
    return w;
  }

  /* ---------- XOR tab ---------- */
  function xorTab() {
    var w = el('div');
    var key = el('input'); key.placeholder = 'key (string)';
    var hexMode = document.createElement('input'); hexMode.type = 'checkbox'; hexMode.id = 'xorHex';
    var hexLbl = el('label', 'inline', ''); hexLbl.appendChild(hexMode); hexLbl.appendChild(document.createTextNode(' input is hex'));

    var applyBtn = el('button', 'btn primary', 'XOR with key');
    var bruteBtn = el('button', 'btn', 'Brute single-byte key');
    var out = el('div');

    function toBytes(v, asHex) { return asHex ? C.fromHex(v) : C.strToLatin1(v); }
    applyBtn.onclick = function () {
      var k = key.value;
      if (!k) { out.innerHTML = ''; out.appendChild(el('p', 'bad', 'Key required')); return; }
      var data = toBytes(state.text || root.querySelector('#xorIn').value, hexMode.checked);
      var xored = C.xorBytesWithKey(data, C.strToLatin1(k));
      out.innerHTML = '';
      var asHex = el('pre', 'out'); asHex.textContent = C.toHex(xored);
      var asTxt = el('pre', 'out'); asTxt.textContent = C.latin1FromBytes(xored);
      out.appendChild(el('b', '', 'As hex')); out.appendChild(asHex);
      out.appendChild(el('b', '', 'As latin-1')); out.appendChild(asTxt);
      out.appendChild(copyBtn(asTxt.textContent, 'Copy latin-1'));
    };
    bruteBtn.onclick = function () {
      var data = toBytes(state.text || root.querySelector('#xorIn').value, hexMode.checked);
      var tops = C.xorBruteSingle(data, 6);
      out.innerHTML = '';
      tops.forEach(function (r) {
        var row = el('div', 'guess');
        var h = el('div', 'guess-head', '<b>key 0x' + r.hex + ' (' + r.key + ')</b> · score ' + Math.round(r.score));
        h.appendChild(copyBtn(r.text));
        row.appendChild(h);
        var p = pre(r.text); p.style.maxHeight = '60px'; row.appendChild(p);
        out.appendChild(row);
      });
    };
    var br = el('div', 'btnrow'); br.appendChild(applyBtn); br.appendChild(bruteBtn);
    w.appendChild(inputRow('Key', key));
    w.appendChild(hexLbl);
    w.appendChild(br);
    w.appendChild(ta('xorIn', 'ciphertext (text or hex)...', state.text));
    w.appendChild(out);
    return w;
  }

  /* ---------- PAYLOADS tab ---------- */
  function payloadTab() {
    var w = el('div');
    var sel = el('select');
    var list = el('div');
    var filter = el('input'); filter.placeholder = 'filter payloads...';
    filter.oninput = renderList;
    sel.onchange = renderList;
    Object.keys(P).forEach(function (cat) {
      var o = document.createElement('option'); o.textContent = cat; sel.appendChild(o);
    });
    var copyCat = el('button', 'btn btn-xs', 'Copy all in category');
    copyCat.onclick = function () {
      navigator.clipboard.writeText(P[sel.value].join('\n'));
      flash(copyCat, 'Copied!');
    };
    function renderList() {
      list.innerHTML = '';
      var q = filter.value.toLowerCase();
      P[sel.value].forEach(function (pl) {
        if (q && pl.toLowerCase().indexOf(q) < 0) return;
        var item = el('div', 'payload');
        // Payloads can contain <script>, <img onerror>, SSTI etc. Always render
        // as text so they can never execute inside the extension UI (DOM-XSS).
        var code = document.createElement('code');
        code.className = 'breakall';
        code.textContent = pl;
        item.appendChild(code);
        item.appendChild(copyBtn(pl));
        list.appendChild(item);
      });
    }
    w.appendChild(inputRow('Category', sel));
    w.appendChild(filter);
    w.appendChild(copyCat);
    w.appendChild(list);
    renderList();
    return w;
  }

  /* ---------- main ---------- */
  state.tab = TABS[0];
  function renderBody() {
    bodyEl.innerHTML = '';
    if (state.tab !== 'Payloads') {
      var inp = ta('tkMain', 'paste ciphertext / challenge data here...', state.text);
      inp.oninput = function () { state.text = inp.value; };
      inp.style.height = '84px';
      bodyEl.appendChild(inp);
      var actions = el('div', 'btnrow');
      var analyze = el('button', 'btn primary', state.tab === 'Auto' ? 'Analyze' : 'Use this text');
      analyze.onclick = function () {
        if (state.tab === 'Auto') runAuto();
        else { bodyEl.innerHTML = ''; buildTab(true); }
      };
      actions.appendChild(analyze);
      if (opts.canScanPage) {
        var scan = el('button', 'btn', 'Scan current page for flags');
        scan.onclick = function () {
          chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
            if (!tabs[0]) return;
            chrome.scripting.executeScript(
              { target: { tabId: tabs[0].id }, func: function () { return document.body ? document.body.innerText.slice(0, 300000) : ''; } },
              function (results) {
                state.text = (results && results[0] && results[0].result) || '';
                var t = root.querySelector('#tkMain'); if (t) t.value = state.text;
                runAuto();
              });
          });
        };
        actions.appendChild(scan);
      }
      bodyEl.appendChild(actions);
    }
    buildTab(false);
  }
  function buildTab(replaceInput) {
    var view = null;
    if (state.tab === 'Auto') { runAuto(); return; }
    if (state.tab === 'Codec') view = codecTab();
    if (state.tab === 'Ciphers') view = ciphersTab();
    if (state.tab === 'Hash / JWT') view = hashTab();
    if (state.tab === 'XOR') view = xorTab();
    if (state.tab === 'Payloads') view = payloadTab();
    if (view) bodyEl.appendChild(view);
  }

  renderTabs();
  renderBody();
}
window.initToolkit = initToolkit;
