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
  if (tabsEl && tabsEl.setAttribute) {
    tabsEl.setAttribute('role', 'tablist');
    tabsEl.setAttribute('aria-label', 'Toolkit sections');
  }
  if (bodyEl && bodyEl.setAttribute) {
    bodyEl.setAttribute('role', 'tabpanel');
  }
  var TABS = ['Auto', 'Codec', 'Ciphers', 'Hash / JWT', 'XOR', 'Payloads', 'Solver', 'Question Solver', 'Challenge'];

  function renderTabs() {
    tabsEl.innerHTML = '';
    TABS.forEach(function (t) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'tk-tab' + (state.tab === t ? ' active' : '');
      b.textContent = t;
      if (b.setAttribute) {
        b.setAttribute('role', 'tab');
        b.setAttribute('aria-selected', state.tab === t ? 'true' : 'false');
      }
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
    b.type = 'button';
    b.onclick = function () {
      var v = typeof getText === 'function' ? getText() : getText;
      copyValue(v, b);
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
  function copyValue(text, btn) {
    if (typeof navigator === 'undefined' || !navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      flash(btn, 'Failed');
      return;
    }
    try {
      var res = navigator.clipboard.writeText(String(text));
      if (res && typeof res.then === 'function') {
        res.then(function () { flash(btn, 'Copied!'); }, function () { flash(btn, 'Failed'); });
      } else {
        flash(btn, 'Copied!');
      }
    } catch (e) {
      flash(btn, 'Failed');
    }
  }
  function attachAnalysisToggle(btn, host, result, closedLabel, openLabel) {
    var analysisCard = null;
    if (btn.setAttribute) btn.setAttribute('aria-expanded', 'false');
    btn.onclick = function () {
      if (analysisCard) {
        var isHidden = analysisCard.style.display === 'none';
        analysisCard.style.display = isHidden ? '' : 'none';
        btn.textContent = isHidden ? openLabel : closedLabel;
        if (btn.setAttribute) btn.setAttribute('aria-expanded', isHidden ? 'true' : 'false');
        return;
      }
      analysisCard = el('div', 'card');
      var head = el('div', 'guess-head');
      head.appendChild(el('h3', '', 'FULL ANALYSIS JSON'));
      var jsonStr = '';
      try { jsonStr = JSON.stringify(result, null, 2); }
      catch (e) { jsonStr = String(result); }
      head.appendChild(copyBtn(function () { return jsonStr; }, 'Copy JSON'));
      analysisCard.appendChild(head);
      analysisCard.appendChild(pre(jsonStr));
      host.appendChild(analysisCard);
      btn.textContent = openLabel;
      if (btn.setAttribute) btn.setAttribute('aria-expanded', 'true');
    };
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

    // Run recursive solver for deep analysis
    var S = window.CTFSolver;
    if (S && text.trim().length > 0) {
      chrome.storage.local.get('ctfm_patterns', function (r) {
        var patterns = r.ctfm_patterns;
        var customPatterns = patterns && patterns.length ? patterns.map(function (p) {
          try { return new RegExp(p, 'gi'); } catch (e) { return null; }
        }).filter(Boolean) : null;

        var solverResult = S.solve(text, { customPatterns: customPatterns });

        // Solving chain
        if (solverResult.chain && solverResult.chain.length > 0) {
          var chainCard = el('div', 'card');
          chainCard.appendChild(el('h3', '', 'SOLVING CHAIN'));
          chainCard.appendChild(pre(solverResult.chain.join(' → ')));
          wrap.appendChild(chainCard);
        }

        // Best answer
        var ansCard = el('div', 'card');
        ansCard.appendChild(el('h3', '', 'BEST ANSWER'));
        if (solverResult.bestAnswer) {
          var ansPre = pre(solverResult.bestAnswer);
          ansPre.style.maxHeight = '200px';
          ansCard.appendChild(ansPre);
        } else {
          ansCard.appendChild(el('p', 'muted', 'No clear answer found'));
        }
        wrap.appendChild(ansCard);

        // Answer type & confidence
        var metaCard = el('div', 'card');
        metaCard.appendChild(el('h3', '', 'ANSWER TYPE'));
        metaCard.appendChild(pre(solverResult.candidates[0] ? solverResult.candidates[0].type : 'UNKNOWN'));
        wrap.appendChild(metaCard);

        var confCard = el('div', 'card');
        confCard.appendChild(el('h3', '', 'CONFIDENCE'));
        confCard.appendChild(pre((solverResult.bestConfidenceLabel || 'CANDIDATE') + ' (' + Math.round(solverResult.bestConfidence * 100) + '%)'));
        wrap.appendChild(confCard);

        // If we found a flag, show it prominently
        if (solverResult.bestFlag) {
          var flagCard = el('div', 'card hot');
          flagCard.appendChild(el('h3', '', 'FLAG FOUND'));
          flagCard.appendChild(pre(solverResult.bestFlag));
          var copyF = el('button', 'btn primary', 'Copy Flag');
          copyF.onclick = function () {
            navigator.clipboard.writeText(solverResult.bestFlag);
            flash(copyF, 'Copied!');
          };
          flagCard.appendChild(copyF);
          wrap.appendChild(flagCard);
        }
      });
    }

    // flags (original)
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

  /* ---------- SOLVER tab ---------- */
  function solverTab() {
    var S = window.CTFSolver;
    if (!S) {
      var err = el('div', 'card');
      err.appendChild(el('h3', '', 'Solver unavailable'));
      err.appendChild(el('p', 'bad', 'CTFSolver not loaded. Check console.'));
      return err;
    }

    var w = el('div');
    var inp = ta('solverIn', 'Paste challenge text, encoded data, or ciphertext...', state.text);
    inp.style.height = '100px';
    w.appendChild(inp);

    var actions = el('div', 'btnrow');
    var solveBtn = el('button', 'btn primary', 'Solve');
    var usePageBtn = el('button', 'btn', 'Use Current Page Text');
    var useSelectionBtn = el('button', 'btn', 'Use Selected Text');
    actions.appendChild(solveBtn);
    actions.appendChild(usePageBtn);
    actions.appendChild(useSelectionBtn);
    w.appendChild(actions);

    var outWrap = el('div');
    w.appendChild(outWrap);

    function renderResult(result) {
      outWrap.innerHTML = '';
      if (!result) {
        outWrap.appendChild(el('p', 'muted', 'No result.'));
        return;
      }

      // Detected type
      var detCard = el('div', 'card');
      detCard.appendChild(el('h3', '', 'DETECTED'));
      var firstCand = result.candidates[0];
      if (firstCand && firstCand.transform !== 'input') {
        detCard.appendChild(pre(firstCand.transform));
      } else {
        detCard.appendChild(el('p', 'muted', 'No encoding detected'));
      }
      outWrap.appendChild(detCard);

      // Solving chain
      if (result.chain && result.chain.length > 0) {
        var chainCard = el('div', 'card');
        chainCard.appendChild(el('h3', '', 'SOLVING CHAIN'));
        chainCard.appendChild(pre(result.chain.join(' → ')));
        outWrap.appendChild(chainCard);
      }

      // Answer
      var ansCard = el('div', 'card');
      ansCard.appendChild(el('h3', '', 'ANSWER'));
      if (result.bestAnswer) {
        var ansPre = pre(result.bestAnswer);
        ansPre.style.maxHeight = '200px';
        ansCard.appendChild(ansPre);
      } else {
        ansCard.appendChild(el('p', 'muted', 'No answer found'));
      }
      outWrap.appendChild(ansCard);

      // Confidence
      var confCard = el('div', 'card');
      confCard.appendChild(el('h3', '', 'CONFIDENCE'));
      confCard.appendChild(pre(result.bestConfidenceLabel + ' (' + Math.round(result.bestConfidence * 100) + '%)'));
      outWrap.appendChild(confCard);

      // Buttons
      var btnRow = el('div', 'btnrow');
      if (result.bestAnswer) {
        var copyAns = el('button', 'btn', 'Copy Answer');
        copyAns.onclick = function () {
          navigator.clipboard.writeText(result.bestAnswer);
          flash(copyAns, 'Copied!');
        };
        btnRow.appendChild(copyAns);
      }
      if (result.bestFlag) {
        var copyFlag = el('button', 'btn primary', 'Copy Flag');
        copyFlag.onclick = function () {
          navigator.clipboard.writeText(result.bestFlag);
          flash(copyFlag, 'Copied!');
        };
        btnRow.appendChild(copyFlag);
      }
      var retryBtn = el('button', 'btn', 'Retry');
      retryBtn.onclick = function () {
        inp.value = '';
        state.text = '';
        outWrap.innerHTML = '';
      };
      btnRow.appendChild(retryBtn);
      outWrap.appendChild(btnRow);

      // Show top candidates
      if (result.candidates.length > 1) {
        var candCard = el('div', 'card');
        candCard.appendChild(el('h3', '', 'Top Candidates'));
        var ul = el('ul');
        for (var i = 1; i < Math.min(result.candidates.length, 8); i++) {
          var c = result.candidates[i];
          var li = el('li', '', '<code class="breakall"></code> <span class="muted"></span>');
          li.querySelector('code').textContent = c.text.slice(0, 200);
          li.querySelector('.muted').textContent = '[' + c.confidenceLabel + '] ' + (c.chain.join(' → ') || 'input');
          ul.appendChild(li);
        }
        candCard.appendChild(ul);
        outWrap.appendChild(candCard);
      }
    }

    function doSolve(text) {
      if (!text || !text.trim()) {
        outWrap.innerHTML = '';
        outWrap.appendChild(el('p', 'bad', 'Enter input first.'));
        return;
      }
      solveBtn.disabled = true;
      solveBtn.textContent = 'Solving...';
      outWrap.innerHTML = '';
      outWrap.appendChild(el('p', 'muted', 'Analyzing...'));

      // Get custom flag patterns
      chrome.storage.local.get('ctfm_patterns', function (r) {
        var patterns = r.ctfm_patterns;
        var customPatterns = patterns && patterns.length ? patterns.map(function (p) {
          try { return new RegExp(p, 'gi'); } catch (e) { return null; }
        }).filter(Boolean) : null;

        // Run solver
        setTimeout(function () {
          var result = S.solve(text, { customPatterns: customPatterns });
          solveBtn.disabled = false;
          solveBtn.textContent = 'Solve';
          renderResult(result);
        }, 0);
      });
    }

    solveBtn.onclick = function () {
      state.text = inp.value;
      doSolve(inp.value);
    };

    usePageBtn.onclick = function () {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        if (!tabs[0]) return;
        chrome.scripting.executeScript(
          { target: { tabId: tabs[0].id }, func: function () { return document.body ? document.body.innerText.slice(0, 300000) : ''; } },
          function (results) {
            var text = (results && results[0] && results[0].result) || '';
            inp.value = text;
            state.text = text;
            doSolve(text);
          });
      });
    };

    useSelectionBtn.onclick = function () {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        if (!tabs[0]) return;
        chrome.scripting.executeScript(
          { target: { tabId: tabs[0].id }, func: function () { return window.getSelection().toString(); } },
          function (results) {
            var text = (results && results[0] && results[0].result) || '';
            if (text) {
              inp.value = text;
              state.text = text;
              doSolve(text);
            } else {
              outWrap.innerHTML = '';
              outWrap.appendChild(el('p', 'bad', 'No text selected.'));
            }
          });
      });
    };

    inp.oninput = function () { state.text = inp.value; };

    return w;
  }

  /* ---------- QUESTION SOLVER tab ---------- */
  function questionSolverTab() {
    var S = window.CTFChallengeSolver || window.CTFSolver;
    if (!S) {
      var err = el('div', 'card');
      err.appendChild(el('h3', '', 'Question Solver unavailable'));
      err.appendChild(el('p', 'bad', 'Solver not loaded. Check console.'));
      return err;
    }

    var w = el('div');
    var qState = {};

    // Category dropdown
    var catSel = el('select');
    var categories = [
      'Auto Detect', 'Web', 'Crypto', 'Forensics', 'Steganography',
      'OSINT', 'Reverse Engineering', 'Pwn', 'Network', 'Hash / Password', 'Misc'
    ];
    categories.forEach(function (c) {
      var o = document.createElement('option');
      o.value = c; o.textContent = c;
      catSel.appendChild(o);
    });

    // Question textarea
    var questionTa = ta('qsQuestion', 'Enter the exact CTF question (e.g., "What port is SSH running on?")', '');
    questionTa.style.height = '60px';

    // Evidence/Details textarea
    var evidenceTa = ta('qsEvidence', 'Relevant details, evidence, or output from the challenge...', '');
    evidenceTa.style.height = '80px';

    // Hint textarea
    var hintTa = ta('qsHint', 'Optional hint from the challenge...', '');
    hintTa.style.height = '40px';

    // Expected answer type
    var ansTypeSel = el('select');
    var ansTypes = [
      'Auto Detect', 'Flag', 'Text', 'Number', 'Port',
      'IP Address', 'Domain', 'URL', 'Username', 'Password',
      'Filename', 'Hash', 'Email'
    ];
    ansTypes.forEach(function (t) {
      var o = document.createElement('option');
      o.value = t; o.textContent = t;
      ansTypeSel.appendChild(o);
    });

    // Artifact/Output textarea
    var artifactTa = ta('qsArtifact', 'Optional: encoded data, ciphertext, or artifact text...', '');
    artifactTa.style.height = '80px';

    // Build form
    var grid = el('div', 'grid2');
    grid.appendChild(inputRow('Category', catSel));
    grid.appendChild(inputRow('Expected Answer Type', ansTypeSel));
    w.appendChild(grid);
    w.appendChild(inputRow('Question', questionTa));
    w.appendChild(inputRow('Relevant Details / Evidence', evidenceTa));
    w.appendChild(inputRow('Hint', hintTa));
    w.appendChild(inputRow('Artifact / Encoded Data', artifactTa));

    // Buttons
    var actions = el('div', 'btnrow');
    var solveBtn = el('button', 'btn primary', 'Solve Question');
    var usePageBtn = el('button', 'btn', 'Use Current Page');
    var useSelBtn = el('button', 'btn', 'Use Selected Text');
    var clearBtn = el('button', 'btn', 'Clear');
    actions.appendChild(solveBtn);
    actions.appendChild(usePageBtn);
    actions.appendChild(useSelBtn);
    actions.appendChild(clearBtn);
    w.appendChild(actions);

    // Output
    var outWrap = el('div');
    w.appendChild(outWrap);

    function renderResult(result) {
      outWrap.innerHTML = '';
      if (!result) {
        outWrap.appendChild(el('p', 'muted', 'No result.'));
        return;
      }

      // Question
      if (result.question) {
        var qCard = el('div', 'card');
        qCard.appendChild(el('h3', '', 'QUESTION'));
        qCard.appendChild(pre(result.question));
        outWrap.appendChild(qCard);
      }

      // Category
      var catCard = el('div', 'card');
      catCard.appendChild(el('h3', '', 'CATEGORY'));
      catCard.appendChild(pre(result.category || 'Auto Detect'));
      outWrap.appendChild(catCard);

      // Requested answer type
      if (result.requestedAnswerType) {
        var atCard = el('div', 'card');
        atCard.appendChild(el('h3', '', 'REQUESTED ANSWER TYPE'));
        atCard.appendChild(pre(result.requestedAnswerType));
        outWrap.appendChild(atCard);
      }

      // Best answer
      var ansCard = el('div', 'card');
      ansCard.appendChild(el('h3', '', 'BEST ANSWER'));
      if (result.bestAnswer) {
        var ansPre = pre(result.bestAnswer);
        ansPre.style.maxHeight = '200px';
        ansCard.appendChild(ansPre);
      } else {
        ansCard.appendChild(el('p', 'muted', 'No reliable answer found.'));
        ansCard.appendChild(el('p', 'hint', 'Try adjusting inputs or check alternative answers below.'));
      }
      outWrap.appendChild(ansCard);

      // Answer type
      if (result.answerType) {
        var typeCard = el('div', 'card');
        typeCard.appendChild(el('h3', '', 'ANSWER TYPE'));
        typeCard.appendChild(pre(result.answerType));
        outWrap.appendChild(typeCard);
      }

      // Confidence
      var confCard = el('div', 'card');
      confCard.appendChild(el('h3', '', 'CONFIDENCE'));
      confCard.appendChild(pre((result.confidenceLabel || 'CANDIDATE') + ' (' + Math.round((result.confidence || 0) * 100) + '%)'));
      outWrap.appendChild(confCard);

      // Evidence
      if (result.evidence) {
        var evCard = el('div', 'card');
        evCard.appendChild(el('h3', '', 'EVIDENCE'));
        evCard.appendChild(pre(result.evidence));
        outWrap.appendChild(evCard);
      }

      // Solving chain
      if (result.chain && result.chain.length) {
        var chainCard = el('div', 'card');
        chainCard.appendChild(el('h3', '', 'SOLVING CHAIN'));
        chainCard.appendChild(pre(result.chain.join(' \u2192 ')));
        outWrap.appendChild(chainCard);
      }

      // Buttons
      var btnRow = el('div', 'btnrow');
      var analysisHost = el('div');
      if (result.bestAnswer) {
        var copyAns = el('button', 'btn', 'Copy Answer');
        copyAns.onclick = function () { copyValue(result.bestAnswer, copyAns); };
        btnRow.appendChild(copyAns);
      }
      if (result.bestFlag) {
        var copyFlag = el('button', 'btn primary', 'Copy Flag');
        copyFlag.onclick = function () { copyValue(result.bestFlag, copyFlag); };
        btnRow.appendChild(copyFlag);
      }
      var showFull = el('button', 'btn', 'Show Analysis');
      attachAnalysisToggle(showFull, analysisHost, result, 'Show Analysis', 'Hide Analysis');
      btnRow.appendChild(showFull);
      outWrap.appendChild(btnRow);
      outWrap.appendChild(analysisHost);

      // Alternative answers
      if (result.alternatives && result.alternatives.length) {
        var altCard = el('div', 'card');
        altCard.appendChild(el('h3', '', 'ALTERNATIVE ANSWERS'));
        var ul = el('ul');
        result.alternatives.forEach(function (c, i) {
          var li = el('li', '', '<code class="breakall"></code> <span class="muted"></span>');
          li.querySelector('code').textContent = c.value;
          li.querySelector('.muted').textContent = '[' + c.confidenceLabel + '] ' + c.type + ' \u2014 ' + (c.evidence || '');
          ul.appendChild(li);
        });
        altCard.appendChild(ul);
        outWrap.appendChild(altCard);
      }
    }

    function doSolve() {
      var artifact = artifactTa.value.trim();

      if (!questionTa.value.trim() && !evidenceTa.value.trim() && !artifact) {
        outWrap.innerHTML = '';
        outWrap.appendChild(el('p', 'bad', 'Provide at least a question or evidence.'));
        return;
      }

      solveBtn.disabled = true;
      solveBtn.textContent = 'Solving...';
      outWrap.innerHTML = '';
      outWrap.appendChild(el('p', 'muted', 'Analyzing question...'));

      var input = {
        category: catSel.value,
        question: questionTa.value.trim(),
        description: evidenceTa.value.trim(),
        requiredAnswerType: ansTypeSel.value,
        hints: hintTa.value.trim(),
        target: '',
        artifact: artifact,
        file: null
      };

      chrome.storage.local.get('ctfm_patterns', function (r) {
        var patterns = r.ctfm_patterns;
        var customPatterns = patterns && patterns.length ? patterns.map(function (p) {
          try { return new RegExp(p, 'gi'); } catch (e) { return null; }
        }).filter(Boolean) : null;

        input.customPatterns = customPatterns;

        setTimeout(function () {
          var result = S.solveChallenge ? S.solveChallenge(input) : S.solve(artifact, { customPatterns: customPatterns });
          solveBtn.disabled = false;
          solveBtn.textContent = 'Solve Question';
          renderResult(result);
        }, 0);
      });
    }

    function capturePage(useSelection) {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        if (!tabs[0]) return;
        var func = useSelection
          ? function () { return window.getSelection().toString(); }
          : function () {
              var selectors = [
                '.challenge', '.challenge-content', '.problem', '.description',
                '[class*="challenge"]', '[class*="problem"]', 'main', 'article'
              ];
              for (var i = 0; i < selectors.length; i++) {
                var el = document.querySelector(selectors[i]);
                if (el && el.innerText.length > 50) return el.innerText.slice(0, 300000);
              }
              return document.body ? document.body.innerText.slice(0, 300000) : '';
            };
        chrome.scripting.executeScript(
          { target: { tabId: tabs[0].id }, func: func },
          function (results) {
            var text = (results && results[0] && results[0].result) || '';
            if (text) {
              var lines = text.split('\n').map(function(l){return l.trim();}).filter(Boolean);
              var question = lines.find(function(l) { return /\?$/.test(l) || /^(what|how|find|where|who)/i.test(l); }) || '';
              var category = 'Auto Detect';
              var answerType = 'Auto Detect';

              if (text.toLowerCase().indexOf('crypto') >= 0) category = 'Crypto';
              else if (text.toLowerCase().indexOf('forensic') >= 0) category = 'Forensics';
              else if (text.toLowerCase().indexOf('stegan') >= 0) category = 'Steganography';
              else if (text.toLowerCase().indexOf('web') >= 0) category = 'Web';
              else if (text.toLowerCase().indexOf('pwn') >= 0) category = 'Pwn';
              else if (text.toLowerCase().indexOf('reverse') >= 0) category = 'Reverse Engineering';

              if (/port/i.test(text)) answerType = 'Port';
              else if (/ip/i.test(text)) answerType = 'IP Address';
              else if (/flag/i.test(text)) answerType = 'Flag';
              else if (/username/i.test(text)) answerType = 'Username';
              else if (/password/i.test(text)) answerType = 'Password';
              else if (/domain/i.test(text)) answerType = 'Domain';
              else if (/filename|file/i.test(text)) answerType = 'Filename';
              else if (/hash/i.test(text)) answerType = 'Hash';

              catSel.value = category;
              if (question) questionTa.value = question;
              if (!evidenceTa.value.trim()) evidenceTa.value = text.slice(0, 2000);
              ansTypeSel.value = answerType;

              var artifacts = text.match(/(?:[A-Za-z0-9+\/]{20,}={0,2}|[0-9a-f]{32,}|flag\{[^}]+\}|[A-Z2-7]{8,}=*)/gi);
              if (artifacts) {
                artifactTa.value = artifacts.slice(0, 10).join('\n');
              }

              qState.text = text;
              doSolve();
            } else {
              outWrap.innerHTML = '';
              outWrap.appendChild(el('p', 'bad', 'No text captured from page.'));
            }
          });
      });
    }

    solveBtn.onclick = doSolve;

    usePageBtn.onclick = function () { capturePage(false); };
    useSelBtn.onclick = function () { capturePage(true); };

    clearBtn.onclick = function () {
      [questionTa, evidenceTa, hintTa, artifactTa].forEach(function(el){ el.value = ''; });
      catSel.value = 'Auto Detect';
      ansTypeSel.value = 'Auto Detect';
      outWrap.innerHTML = '';
    };

    return w;
  }

  /* ---------- CHALLENGE tab ---------- */
  function challengeTab() {
    var S = window.CTFChallengeSolver || window.CTFSolver;
    if (!S) {
      var err = el('div', 'card');
      err.appendChild(el('h3', '', 'Challenge Solver unavailable'));
      err.appendChild(el('p', 'bad', 'Solver not loaded. Check console.'));
      return err;
    }

    var w = el('div');
    var state = {};

    // Category dropdown
    var catSel = el('select');
    var categories = [
      'Auto Detect', 'Web', 'Crypto', 'Forensics', 'Steganography',
      'OSINT', 'Reverse Engineering', 'Pwn', 'Hash / Password',
      'Network', 'Misc'
    ];
    categories.forEach(function (c) {
      var o = document.createElement('option');
      o.value = c; o.textContent = c;
      catSel.appendChild(o);
    });

    // Question textarea
    var questionTa = ta('chalQuestion', 'What is the challenge asking? (e.g., "What is the flag?", "What port is SSH running on?")', '');
    questionTa.style.height = '60px';

    // Description textarea
    var descTa = ta('chalDesc', 'Full challenge description, context, and visible output...', '');
    descTa.style.height = '80px';

    // Required answer type
    var ansTypeSel = el('select');
    var ansTypes = [
      'Auto Detect', 'Flag', 'Text', 'Number', 'Port',
      'IP Address', 'Domain', 'URL', 'Username', 'Password',
      'Filename', 'Hash'
    ];
    ansTypes.forEach(function (t) {
      var o = document.createElement('option');
      o.value = t; o.textContent = t;
      ansTypeSel.appendChild(o);
    });

    // Hints textarea
    var hintsTa = ta('chalHints', 'Hints from the challenge...', '');
    hintsTa.style.height = '50px';

    // Target URL
    var targetIn = el('input'); targetIn.type = 'text'; targetIn.id = 'chalTarget';
    targetIn.placeholder = 'Target URL or IP (optional)';

    // Artifact textarea
    var artifactTa = ta('chalArtifact', 'Encoded data, ciphertext, artifact text...', '');
    artifactTa.style.height = '80px';

    // File input
    var fileIn = el('input'); fileIn.type = 'file'; fileIn.id = 'chalFile';
    fileIn.accept = '.txt,.png,.jpg,.jpeg,.gif,.bmp,.pcap,.pcapng,.zip,.tar,.gz,.pdf,.exe,.dll,.bin';

    // Build form
    var grid = el('div', 'grid2');
    grid.appendChild(inputRow('Category', catSel));
    grid.appendChild(inputRow('Required Answer Type', ansTypeSel));
    w.appendChild(grid);
    w.appendChild(inputRow('Question', questionTa));
    w.appendChild(inputRow('Challenge Description', descTa));
    w.appendChild(inputRow('Hints', hintsTa));
    w.appendChild(inputRow('Target / URL', targetIn));
    w.appendChild(inputRow('Artifact / Encoded Data', artifactTa));
    w.appendChild(inputRow('File (optional)', fileIn));

    // Buttons
    var actions = el('div', 'btnrow');
    var analyzeBtn = el('button', 'btn primary', 'Analyze Challenge');
    var usePageBtn = el('button', 'btn', 'Use Current Page');
    var useSelBtn = el('button', 'btn', 'Use Selected Text');
    var clearBtn = el('button', 'btn', 'Clear');
    actions.appendChild(analyzeBtn);
    actions.appendChild(usePageBtn);
    actions.appendChild(useSelBtn);
    actions.appendChild(clearBtn);
    w.appendChild(actions);

    // Output
    var outWrap = el('div');
    w.appendChild(outWrap);

    function renderResult(result) {
      outWrap.innerHTML = '';
      if (!result) {
        outWrap.appendChild(el('p', 'muted', 'No result.'));
        return;
      }

      // Category
      var catCard = el('div', 'card');
      catCard.appendChild(el('h3', '', 'CATEGORY'));
      catCard.appendChild(pre(result.category || 'Auto Detect'));
      outWrap.appendChild(catCard);

      // Question
      if (result.question) {
        var qCard = el('div', 'card');
        qCard.appendChild(el('h3', '', 'QUESTION'));
        qCard.appendChild(pre(result.question));
        outWrap.appendChild(qCard);
      }

      // Required answer type
      if (result.requiredAnswerType) {
        var atCard = el('div', 'card');
        atCard.appendChild(el('h3', '', 'REQUIRED ANSWER'));
        atCard.appendChild(pre(result.requiredAnswerType));
        outWrap.appendChild(atCard);
      }

      // Detected artifacts
      if (result.detectedArtifacts && result.detectedArtifacts.length) {
        var artCard = el('div', 'card');
        artCard.appendChild(el('h3', '', 'DETECTED ARTIFACTS'));
        artCard.appendChild(pre(result.detectedArtifacts.join(', ')));
        outWrap.appendChild(artCard);
      }

      // Solving chain
      if (result.chain && result.chain.length) {
        var chainCard = el('div', 'card');
        chainCard.appendChild(el('h3', '', 'SOLVING CHAIN'));
        chainCard.appendChild(pre(result.chain.join(' → ')));
        outWrap.appendChild(chainCard);
      }

      // Best answer
      var ansCard = el('div', 'card');
      ansCard.appendChild(el('h3', '', 'BEST ANSWER'));
      if (result.bestAnswer) {
        var ansPre = pre(result.bestAnswer);
        ansPre.style.maxHeight = '200px';
        ansCard.appendChild(ansPre);
      } else {
        ansCard.appendChild(el('p', 'muted', 'NO RELIABLE ANSWER FOUND'));
        ansCard.appendChild(el('p', 'hint', 'Try adjusting inputs or check alternative candidates below.'));
      }
      outWrap.appendChild(ansCard);

      // Answer type
      if (result.answerType) {
        var typeCard = el('div', 'card');
        typeCard.appendChild(el('h3', '', 'ANSWER TYPE'));
        typeCard.appendChild(pre(result.answerType));
        outWrap.appendChild(typeCard);
      }

      // Confidence
      var confCard = el('div', 'card');
      confCard.appendChild(el('h3', '', 'CONFIDENCE'));
      confCard.appendChild(pre((result.confidenceLabel || 'CANDIDATE') + ' (' + Math.round((result.confidence || 0) * 100) + '%)'));
      outWrap.appendChild(confCard);

      // Evidence
      if (result.evidence) {
        var evCard = el('div', 'card');
        evCard.appendChild(el('h3', '', 'EVIDENCE'));
        evCard.appendChild(pre(result.evidence));
        outWrap.appendChild(evCard);
      }

      // Buttons
      var btnRow = el('div', 'btnrow');
      var analysisHost = el('div');
      if (result.bestAnswer) {
        var copyAns = el('button', 'btn', 'Copy Answer');
        copyAns.onclick = function () { copyValue(result.bestAnswer, copyAns); };
        btnRow.appendChild(copyAns);
      }
      if (result.bestFlag) {
        var copyFlag = el('button', 'btn primary', 'Copy Flag');
        copyFlag.onclick = function () { copyValue(result.bestFlag, copyFlag); };
        btnRow.appendChild(copyFlag);
      }
      var showFull = el('button', 'btn', 'Show Full Analysis');
      attachAnalysisToggle(showFull, analysisHost, result, 'Show Full Analysis', 'Hide Full Analysis');
      btnRow.appendChild(showFull);
      outWrap.appendChild(btnRow);
      outWrap.appendChild(analysisHost);

      // Alternative candidates
      if (result.alternatives && result.alternatives.length) {
        var altCard = el('div', 'card');
        altCard.appendChild(el('h3', '', 'ALTERNATIVE CANDIDATES'));
        var ul = el('ul');
        result.alternatives.forEach(function (c, i) {
          var li = el('li', '', '<code class="breakall"></code> <span class="muted"></span>');
          li.querySelector('code').textContent = c.value;
          li.querySelector('.muted').textContent = '[' + c.confidenceLabel + '] ' + c.type + ' — ' + (c.evidence || '');
          ul.appendChild(li);
        });
        altCard.appendChild(ul);
        outWrap.appendChild(altCard);
      }
    }

    function doAnalyze() {
      var artifact = artifactTa.value.trim();
      var file = fileIn.files[0];

      if (!artifact && !file && !questionTa.value.trim() && !descTa.value.trim()) {
        outWrap.innerHTML = '';
        outWrap.appendChild(el('p', 'bad', 'Provide at least an artifact, question, or description.'));
        return;
      }

      analyzeBtn.disabled = true;
      analyzeBtn.textContent = 'Analyzing...';
      outWrap.innerHTML = '';
      outWrap.appendChild(el('p', 'muted', 'Analyzing challenge...'));

      var input = {
        category: catSel.value,
        question: questionTa.value.trim(),
        description: descTa.value.trim(),
        requiredAnswerType: ansTypeSel.value,
        hints: hintsTa.value.trim(),
        target: targetIn.value.trim(),
        artifact: artifact,
        file: file
      };

      var process = function (finalArtifact) {
        if (finalArtifact) input.artifact = finalArtifact;

        chrome.storage.local.get('ctfm_patterns', function (r) {
          var patterns = r.ctfm_patterns;
          var customPatterns = patterns && patterns.length ? patterns.map(function (p) {
            try { return new RegExp(p, 'gi'); } catch (e) { return null; }
          }).filter(Boolean) : null;

          input.customPatterns = customPatterns;

          setTimeout(function () {
            var result = S.solveChallenge ? S.solveChallenge(input) : S.solve(input.artifact, { customPatterns: customPatterns });
            analyzeBtn.disabled = false;
            analyzeBtn.textContent = 'Analyze Challenge';
            renderResult(result);
          }, 0);
        });
      };

      if (file) {
        var reader = new FileReader();
        reader.onload = function (e) {
          var bytes = new Uint8Array(e.target.result);
          // Use CTFCore to extract strings and identify file type
          var M = window.CTFMagic;
          var C = window.CTFCore;
          var findings = [];

          if (M) {
            var magic = M.identifyBytes(bytes);
            if (magic.length) findings.push('File type: ' + magic.map(function(m){return m.name;}).join(', '));
            var strings = M.extractStrings(bytes, 4);
            if (strings.length) {
              var suspicious = strings.filter(function(s) {
                return /flag\{|CTF\{|picoCTF\{|HTB\{|THM\{|[A-Za-z0-9+/]{20,}|[0-9a-f]{32,}/i.test(s);
              });
              if (suspicious.length) findings.push('Suspicious strings: ' + suspicious.slice(0, 10).join('; '));
            }
            var embedded = M.scanEmbedded(bytes);
            if (embedded.length) findings.push('Embedded: ' + embedded.map(function(e){return e.type + '@' + e.offset;}).join(', '));
          }

          if (findings.length) {
            input.artifact = (input.artifact ? input.artifact + '\n\n' : '') + 'FILE ANALYSIS:\n' + findings.join('\n');
          }

          // Also try to use file content as artifact if it's text-like
          if (bytes.length < 10000) {
            var text = C.bytesToUtf8(bytes);
            if (text && /^[\x09\x0A\x0D\x20-\x7E]+$/.test(text)) {
              input.artifact = (input.artifact ? input.artifact + '\n\n' : '') + 'FILE CONTENT:\n' + text;
            }
          }

          process();
        };
        reader.readAsArrayBuffer(file);
      } else {
        process();
      }
    }

    function capturePage(useSelection) {
      chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
        if (!tabs[0]) return;
        var func = useSelection
          ? function () { return window.getSelection().toString(); }
          : function () {
              // Try to find challenge container
              var selectors = [
                '.challenge', '.challenge-content', '.problem', '.description',
                '[class*="challenge"]', '[class*="problem"]', 'main', 'article'
              ];
              for (var i = 0; i < selectors.length; i++) {
                var el = document.querySelector(selectors[i]);
                if (el && el.innerText.length > 50) return el.innerText.slice(0, 300000);
              }
              return document.body ? document.body.innerText.slice(0, 300000) : '';
            };
        chrome.scripting.executeScript(
          { target: { tabId: tabs[0].id }, func: func },
          function (results) {
            var text = (results && results[0] && results[0].result) || '';
            if (text) {
              // Try to parse question from page
              var lines = text.split('\n').map(function(l){return l.trim();}).filter(Boolean);
              var question = lines.find(function(l) { return /\?$/.test(l) || /^(what|how|find|where|who)/i.test(l); }) || '';
              var category = 'Auto Detect';
              var answerType = 'Auto Detect';

              if (text.toLowerCase().indexOf('crypto') >= 0) category = 'Crypto';
              else if (text.toLowerCase().indexOf('forensic') >= 0) category = 'Forensics';
              else if (text.toLowerCase().indexOf('stegan') >= 0) category = 'Steganography';
              else if (text.toLowerCase().indexOf('web') >= 0) category = 'Web';
              else if (text.toLowerCase().indexOf('pwn') >= 0) category = 'Pwn';
              else if (text.toLowerCase().indexOf('reverse') >= 0) category = 'Reverse Engineering';

              if (/port/i.test(text)) answerType = 'Port';
              else if (/ip/i.test(text)) answerType = 'IP Address';
              else if (/flag/i.test(text)) answerType = 'Flag';
              else if (/username/i.test(text)) answerType = 'Username';
              else if (/password/i.test(text)) answerType = 'Password';
              else if (/domain/i.test(text)) answerType = 'Domain';
              else if (/filename|file/i.test(text)) answerType = 'Filename';
              else if (/hash/i.test(text)) answerType = 'Hash';

              catSel.value = category;
              if (question) questionTa.value = question;
              if (!descTa.value.trim()) descTa.value = text.slice(0, 2000);
              ansTypeSel.value = answerType;

              // Extract artifacts from page
              var artifacts = text.match(/(?:[A-Za-z0-9+/]{20,}={0,2}|[0-9a-f]{32,}|flag\{[^}]+\}|[A-Z2-7]{8,}=*)/gi);
              if (artifacts) {
                artifactTa.value = artifacts.slice(0, 10).join('\n');
              }

              state.text = text;
              doAnalyze();
            } else {
              outWrap.innerHTML = '';
              outWrap.appendChild(el('p', 'bad', 'No text captured from page.'));
            }
          });
      });
    }

    analyzeBtn.onclick = doAnalyze;

    usePageBtn.onclick = function () { capturePage(false); };
    useSelBtn.onclick = function () { capturePage(true); };

    clearBtn.onclick = function () {
      [questionTa, descTa, hintsTa, targetIn, artifactTa].forEach(function(el){ el.value = ''; });
      catSel.value = 'Auto Detect';
      ansTypeSel.value = 'Auto Detect';
      fileIn.value = '';
      outWrap.innerHTML = '';
    };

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
    if (state.tab === 'Solver') view = solverTab();
    if (state.tab === 'Question Solver') view = questionSolverTab();
    if (state.tab === 'Challenge') view = challengeTab();
    if (view) bodyEl.appendChild(view);
  }

  renderTabs();
  renderBody();
}
window.initToolkit = initToolkit;
