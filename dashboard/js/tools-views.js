/* CTF Master — Decoder Lab / Hash-JWT Lab / XOR Lab / Stego views */
'use strict';
(function () {
  var C = window.CTFCore;
  var UI = window.UI;
  var Views = window.CTFViews;

  function mainInput(holder, state) {
    var t = document.createElement('textarea');
    t.rows = 5; t.placeholder = 'paste ciphertext / data here...';
    t.value = state.text || '';
    t.oninput = function () { state.text = t.value; };
    holder.appendChild(t);
    return t;
  }

  /* ============ DECODER LAB ============ */
  Views.decoder = function (main) {
    main.appendChild(UI.el('h1', '', 'Decoder Lab'));
    main.appendChild(UI.el('p', 'sub', 'Auto-detection + every common codec in one place.'));
    var state = { text: '' };

    var autoCard = UI.section(main, 'Input + auto-detect');
    var inp = mainInput(autoCard, state);
    var runBtn = UI.el('button', 'btn primary', 'Analyze');
    autoCard.appendChild(UI.el('div')).appendChild(runBtn);
    var results = UI.el('div');
    autoCard.appendChild(results);
    runBtn.onclick = analyze;

    function analyze() {
      results.innerHTML = '';
      var text = state.text;
      if (!text.trim()) { results.appendChild(UI.el('p', 'muted', 'Paste something first.')); return; }

      // flags
      var patterns = window.CTFStore.data.patterns.map(function (p) { try { return new RegExp(p, 'gi'); } catch (e) { return null; } }).filter(Boolean);
      var flags = C.flagScan(text, patterns.length ? patterns.concat(C.DEFAULT_FLAG_PATTERNS) : null);
      if (flags.length) {
        var s1 = UI.section(results, 'Flag-like strings', 'hot');
        flags.forEach(function (f) {
          var li = UI.el('li'); li.style.listStyle = 'none';
          var code = UI.el('code', 'breakall'); code.textContent = f;
          li.appendChild(code); li.appendChild(UI.copyBtn(f));
          s1.appendChild(li);
        });
      }
      // guesses
      var guesses = C.detectEncodings(text);
      if (!guesses.length) { results.appendChild(UI.el('p', 'muted', 'No obvious encodings detected — try the manual codec below or ciphers.')); }
      guesses.forEach(function (g) {
        var card = UI.section(results, g.name + ' · ' + Math.round(g.confidence * 100) + '% confidence');
        card.querySelector('h3').style.textTransform = 'none';
        card.appendChild(UI.pre(g.preview));
        card.appendChild(UI.copyBtn(g.preview));
      });
    }

    // manual codec
    var CODECS = [
      ['b64d', 'Base64 → text'], ['b64e', 'text → Base64'],
      ['b32d', 'Base32 → text'], ['b32e', 'text → Base32'],
      ['b58d', 'Base58 → text'], ['b58e', 'text → Base58'],
      ['a85d', 'Ascii85 → text'], ['a85e', 'text → Ascii85'],
      ['hexd', 'Hex → text'], ['hexe', 'text → Hex'],
      ['bind', 'Binary → text'], ['bine', 'text → Binary'],
      ['decd', 'Decimal → text'], ['dece', 'text → Decimal'],
      ['octd', 'Octal → text'], ['octe', 'text → Octal'],
      ['urld', 'URL-decode (+ as space)'], ['urle', 'URL-encode'],
      ['htmld', 'HTML entities decode'], ['htmle', 'HTML entities encode']
    ];
    var manCard = UI.section(main, 'Manual codec');
    var sel = document.createElement('select');
    CODECS.forEach(function (c) { sel.appendChild(new Option(c[1], c[0])); });
    var go = UI.el('button', 'btn', 'Convert');
    var outBox = UI.el('div');
    manCard.appendChild(sel);
    manCard.appendChild(go);
    manCard.appendChild(outBox);
    go.onclick = function () {
      outBox.innerHTML = '';
      var op = sel.value, src = state.text, out = '';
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
        }
      } catch (e) { out = '[error] ' + e.message; }
      outBox.appendChild(UI.pre(out));
      outBox.appendChild(UI.copyBtn(out));
    };

    // caesar sweep + frequency
    var cipCard = UI.section(main, 'Caesar sweep & frequency analysis');
    var sweepBtn = UI.el('button', 'btn', 'Sweep all Caesar shifts');
    var freqBtn = UI.el('button', 'btn', 'Letter frequency + IC');
    var cipOut = UI.el('div');
    var r = UI.el('div', 'btnrow'); r.appendChild(sweepBtn); r.appendChild(freqBtn);
    cipCard.appendChild(r); cipCard.appendChild(cipOut);
    sweepBtn.onclick = function () {
      cipOut.innerHTML = '';
      if (!state.text.trim()) return;
      C.caesarAll(state.text).slice(0, 10).forEach(function (cand) {
        var row = UI.el('div', 'guess');
        var h = UI.el('div', 'guess-head');
        h.innerHTML = '<b>ROT' + cand.shift + '</b> <span class="muted">score ' + Math.round(cand.score) + '</span>';
        h.appendChild(UI.copyBtn(cand.text));
        row.appendChild(h);
        row.appendChild(UI.pre(cand.text, '70px'));
        cipOut.appendChild(row);
      });
    };
    freqBtn.onclick = function () {
      cipOut.innerHTML = '';
      var fr = C.charFrequency(state.text);
      cipOut.appendChild(UI.el('p', '', 'Letters: ' + fr.totalLetters + ' · IC: ' + fr.indexOfCoincidence +
        ' <span class="muted">(English ≈ 0.0667 · random ≈ 0.0385 · polyalphabetic between)</span>'));
      fr.letters.filter(function (l) { return l.count; }).slice(0, 14).forEach(function (l) {
        var bar = UI.el('div', 'freqbar');
        bar.innerHTML = '<span>' + UI.esc(l.letter.toUpperCase()) + '</span><i style="width:' + Math.min(100, l.pct * 6) + '%"></i><em>' + l.count + '</em>';
        cipOut.appendChild(bar);
      });
    };

    // classical parametric
    var clsCard = UI.section(main, 'Keyed ciphers');
    var g = UI.el('div', 'grid2');
    var key = document.createElement('input'); key.placeholder = 'Vigenère key';
    var rails = document.createElement('input'); rails.placeholder = 'rail fence rails (default 3)';
    g.appendChild(UI.fld('Key', key)); g.appendChild(UI.fld('Rails', rails));
    clsCard.appendChild(g);
    var br = UI.el('div', 'btnrow');
    [['Vigenère decode', function () { return C.vigenereDecode(state.text, key.value); }],
     ['Vigenère encode', function () { return C.vigenereEncode(state.text, key.value); }],
     ['Rail fence decode', function () { return C.railFenceDecode(state.text, parseInt(rails.value || '3', 10)); }],
     ['Rail fence encode', function () { return C.railFenceEncode(state.text, parseInt(rails.value || '3', 10)); }],
     ['ROT47', function () { return C.rot47(state.text); }],
     ['Atbash', function () { return C.atbash(state.text); }]
    ].forEach(function (item) {
      var b = UI.el('button', 'btn btn-xs', item[0]);
      b.onclick = function () {
        outBox2.innerHTML = '';
        try {
          var v = item[1]();
          outBox2.appendChild(UI.pre(v));
          outBox2.appendChild(UI.copyBtn(v));
        } catch (e) { outBox2.appendChild(UI.el('p', 'bad', e.message)); }
      };
      br.appendChild(b);
    });
    clsCard.appendChild(br);
    var outBox2 = UI.el('div');
    clsCard.appendChild(outBox2);

    inp.addEventListener('input', function () { });
  };

  /* ============ HASH / JWT LAB ============ */
  Views.hashlab = function (main) {
    main.appendChild(UI.el('h1', '', 'Hash / JWT Lab'));
    var state = { text: '' };
    var card = UI.section(main, 'Compute hashes');
    var inp = mainInput(card, state);
    var hashBtn = UI.el('button', 'btn primary', 'Hash it');
    var out = UI.el('div');
    card.appendChild(hashBtn); card.appendChild(out);
    hashBtn.onclick = function () {
      out.innerHTML = '';
      C.hashAll(state.text).then(function (hs) {
        Object.keys(hs).forEach(function (k) {
          if (!hs[k]) return;
          var kv = UI.el('div', 'kv');
          kv.appendChild(UI.el('b', '', k.toUpperCase()));
          var code = UI.el('code', 'breakall'); code.textContent = hs[k];
          kv.appendChild(code); kv.appendChild(UI.copyBtn(hs[k]));
          out.appendChild(kv);
        });
      });
    };

    var cr = UI.section(main, 'Identify & crack');
    var target = document.createElement('input'); target.placeholder = 'target hash';
    var ident = UI.el('p', 'muted', '');
    target.oninput = function () { ident.textContent = target.value.trim() ? 'Likely: ' + C.identifyHash(target.value.trim()).join(', ') : ''; };
    cr.appendChild(UI.fld('Target', target));
    cr.appendChild(ident);
    var wl = document.createElement('textarea'); wl.rows = 4; wl.placeholder = 'custom wordlist (one per line). Leave empty to use built-in list.';
    cr.appendChild(wl);
    var crackBtn = UI.el('button', 'btn', 'Crack');
    var crackOut = UI.el('div');
    cr.appendChild(crackBtn); cr.appendChild(crackOut);
    crackBtn.onclick = function () {
      var h = target.value.trim();
      crackOut.innerHTML = '';
      var words = wl.value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      if (!words.length) words = window.CTFWordlist;
      var algo = { 32: 'md5', 40: 'sha1', 64: 'sha256' }[h.length];
      if (!algo) { crackOut.appendChild(UI.el('p', 'bad', 'Built-in cracking covers MD5/SHA-1/SHA-256 hex only. For others use hashcat.')); return; }
      crackBtn.disabled = true;
      C.crackHash(h, words, algo).then(function (r) {
        crackBtn.disabled = false;
        var p = UI.el('p', r.found ? 'good' : 'muted');
        // r.found may come from a user-supplied wordlist — render as text.
        p.textContent = r.found ? 'CRACKED → "' + r.found + '"' : 'No match in ' + r.tried + ' candidates.';
        crackOut.appendChild(p);
      });
    };

    var jc = UI.section(main, 'JWT inspector');
    var jwtBtn = UI.el('button', 'btn', 'Decode JWT from input above');
    var jout = UI.el('div');
    jc.appendChild(jwtBtn); jc.appendChild(jout);
    jwtBtn.onclick = function () {
      jout.innerHTML = '';
      try {
        var jd = C.jwtDecode(state.text);
        jout.appendChild(UI.el('p', 'hint', 'DECODE ONLY — the signature is NOT verified. This tool does not authenticate the token.'));
        jout.appendChild(UI.el('b', '', 'Header'));
        jout.appendChild(UI.pre(JSON.stringify(jd.header, null, 2)));
        jout.appendChild(UI.el('b', '', 'Payload'));
        jout.appendChild(UI.pre(JSON.stringify(jd.payload, null, 2)));
        jd.notes.forEach(function (n) { jout.appendChild(UI.el('p', 'hint', '• ' + n)); });
      } catch (e) { jout.appendChild(UI.el('p', 'bad', e.message)); }
    };
  };

  /* ============ XOR LAB ============ */
  Views.xorlab = function (main) {
    main.appendChild(UI.el('h1', '', 'XOR Lab'));
    var state = { text: '' };
    var card = UI.section(main, 'Data');
    var inp = mainInput(card, state);
    var hexMode = document.createElement('input'); hexMode.type = 'checkbox'; hexMode.id = 'xh';
    var lm = UI.el('label', 'inline'); lm.appendChild(hexMode); lm.appendChild(document.createTextNode(' input is hex'));

    var kc = UI.section(main, 'Keyed XOR');
    var key = document.createElement('input'); key.placeholder = 'key string';
    kc.appendChild(UI.fld('Key', key));
    kc.appendChild(lm);
    var apply = UI.el('button', 'btn primary', 'XOR');
    var out = UI.el('div');
    kc.appendChild(apply); kc.appendChild(out);
    apply.onclick = function () {
      out.innerHTML = '';
      if (!key.value) { out.appendChild(UI.el('p', 'bad', 'Key required')); return; }
      var data = hexMode.checked ? C.fromHex(state.text) : C.strToLatin1(state.text);
      var res = C.xorBytesWithKey(data, C.strToLatin1(key.value));
      out.appendChild(UI.el('b', '', 'hex'));
      out.appendChild(UI.pre(C.toHex(res), '120px'));
      out.appendChild(UI.el('b', '', 'latin-1'));
      out.appendChild(UI.pre(C.latin1FromBytes(res), '120px'));
      out.appendChild(UI.copyBtn(C.latin1FromBytes(res)));
    };

    var bc = UI.section(main, 'Single-byte brute force');
    var brute = UI.el('button', 'btn', 'Brute-force key (top 8)');
    var bout = UI.el('div');
    bc.appendChild(brute); bc.appendChild(bout);
    brute.onclick = function () {
      bout.innerHTML = '';
      var data = hexMode.checked ? C.fromHex(state.text) : C.strToLatin1(state.text);
      C.xorBruteSingle(data, 8).forEach(function (r) {
        var row = UI.el('div', 'guess');
        var h = UI.el('div', 'guess-head');
        h.innerHTML = '<b>key 0x' + r.hex + '</b> <span class="muted">score ' + Math.round(r.score) + '</span>';
        h.appendChild(UI.copyBtn(r.text));
        row.appendChild(h);
        row.appendChild(UI.pre(r.text, '60px'));
        bout.appendChild(row);
      });
    };
  };

  /* ============ STEGO TOOLS ============ */
  Views.stego = function (main) {
    main.appendChild(UI.el('h1', '', 'Stego Tools'));
    main.appendChild(UI.el('p', 'sub', 'Zero-width and whitespace stego encode/decode. Image LSB needs zsteg/stegsolve — see cheatsheets.'));

    function pair(title, decodeFn, encodeFn) {
      var card = UI.section(main, title);
      var cover = document.createElement('textarea'); cover.rows = 4; cover.placeholder = 'carrier / suspicious text';
      var msg = document.createElement('input'); msg.placeholder = 'secret message (for encoding)';
      var decBtn = UI.el('button', 'btn primary', 'Decode hidden message');
      var encBtn = UI.el('button', 'btn', 'Encode into carrier');
      var out = UI.el('div');
      card.appendChild(cover);
      card.appendChild(UI.fld('Message', msg));
      var r = UI.el('div', 'btnrow'); r.appendChild(decBtn); r.appendChild(encBtn);
      card.appendChild(r); card.appendChild(out);
      decBtn.onclick = function () {
        out.innerHTML = '';
        try {
          var v = decodeFn(cover.value);
          out.appendChild(v ? UI.pre(v) : UI.el('p', 'muted', 'Nothing hidden found.'));
          if (v) out.appendChild(UI.copyBtn(v));
        } catch (e) { out.appendChild(UI.el('p', 'bad', e.message)); }
      };
      encBtn.onclick = function () {
        out.innerHTML = '';
        if (!msg.value) { out.appendChild(UI.el('p', 'bad', 'Enter a message to hide.')); return; }
        try {
          var v = encodeFn(cover.value, msg.value);
          out.appendChild(UI.pre(JSON.stringify(v)));
          out.appendChild(UI.copyBtn(v));
          out.appendChild(UI.el('p', 'muted', 'Result copied-ready — paste it anywhere.'));
        } catch (e) { out.appendChild(UI.el('p', 'bad', e.message)); }
      };
    }
    pair('Zero-width characters', C.zwDecode, function (t, m) { return C.zwEncode(m, t); });
    pair('Whitespace (trailing spaces/tabs)', C.wsStegoDecode, C.wsStegoEncode);
  };
})();
