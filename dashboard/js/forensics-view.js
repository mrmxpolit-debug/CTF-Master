/* CTF Master — Forensics view (file analysis) */
'use strict';
(function () {
  var C = window.CTFCore;
  var M = window.CTFMagic;
  var UI = window.UI;
  var Views = window.CTFViews;

  var MAX_FILE_BYTES = 64 * 1024 * 1024;

  Views.forensics = function (main) {
    main.appendChild(UI.el('h1', '', 'Forensics'));
    main.appendChild(UI.el('p', 'sub', 'Everything runs locally in your browser — files never leave your machine.'));
    var warn = UI.el('p', 'bad-hot', '⚠ Browser parsing is best-effort and is NOT a malware sandbox. For suspicious or malicious samples, work in an isolated lab VM — never open them on a host you care about.');
    warn.style.fontSize = '12px';
    main.appendChild(warn);

    var dz = UI.el('div', 'dropzone', '<b>Drop a file here</b> or click to choose<br><span class="muted">images, archives, pcap, dumps — anything</span>');
    var fi = document.createElement('input'); fi.type = 'file'; fi.style.display = 'none';
    dz.onclick = function () { fi.click(); };
    dz.ondragover = function (e) { e.preventDefault(); dz.classList.add('over'); };
    dz.ondragleave = function () { dz.classList.remove('over'); };
    dz.ondrop = function (e) {
      e.preventDefault(); dz.classList.remove('over');
      if (e.dataTransfer.files[0]) analyze(e.dataTransfer.files[0]);
    };
    fi.onchange = function () { if (fi.files[0]) analyze(fi.files[0]); };
    main.appendChild(dz); main.appendChild(fi);

    var results = UI.el('div');
    main.appendChild(results);

    function analyze(file) {
      if (file.size > MAX_FILE_BYTES) {
        results.innerHTML = '';
        results.appendChild(UI.el('p', 'bad', 'File is larger than the in-browser limit (' + (MAX_FILE_BYTES / 1048576).toFixed(0) + ' MB). The browser would be too slow / may freeze — use local tools (binwalk, volatility) for this one.'));
        return;
      }
      results.innerHTML = '';
      var rd = new FileReader();
      rd.onerror = function () { results.innerHTML = ''; results.appendChild(UI.el('p', 'bad', 'Could not read the file.')); };
      rd.onload = function () {
        var bytes = new Uint8Array(rd.result);

        // overview
        var ov = UI.section(results, 'File: ' + file.name + ' (' + bytes.length + ' bytes)');
        var ids = M.identifyBytes(bytes);
        if (!ids.length) ov.appendChild(UI.el('p', 'muted', 'No known signature at offset 0 — extension may be lying, or file is custom.'));
        ids.forEach(function (h) {
          var kv = UI.el('div', 'kv');
          kv.innerHTML = '<b>Signature</b>';
          kv.appendChild(UI.el('span', 'good', h.name + (h.ext ? ' (' + h.ext + ')' : '')));
          ov.appendChild(kv);
        });

        // embedded
        var emb = M.scanEmbedded(bytes);
        var ec = UI.section(results, 'Embedded signatures (binwalk-lite)');
        if (!emb.length) ec.appendChild(UI.el('p', 'muted', 'No embedded ZIP/PNG/JPEG/gzip/ELF/SQLite found.'));
        emb.forEach(function (f) {
          var row = UI.el('div', 'kv');
          row.innerHTML = '<span class="badge cat">@' + f.offset + '</span> <b></b>';
          row.querySelector('b').textContent = f.type;
          var cutBtn = UI.el('button', 'btn btn-xs', 'Extract from offset');
          cutBtn.onclick = function () {
            try {
              var slice = bytes.slice(f.offset);
              var blob = new Blob([slice]);
              var fileName = file.name.replace(/[^\w.-]/g, '_') + '_from_' + f.offset + '.bin';
              var res = (UI && typeof UI.downloadBlob === 'function')
                ? UI.downloadBlob(blob, fileName)
                : { ok: false, message: 'Download helper unavailable.' };
              if (res.ok && UI.showSuccess) UI.showSuccess('Extracted ' + slice.length + ' byte(s) to ' + fileName);
              else if (!res.ok && res.message && UI && UI.showError && typeof UI.downloadBlob !== 'function') UI.showError(res.message);
            } catch (e) {
              if (UI && UI.showError) UI.showError('Could not extract embedded bytes: ' + (e && e.message ? e.message : 'unknown error'));
            }
          };
          row.appendChild(cutBtn);
          ec.appendChild(row);
        });

        // PNG / JPEG metadata
        try {
          var png = M.parsePngChunks(bytes);
          if (png && png.length) {
            var pc = UI.section(results, 'PNG chunks');
            png.forEach(function (ch) {
              var line = UI.el('div', 'kv');
              // PNG chunk type is 4 arbitrary bytes from the file — escape it.
              line.innerHTML = '<b class="breakall">' + UI.esc(ch.type) + '</b> <span class="muted">len=' + ch.length + '</span>';
              pc.appendChild(line);
              if (ch.preview) {
                pc.appendChild(UI.pre(ch.preview, '80px'));
                pc.appendChild(UI.copyBtn(ch.preview));
              }
            });
          }
        } catch (e) {}
        try {
          var jpg = M.parseJpegSegments(bytes);
          if (jpg && jpg.length) {
            var jcs = UI.section(results, 'JPEG segments');
            jpg.forEach(function (sg) {
              var line = UI.el('div', 'kv');
              line.innerHTML = '<b>' + sg.marker + '</b> <span class="muted">len=' + sg.length + '</span>';
              jcs.appendChild(line);
              if (sg.preview) jcs.appendChild(UI.pre(sg.preview, '80px'));
            });
          }
        } catch (e) {}

        // zip entries
        try {
          var zl = M.listZipEntries(bytes);
          if (zl.length) {
            var zc = UI.section(results, 'ZIP entries (' + zl.length + ')');
            zl.forEach(function (z) {
              var line = UI.el('div', 'kv');
              line.innerHTML = '<code></code> <span class="muted">' + (z.flagEncrypted ? '🔒 encrypted · ' : '') + 'size≈' + z.compressedSize + '</span>';
              line.querySelector('code').textContent = z.name;
              zc.appendChild(line);
            });
          }
        } catch (e) {}

        // entropy map
        var ent = M.chunkEntropyMap(bytes, 24);
        var enc = UI.section(results, 'Entropy profile <span class="muted">(8 = encrypted/compressed island)</span>');
        enc.querySelector('h3').innerHTML = 'Entropy profile <span class="muted">7.9+ ≈ compressed or encrypted region</span>';
        ent.forEach(function (chunk) {
          var bar = UI.el('div', 'freqbar');
          var pct = Math.round(chunk.entropy * 100 / 8);
          bar.innerHTML = '<span style="width:90px">@' + chunk.from + '</span><i style="width:' + pct + '%"></i><em>' + chunk.entropy.toFixed(2) + '</em>';
          enc.appendChild(bar);
        });

        // strings
        var sc = UI.section(results, 'Strings (min length 6) — first 400');
        var strs = M.extractStrings(bytes, 6);
        sc.appendChild(UI.copyBtn(strs.slice(0, 400).join('\n'), 'Copy all shown'));
        var interesting = strs.filter(function (s) {
          return /flag|ctf|key|secret|pass|\{\s*\w+\s*\}|http|base64|begin/i.test(s);
        }).slice(0, 60);
        if (interesting.length) {
          sc.appendChild(UI.el('p', 'hint', 'Suspicious matches:'));
          interesting.forEach(function (s) {
            var li = UI.el('div', '');
            var code = UI.el('code', 'breakall'); code.textContent = s.slice(0, 200);
            li.style.marginBottom = '4px';
            li.appendChild(code);
            li.appendChild(UI.copyBtn(s));
            sc.appendChild(li);
          });
        }
        var allPre = UI.pre(strs.slice(0, 400).join('\n'), '260px');
        sc.appendChild(allPre);
      };
      rd.readAsArrayBuffer(file);
    }
  };
})();
