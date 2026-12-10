/* CTF Master — Interactive Hex Viewer
   Drop or pick a file → scrollable hex grid with offset/hex/ASCII views,
   search, jump-to-offset, embedded signature highlighting, byte inspector. */
'use strict';
(function () {
  var C = window.CTFCore;
  var M = window.CTFMagic;
  var UI = window.UI;
  var Views = window.CTFViews;

  var CHUNK = 64;   // bytes shown per "page" row
  var PAGE  = 512;  // bytes per virtual row block (bounds rendered DOM per page)
  var MAX_FILE_BYTES = 64 * 1024 * 1024; // refuse larger files in-browser

  Views.hexviewer = function (main) {
    main.appendChild(UI.el('h1', '', 'Hex Viewer'));
    main.appendChild(UI.el('p', 'sub', 'Interactive byte-level file inspector. Everything runs locally — nothing leaves your browser.'));

    // drop zone
    var dz = UI.el('div', 'dropzone', '<b>Drop a file here</b> or click to browse');
    var fi = document.createElement('input'); fi.type = 'file'; fi.style.display = 'none';
    dz.onclick = function () { fi.click(); };
    dz.ondragover = function (e) { e.preventDefault(); dz.classList.add('over'); };
    dz.ondragleave = function () { dz.classList.remove('over'); };
    dz.ondrop = function (e) { e.preventDefault(); dz.classList.remove('over'); if (e.dataTransfer.files[0]) load(e.dataTransfer.files[0]); };
    fi.onchange = function () { if (fi.files[0]) load(fi.files[0]); };
    main.appendChild(dz);
    main.appendChild(fi);

    // controls (hidden until file loaded)
    var controls = UI.el('div', '');
    controls.style.display = 'none';
    main.appendChild(controls);

    var infoBar = UI.el('div', 'kv');
    infoBar.innerHTML = '<b>File:</b> <span id="hxName">—</span> <b style="margin-left:14px">Size:</b> <span id="hxSize">—</span> <b style="margin-left:14px">Type:</b> <span id="hxType">—</span>';
    controls.appendChild(infoBar);

    var ctrlRow = UI.el('div', 'btnrow');
    ctrlRow.style.flexWrap = 'wrap';
    var jumpInput = document.createElement('input');
    jumpInput.type = 'text';
    jumpInput.placeholder = 'offset (hex: 0x0A, dec: 10)';
    jumpInput.style.width = '160px';
    var jumpBtn = UI.el('button', 'btn btn-xs', 'Go to offset');
    var searchInput = document.createElement('input');
    searchInput.type = 'text';
    searchInput.placeholder = 'search hex or ascii...';
    searchInput.style.width = '200px';
    var searchBtn = UI.el('button', 'btn btn-xs', 'Find next');
    ctrlRow.appendChild(UI.el('span', 'muted', 'Offset:'));
    ctrlRow.appendChild(jumpInput);
    ctrlRow.appendChild(jumpBtn);
    ctrlRow.appendChild(UI.el('span', 'muted', 'Search:'));
    ctrlRow.appendChild(searchInput);
    ctrlRow.appendChild(searchBtn);
    controls.appendChild(ctrlRow);

    // highlight signatures toggle
    var hlSig = document.createElement('input'); hlSig.type = 'checkbox'; hlSig.checked = true;
    var hlLbl = UI.el('label', 'inline');
    hlLbl.appendChild(hlSig);
    hlLbl.appendChild(document.createTextNode(' highlight known signatures'));
    controls.appendChild(hlLbl);

    // view area
    var viewer = UI.el('div', 'hex-viewer');
    main.appendChild(viewer);

    // byte inspector
    var inspector = UI.el('div', 'card');
    inspector.innerHTML = '<h3>Byte inspector</h3><div id="hxInspect">Click a byte above</div>';
    main.appendChild(inspector);

    // state
    var state = { bytes: null, fileName: '', offset: 0, signatures: [], searchOffset: -1 };

    function load(file) {
      if (file.size > MAX_FILE_BYTES) {
        var limitMsg = 'File is larger than the in-browser limit (' + (MAX_FILE_BYTES / 1048576).toFixed(0) + ' MB) the hex viewer will read. Use the Forensics tools or a local tool for larger files.';
        if (UI.showWarning) UI.showWarning(limitMsg);
        return;
      }
      dz.style.display = 'none';
      controls.style.display = '';
      var rd = new FileReader();
      rd.onerror = function () {
        if (UI.showError) UI.showError('Could not read file.');
        dz.style.display = '';
        controls.style.display = 'none';
      };
      rd.onload = function () {
        state.bytes = new Uint8Array(rd.result);
        state.fileName = file.name;
        state.offset = 0;
        document.getElementById('hxName').textContent = file.name;
        document.getElementById('hxSize').textContent = formatSize(state.bytes.length);
        state.signatures = M.scanEmbedded(state.bytes);
        var ids = M.identifyBytes(state.bytes);
        document.getElementById('hxType').textContent = ids.length ? ids.map(function (d) { return d.name; }).join(', ') : 'unknown';
        render();
        dz.innerHTML = '<span class="muted">File loaded: ' + UI.esc(file.name) + '</span>';
      };
      rd.readAsArrayBuffer(file);
    }

    function render() {
      viewer.innerHTML = '';
      var bytes = state.bytes;
      var totalLen = bytes.length;
      var showStart = state.offset;
      var showEnd = Math.min(showStart + PAGE * CHUNK, totalLen);

      // summary
      var summary = UI.el('div', 'muted');
      summary.textContent = 'Showing bytes ' + showStart.toLocaleString() + '–' + Math.min(showEnd, totalLen).toLocaleString() + ' of ' + totalLen.toLocaleString();
      viewer.appendChild(summary);

      // build signature regions for highlighting
      var sigRegions = [];
      if (hlSig.checked) {
        state.signatures.forEach(function (s) { sigRegions.push({ start: s.offset, end: s.offset + 8, label: s.type }); });
        // also JPEG EOI / PNG IEND trailing
        state.signatures.forEach(function (s) {
          if (s.offset > 100 && s.hex) sigRegions.push({ start: s.offset, end: Math.min(s.offset + s.hex.length / 2 + 32, totalLen), label: s.type });
        });
      }

      // render hex grid
      for (var pos = showStart; pos < showEnd; pos += CHUNK) {
        var line = UI.el('div', 'hex-line');
        var rowEnd = Math.min(pos + CHUNK, showEnd);

        // offset label
        var offSpan = UI.el('span', 'hex-offset', pad6(pos));
        line.appendChild(offSpan);

        // hex bytes
        var hexPart = UI.el('span', 'hex-bytes');
        for (var i = pos; i < rowEnd; i++) {
          var b = bytes[i];
          var sp = UI.el('span', 'hex-byte');
          sp.textContent = hex2(b);
          sp.dataset.pos = i;
          sp.onclick = (function (idx) { return function () { showByte(idx); }; })(i);

          // highlight embedded signatures
          sigRegions.forEach(function (reg) {
            if (i >= reg.start && i < reg.end) { sp.classList.add('sig-hl'); sp.title = reg.label; }
          });
          hexPart.appendChild(sp);
          if ((i - pos) % 8 === 7) hexPart.appendChild(document.createTextNode(' '));
        }
        line.appendChild(hexPart);

        // ascii
        var ascPart = UI.el('span', 'hex-ascii');
        for (i = pos; i < rowEnd; i++) {
          b = bytes[i];
          var ch = (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
          var aSpan = UI.el('span', 'hex-char');
          aSpan.textContent = ch;
          aSpan.dataset.pos = i;
          aSpan.onclick = (function (idx) { return function () { showByte(idx); }; })(i);
          ascPart.appendChild(aSpan);
        }
        line.appendChild(ascPart);
        viewer.appendChild(line);
      }

      // load more
      if (showEnd < totalLen) {
        var moreBtn = UI.el('button', 'btn', 'Show more (next ' + formatSize(PAGE * CHUNK) + ')');
        moreBtn.onclick = function () { state.offset = showEnd; render(); window.scrollTo(0, viewer.offsetTop); };
        viewer.appendChild(moreBtn);
      }
      // back to start
      if (showStart > 0) {
        var topBtn = UI.el('button', 'btn btn-xs', '↑ Back to start');
        topBtn.style.marginRight = '10px';
        topBtn.onclick = function () { state.offset = 0; render(); window.scrollTo(0, 0); };
        viewer.appendChild(topBtn);
      }
    }

    function showByte(idx) {
      var b = state.bytes[idx];
      var html = '<table class="tbl" style="max-width:420px"><tr><td>Offset</td><td><code>0x' + pad6(idx) + '</code> (' + idx + ')</td></tr>' +
        '<tr><td>Value</td><td><code>' + b + '</code> · <code>0x' + hex2(b) + '</code> · <code>' + b.toString(2).padStart(8, '0') + '</code></td></tr>' +
        '<tr><td>As char</td><td><code>' + ((b >= 32 && b <= 126) ? UI.esc(String.fromCharCode(b)) : '(non-printable)') + '</code></td></tr>' +
        '<tr><td>Context</td><td><code>' + surroundingHex(idx, 8) + '</code></td></tr>';
      // try as little-endian integer if near start
      if (idx + 4 <= state.bytes.length) {
        var le32 = state.bytes[idx] | (state.bytes[idx + 1] << 8) | (state.bytes[idx + 2] << 16) | (state.bytes[idx + 3] << 24);
        html += '<tr><td>LE 32-bit</td><td><code>' + (le32 >>> 0) + '</code></td></tr>';
      }
      html += '</table>';
      inspector.querySelector('#hxInspect').innerHTML = html;

      // highlight
      viewer.querySelectorAll('.hex-byte.selected, .hex-char.selected').forEach(function (e) { e.classList.remove('selected'); });
      viewer.querySelectorAll('[data-pos="' + idx + '"]').forEach(function (e) { e.classList.add('selected'); });
    }

    function surroundingHex(idx, count) {
      var start = Math.max(0, idx - count);
      var end = Math.min(state.bytes.length, idx + count + 1);
      var parts = [];
      for (var i = start; i < end; i++) {
        var h = hex2(state.bytes[i]);
        parts.push(i === idx ? '<b>' + h + '</b>' : h);
      }
      return parts.join(' ');
    }

    jumpBtn.onclick = function () {
      var val = jumpInput.value.trim();
      if (!val) return;
      var target = val.startsWith('0x') ? parseInt(val, 16) : parseInt(val, 10);
      if (isNaN(target) || target < 0 || target >= state.bytes.length) { jumpInput.style.borderColor = 'var(--danger)'; setTimeout(function () { jumpInput.style.borderColor = ''; }, 800); return; }
      // align to chunk boundary before target
      state.offset = target - (target % CHUNK);
      render();
    };

    searchBtn.onclick = function () { doSearch(); };
    searchInput.onkeydown = function (e) { if (e.key === 'Enter') doSearch(); };

    function doSearch() {
      var q = searchInput.value.trim();
      if (!q || !state.bytes) return;
      var bytes = state.bytes;
      var startAfter = state.searchOffset + 1;
      if (startAfter >= bytes.length) startAfter = 0;

      // try hex search first
      var targetBytes = null;
      if (/^[0-9a-fA-F\s]+$/.test(q.replace(/\s/g, '')) && q.replace(/\s/g, '').length >= 2 && q.replace(/\s/g, '').length % 2 === 0) {
        targetBytes = C.fromHex(q.replace(/\s/g, ''));
      }
      if (!targetBytes) {
        // ascii search
        targetBytes = C.strToLatin1(q);
      }
      // search
      var found = -1;
      for (var i = startAfter; i <= bytes.length - targetBytes.length; i++) {
        var ok = true;
        for (var j = 0; j < targetBytes.length; j++) { if (bytes[i + j] !== targetBytes[j]) { ok = false; break; } }
        if (ok) { found = i; break; }
      }
      if (found >= 0) {
        state.searchOffset = found;
        state.offset = found - (found % CHUNK);
        render();
        showByte(found);
        setTimeout(function () {
          viewer.querySelectorAll('[data-pos="' + found + '"]').forEach(function (e) { e.scrollIntoView({ block: 'center', inline: 'center' }); });
        }, 50);
      } else {
        state.searchOffset = -1;
        flash(searchInput, 'Not found');
      }
    }

    function flash(el, msg) {
      var o = el.placeholder; el.placeholder = msg; setTimeout(function () { el.placeholder = o; }, 1500);
    }

    function pad6(n) { return ('000000' + n.toString(16)).slice(-6); }
    function hex2(n) { return ('0' + (n >>> 0).toString(16)).slice(-2); }
    function formatSize(bytes) {
      if (bytes < 1024) return bytes + ' B';
      if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
      return (bytes / 1048576).toFixed(1) + ' MB';
    }
  };
})();
