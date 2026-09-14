/* CTF Master — Command Builder
   Type a target description or paste context → get categorized, ready-to-run
   shell commands for recon, exploitation, and analysis. */
'use strict';
(function () {
  var C = window.CTFCore;
  var UI = window.UI;

  /* ---------- command database ---------- */
  var CMD_DB = {
    recon: {
      label: 'Reconnaissance',
      icon: '🔍',
      cmds: [
        { cmd: 'nmap -sC -sV -oA nmap_initial $IP', when: 'default' },
        { cmd: 'nmap -p- --min-rate 5000 -oA nmap_allports $IP', when: 'default' },
        { cmd: 'nmap -sU --top-ports 20 -oA nmap_udp $IP', when: 'udp' },
        { cmd: 'nmap -sV -sC -p $PORT -oA nmap_targeted $IP', when: 'port' },
        { cmd: 'ping -c 3 $IP', when: 'default' },
        { cmd: 'cat /etc/hosts', when: 'htb' },
        { cmd: 'whoami && id && uname -a && ifconfig', when: 'linux_shell' },
        { cmd: 'whoami && ipconfig && systeminfo', when: 'windows_shell' }
      ]
    },
    web: {
      label: 'Web Enumeration',
      icon: '🌐',
      cmds: [
        { cmd: 'gobuster dir -u http://$IP -w /usr/share/wordlists/dirb/common.txt -t 30 -o gobuster_common.txt', when: 'default' },
        { cmd: 'gobuster dir -u http://$IP -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,txt,html,js -t 30 -o gobuster_medium.txt', when: 'deep' },
        { cmd: 'ffuf -u http://$IP/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403 -o ffuf_dir.txt -of csv', when: 'default' },
        { cmd: 'ffuf -u http://$IP/api/FUZZ -w /usr/share/wordlists/seclists/Discovery/Web-Content/api/api-endpoints.txt -o ffuf_api.txt', when: 'api' },
        { cmd: 'feroxbuster -u http://$IP -w /usr/share/wordlists/dirb/common.txt -t 50 --extract-links', when: 'deep' },
        { cmd: 'nikto -h http://$IP -o nikto_report.txt', when: 'default' },
        { cmd: 'whatweb $IP -a 3', when: 'default' },
        { cmd: 'curl -s http://$IP/robots.txt && curl -s http://$IP/sitemap.xml', when: 'default' },
        { cmd: 'curl -s http://$IP/.git/HEAD', when: 'default' },
        { cmd: 'curl -s -I http://$IP', when: 'default' }
      ]
    },
    sqli: {
      label: 'SQL Injection',
      icon: '💉',
      cmds: [
        { cmd: 'sqlmap -u "http://$IP/page?id=1" --dbs --batch --threads 5', when: 'default' },
        { cmd: 'sqlmap -u "http://$IP/page?id=1" -D database_name -T users --dump --batch', when: 'default' },
        { cmd: 'sqlmap -u "http://$IP/page?id=1" --os-shell --batch', when: 'default' },
        { cmd: 'sqlmap -r request.txt --dbs --batch --threads 5', when: 'post' },
        { cmd: 'sqlmap -r request.txt --file-read="/etc/passwd" --batch', when: 'post' }
      ]
    },
    xss: {
      label: 'XSS',
      icon: '🔥',
      cmds: [
        { cmd: '<script>alert(1)</script>', when: 'basic' },
        { cmd: '<img src=x onerror=alert(1)>', when: 'basic' },
        { cmd: '<svg/onload=alert(1)>', when: 'basic' },
        { cmd: "\"><script>alert(1)</script>", when: 'attr' },
        { cmd: "'-alert(1)-'", when: 'js_string' },
        { cmd: "<details open ontoggle=alert(1)>", when: 'basic' },
        { cmd: "javascript:alert(1)", when: 'href' }
      ]
    },
    stego: {
      label: 'Steganography',
      icon: '🖼️',
      cmds: [
        { cmd: 'file $FILE', when: 'default' },
        { cmd: 'exiftool $FILE', when: 'default' },
        { cmd: 'strings -n 8 $FILE | grep -iE "flag|ctf|key|pass|secret"', when: 'default' },
        { cmd: 'strings -n 8 $FILE', when: 'default' },
        { cmd: 'xxd $FILE | head -40', when: 'default' },
        { cmd: 'steghide extract -sf $FILE', when: 'jpg' },
        { cmd: 'steghide info $FILE', when: 'jpg' },
        { cmd: 'zsteg $FILE', when: 'png' },
        { cmd: 'zsteg -a $FILE', when: 'png' },
        { cmd: 'binwalk -e $FILE', when: 'default' },
        { cmd: 'binwalk -Me $FILE', when: 'deep' },
        { cmd: 'foremost -i $FILE -o output/', when: 'default' },
        { cmd: 'ffmpeg -i $FILE frame_%04d.png  # extract video frames', when: 'video' }
      ]
    },
    forensics: {
      label: 'Forensics / Memory',
      icon: '🔬',
      cmds: [
        { cmd: 'strings -n 8 $FILE | grep -iE "flag|ctf|password|key"', when: 'default' },
        { cmd: 'volatility -f $FILE imageinfo', when: 'memdump' },
        { cmd: 'volatility -f $FILE --profile=PROFILE pslist', when: 'memdump' },
        { cmd: 'volatility -f $FILE --profile=PROFILE filescan | grep -iE "flag|txt|desktop"', when: 'memdump' },
        { cmd: 'volatility -f $FILE --profile=PROFILE dumpfiles -D output/', when: 'memdump' },
        { cmd: 'volatility -f $FILE --profile=PROFILE netscan', when: 'memdump' },
        { cmd: 'tcpdump -r $FILE -A | grep -iE "flag|pass"', when: 'pcap' },
        { cmd: 'tshark -r $FILE -Y "http" -T fields -e http.host -e http.request.uri', when: 'pcap' },
        { cmd: 'tshark -r $FILE --export-objects http,exported/', when: 'pcap' },
        { cmd: 'tshark -r $FILE -Y "data" -T fields -e data | sort -u', when: 'pcap' }
      ]
    },
    crypto: {
      label: 'Cryptography',
      icon: '🔐',
      cmds: [
        { cmd: 'hashid $HASH', when: 'hash' },
        { cmd: 'john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt $FILE', when: 'hash' },
        { cmd: 'hashcat -m 0 $FILE /usr/share/wordlists/rockyou.txt', when: 'hash' },
        { cmd: 'openssl rsa -in key.pem -text -noout', when: 'rsa' },
        { cmd: 'openssl rsa -in key.pem -pubout -out pub.pem', when: 'rsa' },
        { cmd: 'python3 -c "from Crypto.PublicKey import RSA; print(RSA.import_key(open(\'key.pem\').read()))"', when: 'rsa' }
      ]
    },
    rev: {
      label: 'Reverse Engineering',
      icon: '🔍',
      cmds: [
        { cmd: 'file $FILE', when: 'default' },
        { cmd: 'checksec --file=$FILE', when: 'default' },
        { cmd: 'strings -n 8 $FILE | grep -iE "flag|correct|wrong|success|admin"', when: 'default' },
        { cmd: 'strings -n 8 $FILE', when: 'default' },
        { cmd: 'objdump -d $FILE | head -200', when: 'default' },
        { cmd: 'readelf -a $FILE', when: 'elf' },
        { cmd: 'ltrace ./$FILE', when: 'default' },
        { cmd: 'strace ./$FILE', when: 'default' },
        { cmd: 'gdb -q ./$FILE', when: 'default' }
      ]
    },
    pwn: {
      label: 'Pwn / Exploitation',
      icon: '💀',
      cmds: [
        { cmd: 'checksec --file=$FILE', when: 'default' },
        { cmd: 'echo "cyclic 200" | gdb -q ./$FILE', when: 'default' },
        { cmd: 'python3 -c "from pwn import *; print(cyclic(200))"', when: 'default' },
        { cmd: 'objdump -d $FILE | grep -E "<puts@plt>|<printf@plt>|<system@plt>"', when: 'default' },
        { cmd: 'strings -t x $FILE | grep "/bin/sh"', when: 'default' },
        { cmd: 'ROPgadget --binary $FILE --ropchain', when: 'default' },
        { cmd: 'one_gadget $FILE', when: 'default' },
        { cmd: 'ldd $FILE', when: 'default' }
      ]
    },
    osint: {
      label: 'OSINT',
      icon: '🕵️',
      cmds: [
        { cmd: 'curl -s https://crt.sh/?q=DOMAIN%', when: 'domain' },
        { cmd: 'whois DOMAIN', when: 'domain' },
        { cmd: 'dig DOMAIN ANY', when: 'domain' },
        { cmd: 'curl -s http://web.archive.org/web/*/*/URL', when: 'archive' }
      ]
    }
  };

  var PRESETS = {
    default: { label: 'Generic', ip: 'TARGET_IP', port: '', file: 'challenge.bin' },
    htb: { label: 'HackTheBox', ip: 'TARGET_IP', port: '', file: 'challenge.bin' },
    thm: { label: 'TryHackMe', ip: 'MACHINE_IP', port: '', file: 'challenge.bin' },
    pico: { label: 'PicoCTF', ip: '', port: '', file: 'challenge.bin' },
    ctf: { label: 'Generic CTF', ip: 'TARGET_IP', port: '', file: 'challenge.bin' }
  };

  function autoDetectTools(text) {
    var t = (text || '').toLowerCase();
    var detected = {};
    if (/nmap|port|scan/i.test(t)) detected.recon = 1;
    if (/http|web|html|php|asp|login|url|dir/i.test(t)) detected.web = 1;
    if (/sql|inject|database|db|mysql|postgres|blind|union/i.test(t)) detected.sqli = 1;
    if (/xss|cross.site|reflected|stored|dom|script.*inject/i.test(t)) detected.xss = 1;
    if (/steg|stego|image.*hide|lsb|embed|png|bmp|photo/i.test(t)) detected.stego = 1;
    if (/forensic|dump|memory|pcap|packet|disk|ram/i.test(t)) detected.forensics = 1;
    if (/hash|crack|password|encrypt|decrypt|cipher|rsa|aes/i.test(t)) detected.crypto = 1;
    if (/reverse|disassembl|decompil|binary|exec|ghidra|ida/i.test(t)) detected.rev = 1;
    if (/pwn|exploit|overflow|rop|shellcode|buffer|vuln|vulnerab/i.test(t)) detected.pwn = 1;
    if (/osint|recon|social|username|geoloc|profile/i.test(t)) detected.osint = 1;
    if (/\.pcap|\.pcapng|wireshark|tcpdump|packet/i.test(t)) detected.forensics = 1;
    if (/\.png|\.jpg|\.jpeg|\.bmp|\.gif|\.tif|image/i.test(t)) detected.stego = 1;
    if (/\.exe|\.dll|\.so|\.elf|binary|executable/i.test(t)) detected.rev = 1;
    return detected;
  }

  function renderCommand(category, cmdObj, vars) {
    var cmd = cmdObj.cmd;
    if (vars.ip) cmd = cmd.replace(/\$IP/g, vars.ip);
    if (vars.port) cmd = cmd.replace(/\$PORT/g, vars.port);
    if (vars.file) cmd = cmd.replace(/\$FILE/g, vars.file);
    if (vars.hash) cmd = cmd.replace(/\$HASH/g, vars.hash);
    if (vars.domain) cmd = cmd.replace(/DOMAIN/g, vars.domain);
    return cmd;
  }

  // User-supplied target variables are dropped verbatim into shell commands.
  // The app never executes them, but validate each against a per-field pattern
  // and warn so users don't copy an obviously-broken or hostile command.
  function validateVars(vars) {
    var warnings = [];
    var fieldChecks = [
      { key: 'ip', name: 'IP / host', test: /^[A-Za-z0-9.\-:\/\s]*$/ },
      { key: 'port', name: 'Port', test: /^\d{1,5}$/ },
      { key: 'file', name: 'File name', test: /^[A-Za-z0-9._\-\/\\\s]*$/ },
      { key: 'hash', name: 'Hash', test: /^[0-9a-fA-F\$]*$/ },
      { key: 'domain', name: 'Domain', test: /^[A-Za-z0-9.\-]*$/ }
    ];
    fieldChecks.forEach(function (fc) {
      var v = vars[fc.key];
      if (!v) return;
      if (!fc.test.test(v)) {
        // Contains shell metacharacters that could break or abuse the command chain.
        warnings.push('"' + fc.name + '" contains shell metacharacters ( ; & | $ ( ) ` > < ).');
      }
    });
    return warnings;
  }

  window.CTFViews.commands = function (main) {
    main.appendChild(UI.el('h1', '', 'Command Builder'));
    main.appendChild(UI.el('p', 'sub', 'Describe your target or paste context — get categorized, copy-ready shell commands.'));

    // context input
    var ctxCard = UI.section(main, 'Context');
    var ta = document.createElement('textarea');
    ta.rows = 4;
    ta.placeholder = 'Describe your challenge...\n"Target is an Ubuntu web server on port 8080 running PHP. There\'s a login form."';
    ctxCard.appendChild(ta);

    // target variables
    var varsCard = UI.section(main, 'Variables');
    var vg = UI.el('div', 'grid3');
    var ipIn = document.createElement('input'); ipIn.placeholder = '10.10.x.x / IP';
    var portIn = document.createElement('input'); portIn.placeholder = '80 / 443 / 1337';
    var fileIn = document.createElement('input'); fileIn.placeholder = 'challenge.bin / image.png';
    var hashIn = document.createElement('input'); hashIn.placeholder = '5f4dcc... (hex hash)';
    var domainIn = document.createElement('input'); domainIn.placeholder = 'example.ctf.com';
    vg.appendChild(UI.fld('IP / Host', ipIn));
    vg.appendChild(UI.fld('Port', portIn));
    vg.appendChild(UI.fld('File name', fileIn));
    varsCard.appendChild(vg);
    var vg2 = UI.el('div', 'grid2');
    vg2.appendChild(UI.fld('Hash (hex)', hashIn));
    vg2.appendChild(UI.fld('Domain', domainIn));
    varsCard.appendChild(vg2);

    // preset selector
    var presetSel = document.createElement('select');
    Object.keys(PRESETS).forEach(function (k) { presetSel.appendChild(new Option(PRESETS[k].label, k)); });
    varsCard.appendChild(UI.fld('Platform preset', presetSel, 'Sets default variables'));
    presetSel.onchange = function () {
      var p = PRESETS[presetSel.value];
      ipIn.value = p.ip; portIn.value = p.port; fileIn.value = p.file;
    };

    // generate button
    var genBtn = UI.el('button', 'btn primary', 'Generate commands');
    varsCard.appendChild(genBtn);

    // output
    var output = UI.el('div');
    main.appendChild(output);

    genBtn.onclick = generate;

    // auto-detect on input
    var detectDebounce = null;
    ta.oninput = function () {
      clearTimeout(detectDebounce);
      detectDebounce = setTimeout(generate, 400);
    };

    function generate() {
      output.innerHTML = '';
      var text = ta.value.trim();
      var vars = { ip: ipIn.value.trim(), port: portIn.value.trim(), file: fileIn.value.trim(), hash: hashIn.value.trim(), domain: domainIn.value.trim() };

      // Responsibility notice — these are attack tooling commands; never run
      // them against machines you are not authorized to test.
      var resp = UI.el('p', 'bad-hot');
      resp.textContent = '⚠ These are offensive-security commands. Only ever run them against systems you own or have explicit written authorization to test. Obtain/verify authorization first.';
      resp.style.fontSize = '12px';
      output.appendChild(resp);

      // Surface per-field shell-metacharacter warnings without blocking output.
      validateVars(vars).forEach(function (w) {
        var wp = UI.el('p', 'bad', w);
        wp.style.fontSize = '12px';
        output.appendChild(wp);
      });

      var detected = autoDetectTools(text);
      var hasAny = Object.keys(detected).length > 0;
      var selectedCats = hasAny ? Object.keys(detected) : Object.keys(CMD_DB);

      selectedCats.forEach(function (catKey) {
        var cat = CMD_DB[catKey];
        if (!cat) return;
        var relevantCmds = cat.cmds.filter(function (c) { return c.when === 'default' || text.toLowerCase().indexOf(c.when.replace(/_/g, ' ')) >= 0; });
        if (!relevantCmds.length) relevantCmds = cat.cmds.filter(function (c) { return c.when === 'default'; });
        if (!relevantCmds.length) return;

        var card = UI.section(output, cat.icon + ' ' + cat.label);
        relevantCmds.forEach(function (cmdObj) {
          var rendered = renderCommand(catKey, cmdObj, vars);
          var row = UI.el('div', 'kv');
          row.style.margin = '4px 0';
          var code = UI.el('code', 'breakall');
          code.textContent = rendered;
          code.style.cursor = 'pointer';
          code.title = 'click to select';
          code.onclick = function () {
            var range = document.createRange();
            range.selectNodeContents(code);
            window.getSelection().removeAllRanges();
            window.getSelection().addRange(range);
          };
          row.appendChild(code);
          row.appendChild(UI.copyBtn(rendered));
          card.appendChild(row);
        });
        // copy all button for category
        card.appendChild(UI.copyBtn(relevantCmds.map(function (c) { return renderCommand(catKey, c, vars); }).join('\n'), 'Copy all ' + cat.label));
      });

      if (!selectedCats.length && text) {
        output.appendChild(UI.el('p', 'muted', 'No specific tools detected — all command categories shown below.'));
        Object.keys(CMD_DB).forEach(function (catKey) {
          var cat = CMD_DB[catKey];
          var card = UI.section(output, cat.icon + ' ' + cat.label);
          cat.cmds.filter(function (c) { return c.when === 'default'; }).forEach(function (cmdObj) {
            var rendered = renderCommand(catKey, cmdObj, vars);
            var row = UI.el('div', 'kv');
            var code = UI.el('code', 'breakall'); code.textContent = rendered;
            row.appendChild(code); row.appendChild(UI.copyBtn(rendered));
            card.appendChild(row);
          });
        });
      }
    }
  };
})();
