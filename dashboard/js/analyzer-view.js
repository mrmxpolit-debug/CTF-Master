/* CTF Master — Smart Challenge Analyzer
   Reads challenge text, auto-categorizes, estimates difficulty, and suggests
   a prioritized attack plan with ready-to-run commands. */
'use strict';
(function () {
  var C = window.CTFCore;
  var UI = window.UI;
  var PB = window.CTFPlaybooks;
  var Store = window.CTFStore;

  /* ---------- knowledge base ---------- */
  var CAT_SIGNALS = {
    Web: [
      { re: /login|auth|password|credential|session|cookie|admin|jwt|token|oauth|saml/i, weight: 3 },
      { re: /http|https|request|response|header|server|php|asp|node|flask|django|express/i, weight: 2 },
      { re: /xss|injection|sqli|sql\s*inject|lfi|rfi|ssrf|ssti|xxe|csrf|cors|cors/i, weight: 4 },
      { re: /upload|file.*upload|multipart/i, weight: 2 },
      { re: /directory|dir.*bust|robots\.txt|sitemap/i, weight: 2 },
      { re: /deserializ|pickl|marshal|yaml\.load|jackson|fastjson/i, weight: 4 }
    ],
    Crypto: [
      { re: /encrypt|decrypt|cipher|ciphertext|plaintext|key|aes|rsa|dsa|ecdsa/i, weight: 3 },
      { re: /hash|md5|sha|bcrypt|pbkdf|scrypt|argon/i, weight: 2 },
      { re: /xor|bitwise|stream.*cipher|block.*cipher|mode|iv|nonce/i, weight: 3 },
      { re: /factor|modular|prime|prime|discrete.*log|elliptic|lattice/i, weight: 4 },
      { re: /rsa|modulus|exponent|phi|totient|wiener|fermat|broadcast/i, weight: 5 },
      { re: /padding|pkcs|cbc|ecb|gcm|ctr|oracle|chosen.*plaintext/i, weight: 4 },
      { re: /otp|one.?time|reused.*key|crib.*drag/i, weight: 4 },
      { re: /frequency|substitution|vigenere|caesar|transposition|rail.*fence/i, weight: 3 },
      { re: /jwt|json.*web.*token|alg.*none|hmac|rs256|secret/i, weight: 3 },
      { re: /base64|hex|rot13|encoding.*decode|encoded|btoa|atob/i, weight: 1 }
    ],
    Forensics: [
      { re: /forensic|steganograph|stego|hidden.*data|lsb|embed|watermark/i, weight: 4 },
      { re: /pcap|wireshark|packet|capture|network.*traffic|tcpdump/i, weight: 4 },
      { re: /image|png|jpg|jpeg|gif|bmp|tiff|photo|pixel/i, weight: 2 },
      { re: /audio|wav|mp3|spectrogram|spectrum|sonic/i, weight: 3 },
      { file: 'png', weight: 3 }, { file: 'jpg', weight: 3 }, { file: 'pdf', weight: 3 },
      { file: 'zip', weight: 3 }, { file: 'rar', weight: 3 }, { file: 'elf', weight: 4 },
      { file: 'pcap', weight: 5 }, { file: 'sqlite', weight: 3 },
      { re: /memory|dump|volatility|ram|hiberfil/i, weight: 4 },
      { re: /disk|partition|mbr|fat32|ntfs|ext[234]|ntfs/i, weight: 3 },
      { re: /metadata|exif|comment|hidden.*text|trailing.*data/i, weight: 3 },
      { re: /file.*sign|magic.*byte|header|corrupt|repair/i, weight: 3 }
    ],
    Reversing: [
      { re: /reverse|reverse.*engineer|disassembl|decompil|binary|executable/i, weight: 4 },
      { re: /ghidra|ida|radare|r2|objdump|readelf|strings|ltrace|strace/i, weight: 4 },
      { re: /buffer.*overflow|rop|shellcode|payload|ret2|jop|sigrop/i, weight: 5 },
      { re: /vm|virtual.*machine|opcode|bytecode|custom.*isa/i, weight: 5 },
      { re: /anti.*debug|ptrace|anti.*vm|obfuscat|unpack|deobfuscat/i, weight: 4 },
      { re: /\.exe|\.dll|\.so|\.elf|pe\s*|mach-?o|class\s*file/i, weight: 2 },
      { re: /apk|android|dalvik|dex|jadx|smali/i, weight: 3 },
      { re: /license|serial|key.*gen|crack|patch|keygen/i, weight: 3 },
      { file: 'elf', weight: 4 }, { file: 'class', weight: 4 }
    ],
    Pwn: [
      { re: /pwn|exploit|buffer.*overflow|rop|chain|gadget|shellcode/i, weight: 5 },
      { re: /ret2|jop|stack|heap|canary|aslr|pie|nx|relro/i, weight: 4 },
      { re: /segfault|core.*dump|malloc|free|tcache|fastbin|unsorted/i, weight: 4 },
      { re: /fmt|format.*string|%n|%x|%p|%s/i, weight: 4 },
      { re: /got|plt|dl.*resolve|one.*gadget|libc/i, weight: 5 },
      { re: /pwntools|cyclic|pattern|gdb|pwndbg|gef|volg/i, weight: 3 },
      { re: /fork|server|nc|netcat|connect.*back|bindshell|reverse.*shell/i, weight: 3 },
      { file: 'elf', weight: 3 }
    ],
    OSINT: [
      { re: /osint|open.*source|intelligence|recon|investigat/i, weight: 5 },
      { re: /social.*media|twitter|instagram|facebook|linkedin|reddit|discord/i, weight: 4 },
      { re: /geolocat|location|exif|gps|coordinate|map|satellite/i, weight: 4 },
      { re: /username|handle|profile|account|persona|email/i, weight: 3 },
      { re: /domain|dns|whois|certificate|crt\.sh|web.*archive|wayback/i, weight: 3 },
      { re: /image.*search|reverse.*image|tineye|yandex.*image/i, weight: 3 },
      { re: /breach|leak|paste|haveibeenpwned/i, weight: 3 }
    ],
    Misc: [
      { re: /misc|mixed|general|multi.*step|meta.*challenge/i, weight: 2 },
      { re: /brainfuck|brain.?fuck|whitespace|piet|malbolge|jsfuck|js.?fuck/i, weight: 4 },
      { re: /qr|barcode|puzzle|sudoku|maze|crossword/i, weight: 3 },
      { re: /music|musical|note|melody|tempo|instrument|staff/i, weight: 3 },
      { re: /blockchain|ethereum|solidity|smart.*contract|web3/i, weight: 4 }
    ]
  };

  var DIFFICULTY_SIGNALS = [
    { re: /master|extremely.*hard|advanced|nation.*state|zero.?day|novel|research/i, score: 4 },
    { re: /hard|complex|multi.*step|chain|advanced|expert/i, score: 3 },
    { re: /medium|intermediate|moderate|somewhat/i, score: 2 },
    { re: /easy|beginner|basic|simple|intro|first/i, score: 1 },
    { re: /\b(500|1000|2000)\s*(pts?|points?|score)/i, score: 2 },  // high point value
    { re: /\b(100|200)\s*(pts?|points?|score)/i, score: 1 }        // low point value
  ];

  var TOOL_HINTS = {
    'nmap': { when: /port|scan|service|listen|open|host|target|ip/i, category: 'Pwn' },
    'gobuster': { when: /directory|dir|folder|hidden|path|url|web/i, category: 'Web' },
    'ffuf': { when: /fuzz|brute|param|inject/i, category: 'Web' },
    'sqlmap': { when: /sql|inject|database|union|blind/i, category: 'Web' },
    'nikto': { when: /vuln|scan|web.*vuln|misconfig/i, category: 'Web' },
    'steghide': { when: /steg|hide|extract|embed/i, category: 'Forensics' },
    'zsteg': { when: /lsb|png|bmp|steg|channel/i, category: 'Forensics' },
    'binwalk': { when: /binwalk|embed|extract|pack|layer/i, category: 'Forensics' },
    'volatility': { when: /memory|dump|ram|process|thread/i, category: 'Forensics' },
    'john': { when: /hash|crack|password|brute|shadow/i, category: 'Crypto' },
    'hashcat': { when: /hash|crack|password|gpu|rule/i, category: 'Crypto' },
    'feroxbuster': { when: /directory|fast|recursive/i, category: 'Web' },
    'hydra': { when: /brute|login|ssh|ftp|rdp/i, category: 'Pwn' },
    'radare2': { when: /debug|disassembl|trace|analyz/i, category: 'Reversing' },
    'ghidra': { when: /decompil|disassembl|reverse|binary/i, category: 'Reversing' },
    'pwntools': { when: /exploit|pwn|gadget|rop|shellcode/i, category: 'Pwn' },
    'autopsy': { when: /disk|image|recover|deleted/i, category: 'Forensics' }
  };

  /* ---------- analysis engine ---------- */
  function analyzeChallenge(text, fileSig) {
    text = text || '';
    var sigLower = (fileSig || '').toLowerCase();
    var result = { categories: {}, difficulty: { score: 2, label: 'Medium', confidence: 'low' }, tools: [], keywords: [], signals: [] };

    // category scoring
    Object.keys(CAT_SIGNALS).forEach(function (cat) {
      var score = 0;
      CAT_SIGNALS[cat].forEach(function (sig) {
        var hit = false;
        if (sig.re && sig.re.test(text)) { score += sig.weight; hit = true; }
        if (sig.file && sigLower.indexOf(sig.file) >= 0) { score += sig.weight; hit = true; }
        if (hit) result.signals.push({ category: cat, reason: sig.re ? sig.re.source.slice(0, 50) : 'file:' + sig.file });
      });
      result.categories[cat] = score;
    });

    // sort categories
    var sorted = Object.keys(result.categories).sort(function (a, b) { return result.categories[b] - result.categories[a]; });
    result.bestCategory = sorted[0] || 'Misc';
    result.categoryConfidence = sorted.length > 1
      ? (result.categories[sorted[0]] - result.categories[sorted[1]])
      : result.categories[sorted[0]];

    // difficulty
    var diffScore = 0;
    DIFFICULTY_SIGNALS.forEach(function (ds) {
      if (ds.re.test(text)) diffScore += ds.score;
    });
    // heuristic: highly technical language = harder
    var techWords = (text.match(/\b(kernel|heap|stack|aslr|nx|pie|canary|rop|jit|compiler|vm|bytecode|lattice|malleable|homomorphic|oracle)\b/gi) || []).length;
    diffScore += Math.min(3, Math.floor(techWords / 2));
    // word count: very short = easy, very long = probably harder
    var words = text.split(/\s+/).length;
    if (words > 80) diffScore += 1;
    if (words > 150) diffScore += 1;

    if (diffScore >= 8) result.difficulty = { score: 4, label: 'Master', confidence: 'medium' };
    else if (diffScore >= 5) result.difficulty = { score: 3, label: 'Hard', confidence: 'medium' };
    else if (diffScore >= 3) result.difficulty = { score: 2, label: 'Medium', confidence: 'medium' };
    else result.difficulty = { score: 1, label: 'Easy', confidence: words < 10 ? 'low' : 'medium' };

    // extract keywords
    var kw = text.match(/\b[\w.]{3,20}\b/g) || [];
    var seen = {};
    kw.forEach(function (w) { seen[w.toLowerCase()] = (seen[w.toLowerCase()] || 0) + 1; });
    result.keywords = Object.keys(seen).sort(function (a, b) { return seen[b] - seen[a]; }).slice(0, 12);

    // tool hints
    Object.keys(TOOL_HINTS).forEach(function (tool) {
      var hint = TOOL_HINTS[tool];
      if (hint.when.test(text)) result.tools.push(tool);
    });

    return result;
  }

  function suggestSteps(cat, diff) {
    var pbSteps = PB.data[cat] && PB.data[cat][diff];
    if (pbSteps && pbSteps.length) return pbSteps.slice(0, 5);
    var defaults = {
      Web: ['Identify tech stack (headers, cookies, response patterns)', 'Directory enumeration', 'Test for injection (SQLi/XSS/LFI/SSTI)', 'Check auth logic & session handling', 'Examine client-side JS for hidden functionality'],
      Crypto: ['Identify encoding/cipher type (frequency, length, charset)', 'Check for known weaknesses (ECB, reuse, weak key)', 'Try automated attacks (hashcat, frequency analysis)', 'Manual cryptanalysis if needed'],
      Forensics: ['Check file signatures vs extension (magic bytes)', 'Run strings + grep for flag patterns', 'Check metadata (EXIF, comments, chunks)', 'Look for embedded/hidden data (binwalk, trailing)', 'Analyze entropy — high = encrypted/compressed'],
      Reversing: ['Run the binary / observe behavior', 'strings → grep for flags', 'Open in Ghidra/IDA — read main()', 'Check for anti-debug, obfuscation', 'Build solver in Python as needed'],
      Pwn: ['checksec → know your protections', 'Find buffer overflow / format string', 'Calculate offset (cyclic pattern)', 'Build ROP chain or ret2win', 'Exploit: leak → arbitrary write → shell'],
      OSINT: ['Google exact phrases from description', 'Reverse image search on provided images', 'Check profile history / deleted content', 'Domain/IP intelligence (whois, crt.sh)'],
      Misc: ['Check for common CTF tricks (base64, hex, rot)', 'Look for esoteric language patterns', 'Check for steganography in any provided files', 'Try automated tool chains (CyberChef, decode.fr)']
    };
    return (defaults[cat] || defaults.Misc).slice(0, 5);
  }

  /* ---------- view ---------- */
  window.CTFViews.analyzer = function (main) {
    main.appendChild(UI.el('h1', '', 'Smart Challenge Analyzer'));
    main.appendChild(UI.el('p', 'sub', 'Paste a challenge description — get an instant categorization, difficulty estimate, and prioritized attack plan.'));

    var card = UI.section(main, 'Challenge description');
    var ta = document.createElement('textarea');
    ta.rows = 7;
    ta.placeholder = 'Paste the challenge description, flavor text, or any clues...\n\nExamples:\n  "A mysterious server is running on port 1337. Connect and find the flag."\n  "We intercepted this encrypted message. The key seems to be reused. [attachment: message.bin]"';
    card.appendChild(ta);

    var fileInput = document.createElement('input');
    fileInput.placeholder = 'Optional: file name or magic-byte signature (e.g. "PNG image", "ELF executable")';
    fileInput.style.marginTop = '6px';
    card.appendChild(UI.fld('File signature (optional)', fileInput));

    var analyzeBtn = UI.el('button', 'btn primary', 'Analyze');
    card.appendChild(analyzeBtn);

    var results = UI.el('div');
    main.appendChild(results);

    analyzeBtn.onclick = function () {
      results.innerHTML = '';
      var text = ta.value.trim();
      if (!text) { results.appendChild(UI.el('p', 'muted', 'Enter a challenge description above.')); return; }

      var analysis = analyzeChallenge(text, fileInput.value.trim());

      // --- verdict card ---
      var verdict = UI.section(results, 'Analysis verdict');
      var vg = UI.el('div', 'grid3');

      var catBadge = UI.el('div', '');
      catBadge.innerHTML = '<div style="color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px">Most likely category</div>' +
        '<span class="badge ' + analysis.bestCategory.toLowerCase() + '" style="font-size:16px;padding:6px 16px">' + analysis.bestCategory + '</span>' +
        '<span class="muted" style="margin-left:8px">confidence: ' + analysis.categoryConfidence + '</span>';
      vg.appendChild(catBadge);

      var diffBadge = UI.el('div', '');
      diffBadge.innerHTML = '<div style="color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px">Estimated difficulty</div>' +
        '<span class="badge ' + analysis.difficulty.label.toLowerCase() + '" style="font-size:16px;padding:6px 16px">' + analysis.difficulty.label + '</span>' +
        '<span class="muted" style="margin-left:8px">score: ' + analysis.difficulty.score + '/12</span>';
      vg.appendChild(diffBadge);

      var toolBox = UI.el('div', '');
      toolBox.innerHTML = '<div style="color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px">Suggested tools</div>';
      if (analysis.tools.length) {
        analysis.tools.forEach(function (t) { toolBox.appendChild(UI.el('code', '', t + ' ')); });
      } else {
        toolBox.appendChild(UI.el('span', 'muted', 'No specific tool detected'));
      }
      vg.appendChild(toolBox);

      verdict.appendChild(vg);

      // category breakdown
      var sorted = Object.keys(analysis.categories).sort(function (a, b) { return analysis.categories[b] - analysis.categories[a]; });
      var maxScore = analysis.categories[sorted[0]] || 1;
      var catBar = UI.el('div', '');
      catBar.innerHTML = '<div style="color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;margin-top:12px">Category match breakdown</div>';
      sorted.forEach(function (cat) {
        var s = analysis.categories[cat];
        if (s === 0) return;
        var pct = Math.round((s / maxScore) * 100);
        var bar = UI.el('div', 'freqbar');
        bar.innerHTML = '<span style="width:90px">' + cat + '</span><i style="width:' + pct + '%"></i><em>' + s + 'pts</em>';
        catBar.appendChild(bar);
      });
      verdict.appendChild(catBar);

      // --- attack plan ---
      var steps = suggestSteps(analysis.bestCategory, analysis.difficulty.label);
      var plan = UI.section(results, 'Suggested attack plan — ' + analysis.bestCategory + ' · ' + analysis.difficulty.label);
      var checkList = UI.el('div', 'checklist');
      steps.forEach(function (step, i) {
        var lbl = UI.el('label');
        lbl.appendChild(document.createElement('input'));
        lbl.lastChild.type = 'checkbox';
        lbl.appendChild(UI.el('span', 'stepnum', String(i + 1).padStart(2, '0')));
        lbl.appendChild(UI.el('span', '', step));
        checkList.appendChild(lbl);
      });
      plan.appendChild(checkList);

      // --- tool commands ---
      if (analysis.tools.length) {
        var cmdSection = UI.section(results, 'Quick commands');
        var cmdWrap = UI.el('div');
        analysis.tools.forEach(function (tool) {
          var cmds = generateCommands(tool, text);
          if (cmds.length) {
            var toolDiv = UI.el('div', '');
            toolDiv.appendChild(UI.el('b', '', tool));
            cmds.forEach(function (c) {
              var row = UI.el('div', 'kv');
              var code = UI.el('code', 'breakall');
              code.textContent = c.cmd;
              code.style.margin = '2px 0';
              row.appendChild(code);
              row.appendChild(UI.copyBtn(c.cmd));
              toolDiv.appendChild(row);
              if (c.desc) toolDiv.appendChild(UI.el('div', 'muted', c.desc));
            });
            cmdWrap.appendChild(toolDiv);
            cmdWrap.appendChild(UI.el('hr'));
          }
        });
        cmdSection.appendChild(cmdWrap);
      }

      // --- create challenge ---
      var addSection = UI.section(results, 'Log this challenge');
      var addBtn = UI.el('button', 'btn', 'Add to challenge tracker');
      var added = UI.el('span', 'good');
      addBtn.onclick = function () {
        var firstLine = text.split('\n')[0].slice(0, 80);
        Store.addChallenge({
          title: firstLine || 'Untitled challenge',
          event: '',
          category: analysis.bestCategory,
          difficulty: analysis.difficulty.label,
          status: 'todo',
          flag: '',
          url: '',
          notes: 'Auto-analyzed: ' + analysis.bestCategory + '/' + analysis.difficulty.label + '\nSuggested tools: ' + analysis.tools.join(', ') + '\n\n' + text.slice(0, 500)
        });
        added.textContent = 'Added! → Challenges tab';
        setTimeout(function () { added.textContent = ''; }, 3000);
      };
      addSection.appendChild(addBtn);
      addSection.appendChild(added);
    };
  };

  /* ---------- command generator ---------- */
  function generateCommands(tool, description) {
    var cmds = [];
    switch (tool) {
      case 'nmap':
        cmds = [
          { cmd: 'nmap -sC -sV -oA initial TARGET_IP', desc: 'Default script + version detection' },
          { cmd: 'nmap -p- --min-rate 5000 -oA allports TARGET_IP', desc: 'Full port scan (fast)' },
          { cmd: 'nmap -sV -sC -p PORT -oA targeted TARGET_IP', desc: 'Targeted single port' },
          { cmd: 'nmap -sU --top-ports 20 TARGET_IP', desc: 'UDP top 20 ports' }
        ];
        break;
      case 'gobuster':
        cmds = [
          { cmd: 'gobuster dir -u http://TARGET_IP -w /usr/share/wordlists/dirb/common.txt -t 30', desc: 'Common directories' },
          { cmd: 'gobuster dir -u http://TARGET_IP -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x php,txt,html -t 30', desc: 'Medium wordlist + extensions' }
        ];
        break;
      case 'ffuf':
        cmds = [
          { cmd: 'ffuf -u http://TARGET_IP/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302', desc: 'Dir fuzzing' },
          { cmd: 'ffuf -u http://TARGET_IP/api/FUZZ -w /usr/share/wordlists/seclists/Discovery/Web-Content/api/api-endpoints.txt', desc: 'API endpoint fuzzing' },
          { cmd: 'ffuf -u http://TARGET_IP/page?id=FUZZ -w /usr/share/wordlists/seclists/Fuzzing/numbers/0-to-100000.txt -fs 0', desc: 'Param fuzzing (filter by size)' }
        ];
        break;
      case 'sqlmap':
        cmds = [
          { cmd: 'sqlmap -u "http://TARGET_IP/page?id=1" --dbs --batch', desc: 'Auto-inject + enumerate DBs' },
          { cmd: 'sqlmap -u "http://TARGET_IP/page?id=1" -T users --dump --batch', desc: 'Dump users table' },
          { cmd: 'sqlmap -u "http://TARGET_IP/page?id=1" --os-shell --batch', desc: 'Try for OS shell' }
        ];
        break;
      case 'steghide':
        cmds = [
          { cmd: 'steghide extract -sf image.jpg', desc: 'Extract (will prompt for passphrase)' },
          { cmd: 'steghide info image.jpg', desc: 'Check for hidden data' }
        ];
        break;
      case 'zsteg':
        cmds = [
          { cmd: 'zsteg image.png', desc: 'Quick LSB check' },
          { cmd: 'zsteg -a image.png', desc: 'All channels, all methods' },
          { cmd: 'zsteg -E bi1 image.png', desc: 'Extract bit plane 1' }
        ];
        break;
      case 'binwalk':
        cmds = [
          { cmd: 'binwalk file.bin', desc: 'Scan for embedded signatures' },
          { cmd: 'binwalk -e file.bin', desc: 'Extract everything' },
          { cmd: 'binwalk -Me file.bin', desc: 'Recursive extraction' }
        ];
        break;
      case 'john':
        cmds = [
          { cmd: 'john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt', desc: 'Wordlist crack' },
          { cmd: 'john --list=formats', desc: 'List supported hash formats' },
          { cmd: 'john --show hashes.txt', desc: 'Show cracked hashes' }
        ];
        break;
      case 'hashcat':
        cmds = [
          { cmd: 'hashcat -m 0 hashes.txt /usr/share/wordlists/rockyou.txt', desc: 'MD5 cracking' },
          { cmd: 'hashcat -m 1000 hashes.txt /usr/share/wordlists/rockyou.txt', desc: 'NTLM cracking' },
          { cmd: 'hashcat -m 1400 hashes.txt /usr/share/wordlists/rockyou.txt -a 3 ?a?a?a?a?a?a', desc: 'SHA-256 mask attack (6 chars)' }
        ];
        break;
      case 'hydra':
        cmds = [
          { cmd: 'hydra -l admin -P /usr/share/wordlists/rockyou.txt TARGET_IP ssh', desc: 'SSH brute force' },
          { cmd: 'hydra -l admin -P /usr/share/wordlists/rockyou.txt TARGET_IP http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"', desc: 'HTTP login brute force' }
        ];
        break;
      case 'volatility':
        cmds = [
          { cmd: 'volatility -f dump.raw imageinfo', desc: 'Identify OS profile' },
          { cmd: 'volatility -f dump.raw --profile=PROFILE pslist', desc: 'List processes' },
          { cmd: 'volatility -f dump.raw --profile=PROFILE filescan', desc: 'Scan for files' },
          { cmd: 'volatility -f dump.raw --profile=PROFILE dumpfiles -D output/', desc: 'Dump files' }
        ];
        break;
      default:
        cmds = [{ cmd: '# Tool-specific commands depend on context', desc: '' }];
    }
    return cmds;
  }

  window.CTFAnalyzerCommands = generateCommands;
})();
