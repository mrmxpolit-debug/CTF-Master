/* CTF Master — guided solving playbooks: category x difficulty checklists */
(function (root) {
  'use strict';
  var CATS = ['Web', 'Crypto', 'Forensics', 'Reversing', 'Pwn', 'OSINT', 'Misc'];
  var DIFFS = ['Easy', 'Medium', 'Hard', 'Master'];

  root.CTFPlaybooks = {
    categories: CATS,
    difficulties: DIFFS,
    data: {
      Web: {
        Easy: [
          'View page source (Ctrl+U) — comments, hidden inputs, robots.txt, /sitemap.xml',
          'Check HTTP response headers + cookies (devtools → Network) for hints/flags',
          'Try common files: /robots.txt, /.git/, /.env, /backup.zip, /admin, /flag.txt',
          'Client-side JS: search for flag strings, obfuscated vars, commented-out auth checks',
          'Basic SQLi on login form: \' OR 1=1-- - ; error messages = DB info',
          'Directory brute-force with a wordlist (dirsearch/gobuster) if nothing obvious',
          'Decode anything base64/hex-looking in source or cookies'
        ],
        Medium: [
          'Enumerate tech stack (Wappalyzer / response headers) → find known CVEs',
          'Test all params for reflected XSS; check context (HTML attr? JS string?) and escape accordingly',
          'IDOR: change IDs in URLs, JSON bodies, cookies (user_id=1 → 2)',
          'Path traversal with encodings: ../ ....// ..%2f — target /etc/passwd first',
          'LFI to RCE: php://filter for source disclosure, log poisoning if include() exists',
          'JWT issues: alg=none, weak HMAC secret, kid injection',
          'SSTI: {{7*7}} ${7*7} in every input that gets rendered back'
        ],
        Hard: [
          'Auth logic flaws: register duplicate usernames, race conditions on redeem/reset, mass assignment',
          'SSRF: internal endpoints, cloud metadata 169.254.169.254, gopher:// for redis/smtp',
          'Deserialization: PHP objects in cookies (O:x), Python pickle base64 blobs, Java ysoserial',
          'Prototype pollution: __proto__ in JSON merges → RCE via child_process env',
          'SQLi second-order: inject now, trigger later via admin panel view',
          'CSRF + XSS chains when bot visits your URL (admin cookie theft)',
          'Cache poisoning/deception on CDN-backed targets'
        ],
        Master: [
          'Chain findings: SSRF→internal service→deserialization→RCE',
          'HTTP request smuggling (CL.TE / TE.CL) behind proxies',
          'Advanced SSTI escapes: sandbox bypasses (jinja2 attr filters, {% raw %} traps)',
          'Bypass WAFs: unicode tricks, JSON parser differentials, multipart quirks, header injection',
          'Race conditions with single-packet attacks (http2) on money/flag transfer endpoints',
          'Crypto-in-web bugs: padding oracles on session tokens, ECB cut&paste on encrypted cookies',
          'Custom VM/sandbox escapes in challenge-provided interpreters (look at eval surfaces)'
        ]
      },
      Crypto: {
        Easy: [
          'Identify encoding: hex/base64/base32/binary/morse — use the Toolbox Auto-detector',
          'Caesar/ROT13/ROT47 brute force — check all shifts',
          'Atbash, A1Z26, Baconian for A/B strings and numbers',
          'Vigenère if key is given or hinted by the challenge name/text',
          'Hash lookup: identify type then crack MD5/SHA1 of likely dictionary words',
          'XOR with single byte — run brute force scorer',
          'Read the ciphertext aloud — sometimes it is literally spelled out'
        ],
        Medium: [
          'Frequency analysis for substitution ciphers (check IC value ≈0.066 English, ~0.04 random)',
          'XOR repeating-key: guess key length via Hamming distance / IC per column',
          'RSA small e (e=3): cube-root attack if m^3 < n',
          'RSA shared factors across multiple moduli (gcd)',
          'Base64 nested multiple layers; look for repeated padding patterns',
          'Rail fence / transposition when letter frequency is English but order scrambled',
          'Playfair/Bifid/Polybius squares (5x5 grids, digit pairs)'
        ],
        Hard: [
          'RSA: Wiener attack (large e), Fermat factorization (close p,q), common modulus, Hastad broadcast',
          'AES-ECB block shuffling/cut-paste; AES-CBC bit-flipping on IV/prev-block',
          'Padding oracle decryption if server reveals padding validity',
          'LCG/Mersenne PRNG state recovery from outputs',
          'Elliptic curve: invalid point, smooth-order curves, Smart\'s attack (anomalous curves)',
          'Discrete log in weak groups (Pohlig-Hellman when p-1 is smooth)'
        ],
        Master: [
          'Lattice attacks: Coppersmith small roots, LLL on knapsack/hidden number problem',
          'RSA related-message / Franklin-Reiter; partial key exposure',
          'Bleichenbacher oracle-style adaptive attacks on custom schemes',
          'Nonce reuse in DSA/ECDSA → recover private key via lattice/HNP',
          'Custom protocol cryptanalysis: build the math model before touching bytes',
          'Side-channel simulation: timing ladders in provided services',
          'Zero-knowledge protocol flaws (replay, witness leakage, Fiat-Shamir mistakes)'
        ]
      },
      Forensics: {
        Easy: [
          'file(1) it — extension lies are the #1 trick. Check magic bytes',
          'strings | grep -i flag ; also grep -iE "ctf\\{|flag\\{"',
          'exiftool for metadata: Artist, Comment, GPS fields',
          'binwalk -e for embedded/compressed data inside files',
          'For images: check trailing data after IEND/EOI markers',
          'PCD: open archive in 7-zip even if extension is wrong'
        ],
        Medium: [
          'Stego: steghide extract -sf img (empty password first), zsteg for PNG/BMP LSB',
          'Wireshark: follow TCP/UDP streams, export HTTP objects, search "flag"',
          'Memory dumps: volatility pslist, filescan, dumpfiles',
          'Disk images: mount or use Autopsy/FTK imager; check unallocated space',
          'Audio spectrogram (Audacity/Sonic Visualiser) — text drawn as spectrum',
          'LSB planes: compare color channels visually (Stegsolve plane browser)'
        ],
        Hard: [
          'Custom stego: diff original vs modified file byte-by-byte if original available online',
          'Network forensics: reassemble custom protocols, extract transferred files from streams',
          'Deleted file carving: photorec/testdisk/scalpel on raw dumps',
          'NTFS alternate data streams, USN journal, $MFT timeline analysis',
          'Encrypted volume found: hunt for keys in memory dump first',
          'PDF internals: peek objects/streams, /JavaScript actions, embedded attachments'
        ],
        Master: [
          'Write custom parsers for corrupted/rare formats (fix broken headers deliberately)',
          'Polyglot files (valid as 2+ types simultaneously) — check both interpretations',
          'Anti-forensics: timestamp manipulation detection via $LogFile/$UsnJrnl correlation',
          'Custom entropy analysis: locate high-entropy islands = crypto/compressed payloads',
          'Firmware/embedded dumps: binwalk deep scan + custom signature extraction',
          'Chained archives with password hidden across multiple artifacts (image EXIF → zip comment → next layer)'
        ]
      },
      Reversing: {
        Easy: [
          'strings first — many easy challenges print flags conditionally',
          'Run it! Observe behavior, try obvious inputs, watch output',
          'ltrace/strace to see library calls and syscalls (strcmp on your input?)',
          'Open in Ghidra/IDA free — read main(), look for string comparisons',
          'Java/JAR: decompile with jadx; Python .pyc: decompyle3/pycdc; .NET: dnSpy/ilspycmd'
        ],
        Medium: [
          'Patch simple checks: NOP the jump after strcmp, or invert conditional jumps',
          'Understand custom encoding loops — reimplement decoder in Python',
          'z3 constraint solving for checksum/validation functions',
          'Dynamic analysis: gdb breakpoints on comparison instructions, dump registers',
          'Android APK: apktool d + jadx; check native libs (.so) separately'
        ],
        Hard: [
          'Obfuscation: OLLVM control-flow flattening → deflat scripts, symbol-less binaries → pattern-match libc funcs',
          'Anti-debug: ptrace detection, timing checks, int3/UD2 traps — patch or emulate (qiling/unicorn)',
          'VM-based protectors: reverse the bytecode interpreter, write a disassembler for the VM',
          'Symbolic execution with angr to solve path constraints automatically',
          'Self-modifying code: dump unpacked memory region at runtime, rebuild imports'
        ],
        Master: [
          'Custom architectures (challenge-defined ISAs) — build emulator + symbolic solver',
          'Whitebox cryptography: attack lookup tables via differential computation analysis',
          'Homomorphic/multi-layer obfuscation stacks — peel one layer at a time, script everything',
          'Hardware-ish reversing: logic captures, bit-banged protocols in firmware',
          'Formal verification angle: SMT models of entire license-check algorithms',
          'Exploit the binary itself when reversing alone won\'t reveal the key (side-channel in checker)'
        ]
      },
      Pwn: {
        Easy: [
          'checksec the binary: NX, canary, PIE, RELRO status',
          'Overflow buffer with cyclic pattern → find offset (pwn cyclic / pattern_create)',
          'ret2win: overwrite return address with the win()/flag() function address',
          'Format string %p leaks first — read stack values',
          'Shellcode into executable stack (NX disabled) — msfvenom patterns'
        ],
        Medium: [
          'ret2libc: leak GOT address → compute libc base → system("/bin/sh")',
          'ROP chains: ROPgadget --binary for gadgets; call read() into writable mem then execute',
          'Format string write: %n to overwrite GOT entry of a function called later',
          'Bypass ASLR via partial overwrites (low 2 bytes when PIE)',
          'Stack pivot when overflow space is tiny'
        ],
        Hard: [
          'Canary leak via format string or byte-by-byte bruteforce in fork servers',
          'One_gadget constraints hunting in libc',
          'Heap basics: tcache poisoning (glibc <2.34), fastbin dup, unsorted-bin leak',
          'House of Force / House of Orange style techniques depending on version',
          'GOT overwrite vs Full RELRO → hijack __free_hook/__malloc_hook (pre-2.35)'
        ],
        Master: [
          'Modern glibc heap (2.35+): safe-linking bypasses, tcache_perthread_struct abuse',
          'Kernel pwn: ret2usr, KPTI trampoline swapgs_restore_regs_and_return_to_usermode, modprobe_path overwrite',
          'Browser pwn: JIT type-confusion patterns in provided engines',
          'Custom allocator exploitation: metadata corruption primitives unique to the challenge',
          'Full exploit chains: infoleak → arbitrary write → ROP → ORW shellcode (seccomp)',
          'Fuzz-assisted discovery: AFL++/honggfuzz harness the parser, triage crashes'
        ]
      },
      OSINT: {
        Easy: [
          'Google the exact phrases/usernames from the challenge (quote them)',
          'Reverse image search (Google Lens / Yandex / TinEye)',
          'Check profile pages fully: bios, pinned posts, older posts, replies',
          'Wayback Machine for deleted pages/content',
          'EXIF on any provided photos (GPS!)'
        ],
        Medium: [
          'Username enumeration: whatsmyname.app / sherlock across platforms',
          'Geolocation: street furniture, signage language, sun position, terrain matching satellite view',
          'Domain intel: crt.sh certificate history, whois history, DNS records',
          'Social graph pivoting: friends/followers of known personas',
          'Flight/ship trackers when transport clues appear (ADS-B Exchange, MarineTraffic)'
        ],
        Hard: [
          'Cross-platform identity correlation: writing style, posting times (timezone fingerprinting)',
          'Archived social media: removed comments via pushshift-style archives, cached previews',
          'Image forensics for location: building shadows + solar calculators give time+hemisphere',
          'Corporate registries: OpenCorporates, SEC filings, national business registries',
          'Leak-breach pivots only within rules (no real-world unauthorized access)'
        ],
        Master: [
          'Multi-hop attribution chains: persona → email → breach handle → second persona',
          'Custom tooling: automate scraping + entity extraction across sites, dedupe manually',
          'Video geolocation frame-by-frame: reflections, passing vehicles plates partially visible',
          'Cryptocurrency tracing: cluster wallets heuristically, follow to exchange deposit addresses',
          'Combine disciplines: photo EXIF + audio ambient sound + weather archives pin down date/place'
        ]
      },
      Misc: {
        Easy: [
          'Read the description twice — misc challenges hide instructions in plain sight',
          'Try the three universal decoders: base64/hex/binary on everything',
          'Esoteric languages: Brainfuck, JSFuck, whitespace-lang, Piet — detect by charset',
          'QR codes half-visible: reconstruct quiet zone / mirror / rotate',
          'Sanity checks: does the file open? Is there a password hint in the filename?'
        ],
        Medium: [
          'Data format archaeology: weird JSON/XML/YAML — parse and walk ALL fields',
          'Spreadsheet challenges: check formulas, hidden sheets, defined names',
          'Audio MIDI/music theory puzzles: notes map to letters',
          'Captcha/logic automation: script requests with python-requests + parsing',
          'Git forensics: git log --all, reflog, dangling objects (git fsck)'
        ],
        Hard: [
          'Custom esoteric VMs implemented in the challenge — write an assembler/disassembler',
          'Constraint programming (MiniZinc/z3) for scheduling/packing puzzles',
          'Machine learning challenges: model inversion, membership inference on provided checkpoints',
          'Blockchain/smart contract puzzles: fork locally, exploit storage layout',
          'Quantum-circuit puzzles (Qiskit): simulate and simplify circuits'
        ],
        Master: [
          'Multi-stage meta-challenges: outputs of one puzzle feed another — keep a dependency board',
          'Adversarial ML: craft inputs flipping provided classifiers (FGSM-style)',
          'Program synthesis puzzles: enumerate DSL programs with pruning, verify against tests',
          'Large-scale scraping puzzles with rate limits — distributed politeness + caching strategy',
          'Novel research angles: skim recent papers when challenge names reference academia'
        ]
      }
    }
  };
})(typeof window !== 'undefined' ? window : globalThis);
