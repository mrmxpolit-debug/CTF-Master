/* Unit & security tests for Solved Challenges Markdown & PDF Report Exporter.
   Run: node tools/test-report.js
*/
'use strict';
const path = require('path');

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) pass++;
  else { fail++; console.log('FAIL', name, extra !== undefined ? ' -> ' + extra : ''); }
}

global.window = global;
require(path.resolve(__dirname, '../dashboard/js/report-export.js'));

const Report = global.window.CTFReport;
ok('CTFReport global defined', !!Report && typeof Report.buildMarkdown === 'function' && typeof Report.buildPdfBytes === 'function');

const sampleChallenges = [
  {
    id: 'c1',
    title: 'Cookie Monster | Auth',
    event: 'PicoCTF 2026',
    category: 'Web',
    difficulty: 'Easy',
    status: 'solved',
    url: 'https://example.com/cookie',
    flag: 'picoCTF{c00k13_jar}',
    notes: 'Decoded base64 cookie.\n```js\nconsole.log(1)\n```',
    updated: '2026-12-09T10:00:00Z'
  },
  {
    id: 'c2',
    title: 'Evil Link',
    event: 'PicoCTF 2026',
    category: 'Crypto',
    difficulty: 'Medium',
    status: 'solved',
    url: 'javascript:alert(1)',
    flag: 'picoCTF{rsa_small_e}',
    notes: 'Cube root attack on e=3.',
    updated: '2026-12-09T11:00:00Z'
  },
  {
    id: 'c3',
    title: 'Unsolved Pwn',
    event: 'DEFCON',
    category: 'Pwn',
    difficulty: 'Hard',
    status: 'progress',
    url: 'https://example.com/pwn',
    flag: '',
    notes: 'Still working on ROP chain.'
  }
];

// ---- Filtering ----
const solvedOnly = Report.filterChallenges(sampleChallenges, { scope: 'solved' });
ok('solved filter returns 2 items', solvedOnly.length === 2);
ok('solved filter excludes progress item', !solvedOnly.some((c) => c.id === 'c3'));

const allItems = Report.filterChallenges(sampleChallenges, { scope: 'all' });
ok('all filter returns 3 items', allItems.length === 3);

const eventFiltered = Report.filterChallenges(sampleChallenges, { scope: 'all', eventFilter: 'defcon' });
ok('eventFilter narrows to DEFCON', eventFiltered.length === 1 && eventFiltered[0].id === 'c3');

// ---- Markdown export ----
const md = Report.buildMarkdown(sampleChallenges, { scope: 'solved', includeFlags: true, generatedAt: '2026-12-09 18:00:00 UTC' });
ok('markdown includes report heading', md.indexOf('# CTF Master — Solved Challenges Report') === 0);
ok('markdown includes solved count', md.indexOf('Challenges included:** 2 (Solved: 2)') >= 0);
ok('markdown escapes pipe in table cell', md.indexOf('Cookie Monster \\| Auth') >= 0);
ok('markdown includes solved flags', md.indexOf('picoCTF{c00k13_jar}') >= 0 && md.indexOf('picoCTF{rsa_small_e}') >= 0);
ok('markdown excludes unsolved challenge', md.indexOf('Unsolved Pwn') === -1);
ok('markdown strips unsafe javascript: URL', md.indexOf('javascript:alert') === -1);
ok('markdown keeps safe https URL', md.indexOf('<https://example.com/cookie>') >= 0);
ok('markdown escapes inner triple backticks', md.indexOf('` ` `js') >= 0);

const mdRedacted = Report.buildMarkdown(sampleChallenges, { scope: 'solved', includeFlags: false });
ok('redacted markdown hides flags', mdRedacted.indexOf('picoCTF{c00k13_jar}') === -1 && mdRedacted.indexOf('[REDACTED]') >= 0);

const mdEmpty = Report.buildMarkdown([], { scope: 'solved' });
ok('empty markdown handles zero challenges gracefully', mdEmpty.indexOf('No matching challenges found') >= 0);

// ---- PDF binary export ----
const pdfBytes = Report.buildPdfBytes(sampleChallenges, { scope: 'solved', includeFlags: true, generatedAt: '2026-12-09 18:00:00 UTC' });
ok('buildPdfBytes returns Uint8Array', pdfBytes instanceof Uint8Array && pdfBytes.length > 500);
const pdfText = Buffer.from(pdfBytes).toString('latin1');
ok('PDF starts with %PDF-1.4', pdfText.indexOf('%PDF-1.4\n') === 0);
ok('PDF contains xref and trailer', pdfText.indexOf('\nxref\n') > 0 && pdfText.indexOf('\ntrailer\n') > 0);
ok('PDF ends with %%EOF', pdfText.trim().endsWith('%%EOF'));
ok('PDF embeds solved challenge title and flag', pdfText.indexOf('Cookie Monster | Auth') >= 0 && pdfText.indexOf('picoCTF{c00k13_jar}') >= 0);
ok('PDF excludes unsolved challenge', pdfText.indexOf('Unsolved Pwn') === -1);
ok('PDF strips javascript: URL', pdfText.indexOf('javascript:alert') === -1);

const pdfRedacted = Buffer.from(Report.buildPdfBytes(sampleChallenges, { scope: 'solved', includeFlags: false })).toString('latin1');
ok('PDF redacts flags when includeFlags=false', pdfRedacted.indexOf('picoCTF{c00k13_jar}') === -1 && pdfRedacted.indexOf('[REDACTED]') >= 0);

// Multi-page PDF test
const manyChallenges = [];
for (let i = 0; i < 30; i++) {
  manyChallenges.push({
    id: 'm' + i,
    title: 'Multi Page Challenge ' + (i + 1),
    event: 'BigCTF',
    category: 'Misc',
    difficulty: 'Medium',
    status: 'solved',
    flag: 'flag{item_' + i + '}',
    notes: 'Line 1 of detailed exploitation writeup (with parentheses) and \\backslash.\nLine 2 payload notes.'
  });
}
const multiPdf = Buffer.from(Report.buildPdfBytes(manyChallenges, { scope: 'solved' })).toString('latin1');
ok('multi-page PDF renders Page 2', multiPdf.indexOf('Page 2 of') >= 0);
ok('multi-page PDF escapes parentheses', multiPdf.indexOf('\\(with parentheses\\)') >= 0);

// Empty download guard
const emptyMdRes = Report.downloadMarkdown([], { scope: 'solved' });
const emptyPdfRes = Report.downloadPdf([], { scope: 'solved' });
ok('downloadMarkdown rejects empty solved set cleanly', emptyMdRes.ok === false && emptyMdRes.count === 0);
ok('downloadPdf rejects empty solved set cleanly', emptyPdfRes.ok === false && emptyPdfRes.count === 0);

// Download cleanup & error handling
async function runDownloadTests() {
  const anchors = [];
  const appended = [];
  const removed = [];
  const createdUrls = [];
  const revokedUrls = [];
  const origDoc = global.document;
  const origURL = global.URL;

  global.document = {
    body: {
      appendChild: (a) => { appended.push(a); a.parentNode = global.document.body; },
      removeChild: (a) => { removed.push(a); a.parentNode = null; }
    },
    createElement: (tag) => {
      const el = { tagName: tag, style: {}, href: '', download: '', clicked: 0, parentNode: null, click() { this.clicked++; } };
      anchors.push(el);
      return el;
    }
  };
  global.URL = {
    createObjectURL: () => {
      const u = 'blob:http://localhost/rep-' + (createdUrls.length + 1);
      createdUrls.push(u);
      return u;
    },
    revokeObjectURL: (u) => { revokedUrls.push(u); }
  };

  const mdDl = Report.downloadMarkdown(sampleChallenges, { scope: 'solved' });
  const pdfDl = Report.downloadPdf(sampleChallenges, { scope: 'solved' });
  ok('downloadMarkdown triggers click and succeeds', mdDl.ok === true && anchors[0].clicked === 1 && appended.length >= 1);
  ok('downloadPdf triggers click and succeeds', pdfDl.ok === true && anchors[1].clicked === 1);
  ok('report downloads do NOT revoke URLs synchronously', revokedUrls.length === 0);

  await new Promise((r) => setTimeout(r, 1600));
  ok('report downloads revoke both URLs and remove anchors after delay', revokedUrls.length === 2 && removed.length === 2);

  // Error handling when createObjectURL throws
  global.URL = {
    createObjectURL: () => { throw new Error('Object URL failed'); },
    revokeObjectURL: () => {}
  };
  const failMd = Report.downloadMarkdown(sampleChallenges, { scope: 'solved' });
  ok('downloadMarkdown returns ok=false when createObjectURL fails', failMd.ok === false && failMd.message.indexOf('Object URL failed') >= 0);

  global.document = origDoc;
  global.URL = origURL;
  console.log('\n' + pass + ' passed, ' + fail + ' failed (report export tests)');
  process.exit(fail ? 1 : 0);
}

runDownloadTests().catch((e) => { console.error(e); process.exit(1); });
