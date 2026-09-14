/* End-to-end security tests for the local dashboard server.
   Spawns tools/serve.js on an ephemeral port against the real repo root and
   probes traversal, hidden files, method restriction, malformed input and
   security headers. Run: node tools/test-server.js
*/
'use strict';
const { spawn } = require('child_process');
const http = require('http');
const path = require('path');
const PORT = 18788 + Math.floor(Math.random() * 1000);
const ROOT = path.resolve(__dirname, '..');

let pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; }
  else { fail++; console.log('FAIL', name, extra !== undefined ? ' -> ' + extra : ''); }
}

function request(method, target, followRedirects) {
  return new Promise((resolve) => {
    const opts = { host: '127.0.0.1', port: PORT, method, path: target };
    const req = http.request(opts, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', (e) => resolve({ status: 0, headers: {}, body: '', error: e.message }));
    req.end();
  });
}

async function main() {
  const child = spawn(process.execPath, ['tools/serve.js'], {
    cwd: ROOT,
    env: Object.assign({}, process.env, { PORT: String(PORT) }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let started = false;
  const waitMs = 4000;
  const t0 = Date.now();
  while (Date.now() - t0 < waitMs) {
    if (child.exitCode !== null) break;
    const r = await request('GET', '/');
    if (r.status === 302 || r.status === 200) { started = true; break; }
    await new Promise((s) => setTimeout(s, 200));
  }
  if (!started) {
    console.log('Server did not start — aborting.');
    let err = '';
    try { err = child.stderr && child.stderr.read() ? child.stderr.read().toString() : ''; } catch (e) {}
    console.log('stderr:', err);
    process.exit(1);
  }
  await new Promise((s) => setTimeout(s, 200));

  // --- canonical URL / redirect behavior ---
  const root = await request('GET', '/');
  ok('root 302 redirect', root.status === 302, 'status=' + root.status);
  ok('root Location /dashboard/index.html', root.headers.location === '/dashboard/index.html', 'location=' + root.headers.location);

  const dashSlash = await request('GET', '/dashboard/');
  ok('dashboard/ 302 redirect', dashSlash.status === 302, 'status=' + dashSlash.status);
  ok('dashboard/ Location /dashboard/index.html', dashSlash.headers.location === '/dashboard/index.html', 'location=' + dashSlash.headers.location);

  const dashIndex = await request('GET', '/dashboard/index.html');
  ok('dashboard/index.html 200', dashIndex.status === 200, 'status=' + dashIndex.status);
  ok('dashboard/index.html is html', /^text\/html/.test(dashIndex.headers['content-type']));

  // --- dashboard asset paths ---
  const dashAppJs = await request('GET', '/dashboard/js/app.js');
  ok('dashboard/js/app.js 200', dashAppJs.status === 200, 'status=' + dashAppJs.status);

  const dashStoreJs = await request('GET', '/dashboard/js/store.js');
  ok('dashboard/js/store.js 200', dashStoreJs.status === 200, 'status=' + dashStoreJs.status);

  const dashStyleCss = await request('GET', '/dashboard/css/style.css');
  ok('dashboard/css/style.css 200', dashStyleCss.status === 200, 'status=' + dashStyleCss.status);

  const dashFavicon = await request('GET', '/dashboard/favicon.ico');
  ok('dashboard/favicon.ico 200', dashFavicon.status === 200, 'status=' + dashFavicon.status);

  const sharedCore = await request('GET', '/shared/ctf-core.js');
  ok('shared/ctf-core.js 200', sharedCore.status === 200, 'status=' + sharedCore.status);

  // --- security behavior that MUST remain ---
  const rootJs = await request('GET', '/js/app.js');
  ok('root /js/app.js blocked (403)', rootJs.status === 403, 'status=' + rootJs.status);

  // traversal attempts
  const trav1 = await request('GET', '/../README.md');
  ok('traversal ../ blocked', trav1.status === 403 || trav1.status === 404, 'status=' + trav1.status);
  const trav2 = await request('GET', '/%2e%2e%2fREADME.md');
  ok('encoded traversal blocked', trav2.status === 403 || trav2.status === 404);
  const trav3 = await request('GET', '/..%2fREADME.md');
  ok('partial encoded traversal blocked', trav3.status === 403 || trav3.status === 404);

  // hidden files
  const git = await request('GET', '/.git/config');
  ok('.git/config blocked', git.status === 403 || git.status === 404, 'status=' + git.status);
  const env = await request('GET', '/.env');
  ok('.env blocked', env.status === 403 || env.status === 404);
  const db = await request('GET', '/dashboard/js/.hidden.js');
  ok('dotfile in dir blocked', db.status === 403 || db.status === 404);

  // method restriction
  const post = await request('POST', '/dashboard/index.html');
  ok('POST -> 405', post.status === 405, 'status=' + post.status);

  // malformed input
  const malformed = await request('GET', '/%');
  ok('malformed % -> 400', malformed.status === 400, 'status=' + malformed.status);
  const backslash = await request('GET', '/..\\..\\README.md');
  ok('backslash traversal blocked', backslash.status === 403 || backslash.status === 404);
  const drive = await request('GET', '/C:/Windows/win.ini');
  ok('drive-letter blocked', drive.status === 403 || drive.status === 404);

  // security headers on a real 200 file
  ok('nosniff header', dashIndex.headers['x-content-type-options'] === 'nosniff');
  ok('x-frame-options DENY', dashIndex.headers['x-frame-options'] === 'DENY');
  ok('referrer-policy no-referrer', dashIndex.headers['referrer-policy'] === 'no-referrer');
  ok('cache-control no-store', dashIndex.headers['cache-control'] === 'no-store');
  ok('CSP present', /default-src/.test(dashIndex.headers['content-security-policy'] || ''));

  child.kill('SIGTERM');
  setTimeout(() => {
    console.log('\n' + pass + ' passed, ' + fail + ' failed (server security tests)');
    process.exit(fail ? 1 : 0);
  }, 300);
}

main().catch((e) => { console.error(e); process.exit(1); });