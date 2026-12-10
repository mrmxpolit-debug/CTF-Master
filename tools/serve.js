/* ============================================================================
   CTF Master — Local static file server for the dashboard.
   Zero external dependencies.

   Security hardenings (relative to the original):
   - Binds to 127.0.0.1 by default. LAN exposure only via HOST=<ip> env.
   - Real-path containment: every request is canonicalized and must resolve
     strictly inside the repo ROOT. Traversal (..), encoded traversal
     (%2e%2e, %2f, backslashes), null bytes and absolute paths are rejected.
   - Only GET/HEAD are served; other methods get 405.
   - Only expected static extensions are served; dotfiles, .git, .env,
     logs, backups and temp files are never exposed.
   - Security headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
     a CSP compatible with the app, and a default-src fallback).
   - Safe error bodies (no stack traces, no internal paths).
   - Clear port-conflict message; clean shutdown on SIGINT/SIGTERM.
   ============================================================================ */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const DEFAULT_PORT = 8788;
const HOST_DEFAULT = '127.0.0.1';

const PORT = parsePort(process.env.PORT || DEFAULT_PORT);
// LAN binding is deliberately opt-in via an explicit HOST variable.
const HOST = process.env.HOST && String(process.env.HOST).trim() ? String(process.env.HOST).trim() : HOST_DEFAULT;
const ALLOW_IFRAME = process.env.ALLOW_IFRAME === '1' || process.env.ALLOW_IFRAME === 'true';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm'
};

// Extensions we are willing to serve. Everything else (including dotfiles,
// .git internals, .env, logs, backups) is refused.
const ALLOWED_EXT = new Set(Object.keys(MIME));

function parsePort(v) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    console.error('Invalid PORT "' + v + '" — must be an integer 1-65535.');
    process.exit(2);
  }
  return n;
}

function fail(res, status, msg, extraHeaders) {
  const headers = Object.assign(
    { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': Buffer.byteLength(msg), 'Connection': 'close' },
    extraHeaders || {}
  );
  res.writeHead(status, headers);
  res.end(msg);
}

// URL path → file path, rejecting everything unsafe. Returns null on invalid.
function resolveSafePath(urlPath) {
  if (typeof urlPath !== 'string') return null;
  // Reject fully-qualified / scheme / NUL / encoded separators / backslashes.
  if (/^[a-zA-Z]:/.test(urlPath)) return null;           // drive letter
  if (urlPath.indexOf('\0') !== -1) return null;         // null byte
  if (urlPath.indexOf('\\') !== -1) return null;         // backslash (Windows traversal)
  // Enforce canonical '/'-separated relative path.
  const segments = urlPath.split('/');
  for (const seg of segments) {
    if (seg === '' || seg === '.') continue;             // empty/docroot
    if (seg === '..') return null;                       // parent traversal
    // Reject percent-encoding of separators/dots that could hide .. after decode.
    if (/%2e/i.test(seg) || /%2f/i.test(seg) || /%5c/i.test(seg)) return null;
  }
  // Build the path relative to ROOT without ever introducing a drive/root
  // separator (path.join('/', ...) would reset to the drive root on Windows).
  const cleanSegs = segments.filter(Boolean);
  const rel = cleanSegs.join(path.sep);
  if (rel.length === 0) return ROOT;
  const candidate = path.resolve(ROOT, rel);
  const relFromRoot = path.relative(ROOT, candidate);
  // Must be inside ROOT (relFromRoot must not start with '..' or be absolute).
  if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) return null;
  return candidate;
}

function decodeUrlPath(rawUrl) {
  const q = rawUrl.indexOf('?');
  const pathPart = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  let decoded;
  try {
    decoded = decodeURIComponent(pathPart);
  } catch (e) {
    return null; // malformed percent-encoding
  }
  if (decoded.indexOf('\0') !== -1) return null;
  return decoded;
}

function isAllowedFile(filePath) {
  if (filePath === ROOT) return false;
  const ext = path.extname(filePath).toLowerCase();
  if (!ALLOWED_EXT.has(ext)) return false;
  const base = path.basename(filePath);
  if (base === '.env' || base.indexOf('.env.') === 0) return false;
  if (base.startsWith('.')) return false;               // dotfiles
  if (/\.log$/i.test(base) || /\.(tmp|bak|backup|swp)$/i.test(base)) return false;
  const rel = path.relative(ROOT, filePath).split(path.sep);
  // Never serve anything under hidden dirs like .git, exports, targets, backups.
  for (const part of rel) {
    if (part.startsWith('.')) return false;
  }
  // Only serve from the known app subfolders + specific root files.
  const top = rel[0];
  if (top === 'dashboard' || top === 'extension' || top === 'shared' || top === 'tools') return true;
  return rel.length === 1; // root-level files only (README.md, etc.)
}

const securityHeaders = Object.assign(
  {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-XSS-Protection': '0'
  },
  ALLOW_IFRAME ? {} : { 'X-Frame-Options': 'DENY' }
);

function redirect(res, location) {
  res.writeHead(302, Object.assign({ 'Location': location, 'Content-Length': '0', 'Connection': 'close' }, securityHeaders));
  res.end();
}

function serve(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    fail(res, 405, 'Method Not Allowed — only GET and HEAD are supported.\n', { 'Allow': 'GET, HEAD' });
    return;
  }

  let urlPath = decodeUrlPath(req.url);
  if (urlPath === null) { fail(res, 400, 'Bad Request — malformed URL.\n'); return; }

  if (urlPath === '/') {
    redirect(res, '/dashboard/index.html');
    return;
  }
  if (urlPath === '/dashboard/') {
    redirect(res, '/dashboard/index.html');
    return;
  }

  const filePath = resolveSafePath(urlPath);
  if (filePath === null || !isAllowedFile(filePath)) {
    fail(res, 403, 'Forbidden.\n');
    return;
  }

  fs.stat(filePath, (statErr, st) => {
    if (statErr || !st.isFile()) { fail(res, 404, 'Not found.\n'); return; }
    // Serve HEAD without body.
    if (req.method === 'HEAD') {
      res.writeHead(200, Object.assign({ 'Content-Type': MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream' }, securityHeaders));
      res.end();
      return;
    }
    const headers = Object.assign(
      {
        'Content-Type': MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
        'Content-Length': st.size,
        'Cache-Control': 'no-store',
        'Content-Security-Policy':
          "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
          "img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'" +
          (ALLOW_IFRAME ? '' : "; frame-ancestors 'none'")
      },
      securityHeaders
    );
    res.writeHead(200, headers);
    const stream = fs.createReadStream(filePath);
    stream.on('error', (err) => { if (!res.headersSent) fail(res, 500, 'Internal error.\n'); try { res.end(); } catch (e) {} });
    stream.pipe(res);
  });
}

function start() {
  const server = http.createServer(serve);
  server.on('error', (err) => {
    if (err && err.code === 'EADDRINUSE') {
      const view = HOST === HOST_DEFAULT ? 'localhost' : HOST;
      console.error('');
      console.error('  Port ' + PORT + ' is already in use on ' + view + '.');
      console.error('  Another CTF Master dashboard may already be running, or another app');
      console.error('  is using the port. Fix one of:');
      console.error('    - Close the other dashboard/server, then rerun this.');
      console.error('    - Pick a different port:  set PORT=8899  then run start-dashboard.bat');
      console.error('      (or:  PORT=8899 node tools\\serve.js)');
      console.error('');
      process.exit(1);
    }
    console.error('Server error:', err && err.message ? err.message : err);
    process.exit(1);
  });

  server.listen(PORT, HOST, () => {
    const hostLabel = HOST === HOST_DEFAULT ? 'localhost' : HOST;
    console.log('');
    console.log('  CTF Master dashboard running:');
    console.log('  -> http://' + hostLabel + ':' + PORT + '/');
    if (HOST !== HOST_DEFAULT) {
      console.log('  NOTE: bound to ' + HOST + ' (reachable on your LAN). Intended for labs only.');
    } else {
      console.log('  Bound to 127.0.0.1 only — not exposed to the network.');
    }
    console.log('');
    console.log('  Press Ctrl+C to stop.');
  });

  const shutdown = (sig) => {
    console.log('\n  ' + sig + ' received — shutting down...');
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1500).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

// Start only when executed directly (not when required by tests).
if (require.main === module) {
  start();
}

module.exports = {
  ROOT: ROOT,
  DEFAULT_PORT: DEFAULT_PORT,
  HOST_DEFAULT: HOST_DEFAULT,
  resolveSafePath: resolveSafePath,
  decodeUrlPath: decodeUrlPath,
  isAllowedFile: isAllowedFile,
  start: start
};
