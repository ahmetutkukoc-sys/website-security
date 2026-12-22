import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFile, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const S = fileURLToPath(new URL('../skills/website-security/scripts/', import.meta.url));
const run = (script, arg) => new Promise((ok) => execFile(process.execPath, [join(S, script), arg], (e, stdout, stderr) => ok({ code: e ? e.code : 0, out: stdout + stderr })));

// Fake secrets are assembled at run time so that no scanner mistakes this file for a leak
const stripe = ['sk', 'live', 'A1b2C3d4E5f6G7h8I9j0'].join('_');
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => [b64({ alg: 'HS256', typ: 'JWT' }), b64({ iss: 'supabase', role }), 'c2lnbmF0dXJlLWhlcmU'].join('.');
const db = (pass, host) => `postgres${'://'}app:${pass}@${host}/shop`;

function folder(files, fn) {
  const d = mkdtempSync(join(tmpdir(), 'ws-'));
  for (const [n, c] of Object.entries(files)) { mkdirSync(join(d, n, '..'), { recursive: true }); writeFileSync(join(d, n), c); }
  return Promise.resolve(fn(d)).finally(() => rmSync(d, { recursive: true, force: true }));
}
async function site(handler, fn) {
  const s = createServer(handler); await new Promise((r) => s.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${s.address().port}`); } finally { s.closeAllConnections(); s.close(); }
}

test('scan-secrets finds secrets, with line, without printing them', () => folder({ 'dist/app.js': `a\nconst k="${stripe}"`, 'b.js': `"${jwt('service_role')}"`, 'c.js': db('hunter2x', 'db.example.com') }, async (d) => {
  const r = await run('scan-secrets.mjs', d);
  assert.equal(r.code, 1); assert.match(r.out, /app\.js:2 {2}Stripe secret key/); assert.match(r.out, /service_role/); assert.match(r.out, /Database URL/);
  assert.ok(!r.out.includes(stripe) && !r.out.includes('hunter2x'));
}));

test('scan-secrets ignores public keys, placeholders and node_modules', () => folder({ 'a.js': `"${jwt('anon')}" pk_live_A1b2C3d4E5f6G7h8I9j0`, 'README.md': `${db('password', 'db.example.com')} ${db('devpass1', 'localhost')}`, 'node_modules/x.js': stripe }, async (d) => {
  const r = await run('scan-secrets.mjs', d); assert.equal(r.code, 0, r.out);
}));

test('scan-secrets reports a .env that was committed and later deleted', () => folder({ '.env': 'A=1', '.env.example': 'A=' }, async (d) => {
  const git = (...a) => execFileSync('git', ['-C', d, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...a], { stdio: 'pipe' });
  git('init'); git('add', '-A'); git('commit', '-m', 'a'); git('rm', '.env'); git('commit', '-m', 'b');
  const r = await run('scan-secrets.mjs', d);
  assert.equal(r.code, 1); assert.match(r.out, /\.env {2}committed/); assert.ok(!r.out.includes('.env.example'));
}));

test('scan-secrets exits 2 for a missing folder', async () => assert.equal((await run('scan-secrets.mjs', join(tmpdir(), 'no-such-folder-x'))).code, 2));

test('check-site reports an unsafe site', () => site((q, s) => {
  if (q.url === '/.env') return s.end('DB_PASSWORD=x');
  if (q.url === '/app.js') return s.end(`k="${stripe}"\n//# sourceMappingURL=app.js.map`);
  if (q.url === '/app.js.map') return s.end('{"mappings":""}');
  if (q.url !== '/') { s.statusCode = 404; return s.end(); }
  s.setHeader('Set-Cookie', 'sid=topsecretvalue; Path=/'); s.setHeader('X-Powered-By', 'Express'); s.end('<!doctype html><script src="/app.js"></script>');
}, async (u) => {
  const r = await run('check-site.mjs', u);
  assert.equal(r.code, 1); for (const x of [/FAIL {2}\/\.env is/, /FAIL {2}Stripe secret key in \/app\.js/, /source map/, /cookie "sid" lacks HttpOnly, Secure, SameSite/, /X-Powered-By/, /Content-Security-Policy header missing/, /can frame/]) assert.match(r.out, x);
  assert.ok(!r.out.includes(stripe) && !r.out.includes('topsecretvalue'));
}));

test('check-site passes a hardened single-page app that answers 200 everywhere', () => site((q, s) => {
  for (const [k, v] of Object.entries({ 'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Permissions-Policy': 'camera=()' })) s.setHeader(k, v);
  s.setHeader('Set-Cookie', 'sid=1; HttpOnly; Secure; SameSite=Lax'); s.end('<!doctype html><title>App</title>\nNAME=not an env file');
}, async (u) => { const r = await run('check-site.mjs', u); assert.equal(r.code, 0, r.out); assert.match(r.out, /0 warnings, 0 failures/); }));

test('check-site flags a CSP that allows inline scripts', () => site((q, s) => { s.setHeader('Content-Security-Policy', "script-src 'self' 'unsafe-inline'"); s.end('<html>'); },
  async (u) => assert.match((await run('check-site.mjs', u)).out, /allows inline scripts/)));

test('check-site sends only GET requests', () => { const m = new Set(); return site((q, s) => { m.add(q.method); s.end('<html>'); }, async (u) => { await run('check-site.mjs', u); assert.deepEqual([...m], ['GET']); }); });

test('check-site exits 2 when the site is unreachable or the address is missing', async () => {
  assert.equal((await run('check-site.mjs', 'http://127.0.0.1:1')).code, 2); assert.equal((await run('check-site.mjs', '')).code, 2);
});
