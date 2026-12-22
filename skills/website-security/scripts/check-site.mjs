#!/usr/bin/env node
// Read-only check of a site you own: headers, cookies, exposed files, secrets and source maps in its scripts.
// Sends only GET requests, one at a time. Usage: node check-site.mjs https://example.com
// Exit code: 0 no failures, 1 failures, 2 could not run
import { findSecrets } from './patterns.mjs';

const UA = 'website-security-check';
const MAX = 10e6;
let base;
try { base = new URL(/^https?:\/\//i.test(process.argv[2]) ? process.argv[2] : `https://${process.argv[2] || ''}`); } catch { console.error('Usage: node check-site.mjs https://example.com'); process.exit(2); }
const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);

const count = { PASS: 0, WARN: 0, FAIL: 0 };
const say = (level, msg) => { count[level] += 1; console.log(`${level}  ${msg}`); };

async function get(url, redirect = 'follow') {
  const r = await fetch(url, { redirect, headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(15000) });
  const parts = []; let size = 0;
  if (r.body) for await (const c of r.body) { parts.push(c); size += c.length; if (size > MAX) break; }
  const buf = Buffer.concat(parts);
  return { status: r.status, headers: r.headers, url: r.url, buf, text: buf.toString('utf8') };
}

let home;
try { home = await get(base); } catch (e) { console.error(`Could not reach ${base.href}: ${e.cause?.code || e.message}`); process.exit(2); }
console.log(`Checking ${home.url} (HTTP ${home.status})\n`);
if (home.status >= 400) say('WARN', `the page answers ${home.status}, so the results below may describe an error or block page`);
const origin = new URL(home.url).origin;
const h = (k) => home.headers.get(k) || '';

// --- HTTPS
if (new URL(home.url).protocol === 'https:') {
  say('PASS', 'served over HTTPS');
  const age = Number(/max-age=(\d+)/i.exec(h('strict-transport-security'))?.[1] || 0);
  if (age >= 15552000) say('PASS', 'Strict-Transport-Security'); else say('WARN', age ? 'Strict-Transport-Security is shorter than 180 days' : 'Strict-Transport-Security missing');
  try {
    const plain = await get(`http://${new URL(home.url).hostname}/`, 'manual');
    const to = plain.headers.get('location') || '';
    if (plain.status >= 300 && plain.status < 400 && to.startsWith('https://')) say('PASS', 'HTTP redirects to HTTPS'); else say('FAIL', `HTTP does not redirect to HTTPS (answered ${plain.status})`);
  } catch { say('PASS', 'plain HTTP does not answer'); }
} else if (isLocal) console.log('----  local address: HTTPS checks skipped');
else say('FAIL', 'not served over HTTPS');

// --- Headers
const csp = h('content-security-policy');
if (!csp) say('WARN', h('content-security-policy-report-only') ? 'Content-Security-Policy is report-only, nothing is blocked' : 'Content-Security-Policy header missing');
else {
  const dir = Object.fromEntries(csp.split(';').map((d) => d.trim().split(/\s+/)).filter((d) => d[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
  const s = dir['script-src'] || dir['default-src'];
  if (!s) say('WARN', 'Content-Security-Policy does not restrict scripts');
  else if (s.includes('*') || s.includes('https:') || (s.includes("'unsafe-inline'") && !s.some((x) => /^'(nonce-|sha\d+-|strict-dynamic)/.test(x)))) say('WARN', 'Content-Security-Policy allows inline scripts or scripts from anywhere');
  else say('PASS', 'Content-Security-Policy');
}
if (/frame-ancestors/i.test(csp) || /^(deny|sameorigin)$/i.test(h('x-frame-options'))) say('PASS', 'framing restricted'); else say('WARN', 'other sites can frame this page (no frame-ancestors or X-Frame-Options)');
if (/nosniff/i.test(h('x-content-type-options'))) say('PASS', 'X-Content-Type-Options'); else say('WARN', 'X-Content-Type-Options: nosniff missing');
for (const k of ['Referrer-Policy', 'Permissions-Policy']) if (h(k)) say('PASS', k); else say('WARN', `${k} missing`);
if (h('x-powered-by')) say('WARN', `X-Powered-By reveals "${h('x-powered-by')}"`);
if (/\/\d/.test(h('server'))) say('WARN', `Server header reveals a version: "${h('server')}"`);
if (h('access-control-allow-origin') === '*' && /true/i.test(h('access-control-allow-credentials'))) say('FAIL', 'CORS allows any origin together with credentials');

// --- Cookies (values are never printed)
for (const c of home.headers.getSetCookie?.() || []) {
  const name = c.split('=')[0], miss = ['HttpOnly', 'Secure', 'SameSite'].filter((a) => !new RegExp(`;\\s*${a}`, 'i').test(c));
  if (miss.length) say('WARN', `cookie "${name}" lacks ${miss.join(', ')} (required if it is a session cookie)`); else say('PASS', `cookie "${name}"`);
}

// --- Exposed files. Content decides, because single-page apps answer 200 for every address.
const html = (r) => /^\s*(<!doctype|<html|<\?xml|<head|<body)/i.test(r.text);
const FILES = [
  ...['/.env', '/.env.local', '/.env.production', '/.env.bak'].map((p) => [p, (r) => !html(r) && /^\s*(export\s+)?[A-Z][A-Z0-9_]*\s*=/m.test(r.text)]),
  ['/.git/config', (r) => /\[core\]/.test(r.text)],
  ['/.git/HEAD', (r) => /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(r.text)],
  ['/.DS_Store', (r) => r.buf.subarray(4, 8).toString() === 'Bud1'],
  ['/package.json', (r) => !html(r) && /"(dependencies|scripts|devDependencies)"\s*:/.test(r.text)],
  ['/docker-compose.yml', (r) => !html(r) && /^services:/m.test(r.text)],
  ['/wp-config.php.bak', (r) => /DB_PASSWORD/.test(r.text)],
  ['/phpinfo.php', (r) => /phpinfo\(\)|PHP Version/.test(r.text)],
  ...['/backup.zip', '/site.zip'].map((p) => [p, (r) => r.buf.subarray(0, 2).toString() === 'PK']),
  ...['/backup.sql', '/dump.sql', '/database.sql'].map((p) => [p, (r) => !html(r) && /\b(CREATE TABLE|INSERT INTO)\b/i.test(r.text)]),
];
let exposed = 0, unknown = 0;
for (const [path, bad] of FILES) {
  try { const r = await get(origin + path); if (r.status === 200 && bad(r)) { exposed += 1; say('FAIL', `${path} is publicly readable`); } else if ([429, 503].includes(r.status)) unknown += 1; } catch { unknown += 1; }
}
if (unknown) say('WARN', `${unknown} of ${FILES.length} exposed-file checks got no usable answer`);
if (!exposed && unknown < FILES.length) say('PASS', `no exposed files among the ${FILES.length - unknown} checked`);

// --- Scripts loaded by this page
const srcs = new Set();
for (const m of home.text.matchAll(/<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']?([^"'\s>]+)/gi)) {
  try { const u = new URL(m[1].replaceAll('&amp;', '&'), home.url); if (u.origin === origin && /\.m?js$/.test(u.pathname)) srcs.add(u.href); } catch { /* not a URL */ }
}
const list = [...srcs].slice(0, 60);
let secrets = 0, maps = 0, read = 0;
const hunt = (text, where) => { for (const f of findSecrets(text)) { secrets += 1; say('FAIL', `${f.name} in ${where}: ${f.masked}`); } };
hunt(home.text, 'the page HTML');
for (const u of list) {
  try {
    const r = await get(u); if (r.status !== 200) continue;
    read += 1; const where = new URL(u).pathname; hunt(r.text, where);
    const ref = [...r.text.matchAll(/\/\/[#@]\s*sourceMappingURL=(\S+)/g)].pop()?.[1];
    if (ref && !ref.startsWith('data:')) { const m = new URL(ref, u); if (m.origin === origin) { const map = await get(m.href); if (map.status === 200 && /"mappings"/.test(map.text)) { maps += 1; hunt(map.text, m.pathname); } } }
  } catch { /* counted by read below */ }
}
if (!secrets) say('PASS', `no known secret pattern in the page or its ${read} readable script(s)`);
if (read < srcs.size) say('WARN', `${srcs.size - read} script(s) could not be read or were over the limit of 60`);
if (maps) say('WARN', `${maps} source map(s) are public, so the original source code can be read`);

console.log(`\n${count.PASS} passed, ${count.WARN} warnings, ${count.FAIL} failures.`);
console.log('This looks at one page from the outside. It cannot see access control, pricing, payment or other logic: test those by hand.');
process.exitCode = count.FAIL ? 1 : 0;
