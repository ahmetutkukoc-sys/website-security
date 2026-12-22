#!/usr/bin/env node
// Looks for secrets in a source or build folder, and for .env files that git has ever tracked.
// Usage: node scan-secrets.mjs <folder>     Exit code: 0 clean, 1 findings, 2 could not run
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { findSecrets } from './patterns.mjs';

const SKIP = new Set(['node_modules', '.git', '.venv', 'venv', '__pycache__']);
const MAX = 20e6;
const isEnv = (n) => /^\.env(\.|$)/.test(n) && !/\.(example|sample|template|dist)$/.test(n);

const root = resolve(process.argv[2] || '.');
try { if (!statSync(root).isDirectory()) throw new Error(); } catch { console.error(`Not a folder: ${root}`); process.exit(2); }

let files = 0, findings = 0, envs = 0;
const skipped = [];
const report = (msg) => { findings += 1; console.log(`FAIL  ${msg}`); };

(function walk(dir) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { skipped.push(relative(root, dir)); return; }
  for (const e of entries) {
    const p = join(dir, e.name), rel = relative(root, p);
    if (e.isDirectory()) { if (!SKIP.has(e.name)) walk(p); continue; }
    if (!e.isFile()) continue;
    if (isEnv(e.name)) { envs += 1; continue; } // secrets belong here; whether git tracks it is checked below
    try {
      if (statSync(p).size > MAX) { skipped.push(rel); continue; }
      const buf = readFileSync(p);
      if (buf.subarray(0, 8000).includes(0)) continue; // binary
      files += 1;
      for (const f of findSecrets(buf.toString('utf8'))) report(`${rel}:${f.line}  ${f.name}  ${f.masked}`);
    } catch { skipped.push(rel); }
  }
})(root);

let git = 'not a git repository, history not checked';
try {
  const out = execFileSync('git', ['-C', root, 'log', '--all', '--diff-filter=A', '--name-only', '--format=', '-z', '--', '.'], { encoding: 'utf8', maxBuffer: 1e9, stdio: ['ignore', 'pipe', 'ignore'] });
  const seen = new Set(out.split('\0').map((s) => s.trim()).filter((s) => s && isEnv(s.split('/').pop())));
  for (const f of seen) report(`${f}  committed to git at some point: replace every secret in it`);
  git = 'history checked for committed .env files only, not for secrets inside other old files';
} catch { /* no repository or no commits */ }

console.log(`\n${files} text files scanned, ${findings} finding(s). Git: ${git}.`);
if (envs) console.log(`${envs} .env file(s) present locally; contents not scanned. They must never be in the published folder.`);
if (skipped.length) console.log(`Not scanned (unreadable or over ${MAX / 1e6} MB): ${skipped.join(', ')}`);
process.exit(findings ? 1 : 0);
