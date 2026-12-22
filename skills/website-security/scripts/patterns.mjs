// Secret patterns shared by both scripts. Matches are always masked before printing.
const jwtRole = (t) => { try { return JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString()).role; } catch { return null; } };

export const PATTERNS = [
  { name: 'Private key', re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{20,}/g },
  { name: 'Stripe secret key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}/g },
  { name: 'Stripe webhook secret', re: /\bwhsec_[A-Za-z0-9+/=]{24,}/g },
  { name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'OpenAI API key', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g },
  { name: 'AWS access key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g },
  { name: 'Slack token', re: /\bxox[abprs]-[A-Za-z0-9-]{20,}/g },
  { name: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}/g },
  { name: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_-]{16,}/g },
  { name: 'Supabase service_role key', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, only: (t) => jwtRole(t) === 'service_role' },
  { name: 'Database URL with password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s:@/'"`<>${}]*:[^\s@/'"`<>${}]{4,}@[^\s'"`<>]+/g,
    only: (t) => !/@(?:localhost|127\.0\.0\.1)\b/.test(t) && !/:(?:password|pass|secret|changeme|example|x+|\*+)@/i.test(t) },
];

export const mask = (s) => { const t = s.replace(/\s+/g, ' '); return `${t.slice(0, Math.min(8, t.length >> 2))}… (${t.length} characters)`; };

/** Returns [{ name, masked, line }] and never the secret itself. */
export function findSecrets(text) {
  const out = [];
  for (const { name, re, only } of PATTERNS) {
    for (const m of text.matchAll(re)) {
      if (only && !only(m[0])) continue;
      out.push({ name, masked: mask(m[0]), line: text.slice(0, m.index).split('\n').length });
    }
  }
  return out;
}
