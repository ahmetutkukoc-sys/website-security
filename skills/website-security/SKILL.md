---
name: website-security
description: Use when building, reviewing or launching any website, online store, admin panel or web API, when adding login, payment, checkout, coupons, file upload, forms, an admin area or an AI feature to one, when setting up the server or static hosting behind it, or when asked for a security check, security audit, penetration test (pentest), vulnerability assessment, OWASP review, hardening, a pre-launch review, or "is my site safe".
---

# Website security

A site that works is not the same as a site that survives someone hostile. This procedure checks a website against the attacks that small sites, stores and AI-built apps actually fail, and leaves a report with evidence for every item.

**Core rule: no evidence, no pass.** Evidence is either the code that enforces the protection (`file:line`) or a request that was sent and the response it got. "Probably safe", "the framework handles it" and "the UI doesn't allow it" are not evidence.

## Boundaries

- Test only sites the user owns or has permission to test, and only the agreed domains. If either is unclear, stop and ask. Leave third-party services (CDN, payment, identity providers) alone.
- Denial of service, mass brute force and deleting data need separate, explicit permission. Prove a hole with the smallest harmless step, then stop.
- Send attack requests to a local or staging copy. Against production, use only read-only checks (headers, exposed files, bundle scan) unless the user explicitly approves more.
- Never print a secret you find. Show its type, its location and a masked form. Do not copy or keep personal data you come across.
- A leaked secret must be **revoked and replaced**. Deleting it from the code is not a fix: it stays in git history, caches and old builds.

## Procedure

### 0. Choose the depth

- **Building a site, adding a feature, or a check before launch:** steps 1 to 8.
- **Penetration test, security audit or OWASP review:** read [references/pentest.md](references/pentest.md) first and settle its scope questions. Then do steps 1 to 8 together with its sections, and use its report format.

### 1. Map the attack surface

List before testing anything:

- every route, API endpoint, server action, form and webhook, and who is allowed to call each
- every value that reaches the browser: public environment variables (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`), built JavaScript, source maps
- how data is reached: ORM, raw SQL, or straight from the browser through row-level security (Supabase, Firebase)
- who can sign in, which roles exist, where uploads go, which third parties are called
- what sits in front: CDN, reverse proxy, static host

### 2. Run the scripts

They need Node 18+ and no packages. Paths are relative to this skill's folder.

```bash
node scripts/scan-secrets.mjs <project-or-build-folder>   # secrets in source, builds and git history
node scripts/check-site.mjs https://example.com           # headers, cookies, exposed files, bundle; GET only
```

Scan the **build output** (`.next/static`, `dist`, `build`) as well as the source. A clean result covers only what the scripts look for; it does not replace step 3.

### 3. Work through the 14 attacks

Read [references/attacks.md](references/attacks.md) for how to test and fix each one.

| # | Attack | Must be true |
|---|---|---|
| 1 | Open `/admin` directly | Page **and** its APIs check session and role on the server |
| 2 | Change the ID in a link | Every query is limited to the signed-in owner |
| 3 | Find an API key in the browser | Only publishable keys reach the client |
| 4 | Edit the price | Server recalculates every amount from its own data |
| 5 | Order a removed or sold-out product | Availability and stock checked inside a transaction |
| 6 | Fake a "payment succeeded" call | Paid only after a verified provider callback |
| 7 | Reuse one coupon 100 times | Usage limit is atomic in the database |
| 8 | Sign up as admin | Server accepts only allow-listed fields |
| 9 | Guess the password or code | Limits per account and per real IP |
| 10 | Tell the AI to ignore its instructions | Model output never grants permission |
| 11 | Put code in a name field | Output escaped everywhere, IDs included; CSP set |
| 12 | Upload something that isn't a photo | Type checked by content, re-encoded, never executable |
| 13 | Request `/.env` or `/.git/config` | 404, and no secret in git history |
| 14 | Type SQL into search | Every query parameterised |

### 4. Check abuse and robustness

Read [references/abuse-and-robustness.md](references/abuse-and-robustness.md). It covers what the classic list misses: prices that round to zero, double orders, orders lost behind a success page, stock held hostage, actions run out of order, malformed links and data, spreadsheet formulas, CSRF, redirects, SSRF.

### 5. Harden the server or host

Read [references/hosting.md](references/hosting.md) for headers, nginx, SSH, firewall, systemd and static hosts. Before changing SSH, a firewall or a live proxy config: back up the file, test the config, and keep a second session open.

### 6. Decide whether it can launch

If the site takes real orders, payments, accounts or personal data, also go through [references/launch-checklist.md](references/launch-checklist.md).

### 7. Fix, then prove it

For each hole: write a test that reproduces it and fails, fix it, watch the test pass, then retry the original attack. Fix the cause everywhere it occurs, not only at the endpoint you found.

### 8. Report

Write it in the user's language, in plain words. One row for **every** item, including those that do not apply.

| # | Attack | Status | Evidence |
|---|---|---|---|
| 4 | Edit the price | Fixed | `api/order.ts:41`; sent `total: 1`, server charged 1,900; test `order-price` |
| 7 | Reuse a coupon | Not applicable | No coupon feature in the routes or schema |
| 12 | Fake photo upload | **Not tested** | Upload service unavailable locally |

Statuses: **Safe**, **Fixed**, **Open**, **Not applicable** (say why), **Not tested** (say why). Then list separately:

1. what is still open, most dangerous first, with what an attacker could do
2. what only the user can do: DNS records, two-step login, key rotation, provider settings, legal texts
3. which "not applicable" items come alive if the site later gains accounts, payments or uploads

For each open or fixed hole give a severity (Critical, High, Medium, Low, Info) based on what an attacker gains on this site. Confirm scanner results by hand before listing them.

## Mistakes that look like safety

| It looks fine because | In fact |
|---|---|
| The admin button is hidden, or the URL is secret | Anyone can call the API behind it. Check on the server. |
| The form validates it | Attackers do not use the form. |
| There is a rate limit | If it trusts `X-Forwarded-For` from the client, every request can claim a new IP. |
| nginx sets the headers | One `add_header` in a `location` discards all inherited ones. Check the real response. |
| The dev server sends the headers | Static hosting does not run your server. Check the deployed URL. |
| `/.env` returns 200, or 404 | A single-page app may answer 200 with its home page. Compare the content, not only the status. |
| It is only a demo | Say so in the report, and list what must change before real data goes in. |
