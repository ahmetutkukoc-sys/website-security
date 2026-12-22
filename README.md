# website-security

[Türkçe](README.tr.md)

A skill that makes your AI coding agent check a website the way an attacker would, fix what it finds, and show evidence for every item. For websites, online stores, admin panels and web APIs, with any framework.

It grew out of building and hardening real sites, and its one rule is: **no evidence, no pass.**

## What it checks

- **14 common attacks:** opening the admin page directly, changing IDs, exposed API keys, edited prices, sold-out orders, fake payments, coupon reuse, signing up as admin, code guessing, prompt injection, XSS, fake uploads, exposed `.env`, SQL injection
- **Abuse that usual lists miss:** prices that round to zero, double orders, orders lost behind a success page, reserved-stock blocking, spreadsheet formulas, rate limits bypassed with a forged IP
- **Server and hosting:** security headers, nginx, SSH, firewall, Docker, systemd, static hosts
- **Full penetration test (authorised):** scope, reconnaissance, technology and CVEs, TLS, sessions and JWT, access control, injection classes, APIs and GraphQL, SSRF, supply chain, with severity levels and a finding format
- **Launch:** backups, audit log, personal data, email domain, and what only the site owner can do

## Install

**Claude Code**, as a plugin:

```
/plugin marketplace add ahmetutkukoc-sys/website-security
/plugin install website-security@website-security
```

**Claude Code**, by hand: copy `skills/website-security` into `~/.claude/skills/`.

**Other agents** that support the [Agent Skills](https://agentskills.io) format: copy the same folder into that agent's skills folder.

## Use

Ask in any language:

> Run a security check on this project before we launch.

> Do an authorised penetration test of our staging site and write the report.

> We are adding coupons and card payment. What has to be secure?

The skill also starts by itself when you add things like login, payment or uploads.

## The scripts on their own

They need Node.js 18.15 or newer and nothing else. Nothing is sent anywhere except the GET requests to the site you name.

```bash
cd skills/website-security
node scripts/scan-secrets.mjs ../my-site/dist     # secrets in code and builds, .env files in git history
node scripts/check-site.mjs https://example.com   # headers, cookies, exposed files, keys in scripts
```

Exit codes: `0` clean, `1` problems found, `2` could not run. Secrets are always masked in the output.

## Limits

- Check only sites you own or have permission to test.
- A clean result does not prove a site is secure. Stores with real volume should also have an independent penetration test.
- The privacy items are engineering reminders, not legal advice.

## Contributing

Issues and pull requests are welcome, especially attacks that got past this list. Describe the pattern without naming the affected site. Run `npm test` after changing a script.

## License

[MIT](LICENSE)
