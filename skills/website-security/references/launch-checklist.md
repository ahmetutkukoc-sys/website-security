# Before real customers

Use this when a demo or prototype becomes a real store or starts holding personal data. Anything decided in the browser, whether price, role or stock, must first move to the server.

## Must be in place

1. Prices, discounts, stock and totals are calculated on the server; stock is reserved in a transaction.
2. Every staff member has their own account. Two-step login for admins and finance. Closing access ends sessions immediately.
3. Permissions are checked on the server for every request. Cost prices and customer details are not sent to roles that may not see them.
4. Payment on the provider's page; orders marked paid only by a verified callback.
5. An audit log that users cannot edit, covering price changes, discounts, refunds, stock and role changes. Personal data in it is masked.
6. Automatic, encrypted, off-site backups, **with a restore that has been tried**.
7. The panel is separate from the public site and has an extra access layer.
8. Bot protection on forms, and alerts for unusual orders, discounts, refunds and failed logins.
9. Uptime and error monitoring that reaches a person.
10. An independent penetration test for stores with real volume. This procedure does not replace one.

## Personal data (GDPR, KVKK and similar)

- Collect only what is needed. Know where it is stored and which providers and countries it goes to.
- A stated retention period needs something that enforces it, such as a nightly deletion job.
- The privacy notice matches what the site really does. Non-essential cookies wait for consent, and refusing is as easy as accepting.
- There is a way to export and delete a person's data on request.
- Legal texts are drafts until a lawyer confirms them. Say so in the report.

## Email domain

- SPF, DKIM and DMARC records exist. Start with `p=none`, read the reports for a few weeks, then move to `quarantine` and `reject`. `p=none` only reports forgeries; it does not stop them.

## Only the owner can do these

- Two-step login on the domain registrar, DNS, hosting, email, Git and payment accounts. Losing the registrar account means losing the site.
- Change every password that was shared in chat, and every default or test account.
- Accept data-processing agreements with providers.
- Turn on automatic renewal for the domain and check certificate renewal.
- Agree who to call and which keys to revoke first if something goes wrong.

## Repeat

Run the procedure again when login, payment, uploads, an admin feature or an AI feature is added, after moving hosts, and a few times a year for dependencies and headers.
