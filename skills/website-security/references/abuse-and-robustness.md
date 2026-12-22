# Abuse and robustness

Many of these were found on real sites that had already passed the usual checks.

## Money and orders

- **Prices that round to zero.** `0.001` passes a "greater than 0" check and is then rounded to 0; a 99.99% discount does the same. Round **first**, validate **after**, and enforce a minimum price. Do this in every place a price can enter: form, bulk edit, import, discount, manual sale.
- **Accidental giant discounts.** Require a second confirmation above a set percentage or below cost, and log it. If the user may not see cost prices, say "too low" without revealing the cost.
- **Double orders.** A double click sends two requests. Disable the button *and* send one idempotency key per checkout attempt; the server returns the existing order for a repeated key. The same key with different content is rejected (409).
- **Lost orders.** If saving fails (full storage, timeout, 500), the customer must not see a success page. Keep the basket, show the error and offer another way to order.
- **Stock held hostage.** Unpaid orders that reserve stock let anyone empty the shop. Limit pending orders per phone/email and per IP, and expire reservations.
- **Guessable order numbers.** Short random numbers collide (90,000 values: about 50% chance of a repeat after 350 orders) and can be enumerated. Use long random references from a cryptographic generator. Looking up an order needs a second detail.
- **Actions out of order.** Call "delivered" on a cancelled order, or "return received" three times. Define allowed status transitions in one place and check them inside each action, in the same transaction as the stock or money change.

## Input that breaks things

- **Malformed links.** `#%` or `/%E0%A4%A` makes `decodeURIComponent` throw. Catch it and show a normal page.
- **Prototype keys.** `constructor` and `__proto__` "exist" on every plain JavaScript object. Use `Object.hasOwn` or a `Map` for any lookup by an outside key.
- **Corrupt stored data.** Validate the structure of anything read from `localStorage`, a file or a cache. Fall back safely, offer export and reset, never erase silently.
- **Impossible dates.** `2026-02-31` matches a date pattern. Check that it is a real calendar date.
- **Line breaks in single-line fields.** CR/LF in a name or subject can inject email headers. Reject CR, LF and tab there.
- **Large or stalled bodies.** Rejecting a large body is not enough if the server keeps reading it: stop and close the connection. Set request and header timeouts and a connection limit.
- **Spreadsheet formulas.** Exported cells starting with `=`, `+`, `-` or `@`, including after spaces, tab or CR, run as formulas. Neutralise them, and make sure re-importing the file changes nothing. Limit import size.

## Requests between sites

- **CSRF:** session cookies are `HttpOnly; Secure; SameSite=Lax` or stricter. State-changing endpoints do not use GET, and check the `Origin` header or a token.
- **CORS:** never reflect any origin together with credentials.
- **Open redirect:** `?next=` accepts only internal paths. Test `//evil.example`, `/\evil.example` and `https:evil.example`.
- **SSRF:** if the server fetches a URL the user supplies, allow only http/https and block private, loopback, link-local and cloud metadata addresses. Check **after** DNS resolution and on each redirect.
- **Path traversal:** `../` and its encoded forms in file names and download parameters.
- **Framing:** the panel must not load in another site's iframe (`frame-ancestors`).

## Forms

Server-side validation, size limit, rate limit and a honeypot field. The honeypot must not silently lose a real message: browsers can autofill it, so mark the entry as suspect rather than discarding it. Limit how many emails or SMS one visitor can trigger.

## Code and build

- `npm audit --omit=dev` (or the equivalent) has no high or critical finding in what ships. Commit the lockfile.
- Production shows no stack trace, public source map, debug route or `X-Powered-By`.
- Logs hold no passwords, tokens, request bodies or personal data.
- Development servers listen on `127.0.0.1`, not on the whole network.
- Remove unused template pages, sample accounts and debug handles.
