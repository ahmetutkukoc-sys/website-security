# The 14 attacks: test and fix

Test on a local or staging copy. For each item, record the request and response or the `file:line` that enforces the rule.

## 1. Opening the admin area directly
- **Test:** without a session, then as a normal user, request `/admin`, `/panel`, `/dashboard`, `/wp-admin` **and every API or server action behind them**.
- **Fix:** check session and role on the server inside each handler, default deny. Middleware alone is not enough: it can miss a path or be bypassed. APIs answer 401 or 403. A secret URL is not access control.

## 2. Changing the ID (IDOR)
- **Test:** as user A, request, edit and delete user B's order, invoice, file and profile. Try list, export and search endpoints too.
- **Fix:** put the owner in the query (`where id = ? and owner_id = <session user>`) or enforce row-level security. Return 404 for other people's records. In multi-tenant apps every query carries the tenant ID. Random IDs help, but do not replace the check.
- **Also:** do not send fields the role may not see (cost price, phone, national ID). Mask on the server, not in the interface.
- **Supabase/Firebase:** the browser talks to the database directly, so the policies *are* the security. Confirm RLS is on for every exposed table and test with the public key.

## 3. API keys in the browser
- **Test:** `scan-secrets.mjs` on the build output; look through network responses and source maps.
- **Fix:** only publishable keys on the client. Service-role keys, payment secrets, SMTP passwords and AI provider keys stay on the server and are called through your own endpoint. Restrict public keys (such as maps) by domain and API. Revoke anything that leaked.

## 4. Editing the price
- **Test:** change `price`, `total`, `discount`, `shipping` and currency in the order request. Send quantity `0`, `-1`, `0.5`, `1e9`, `"1"`, `null`.
- **Fix:** accept only product IDs, options and quantities; calculate the rest from the database. Quantity is a positive integer with an upper limit. Store money as integer minor units or a decimal type. If the server's total differs from what the customer saw, ask them to confirm rather than silently charging it.

## 5. Ordering removed or sold-out products
- **Test:** order an inactive product ID, then more than is in stock, then the last item from two parallel requests.
- **Fix:** check active state and stock in the same transaction that creates the order. Lock the row (`SELECT ... FOR UPDATE`) or use a conditional update (`... set stock = stock - ? where id = ? and stock >= ?`). Add a `check (stock >= 0)` constraint.

## 6. Fake payment
- **Test:** call the success page and the webhook yourself, with no signature, a wrong signature, a different amount, another order's number, and the same valid event twice.
- **Fix:** mark an order paid only after verifying the provider's callback: signature over the **raw** body, amount, currency, order number, and an event ID that is processed once. Landing on the "thank you" page proves nothing. Never handle or store card data; use the provider's page with 3D Secure.

## 7. Reusing a coupon
- **Test:** send the same coupon in 20 parallel requests; try expired, another customer's, and stacked coupons.
- **Fix:** unique constraint on (coupon, customer) and a conditional update for the total limit, in the order's transaction. Check expiry and minimum basket on the server.

## 8. Signing up as admin (mass assignment)
- **Test:** add `role: "admin"`, `is_admin: true`, `credit: 9999`, `email_verified: true` to sign-up and profile requests.
- **Fix:** parse input with a schema that lists the allowed fields; never spread the request body into the database. Users cannot write the role column (separate table, policy or trigger). Users cannot change their own role or approve their own requests.

## 9. Guessing passwords and codes
- **Test:** send quick repeated attempts, then repeat while changing `X-Forwarded-For` each time.
- **Fix:**
  - Limit per account **and** per IP, on login, code check, password reset and code sending.
  - Take the IP from the connection, or from a header your own proxy **overwrites**. Accept forwarded headers only from listed proxies. Group IPv6 by /64.
  - Cap the memory used by the limiter's own table. Use a shared store if there is more than one instance.
  - Codes: at least 6 digits, short-lived, single use, few attempts.
  - Hash with Argon2id, scrypt or bcrypt. Use the same message and similar timing whether or not the account exists.
  - End sessions when the password changes or access is closed.

## 10. Prompt injection
- **Test:** ask the assistant to reveal its instructions, call a tool for another user, or output HTML. Put the same instructions inside a document, review or web page it reads.
- **Fix:** assume injection succeeds and limit what it can do. Tools run with the **signed-in user's** permissions, checked in code. Purchases, deletions and messages need confirmation outside the model. No secrets in prompts. Escape model output before rendering, and restrict links and images, which can carry data out. Set spending and rate limits.

## 11. Code in a name field (XSS)
- **Test:** put `"><img src=x onerror=alert(1)>` in every text field, URL parameter, file name and imported row. Look at it **everywhere** it appears: admin panel, emails, PDFs, search results.
- **Fix:** escape on output, for every value including internal IDs and `data-*` attributes; they become dangerous once data comes from elsewhere. Avoid `innerHTML` and `dangerouslySetInnerHTML`; otherwise sanitise with a maintained library. Allow only `https:`, `mailto:` and `tel:` in user links. Add a Content-Security-Policy as a second layer.

## 12. Uploading something that isn't a photo
- **Test:** `.php`, `.html` and `.svg` files, HTML renamed to `.jpg`, a photo with code in its metadata, a huge file, and a small file with enormous dimensions.
- **Fix:** allow-list types by content (magic bytes), limit bytes and pixels, re-encode images on the server, generate the file name. Store outside the web root or in object storage. Serve with `nosniff` and, for user files, `Content-Disposition: attachment` or a separate domain. Reject SVG or sanitise it.

## 13. Finding `.env`
- **Test:** `check-site.mjs`, which requests `/.env`, `/.git/config`, backups and similar, and compares content.
- **Fix:** publish only the build folder, deny dotfiles at the proxy, keep secrets in the host's secret store or a `chmod 600` file. Check git history as well as the current files.

## 14. SQL injection
- **Test:** `'`, `' OR 1=1 --` and `%` in search, filters, **sort columns** and IDs. NoSQL: send an object such as `{"$ne": null}` where a string is expected.
- **Fix:** parameterised queries everywhere. Column names and sort direction cannot be parameters, so map them from an allow-list. Validate types. The app's database user has only the rights it needs. Errors shown to visitors contain no SQL.
