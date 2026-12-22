# Hosting and server

Always verify on the **deployed** address: `curl -sI https://example.com` and `check-site.mjs`.

## Response headers

| Header | Starting value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` |
| `Strict-Transport-Security` | `max-age=31536000` (HTTPS only) |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` (or `SAMEORIGIN`) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` |

- Build the CSP from what the site really loads. Start with `Content-Security-Policy-Report-Only`, open every page, then enforce it. Prefer nonces or hashes to `'unsafe-inline'` for scripts.
- Loosen `frame-ancestors`, `payment` or `geolocation` only if a feature needs it.
- Add `includeSubDomains` only when every subdomain has HTTPS. `preload` is very hard to undo.
- Self-host fonts and scripts where possible. It shortens the CSP and avoids sending visitors' IPs to third parties.

## Static hosts

Your server code does not run there, so headers must come from the host's own file: `_headers` (Netlify, Cloudflare Pages), `vercel.json` (Vercel), `.htaccess` (Apache). Generate them from one source so they do not drift. GitHub Pages cannot set headers; put a CDN in front if you need them.

## nginx

```nginx
# http context
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;

server {
    # listen, server_name, certificates ...
    server_tokens off;
    client_max_body_size 1m;                 # raise only where uploads happen
    include snippets/security-headers.conf;

    location ^~ /.well-known/ { root /var/www/html; }   # certificate renewal
    location ~ /\. { return 404; }                      # dotfiles

    location /api/login {
        limit_req zone=login burst=5 nodelay;
        limit_req_status 429;
        include snippets/proxy.conf;
    }
    location / { include snippets/proxy.conf; }
}
```

```nginx
# snippets/proxy.conf
proxy_pass http://127.0.0.1:3000;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;   # overwrite what the client sent
proxy_set_header X-Forwarded-Proto $scheme;
```

- **`$proxy_add_x_forwarded_for` appends to what the client sent.** An app that reads the first address then trusts the attacker, and every IP limit can be bypassed. With one proxy, overwrite with `$remote_addr`.
- **Behind a CDN,** `$remote_addr` is the CDN. Set `real_ip_header` and `set_real_ip_from` for the CDN's published ranges, and block direct access to the origin.
- **`add_header` is not merged.** A `location` with any `add_header` of its own loses all inherited ones; include the snippet again there. Use `always` so error pages carry the headers.
- Run `nginx -t` before every reload. Keep a backup of the previous file.

## Linux server

- **SSH:** key login only (`PasswordAuthentication no`, `PermitRootLogin prohibit-password` or `no`). First confirm that key login works in a second session.
- **Firewall:** allow SSH **before** enabling it, then only 80 and 443. For example `ufw allow OpenSSH`, `ufw allow 80,443/tcp`, `ufw enable`.
- **Docker bypasses ufw** for published ports. Bind them to loopback: `127.0.0.1:5432:5432`. Never expose databases or their admin tools.
- Apps listen on `127.0.0.1`. Check with `ss -tlnp`.
- `fail2ban` and `unattended-upgrades` are on. Plan reboots, since kernel updates wait for one. Know when the OS loses support.
- Each app has its own user without a login shell. Secrets are in a `chmod 600` file.

```ini
# systemd service
[Service]
User=myapp
EnvironmentFile=/srv/myapp/.env.production
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/srv/myapp/data
ProtectHome=true
PrivateTmp=true
Restart=always
```

## Panels and previews

- Put the panel on its own subdomain, with `noindex` and a login limit. Ideally add an extra layer in front (VPN, IP allow-list or access proxy).
- Uploaded files served from the panel's domain get `Content-Security-Policy: sandbox` and `nosniff`, so an uploaded HTML file cannot act as the signed-in admin.
- Backend consoles (Supabase Studio, phpMyAdmin) are not public. Proxy only the API paths the app uses.
- Previews: separate subdomain, `noindex`, forms that do not send, no real customer data. A secret link is not a lock; use a password for anything confidential.
