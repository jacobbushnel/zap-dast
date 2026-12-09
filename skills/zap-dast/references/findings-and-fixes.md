# Findings -> fixes

Fix ALL High and Medium findings, related to the last change or not. Plugin IDs are ZAP scan-rule
IDs from the report (`pluginid`); look up any unfamiliar one at `https://www.zaproxy.org/docs/alerts/<id>/`.
After fixing, restart the app and rescan; do not mark anything fixed from the diff alone.

## Injection and XSS (usually High)
| pluginid | Alert | Fix pattern |
|---|---|---|
| 40018, 40024, 90018, 40019-40022 | SQL injection | Parameterised queries / ORM bind params; never string-concat. Node: `db.query('... $1', [v])`, Sequelize `replacements`; Python: `cursor.execute(sql, params)`; Java: `PreparedStatement`; Rails: `where('a = ?', v)` |
| 40012 | Reflected XSS | Context-aware output encoding; use the template engine's auto-escape; avoid `|safe`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML` |
| 40014 | Stored XSS | Encode on output; sanitise rich text with an allowlist sanitiser (DOMPurify, bleach) |
| 40026 | DOM XSS | Replace `innerHTML`/`document.write`/`eval` with `textContent`/safe DOM APIs; validate `location` inputs |
| 6 | Path traversal | `path.resolve` + check prefix of base dir; allowlist filenames; reject `..` |
| 7 | Remote file inclusion | No user-controlled include/require/URL fetch; allowlist |
| 90019, 90020 | Code / OS command injection | Remove `eval`/`exec`/shell with user input; use arg arrays (`execFile`, `subprocess.run([...])`) |
| 90023 | XXE | Disable DTD/external entities in the XML parser |
| 40003, 40009 | CRLF / SSI injection | Reject CR/LF in header values; disable SSI |
| 90021 | XPath injection | Parameterise/escape XPath inputs |

## Headers and cookies (usually Medium/Low, trivial to fix)
| pluginid | Alert | Fix |
|---|---|---|
| 10038, 10055 | CSP missing / weak | `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`; drop `unsafe-inline` where possible |
| 10020 | Anti-clickjacking | CSP `frame-ancestors 'none'` (or `X-Frame-Options: DENY`) |
| 10021 | X-Content-Type-Options | `nosniff` |
| 10035 | HSTS | `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HTTPS only) |
| 10036, 10037 | Server / X-Powered-By leak | Remove (`app.disable('x-powered-by')`, `server_tokens off;`, `expose_php=Off`) |
| 10010, 10011, 10054 | Cookie HttpOnly / Secure / SameSite | Set all three on session cookies |
| 10098 | Cross-domain misconfiguration (CORS `*`) | Explicit origin allowlist; never `*` with credentials |
| 10063 | Permissions-Policy | Set a restrictive `Permissions-Policy` |
| 10202 | Absence of anti-CSRF tokens | CSRF middleware / SameSite cookies + tokens on state-changing forms |
| 10015, 10049 | Cache-control | `Cache-Control: no-store` on authenticated/sensitive responses |
| 10096, 10027, 10009 | Timestamp / suspicious comments | Low; strip debug comments from production builds |
| 90022 | Application error disclosure | Generic error pages; log stack traces server-side only |

## Headers by framework
- **Express:** `app.use(require('helmet')())` (then tune CSP); `app.disable('x-powered-by')`.
- **Flask:** `flask-talisman`; `SESSION_COOKIE_SECURE/HTTPONLY/SAMESITE`.
- **Django:** `SECURE_HSTS_SECONDS`, `SECURE_CONTENT_TYPE_NOSNIFF`, `X_FRAME_OPTIONS`, `SESSION_COOKIE_*`, `CSRF_COOKIE_*`; CSP via `django-csp`.
- **FastAPI/Starlette:** middleware adding headers; `CORSMiddleware(allow_origins=[...])`.
- **Spring Boot:** `http.headers(h -> h.contentSecurityPolicy(...))` in Spring Security; `server.servlet.session.cookie.*`.
- **Rails:** `config.force_ssl = true`, `content_security_policy` initializer, `config.action_dispatch.default_headers`.
- **Next.js:** `headers()` in `next.config.js`; Nuxt/Sveltekit: hooks or `routeRules`.
- **nginx/Apache edge:** `add_header ... always;`, `server_tokens off;`, `Header always set ...`.

## Judgement
- Headers added only by a reverse proxy in production but absent in dev: fix in the app or an
  `alertFilter` with a reason naming where it is enforced. Do not silently ignore.
- Third-party JS/library alerts (outdated library): bump the dependency; if impossible, filter with
  justification.
- Low/Informational: list them in the final report; fix if it is a one-line change.
