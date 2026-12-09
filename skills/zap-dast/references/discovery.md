# Discovery (read-only, static)

Goal: know the target, its route surface, auth shape, and spec before writing `zap.yaml`.
**Never start, build or run anything while discovering.** Read files only (Read/Grep/Glob).

## Where to look
| Need | Look at |
|---|---|
| host/port, run command | `docker-compose*.yml` (`ports:`), `Dockerfile` (`EXPOSE`, `CMD`), `package.json` scripts, `Makefile`, `Procfile`, README "run" section, `.env.example` (`PORT`, `BASE_URL`) |
| OpenAPI spec | `openapi.{yaml,yml,json}`, `swagger.*`, `**/api-docs*`, framework generators (FastAPI serves `/openapi.json`; Springdoc `/v3/api-docs`; NestJS swagger setup) |
| routes: Express/Koa/Fastify | `app.get|post|use(`, `router.`, `fastify.route` |
| routes: Flask/FastAPI/Django | `@app.route`, `@router.get`, `urls.py` `path(` |
| routes: Rails/Laravel/Spring | `config/routes.rb`, `routes/*.php`, `@RequestMapping`/`@GetMapping` |
| routes: Next/Nuxt/SvelteKit | `pages/`, `app/**/route.ts`, `server/api/` file tree |
| auth shape | login handler (form post vs JSON), session cookie vs JWT/`Authorization`, middleware, `.env.example` for test users/keys; OAuth/SSO redirects (not scannable automatically; note and use a pre-minted token) |
| SPA or server-rendered? | `react`/`vue`/`angular` deps, hash routing, build output; SPA -> ajax spider template |
| exclusions | logout, delete-account, payment, email-sending, file-wipe endpoints |

## Output of discovery
Write `routes.txt` next to `zap.yaml` (one per line, `METHOD /path/:param`), e.g.
```
GET /api/products
POST /api/login
GET /api/users/:id
```
The quality gate uses it (`parse-report.py --routes routes.txt`). Record in `zap.yaml` comments:
target URL, auth method and which env vars are needed, exclusions and why, and every assumption.

## No-code mode (prebuilt image, third-party app, only a URL)
When there is no source to read (e.g. `bkimminich/juice-shop` running on :3000):
- The target must be reachable and in scope (localhost or allowed host); confirm with one plain GET.
- Probe for a spec with read-only GETs: `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs`,
  `/graphql` (introspection). If found, use template 5 in addition to the spider.
- Decide SPA vs. classic from the HTML (`<app-root>`, `#/` routes, big JS bundles -> SPA template).
- Skip `routes.txt`. The gate then uses absolute floors (min unique paths, auth-wall share) instead of
  coverage against known routes (see quality-gate.md).

## Auth discovery tips
- Cookie session + HTML form -> template 3. JSON `POST /login` returning a cookie -> template 4 (json).
- JSON login returning a token -> template 4 bearer with a pre-minted token.
- Never read real secrets out of `.env`; only `.env.example`. Never copy a secret into `zap.yaml`.
