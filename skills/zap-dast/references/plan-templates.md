# Plan templates

Every plan: put the target in `env.contexts[].urls`, keep `includePaths` narrow, and end with
`alertFilter` (if any) -> `export` -> `report` -> `exitStatus`. `scripts/run-scan.sh` mounts the
plan's directory at `/zap/wrk`, so output paths are `/zap/wrk/zap-out/...`. On Mac/Windows use
`host.docker.internal` as the host (see docker-networking.md). `-autocheck` validates the plan;
job/parameter names below were checked against zaproxy.org, but run `--check-only` after editing.

Verified job types: `spider`, `spiderAjax`, `activeScan`, `passiveScan-wait`, `openapi`, `graphql`,
`requestor`, `replacer`, `alertFilter`, `export`, `report`, `exitStatus`. Every job accepts
`enabled` and `alwaysRun`.

## Common tail (all templates end with this)

```yaml
  # --- tail: filters, reached-URL export, report, exit code --------------------------
  # alertFilter MUST come before report. Entries need reason/date/commit comments
  # (see false-positives.md). Leave the job out until there is a justified entry.
  - type: export                      # reached URLs + status codes, used by the quality gate
    parameters:
      type: har
      source: all                    # verified on Juice Shop: includes scan traffic and status codes
      fileName: /zap/wrk/zap-out/reached.har
    alwaysRun: true
  - type: report
    parameters:
      template: traditional-json      # machine-readable; sarif-json is also available
      reportDir: /zap/wrk/zap-out
      reportFile: report              # extension is added by the template
      reportTitle: ZAP scan
    alwaysRun: true
  - type: exitStatus                  # exit 3 = High found, 2 = Medium found, 0 = ok, 1 = plan error
    parameters:
      errorLevel: High
      warnLevel: Medium
      errorExitValue: 3
      warnExitValue: 2
    alwaysRun: true
```

## 1. Unauthenticated web app (classic, server-rendered)

```yaml
# assumption: app on :8080, no login. Created by zap-dast on <date> at <sha>.
env:
  contexts:
    - name: app
      urls: ["http://host.docker.internal:8080"]
      includePaths: ["http://host.docker.internal:8080.*"]
      excludePaths: [".*logout.*", ".*signout.*"]
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true
jobs:
  - type: spider
    parameters: {context: app, maxDuration: 5}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: app, maxScanDurationInMins: 15, maxRuleDurationInMins: 3}
  # ...common tail
```

## 2. SPA (ajax spider) - e.g. Juice Shop on :3000

```yaml
# assumption: hash-routed SPA + REST API on the same origin; the ajax spider drives a headless browser.
env:
  contexts:
    - name: spa
      urls: ["http://host.docker.internal:3000"]
      includePaths: ["http://host.docker.internal:3000.*"]
      excludePaths: [".*logout.*"]
  parameters: {failOnError: true, failOnWarning: false, progressToStdout: true}
jobs:
  - type: spider                      # still useful for robots.txt/sitemap and plain links
    parameters: {context: spa, maxDuration: 2}
  - type: spiderAjax
    parameters:
      context: spa
      url: http://host.docker.internal:3000
      browserId: firefox-headless
      maxDuration: 8
      maxCrawlDepth: 10
      clickDefaultElems: true
      numberOfBrowsers: 1          # more browsers + active scan OOM-killed a 7.7 GB Docker VM
      inScopeOnly: true
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: spa, maxScanDurationInMins: 20, maxRuleDurationInMins: 3, threadPerHost: 2}
  # ...common tail
```
Also try `openapi` (template 5) if the app serves a spec (`/api-docs`, `/openapi.json`).

## 3. Form login (cookie session)

```yaml
# assumption: POST /login with fields username/password sets a session cookie.
# Needs env vars ZAP_APP_USER and ZAP_APP_PASS (never literal values here).
env:
  contexts:
    - name: app
      urls: ["http://host.docker.internal:8080"]
      includePaths: ["http://host.docker.internal:8080.*"]
      excludePaths: [".*logout.*"]
      authentication:
        method: form
        parameters:
          loginPageUrl: http://host.docker.internal:8080/login
          loginRequestUrl: http://host.docker.internal:8080/login
          loginRequestBody: "username={%username%}&password={%password%}"
        verification:
          method: response
          loggedInRegex: "\\QLogout\\E"       # text only shown when logged in
          loggedOutRegex: "\\QSign in\\E"
      sessionManagement: {method: cookie}
      users:
        - name: scanuser
          credentials:
            username: ${ZAP_APP_USER}
            password: ${ZAP_APP_PASS}
  parameters: {failOnError: true, failOnWarning: false, progressToStdout: true}
jobs:
  - type: spider
    parameters: {context: app, user: scanuser, maxDuration: 5}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: app, user: scanuser, maxScanDurationInMins: 15}
  # ...common tail
```

## 4. JSON login (cookie session) and bearer tokens

JSON login where the server sets a **cookie**: same as template 3 with
`method: json` and `loginRequestBody: '{"email":"{%username%}","password":"{%password%}"}'`.
If the login returns a token that must be sent in an `Authorization` header, the AF has no
documented bearer session method (documented session methods: cookie, http, script).

**Pre-minted bearer token (recommended).** Mint a token for a dedicated test user outside the plan, export
it as `API_TOKEN`, and inject it with the `replacer` job (first job in the plan):

```yaml
  - type: replacer
    parameters: {deleteAllRules: true}
    rules:
      - description: bearer token
        url: 'http://host\.docker\.internal:8080/.*'     # only our target
        matchType: req_header
        matchString: Authorization
        replacementString: 'Bearer ${API_TOKEN}'
```
Caveat: the replacer docs do not state that `${VAR}` is substituted in `replacementString`. If
`-autocheck`/a test request shows the literal text `${API_TOKEN}` was sent, fall back to ZAP's
"Authentication Header Environmental Variables" (system-level env vars, set with `docker run -e`, used
with `authentication.method: manual`; see zaproxy.org authentication docs for the variable names).
Use `verification` with a `poll` or `loggedInRegex` so the gate can tell when the token is rejected.

## 5. API-only (OpenAPI / GraphQL)

```yaml
# assumption: OpenAPI file checked in at openapi.yaml; API on :8080.
env:
  contexts:
    - name: api
      urls: ["http://host.docker.internal:8080"]
      includePaths: ["http://host.docker.internal:8080.*"]
  parameters: {failOnError: true, failOnWarning: false, progressToStdout: true}
jobs:
  - type: openapi
    parameters:
      apiFile: /zap/wrk/openapi.yaml          # or apiUrl: http://host.docker.internal:8080/openapi.json
      targetUrl: http://host.docker.internal:8080   # REQUIRED: run-scan.sh refuses openapi without it
      context: api
  # GraphQL instead:
  # - type: graphql
  #   parameters:
  #     endpoint: http://host.docker.internal:8080/graphql
  #     schemaUrl: http://host.docker.internal:8080/graphql   # or schemaFile: /zap/wrk/schema.graphql
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: api, maxScanDurationInMins: 15, maxRuleDurationInMins: 3}
  # ...common tail
```
For authenticated APIs combine with the replacer job from template 4 (put it first).

## Notes
- Bounded runtime: always set `maxDuration` (spiders, minutes) and `maxScanDurationInMins` (activeScan).
- Optional early coverage signal: a `tests` block on the spider job with `type: stats`,
  `statistic: automation.spider.urls.added` (ajax: `spiderAjax.urls.added`), `operator: '>='`,
  `value: 10`, `onFail: warn`. Stats tests need in-memory statistics enabled, so they are not in the
  default templates; the HAR-based gate is the primary check.
