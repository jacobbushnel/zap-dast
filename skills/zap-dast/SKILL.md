---
name: zap-dast
description: Run an OWASP ZAP dynamic (DAST) security scan of a running app or API and fix what it finds. Use when the user asks to run a security or DAST scan, test an app/API for vulnerabilities, or verify a security fix; and autonomously after a meaningful code change (new or changed routes, handlers, auth, input handling, dependencies) or when a hook says a commit landed. Also handles `/zap-dast disable|enable|status`. Do NOT use for questions about ZAP itself, docs-only or comment-only changes, config edits with no scan intended, or when the user says to skip scanning.
---

# zap-dast: ZAP scan -> gate -> fix -> rescan

## Switch (check the user's arguments FIRST)
If invoked as `/zap-dast disable`, `enable` or `status` (optionally `--project`), do only this: run
`bash <PLUGIN>/scripts/zap-toggle.sh <arg> [--project]`, relay its one `ZAP | status:` line, and stop.
No scan, no questions. While disabled, do not scan automatically for the rest of the session either
(a direct "scan my app" request from the user is still honored). Default is ON everywhere.

Engine: ZAP Automation Framework in Docker, driven by a checked-in `zap.yaml` (the source of truth,
like `stackhawk.yml` was).

**Script paths.** The scripts are in the plugin, not the user's repo. Resolve `<PLUGIN>` as: the
"Plugin root" line printed at session start, else two levels up from this skill's base directory
(`../../` from this file), and always call by absolute path with an interpreter:
`bash <PLUGIN>/scripts/run-scan.sh ...` and `python3 <PLUGIN>/scripts/parse-report.py ...`. Run them
from the repo root (where `zap.yaml` lives). `${CLAUDE_PLUGIN_ROOT}` is NOT a shell variable in Bash.

## First: is there anything to scan?
Before discovery, plan, Docker or any file creation: if the repo has no `zap.yaml` AND discovery finds no
HTTP server or web app/API (CLI tool, library, iOS/mobile app, notebook, scripts), print one line
`ZAP | skip: no web target found` and stop. Do not write a plan, start Docker or start anything. A
user's explicit "scan http://localhost:PORT" overrides this.

## Rules (non-negotiable)
- **Scope.** Active scans attack the target. Only scan localhost / `host.docker.internal`, hosts listed
  in the repo's `zap-scope.allow`, or a host the user named in chat (pass it as `--allow HOST`). Refuse
  anything else and say why. `run-scan.sh` enforces this, but do not try to get around a refusal.
- **No real credentials in `zap.yaml`.** Use `${ENV_VAR}` and tell the user which vars to set.
- **No filter-to-pass.** Every `alertFilter` entry needs reason + date + commit comments (see
  `references/false-positives.md`). Never filter an alert only to make the gate pass.
- **Never prompt in headless/CI.** Make a reasonable choice and record it as a `# assumption:` comment
  in `zap.yaml`.
- **MCP is optional.** This loop never depends on it (`references/mcp-interactive.md`).
- **Progress lines:** one per phase, ASCII only, prefix `ZAP | `, with the key number, e.g.
  `ZAP | discover: 14 routes, openapi=no, auth=form` / `ZAP | gate: PASS coverage 78%` /
  `ZAP | findings: High=0 Medium=2 Low=5 Info=3`.

## Preflight
1. `docker --version` (if missing: stop, tell the user to install Docker; do not install it yourself).
2. `run-scan.sh` pulls `ghcr.io/zaproxy/zaproxy:stable` if absent and checks the target answers HTTP.
   Do not scan a stopped app (step 3 starts it).

## The loop
1. **Discover (read-only, static).** Follow `references/discovery.md`. Read code, docker-compose,
   `.env.example`, README. Find: routes/API surface, an OpenAPI spec, run command, host:port, auth
   shape. Never start or run anything. No source available (e.g. a prebuilt image)? Use its no-code mode.
   -> `ZAP | discover: <N> routes, openapi=<yes|no>, auth=<none|form|json|bearer>`
2. **Plan.** Create or update `zap.yaml` from `references/plan-templates.md` (pick one template:
   unauthenticated web, form auth, JSON login, bearer token, API-only, SPA). Keep spider durations
   bounded. Then validate: `bash <PLUGIN>/scripts/run-scan.sh --check-only`. Fix whatever `-autocheck` reports.
   -> `ZAP | plan: <template>, target <url>, autocheck ok`
3. **Start/stop the target.** Do not start it by hand. Record the run command as a comment in `zap.yaml`
   (`# zap-start: npm run dev`) and pass it: `run-scan.sh --start-cmd "<cmd>"`. The script starts the app only if
   it is not already answering, waits for it, and stops what it started when the scan ends (so every rescan
   runs fresh code). Already running? Omit the flag; it is left alone. Only pass a command you read from the
   repo's own scripts and tell the user what it is.
4. **Scan.** `bash <PLUGIN>/scripts/run-scan.sh --sha <sha>` (sha from the hook or `git rev-parse --short HEAD`).
   Docker is started automatically if it is not running (macOS) and left running between scans; a SessionEnd
   hook quits it when the session ends if the plugin started it and nothing else uses it. Nothing for you to do.
   Scans take minutes: start it with `run_in_background` and read its output file as it grows; do not
   suppress ZAP's progress. Exit codes: 0 ok, 2 Medium+, 3 High (scan completed, report exists); 1 plan error
   (read `zap-out/run.log`, fix the plan); 4 out of scope; 5 lint failed; 6 docker; 7 target unreachable.
5. **Quality gate (before triage).** `python3 <PLUGIN>/scripts/parse-report.py zap-out/latest.json --har
   zap-out/latest.har [--routes routes.txt]`, read `references/quality-gate.md`. Poor coverage or an auth
   wall (most responses 401/403/302 to login)? Fix the plan (auth, includePaths, spider settings, openapi)
   and rescan BEFORE looking at findings. At most 3 gate-fix iterations, then report what is blocking.
   -> `ZAP | gate: PASS|FAIL coverage <pct>% auth-wall <pct>%`
6. **Parse and fix.** The same command prints findings grouped by risk. Fix ALL High and Medium findings,
   including ones unrelated to the latest change (`references/findings-and-fixes.md`). Low/Informational:
   list them; fix if trivial. A true false positive/accepted risk goes into an `alertFilter` entry with
   justification, never a silent skip.
   -> `ZAP | findings: High=<n> Medium=<n> Low=<n> Info=<n>`
7. **Rescan** to confirm (back to step 4; restart the app if code changed). Finish with a report:
   fixed (with what changed), filtered (rule, reason), remaining (and why), and the report path.
   -> `ZAP | done: fixed=<n> filtered=<n> remaining High=<n> Medium=<n>`
   Stop after 3 fix/rescan rounds if High/Medium remain and say what blocks you.

## Files
- `zap.yaml` (repo root, committed), `zap-scope.allow` (committed, optional), `zap-out/` (reports; add to
  `.gitignore`), `parse-report.py --lint-plan zap.yaml` checks credentials and filter comments.
- References: plan-templates, discovery, quality-gate, findings-and-fixes, false-positives,
  docker-networking, mcp-interactive (all in `references/`).
