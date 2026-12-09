# zap-dast

A Claude Code plugin that runs an autonomous DAST loop with the **OWASP ZAP Automation Framework**
in Docker: discover -> plan (`zap.yaml`) -> scan -> quality gate -> fix -> rescan.

> **Only scan systems you own or are authorized to test.** Active scans attack the target. The plugin
> refuses anything except localhost and hosts you explicitly allow. Not affiliated with OWASP or the ZAP
> project. Requires Docker.

**Install from GitHub:**
```bash
claude plugin marketplace add jacobbushnel/zap-dast
claude plugin install zap-dast@zap-dast
```

- **Skill** `zap-dast`: the loop. Triggers on "run a security scan", "test this API for vulnerabilities",
  "verify the fix", and after meaningful code changes.
- **Hooks**: `SessionStart` prints the standing scan instruction; `PostToolUse(Bash)` catches a
  successful `git commit` (skips docs-only commits) and prompts a scan with the commit SHA.
- **Scripts**: `scripts/run-scan.sh` (scope check, Docker run, archives `zap-out/<sha>-<ts>.json`),
  `scripts/parse-report.py` (grouped findings, coverage gate, plan lint).

## Prerequisites
Docker (Docker Desktop on Mac/Windows, or Docker Engine), `python3` (3.8+), `git`, `curl`. The image
`ghcr.io/zaproxy/zaproxy:stable` is pulled on first scan (override with `ZAP_IMAGE`).

## Install
Test without installing:
```bash
claude --plugin-dir ~/zap-dast
```
Install permanently (local marketplace wrapper is included):
```bash
claude plugin marketplace add ~/zap-dast
claude plugin install zap-dast@zap-dast
```

## Uninstall HawkScan
Find its exact name first, then remove it (or disable it) so its SessionStart text stops appearing:
```bash
claude plugin list
claude plugin uninstall <hawkscan-plugin-name>
```
Start a fresh session and confirm the HawkScan text is gone. Remove `stackhawk.yml` and any
`HAWK_*` secrets from the repos/CI when you are ready.

## Usage
- Ask: "scan the app on localhost:3000" or "run a security scan". Claude discovers the app, writes
  `zap.yaml`, scans, checks coverage, fixes High/Medium findings and rescans.
- Manual: `scripts/run-scan.sh --plan zap.yaml [--sha SHA] [--allow HOST] [--check-only]`, then
  `python3 scripts/parse-report.py zap-out/latest.json --har zap-out/latest.har [--routes routes.txt]`.
- The commit hook only sees commits Claude makes through its Bash tool. Commits you make in your own
  terminal do not trigger it; to test it, ask Claude to commit a change.
- Disable the hooks' nudges: `export ZAP_DAST_DISABLE=1`.

## Things you set by hand
| What | Where |
|---|---|
| Test-user credentials / tokens as env vars named in `zap.yaml` (e.g. `ZAP_APP_USER`, `ZAP_APP_PASS`, `API_TOKEN`) | your shell / CI secrets; never in `zap.yaml` |
| Extra scannable hosts (staging) | `zap-scope.allow` in the repo root: one hostname per line, `#` comments. Default allowed: localhost, 127.x, `::1`, `host.docker.internal`, `*.localhost` |
| `zap-out/` | add to `.gitignore` |
| Optional MCP key | `ZAP_MCP_KEY` env var (see `skills/zap-dast/references/mcp-interactive.md`) |

## On/off switch and automatic startup/shutdown

**Default: ON in every project** (user-scope install). One command to change it, no other steps:

| Command | Effect |
|---|---|
| `/zap-dast disable` | auto-scan off everywhere (`~/.claude/zap-dast/disabled`) |
| `/zap-dast enable` | back on |
| `/zap-dast disable --project` | off for this repo only (`.zap-dast-disabled` in the repo root) |
| `/zap-dast status` | shows global and project state |

While disabled, the SessionStart and post-commit hooks stay quiet. Asking "scan my app" still works.
Environment override: `ZAP_DAST_DISABLE=1`.

**Auto start/stop** (handled by `run-scan.sh`):
- **Docker Desktop** (macOS): launched if it is not running; left running between scans, then quit by a
  `SessionEnd` hook (`run-scan.sh --cleanup`) only if the plugin launched it and no other containers are
  running. `ZAP_DOCKER_AUTOSTART=0` turns auto-start off; `--quit-docker` quits right after a standalone run.
- **Your app**: pass `--start-cmd "npm run dev"` (the skill records it as `# zap-start:` in `zap.yaml`). It is
  started only if nothing answers, waited for (`--start-wait`, default 90 s), and its whole process group is
  stopped when the scan ends, so each rescan runs fresh code. An app that is already running is never touched.

## What this plugin runs, reaches and writes (full disclosure)
- **Runs:** `docker` (pull and run `ghcr.io/zaproxy/zaproxy:stable`), `curl` (reachability check of your target),
  `python3` (report parsing, scope check, hooks), `git` (read-only: HEAD SHA, changed files).
- **Network:** the only host the plugin itself contacts is `ghcr.io` (image pull; no `network.hosts` field is declared because the directory does not accept it). ZAP, inside the container, sends
  traffic only to targets that pass the scope check (localhost, `host.docker.internal`, hosts you list in
  `zap-scope.allow`, or a host you name in chat). Nothing is sent to the author or any third party.
- **Writes:** `zap.yaml`, `zap-out/` (reports), `.zap-dast-disabled` (per-repo switch) in your repo;
  `~/.claude/zap-dast/` (global switch and a marker file) in your home folder.
- **Launches and stops (macOS):** Docker Desktop, only if it was not running; it is quit again at session end only
  if the plugin launched it and no other containers run. With `--start-cmd` it starts your app and stops it after.
  The start command is passed explicitly by Claude, never read silently from a repo file.
- **Does not:** change Claude Code permission settings, read credentials from your environment except the
  `${VARS}` your own `zap.yaml` names, or run anything on a schedule.

## Safety
Active scans attack the target. `run-scan.sh` refuses any host not allowed above (exit 4), refuses
`openapi` jobs without `targetUrl`, and fails lint (exit 5) on literal credentials or `alertFilter`
entries without reason/date/commit comments. Private IPs and `.local`/`.test` names are not
auto-allowed; list them in `zap-scope.allow` or pass `--allow` when you name the host.

## Exit codes of `run-scan.sh`
`0` ok, `2` Medium+ alerts, `3` High alerts, `1` ZAP plan error, `4` out of scope, `5` lint failed,
`6` Docker unavailable, `7` target unreachable. (2/3 come from `exitStatus` in the plan templates.)

## Tests
```bash
python3 -m unittest discover -s tests -v
```
The fixtures are synthesized from ZAP's documented `traditional-json` schema, not captured from a real
scan; replace `tests/fixtures/sample-report.json` with a real report once you have one.

## Known gaps (not verified against a live ZAP)
- `passiveScan-wait` `maxDuration` and other job parameters came from the docs I could read, but no plan
  has been through `-autocheck` yet; whether `export` with `source: all` captures spider and active-scan
  traffic (an empty HAR is reported as UNKNOWN); the High exit value 3 from `exitStatus`.
- `-autocheck` output/exit code, whether HAR export records response status codes, whether the
  `replacer` job substitutes `${VAR}`, and the MCP add-on's exact endpoint path/transport are not
  documented precisely; the references flag each with a fallback.
- Docker was not available where the plugin was written, so the end-to-end Juice Shop run
  (`docker run -p 3000:3000 bkimminich/juice-shop`) has to be done on your machine.
