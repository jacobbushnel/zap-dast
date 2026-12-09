# Quality gate: did ZAP actually test the app?

A scan that never got past the login page reports zero findings and looks clean. Check coverage
BEFORE triaging findings.

## How
The plan's `export` job writes `zap-out/reached.har` (every request ZAP made or saw, with status
codes); `run-scan.sh` copies it to `zap-out/latest.har`. Then:

```
python3 <PLUGIN>/scripts/parse-report.py zap-out/latest.json \
    --har zap-out/latest.har [--routes routes.txt]
```
It prints `ZAP | coverage: PASS|FAIL ...` plus a coverage section above the findings.

## Pass criteria (defaults; tune with flags)
- **With routes.txt:** >= 60% of discovered routes were reached with a response that is not an auth
  wall (`--min-coverage`). Routes missed are listed.
- **Without routes (no-code mode):** >= 20 unique non-static paths (`--min-urls`).
- **Auth wall:** <= 50% of unique paths are walled (every response to the path was 401/403 or a 3xx
  redirect to a login/sso URL; `--max-auth-wall`). Counted per path, not per request, because the
  active scan sends thousands of requests at a few protected paths.
- **UNKNOWN:** an empty HAR is reported as `UNKNOWN`, not FAIL. Switch the `export` job's `source`
  between `all` and `history` once; if still empty, report the gate as unverified, say so in the
  final report, and continue to triage (do not burn gate-fix rounds on it).
- Static assets (js/css/images/fonts) are ignored.

## If it fails: fix the plan, rescan, then triage
| Symptom | Likely cause | Fix |
|---|---|---|
| High auth-wall share | login failed / token rejected / session lost | check credentials env vars were passed (`ZAP | WARN` lines), `loggedInRegex`, login URL/body field names, add `excludePaths` for logout |
| Very few paths, SPA | classic spider can't see client routes | use the SPA template (ajax spider), raise `maxDuration`/`maxCrawlDepth` |
| API routes missed | not linked from UI | add the `openapi`/`graphql` job; or a `requestor` job listing key URLs |
| Routes missed under auth | role needed | add a second user/context or a higher-privilege token |
| Spider timed out early | `maxDuration` too low | raise it (bounded) |
| Everything 4xx/5xx | wrong base URL/port, app crashed | check the target and `zap-out/run.log` |
| Redirect loops to http/https | scheme mismatch | align `urls`/`includePaths` with the real scheme |

Limit yourself to 3 gate-fix iterations; then report precisely what blocks coverage. Coverage is
judged from what ZAP reached, not from what it found: a clean report with failed gate is NOT a pass.

## Caveat (unverified)
The AF `export` job's `har` type is documented, but the docs do not say HAR entries include response
status codes. If a real run's HAR lacks them, the auth-wall check cannot work: switch the job to
`type: url` (URL list only) and judge by unique path count and `run.log`, and note it in `zap.yaml`.
