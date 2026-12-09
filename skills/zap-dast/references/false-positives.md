# False positives and accepted risk: `alertFilter`

The triage record lives in `zap.yaml`. The AF `alertFilter` job has **no justification field**, so the
justification is a comment block directly above each entry. `parse-report.py --lint-plan` (run by
`run-scan.sh`) rejects an entry without all three lines.

## Required format
```yaml
  - type: alertFilter                 # must come BEFORE the report job
    parameters:
      deleteGlobalAlerts: true        # optional: start from a clean global filter set
    alertFilters:
      # reason: 10038 CSP is set by the CDN in prod; the dev server cannot emit it. Verified at https://example.com headers.
      # date: 2026-12-08
      # commit: 3f9a1c2
      - ruleId: 10038
        ruleName: Content Security Policy (CSP) Header Not Set
        newRisk: "False Positive"     # 'False Positive' | 'Info' | 'Low' | 'Medium' | 'High'
        context: app
        url: "http://host.docker.internal:8080/static/.*"
        urlRegex: true
```
Other documented fields: `parameter`/`parameterRegex`, `attack`/`attackRegex`, `evidence`/`evidenceRegex`,
`methods` (list). `ruleId` may be the numeric scan-rule ID or the alert reference.

## Rules
1. Fix first. Filter only when the finding is genuinely wrong (the sink is not reachable/exploitable) or
   the risk is consciously accepted by the user. State which in `reason:`.
2. Scope each filter as narrowly as possible: `url` + `parameter` (+ `evidence`) rather than a rule-wide
   filter. A rule-wide filter on a High is almost never right.
3. Never filter just to make the gate pass or the exit code 0. If the only way to a green gate is a
   filter you cannot justify, report the finding as remaining.
4. `commit:` is the commit under which the decision was made (`git rev-parse --short HEAD`).
5. Downgrading to `Info`/`Low` counts as a filter and needs the same comments.
6. In the final report list every filter added or kept (rule, URL scope, reason). Re-evaluate old filters
   when the code around them changes; remove ones that no longer apply.
7. If the user did not approve accepting a High/Medium risk, treat it as remaining, not filtered.
