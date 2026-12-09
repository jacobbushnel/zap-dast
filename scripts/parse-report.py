#!/usr/bin/env python3
"""Summarise ZAP output as markdown (stdlib only).

  parse-report.py REPORT.json [--har reached.har] [--routes routes.txt]
  parse-report.py --lint-plan zap.yaml

REPORT.json is a ZAP `traditional-json` report. --har is the HAR written by the plan's
`export` job; with it the quality-gate coverage section is added. --lint-plan checks a plan
for literal credentials and alertFilter entries lacking a justification (exit 1 if any).
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import urlparse

RISK_NAMES = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
RISK_ORDER = ["High", "Medium", "Low", "Informational"]

# pluginid -> one-line fix hint; details in skills/zap-dast/references/findings-and-fixes.md
HINTS = {
    "10038": "Set a Content-Security-Policy header",
    "10055": "Tighten the Content-Security-Policy (no unsafe-inline/wildcards)",
    "10020": "Set X-Frame-Options or CSP frame-ancestors",
    "10021": "Set X-Content-Type-Options: nosniff",
    "10035": "Set Strict-Transport-Security (HTTPS only)",
    "10036": "Remove version info from the Server header",
    "10037": "Remove X-Powered-By",
    "10010": "Set HttpOnly on cookies",
    "10011": "Set Secure on cookies",
    "10054": "Set SameSite on cookies",
    "10098": "Restrict CORS (no wildcard with credentials)",
    "10063": "Set a Permissions-Policy header",
    "10202": "Add anti-CSRF tokens to state-changing forms",
    "40012": "Reflected XSS: contextually encode output",
    "40014": "Stored XSS: sanitize on input, encode on output",
    "40026": "DOM XSS: avoid innerHTML/eval sinks",
    "40018": "SQL injection: parameterised queries",
    "40024": "SQL injection (SQLite): parameterised queries",
    "90018": "SQL injection: parameterised queries",
    "6": "Path traversal: canonicalise and allowlist paths",
    "90019": "Server-side code injection: never eval user input",
    "90020": "Remote OS command injection: no shell with user input",
    "90023": "XXE: disable external entities in the XML parser",
    "90022": "Hide stack traces/application errors from responses",
}

STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
              ".ttf", ".eot", ".map", ".webp", ".mp4", ".mp3", ".pdf")
AUTH_REDIRECT_RE = re.compile(r"login|signin|sign-in|sso|oauth|authorize", re.I)


def say(msg):
    return f"ZAP | {msg}"


def strip_html(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


# ---------------------------------------------------------------- findings
def collect(report):
    """Return {risk_name: {pluginid: merged alert dict}} (false positives skipped)."""
    out = {r: {} for r in RISK_ORDER}
    for site in report.get("site", []) or []:
        for a in site.get("alerts", []) or []:
            risk = RISK_NAMES.get(str(a.get("riskcode", "")))
            if risk is None or str(a.get("confidence", "")) == "0":
                continue
            pid = str(a.get("pluginid") or a.get("alertRef") or a.get("name"))
            inst = a.get("instances") or []
            try:
                count = int(a.get("count", len(inst)))
            except (TypeError, ValueError):
                count = len(inst)
            m = out[risk].setdefault(pid, {
                "pluginid": pid, "name": a.get("name") or a.get("alert") or pid, "count": 0,
                "cwe": str(a.get("cweid", "")), "urls": [], "params": set(),
                "solution": strip_html(a.get("solution", "")), "confidence": a.get("confidence", "")})
            m["count"] += max(count, len(inst))
            for i in inst:
                u = i.get("uri")
                if u and u not in m["urls"]:
                    m["urls"].append(u)
                if i.get("param"):
                    m["params"].add(i["param"])
    return out


def counts(by_risk):
    return {r: sum(a["count"] for a in by_risk[r].values()) for r in RISK_ORDER}


def render_findings(by_risk, max_urls=3):
    c = counts(by_risk)
    lines = [say("findings: " + " ".join(f"{k[:4] if k == 'Informational' else k}={c[k]}"
                                         for k in RISK_ORDER)), ""]
    for risk in RISK_ORDER:
        alerts = sorted(by_risk[risk].values(), key=lambda a: (-a["count"], a["name"]))
        lines.append(f"## {risk} ({len(alerts)} alert types, {c[risk]} instances)")
        if not alerts:
            lines += ["_none_", ""]
            continue
        for a in alerts:
            cwe = f", CWE-{a['cwe']}" if a["cwe"] not in ("", "0", "-1") else ""
            lines.append(f"- **{a['name']}** (plugin {a['pluginid']}{cwe}) - {a['count']} instance(s)")
            if a["pluginid"] in HINTS:
                lines.append(f"  - fix: {HINTS[a['pluginid']]}")
            elif a["solution"]:
                lines.append(f"  - fix: {a['solution'][:200]}")
            for u in a["urls"][:max_urls]:
                lines.append(f"  - {u}")
            if len(a["urls"]) > max_urls:
                lines.append(f"  - ... +{len(a['urls']) - max_urls} more URL(s)")
            if a["params"]:
                lines.append(f"  - params: {', '.join(sorted(a['params'])[:6])}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- coverage
def route_regex(route):
    route = route.strip()
    route = re.sub(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+", "", route, flags=re.I)
    route = route.split("?")[0].rstrip("/") or "/"
    parts = []
    for seg in route.split("/"):
        if re.fullmatch(r":\w+|\{[^}]+\}|<[^>]+>|\[[^\]]+\]|\*", seg):
            parts.append("[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile("/".join(parts) + "/?")


def is_auth_wall(status, location):
    return status in (401, 403) or (300 <= status < 400 and bool(AUTH_REDIRECT_RE.search(location or "")))


def coverage(har, routes=None, min_urls=20, max_auth_wall=0.5, min_coverage=60.0):
    entries = (har.get("log") or {}).get("entries") or []
    rows = []
    for e in entries:
        req, res = e.get("request", {}), e.get("response", {})
        u = urlparse(req.get("url", ""))
        if not u.netloc:
            continue
        loc = res.get("redirectURL") or next(
            (h.get("value", "") for h in res.get("headers", []) if h.get("name", "").lower() == "location"), "")
        rows.append((u.netloc, u.path or "/", int(res.get("status") or 0), loc))
    if not rows:
        return {"verdict": "UNKNOWN", "total": 0,
                "reasons": ["no requests recorded in HAR (export may be empty; do not treat as a coverage failure)"]}
    host = Counter(r[0] for r in rows).most_common(1)[0][0]
    rows = [r for r in rows if r[0] == host and not r[1].lower().endswith(STATIC_EXT)]
    paths = {r[1] for r in rows}
    # per unique path: walled only if EVERY response to it was a wall (active scans send
    # thousands of requests at a few 401 paths; per-request share would be misleading)
    by_path = {}
    for r in rows:
        by_path.setdefault(r[1], []).append(is_auth_wall(r[2], r[3]))
    walled = sum(1 for v in by_path.values() if all(v))
    share = walled / len(by_path) if by_path else 1.0
    status_mix = Counter(f"{r[2] // 100}xx" for r in rows)
    result = {"host": host, "total": len(rows), "unique_paths": len(paths), "auth_wall_share": share,
              "status_mix": dict(sorted(status_mix.items())), "reasons": []}
    ok_paths = {r[1] for r in rows if not is_auth_wall(r[2], r[3]) and r[2] != 0}
    if routes:
        regs = [route_regex(r) for r in routes]
        hit = [bool(any(rg.fullmatch(p) for p in ok_paths)) for rg in regs]
        result["routes_total"] = len(regs)
        result["routes_hit"] = sum(hit)
        result["pct"] = 100.0 * sum(hit) / len(regs) if regs else 0.0
        result["missed"] = [routes[i] for i, h in enumerate(hit) if not h]
        if result["pct"] < min_coverage:
            result["reasons"].append(f"route coverage {result['pct']:.0f}% < {min_coverage:.0f}%")
    elif len(paths) < min_urls:
        result["reasons"].append(f"only {len(paths)} unique paths reached (< {min_urls})")
    if share > max_auth_wall:
        result["reasons"].append(f"{share:.0%} of unique paths only ever returned 401/403/redirect-to-login (auth likely failed)")
    result["verdict"] = "FAIL" if result["reasons"] else "PASS"
    return result


def render_coverage(c):
    if c.get("total", 0) == 0:
        return "\n".join([say("coverage: UNKNOWN (HAR empty; gate unverified)"), "",
                           "## Coverage (quality gate)", *c["reasons"], ""])
    head = (f"coverage {c['pct']:.0f}% ({c['routes_hit']}/{c['routes_total']} routes)"
            if "pct" in c else f"{c['unique_paths']} unique paths")
    lines = [say(f"coverage: {c['verdict']} {head}, auth-wall {c['auth_wall_share']:.0%}"), "",
             "## Coverage (quality gate)",
             f"- host: {c['host']}; requests (non-static): {c['total']}; status mix: {c['status_mix']}"]
    for r in c["reasons"]:
        lines.append(f"- FAIL reason: {r}")
    if c.get("missed"):
        lines.append("- routes not reached (first 15): " + ", ".join(c["missed"][:15]))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- plan lint
SECRET_KEY_RE = re.compile(r"^\s*-?\s*(password|passwd|secret|token|apikey|api_key|accesstoken)\s*:\s*(.*)$", re.I)
RULE_RE = re.compile(r"^\s*-\s*ruleId\s*:")


def lint_plan(text):
    problems, lines = [], text.splitlines()
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        m = SECRET_KEY_RE.match(re.sub(r"\s#.*$", "", line))
        if m:
            v = m.group(2).strip().strip("'\"")
            if v and not v.startswith("${"):
                problems.append(f"line {n}: literal value for '{m.group(1)}'; use ${{ENV_VAR}}")
    for n, line in enumerate(lines, 1):
        if not RULE_RE.match(line):
            continue
        j, block = n - 2, []
        while j >= 0 and lines[j].lstrip().startswith("#"):
            block.append(lines[j])
            j -= 1
        c = "\n".join(block)
        missing = [name for name, rx in (("reason:", r"reason\s*:\s*\S"),
                                         ("date: YYYY-MM-DD", r"date\s*:\s*\d{4}-\d{2}-\d{2}"),
                                         ("commit: <sha>", r"(?:commit|sha)\s*:\s*[0-9a-f]{7,40}"))
                   if not re.search(rx, c, re.I)]
        if missing:
            problems.append(f"line {n}: alertFilter entry lacks comment(s) above it: {', '.join(missing)}")
    return problems


# ---------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("report", nargs="?")
    ap.add_argument("--har")
    ap.add_argument("--routes", help="file with one route per line (e.g. 'GET /api/users/:id')")
    ap.add_argument("--min-urls", type=int, default=20)
    ap.add_argument("--min-coverage", type=float, default=60.0)
    ap.add_argument("--max-auth-wall", type=float, default=0.5)
    ap.add_argument("--max-urls", type=int, default=3, help="sample URLs shown per alert")
    ap.add_argument("--lint-plan", metavar="ZAP_YAML")
    a = ap.parse_args(argv)

    if a.lint_plan:
        with open(a.lint_plan, encoding="utf-8") as f:
            probs = lint_plan(f.read())
        for p in probs:
            print(say("LINT " + p))
        if not probs:
            print(say("lint: ok"))
        return 1 if probs else 0
    if not a.report:
        ap.error("REPORT.json required")

    with open(a.report, encoding="utf-8") as f:
        by_risk = collect(json.load(f))
    out = []
    if a.har:
        with open(a.har, encoding="utf-8") as f:
            har = json.load(f)
        routes = None
        if a.routes:
            with open(a.routes, encoding="utf-8") as f:
                routes = [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
        out.append(render_coverage(coverage(har, routes, a.min_urls, a.max_auth_wall, a.min_coverage)))
    out.append(render_findings(by_risk, a.max_urls))
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
