#!/usr/bin/env python3
"""Scope check for run-scan.sh: prints allowed origins, or BAD lines + exit 4.

usage: scope-check.py PLAN SCOPE_FILE [EXTRA_ALLOWED_HOST ...]
"""
import re, sys
plan, scope_file, *extra = sys.argv[1:]
allowed = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}
try:
    for ln in open(scope_file, encoding="utf-8"):
        h = re.sub(r"\s#.*$|^#.*$", "", ln).strip().lower()
        h = re.sub(r"^https?://", "", h).split("/")[0]
        h = re.sub(r":\d+$", "", h)
        if h:
            allowed.add(h)
except OSError:
    pass
allowed |= {e.strip().lower() for e in extra if e.strip()}

def host_ok(h):
    h = h.lower().strip("[]")
    return h in allowed or h.endswith(".localhost") or h.startswith("127.")

lines = []
for ln in open(plan, encoding="utf-8"):
    ln = re.sub(r"(^|\s)#.*$", "", ln.rstrip("\n"))
    lines.append(ln.replace("\\\\", "\\").replace("\\.", ".").replace("\\Q", "").replace("\\E", ""))
text = "\n".join(lines)

bad, origins = [], []
for m in re.finditer(r"(https?)://(\[[0-9a-fA-F:]+\]|[^\s/'\"\\:?#,\]\}]+)(:\d+)?", text):
    scheme, host, port = m.group(1), m.group(2), m.group(3) or ""
    if "$" in host or "{" in host or "*" in host:
        bad.append(f"host '{host}' is not a literal hostname (variables/wildcards cannot be scope-checked)")
    elif not host_ok(host):
        bad.append(f"host '{host}' is not allowed")
    else:
        o = f"{scheme}://{host}{port}"
        if o not in origins:
            origins.append(o)
for m in re.finditer(r"^\s*-?\s*hostname\s*:\s*['\"]?([^\s'\"]+)", text, re.M):
    if not host_ok(m.group(1)):
        bad.append(f"hostname '{m.group(1)}' is not allowed")
# openapi jobs must pin targetUrl, otherwise the spec's `servers` decides where requests go
blocks = re.split(r"(?m)^(?=\s*-\s*type\s*:)", text)
for b in blocks:
    t = re.match(r"\s*-\s*type\s*:\s*['\"]?([\w-]+)", b)
    if t and t.group(1) == "openapi" and not re.search(r"^\s*targetUrl\s*:\s*\S", b, re.M):
        bad.append("openapi job without targetUrl (spec 'servers' could redirect scanning elsewhere)")
if not origins and not bad:
    bad.append("no target URL found in plan")
if bad:
    for b in sorted(set(bad)):
        print("BAD " + b)
    sys.exit(4)
for o in origins:
    print(o)
