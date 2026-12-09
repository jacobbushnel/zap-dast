"""Unit tests for scripts/parse-report.py. Run: python3 -m unittest discover -s tests -v"""
import importlib.util
import io
import json
import os
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
spec = importlib.util.spec_from_file_location(
    "parse_report", os.path.join(HERE, "..", "scripts", "parse-report.py"))
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return json.load(f)


class FindingsTest(unittest.TestCase):
    def setUp(self):
        self.by_risk = pr.collect(load("sample-report.json"))

    def test_counts_by_risk_skip_false_positive(self):
        # Timestamp Disclosure has confidence 0 (false positive) and must be dropped
        self.assertEqual(pr.counts(self.by_risk),
                         {"High": 2, "Medium": 5, "Low": 1, "Informational": 1})
        self.assertNotIn("10096", self.by_risk["Low"])

    def test_grouping_merges_instances(self):
        csp = self.by_risk["Medium"]["10038"]
        self.assertEqual(csp["count"], 4)
        self.assertEqual(len(csp["urls"]), 4)

    def test_html_stripped(self):
        self.assertEqual(self.by_risk["High"]["40018"]["solution"], "Use parameterised queries.")

    def test_render_has_progress_line_hint_and_order(self):
        text = pr.render_findings(self.by_risk)
        self.assertTrue(text.startswith("ZAP | findings: High=2 Medium=5 Low=1 Info=1"))
        self.assertIn("fix: SQL injection: parameterised queries", text)
        self.assertLess(text.index("## High"), text.index("## Medium"))
        self.assertLess(text.index("## Medium"), text.index("## Low"))
        self.assertIn("+1 more URL(s)", text)  # 4 CSP urls, 3 shown
        self.assertIn("params: email, q", text)
        text.encode("ascii")  # progress/summary stays ASCII

    def test_cli_prints_markdown(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = pr.main([os.path.join(FIX, "sample-report.json")])
        self.assertEqual(rc, 0)
        self.assertIn("## High (1 alert types, 2 instances)", buf.getvalue())

    def test_empty_report(self):
        c = pr.counts(pr.collect({"site": []}))
        self.assertEqual(sum(c.values()), 0)


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.har = load("sample-reached.har")

    def test_auth_wall_and_floor(self):
        c = pr.coverage(self.har, None, min_urls=20)
        self.assertEqual(c["host"], "host.docker.internal:3000")
        self.assertEqual(c["total"], 6)          # main.js and other host excluded
        self.assertAlmostEqual(c["auth_wall_share"], 3 / 6)  # 401, 401, 302->/login
        self.assertEqual(c["verdict"], "FAIL")   # too few paths
        self.assertTrue(any("unique paths" in r for r in c["reasons"]))

    def test_route_coverage(self):
        routes = ["GET /rest/products/search", "POST /rest/user/login", "GET /api/Users/:id",
                  "GET /profile", "GET /ftp"]
        c = pr.coverage(self.har, routes, min_coverage=60)
        # reached without auth wall: search, ftp  -> 2/5 = 40%
        self.assertEqual(c["routes_hit"], 2)
        self.assertEqual(c["verdict"], "FAIL")
        self.assertIn("GET /profile", c["missed"])
        out = pr.render_coverage(c)
        self.assertIn("ZAP | coverage: FAIL coverage 40% (2/5 routes)", out)

    def test_pass(self):
        har = {"log": {"entries": [
            {"request": {"url": f"http://h:1/p{i}"}, "response": {"status": 200}} for i in range(25)]}}
        c = pr.coverage(har, None)
        self.assertEqual(c["verdict"], "PASS")

    def test_empty_har(self):
        c = pr.coverage({"log": {"entries": []}})
        self.assertEqual(c["verdict"], "UNKNOWN")
        self.assertIn("coverage: UNKNOWN", pr.render_coverage(c))

    def test_auth_wall_is_per_unique_path(self):
        entries = [{"request": {"url": "http://h:1/ok"}, "response": {"status": 200}}]
        entries += [{"request": {"url": "http://h:1/api/secret"}, "response": {"status": 401}}] * 500
        entries += [{"request": {"url": f"http://h:1/p{i}"}, "response": {"status": 200}} for i in range(25)]
        c = pr.coverage({"log": {"entries": entries}})
        self.assertAlmostEqual(c["auth_wall_share"], 1 / 27)   # 1 walled path of 27, not 500/526
        self.assertEqual(c["verdict"], "PASS")
        entries.append({"request": {"url": "http://h:1/api/secret"}, "response": {"status": 200}})
        self.assertEqual(pr.coverage({"log": {"entries": entries}})["auth_wall_share"], 0.0)

    def test_route_regex(self):
        rg = pr.route_regex("GET /api/users/:id")
        self.assertTrue(rg.fullmatch("/api/users/42"))
        self.assertTrue(pr.route_regex("/a/{x}/b").fullmatch("/a/1/b"))
        self.assertFalse(rg.fullmatch("/api/users"))


class LintTest(unittest.TestCase):
    def test_literal_secret_flagged_env_ok(self):
        bad = "credentials:\n  username: bob\n  password: hunter2\n"
        ok = "credentials:\n  password: ${ZAP_APP_PASS}\n  # password: hunter2\n"
        self.assertEqual(len(pr.lint_plan(bad)), 1)
        self.assertEqual(pr.lint_plan(ok), [])

    def test_alertfilter_needs_justification(self):
        plan = ("alertFilters:\n  - ruleId: 10038\n    newRisk: \"False Positive\"\n")
        self.assertEqual(len(pr.lint_plan(plan)), 1)
        good = ("alertFilters:\n"
                "  # reason: CSP is set by the CDN in prod\n"
                "  # date: 2026-12-08\n"
                "  # commit: 3f9a1c2\n"
                "  - ruleId: 10038\n    newRisk: \"False Positive\"\n")
        self.assertEqual(pr.lint_plan(good), [])
        partial = good.replace("  # commit: 3f9a1c2\n", "")
        self.assertIn("commit", pr.lint_plan(partial)[0])

    def test_bundled_templates_pass_lint(self):
        path = os.path.join(HERE, "..", "skills", "zap-dast", "references", "plan-templates.md")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(pr.lint_plan(text), [])


if __name__ == "__main__":
    unittest.main()
