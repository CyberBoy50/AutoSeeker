#!/usr/bin/env python3
"""Tests for AutoSeeker — stdlib unittest only.

Covers: planner intent splitting, scope/deny gates, workers against the
local lab app, graph building, budgets, report formats, JWT checks,
the disclaimer banner, and the human-in-the-loop approval gate.

Run:  python test_autoseeker.py        (or: python -m unittest -v test_autoseeker)
"""

from __future__ import annotations

import base64
import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, __file__.rsplit("/", 1)[0])

import autoseeker as auto
from lab_app import LabHandler


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


NONE_TOKEN = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'sub': '1'})}."
HS256_TOKEN = (f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}."
               f"{_b64url({'sub': '1', 'exp': 9999999999})}.sig")


class LabTestCase(unittest.TestCase):
    """Base class that starts the lab app on an ephemeral localhost port."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def next_id(self):
        return auto._finding_counter()


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

class TestPlanner(unittest.TestCase):
    def test_full_assessment_goal_runs_all_intents(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        self.assertEqual([i["id"] for i in intents], auto.INTENT_ORDER)
        self.assertEqual(len(intents), 9)

    def test_single_keyword_selects_only_that_intent(self):
        intents, _ = auto.plan_intents("check for ssti")
        # "check" is a full-assessment word, so use a goal without it:
        intents, _ = auto.plan_intents("probe ssti only")
        self.assertEqual([i["id"] for i in intents], ["ssti"])

    def test_multiple_keywords_select_each_intent(self):
        intents, _ = auto.plan_intents("look for xss and redirect issues")
        self.assertEqual([i["id"] for i in intents], ["xss", "redirect"])

    def test_unknown_goal_falls_back_to_full_default_set(self):
        intents, reason = auto.plan_intents("do something vague please")
        self.assertEqual(len(intents), 9)
        self.assertIn("default", reason)

    def test_intents_run_passive_recon_before_active_probes(self):
        intents, _ = auto.plan_intents("assess the target")
        order = [i["id"] for i in intents]
        self.assertLess(order.index("recon"), order.index("ssti"))
        self.assertLess(order.index("headers"), order.index("xss"))

    def test_each_intent_has_a_reason(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        for intent in intents:
            self.assertTrue(intent["reason"])
            self.assertIn(intent["risk"], ("passive", "active"))


# ---------------------------------------------------------------------------
# Scope / deny gates
# ---------------------------------------------------------------------------

class TestScopeGates(unittest.TestCase):
    def test_localhost_allowed(self):
        target, reason = auto.check_scope("http://localhost:8899")
        self.assertIn("loopback", reason)

    def test_loopback_ip_allowed(self):
        target, _ = auto.check_scope("http://127.0.0.1:8899")
        self.assertEqual(target, "http://127.0.0.1:8899")

    def test_private_ip_denied_by_default(self):
        with self.assertRaises(auto.ScopeDenied) as ctx:
            auto.check_scope("http://192.168.1.5/")
        self.assertIn("private", str(ctx.exception))

    def test_private_ip_allowed_with_flag(self):
        target, reason = auto.check_scope("http://192.168.1.5/",
                                          allow_private=True)
        self.assertIn("private", reason)

    def test_private_ip_allowed_by_explicit_allow(self):
        target, reason = auto.check_scope("http://192.168.1.5/",
                                          allow_list=["192.168.1.5"])
        self.assertIn("allow-listed", reason)

    def test_private_cidr_allowed_by_explicit_allow(self):
        _, reason = auto.check_scope("http://10.0.0.9/",
                                     allow_list=["10.0.0.0/8"])
        self.assertIn("allow-listed", reason)

    def test_public_ip_denied_by_default(self):
        with self.assertRaises(auto.ScopeDenied) as ctx:
            auto.check_scope("http://93.184.216.34/")
        self.assertIn("public", str(ctx.exception))

    def test_public_ip_allowed_by_explicit_allow(self):
        _, reason = auto.check_scope("http://93.184.216.34/",
                                     allow_list=["93.184.216.34"])
        self.assertIn("allow-listed", reason)

    def test_non_http_scheme_denied(self):
        with self.assertRaises(auto.ScopeDenied):
            auto.check_scope("ftp://127.0.0.1/")

    def test_unresolvable_host_denied(self):
        with self.assertRaises(auto.ScopeDenied):
            auto.check_scope("http://nonexistent.invalid/")


# ---------------------------------------------------------------------------
# Workers against the lab app
# ---------------------------------------------------------------------------

class TestWorkers(LabTestCase):
    def test_recon_fingerprints_lab_server(self):
        findings, facts, ev = auto.worker_recon(self.base, 5, self.next_id())
        self.assertEqual(ev["status"], 200)
        self.assertIsNone(ev["error"])
        self.assertEqual(facts[0]["tech"]["server"], "AutoSeekerLab/1.0")
        self.assertTrue(any(link.startswith("/vuln")
                            for link in facts[0]["links"]))

    def test_headers_worker_flags_missing_headers(self):
        findings, facts, _ = auto.worker_headers(self.base, 5, self.next_id())
        titles = [f["title"] for f in findings]
        self.assertIn("Missing Content-Security-Policy", titles)
        self.assertIn("Missing X-Frame-Options", titles)
        self.assertIn("content-security-policy", facts[0]["missing"])

    def test_ssti_worker_detects_vulnerable_endpoint(self):
        findings, facts, ev = auto.worker_ssti(self.base, 5, self.next_id())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "High")
        self.assertIn("SSTI", findings[0]["title"])
        self.assertEqual(findings[0]["endpoint"], "/vuln")
        self.assertIn("49", findings[0]["evidence"]["body_snippet"])
        self.assertTrue(facts[0]["vulnerable"])

    def test_xss_worker_detects_reflection(self):
        findings, facts, _ = auto.worker_xss(self.base, 5, self.next_id())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "High")
        self.assertTrue(facts[0]["raw_script"])

    def test_redirect_worker_detects_open_redirect(self):
        findings, facts, ev = auto.worker_redirect(self.base, 5, self.next_id())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Medium")
        self.assertEqual(ev["status"], 302)
        self.assertTrue(facts[0]["open_redirect"])

    def test_dirlist_worker_detects_listing(self):
        findings, facts, _ = auto.worker_dirlist(self.base, 5, self.next_id())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Medium")
        self.assertTrue(facts[0]["listing"])

    def test_cookie_worker_flags_missing_flags(self):
        findings, facts, _ = auto.worker_cookies(self.base, 5, self.next_id())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Low")
        self.assertIn("secure", findings[0]["title"].lower())

    def test_tls_worker_notes_plain_http(self):
        findings, facts, _ = auto.worker_tls(self.base, 5, self.next_id())
        self.assertEqual(findings[0]["title"], "No TLS — traffic is plain HTTP")
        self.assertFalse(facts[0]["encrypted"])

    def test_fetch_timeout_is_recorded_not_a_crash(self):
        ev = auto.fetch(self.base + "/slow?delay=2", timeout=0.5)
        self.assertIsNone(ev["status"])
        self.assertIsNotNone(ev["error"])
        self.assertIn("Timeout", ev["error"])

    def test_safe_endpoint_is_not_flagged_by_ssti_logic(self):
        ev = auto.fetch(self.base + "/safe?name=%7B%7B7*7%7D%7D", 5)
        self.assertNotIn("Hello 49!", ev["body_snippet"])
        self.assertIn("{{7*7}}", ev["body_snippet"])


class TestJwtWorker(unittest.TestCase):
    def test_none_alg_is_critical(self):
        findings, facts, _ = auto.worker_jwt("http://127.0.0.1:1", 5,
                                             auto._finding_counter(),
                                             token=NONE_TOKEN)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Critical")
        self.assertIn("alg=none", findings[0]["title"])
        self.assertEqual(facts[0]["alg"], "none")

    def test_hs256_token_is_not_flagged(self):
        findings, facts, _ = auto.worker_jwt("http://127.0.0.1:1", 5,
                                             auto._finding_counter(),
                                             token=HS256_TOKEN)
        self.assertEqual(findings, [])
        self.assertEqual(facts[0]["alg"], "HS256")

    def test_no_token_skips_cleanly(self):
        findings, facts, _ = auto.worker_jwt("http://127.0.0.1:1", 5,
                                             auto._finding_counter(),
                                             token=None)
        self.assertEqual(findings, [])
        self.assertTrue(facts[0]["skipped"])

    def test_malformed_token_does_not_crash(self):
        findings, facts, _ = auto.worker_jwt("http://127.0.0.1:1", 5,
                                             auto._finding_counter(),
                                             token="not-a-jwt")
        self.assertEqual(findings, [])


# ---------------------------------------------------------------------------
# Graphs, budgets, reports, end-to-end run
# ---------------------------------------------------------------------------

class TestGraphsAndRun(LabTestCase):
    def test_end_to_end_run_finds_lab_vulns(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("SSTI" in t for t in titles))
        self.assertTrue(any("XSS" in t for t in titles))
        self.assertTrue(any("redirect" in t.lower() for t in titles))
        self.assertTrue(any("Directory listing" in t for t in titles))
        self.assertEqual(result["summary"]["High"], 2)  # SSTI + XSS
        self.assertEqual(result["intents_executed"], 9)
        self.assertEqual(result["intents_skipped"], 0)

    def test_asset_graph_has_host_service_endpoints(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        graph = result["asset_graph"]
        types = {n["type"] for n in graph["nodes"]}
        self.assertIn("host", types)
        self.assertIn("service", types)
        self.assertIn("endpoint", types)
        self.assertIn("tech", types)
        self.assertTrue(any(e["relation"] == "serves"
                            for e in graph["edges"]))

    def test_exploration_graph_links_goal_intent_finding(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        graph = result["exploration_graph"]
        node_types = {n["type"] for n in graph["nodes"]}
        self.assertEqual({"goal", "intent", "fact", "finding"}, node_types)
        relations = {e["relation"] for e in graph["edges"]}
        self.assertIn("spawns", relations)
        self.assertIn("yields", relations)
        self.assertIn("proves", relations)
        # intents ran in planned order
        orders = [n["order"] for n in graph["nodes"]
                  if n["type"] == "intent"]
        self.assertEqual(orders, sorted(orders))

    def test_max_checks_budget_is_enforced(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents, max_checks=2)
        self.assertEqual(result["intents_executed"], 2)
        self.assertEqual(result["intents_skipped"], 7)
        self.assertIn("max-checks", result["budgets"]["budget_note"])

    def test_timeout_budget_is_enforced(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents, timeout=0)
        self.assertEqual(result["intents_executed"], 0)
        self.assertEqual(result["intents_skipped"], 9)
        self.assertIn("time budget", result["budgets"]["budget_note"])

    def test_every_finding_carries_evidence(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        for finding in result["findings"]:
            ev = finding["evidence"]
            self.assertIn("method", ev)
            self.assertIn("url", ev)
            self.assertIn("status", ev)
            self.assertTrue(finding["recommendation"])

    def test_json_report_parses_and_contains_graphs(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        parsed = json.loads(auto.render_json(result))
        self.assertIn("findings", parsed)
        self.assertIn("asset_graph", parsed)
        self.assertIn("exploration_graph", parsed)

    def test_markdown_report_contains_findings_and_disclaimer(self):
        intents, _ = auto.plan_intents("assess the lab web app")
        result = auto.run_assessment("assess the lab web app", self.base,
                                     intents)
        md = auto.render_markdown(result)
        self.assertIn("## Findings", md)
        self.assertIn("SSTI", md)
        self.assertIn("AUTHORIZED USE ONLY", md)
        self.assertIn("## Asset graph", md)
        self.assertIn("## Exploration graph", md)


# ---------------------------------------------------------------------------
# Banner, approval gate, CLI
# ---------------------------------------------------------------------------

class TestBannerAndApproval(unittest.TestCase):
    def test_banner_contains_exact_disclaimer(self):
        self.assertIn("AUTHORIZED USE ONLY", auto.BANNER)
        self.assertIn("PECA 2016", auto.BANNER)
        self.assertIn("DISCLAIMER", auto.DISCLAIMER)

    def test_approval_accepts_only_explicit_yes(self):
        with mock.patch("builtins.input", return_value="y"):
            self.assertTrue(auto.confirm_approval())
        with mock.patch("builtins.input", return_value="yes"):
            self.assertTrue(auto.confirm_approval())
        with mock.patch("builtins.input", return_value="n"):
            self.assertFalse(auto.confirm_approval())
        with mock.patch("builtins.input", return_value=""):
            self.assertFalse(auto.confirm_approval())
        with mock.patch("builtins.input", side_effect=EOFError):
            self.assertFalse(auto.confirm_approval())


class TestCli(LabTestCase):
    def test_plan_declined_runs_no_probes(self):
        with mock.patch("builtins.input", return_value="n"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = auto.main(["plan", "--goal", "assess the lab web app",
                                  "--target", self.base])
        self.assertEqual(code, 3)
        self.assertIn("assess the lab web app", buf.getvalue())

    def test_run_with_yes_returns_zero_and_reports(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = auto.main(["run", "--goal", "assess the lab web app",
                              "--target", self.base, "--yes",
                              "--format", "json"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        # JSON report is the tail of stdout; it must parse.
        parsed = json.loads(out[out.index('{\n  "tool"'):])
        self.assertGreater(len(parsed["findings"]), 0)

    def test_run_scope_denied_returns_two(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = auto.main(["run", "--target", "http://192.168.1.5/",
                              "--yes"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
