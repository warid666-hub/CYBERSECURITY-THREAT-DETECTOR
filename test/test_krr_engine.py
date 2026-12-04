"""
Comprehensive Automated Test Suite for the CyberKRR System.
Tests ontology subsumption, forward/backward/abductive reasoning,
defeasible control overrides, counterfactual simulation, and HTTP endpoints.
"""

from __future__ import annotations
import io
import json
import unittest

from app import KRRRequestHandler, run_builtin_test_suite
from krr_engine import KRRThreatEngine, SCENARIOS, build_cyber_knowledge_base


class TestOntologyAndKRR(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ont = build_cyber_knowledge_base()
        cls.engine = KRRThreatEngine(cls.ont)
        cls.scenarios_by_id = {s["id"]: s for s in SCENARIOS}

    def test_ontology_subsumption_and_inverse_triples(self) -> None:
        self.assertTrue(self.ont.is_subclass_of("InjectionFlaw", "Vulnerability"))
        self.assertTrue(self.ont.is_subclass_of("InjectionFlaw", "CyberEntity"))
        self.assertTrue(self.ont.is_instance_of("VULN_SQLI", "Vulnerability"))
        self.assertTrue(self.ont.is_instance_of("CTRL_PARAM_QUERY", "PreventiveControl"))
        self.assertTrue(self.ont.is_instance_of("CTRL_PARAM_QUERY", "DefensiveControl"))

        # Inverse property materialization: exploits(TECH_T1190, VULN_SQLI) <-> exploitedBy(VULN_SQLI, TECH_T1190)
        inv = self.ont.query(subject="VULN_SQLI", predicate="exploitedBy", obj="TECH_T1190")
        self.assertEqual(len(inv), 1)
        self.assertTrue(inv[0].inferred)

    def test_turtle_export_contains_prefixes_and_triples(self) -> None:
        ttl = self.ont.to_turtle()
        self.assertIn("@prefix cyber:", ttl)
        self.assertIn("cyber:VULN_SQLI a cyber:InjectionFlaw", ttl)
        self.assertIn("cyber:TECH_T1190 cyber:exploits cyber:VULN_SQLI", ttl)

    def test_builtin_six_instructor_scenarios(self) -> None:
        suite = run_builtin_test_suite()
        self.assertTrue(suite["all_passed"], msg=json.dumps(suite, indent=2))
        self.assertEqual(suite["total"], 6)
        self.assertEqual(suite["passed"], 6)

    def test_defeasible_non_monotonic_override_in_tc02(self) -> None:
        res = self.engine.analyze(self.scenarios_by_id["TC-02"])
        self.assertEqual(res["verdict"]["status"], "MITIGATED_LOW_RISK")
        self.assertEqual(res["metrics"]["active_threats_count"], 0)
        self.assertGreaterEqual(res["metrics"]["defeated_rules"], 1)
        # Backward chainer should explicitly report DEFEATED for ActiveThreat
        proof = self.engine.prove_goal(self.scenarios_by_id["TC-02"], "ActiveThreat", ["ASSET_WEB_PORTAL", "TECH_T1190"])
        self.assertEqual(proof["proof_tree"]["status"], "DEFEATED")

    def test_backward_chaining_proved_and_failed_cases(self) -> None:
        tc01 = self.scenarios_by_id["TC-01"]
        proved = self.engine.prove_goal(tc01, "ActiveThreat", ["ASSET_WEB_PORTAL", "TECH_T1190"])
        self.assertEqual(proved["proof_tree"]["status"], "PROVED")

        rec_proved = self.engine.prove_goal(tc01, "RecommendControl", ["ASSET_WEB_PORTAL", "CTRL_PARAM_QUERY"])
        self.assertEqual(rec_proved["proof_tree"]["status"], "PROVED")

        failed = self.engine.prove_goal(tc01, "ActiveThreat", ["ASSET_API_GW", "TECH_T1486"])
        self.assertEqual(failed["proof_tree"]["status"], "FAILED")

    def test_counterfactual_whatif_simulation(self) -> None:
        tc06 = self.scenarios_by_id["TC-06"]
        sim = self.engine.what_if_add_controls(tc06, {"ASSET_API_GW": ["CTRL_PATCH_LOG4J", "CTRL_EGRESS_FILTER"]})
        self.assertEqual(sim["baseline_verdict"]["status"], "CRITICAL_INCIDENT")
        self.assertEqual(sim["simulated_verdict"]["status"], "MITIGATED_LOW_RISK")
        self.assertLess(sim["risk_delta"], 0)
        self.assertEqual(sim["active_threats_after"], 0)


class _MockSocket:
    """In-memory socket wrapper to test KRRRequestHandler without requiring TCP port binding."""
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        pass


class TestHTTPServerAPI(unittest.TestCase):
    def _dispatch(self, method: str, path: str, body: dict | None = None) -> tuple[int, str]:
        payload = json.dumps(body).encode("utf-8") if body is not None else b""
        headers = f"Host: localhost\r\nContent-Length: {len(payload)}\r\n"
        if body is not None:
            headers += "Content-Type: application/json\r\n"
        raw = f"{method} {path} HTTP/1.1\r\n{headers}\r\n".encode("utf-8") + payload
        sock = _MockSocket(raw)
        KRRRequestHandler(sock, ("127.0.0.1", 0), None)
        response_raw = sock._wfile.getvalue().decode("utf-8", errors="replace")
        head, _, resp_body = response_raw.partition("\r\n\r\n")
        status_code = int(head.splitlines()[0].split()[1])
        return status_code, resp_body

    def _get_json(self, path: str) -> dict:
        status, body = self._dispatch("GET", path)
        self.assertEqual(status, 200)
        return json.loads(body)

    def _post_json(self, path: str, payload: dict) -> dict:
        status, body = self._dispatch("POST", path, payload)
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_static_ui_and_api_endpoints(self) -> None:
        status, html = self._dispatch("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("CyberKRR Threat Detection System", html)
        self.assertIn("logo.svg", html)

        logo_status, logo_svg = self._dispatch("GET", "/logo.svg")
        self.assertEqual(logo_status, 200)
        self.assertIn("<svg", logo_svg)

        health = self._get_json("/api/health")
        self.assertEqual(health["status"], "ok")

        ont = self._get_json("/api/ontology")
        self.assertGreaterEqual(ont["ontology"]["triple_count"], 50)

        scenarios = self._get_json("/api/scenarios")["scenarios"]
        self.assertEqual(len(scenarios), 6)

        analyzed = self._post_json("/api/analyze", scenarios[0])
        self.assertEqual(analyzed["verdict"]["status"], "CRITICAL_INCIDENT")

        proved = self._post_json("/api/prove", {
            "scenario": scenarios[0],
            "predicate": "ActiveThreat",
            "args": ["ASSET_WEB_PORTAL", "TECH_T1190"],
        })
        self.assertEqual(proved["proof_tree"]["status"], "PROVED")

        whatif = self._post_json("/api/whatif", {
            "scenario": scenarios[0],
            "add_controls": {"ASSET_WEB_PORTAL": ["CTRL_PARAM_QUERY"]},
        })
        self.assertLess(whatif["risk_delta"], 0)

        suite = self._get_json("/api/tests/run")
        self.assertTrue(suite["all_passed"])


if __name__ == "__main__":
    unittest.main()
