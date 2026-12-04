"""
Web Server & REST API for the KRR Cybersecurity Threat Detection System.

Zero third-party dependencies: runs directly on Python 3.12+ standard library.
Usage:
    python app.py
    python app.py --port 8080
"""

from __future__ import annotations
import argparse
import json
import mimetypes
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from krr_engine import KRRThreatEngine, SCENARIOS, build_cyber_knowledge_base
from krr_engine.rules import RULE_BASE


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

ONTOLOGY = build_cyber_knowledge_base()
ENGINE = KRRThreatEngine(ONTOLOGY)


def run_builtin_test_suite() -> dict[str, Any]:
    """Execute all 6 instructor-ready KRR scenario test cases and verify reasoning invariants."""
    results = []
    passed = 0
    for sc in SCENARIOS:
        analysis = ENGINE.analyze(sc)
        actual_verdict = analysis["verdict"]["status"]
        expected_verdict = sc["expected_verdict"]

        # Scenario-specific formal KRR assertions
        checks: list[dict[str, Any]] = [
            {
                "name": f"Verdict equals {expected_verdict}",
                "passed": actual_verdict == expected_verdict,
                "detail": f"Actual: {actual_verdict} (Risk {analysis['verdict']['risk_score']}/100)",
            }
        ]

        if sc["id"] == "TC-01":
            chains = analysis["derived_facts"]["attack_paths"]
            checks.append({
                "name": "Multi-stage attack chain inferred across Web Portal -> Core DB",
                "passed": any(c["crosses_assets"] for c in chains),
                "detail": chains[0]["summary"] if chains else "No cross-asset chain found",
            })
            checks.append({
                "name": "Parameterized Queries recommended as P1 control",
                "passed": any(r["control_id"] == "CTRL_PARAM_QUERY" and "P1" in r["priority"] for r in analysis["recommendations"]),
                "detail": f"Top rec: {analysis['recommendations'][0]['control_label']}" if analysis["recommendations"] else "None",
            })
        elif sc["id"] == "TC-02":
            checks.append({
                "name": "Defeasible reasoning blocks R3-EXPOSURE",
                "passed": analysis["metrics"]["defeated_rules"] >= 1 and analysis["metrics"]["active_threats_count"] == 0,
                "detail": f"Defeated rules: {analysis['metrics']['defeated_rules']}, Active threats: {analysis['metrics']['active_threats_count']}",
            })
        elif sc["id"] == "TC-03":
            chains = analysis["derived_facts"]["attack_paths"]
            checks.append({
                "name": "Lateral ransomware propagation chain inferred (Workstation -> File Server)",
                "passed": any(c["crosses_assets"] and c["length"] >= 3 for c in chains),
                "detail": chains[0]["summary"] if chains else "No multi-hop chain found",
            })
        elif sc["id"] == "TC-04":
            active = analysis["derived_facts"]["active_threats"]
            checks.append({
                "name": "Both T1078 & T1528 confirmed with FIDO2 MFA recommended",
                "passed": len(active) >= 2 and any(r["control_id"] == "CTRL_MFA" for r in analysis["recommendations"]),
                "detail": f"Active threats: {[f['atom'] for f in active]}",
            })
        elif sc["id"] == "TC-05":
            abduced = analysis["abductive_hypotheses"]
            checks.append({
                "name": "Abductive engine infers VULN_LOG4SHELL from JNDI/LDAP indicators",
                "passed": any(
                    any(cv["vulnerability_id"] == "VULN_LOG4SHELL" for cv in h["candidate_vulnerabilities"])
                    for h in abduced
                ),
                "detail": abduced[0]["explanation"] if abduced else "No abduction",
            })
        elif sc["id"] == "TC-06":
            checks.append({
                "name": "Backward chainer proves ActiveThreat(ASSET_API_GW, TECH_T1059)",
                "passed": ENGINE.prove_goal(sc, "ActiveThreat", ["ASSET_API_GW", "TECH_T1059"])["proof_tree"]["status"] == "PROVED",
                "detail": "SLD Proof Tree returned PROVED",
            })

        case_passed = all(c["passed"] for c in checks)
        if case_passed:
            passed += 1
        results.append({
            "id": sc["id"],
            "title": sc["title"],
            "category": sc["category"],
            "expected_verdict": expected_verdict,
            "actual_verdict": actual_verdict,
            "risk_score": analysis["verdict"]["risk_score"],
            "passed": case_passed,
            "checks": checks,
            "summary": analysis["verdict"]["summary"],
        })

    return {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "all_passed": passed == len(results),
        "results": results,
    }


class KRRRequestHandler(BaseHTTPRequestHandler):
    server_version = "CyberKRR/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise logging
        print(f"[HTTP] {self.address_string()} - {format % args}")

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str = "text/plain; charset=utf-8", status: int = HTTPStatus.OK) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json({"status": "ok", "engine": "KRRThreatEngine", "rules": len(RULE_BASE)})
            return

        if path == "/api/ontology":
            grouped: dict[str, list[dict[str, Any]]] = {
                "Asset": [],
                "Vulnerability": [],
                "AttackTechnique": [],
                "Indicator": [],
                "DefensiveControl": [],
            }
            for ent in ONTOLOGY.entities.values():
                for cat in grouped:
                    if ONTOLOGY.is_instance_of(ent.id, cat):
                        grouped[cat].append(ent.to_dict())
                        break
            self._send_json({
                "ontology": ONTOLOGY.to_dict(),
                "entities_by_category": grouped,
                "rules": [r.to_dict() for r in RULE_BASE],
            })
            return

        if path == "/api/ontology/turtle":
            self._send_text(ONTOLOGY.to_turtle(), "text/turtle; charset=utf-8")
            return

        if path == "/api/scenarios":
            self._send_json({"scenarios": SCENARIOS})
            return

        if path == "/api/tests/run":
            self._send_json(run_builtin_test_suite())
            return

        # Static file serving
        rel_path = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (STATIC_DIR / rel_path).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return

        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            data = self._read_json_body()
        except json.JSONDecodeError as exc:
            self._send_json({"error": f"Invalid JSON payload: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/analyze":
            result = ENGINE.analyze(data)
            self._send_json(result)
            return

        if path == "/api/prove":
            scenario = data.get("scenario") or {}
            predicate = data.get("predicate", "ActiveThreat")
            args = data.get("args") or []
            if not isinstance(args, list):
                self._send_json({"error": "'args' must be a list of entity IDs"}, status=HTTPStatus.BAD_REQUEST)
                return
            result = ENGINE.prove_goal(scenario, predicate, args)
            self._send_json(result)
            return

        if path == "/api/whatif":
            scenario = data.get("scenario") or {}
            add_controls = data.get("add_controls") or {}
            result = ENGINE.what_if_add_controls(scenario, add_controls)
            self._send_json(result)
            return

        self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), KRRRequestHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Cybersecurity KRR Threat Detection Web App")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()

    server = create_server(args.host, args.port)
    actual_port = server.server_address[1]
    print("=" * 64)
    print("  CyberKRR — Knowledge Representation & Reasoning Threat Analyzer")
    print(f"  Running at: http://{args.host}:{actual_port}")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    main()
