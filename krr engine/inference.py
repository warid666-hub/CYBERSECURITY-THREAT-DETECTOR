"""
Symbolic KRR Inference Engine for Cybersecurity Threat Analysis.

Implements:
1. Forward-Chaining Fixpoint Reasoning (with defeasible negation & derivation trace)
2. Backward-Chaining Goal Prover (SLD-resolution style proof trees)
3. Abductive Reasoning (indicator observations -> likely root-cause vulnerabilities)
4. Counterfactual "What-If" Simulation (evaluate impact of adding defensive controls)
"""

from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from .ontology import Ontology
from .rules import RULE_BASE, RULES_BY_ID


@dataclass
class DerivedFact:
    predicate: str
    args: tuple[str, ...]
    confidence: float
    rule_id: str
    explanation: str
    premises: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, tuple[str, ...]]:
        return (self.predicate, self.args)

    def format_atom(self) -> str:
        return f"{self.predicate}({', '.join(self.args)})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "atom": self.format_atom(),
            "predicate": self.predicate,
            "args": list(self.args),
            "confidence": round(self.confidence, 3),
            "rule_id": self.rule_id,
            "explanation": self.explanation,
            "premises": list(self.premises),
        }


@dataclass
class DerivationStep:
    step: int
    rule_id: str
    rule_name: str
    fol_formula: str
    matched_premises: list[str]
    conclusion: str
    confidence: float
    explanation: str
    status: str = "FIRED"  # FIRED or DEFEATED

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "fol_formula": self.fol_formula,
            "matched_premises": self.matched_premises,
            "conclusion": self.conclusion,
            "confidence": round(self.confidence, 3),
            "explanation": self.explanation,
            "status": self.status,
        }


class KRRThreatEngine:
    """
    Core Knowledge Representation & Reasoning engine operating on the Cybersecurity Ontology.
    """

    def __init__(self, ontology: Ontology) -> None:
        self.ontology = ontology

    # ------------------------------------------------------------------
    # Helper Lookups over Ontology Triples
    # ------------------------------------------------------------------
    def _entity_label(self, eid: str) -> str:
        ent = self.ontology.entities.get(eid)
        return ent.label if ent else eid

    def _related(self, subject: str | None, predicate: str, obj: str | None) -> list[tuple[str, str]]:
        return [(t.subject, t.object) for t in self.ontology.query(subject=subject, predicate=predicate, obj=obj)]

    def _normalize_scenario(self, scenario: dict[str, Any]) -> dict[str, Any]:
        """Validate and normalize scenario inputs against known ontology entities."""
        asset_vulns: dict[str, list[str]] = {}
        for asset, vulns in (scenario.get("asset_vulnerabilities") or {}).items():
            if asset in self.ontology.entities:
                asset_vulns[asset] = [v for v in dict.fromkeys(vulns) if v in self.ontology.entities]

        observed_inds: dict[str, list[str]] = {}
        for asset, inds in (scenario.get("observed_indicators") or {}).items():
            if asset in self.ontology.entities:
                observed_inds[asset] = [i for i in dict.fromkeys(inds) if i in self.ontology.entities]

        active_ctrls: dict[str, list[str]] = {}
        for asset, ctrls in (scenario.get("active_controls") or {}).items():
            if asset in self.ontology.entities:
                active_ctrls[asset] = [c for c in dict.fromkeys(ctrls) if c in self.ontology.entities]

        links: list[tuple[str, str]] = []
        seen_links: set[tuple[str, str]] = set()
        for pair in scenario.get("network_links") or []:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                a1, a2 = pair[0], pair[1]
                if a1 in self.ontology.entities and a2 in self.ontology.entities and a1 != a2:
                    if (a1, a2) not in seen_links:
                        seen_links.add((a1, a2))
                        links.append((a1, a2))

        return {
            "id": scenario.get("id", "CUSTOM"),
            "title": scenario.get("title", "Custom Threat Analysis Scenario"),
            "asset_vulnerabilities": asset_vulns,
            "observed_indicators": observed_inds,
            "active_controls": active_ctrls,
            "network_links": links,
        }

    # ------------------------------------------------------------------
    # 1. FORWARD-CHAINING INFERENCE ENGINE (Fixpoint + Defeasible Rules)
    # ------------------------------------------------------------------
    def analyze(self, scenario: dict[str, Any]) -> dict[str, Any]:
        norm = self._normalize_scenario(scenario)
        working_memory: dict[tuple[str, tuple[str, ...]], DerivedFact] = {}
        trace: list[DerivationStep] = []
        defeated_events: list[dict[str, Any]] = []
        step_counter = 0

        def assert_fact(
            predicate: str,
            args: tuple[str, ...],
            confidence: float,
            rule_id: str,
            explanation: str,
            premises: list[str],
        ) -> bool:
            nonlocal step_counter
            key = (predicate, args)
            if key in working_memory:
                return False
            fact = DerivedFact(predicate, args, confidence, rule_id, explanation, premises)
            working_memory[key] = fact
            if rule_id != "ASSERTED":
                step_counter += 1
                rule = RULES_BY_ID[rule_id]
                trace.append(
                    DerivationStep(
                        step=step_counter,
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        fol_formula=rule.fol_formula,
                        matched_premises=premises,
                        conclusion=fact.format_atom(),
                        confidence=confidence,
                        explanation=explanation,
                        status="FIRED",
                    )
                )
            return True

        # --- Seed ABox Working Memory (Asserted Case Facts) ---
        active_assets: set[str] = set()
        for a, vs in norm["asset_vulnerabilities"].items():
            active_assets.add(a)
            for v in vs:
                assert_fact("hasVulnerability", (a, v), 1.0, "ASSERTED",
                            f"{self._entity_label(a)} has vulnerability {self._entity_label(v)}.", [])

        for a, inds in norm["observed_indicators"].items():
            active_assets.add(a)
            for i in inds:
                conf = float(self.ontology.entities[i].attributes.get("confidence", 0.8))
                assert_fact("observedIndicator", (a, i), conf, "ASSERTED",
                            f"Observed indicator {self._entity_label(i)} on {self._entity_label(a)}.", [])

        for a, ctrls in norm["active_controls"].items():
            active_assets.add(a)
            for c in ctrls:
                assert_fact("implementedOn", (c, a), 1.0, "ASSERTED",
                            f"Control {self._entity_label(c)} is active on {self._entity_label(a)}.", [])

        for a1, a2 in norm["network_links"]:
            active_assets.update([a1, a2])
            assert_fact("connectedTo", (a1, a2), 1.0, "ASSERTED",
                            f"{self._entity_label(a1)} has network connectivity to {self._entity_label(a2)}.", [])

        # --- Rule R1: Ontological Inheritance Closure for active assets/entities ---
        for a in sorted(active_assets):
            ent = self.ontology.entities[a]
            ancestors = self.ontology.get_ancestors(ent.class_id)
            if len(ancestors) > 1:
                assert_fact(
                    "instanceOf",
                    (a, "Asset"),
                    1.0,
                    "R1-ONTOLOGY",
                    f"{ent.label} inherits Asset taxonomy via {ent.class_id} ⊑ {' ⊑ '.join(ancestors[1:])}.",
                    [f"directType({a}, {ent.class_id})", f"subClassOf({ent.class_id}, Asset)"],
                )

        # --- Rule R2: Defensive Control Mitigation Coverage ---
        mitigated_vulns: dict[tuple[str, str], list[str]] = {}
        countered_techs: dict[tuple[str, str], list[str]] = {}

        for a, ctrls in norm["active_controls"].items():
            for c in ctrls:
                is_blocking_ctrl = (
                    self.ontology.is_instance_of(c, "PreventiveControl")
                    or self.ontology.is_instance_of(c, "CorrectiveControl")
                )
                ctrl_eff = float(self.ontology.entities[c].attributes.get("effectiveness", 0.85))
                if is_blocking_ctrl:
                    for _, v in self._related(c, "mitigates", None):
                        if ( "hasVulnerability", (a, v) ) in working_memory:
                            mitigated_vulns.setdefault((a, v), []).append(c)
                            assert_fact(
                                "MitigatedVulnerability",
                                (a, v, c),
                                ctrl_eff,
                                "R2-MITIGATION",
                                (
                                    f"Control {self._entity_label(c)} ({self.ontology.entities[c].class_id}) "
                                    f"mitigates {self._entity_label(v)} on {self._entity_label(a)}."
                                ),
                                [f"hasVulnerability({a}, {v})", f"implementedOn({c}, {a})", f"mitigates({c}, {v})"],
                            )
                    for _, t in self._related(c, "counters", None):
                        countered_techs.setdefault((a, t), []).append(c)
                        assert_fact(
                            "CounteredTechnique",
                            (a, t, c),
                            ctrl_eff,
                            "R2-MITIGATION",
                            f"Control {self._entity_label(c)} actively counters {self._entity_label(t)} on {self._entity_label(a)}.",
                            [f"implementedOn({c}, {a})", f"counters({c}, {t})"],
                        )

        # --- Rule R3: Defeasible Attack Surface Exposure (Non-Monotonic) ---
        for (pred, args), fact in list(working_memory.items()):
            if pred != "hasVulnerability":
                continue
            a, v = args
            cvss = float(self.ontology.entities[v].attributes.get("cvss", 7.5))
            vuln_weight = min(1.0, cvss / 10.0)
            for t, _ in self._related(None, "exploits", v):
                mitigating_ctrls = mitigated_vulns.get((a, v), [])
                countering_ctrls = countered_techs.get((a, t), [])
                blocking = list(dict.fromkeys(mitigating_ctrls + countering_ctrls))
                if blocking:
                    step_counter += 1
                    rule = RULES_BY_ID["R3-EXPOSURE"]
                    blocker_names = ", ".join(self._entity_label(c) for c in blocking)
                    msg = (
                        f"DEFEATED R3-EXPOSURE: {self._entity_label(a)} has {self._entity_label(v)} "
                        f"(exploitable by {self._entity_label(t)}), but active control(s) [{blocker_names}] "
                        f"block exploitation via non-monotonic negation-as-failure."
                    )
                    trace.append(
                        DerivationStep(
                            step=step_counter,
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            fol_formula=rule.fol_formula,
                            matched_premises=[f"hasVulnerability({a}, {v})", f"exploits({t}, {v})"],
                            conclusion=f"BLOCKED: ExposedTo({a}, {t})",
                            confidence=0.0,
                            explanation=msg,
                            status="DEFEATED",
                        )
                    )
                    defeated_events.append({
                        "asset": a,
                        "vulnerability": v,
                        "technique": t,
                        "blocked_by": blocking,
                        "explanation": msg,
                    })
                else:
                    assert_fact(
                        "ExposedTo",
                        (a, t),
                        vuln_weight,
                        "R3-EXPOSURE",
                        (
                            f"{self._entity_label(a)} is exposed to {self._entity_label(t)} via unmitigated "
                            f"{self._entity_label(v)} (CVSS {cvss})."
                        ),
                        [
                            f"hasVulnerability({a}, {v})",
                            f"exploits({t}, {v})",
                            f"¬MitigatedVulnerability({a}, {v})",
                        ],
                    )

        # --- Rule R4: Indicator-Driven Technique Hypothesis (Noisy-OR Certainty) ---
        tech_evidence: dict[tuple[str, str], list[tuple[str, float]]] = {}
        for a, inds in norm["observed_indicators"].items():
            for i in inds:
                ind_conf = float(self.ontology.entities[i].attributes.get("confidence", 0.8))
                for t, _ in self._related(None, "exhibitsIndicator", i):
                    tech_evidence.setdefault((a, t), []).append((i, ind_conf))

        for (a, t), ev_list in sorted(tech_evidence.items()):
            # Non-monotonic defense check: if active preventive/corrective control counters technique t on asset a,
            # the observed probe is neutralized rather than escalated to an unmitigated SuspectedTechnique.
            countering_ctrls = countered_techs.get((a, t), [])
            if countering_ctrls:
                step_counter += 1
                rule = RULES_BY_ID["R4-INDICATOR"]
                blocker_names = ", ".join(self._entity_label(c) for c in countering_ctrls)
                msg = (
                    f"DEFEATED R4-INDICATOR: Telemetry on {self._entity_label(a)} matched {self._entity_label(t)}, "
                    f"but active control(s) [{blocker_names}] counter this technique."
                )
                trace.append(
                    DerivationStep(
                        step=step_counter,
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        fol_formula=rule.fol_formula,
                        matched_premises=[f"observedIndicator({a}, {i})" for i, _ in ev_list],
                        conclusion=f"NEUTRALIZED: SuspectedTechnique({a}, {t})",
                        confidence=0.0,
                        explanation=msg,
                        status="DEFEATED",
                    )
                )
                continue

            # Noisy-OR certainty combination across independent indicators
            complement_prod = 1.0
            premises = []
            ind_names = []
            for i, cf in ev_list:
                complement_prod *= (1.0 - cf)
                premises.append(f"observedIndicator({a}, {i})")
                premises.append(f"exhibitsIndicator({t}, {i})")
                ind_names.append(self._entity_label(i))
            combined_cf = 1.0 - complement_prod
            assert_fact(
                "SuspectedTechnique",
                (a, t),
                combined_cf,
                "R4-INDICATOR",
                (
                    f"{self._entity_label(t)} is hypothesized on {self._entity_label(a)} "
                    f"(CF={combined_cf:.2f}) from indicator(s): {', '.join(ind_names)}."
                ),
                premises,
            )

        # --- Rule R5: Active Threat Convergence (ExposedTo ∧ SuspectedTechnique) ---
        for (pred, args), exp_fact in list(working_memory.items()):
            if pred != "ExposedTo":
                continue
            a, t = args
            susp_fact = working_memory.get(("SuspectedTechnique", (a, t)))
            if susp_fact:
                crit_w = float(self.ontology.entities[a].attributes.get("criticality_weight", 0.8))
                threat_cf = min(0.99, (0.45 * exp_fact.confidence + 0.55 * susp_fact.confidence) * (0.85 + 0.15 * crit_w))
                assert_fact(
                    "ActiveThreat",
                    (a, t),
                    threat_cf,
                    "R5-ACTIVE-THREAT",
                    (
                        f"CONFIRMED ACTIVE THREAT: {self._entity_label(a)} is both exposed to "
                        f"{self._entity_label(t)} AND exhibits matching telemetry indicators (CF={threat_cf:.2f})."
                    ),
                    [f"ExposedTo({a}, {t})", f"SuspectedTechnique({a}, {t})"],
                )

        # --- Rule R6: Multi-Stage Kill-Chain & Lateral Propagation (Fixpoint) ---
        def technique_risk_state(a: str, t: str) -> tuple[str, float] | None:
            if ("ActiveThreat", (a, t)) in working_memory:
                return ("ACTIVE", working_memory[("ActiveThreat", (a, t))].confidence)
            if ("ExposedTo", (a, t)) in working_memory:
                return ("EXPOSED", working_memory[("ExposedTo", (a, t))].confidence)
            if ("SuspectedTechnique", (a, t)) in working_memory:
                return ("SUSPECTED", working_memory[("SuspectedTechnique", (a, t))].confidence)
            return None

        # Fixpoint loop over attack-chain edges
        changed = True
        chain_edges: list[dict[str, Any]] = []
        while changed:
            changed = False
            for a1 in sorted(active_assets):
                for t1 in [eid for eid, e in self.ontology.entities.items() if self.ontology.is_instance_of(eid, "AttackTechnique")]:
                    st1 = technique_risk_state(a1, t1)
                    if not st1:
                        continue
                    # Can propagate locally (a1 -> a1) or laterally (a1 -> a2 via connectedTo)
                    targets = [a1] + [a2 for (src, a2) in norm["network_links"] if src == a1]
                    for _, t2 in self._related(t1, "precedes", None):
                        for a2 in targets:
                            st2 = technique_risk_state(a2, t2)
                            if not st2:
                                continue
                            # At least one node should be ACTIVE or EXPOSED to avoid weak pure-indicator noise chains
                            if st1[0] == "SUSPECTED" and st2[0] == "SUSPECTED":
                                continue
                            chain_cf = min(0.99, (st1[1] + st2[1]) / 2.0)
                            mode = "Lateral Propagation" if a1 != a2 else "Local Kill-Chain Escalation"
                            premises = [
                                f"{'ActiveThreat' if st1[0]=='ACTIVE' else 'ExposedTo' if st1[0]=='EXPOSED' else 'SuspectedTechnique'}({a1}, {t1})",
                                f"precedes({t1}, {t2})",
                                f"{'ActiveThreat' if st2[0]=='ACTIVE' else 'ExposedTo' if st2[0]=='EXPOSED' else 'SuspectedTechnique'}({a2}, {t2})",
                            ]
                            if a1 != a2:
                                premises.append(f"connectedTo({a1}, {a2})")
                            added = assert_fact(
                                "AttackChainStep",
                                (a1, t1, a2, t2),
                                chain_cf,
                                "R6-KILL-CHAIN",
                                (
                                    f"{mode}: {self._entity_label(t1)} on {self._entity_label(a1)} "
                                    f"enables {self._entity_label(t2)} on {self._entity_label(a2)}."
                                ),
                                premises,
                            )
                            if added:
                                changed = True
                                chain_edges.append({
                                    "from_asset": a1,
                                    "from_technique": t1,
                                    "to_asset": a2,
                                    "to_technique": t2,
                                    "mode": mode,
                                    "confidence": round(chain_cf, 3),
                                })

        # Extract full multi-hop attack paths for clear UI presentation
        attack_paths = self._extract_attack_paths(chain_edges)

        # --- Rule R7: Defensive Control Gap Analysis & Ranked Recommendations ---
        recommendations = self._compute_recommendations(norm, working_memory, assert_fact)

        # --- Rule R8: Incident Severity Classification & Decision ---
        verdict = self._classify_verdict(norm, working_memory, defeated_events, recommendations, attack_paths, assert_fact)

        # --- Abductive Hypotheses (Always compute if indicators exist without matching vuln) ---
        abductive_hypotheses = self.abduce(norm)

        # --- Build Visual Knowledge & Inference Graph ---
        graph = self._build_inference_graph(norm, working_memory, defeated_events, chain_edges, recommendations)

        return {
            "scenario": norm,
            "verdict": verdict,
            "derived_facts": {
                "active_threats": [f.to_dict() for f in working_memory.values() if f.predicate == "ActiveThreat"],
                "exposed_techniques": [f.to_dict() for f in working_memory.values() if f.predicate == "ExposedTo"],
                "suspected_techniques": [f.to_dict() for f in working_memory.values() if f.predicate == "SuspectedTechnique"],
                "mitigated_vulnerabilities": [f.to_dict() for f in working_memory.values() if f.predicate == "MitigatedVulnerability"],
                "attack_chain_steps": chain_edges,
                "attack_paths": attack_paths,
            },
            "defeated_exposures": defeated_events,
            "recommendations": recommendations,
            "abductive_hypotheses": abductive_hypotheses,
            "derivation_trace": [s.to_dict() for s in trace],
            "graph": graph,
            "metrics": {
                "total_steps_fired": sum(1 for s in trace if s.status == "FIRED"),
                "defeated_rules": sum(1 for s in trace if s.status == "DEFEATED"),
                "active_threats_count": sum(1 for f in working_memory.values() if f.predicate == "ActiveThreat"),
                "exposed_count": sum(1 for f in working_memory.values() if f.predicate == "ExposedTo"),
                "suspected_count": sum(1 for f in working_memory.values() if f.predicate == "SuspectedTechnique"),
                "attack_chains_count": len(attack_paths),
                "recommendations_count": len(recommendations),
            },
        }

    def _extract_attack_paths(self, chain_edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Assemble maximal connected attack paths from R6 chain edges."""
        if not chain_edges:
            return []
        nodes = set()
        outgoing: dict[tuple[str, str], list[tuple[str, str]]] = {}
        incoming_count: dict[tuple[str, str], int] = {}
        for e in chain_edges:
            u = (e["from_asset"], e["from_technique"])
            v = (e["to_asset"], e["to_technique"])
            nodes.add(u)
            nodes.add(v)
            outgoing.setdefault(u, []).append(v)
            incoming_count[v] = incoming_count.get(v, 0) + 1
            incoming_count.setdefault(u, 0)

        starts = [n for n in nodes if incoming_count.get(n, 0) == 0] or list(nodes)
        paths: list[list[tuple[str, str]]] = []

        def dfs(curr: tuple[str, str], path: list[tuple[str, str]]) -> None:
            nxts = [nxt for nxt in outgoing.get(curr, []) if nxt not in path]
            if not nxts:
                if len(path) >= 2:
                    paths.append(list(path))
                return
            for nxt in nxts:
                path.append(nxt)
                dfs(nxt, path)
                path.pop()

        for s in sorted(starts):
            dfs(s, [s])

        formatted = []
        for idx, p in enumerate(paths, start=1):
            formatted.append({
                "path_id": f"CHAIN-{idx:02d}",
                "length": len(p),
                "crosses_assets": len({a for a, _ in p}) > 1,
                "steps": [
                    {
                        "asset_id": a,
                        "asset_label": self._entity_label(a),
                        "technique_id": t,
                        "technique_label": self._entity_label(t),
                    }
                    for a, t in p
                ],
                "summary": " → ".join(f"{self._entity_label(t)} [{self._entity_label(a)}]" for a, t in p),
            })
        return formatted

    def _compute_recommendations(
        self,
        norm: dict[str, Any],
        working_memory: dict[tuple[str, tuple[str, ...]], DerivedFact],
        assert_fact: Any,
    ) -> list[dict[str, Any]]:
        """Rule R7: Find missing controls that resolve active threats, exposures, or suspected techniques."""
        # Collect (asset, control) -> impact details
        candidates: dict[tuple[str, str], dict[str, Any]] = {}

        def ensure_cand(asset: str, ctrl: str) -> dict[str, Any]:
            if (asset, ctrl) not in candidates:
                c_ent = self.ontology.entities[ctrl]
                candidates[(asset, ctrl)] = {
                    "asset_id": asset,
                    "asset_label": self._entity_label(asset),
                    "control_id": ctrl,
                    "control_label": c_ent.label,
                    "control_class": c_ent.class_id,
                    "nist": c_ent.attributes.get("nist", ""),
                    "effectiveness": float(c_ent.attributes.get("effectiveness", 0.85)),
                    "blocks_vulnerabilities": set(),
                    "counters_techniques": set(),
                    "monitors_indicators": set(),
                    "resolves_active_threats": set(),
                    "score": 0.0,
                }
            return candidates[(asset, ctrl)]

        # Check vulnerabilities on assets
        for (pred, args), _ in list(working_memory.items()):
            if pred == "hasVulnerability":
                a, v = args
                # Only recommend if not already mitigated on a
                if any(f.predicate == "MitigatedVulnerability" and f.args[:2] == (a, v) for f in working_memory.values()):
                    continue
                for c, _ in self._related(None, "mitigates", v):
                    if ("implementedOn", (c, a)) not in working_memory:
                        rec = ensure_cand(a, c)
                        rec["blocks_vulnerabilities"].add(v)

            elif pred in ("ActiveThreat", "ExposedTo", "SuspectedTechnique"):
                a, t = args
                for c, _ in self._related(None, "counters", t):
                    if ("implementedOn", (c, a)) not in working_memory:
                        rec = ensure_cand(a, c)
                        rec["counters_techniques"].add(t)
                        if pred == "ActiveThreat":
                            rec["resolves_active_threats"].add(t)

            elif pred == "observedIndicator":
                a, i = args
                for c, _ in self._related(None, "monitors", i):
                    if ("implementedOn", (c, a)) not in working_memory:
                        rec = ensure_cand(a, c)
                        rec["monitors_indicators"].add(i)

        ranked: list[dict[str, Any]] = []
        for (a, c), info in candidates.items():
            # Only recommend controls that actually counter/mitigate/monitor something actionable
            active_hits = len(info["resolves_active_threats"])
            vuln_hits = len(info["blocks_vulnerabilities"])
            tech_hits = len(info["counters_techniques"])
            ind_hits = len(info["monitors_indicators"])
            if active_hits + vuln_hits + tech_hits + ind_hits == 0:
                continue

            score = (
                active_hits * 4.0
                + vuln_hits * 2.5
                + tech_hits * 1.8
                + ind_hits * 0.9
            ) * info["effectiveness"]

            priority = "P1 - IMMEDIATE" if active_hits > 0 else ("P2 - HIGH" if vuln_hits > 0 or tech_hits > 0 else "P3 - DETECTIVE")
            reasons = []
            if info["resolves_active_threats"]:
                reasons.append("neutralizes active threat(s): " + ", ".join(self._entity_label(t) for t in sorted(info["resolves_active_threats"])))
            if info["blocks_vulnerabilities"]:
                reasons.append("mitigates vulnerability: " + ", ".join(self._entity_label(v) for v in sorted(info["blocks_vulnerabilities"])))
            if info["counters_techniques"]:
                reasons.append("counters technique(s): " + ", ".join(self._entity_label(t) for t in sorted(info["counters_techniques"])))
            if info["monitors_indicators"]:
                reasons.append("monitors indicator(s): " + ", ".join(self._entity_label(i) for i in sorted(info["monitors_indicators"])))

            explanation = f"Deploy {info['control_label']} on {info['asset_label']} — " + "; ".join(reasons) + "."
            premises = [f"¬implementedOn({c}, {a})"] + [f"threatTarget({a}, {t})" for t in sorted(info["counters_techniques"])]
            assert_fact(
                "RecommendControl",
                (a, c, priority),
                min(0.99, info["effectiveness"]),
                "R7-DEFENSE-REC",
                explanation,
                premises[:4],
            )
            ranked.append({
                "asset_id": a,
                "asset_label": info["asset_label"],
                "control_id": c,
                "control_label": info["control_label"],
                "control_class": info["control_class"],
                "nist": info["nist"],
                "priority": priority,
                "score": round(score, 2),
                "effectiveness": info["effectiveness"],
                "blocks_vulnerabilities": sorted(info["blocks_vulnerabilities"]),
                "counters_techniques": sorted(info["counters_techniques"]),
                "monitors_indicators": sorted(info["monitors_indicators"]),
                "explanation": explanation,
            })

        ranked.sort(key=lambda r: (-r["score"], r["asset_id"], r["control_id"]))
        return ranked

    def _classify_verdict(
        self,
        norm: dict[str, Any],
        working_memory: dict[tuple[str, tuple[str, ...]], DerivedFact],
        defeated_events: list[dict[str, Any]],
        recommendations: list[dict[str, Any]],
        attack_paths: list[dict[str, Any]],
        assert_fact: Any,
    ) -> dict[str, Any]:
        active = [f for f in working_memory.values() if f.predicate == "ActiveThreat"]
        exposed = [f for f in working_memory.values() if f.predicate == "ExposedTo"]
        suspected = [f for f in working_memory.values() if f.predicate == "SuspectedTechnique"]
        mitigated = [f for f in working_memory.values() if f.predicate == "MitigatedVulnerability"]

        if active:
            status = "CRITICAL_INCIDENT"
            label = "CRITICAL INCIDENT DETECTED"
            top_cf = max(f.confidence for f in active)
            risk_score = min(100, int(75 + 20 * top_cf + min(5, len(attack_paths) * 3)))
            summary = (
                f"Confirmed {len(active)} active threat(s) where unmitigated vulnerabilities coincide with "
                f"observed attack indicators"
                + (f", forming {len(attack_paths)} multi-stage attack chain(s)." if attack_paths else ".")
            )
            premises = [f.format_atom() for f in active[:3]]
        elif exposed:
            status = "HIGH_EXPOSURE"
            label = "HIGH UNMITIGATED EXPOSURE"
            top_cf = max(f.confidence for f in exposed)
            risk_score = min(84, int(55 + 25 * top_cf))
            summary = (
                f"Detected {len(exposed)} unmitigated attack exposure(s) across enterprise assets. "
                "No matching active indicators confirmed yet, but immediate preventive hardening is required."
            )
            premises = [f.format_atom() for f in exposed[:3]]
        elif suspected:
            status = "SUSPICIOUS_ACTIVITY"
            label = "SUSPICIOUS ACTIVITY (ABDUCTION REQUIRED)"
            top_cf = max(f.confidence for f in suspected)
            risk_score = min(69, int(40 + 25 * top_cf))
            summary = (
                f"Observed telemetry maps to {len(suspected)} suspected attack technique(s), "
                "though no confirmed vulnerability exposure is currently asserted. Inspect abducted root causes."
            )
            premises = [f.format_atom() for f in suspected[:3]]
        elif mitigated or defeated_events:
            status = "MITIGATED_LOW_RISK"
            label = "MITIGATED / DEFENDED LOW RISK"
            risk_score = 18
            summary = (
                f"All {len(defeated_events)} potential exploit path(s) were defeated by active preventive/corrective "
                "defensive controls (non-monotonic rule override)."
            )
            premises = [f.format_atom() for f in mitigated[:3]]
        else:
            status = "SECURE_BASELINE"
            label = "BASELINE NOMINAL (NO THREATS INFERRED)"
            risk_score = 5
            summary = "No unmitigated vulnerabilities or threat indicators were detected in the current scenario."
            premises = []

        assert_fact("Verdict", (status,), risk_score / 100.0, "R8-VERDICT", summary, premises)
        return {
            "status": status,
            "label": label,
            "risk_score": risk_score,
            "summary": summary,
            "top_recommendation": recommendations[0]["explanation"] if recommendations else "Maintain monitoring and baseline controls.",
        }

    # ------------------------------------------------------------------
    # 2. BACKWARD-CHAINING GOAL PROVER (SLD-Style Proof Tree)
    # ------------------------------------------------------------------
    def prove_goal(self, scenario: dict[str, Any], predicate: str, args: list[str]) -> dict[str, Any]:
        """
        Goal-driven backward chaining: attempts to prove `predicate(args...)` from
        the ontology + scenario assertions and returns a full interactive Proof Tree.
        """
        norm = self._normalize_scenario(scenario)
        analysis = self.analyze(norm)

        def node(goal: str, status: str, rule_id: str | None, explanation: str, children: list[dict[str, Any]] | None = None) -> dict[str, Any]:
            return {
                "goal": goal,
                "status": status,  # PROVED | FAILED | DEFEATED
                "rule_id": rule_id,
                "explanation": explanation,
                "children": children or [],
            }

        def prove_has_vuln(a: str, v: str) -> dict[str, Any]:
            if v in norm["asset_vulnerabilities"].get(a, []):
                return node(f"hasVulnerability({a}, {v})", "PROVED", "ASSERTED",
                            f"Asserted fact: {self._entity_label(a)} has {self._entity_label(v)}.")
            return node(f"hasVulnerability({a}, {v})", "FAILED", "ASSERTED",
                        f"Missing fact: {self._entity_label(v)} is not asserted on {self._entity_label(a)}.")

        def prove_observed_ind(a: str, i: str) -> dict[str, Any]:
            if i in norm["observed_indicators"].get(a, []):
                return node(f"observedIndicator({a}, {i})", "PROVED", "ASSERTED",
                            f"Asserted telemetry: {self._entity_label(i)} observed on {self._entity_label(a)}.")
            return node(f"observedIndicator({a}, {i})", "FAILED", "ASSERTED",
                        f"No observation of {self._entity_label(i)} on {self._entity_label(a)}.")

        def prove_not_mitigated(a: str, v: str, t: str) -> dict[str, Any]:
            active_ctrls = norm["active_controls"].get(a, [])
            blockers = []
            for c in active_ctrls:
                is_blocking = self.ontology.is_instance_of(c, "PreventiveControl") or self.ontology.is_instance_of(c, "CorrectiveControl")
                if not is_blocking:
                    continue
                if self._related(c, "mitigates", v) or self._related(c, "counters", t):
                    blockers.append(c)
            if blockers:
                names = ", ".join(self._entity_label(c) for c in blockers)
                return node(f"¬Mitigated({a}, {v}, {t})", "DEFEATED", "R2-MITIGATION",
                            f"Negation-as-failure DEFEATED by active control(s): {names}.")
            return node(f"¬Mitigated({a}, {v}, {t})", "PROVED", "R3-EXPOSURE",
                        f"No preventive/corrective control on {self._entity_label(a)} mitigates {self._entity_label(v)} or counters {self._entity_label(t)}.")

        def prove_exposed(a: str, t: str) -> dict[str, Any]:
            exploitable_vs = [v for _, v in self._related(t, "exploits", None)]
            if not exploitable_vs:
                return node(f"ExposedTo({a}, {t})", "FAILED", "R3-EXPOSURE",
                            f"Ontology has no vulnerability exploited by {self._entity_label(t)}.")
            attempt_children = []
            for v in exploitable_vs:
                c_vuln = prove_has_vuln(a, v)
                c_rel = node(f"exploits({t}, {v})", "PROVED", "R1-ONTOLOGY",
                             f"Ontology relation: {self._entity_label(t)} exploits {self._entity_label(v)}.")
                if c_vuln["status"] == "PROVED":
                    c_not_mit = prove_not_mitigated(a, v, t)
                    if c_not_mit["status"] == "PROVED":
                        return node(
                            f"ExposedTo({a}, {t})",
                            "PROVED",
                            "R3-EXPOSURE",
                            f"Proved {self._entity_label(a)} is exposed to {self._entity_label(t)} via unmitigated {self._entity_label(v)}.",
                            [c_vuln, c_rel, c_not_mit],
                        )
                    attempt_children.append(node(
                        f"via({v})", "DEFEATED", "R3-EXPOSURE",
                        f"Vulnerability {self._entity_label(v)} is present but neutralized by active controls.",
                        [c_vuln, c_rel, c_not_mit],
                    ))
                else:
                    attempt_children.append(c_vuln)
            status = "DEFEATED" if any(c["status"] == "DEFEATED" for c in attempt_children) else "FAILED"
            return node(
                f"ExposedTo({a}, {t})",
                status,
                "R3-EXPOSURE",
                f"Exposure to {self._entity_label(t)} on {self._entity_label(a)} is {status.lower()}.",
                attempt_children,
            )

        def prove_suspected(a: str, t: str) -> dict[str, Any]:
            rel_inds = [i for _, i in self._related(t, "exhibitsIndicator", None)]
            matched_children = []
            for i in rel_inds:
                c_obs = prove_observed_ind(a, i)
                if c_obs["status"] == "PROVED":
                    c_rel = node(f"exhibitsIndicator({t}, {i})", "PROVED", "R1-ONTOLOGY",
                                 f"Ontology: {self._entity_label(t)} exhibits {self._entity_label(i)}.")
                    matched_children.extend([c_obs, c_rel])
            if matched_children:
                return node(
                    f"SuspectedTechnique({a}, {t})",
                    "PROVED",
                    "R4-INDICATOR",
                    f"Proved {self._entity_label(t)} is suspected on {self._entity_label(a)} from observed indicator(s).",
                    matched_children,
                )
            return node(
                f"SuspectedTechnique({a}, {t})",
                "FAILED",
                "R4-INDICATOR",
                f"None of the indicators for {self._entity_label(t)} were observed on {self._entity_label(a)}.",
                [prove_observed_ind(a, i) for i in rel_inds[:3]],
            )

        def prove_active_threat(a: str, t: str) -> dict[str, Any]:
            c_exp = prove_exposed(a, t)
            c_susp = prove_suspected(a, t)
            if c_exp["status"] == "PROVED" and c_susp["status"] == "PROVED":
                return node(
                    f"ActiveThreat({a}, {t})",
                    "PROVED",
                    "R5-ACTIVE-THREAT",
                    f"PROVED: Both vulnerability exposure and indicator telemetry hold for {self._entity_label(t)} on {self._entity_label(a)}.",
                    [c_exp, c_susp],
                )
            overall = "DEFEATED" if (c_exp["status"] == "DEFEATED" and c_susp["status"] == "PROVED") else "FAILED"
            return node(
                f"ActiveThreat({a}, {t})",
                overall,
                "R5-ACTIVE-THREAT",
                f"{overall}: ActiveThreat requires BOTH ExposedTo and SuspectedTechnique.",
                [c_exp, c_susp],
            )

        def prove_recommend(a: str, c: str) -> dict[str, Any]:
            if c in norm["active_controls"].get(a, []):
                return node(f"RecommendControl({a}, {c})", "FAILED", "R7-DEFENSE-REC",
                            f"{self._entity_label(c)} is already implemented on {self._entity_label(a)}.")
            matching_recs = [r for r in analysis["recommendations"] if r["asset_id"] == a and r["control_id"] == c]
            if not matching_recs:
                return node(f"RecommendControl({a}, {c})", "FAILED", "R7-DEFENSE-REC",
                            f"{self._entity_label(c)} does not address any active threat, exposure, or indicator on {self._entity_label(a)}.")
            rec = matching_recs[0]
            children = [
                node(f"¬implementedOn({c}, {a})", "PROVED", "ASSERTED",
                     f"{self._entity_label(c)} is not yet active on {self._entity_label(a)}."),
            ]
            for v in rec["blocks_vulnerabilities"]:
                children.append(prove_has_vuln(a, v))
            for t in rec["counters_techniques"]:
                if any(f["args"] == [a, t] for f in analysis["derived_facts"]["active_threats"]):
                    children.append(prove_active_threat(a, t))
                elif any(f["args"] == [a, t] for f in analysis["derived_facts"]["exposed_techniques"]):
                    children.append(prove_exposed(a, t))
                else:
                    children.append(prove_suspected(a, t))
            return node(
                f"RecommendControl({a}, {c})",
                "PROVED",
                "R7-DEFENSE-REC",
                rec["explanation"],
                children,
            )

        if predicate == "ActiveThreat" and len(args) == 2:
            tree = prove_active_threat(args[0], args[1])
        elif predicate == "ExposedTo" and len(args) == 2:
            tree = prove_exposed(args[0], args[1])
        elif predicate == "SuspectedTechnique" and len(args) == 2:
            tree = prove_suspected(args[0], args[1])
        elif predicate == "RecommendControl" and len(args) == 2:
            tree = prove_recommend(args[0], args[1])
        else:
            tree = node(f"{predicate}({', '.join(args)})", "FAILED", None, "Unsupported goal signature.")

        return {
            "query": f"{predicate}({', '.join(args)})",
            "proof_tree": tree,
        }

    # ------------------------------------------------------------------
    # 3. ABDUCTIVE REASONING (Observed Indicators -> Candidate Root Causes)
    # ------------------------------------------------------------------
    def abduce(self, scenario: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Abductive diagnosis: given observed indicators on an asset (especially when
        vulnerabilities are unknown/unscanned), infer the most plausible AttackTechnique
        and candidate underlying Vulnerabilities + verification controls.
        """
        norm = self._normalize_scenario(scenario)
        hypotheses: list[dict[str, Any]] = []

        for a, inds in norm["observed_indicators"].items():
            asserted_vulns = set(norm["asset_vulnerabilities"].get(a, []))
            tech_to_inds: dict[str, list[str]] = {}
            for i in inds:
                for t, _ in self._related(None, "exhibitsIndicator", i):
                    tech_to_inds.setdefault(t, []).append(i)

            for t, matched_inds in tech_to_inds.items():
                total_tech_inds = len(self._related(t, "exhibitsIndicator", None)) or 1
                coverage = len(matched_inds) / total_tech_inds
                conf_prod = 1.0
                for i in matched_inds:
                    conf_prod *= (1.0 - float(self.ontology.entities[i].attributes.get("confidence", 0.8)))
                plausibility = round((1.0 - conf_prod) * (0.65 + 0.35 * coverage), 3)

                candidate_vulns = []
                for _, v in self._related(t, "exploits", None):
                    candidate_vulns.append({
                        "vulnerability_id": v,
                        "vulnerability_label": self._entity_label(v),
                        "already_confirmed": v in asserted_vulns,
                        "cvss": self.ontology.entities[v].attributes.get("cvss", 0.0),
                    })

                hypotheses.append({
                    "asset_id": a,
                    "asset_label": self._entity_label(a),
                    "technique_id": t,
                    "technique_label": self._entity_label(t),
                    "observed_indicators": [{"id": i, "label": self._entity_label(i)} for i in matched_inds],
                    "plausibility": plausibility,
                    "candidate_vulnerabilities": candidate_vulns,
                    "explanation": (
                        f"Because {', '.join(self._entity_label(i) for i in matched_inds)} were observed on "
                        f"{self._entity_label(a)}, abductive inference ranks {self._entity_label(t)} "
                        f"(plausibility {plausibility:.0%}) and suggests checking for: "
                        + (", ".join(cv["vulnerability_label"] for cv in candidate_vulns) or "credential/behavioral abuse")
                        + "."
                    ),
                })

        hypotheses.sort(key=lambda h: (-h["plausibility"], h["asset_id"], h["technique_id"]))
        return hypotheses

    # ------------------------------------------------------------------
    # 4. COUNTERFACTUAL "WHAT-IF" DEFENSE SIMULATOR
    # ------------------------------------------------------------------
    def what_if_add_controls(self, scenario: dict[str, Any], add_controls: dict[str, list[str]]) -> dict[str, Any]:
        """
        Counterfactual reasoning: inject candidate defensive controls into the scenario,
        re-run fixpoint KRR inference, and quantify risk & attack-chain reduction.
        """
        baseline = self.analyze(scenario)
        modified = deepcopy(scenario)
        ctrls_map = dict(modified.get("active_controls") or {})
        for asset, ctrls in add_controls.items():
            existing = list(ctrls_map.get(asset, []))
            for c in ctrls:
                if c not in existing:
                    existing.append(c)
            ctrls_map[asset] = existing
        modified["active_controls"] = ctrls_map

        simulated = self.analyze(modified)
        return {
            "baseline_verdict": baseline["verdict"],
            "simulated_verdict": simulated["verdict"],
            "risk_delta": simulated["verdict"]["risk_score"] - baseline["verdict"]["risk_score"],
            "active_threats_before": baseline["metrics"]["active_threats_count"],
            "active_threats_after": simulated["metrics"]["active_threats_count"],
            "attack_chains_before": baseline["metrics"]["attack_chains_count"],
            "attack_chains_after": simulated["metrics"]["attack_chains_count"],
            "newly_defeated_exposures": simulated["defeated_exposures"],
            "simulated_analysis": simulated,
        }

    # ------------------------------------------------------------------
    # Graph Extraction for Interactive SVG Visualization
    # ------------------------------------------------------------------
    def _build_inference_graph(
        self,
        norm: dict[str, Any],
        working_memory: dict[tuple[str, tuple[str, ...]], DerivedFact],
        defeated_events: list[dict[str, Any]],
        chain_edges: list[dict[str, Any]],
        recommendations: list[dict[str, Any]],
    ) -> dict[str, Any]:
        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        edge_keys: set[tuple[str, str, str]] = set()

        def add_node(nid: str, kind: str, status: str = "NORMAL") -> None:
            if nid not in nodes:
                ent = self.ontology.entities.get(nid)
                nodes[nid] = {
                    "id": nid,
                    "label": ent.label if ent else nid,
                    "kind": kind,
                    "class_id": ent.class_id if ent else kind,
                    "status": status,
                }
            else:
                # Escalate visual status priority
                priority = {"NORMAL": 0, "MITIGATED": 1, "SUSPECTED": 2, "EXPOSED": 3, "ACTIVE": 4, "RECOMMENDED": 2}
                if priority.get(status, 0) > priority.get(nodes[nid]["status"], 0):
                    nodes[nid]["status"] = status

        def add_edge(src: str, dst: str, label: str, kind: str) -> None:
            key = (src, dst, label)
            if key not in edge_keys:
                edge_keys.add(key)
                edges.append({"source": src, "target": dst, "label": label, "kind": kind})

        # Add scenario assets, vulns, indicators, active controls
        for a, vs in norm["asset_vulnerabilities"].items():
            add_node(a, "Asset")
            for v in vs:
                mitigated = any(f.predicate == "MitigatedVulnerability" and f.args[:2] == (a, v) for f in working_memory.values())
                add_node(v, "Vulnerability", "MITIGATED" if mitigated else "EXPOSED")
                add_edge(a, v, "hasVulnerability", "asserted")

        for a, inds in norm["observed_indicators"].items():
            add_node(a, "Asset")
            for i in inds:
                add_node(i, "Indicator", "SUSPECTED")
                add_edge(a, i, "observedIndicator", "indicator")

        for a, ctrls in norm["active_controls"].items():
            add_node(a, "Asset")
            for c in ctrls:
                add_node(c, "DefensiveControl", "MITIGATED")
                add_edge(c, a, "implementedOn", "defense")

        for a1, a2 in norm["network_links"]:
            add_node(a1, "Asset")
            add_node(a2, "Asset")
            add_edge(a1, a2, "connectedTo", "network")

        # Add inferred threats & links
        for f in working_memory.values():
            if f.predicate == "ExposedTo":
                a, t = f.args
                add_node(a, "Asset", "EXPOSED")
                add_node(t, "AttackTechnique", "EXPOSED")
                add_edge(a, t, "ExposedTo", "inferred-exposure")
                for _, v in self._related(t, "exploits", None):
                    if v in nodes:
                        add_edge(t, v, "exploits", "ontology")
            elif f.predicate == "SuspectedTechnique":
                a, t = f.args
                add_node(a, "Asset", "SUSPECTED")
                add_node(t, "AttackTechnique", "SUSPECTED")
                add_edge(a, t, "SuspectedTechnique", "inferred-suspected")
                for _, i in self._related(t, "exhibitsIndicator", None):
                    if i in nodes:
                        add_edge(t, i, "exhibitsIndicator", "ontology")
            elif f.predicate == "ActiveThreat":
                a, t = f.args
                add_node(a, "Asset", "ACTIVE")
                add_node(t, "AttackTechnique", "ACTIVE")
                add_edge(a, t, "ActiveThreat", "inferred-active")
            elif f.predicate == "MitigatedVulnerability":
                a, v, c = f.args
                add_node(v, "Vulnerability", "MITIGATED")
                add_node(c, "DefensiveControl", "MITIGATED")
                add_edge(c, v, "mitigates (BLOCKED)", "defense")

        for ce in chain_edges:
            add_edge(ce["from_technique"], ce["to_technique"], "precedes (CHAIN)", "chain")

        # Include top 3 recommended controls
        for rec in recommendations[:3]:
            c = rec["control_id"]
            a = rec["asset_id"]
            add_node(c, "DefensiveControl", "RECOMMENDED")
            add_edge(c, a, f"Recommend ({rec['priority'].split(' ')[0]})", "recommended")

        return {
            "nodes": list(nodes.values()),
            "edges": edges,
        }
