"""
Formal Knowledge Representation & Reasoning (KRR) Rule Base.

Defines explicit Horn-clause and defeasible (non-monotonic) production rules
with First-Order Logic (FOL) notation, natural-language templates, and priorities.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class KRRRule:
    """Metadata and formal logical definition of a KRR inference rule."""
    rule_id: str
    name: str
    category: str
    fol_formula: str
    description: str
    non_monotonic: bool = False
    priority: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "fol_formula": self.fol_formula,
            "description": self.description,
            "non_monotonic": self.non_monotonic,
            "priority": self.priority,
        }


RULE_BASE: list[KRRRule] = [
    KRRRule(
        rule_id="R1-ONTOLOGY",
        name="Ontological Subsumption & Inverse Closure",
        category="Ontological Reasoning",
        fol_formula="∀x,C,P: (instanceOf(x, C) ∧ subClassOf(C, P)) ⇒ instanceOf(x, P) ; R(x,y) ⇔ R⁻¹(y,x)",
        description=(
            "Propagates class membership up the taxonomy (e.g., SQL Injection ⊑ InjectionFlaw ⊑ Vulnerability) "
            "and materializes inverse semantic relations."
        ),
        non_monotonic=False,
        priority=1,
    ),
    KRRRule(
        rule_id="R2-MITIGATION",
        name="Active Defensive Control Coverage",
        category="Defense Reasoning",
        fol_formula=(
            "∀a,v,c: hasVulnerability(a, v) ∧ implementedOn(c, a) ∧ PreventiveOrCorrective(c) "
            "∧ mitigates(c, v) ⇒ MitigatedVulnerability(a, v, c)"
        ),
        description=(
            "Determines when an implemented preventive or corrective control neutralizes a vulnerability "
            "or counters an attack technique on an asset."
        ),
        non_monotonic=False,
        priority=2,
    ),
    KRRRule(
        rule_id="R3-EXPOSURE",
        name="Defeasible Attack Surface Exposure",
        category="Defeasible / Non-Monotonic Reasoning",
        fol_formula=(
            "∀a,v,t: hasVulnerability(a, v) ∧ exploits(t, v) ∧ ¬MitigatedVulnerability(a, v) "
            "∧ ¬CounteredTechnique(a, t) ⇒ ExposedTo(a, t)"
        ),
        description=(
            "Concludes an asset is exposed to an attack technique if it has an exploitable vulnerability "
            "and no active preventive/corrective control defeats the exposure (negation-as-failure)."
        ),
        non_monotonic=True,
        priority=3,
    ),
    KRRRule(
        rule_id="R4-INDICATOR",
        name="Indicator-Driven Technique Hypothesis",
        category="Evidential Forward Chaining",
        fol_formula=(
            "∀a,i,t: observedIndicator(a, i) ∧ exhibitsIndicator(t, i) "
            "⇒ SuspectedTechnique(a, t) [CF = 1 - ∏(1 - cf(i))]"
        ),
        description=(
            "Maps observed IOC/IOA telemetry on an asset to candidate MITRE ATT&CK techniques and "
            "aggregates evidence using noisy-OR certainty combination."
        ),
        non_monotonic=False,
        priority=4,
    ),
    KRRRule(
        rule_id="R5-ACTIVE-THREAT",
        name="Confirmed Active Threat Convergence",
        category="Threat Escalation",
        fol_formula=(
            "∀a,t: ExposedTo(a, t) ∧ SuspectedTechnique(a, t) ⇒ ActiveThreat(a, t)"
        ),
        description=(
            "Escalates to an Active Threat when BOTH an unmitigated vulnerability exposure AND "
            "matching behavioral/network indicators converge on the same asset and technique."
        ),
        non_monotonic=True,
        priority=5,
    ),
    KRRRule(
        rule_id="R6-KILL-CHAIN",
        name="Multi-Stage Attack Chain & Lateral Propagation",
        category="Relational Graph Reasoning",
        fol_formula=(
            "∀a1,a2,t1,t2: (ActiveThreat(a1, t1) ∨ ExposedTo(a1, t1)) ∧ precedes(t1, t2) "
            "∧ (a1 = a2 ∨ connectedTo(a1, a2)) ∧ (ExposedTo(a2, t2) ∨ SuspectedTechnique(a2, t2)) "
            "⇒ AttackChainStep(a1, t1, a2, t2)"
        ),
        description=(
            "Links single-step threats across kill-chain dependencies (precedes) and network connectivity "
            "to uncover multi-stage local and lateral-movement attack paths."
        ),
        non_monotonic=False,
        priority=6,
    ),
    KRRRule(
        rule_id="R7-DEFENSE-REC",
        name="Control Gap Analysis & Prioritized Recommendation",
        category="Prescriptive Decision Reasoning",
        fol_formula=(
            "∀a,c: (ActiveThreat(a,t) ∨ ExposedTo(a,t) ∨ SuspectedTechnique(a,t)) "
            "∧ Addresses(c, a) ∧ ¬implementedOn(c, a) ⇒ RecommendControl(a, c, priority)"
        ),
        description=(
            "Recommends missing defensive controls ranked by how many active threats, exposed "
            "vulnerabilities, and kill-chain paths each control breaks."
        ),
        non_monotonic=True,
        priority=7,
    ),
    KRRRule(
        rule_id="R8-VERDICT",
        name="Incident Severity Classification Decision",
        category="Decision Classification",
        fol_formula=(
            "∃a,t: ActiveThreat(a, t) ⇒ CRITICAL_INCIDENT ; "
            "else ∃a,t: ExposedTo(a, t) ⇒ HIGH_EXPOSURE ; "
            "else ∃a,t: SuspectedTechnique(a, t) ⇒ SUSPICIOUS_ACTIVITY ; "
            "else ∃a,v: MitigatedVulnerability(a, v) ⇒ MITIGATED_LOW_RISK"
        ),
        description=(
            "Synthesizes inferred threat state, active attack chains, and defeated exposures into a "
            "final, auditable security decision."
        ),
        non_monotonic=True,
        priority=8,
    ),
]

RULES_BY_ID: dict[str, KRRRule] = {r.rule_id: r for r in RULE_BASE}
