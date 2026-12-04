"""
KRR Cybersecurity Threat Detection Engine.

Implements a formal Knowledge Representation and Reasoning (KRR) architecture:
- Ontology & Semantic Triple Store (classes, subsumption, inverse/transitive properties)
- Cybersecurity Domain Knowledge Base (vulnerabilities, MITRE-aligned attack techniques,
  indicators, defensive controls, and kill-chain dependencies)
- Forward-chaining Horn/defeasible inference engine with certainty factors
- Backward-chaining goal prover (SLD-resolution style proof trees)
- Abductive hypothesis generator & Counterfactual "What-If" simulator
"""

from .ontology import Ontology, Triple
from .knowledge_base import build_cyber_knowledge_base, SCENARIOS
from .inference import KRRThreatEngine

__all__ = [
    "Ontology",
    "Triple",
    "build_cyber_knowledge_base",
    "SCENARIOS",
    "KRRThreatEngine",
]
