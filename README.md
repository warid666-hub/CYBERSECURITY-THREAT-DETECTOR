# CyberKRR: Knowledge Representation & Reasoning for Cybersecurity Threat Detection

A symbolic KRR web app that connects vulnerabilities, MITRE ATT&CK techniques,
indicators and defensive controls in one ontology and reasons over them with
explainable logic rules. No external AI APIs.

## Features
- 32-class ontology (TBox/ABox), 357 triples, RDF/Turtle export
- 8 FOL/defeasible rules (R1-ONTOLOGY ... R8-VERDICT)
- Forward chaining, backward chaining (proof trees), abduction, what-if simulation
- Interactive web dashboard with knowledge graph and derivation trace

## Run it
Requires Python 3.12 (no other dependencies).
    python app.py
Then open http://127.0.0.1:8080/

## Run tests
    python -m unittest tests/test_krr_engine.py

## Results
6/6 scenarios (TC-01 to TC-06) and 7/7 automated tests pass.

## Team
- Aimash Waheed
- M. Warid Ali
- Ammar-Bin-Yasser

SZABIST University, Hyderabad. Educational prototype, not an operational SOC product.
