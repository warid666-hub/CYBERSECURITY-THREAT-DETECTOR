"""
Cybersecurity Domain Knowledge Base & Test Case Scenarios.

Connects:
1. Enterprise Assets (WebApp, Database, Endpoint, IdentityProvider, APIGateway, FileServer)
2. Vulnerabilities (CVE/CWE taxonomy)
3. Attack Techniques (MITRE ATT&CK taxonomy + kill-chain precedes edges)
4. Threat Indicators (IOCs/IOAs across Network, Host, Log, Identity)
5. Defensive Controls (Preventive, Detective, Corrective controls)
6. Six formal instructor-ready test case scenarios
"""

from __future__ import annotations
from typing import Any
from .ontology import Ontology


def build_cyber_knowledge_base() -> Ontology:
    """Construct and return the complete cybersecurity domain ontology and semantic graph."""
    ont = Ontology()

    # =========================================================================
    # 1. TBox: CLASS HIERARCHY (Taxonomy with Inheritance)
    # =========================================================================
    ont.add_class("CyberEntity", "Cyber Entity", None, "Root concept in the cybersecurity threat ontology.")

    # Assets
    ont.add_class("Asset", "Asset", "CyberEntity", "Organizational computing or data resource requiring protection.")
    ont.add_class("WebApplication", "Web Application", "Asset", "Internet-facing or internal HTTP/API web application.")
    ont.add_class("DatabaseServer", "Database Server", "Asset", "Relational or analytical data store holding sensitive records.")
    ont.add_class("EndpointHost", "Endpoint Host", "Asset", "User workstation, laptop, or managed client endpoint.")
    ont.add_class("IdentityProvider", "Identity Provider", "Asset", "Authentication, SSO, and IAM directory service.")
    ont.add_class("NetworkGateway", "Network Gateway", "Asset", "API gateway, reverse proxy, or perimeter service.")
    ont.add_class("FileStorage", "File Storage", "Asset", "Enterprise file share or object storage repository.")

    # Vulnerabilities
    ont.add_class("Vulnerability", "Vulnerability", "CyberEntity", "Weakness in system design, implementation, or configuration.")
    ont.add_class("InjectionFlaw", "Injection Flaw", "Vulnerability", "Failure to sanitize untrusted input passed to an interpreter.")
    ont.add_class("RemoteCodeExecutionFlaw", "Remote Code Execution Flaw", "Vulnerability", "Flaw enabling arbitrary code execution over a network.")
    ont.add_class("AuthenticationFlaw", "Authentication & IAM Flaw", "Vulnerability", "Weakness in identity verification, MFA, or privilege boundaries.")
    ont.add_class("PrivilegeEscalationFlaw", "Privilege Escalation Flaw", "Vulnerability", "Weakness allowing elevation from standard user to admin/SYSTEM.")
    ont.add_class("ConfigurationFlaw", "Configuration Flaw", "Vulnerability", "Insecure service protocol, exposed port, or permissive default.")

    # Attack Techniques (MITRE ATT&CK aligned)
    ont.add_class("AttackTechnique", "Attack Technique", "CyberEntity", "Adversarial method used to achieve a tactical objective.")
    ont.add_class("InitialAccess", "Initial Access", "AttackTechnique", "Techniques used to gain an initial foothold in a network.")
    ont.add_class("Execution", "Execution", "AttackTechnique", "Techniques resulting in adversary-controlled code running.")
    ont.add_class("Persistence", "Persistence", "AttackTechnique", "Techniques used to maintain access across restarts/credential changes.")
    ont.add_class("PrivilegeEscalation", "Privilege Escalation", "AttackTechnique", "Techniques used to gain higher-level permissions.")
    ont.add_class("CredentialAccess", "Credential Access", "AttackTechnique", "Techniques for stealing account names, hashes, or tokens.")
    ont.add_class("LateralMovement", "Lateral Movement", "AttackTechnique", "Techniques used to pivot across connected systems.")
    ont.add_class("Exfiltration", "Exfiltration", "AttackTechnique", "Techniques used to steal data out of the environment.")
    ont.add_class("Impact", "Impact", "AttackTechnique", "Techniques aimed at disrupting availability or integrity (e.g. encryption).")

    # Indicators (IOC / IOA)
    ont.add_class("Indicator", "Threat Indicator", "CyberEntity", "Observable artifact or behavioral signal suggesting adversarial activity.")
    ont.add_class("NetworkIndicator", "Network Indicator", "Indicator", "Anomalous outbound connections, C2 traffic, or protocol abuse.")
    ont.add_class("LogIndicator", "Log & Application Indicator", "Indicator", "Suspicious application errors, JNDI strings, or auth log anomalies.")
    ont.add_class("HostIndicator", "Host & Process Indicator", "Indicator", "Suspicious process spawning, memory access, or file encryption.")
    ont.add_class("IdentityIndicator", "Identity & Access Indicator", "Indicator", "Impossible travel, brute-force spikes, or abnormal token usage.")

    # Defensive Controls
    ont.add_class("DefensiveControl", "Defensive Control", "CyberEntity", "Safeguard or countermeasure reducing risk to assets.")
    ont.add_class("PreventiveControl", "Preventive Control", "DefensiveControl", "Control that blocks or defeats exploitation before impact.")
    ont.add_class("DetectiveControl", "Detective Control", "DefensiveControl", "Control that monitors, alerts, and reveals suspicious activity.")
    ont.add_class("CorrectiveControl", "Corrective Control", "DefensiveControl", "Control that patches, isolates, or remediates compromised state.")

    # =========================================================================
    # 2. TBox: OBJECT PROPERTIES
    # =========================================================================
    ont.add_property("exploits", "exploits", "AttackTechnique", "Vulnerability", inverse_of="exploitedBy",
                     description="Attack technique leverages this vulnerability to succeed.")
    ont.add_property("exploitedBy", "exploited by", "Vulnerability", "AttackTechnique", inverse_of="exploits",
                     description="Inverse of exploits: vulnerability is targeted by attack technique.")
    ont.add_property("exhibitsIndicator", "exhibits indicator", "AttackTechnique", "Indicator", inverse_of="indicatorOf",
                     description="Executing this technique produces or correlates with the observable indicator.")
    ont.add_property("indicatorOf", "indicator of", "Indicator", "AttackTechnique", inverse_of="exhibitsIndicator",
                     description="Inverse of exhibitsIndicator.")
    ont.add_property("mitigates", "mitigates", "DefensiveControl", "Vulnerability", inverse_of="mitigatedBy",
                     description="Defensive control eliminates or blocks exploitation of the vulnerability.")
    ont.add_property("mitigatedBy", "mitigated by", "Vulnerability", "DefensiveControl", inverse_of="mitigates",
                     description="Inverse of mitigates.")
    ont.add_property("counters", "counters", "DefensiveControl", "AttackTechnique", inverse_of="counteredBy",
                     description="Defensive control disrupts or blocks execution of the attack technique.")
    ont.add_property("counteredBy", "countered by", "AttackTechnique", "DefensiveControl", inverse_of="counters",
                     description="Inverse of counters.")
    ont.add_property("monitors", "monitors", "DefensiveControl", "Indicator", inverse_of="monitoredBy",
                     description="Detective control captures telemetry for this indicator.")
    ont.add_property("monitoredBy", "monitored by", "Indicator", "DefensiveControl", inverse_of="monitors",
                     description="Inverse of monitors.")
    ont.add_property("precedes", "precedes in attack chain", "AttackTechnique", "AttackTechnique", transitive=False,
                     description="Direct tactical progression: technique A enables or leads to technique B.")

    # =========================================================================
    # 3. ABox: ENTITIES (Domain Knowledge Instances)
    # =========================================================================

    # --- Assets ---
    assets = [
        ("ASSET_WEB_PORTAL", "Customer Web Portal", "WebApplication", {"criticality": "HIGH", "criticality_weight": 0.9, "zone": "DMZ"}),
        ("ASSET_API_GW", "Public API Gateway", "NetworkGateway", {"criticality": "CRITICAL", "criticality_weight": 0.95, "zone": "DMZ"}),
        ("ASSET_CORE_DB", "Customer PII Database", "DatabaseServer", {"criticality": "CRITICAL", "criticality_weight": 1.0, "zone": "Internal-Data"}),
        ("ASSET_CORP_PC", "Finance Workstation-04", "EndpointHost", {"criticality": "MEDIUM", "criticality_weight": 0.7, "zone": "Internal-LAN"}),
        ("ASSET_FILE_SRV", "Enterprise File Server", "FileStorage", {"criticality": "HIGH", "criticality_weight": 0.85, "zone": "Internal-Core"}),
        ("ASSET_IAM_IDP", "Cloud Identity Provider", "IdentityProvider", {"criticality": "CRITICAL", "criticality_weight": 1.0, "zone": "Control-Plane"}),
    ]
    for eid, lbl, cls, attrs in assets:
        ont.add_entity(eid, lbl, cls, attrs)

    # --- Vulnerabilities ---
    vulns = [
        ("VULN_SQLI", "SQL Injection (CWE-89)", "InjectionFlaw", {"cvss": 9.8, "cwe": "CWE-89", "summary": "Unsanitized user input concatenated into SQL queries."}),
        ("VULN_LOG4SHELL", "Log4j JNDI RCE (CVE-2021-44228)", "RemoteCodeExecutionFlaw", {"cvss": 10.0, "cwe": "CWE-502", "summary": "Untrusted JNDI lookup strings trigger remote class loading."}),
        ("VULN_MACRO_EXEC", "Unrestricted Office Macro Execution", "ConfigurationFlaw", {"cvss": 7.8, "cwe": "CWE-94", "summary": "Endpoints allow unsigned VBA macros from email attachments."}),
        ("VULN_UNPATCHED_PRIV", "Unpatched Local Kernel Privilege Flaw", "PrivilegeEscalationFlaw", {"cvss": 8.4, "cwe": "CWE-269", "summary": "Missing OS patch permits elevation to SYSTEM/root."}),
        ("VULN_SMBV1_OPEN", "Legacy SMBv1 & Lateral Shares Exposed", "ConfigurationFlaw", {"cvss": 8.8, "cwe": "CWE-284", "summary": "Unsegmented SMB file sharing allows lateral spread."}),
        ("VULN_NO_MFA", "Missing Phishing-Resistant MFA", "AuthenticationFlaw", {"cvss": 8.6, "cwe": "CWE-308", "summary": "Single-factor or weak MFA allows credential replay."}),
        ("VULN_OVERPRIV_IAM", "Over-Privileged IAM Service Role", "PrivilegeEscalationFlaw", {"cvss": 8.2, "cwe": "CWE-269", "summary": "Broad wildcard permissions permit token & data access."}),
        ("VULN_WEAK_DB_AUTH", "Excessive DB Service Account Privileges", "AuthenticationFlaw", {"cvss": 8.0, "cwe": "CWE-250", "summary": "Web tier connects to DB as db_owner/sysadmin."}),
    ]
    for eid, lbl, cls, attrs in vulns:
        ont.add_entity(eid, lbl, cls, attrs)

    # --- Attack Techniques (MITRE ATT&CK) ---
    techniques = [
        ("TECH_T1190", "T1190: Exploit Public-Facing Application", "InitialAccess", {"mitre_id": "T1190", "tactic": "Initial Access", "severity": 0.9}),
        ("TECH_T1566", "T1566: Phishing Attachment", "InitialAccess", {"mitre_id": "T1566", "tactic": "Initial Access", "severity": 0.8}),
        ("TECH_T1059", "T1059: Command & Scripting Interpreter", "Execution", {"mitre_id": "T1059", "tactic": "Execution", "severity": 0.85}),
        ("TECH_T1068", "T1068: Exploitation for Privilege Escalation", "PrivilegeEscalation", {"mitre_id": "T1068", "tactic": "Privilege Escalation", "severity": 0.85}),
        ("TECH_T1078", "T1078: Valid Accounts Abuse", "InitialAccess", {"mitre_id": "T1078", "tactic": "Initial Access", "severity": 0.85}),
        ("TECH_T1003", "T1003: OS / DB Credential Dumping", "CredentialAccess", {"mitre_id": "T1003", "tactic": "Credential Access", "severity": 0.9}),
        ("TECH_T1528", "T1528: Steal Application Access Token", "CredentialAccess", {"mitre_id": "T1528", "tactic": "Credential Access", "severity": 0.85}),
        ("TECH_T1021", "T1021: Remote Services / SMB Lateral Movement", "LateralMovement", {"mitre_id": "T1021", "tactic": "Lateral Movement", "severity": 0.85}),
        ("TECH_T1041", "T1041: Exfiltration Over C2 / Web Channel", "Exfiltration", {"mitre_id": "T1041", "tactic": "Exfiltration", "severity": 0.95}),
        ("TECH_T1486", "T1486: Data Encrypted for Impact (Ransomware)", "Impact", {"mitre_id": "T1486", "tactic": "Impact", "severity": 1.0}),
    ]
    for eid, lbl, cls, attrs in techniques:
        ont.add_entity(eid, lbl, cls, attrs)

    # --- Indicators (IOC / IOA) ---
    indicators = [
        ("IND_SQL_PAYLOAD", "SQL UNION/OR 1=1 Error Spike in HTTP Logs", "LogIndicator", {"confidence": 0.78}),
        ("IND_JNDI_STRING", "Suspicious ${jndi:ldap://...} Header Payload", "LogIndicator", {"confidence": 0.92}),
        ("IND_OUTBOUND_LDAP", "Unexpected Outbound LDAP/RMI Callback", "NetworkIndicator", {"confidence": 0.88}),
        ("IND_OFFICE_PS", "Word/Excel Spawning Encoded PowerShell", "HostIndicator", {"confidence": 0.90}),
        ("IND_REV_SHELL", "Interactive Reverse Shell / C2 Beacon Traffic", "NetworkIndicator", {"confidence": 0.93}),
        ("IND_LSASS_READ", "Suspicious LSASS / Credential Store Read", "HostIndicator", {"confidence": 0.88}),
        ("IND_BULK_DB_DUMP", "Anomalous Bulk SELECT & Outbound Data Transfer", "NetworkIndicator", {"confidence": 0.86}),
        ("IND_IMPOSSIBLE_TRAVEL", "Impossible Travel / Geo-Anomaly Login", "IdentityIndicator", {"confidence": 0.82}),
        ("IND_BRUTE_FORCE", "High-Rate Failed Login Burst Followed by Success", "IdentityIndicator", {"confidence": 0.78}),
        ("IND_OAUTH_ANOMALY", "Unusual OAuth / Service Principal Token Minting", "IdentityIndicator", {"confidence": 0.85}),
        ("IND_SMB_SCAN", "Internal SMB Port 445 Sweep & Admin Share Auth", "NetworkIndicator", {"confidence": 0.84}),
        ("IND_MASS_RENAME", "Rapid High-Entropy File Encryption & Rename Burst", "HostIndicator", {"confidence": 0.96}),
    ]
    for eid, lbl, cls, attrs in indicators:
        ont.add_entity(eid, lbl, cls, attrs)

    # --- Defensive Controls ---
    controls = [
        ("CTRL_PARAM_QUERY", "Parameterized Queries / Prepared Statements", "PreventiveControl", {"nist": "SI-10", "effort": "Medium", "effectiveness": 0.95}),
        ("CTRL_WAF", "Web Application Firewall (OWASP CRS Blocking)", "PreventiveControl", {"nist": "SC-7", "effort": "Low", "effectiveness": 0.85}),
        ("CTRL_PATCH_LOG4J", "Upgrade Log4j >= 2.17.1 & Disable JNDI", "CorrectiveControl", {"nist": "SI-2", "effort": "Low", "effectiveness": 0.98}),
        ("CTRL_EGRESS_FILTER", "Strict Perimeter Egress Firewall Filtering", "PreventiveControl", {"nist": "SC-7(5)", "effort": "Medium", "effectiveness": 0.90}),
        ("CTRL_MACRO_BLOCK", "Disable Unsigned Office Macros via GPO", "PreventiveControl", {"nist": "CM-7", "effort": "Low", "effectiveness": 0.92}),
        ("CTRL_EDR", "Endpoint Detection & Response (Process Blocking)", "DetectiveControl", {"nist": "SI-4", "effort": "Medium", "effectiveness": 0.88}),
        ("CTRL_OS_PATCH", "Automated OS & Kernel Patch Management", "CorrectiveControl", {"nist": "SI-2", "effort": "Low", "effectiveness": 0.95}),
        ("CTRL_SMB_SEG", "Disable SMBv1 & Enforce Micro-Segmentation", "PreventiveControl", {"nist": "AC-4", "effort": "Medium", "effectiveness": 0.92}),
        ("CTRL_MFA", "Phishing-Resistant FIDO2 / Hardware MFA", "PreventiveControl", {"nist": "IA-2(1)", "effort": "Low", "effectiveness": 0.96}),
        ("CTRL_LEAST_PRIV", "Least-Privilege IAM & DB Role Separation", "PreventiveControl", {"nist": "AC-6", "effort": "Medium", "effectiveness": 0.90}),
        ("CTRL_SIEM_DLP", "SIEM Behavioral Correlation & DLP Alerting", "DetectiveControl", {"nist": "AU-6", "effort": "Medium", "effectiveness": 0.82}),
        ("CTRL_IMMUTABLE_BAK", "Immutable Offline Backups & Ransomware Isolation", "CorrectiveControl", {"nist": "CP-9", "effort": "Medium", "effectiveness": 0.90}),
    ]
    for eid, lbl, cls, attrs in controls:
        ont.add_entity(eid, lbl, cls, attrs)

    # =========================================================================
    # 4. SEMANTIC LINKS (Connecting Vulnerabilities, Techniques, Indicators, Controls)
    # =========================================================================

    # exploits(AttackTechnique, Vulnerability)
    exploits_edges = [
        ("TECH_T1190", "VULN_SQLI"),
        ("TECH_T1190", "VULN_LOG4SHELL"),
        ("TECH_T1566", "VULN_MACRO_EXEC"),
        ("TECH_T1059", "VULN_LOG4SHELL"),
        ("TECH_T1059", "VULN_MACRO_EXEC"),
        ("TECH_T1068", "VULN_UNPATCHED_PRIV"),
        ("TECH_T1078", "VULN_NO_MFA"),
        ("TECH_T1003", "VULN_WEAK_DB_AUTH"),
        ("TECH_T1003", "VULN_UNPATCHED_PRIV"),
        ("TECH_T1528", "VULN_OVERPRIV_IAM"),
        ("TECH_T1528", "VULN_NO_MFA"),
        ("TECH_T1021", "VULN_SMBV1_OPEN"),
        ("TECH_T1041", "VULN_WEAK_DB_AUTH"),
        ("TECH_T1041", "VULN_OVERPRIV_IAM"),
        ("TECH_T1486", "VULN_SMBV1_OPEN"),
    ]
    for tech, vuln in exploits_edges:
        ont.add_triple(tech, "exploits", vuln)

    # exhibitsIndicator(AttackTechnique, Indicator)
    indicator_edges = [
        ("TECH_T1190", "IND_SQL_PAYLOAD"),
        ("TECH_T1190", "IND_JNDI_STRING"),
        ("TECH_T1566", "IND_OFFICE_PS"),
        ("TECH_T1059", "IND_OFFICE_PS"),
        ("TECH_T1059", "IND_OUTBOUND_LDAP"),
        ("TECH_T1059", "IND_REV_SHELL"),
        ("TECH_T1068", "IND_LSASS_READ"),
        ("TECH_T1078", "IND_IMPOSSIBLE_TRAVEL"),
        ("TECH_T1078", "IND_BRUTE_FORCE"),
        ("TECH_T1003", "IND_LSASS_READ"),
        ("TECH_T1003", "IND_BULK_DB_DUMP"),
        ("TECH_T1528", "IND_OAUTH_ANOMALY"),
        ("TECH_T1528", "IND_IMPOSSIBLE_TRAVEL"),
        ("TECH_T1021", "IND_SMB_SCAN"),
        ("TECH_T1041", "IND_BULK_DB_DUMP"),
        ("TECH_T1041", "IND_REV_SHELL"),
        ("TECH_T1486", "IND_MASS_RENAME"),
    ]
    for tech, ind in indicator_edges:
        ont.add_triple(tech, "exhibitsIndicator", ind)

    # mitigates(DefensiveControl, Vulnerability)
    mitigates_edges = [
        ("CTRL_PARAM_QUERY", "VULN_SQLI"),
        ("CTRL_WAF", "VULN_SQLI"),
        ("CTRL_WAF", "VULN_LOG4SHELL"),
        ("CTRL_PATCH_LOG4J", "VULN_LOG4SHELL"),
        ("CTRL_EGRESS_FILTER", "VULN_LOG4SHELL"),
        ("CTRL_MACRO_BLOCK", "VULN_MACRO_EXEC"),
        ("CTRL_OS_PATCH", "VULN_UNPATCHED_PRIV"),
        ("CTRL_SMB_SEG", "VULN_SMBV1_OPEN"),
        ("CTRL_MFA", "VULN_NO_MFA"),
        ("CTRL_LEAST_PRIV", "VULN_OVERPRIV_IAM"),
        ("CTRL_LEAST_PRIV", "VULN_WEAK_DB_AUTH"),
    ]
    for ctrl, vuln in mitigates_edges:
        ont.add_triple(ctrl, "mitigates", vuln)

    # counters(DefensiveControl, AttackTechnique)
    counters_edges = [
        ("CTRL_WAF", "TECH_T1190"),
        ("CTRL_PARAM_QUERY", "TECH_T1190"),
        ("CTRL_PATCH_LOG4J", "TECH_T1190"),
        ("CTRL_PATCH_LOG4J", "TECH_T1059"),
        ("CTRL_EGRESS_FILTER", "TECH_T1041"),
        ("CTRL_EGRESS_FILTER", "TECH_T1059"),
        ("CTRL_MACRO_BLOCK", "TECH_T1566"),
        ("CTRL_EDR", "TECH_T1059"),
        ("CTRL_EDR", "TECH_T1068"),
        ("CTRL_EDR", "TECH_T1003"),
        ("CTRL_EDR", "TECH_T1486"),
        ("CTRL_OS_PATCH", "TECH_T1068"),
        ("CTRL_SMB_SEG", "TECH_T1021"),
        ("CTRL_MFA", "TECH_T1078"),
        ("CTRL_LEAST_PRIV", "TECH_T1528"),
        ("CTRL_LEAST_PRIV", "TECH_T1003"),
        ("CTRL_IMMUTABLE_BAK", "TECH_T1486"),
    ]
    for ctrl, tech in counters_edges:
        ont.add_triple(ctrl, "counters", tech)

    # monitors(DefensiveControl, Indicator)
    monitors_edges = [
        ("CTRL_WAF", "IND_SQL_PAYLOAD"),
        ("CTRL_WAF", "IND_JNDI_STRING"),
        ("CTRL_EDR", "IND_OFFICE_PS"),
        ("CTRL_EDR", "IND_LSASS_READ"),
        ("CTRL_EDR", "IND_MASS_RENAME"),
        ("CTRL_SIEM_DLP", "IND_BULK_DB_DUMP"),
        ("CTRL_SIEM_DLP", "IND_IMPOSSIBLE_TRAVEL"),
        ("CTRL_SIEM_DLP", "IND_BRUTE_FORCE"),
        ("CTRL_SIEM_DLP", "IND_OAUTH_ANOMALY"),
        ("CTRL_SIEM_DLP", "IND_SMB_SCAN"),
        ("CTRL_EGRESS_FILTER", "IND_OUTBOUND_LDAP"),
        ("CTRL_EGRESS_FILTER", "IND_REV_SHELL"),
    ]
    for ctrl, ind in monitors_edges:
        ont.add_triple(ctrl, "monitors", ind)

    # precedes(AttackTechnique, AttackTechnique) — Kill-Chain progression
    precedes_edges = [
        ("TECH_T1190", "TECH_T1059"),
        ("TECH_T1190", "TECH_T1003"),
        ("TECH_T1566", "TECH_T1059"),
        ("TECH_T1059", "TECH_T1068"),
        ("TECH_T1059", "TECH_T1041"),
        ("TECH_T1068", "TECH_T1003"),
        ("TECH_T1068", "TECH_T1021"),
        ("TECH_T1078", "TECH_T1528"),
        ("TECH_T1528", "TECH_T1041"),
        ("TECH_T1003", "TECH_T1021"),
        ("TECH_T1003", "TECH_T1041"),
        ("TECH_T1021", "TECH_T1486"),
    ]
    for t1, t2 in precedes_edges:
        ont.add_triple(t1, "precedes", t2)

    # Materialize TBox subsumption & inverse properties
    ont.materialize_tbox_and_inverse()
    return ont


# =========================================================================
# 5. SIX INSTRUCTOR-READY TEST CASE SCENARIOS
# =========================================================================
SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "TC-01",
        "title": "TC-01: SQL Injection to Database Exfiltration Chain",
        "category": "Multi-Stage Attack Chain",
        "description": (
            "Customer Web Portal has an unmitigated SQL Injection flaw and connects to the "
            "Customer PII Database (which has excessive DB privileges). HTTP logs show SQL UNION "
            "spikes and anomalous bulk SELECT transfers. No preventive controls are enabled."
        ),
        "expected_verdict": "CRITICAL_INCIDENT",
        "reasoning_highlight": (
            "Demonstrates Forward-Chaining rules R2 (Exposed Surface), R3 (Indicator Hypothesis), "
            "R4 (Active Threat Convergence), R5 (Multi-Hop Attack Chain across connected assets), "
            "and R6 (Prioritized Control Recommendation)."
        ),
        "asset_vulnerabilities": {
            "ASSET_WEB_PORTAL": ["VULN_SQLI"],
            "ASSET_CORE_DB": ["VULN_WEAK_DB_AUTH"],
        },
        "observed_indicators": {
            "ASSET_WEB_PORTAL": ["IND_SQL_PAYLOAD"],
            "ASSET_CORE_DB": ["IND_BULK_DB_DUMP"],
        },
        "active_controls": {
            "ASSET_WEB_PORTAL": [],
            "ASSET_CORE_DB": [],
        },
        "network_links": [
            ["ASSET_WEB_PORTAL", "ASSET_CORE_DB"],
        ],
    },
    {
        "id": "TC-02",
        "title": "TC-02: Defeasible Reasoning — Mitigated SQL Injection",
        "category": "Non-Monotonic / Default Reasoning",
        "description": (
            "Same SQL Injection vulnerability exists in legacy code on Customer Web Portal and "
            "automated scanner probes trigger SQL payload logs, BUT Parameterized Queries and WAF "
            "are actively enforced on the portal."
        ),
        "expected_verdict": "MITIGATED_LOW_RISK",
        "reasoning_highlight": (
            "Demonstrates Non-Monotonic / Defeasible Reasoning (Negation-as-Failure): "
            "R2-EXPOSURE is DEFEATED because implemented preventive controls mitigate VULN_SQLI, "
            "preventing escalation to ActiveThreat despite observed probe indicators."
        ),
        "asset_vulnerabilities": {
            "ASSET_WEB_PORTAL": ["VULN_SQLI"],
        },
        "observed_indicators": {
            "ASSET_WEB_PORTAL": ["IND_SQL_PAYLOAD"],
        },
        "active_controls": {
            "ASSET_WEB_PORTAL": ["CTRL_PARAM_QUERY", "CTRL_WAF"],
        },
        "network_links": [
            ["ASSET_WEB_PORTAL", "ASSET_CORE_DB"],
        ],
    },
    {
        "id": "TC-03",
        "title": "TC-03: Phishing to Ransomware Lateral Movement",
        "category": "Kill-Chain Propagation",
        "description": (
            "Finance Workstation-04 allows unsigned Office macros and lacks a kernel patch; "
            "it connects to Enterprise File Server which exposes legacy SMBv1 shares. EDR/host "
            "logs detect Word spawning encoded PowerShell, LSASS reading, SMB sweeping, and mass file renames."
        ),
        "expected_verdict": "CRITICAL_INCIDENT",
        "reasoning_highlight": (
            "Demonstrates 4-stage kill-chain reasoning: T1566 -> T1059 -> T1068 -> T1021 -> T1486, "
            "propagating from EndpointHost to FileStorage and recommending GPO Macro Blocking, OS Patch, "
            "SMB Segmentation, and Immutable Backups."
        ),
        "asset_vulnerabilities": {
            "ASSET_CORP_PC": ["VULN_MACRO_EXEC", "VULN_UNPATCHED_PRIV"],
            "ASSET_FILE_SRV": ["VULN_SMBV1_OPEN"],
        },
        "observed_indicators": {
            "ASSET_CORP_PC": ["IND_OFFICE_PS", "IND_LSASS_READ"],
            "ASSET_FILE_SRV": ["IND_SMB_SCAN", "IND_MASS_RENAME"],
        },
        "active_controls": {
            "ASSET_CORP_PC": [],
            "ASSET_FILE_SRV": [],
        },
        "network_links": [
            ["ASSET_CORP_PC", "ASSET_FILE_SRV"],
        ],
    },
    {
        "id": "TC-04",
        "title": "TC-04: Cloud Identity Abuse & Token Theft",
        "category": "Identity & Access Threat",
        "description": (
            "Cloud Identity Provider lacks phishing-resistant MFA and hosts an over-privileged IAM role. "
            "Identity telemetry shows brute-force bursts, impossible travel, and unusual OAuth token minting."
        ),
        "expected_verdict": "CRITICAL_INCIDENT",
        "reasoning_highlight": (
            "Demonstrates multi-indicator certainty accumulation on T1078 and T1528, proving "
            "ActiveThreat on IdentityProvider and recommending FIDO2 MFA + Least-Privilege IAM."
        ),
        "asset_vulnerabilities": {
            "ASSET_IAM_IDP": ["VULN_NO_MFA", "VULN_OVERPRIV_IAM"],
        },
        "observed_indicators": {
            "ASSET_IAM_IDP": ["IND_BRUTE_FORCE", "IND_IMPOSSIBLE_TRAVEL", "IND_OAUTH_ANOMALY"],
        },
        "active_controls": {
            "ASSET_IAM_IDP": ["CTRL_SIEM_DLP"],
        },
        "network_links": [],
    },
    {
        "id": "TC-05",
        "title": "TC-05: Abductive Diagnosis (Indicators Only, Unknown Vulns)",
        "category": "Abductive Reasoning / Hypothesis Generation",
        "description": (
            "SOC analysts observe suspicious JNDI header strings and unexpected outbound LDAP callbacks "
            "on Public API Gateway, before any vulnerability scan has completed."
        ),
        "expected_verdict": "SUSPICIOUS_ACTIVITY",
        "reasoning_highlight": (
            "Demonstrates Indicator-Driven Hypothesis (R3) + Abductive Reasoning: without known "
            "vulnerabilities asserted, the engine abduces T1190/T1059 and infers VULN_LOG4SHELL "
            "as the prime root-cause vulnerability to investigate and patch."
        ),
        "asset_vulnerabilities": {},
        "observed_indicators": {
            "ASSET_API_GW": ["IND_JNDI_STRING", "IND_OUTBOUND_LDAP"],
        },
        "active_controls": {},
        "network_links": [
            ["ASSET_API_GW", "ASSET_CORE_DB"],
        ],
    },
    {
        "id": "TC-06",
        "title": "TC-06: Log4Shell RCE & Reverse Shell Compromise",
        "category": "Active Remote Code Execution",
        "description": (
            "Public API Gateway runs vulnerable Log4j without patching or egress filtering. "
            "Logs confirm JNDI lookup payloads, outbound LDAP callback, and an active reverse shell."
        ),
        "expected_verdict": "CRITICAL_INCIDENT",
        "reasoning_highlight": (
            "Demonstrates high-confidence convergence across 3 independent indicators + RCE flaw, "
            "producing an immediate CRITICAL_INCIDENT verdict and recommending Log4j upgrade + egress filtering."
        ),
        "asset_vulnerabilities": {
            "ASSET_API_GW": ["VULN_LOG4SHELL"],
        },
        "observed_indicators": {
            "ASSET_API_GW": ["IND_JNDI_STRING", "IND_OUTBOUND_LDAP", "IND_REV_SHELL"],
        },
        "active_controls": {
            "ASSET_API_GW": [],
        },
        "network_links": [
            ["ASSET_API_GW", "ASSET_CORE_DB"],
        ],
    },
]
