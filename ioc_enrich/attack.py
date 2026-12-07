"""MITRE ATT&CK technique lookup -> structured TTP table + Navigator layer.

Ships a curated set of common enterprise techniques (id -> name, tactic) so it
works offline; set $ATTACK_DATA_FILE to a JSON map {"T1566": {"name": "...",
"tactic": "..."}} to extend/override with the full ATT&CK corpus. Sub-technique
IDs (T1566.001) fall back to their parent for naming.
"""
from __future__ import annotations
import json
import os

# ATT&CK content version this mapping targets (MITRE ATT&CK v18, Oct 2025).
ATTACK_VERSION = "18"
NAVIGATOR_VERSION = "5.1.0"
LAYER_VERSION = "4.5"

# kill-chain tactic order for sorting a TTP table
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]

# Curated common techniques (id -> (name, tactic)). Not exhaustive; extend via file.
TECHNIQUES: dict[str, tuple[str, str]] = {
    # Reconnaissance
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1592": ("Gather Victim Host Information", "Reconnaissance"),
    "T1589": ("Gather Victim Identity Information", "Reconnaissance"),
    "T1590": ("Gather Victim Network Information", "Reconnaissance"),
    "T1598": ("Phishing for Information", "Reconnaissance"),
    "T1596": ("Search Open Technical Databases", "Reconnaissance"),
    "T1593": ("Search Open Websites/Domains", "Reconnaissance"),
    # Resource Development
    "T1583": ("Acquire Infrastructure", "Resource Development"),
    "T1584": ("Compromise Infrastructure", "Resource Development"),
    "T1587": ("Develop Capabilities", "Resource Development"),
    "T1588": ("Obtain Capabilities", "Resource Development"),
    "T1585": ("Establish Accounts", "Resource Development"),
    "T1586": ("Compromise Accounts", "Resource Development"),
    "T1608": ("Stage Capabilities", "Resource Development"),
    # Initial Access
    "T1566": ("Phishing", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1189": ("Drive-by Compromise", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1195": ("Supply Chain Compromise", "Initial Access"),
    "T1199": ("Trusted Relationship", "Initial Access"),
    "T1091": ("Replication Through Removable Media", "Initial Access"),
    # Execution
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1203": ("Exploitation for Client Execution", "Execution"),
    "T1569": ("System Services", "Execution"),
    "T1053": ("Scheduled Task/Job", "Execution"),
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1106": ("Native API", "Execution"),
    # Persistence
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1505": ("Server Software Component", "Persistence"),
    "T1546": ("Event Triggered Execution", "Persistence"),
    "T1197": ("BITS Jobs", "Persistence"),
    # Privilege Escalation
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1055": ("Process Injection", "Privilege Escalation"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1484": ("Domain or Tenant Policy Modification", "Privilege Escalation"),
    # Defense Evasion
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1036": ("Masquerading", "Defense Evasion"),
    "T1112": ("Modify Registry", "Defense Evasion"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1497": ("Virtualization/Sandbox Evasion", "Defense Evasion"),
    "T1553": ("Subvert Trust Controls", "Defense Evasion"),
    "T1205": ("Traffic Signaling", "Defense Evasion"),
    # Credential Access
    "T1110": ("Brute Force", "Credential Access"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1056": ("Input Capture", "Credential Access"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1558": ("Steal or Forge Kerberos Tickets", "Credential Access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "Credential Access"),
    "T1539": ("Steal Web Session Cookie", "Credential Access"),
    # Discovery
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    # Lateral Movement
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1210": ("Exploitation of Remote Services", "Lateral Movement"),
    "T1534": ("Internal Spearphishing", "Lateral Movement"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement"),
    "T1550": ("Use Alternate Authentication Material", "Lateral Movement"),
    # Collection
    "T1005": ("Data from Local System", "Collection"),
    "T1114": ("Email Collection", "Collection"),
    "T1113": ("Screen Capture", "Collection"),
    "T1119": ("Automated Collection", "Collection"),
    "T1560": ("Archive Collected Data", "Collection"),
    # Command and Control
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1573": ("Encrypted Channel", "Command and Control"),
    "T1095": ("Non-Application Layer Protocol", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    "T1090": ("Proxy", "Command and Control"),
    "T1568": ("Dynamic Resolution", "Command and Control"),
    "T1102": ("Web Service", "Command and Control"),
    "T1219": ("Remote Access Software", "Command and Control"),
    "T1104": ("Multi-Stage Channels", "Command and Control"),
    # Exfiltration
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    # Impact
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1489": ("Service Stop", "Impact"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
    "T1485": ("Data Destruction", "Impact"),
    "T1491": ("Defacement", "Impact"),
    "T1565": ("Data Manipulation", "Impact"),
    # Modern infrastructure (cloud / container / CI-CD / virtualization) — emphasized in ATT&CK v17-v18
    "T1651": ("Cloud Administration Command", "Execution"),
    "T1648": ("Serverless Execution", "Execution"),
    "T1609": ("Container Administration Command", "Execution"),
    "T1610": ("Deploy Container", "Defense Evasion"),
    "T1613": ("Container and Resource Discovery", "Discovery"),
    "T1619": ("Cloud Storage Object Discovery", "Discovery"),
    "T1538": ("Cloud Service Dashboard", "Discovery"),
    "T1526": ("Cloud Service Discovery", "Discovery"),
    "T1580": ("Cloud Infrastructure Discovery", "Discovery"),
    "T1552.007": ("Container API Credentials", "Credential Access"),
}

_FILE_LOADED = False


def _load_file() -> None:
    global _FILE_LOADED
    if _FILE_LOADED:
        return
    _FILE_LOADED = True
    path = os.environ.get("ATTACK_DATA_FILE")
    if not path:
        return
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            data = json.load(fh) or {}
        for tid, meta in data.items():
            name = (meta or {}).get("name")
            tactic = (meta or {}).get("tactic")
            if name and tactic:
                TECHNIQUES[tid.upper()] = (name, tactic)
    except Exception:  # noqa: BLE001 — a bad file must never break analysis
        pass


def lookup(technique_id: str) -> tuple[str, str]:
    """Return (name, tactic) for a technique ID, falling back to its parent, then
    to ("", "Unknown") if unknown."""
    _load_file()
    tid = (technique_id or "").strip().upper()
    if tid in TECHNIQUES:
        return TECHNIQUES[tid]
    parent = tid.split(".")[0]
    if parent in TECHNIQUES:
        return TECHNIQUES[parent]
    return ("", "Unknown")


def ttp_table(technique_ids) -> list[dict]:
    """[{tactic, technique_id, name}] sorted by kill-chain tactic, deduped."""
    rows = {}
    for tid in technique_ids or []:
        t = (tid or "").strip().upper()
        if not t:
            continue
        name, tactic = lookup(t)
        rows[t] = {"tactic": tactic, "technique_id": t, "name": name or "(unmapped)"}

    def _key(r):
        try:
            ti = TACTIC_ORDER.index(r["tactic"])
        except ValueError:
            ti = len(TACTIC_ORDER)
        return (ti, r["technique_id"])
    return sorted(rows.values(), key=_key)


def navigator_layer(technique_ids, name: str = "Oxcart ATT&CK layer",
                    description: str = "") -> dict:
    """A MITRE ATT&CK Navigator layer (v4.5) highlighting the given techniques."""
    seen = []
    for tid in technique_ids or []:
        t = (tid or "").strip().upper()
        if t and t not in seen:
            seen.append(t)
    techniques = [{
        "techniqueID": t,
        "score": 1,
        "color": "#e60d0d",
        "comment": " / ".join(x for x in lookup(t) if x),
        "enabled": True,
    } for t in seen]
    return {
        "name": name,
        "versions": {"layer": LAYER_VERSION, "navigator": NAVIGATOR_VERSION, "attack": ATTACK_VERSION},
        "domain": "enterprise-attack",
        "description": description or "Techniques surfaced by Station enrichment.",
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#e60d0d"], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": "Observed in enrichment", "color": "#e60d0d"}],
        "sorting": 0,
        "hideDisabled": False,
    }
