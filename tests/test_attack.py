"""Phase 5 Tier 1 #2: ATT&CK technique lookup, TTP table, Navigator layer."""
from ioc_enrich import attack
from ioc_enrich.agent.orchestrate import _deterministic_brief
from ioc_enrich.aggregate import Assessment
from ioc_enrich.sources.base import Verdict


def test_lookup_with_subtechnique_fallback():
    assert attack.lookup("T1566") == ("Phishing", "Initial Access")
    assert attack.lookup("T1566.001") == ("Phishing", "Initial Access")  # parent
    assert attack.lookup("T9999") == ("", "Unknown")


def test_ttp_table_sorted_by_tactic_and_deduped():
    rows = attack.ttp_table(["T1486", "T1566", "T1566", "T1071"])
    ids = [r["technique_id"] for r in rows]
    assert ids == ["T1566", "T1071", "T1486"]      # IA -> C2 -> Impact; deduped
    assert all(r["tactic"] and r["name"] for r in rows)


def test_navigator_layer_shape():
    layer = attack.navigator_layer(["T1566", "T1071", "T1566"], name="Case X")
    assert layer["domain"] == "enterprise-attack" and layer["name"] == "Case X"
    assert {t["techniqueID"] for t in layer["techniques"]} == {"T1566", "T1071"}
    assert layer["versions"]["layer"] and layer["gradient"]["colors"]


def test_brief_renders_attack_table():
    a = Assessment("1.2.3.4", "ipv4", Verdict.MALICIOUS, 80, [],
                   ["T1071", "T1566", "port:443"], "now")
    md = _deterministic_brief("T", [a])
    assert "## MITRE ATT&CK Techniques" in md
    assert "| Tactic | Technique | Name |" in md
    assert "Phishing" in md and "Application Layer Protocol" in md


def test_navigator_layer_targets_attack_v18():
    from ioc_enrich.attack import navigator_layer, ATTACK_VERSION
    lyr = navigator_layer(["T1071"])
    assert ATTACK_VERSION == "18"
    assert lyr["versions"]["attack"] == "18"


def test_modern_cloud_technique_resolves():
    from ioc_enrich.attack import lookup
    name, tactic = lookup("T1651")
    assert name == "Cloud Administration Command" and tactic == "Execution"
