"""Diamond Model + ACH scaffold tests (no network)."""
from types import SimpleNamespace as NS
from ioc_enrich.tradecraft import diamond_model, ach_scaffold


def _a(verdict, risk, tags=None, pivots=None, src_verdicts=("malicious", "malicious")):
    srcs = [NS(source=f"s{i}", verdict=NS(value=v)) for i, v in enumerate(src_verdicts)]
    return NS(ioc="evil.test", ioc_type="domain", verdict=NS(value=verdict),
              risk_score=risk, tags=tags or [], pivots=pivots or {}, sources=srcs,
              hosting=(tags or [""])[0] if tags else "")


def test_diamond_pulls_actor_capability_infra():
    a = _a("malicious", 80, tags=["T1071", "bulletproof:Aeza"],
           pivots={"actor": ["APT-X"], "malware": ["Qakbot"]})
    dm = diamond_model([a])
    assert dm["adversary"] == ["APT-X"]
    assert dm["capability"] == ["Qakbot"]
    assert dm["infrastructure"][0]["ioc"] == "evil.test"
    assert "Not observed" in dm["victim"]


def test_diamond_capability_falls_back_to_attack():
    a = _a("malicious", 80, tags=["T1071"], pivots={})
    dm = diamond_model([a])
    assert dm["capability"][0].startswith("ATT&CK:")
    assert dm["adversary"] == ["Unattributed"]


def test_ach_none_when_no_adverse():
    assert ach_scaffold([_a("benign", 5, src_verdicts=("benign",))]) is None


def test_ach_leading_h1_for_strong_malicious():
    a = _a("malicious", 85, tags=["bulletproof:Aeza"], pivots={"malware": ["Cobalt Strike"]})
    ach = ach_scaffold([a])
    assert ach["leading"] == "H1"
    assert ach["inconsistency"]["H1"] == 0
    assert ach["inconsistency"]["H3"] >= ach["inconsistency"]["H1"]


def test_ach_conflict_raises_h2_h3_support():
    # a dissenting benign source is consistent with H2/H3
    a = _a("suspicious", 55, src_verdicts=("suspicious", "benign"))
    ach = ach_scaffold([a])
    rows = [r for r in ach["rows"] if "dissents" in r["evidence"]]
    assert rows and rows[0]["H2"] == "C" and rows[0]["H3"] == "C"
