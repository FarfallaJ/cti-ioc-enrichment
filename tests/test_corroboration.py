"""Corroboration + conflict-flagging tests (no network)."""
from types import SimpleNamespace as NS
from ioc_enrich.corroboration import corroboration


def _a(agg, source_verdicts):
    srcs = [NS(source=f"s{i}", verdict=NS(value=v)) for i, v in enumerate(source_verdicts)]
    return NS(ioc="x", verdict=NS(value=agg), sources=srcs)


def test_uncontested_all_agree():
    c = corroboration(_a("malicious", ["malicious", "suspicious", "unknown"]))
    assert c["disagree"] == 0 and c["score"] == 1.0 and c["label"] == "uncontested"
    assert c["conflicts"] == []


def test_benign_with_adverse_source_is_conflict():
    c = corroboration(_a("benign", ["benign", "malicious"]))
    assert c["disagree"] == 1 and c["conflicts"] == [("s1", "malicious")]
    assert c["label"] in ("contested", "conflicted")


def test_malicious_with_benign_source_is_conflict():
    c = corroboration(_a("malicious", ["malicious", "malicious", "benign"]))
    assert c["agree"] == 2 and c["disagree"] == 1
    assert c["score"] == round(2/3, 2) and c["label"] == "contested"
    assert c["conflicts"] == [("s2", "benign")]


def test_conflicted_label_when_minority_agrees():
    c = corroboration(_a("benign", ["benign", "malicious", "malicious"]))
    assert c["score"] < 0.5 and c["label"] == "conflicted"


def test_no_scoreable_sources():
    c = corroboration(_a("unknown", ["unknown", "error"]))
    assert c["score"] is None and c["label"] == "n/a"
