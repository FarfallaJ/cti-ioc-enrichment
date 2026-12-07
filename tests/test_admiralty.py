"""Admiralty / STANAG 2511 grading tests (no network)."""
from types import SimpleNamespace
from ioc_enrich.admiralty import (reliability, credibility, grade, grading_table,
                                   RELIABILITY_LABEL, CREDIBILITY_LABEL)


def _src(name, verdict, raw=None, error=""):
    return SimpleNamespace(source=name, verdict=SimpleNamespace(value=verdict),
                           raw=raw or {}, error=error)


def test_reliability_known_and_unknown():
    assert reliability("crtsh")[0] == "A"
    assert reliability("virustotal")[0] == "B"
    assert reliability("otx")[0] == "C"
    assert reliability("abuseipdb")[0] == "B"
    assert reliability("internetdb")[0] == "B"
    assert reliability("mystery")[0] == "F"  # unrecognized -> cannot judge


def test_credibility_scale():
    assert credibility(_src("vt", "malicious", {"x": 1})) == 2
    assert credibility(_src("otx", "suspicious", {"p": 1})) == 3
    assert credibility(_src("crtsh", "unknown", {"certs": 5})) == 2   # factual record
    assert credibility(_src("x", "unknown", {})) == 6                 # nothing returned
    assert credibility(_src("x", "benign", {}, error="timeout")) == 6 # error dominates


def test_grade_string():
    assert grade(_src("virustotal", "malicious", {"x": 1})) == "B2"
    assert grade(_src("otx", "suspicious", {"p": 1})) == "C3"


def test_grading_table_collapses_most_credible():
    a1 = SimpleNamespace(sources=[_src("otx", "unknown", {}),
                                   _src("virustotal", "malicious", {"x": 1})])
    a2 = SimpleNamespace(sources=[_src("otx", "suspicious", {"p": 1})])
    rows = {r["source"]: r for r in grading_table([a1, a2])}
    assert rows["virustotal"]["rating"] == "B2"
    assert rows["otx"]["rating"] == "C3"           # best of (6, 3) -> 3
    assert rows["otx"]["reliability"] == RELIABILITY_LABEL["C"]
    assert rows["otx"]["credibility"] == CREDIBILITY_LABEL[3]
