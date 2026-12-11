"""Per-source quota ledger — no network (source adapters are faked)."""
import ioc_enrich.engine as E
from ioc_enrich import quota as Q
from ioc_enrich.sources.base import SourceResult, Verdict


def _fake_registry(monkeypatch, calls):
    def mk(name):
        def q(ioc, t):
            calls.append(name)
            return SourceResult(source=name, ioc=ioc, ioc_type=t,
                                verdict=Verdict.BENIGN, score=0.0)
        return q
    names = ["virustotal", "greynoise", "abusech", "internetdb"]
    monkeypatch.setattr(E, "REGISTRY", {n: mk(n) for n in names})
    monkeypatch.setattr(E, "SUPPORTS", {n: {"ipv4"} for n in names})
    return names


def test_ledger_spends_then_skips():
    led = Q.QuotaLedger({"greynoise": 2})
    assert [led.allow("greynoise") for _ in range(4)] == [True, True, False, False]
    assert led.used("greynoise") == 2 and led.remaining("greynoise") == 0
    assert led.skipped_sources() == [{"source": "greynoise", "skipped_lookups": 2,
                                      "reason": "per-run budget spent (2 lookups)"}]
    assert led.line() == "greynoise 2/2"


def test_unmetered_and_unlimited():
    led = Q.QuotaLedger({"virustotal": None})
    for _ in range(50):
        assert led.allow("internetdb") and led.allow("virustotal")
    assert led.used("internetdb") == 0  # keyless sources aren't metered
    assert "virustotal 50/∞" in led.line()


def test_budgets_from_env(monkeypatch):
    monkeypatch.setenv("STATION_BUDGET_GREYNOISE", "3")
    monkeypatch.setenv("STATION_BUDGET_VIRUSTOTAL", "unlimited")
    monkeypatch.setenv("STATION_BUDGET_OTX", "junk")
    b = Q.budgets_from_env()
    assert b["greynoise"] == 3 and b["virustotal"] is None
    assert b["otx"] == Q.DEFAULT_BUDGETS["otx"]
    assert Q.new_ledger(greynoise=0).budget("greynoise") == 0


def test_external_meter_in_line():
    led = Q.QuotaLedger({"greynoise": 5})
    led.note("shodan-query", 2, 25)
    led.allow("greynoise")
    assert led.line() == "shodan-query 2/25 · greynoise 1/5"
    assert led.to_dict()["meters"]["shodan-query"] == {"used": 2, "budget": 25}


def test_scarce_override(monkeypatch):
    assert "greynoise" in Q.scarce_sources()
    monkeypatch.setenv("STATION_SCARCE_SOURCES", "virustotal")
    assert Q.scarce_sources() == {"virustotal"}
    assert Q.cheap_sources(["virustotal", "greynoise"]) == ["greynoise"]


def test_engine_skips_spent_source_and_reports_it(monkeypatch):
    calls = []
    names = _fake_registry(monkeypatch, calls)
    led = Q.QuotaLedger({"greynoise": 1, "virustotal": 5, "abusech": 5})
    a1 = E.enrich("8.8.4.4", names, ledger=led)
    a2 = E.enrich("9.9.9.9", names, ledger=led)
    assert calls.count("greynoise") == 1
    assert a1.skipped_sources == [] and a2.skipped_sources == ["greynoise"]
    assert a2.to_dict()["skipped_sources"] == ["greynoise"]
    assert "skipped_sources" not in a1.to_dict()
    assert {s.source for s in a2.sources} == {"virustotal", "abusech", "internetdb"}


def test_engine_prior_merges_without_repeat_lookups(monkeypatch):
    calls = []
    _fake_registry(monkeypatch, calls)
    first = E.enrich("8.8.4.4", ["abusech", "internetdb"])
    second = E.enrich("8.8.4.4", ["virustotal", "abusech"], prior=first.sources)
    assert sorted(calls) == ["abusech", "internetdb", "virustotal"]
    assert {s.source for s in second.sources} == {"abusech", "internetdb", "virustotal"}


def test_triage_reports_quota(monkeypatch):
    import ioc_enrich.triage as T
    seen = {}

    def fake_bulk(iocs, sources=None, workers=4, ledger=None, **k):
        seen["ledger"] = ledger
        ledger.allow("greynoise")
        return []
    monkeypatch.setattr(T, "enrich_bulk", fake_bulk)
    out = T.triage(["8.8.4.4"])
    assert isinstance(seen["ledger"], Q.QuotaLedger)
    assert out["quota"]["line"].startswith("greynoise 1/")
    assert out["quota"]["skipped_sources"] == []
