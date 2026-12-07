"""SSVC-style vuln prioritisation tests (all fetchers injected — no network)."""
from ioc_enrich.vuln import classify, assess_cve, prioritize, _derive_ssvc, vuln_markdown


def test_classify_tiers():
    assert classify(True, "active", 9.8, 0.9)[0] == "P1"       # KEV + critical
    assert classify(True, "active", 5.0, 0.1)[0] == "P2"       # KEV, low sev
    assert classify(False, "none", 7.5, 0.1)[0] == "P3"        # high CVSS only
    assert classify(False, "none", 4.0, 0.95)[0] == "P3"       # top-decile EPSS
    assert classify(False, "poc", 4.0, 0.1)[0] == "P3"         # SSVC poc
    assert classify(False, "none", 4.0, 0.1)[0] == "P4"        # nothing


def test_derive_ssvc_proxy():
    assert _derive_ssvc(True, 0.1) == "active"
    assert _derive_ssvc(False, 0.6) == "poc"
    assert _derive_ssvc(False, 0.1) == "none"
    assert _derive_ssvc(False, None) == "none"


def test_assess_cve_with_injected_fetchers():
    r = assess_cve("cve-2021-44228",
                   kev_set={"CVE-2021-44228"},
                   epss_fn=lambda c: (0.97, 0.99),
                   nvd_fn=lambda c: (10.0, "CRITICAL"))
    assert r["cve"] == "CVE-2021-44228"
    assert r["priority"] == "P1" and r["kev"] is True
    assert r["ssvc_exploitation"] == "active" and r["cvss"] == 10.0


def test_prioritize_sorts_and_summarises():
    kev = {"CVE-2021-44228"}
    epss = {"CVE-2021-44228": (0.97, 0.99), "CVE-2020-0001": (0.02, 0.30),
            "CVE-2019-0999": (0.80, 0.95)}
    cvss = {"CVE-2021-44228": (10.0, "CRITICAL"), "CVE-2020-0001": (5.0, "MEDIUM"),
            "CVE-2019-0999": (4.0, "MEDIUM")}
    out = prioritize(
        ["CVE-2020-0001", "CVE-2021-44228", "CVE-2019-0999"],
        kev_loader=lambda: kev,
        epss_fn=lambda c: epss.get(c, (None, None)),
        nvd_fn=lambda c: cvss.get(c, (None, None)))
    tiers = [r["priority"] for r in out["results"]]
    assert tiers[0] == "P1"                      # log4shell first
    assert out["summary"]["P1"] == 1
    assert out["results"][-1]["priority"] == "P4"   # CVE-2020-0001 monitors
    # CVE-2019-0999: top-decile EPSS -> P3
    p3 = next(r for r in out["results"] if r["cve"] == "CVE-2019-0999")
    assert p3["priority"] == "P3"


def test_prioritize_empty_and_markdown():
    assert prioritize([])["results"] == []
    md = prioritize(["CVE-2021-44228"],
                    kev_loader=lambda: {"CVE-2021-44228"},
                    epss_fn=lambda c: (0.9, 0.98),
                    nvd_fn=lambda c: (10.0, "CRITICAL"))["markdown"]
    assert "Vulnerability Prioritisation" in md and "P1" in md and "CVE-2021-44228" in md


def test_fetcher_failure_is_soft():
    # fetchers returning no data must still yield a (low) tier, never raise
    r = assess_cve("CVE-2000-0000", kev_set=set(),
                   epss_fn=lambda c: (None, None),
                   nvd_fn=lambda c: (None, None))
    assert r["priority"] == "P4" and r["cvss"] is None


# ------------------------------------------------------------ VulnCheck (no network)
import pytest
from ioc_enrich import vuln
from ioc_enrich.config import available_sources, source_status


@pytest.fixture(autouse=True)
def _no_live_vulncheck(monkeypatch):
    # Never let a real token in the developer's .env / keyring reach the network.
    monkeypatch.setattr(vuln, "_vulncheck_token", lambda: None)
    vuln._vc_cache.clear()


_VC_DOC = {
    "cve": ["CVE-2024-4577"], "date_added": "2024-06-07T00:00:00Z",
    "cisa_date_added": None, "knownRansomwareCampaignUse": "Known",
    "vulncheck_xdb": [{"xdb_id": "a"}, {"xdb_id": "b"}],
    "vulncheck_reported_exploitation": [{"url": "u1"}],
    "reported_exploited_by_vulncheck_canaries": True,
}


def test_vulncheck_summary_parses_evidence():
    s = vuln.vulncheck_kev_summary(_VC_DOC)
    assert s["listed"] and not s["in_cisa_kev"] and s["ransomware"]
    assert s["exploit_count"] == 2 and s["exploitation_reports"] == 1
    assert s["canary_exploitation"] is True
    assert vuln.vulncheck_kev_summary(None) is None


def test_vulncheck_only_kev_counts_as_active():
    r = assess_cve("CVE-2024-4577", kev_set=set(),
                   epss_fn=lambda c: (0.9, 0.99),
                   nvd_fn=lambda c: (9.8, "CRITICAL"),
                   vc_kev_fn=lambda c: vuln.vulncheck_kev_summary(_VC_DOC))
    assert r["kev"] is True and r["kev_sources"] == ["VulnCheck"]
    assert r["priority"] == "P1" and r["ssvc_exploitation"] == "active"
    assert "not yet in CISA KEV" in r["rationale"] and "ransomware" in r["rationale"]


def test_cisa_and_vulncheck_both_listed():
    doc = dict(_VC_DOC, cisa_date_added="2024-06-12T00:00:00Z")
    r = assess_cve("CVE-2024-4577", kev_set=set(),
                   epss_fn=lambda c: (None, None), nvd_fn=lambda c: (5.0, "MEDIUM"),
                   vc_kev_fn=lambda c: vuln.vulncheck_kev_summary(doc))
    assert r["kev_sources"] == ["CISA", "VulnCheck"] and r["priority"] == "P2"
    assert "not yet in CISA KEV" not in r["rationale"]


def test_no_vulncheck_keeps_old_behaviour():
    r = assess_cve("CVE-2000-0001", kev_set=set(), epss_fn=lambda c: (None, None),
                   nvd_fn=lambda c: (None, None))
    assert r["kev_sources"] == [] and r["vulncheck"] is None and r["priority"] == "P4"
    out = prioritize(["CVE-2000-0001"], kev_loader=set, epss_fn=lambda c: (None, None),
                     nvd_fn=lambda c: (None, None))
    assert out["data_sources"] == ["CISA KEV"]
    assert "VulnCheck" not in out["markdown"]


def test_markdown_carries_vulncheck_attribution():
    out = prioritize(["CVE-2024-4577"], kev_loader=set,
                     epss_fn=lambda c: (0.9, 0.99), nvd_fn=lambda c: (9.8, "CRITICAL"),
                     vc_kev_fn=lambda c: vuln.vulncheck_kev_summary(_VC_DOC))
    assert out["data_sources"] == ["CISA KEV", "VulnCheck KEV"]
    assert "VulnCheck KEV" in out["markdown"] and "vulncheck.com/kev" in out["markdown"]
    assert "| VulnCheck |" in out["markdown"]


class _Resp:
    def __init__(self, payload, status=200):
        self._p, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._p


def test_vc_get_sends_bearer_and_caches(monkeypatch):
    calls = []

    def fake_get(url, params=None, headers=None, timeout=None):
        calls.append((url, params, headers))
        return _Resp({"data": [_VC_DOC]})
    monkeypatch.setattr(vuln.requests, "get", fake_get)
    d1 = vuln._vc_get("vulncheck-kev", "CVE-2024-4577", "tok")
    d2 = vuln._vc_get("vulncheck-kev", "CVE-2024-4577", "tok")
    assert d1 == d2 == _VC_DOC and len(calls) == 1          # second hit cached
    url, params, headers = calls[0]
    assert url.endswith("/v3/index/vulncheck-kev") and params == {"cve": "CVE-2024-4577"}
    assert headers["Authorization"] == "Bearer tok"


def test_vc_get_fails_soft_and_does_not_cache_errors(monkeypatch):
    monkeypatch.setattr(vuln.requests, "get",
                        lambda *a, **k: _Resp({}, status=401))
    assert vuln._vc_get("vulncheck-kev", "CVE-2024-4577", "bad") is None
    assert ("vulncheck-kev", "CVE-2024-4577") not in vuln._vc_cache
    assert vuln._vc_get("vulncheck-kev", "CVE-2024-4577", None) is None  # no token


def test_nvd_prefers_nvdpp_then_falls_back(monkeypatch):
    nvdpp = {"id": "CVE-2024-4577", "metrics": {"cvssMetricV31": [
        {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}
    nist = {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [
        {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}}]}

    def fake_get(url, params=None, headers=None, timeout=None):
        if "vulncheck" in url:
            return _Resp({"data": [nvdpp]})
        return _Resp(nist)
    monkeypatch.setattr(vuln.requests, "get", fake_get)
    assert vuln._nvd("CVE-2024-4577", vc_token="tok") == (9.8, "CRITICAL")
    assert vuln._nvd("CVE-2024-4577") == (7.5, "HIGH")       # no token -> NIST


def test_vulncheck_is_aux_key_not_enrichment_source(monkeypatch):
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "x")
    assert "vulncheck" in source_status()
    assert "vulncheck" not in available_sources()
