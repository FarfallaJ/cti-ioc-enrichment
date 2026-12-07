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
