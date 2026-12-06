"""Phase 5g (Station): shared-hosting / bulletproof ASN tagging."""
from ioc_enrich.hosting import hosting_from_text
from ioc_enrich.aggregate import assess
from ioc_enrich.sources.base import SourceResult, Verdict


def test_hosting_from_text_classes():
    assert hosting_from_text("DDoS-Guard LTD") == ("bulletproof", "DDoS-Guard")
    assert hosting_from_text("TRELLIAN-AU")[0] == "shared-hosting"
    assert hosting_from_text("Acme Legit Hosting Inc") is None


def test_bulletproof_ip_tagged():
    results = [SourceResult("rdap", "1.2.3.4", "ipv4", Verdict.UNKNOWN, 0.0, "net",
                            raw={"name": "STARK INDUSTRIES SOLUTIONS LTD"})]
    a = assess("1.2.3.4", "ipv4", results)
    assert a.hosting == "bulletproof:Stark Industries Solutions"
    assert any(t.startswith("bulletproof:") for t in a.tags)


def test_shared_hosting_ip_tagged():
    results = [SourceResult("rdap", "103.224.212.141", "ipv4", Verdict.UNKNOWN, 0.0,
                            "net", raw={"name": "TRELLIAN-AU"})]
    a = assess("103.224.212.141", "ipv4", results)
    assert a.hosting == "shared-hosting:Trellian (parking)"


def test_cdn_takes_precedence_over_hosting():
    results = [SourceResult("rdap", "1.1.1.1", "ipv4", Verdict.UNKNOWN, 0.0, "net",
                            raw={"name": "CLOUDFLARENET"})]
    a = assess("1.1.1.1", "ipv4", results)
    assert a.hosting.startswith("shared-cdn:")
