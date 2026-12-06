"""Phase 5f: ad-click tracking-parameter explainer."""
from ioc_enrich.urlclean import explain


def test_explain_identifies_networks_and_cleans():
    out = explain("https://shop.example.com/p/42?utm_source=google&gclid=abc123"
                  "&fbclid=xyz&mc_eid=u99&color=red")
    assert out["cleaned"].endswith("color=red")
    by = {p["param"]: p for p in out["tracking_params"]}
    assert by["gclid"]["reports_to"] == "Google Ads"
    assert by["fbclid"]["reports_to"].startswith("Meta")
    assert "analytics" in by["utm_source"]["reports_to"].lower()
    assert "recipient" in by["mc_eid"]["purpose"].lower()   # privacy note
    assert out["count"] == 4


def test_explain_no_tracking():
    out = explain("https://example.com/page?id=7")
    assert out["count"] == 0 and out["tracking_params"] == []
