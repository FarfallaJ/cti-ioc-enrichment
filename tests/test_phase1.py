"""Phase 1 behavior: tracking-param stripping, CDN non-attribution, Certspotter
fallback, urlscan co-scanned labeling. No network, no keys."""
from ioc_enrich.urlclean import clean_url, split_tracking
from ioc_enrich.cdn import cdn_from_text
from ioc_enrich.aggregate import assess
from ioc_enrich.sources import crtsh, urlscan
from ioc_enrich.sources.base import SourceResult, Verdict


class FakeResp:
    def __init__(self, data, status=200):
        self._d = data
        self.status_code = status

    def json(self):
        return self._d

    def raise_for_status(self):
        if self.status_code >= 400 and self.status_code != 404:
            raise RuntimeError(f"HTTP {self.status_code}")


# -- 1a: tracking params --
def test_clean_url_strips_tracking():
    url = ("https://www.backmarket.com/en-us/p/xbox/e6059"
           "?utm_source=google&utm_medium=cpc&gbraid=0AAA&color=white")
    cleaned, removed = split_tracking(url)
    assert "utm_source" not in cleaned and "gbraid" not in cleaned
    assert "color=white" in cleaned
    assert set(removed) == {"utm_source", "utm_medium", "gbraid"}


def test_clean_url_defangs():
    assert clean_url("hxxps://a[.]b/x?gclid=1") == "https://a.b/x"


# -- 1b: CDN non-attribution --
def test_cdn_from_text():
    assert cdn_from_text("CLOUDFLARENET") == "Cloudflare"
    assert cdn_from_text("Akamai Technologies") == "Akamai"
    assert cdn_from_text("Acme Hosting LLC") is None


def test_cdn_ip_excludes_context_from_score():
    results = [
        SourceResult("rdap", "1.1.1.1", "ipv4", Verdict.UNKNOWN, 0.0, "net",
                     raw={"name": "CLOUDFLARENET"}),
        SourceResult("otx", "1.1.1.1", "ipv4", Verdict.MALICIOUS, 0.9, "port-scan pulses"),
        SourceResult("shodan", "1.1.1.1", "ipv4", Verdict.SUSPICIOUS, 0.6, "many ports"),
    ]
    a = assess("1.1.1.1", "ipv4", results)
    assert a.hosting == "shared-cdn:Cloudflare"
    assert a.verdict != Verdict.MALICIOUS
    assert a.risk_score == 0
    assert any(t.startswith("shared-cdn:") for t in a.tags)


def test_cdn_ip_still_honors_authoritative():
    results = [
        SourceResult("rdap", "1.1.1.1", "ipv4", Verdict.UNKNOWN, 0.0, "net",
                     raw={"name": "CLOUDFLARENET"}),
        SourceResult("virustotal", "1.1.1.1", "ipv4", Verdict.MALICIOUS, 0.9, "vt"),
        SourceResult("abuseipdb", "1.1.1.1", "ipv4", Verdict.MALICIOUS, 0.85, "abuse"),
    ]
    a = assess("1.1.1.1", "ipv4", results)
    assert a.verdict == Verdict.MALICIOUS


def test_non_cdn_ip_unaffected():
    results = [
        SourceResult("otx", "9.9.9.9", "ipv4", Verdict.MALICIOUS, 0.9, "pulses"),
        SourceResult("abuseipdb", "9.9.9.9", "ipv4", Verdict.MALICIOUS, 0.85, "abuse"),
    ]
    a = assess("9.9.9.9", "ipv4", results)
    assert a.verdict == Verdict.MALICIOUS and a.hosting == ""


# -- 1c: Certspotter fallback --
def test_crtsh_falls_back_to_certspotter(monkeypatch):
    def fake_get(url, **kw):
        if "crt.sh" in url:
            return FakeResp("boom", status=502)
        return FakeResp([{"dns_names": ["a.evil.test", "*.evil.test"]}])
    monkeypatch.setattr(crtsh.requests, "get", fake_get)
    r = crtsh.query("evil.test", "domain")
    assert r.verdict != Verdict.ERROR
    assert "a.evil.test" in r.tags
    assert "Certspotter" in r.raw.get("source", "")


def test_crtsh_both_fail(monkeypatch):
    monkeypatch.setattr(crtsh.requests, "get", lambda u, **k: FakeResp("x", status=502))
    r = crtsh.query("evil.test", "domain")
    assert r.verdict == Verdict.ERROR


# -- 1d: urlscan co-scanned labeling --
def test_urlscan_coscanned_not_in_tags(monkeypatch):
    monkeypatch.setattr(urlscan, "get_key", lambda s: "k")
    monkeypatch.setattr(urlscan.requests, "get", lambda u, **k: FakeResp(
        {"total": 2, "results": [
            {"page": {"domain": "tukiro.com"}, "verdicts": {}},
            {"page": {"domain": "other.com"}, "verdicts": {}},
        ]}))
    r = urlscan.query("evil.test", "domain")
    assert "tukiro.com" not in r.tags
    assert set(r.raw["co_scanned_domains"]) == {"tukiro.com", "other.com"}
    assert "low-confidence" in r.summary
