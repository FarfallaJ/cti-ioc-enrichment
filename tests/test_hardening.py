"""Security-hardening regression tests (no network)."""
import re
import yaml
from ioc_enrich.ioctypes import rule_safe
from ioc_enrich.detect import generate_rules
from ioc_enrich import vuln, decay
from datetime import datetime, timezone


def test_rule_safe_strips_injection_chars():
    out = rule_safe('evil.com";\n drop sid:1;`x\\y')
    assert '"' not in out and ";" not in out and "\n" not in out
    assert "`" not in out and "\\" not in out and "'" not in out


def test_url_ioc_cannot_inject_detection_rules():
    # a URL carrying Suricata/Sigma-breaking chars must add no structure to the rule
    bad = 'http://evil.test/a";sid:9;content:"x\nmsg:"pwned'
    clean = 'http://evil.test/apath'
    rs = generate_rules([{"ioc": bad, "verdict": "malicious"}])
    base = generate_rules([{"ioc": clean, "verdict": "malicious"}])

    # Sigma: same top-level keys as a clean rule (no injected key), valid YAML,
    # no newline smuggled into the match value
    d = yaml.safe_load(rs.sigma[0])
    dc = yaml.safe_load(base.sigma[0])
    assert set(d) == set(dc)
    assert "\n" not in d["detection"]["selection"]["c-uri|contains"][0]

    # Suricata: the payload adds no extra quotes and no extra ;-delimited option
    r, rc = rs.suricata[0], base.suricata[0]
    assert r.count('"') == rc.count('"')
    assert r.count(";") == rc.count(";")
    assert "\n" not in r
    assert re.search(r"sid:\d+; rev:1;\)$", r)


def test_cve_format_validation_drops_junk():
    out = vuln.prioritize(["not-a-cve", "'; DROP", "CVE-2021-44228"],
                          kev_loader=lambda: set(),
                          epss_fn=lambda c: (None, None),
                          nvd_fn=lambda c: (None, None))
    cves = [r["cve"] for r in out["results"]]
    assert cves == ["CVE-2021-44228"]


def test_cve_list_is_capped():
    big = [f"CVE-2021-{i:05d}" for i in range(1000)]
    out = vuln.prioritize(big, kev_loader=lambda: set(),
                          epss_fn=lambda c: (None, None),
                          nvd_fn=lambda c: (None, None))
    assert len(out["results"]) <= vuln.MAX_CVES


def test_kev_catalog_is_cached(monkeypatch):
    calls = {"n": 0}
    class R:
        def raise_for_status(self): pass
        def json(self): return {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
    def fake_get(url, **kw):
        calls["n"] += 1
        return R()
    vuln._kev_cache["set"] = None
    vuln._kev_cache["ts"] = 0.0
    monkeypatch.setattr(vuln, "requests", type("X", (), {"get": staticmethod(fake_get)}))
    a = vuln._load_kev(); b = vuln._load_kev()
    assert a == b == {"CVE-2021-44228"}
    assert calls["n"] == 1  # second call served from cache


def test_decay_walk_is_depth_capped():
    # deeply nested dict must not raise; a too-deep date is simply not found
    obj = cur = {}
    for _ in range(50):
        cur["x"] = {}
        cur = cur["x"]
    cur["last_seen"] = int(datetime.now(timezone.utc).timestamp())
    assert decay.age_from_sources([type("S", (), {"raw": obj})()]) is None
