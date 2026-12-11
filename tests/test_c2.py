"""Hash-to-C2 tests: every source is a fake transport; no network, no keys."""
from datetime import datetime, timezone

import pytest

from ioc_enrich.c2 import hash_to_c2, to_stix, to_misp
from ioc_enrich.c2 import sources as S
from ioc_enrich.c2.http import Http, RateLimiter, TTLCache
from ioc_enrich.c2.model import normalize_c2, parse_date

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
SHA256 = "0123456789abcdef" * 4
SHA1 = "0123456789abcdef0123456789abcdef01234567"
MD5 = "0123456789abcdef0123456789abcdef"
KEYS = {"abusech": "k-abuse", "triage": "k-triage", "virustotal": "k-vt"}


def _keys(name):
    return KEYS.get(name)


class FakeTransport:
    """Routes requests to canned bodies; records every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, method, url, headers=None, params=None, json_body=None, form=None):
        self.calls.append({"method": method, "url": url, "headers": headers or {},
                           "params": params, "json": json_body, "form": form})
        body = json_body or form or {}
        q = body.get("query") if isinstance(body, dict) else None
        for (m, frag, query), resp in self.routes.items():
            if m == method and frag in url and (query is None or query == q):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        return 404, None


TF_OK = (200, {"query_status": "ok", "data": [
    {"id": "1001", "ioc": "198.51.100.7:443", "ioc_type": "ip:port",
     "threat_type": "botnet_cc", "malware_printable": "ExampleRAT",
     "confidence_level": 100, "first_seen": "2026-11-20 10:00:00 UTC",
     "last_seen": "2026-11-28 10:00:00 UTC", "reporter": "example_reporter"},
    {"id": "1002", "ioc": "c2.example", "ioc_type": "domain",
     "threat_type": "botnet_cc", "malware_printable": "ExampleRAT",
     "confidence_level": 50, "first_seen": "2026-05-01 10:00:00 UTC",
     "last_seen": None, "reporter": "example_reporter"},
    {"id": "1003", "ioc": SHA256, "ioc_type": "sha256_hash",
     "malware_printable": "ExampleRAT", "confidence_level": 100},
]})
MB_OK = (200, {"query_status": "ok", "data": [{
    "sha256_hash": SHA256, "sha1_hash": SHA1, "md5_hash": MD5,
    "file_type": "exe", "signature": "ExampleRAT", "tags": ["exe"],
    "first_seen": "2026-11-25 08:00:00", "last_seen": "2026-11-26 08:00:00",
    "vendor_intel": {
        "Triage": {"malware_family": "examplerat", "score": "10",
                   "malware_config": [{"extraction": "c2", "family": "examplerat",
                                       "c2": "198.51.100.7:443"}]},
        "ReversingLabs": {"threat_name": "Win32.Trojan.Example"},
    }}]})
TRIAGE_SEARCH = (200, {"data": [{"id": "261201-abcdef", "submitted": "2026-11-26T09:00:00Z"}]})
TRIAGE_OVERVIEW = (200, {
    "sample": {"completed": "2026-11-26T09:05:00Z"},
    "analysis": {"family": ["examplerat"]},
    "extracted": [{"tasks": ["behavioral1"], "config": {
        "family": "examplerat", "botnet": "demo", "c2": ["198.51.100.7:443",
                                                         "203.0.113.9:8080"]}}]})
VT_IPS = (200, {"data": [{"id": "203.0.113.9", "attributes": {"as_owner": "Example AS"}},
                         {"id": "8.8.8.8"}]})
VT_DOMS = (200, {"data": [{"id": "www.microsoft.com"}, {"id": "other.example"}]})


def _routes(**over):
    r = {
        ("POST", "threatfox-api", "search_hash"): TF_OK,
        ("POST", "mb-api", "get_info"): MB_OK,
        ("GET", "tria.ge/api/v0/search", None): TRIAGE_SEARCH,
        ("GET", "overview.json", None): TRIAGE_OVERVIEW,
        ("GET", "contacted_ips", None): VT_IPS,
        ("GET", "contacted_domains", None): VT_DOMS,
    }
    r.update(over)
    return r


def _run(routes=None, hosting=None, **kw):
    t = FakeTransport(routes or _routes())
    http = Http(transport=t, limiter=RateLimiter(sleep=lambda s: None))
    res = hash_to_c2(kw.pop("h", SHA256), http=http, key_fn=kw.pop("key_fn", _keys),
                     hosting_fn=hosting or (lambda i, t: None), now=NOW, **kw)
    return res, t


def _c2(res, ind):
    return next(r for r in res["c2"] if r["indicator"] == ind)


# ---------------------------------------------------------------- normalise
@pytest.mark.parametrize("raw,val,port,typ", [
    ("198.51.100.7:443", "198.51.100.7", 443, "ipv4"),
    ("198[.]51[.]100[.]7", "198.51.100.7", None, "ipv4"),
    ("c2.example:8080", "c2.example", 8080, "domain"),
    ("tcp://c2.example:9000", "c2.example", 9000, "domain"),
    ("hxxp://c2.example/gate.php", "http://c2.example/gate.php", None, "url"),
    ("https://c2.example/", "c2.example", None, "domain"),
])
def test_normalize_c2(raw, val, port, typ):
    n = normalize_c2(raw)
    assert n["value"] == val and n["port"] == port and n["ioc_type"] == typ


@pytest.mark.parametrize("raw", ["10.0.0.5:443", "127.0.0.1", "", "not a host",
                                 "host.local", "198.51.100.7:99999", None])
def test_normalize_rejects_private_and_junk(raw):
    assert normalize_c2(raw) is None


def test_documentation_ranges_dropped_outside_tests(monkeypatch):
    import ioc_enrich.c2.model as m
    monkeypatch.setattr(m, "ALLOW_DOCUMENTATION_RANGES", False)
    assert normalize_c2("198.51.100.7:443") is None


def test_parse_date_formats():
    assert parse_date("2026-11-20 10:00:00 UTC") == "2026-11-20T10:00:00Z"
    assert parse_date("2026-11-26T09:05:00Z") == "2026-11-26T09:05:00Z"
    assert parse_date(0) is None and parse_date("garbage") is None


# ---------------------------------------------------------------- engine
def test_full_run_merges_and_scores():
    res, t = _run()
    ip = _c2(res, "198.51.100.7")
    assert ip["confidence"] == "high"
    assert ip["methods"][0] == "config-extraction"
    # Triage direct + Triage via MalwareBazaar count once; ThreatFox is the other.
    assert ip["producers"] == ["threatfox", "triage"]
    assert ip["independent_sources"] == 2
    assert ip["ports"] == [443] and ip["status"] == "active"
    assert ip["last_seen"] == "2026-11-28T10:00:00Z" and ip["date_basis"] == "c2"
    assert ip["hunt_eligible"] and ip["seed"] == "198.51.100.7"
    assert res["summary"]["sources_ok"] == ["malwarebazaar", "threatfox", "triage"]
    assert res["sample"]["md5"] == MD5
    assert "virustotal" not in res["sources"]          # opt-in only
    assert "| `198.51.100.7` |" in res["markdown"]


def test_threatfox_only_c2_is_moderate_and_historical():
    res, _ = _run()
    dom = _c2(res, "c2.example")
    assert dom["confidence"] == "moderate"
    assert dom["status"] == "historical"               # last seen 2026-05-01
    assert not dom["hunt_eligible"] and "historical" in dom["hunt_reason"]


def test_config_c2_dated_by_sample():
    res, _ = _run()
    other = _c2(res, "203.0.113.9")
    assert other["confidence"] == "high" and other["date_basis"] == "sample"
    assert other["status"] == "active"


def test_strong_report_plus_independent_source_is_high():
    routes = _routes()
    routes[("POST", "mb-api", "get_info")] = (200, {"query_status": "ok", "data": [{
        "sha256_hash": SHA256, "first_seen": "2026-11-25 08:00:00",
        "vendor_intel": {"Intezer": {"family_name": "x", "c2s": ["c2.example"]}}}]})
    res, _ = _run(routes=routes, sources=["malwarebazaar", "threatfox"])
    dom = _c2(res, "c2.example")
    # ThreatFox confidence 50 -> not strong; still moderate despite 2 producers.
    assert dom["confidence"] == "moderate" and dom["independent_sources"] == 2


def test_sandbox_contacts_opt_in_low_and_noise_filtered():
    res, _ = _run(include_sandbox_contacts=True)
    assert "8.8.8.8" not in [r["indicator"] for r in res["c2"]]
    assert "www.microsoft.com" not in [r["indicator"] for r in res["c2"]]
    low = _c2(res, "other.example")
    assert low["confidence"] == "low" and not low["hunt_eligible"]
    # VT agreeing with a config extraction doesn't change "high"
    assert _c2(res, "203.0.113.9")["confidence"] == "high"
    assert "filtered as noise" in res["sources"]["virustotal"]["note"]


def test_cdn_c2_not_attributable_and_not_hunted():
    hosting = lambda i, t: {"cdn": "Cloudflare"} if i == "198.51.100.7" else \
        {"hosting_category": "shared-hosting", "hosting_provider": "ExampleHost"}
    res, _ = _run(hosting=hosting)
    ip = _c2(res, "198.51.100.7")
    assert ip["attributable"] is False and not ip["hunt_eligible"]
    shared = _c2(res, "203.0.113.9")
    assert shared["hunt_eligible"] and "co-tenants are leads" in shared["hunt_reason"]


def test_family_conflict_surfaced_not_merged():
    routes = _routes()
    routes[("GET", "overview.json", None)] = (200, {
        "sample": {"completed": "2026-11-26T09:05:00Z"},
        "extracted": [{"config": {"family": "otherloader", "c2": ["198.51.100.7:443"]}}]})
    res, _ = _run(routes=routes)
    assert any(c["field"] == "family" and c.get("indicator") == "198.51.100.7"
               for c in res["conflicts"])
    assert any(c["field"] == "family" and "indicator" not in c for c in res["conflicts"])


def test_case_only_family_difference_is_not_a_conflict():
    res, _ = _run()   # ThreatFox "ExampleRAT" vs Triage "examplerat"
    assert not _c2(res, "198.51.100.7")["family_conflict"]
    assert res["conflicts"] == []


def test_sha1_resolved_to_sha256_for_threatfox():
    res, t = _run(h=SHA1)
    tf = [c for c in t.calls if "threatfox" in c["url"]]
    assert tf and tf[0]["json"]["hash"] == SHA256
    assert res["sample"]["sha1"] == SHA1


def test_sha1_without_bazaar_skips_threatfox():
    res, t = _run(h=SHA1, sources=["threatfox"])
    assert res["sources"]["threatfox"]["status"] == "skipped"
    assert not t.calls


def test_one_failing_source_never_breaks_run():
    routes = _routes()
    routes[("POST", "threatfox-api", "search_hash")] = ConnectionError("boom")
    routes[("GET", "tria.ge/api/v0/search", None)] = (429, None)
    res, _ = _run(routes=routes)
    assert res["sources"]["threatfox"]["status"] == "error"
    assert "429" in res["sources"]["triage"]["note"]
    assert any("triage" in s for s in res["skipped_sources"])
    assert _c2(res, "198.51.100.7")["producers"] == ["triage"]   # via MalwareBazaar


def test_missing_keys_skip_without_network():
    res, t = _run(key_fn=lambda n: None)
    assert not t.calls and res["c2"] == []
    assert all(v["status"] == "skipped" for v in res["sources"].values())
    assert any("absence is not evidence" in n for n in res["notes"])


def test_not_a_hash():
    res, t = _run(h="198.51.100.7")
    assert res["error"] and not t.calls


def test_lookups_only_never_download_or_submit():
    _, t = _run(include_sandbox_contacts=True)
    for c in t.calls:
        q = (c["json"] or c["form"] or {}).get("query")
        if "abuse.ch" in c["url"]:
            assert q in S.ALLOWED_QUERIES
        if "tria.ge" in c["url"]:
            assert c["method"] == "GET" and "/samples" not in c["url"].split("/api/v0")[1][:8] \
                or c["url"].endswith("overview.json")
        assert "get_file" not in str(c) and "download" not in c["url"]


def test_keys_only_in_headers():
    _, t = _run(include_sandbox_contacts=True)
    for c in t.calls:
        assert "k-abuse" not in c["url"] and "k-abuse" not in str(c["params"])
        assert "k-triage" not in str(c["json"]) and "k-vt" not in str(c["form"])


# ---------------------------------------------------------------- plumbing
def test_cache_avoids_second_live_call(tmp_path):
    t = FakeTransport(_routes())
    cache = TTLCache(path=tmp_path / "c.sqlite", ttl=3600)
    http = Http(transport=t, limiter=RateLimiter(sleep=lambda s: None), cache=cache)
    hash_to_c2(SHA256, http=http, key_fn=_keys, hosting_fn=None, now=NOW)
    n = len(t.calls)
    res = hash_to_c2(SHA256, http=http, key_fn=_keys, hosting_fn=None, now=NOW)
    assert len(t.calls) == n and res["c2"]
    # the key never lands in the cache file
    assert b"k-abuse" not in (tmp_path / "c.sqlite").read_bytes()


def test_cache_expires():
    clock = [1000.0]
    c = TTLCache(path=":memory:", ttl=10, clock=lambda: clock[0])
    c.put("k", {"a": 1})
    assert c.get("k") == {"a": 1}
    clock[0] += 11
    assert c.get("k") is None


def test_rate_limiter_spaces_calls_per_host():
    t = [0.0]
    slept = []
    rl = RateLimiter({"h": 2.0}, clock=lambda: t[0], sleep=slept.append)
    rl.wait("h")
    rl.wait("h")
    rl.wait("other")
    assert slept == [2.0]


# ---------------------------------------------------------------- exports
def test_stix_bundle_shape():
    res, _ = _run()
    b = to_stix(res, tlp="amber")
    types = [o["type"] for o in b["objects"]]
    assert b["type"] == "bundle" and "malware" in types and "infrastructure" in types
    ind = next(o for o in b["objects"] if o["type"] == "indicator"
               and o["pattern"] == "[ipv4-addr:value = '198.51.100.7']")
    assert ind["confidence"] == 85 and ind["valid_until"] > ind["valid_from"]
    assert any(r.get("url", "").startswith("https://threatfox.abuse.ch/ioc/")
               for r in ind["external_references"])
    ids = {o["id"] for o in b["objects"]}
    for o in b["objects"]:
        if o["type"] == "relationship":
            assert o["source_ref"] in ids and o["target_ref"] in ids
    hist = next(o for o in b["objects"] if o["type"] == "indicator"
                and "c2.example" in o["pattern"])
    assert hist["valid_until"] < "2026-12-01"       # historical exports as expired


def test_misp_event_never_to_ids():
    res, _ = _run()
    ev = to_misp(res)["Event"]
    vals = {a["value"]: a for a in ev["Attribute"]}
    assert "198.51.100.7|443" in vals and vals["198.51.100.7|443"]["type"] == "ip-dst|port"
    assert all(a["to_ids"] is False for a in ev["Attribute"])
    assert vals["198.51.100.7|443"]["first_seen"]
    assert {"name": "tlp:amber"} in ev["Tag"]


# ---------------------------------------------------------------- integration
def test_mcp_helper_exports(monkeypatch):
    import ioc_enrich.mcp_server as station
    import ioc_enrich.c2 as c2pkg
    fake = {"hash": SHA256, "c2": [], "sample": {"families": []}}
    monkeypatch.setattr(c2pkg, "hash_to_c2", lambda *a, **k: dict(fake))
    out = station._hash_to_c2(SHA256, export="both")
    assert out["stix"]["type"] == "bundle" and "Event" in out["misp"]


def test_triage_pivots_hashes(monkeypatch):
    import ioc_enrich.triage as T
    from ioc_enrich.aggregate import Assessment
    from ioc_enrich.sources.base import Verdict
    monkeypatch.setattr(T, "enrich_bulk", lambda *a, **k: [
        Assessment(SHA256, "sha256", Verdict.MALICIOUS, 80, [], [], "now"),
        Assessment("198.51.100.7", "ipv4", Verdict.UNKNOWN, 0, [], [], "now")])
    seen = []
    monkeypatch.setattr(T, "_hash_to_c2", lambda h: seen.append(h) or {"c2": []})
    out = T.triage([SHA256, "198.51.100.7"])
    assert seen == [SHA256] and SHA256 in out["hash_c2"]
    out = T.triage([SHA256], hash_c2=False)
    assert "hash_c2" not in out


def test_error_strings_in_data_fail_soft():
    """abuse.ch returns data as a string on errors (e.g. a bad Auth-Key)."""
    routes = _routes()
    routes[("POST", "threatfox-api", "search_hash")] = (200, {"query_status": "unknown_auth_key",
                                                              "data": "unknown_auth_key"})
    routes[("POST", "mb-api", "get_info")] = (200, {"query_status": "illegal_hash", "data": "x"})
    routes[("GET", "tria.ge/api/v0/search", None)] = (200, {"data": "oops"})
    routes[("GET", "contacted_ips", None)] = (200, ["not", "a", "dict"])
    routes[("GET", "contacted_domains", None)] = (200, "text")
    res, _ = _run(routes=routes, include_sandbox_contacts=True)
    assert res["c2"] == []
    assert "unknown_auth_key" in res["sources"]["threatfox"]["note"]
    assert res["sources"]["malwarebazaar"]["status"] == "no_result"
    assert res["sources"]["virustotal"]["status"] == "no_result"


def test_bazaar_layout_from_live_probe_without_config():
    """Shape seen live on 2026-12-11: Triage entry with an empty malware_config,
    nulls elsewhere. Family deduped case-insensitively; no C2; no crash."""
    routes = _routes()
    routes[("POST", "mb-api", "get_info")] = (200, {"query_status": "ok", "data": [{
        "sha256_hash": SHA256, "signature": "ExampleBot", "first_seen": "2026-11-30 01:39:09",
        "last_seen": None, "vendor_intel": {
            "CERT-PL_MWDB": {"detection": None, "link": "https://mwdb.example/"},
            "Intezer": {"verdict": "not_supported", "family_name": None},
            "Triage": {"malware_family": "examplebot", "score": "10", "tags": ["family:examplebot"],
                       "signatures": [], "malware_config": []},
            "Spamhaus_HBL": [{"detection": "suspicious"}]}}]})
    res, _ = _run(routes=routes, sources=["malwarebazaar"])
    assert res["c2"] == [] and res["sources"]["malwarebazaar"]["families"] == ["ExampleBot"]
    assert res["sample"]["last_seen"] == "2026-11-30T01:39:09Z"
