"""Detection-rule generation tests (no network)."""
import yaml
from ioc_enrich.detect import generate_rules


def test_ip_yields_sigma_and_suricata():
    rs = generate_rules([{"ioc": "193.36.119.48", "context": "test", "tags": ["T1105"]}])
    assert len(rs.sigma) == 1 and len(rs.suricata) == 1 and len(rs.yara) == 0
    d = yaml.safe_load(rs.sigma[0])
    assert d["logsource"]["category"] == "firewall"
    assert "attack.t1105" in rs.sigma[0]
    assert "sid:1000000" in rs.suricata[0]


def test_hash_yields_sigma_and_yara():
    rs = generate_rules([{"ioc": "44d88612fea8a8f36de82e1278abb02f", "context": "t"}])
    assert len(rs.yara) == 1 and len(rs.suricata) == 0 and len(rs.sigma) == 1
    assert 'hash.md5(0, filesize)' in rs.yara[0]


def test_all_sigma_valid_yaml():
    items = [{"ioc": "8.8.8.8"}, {"ioc": "evil[.]com"},
             {"ioc": "a"*64}, {"ioc": "hxxp://x[.]com/p"}]
    rs = generate_rules(items)
    for s in rs.sigma:
        d = yaml.safe_load(s)
        assert {"title", "id", "detection", "logsource"} <= set(d)


def test_benign_verdict_suppresses_all_rules():
    rs = generate_rules([{"ioc": "backmarket.com", "verdict": "benign"}])
    assert rs.sigma == [] and rs.suricata == [] and rs.yara == []


def test_benign_hash_suppressed_too():
    rs = generate_rules([{"ioc": "44d88612fea8a8f36de82e1278abb02f",
                          "verdict": "benign"}])
    assert rs.sigma == [] and rs.yara == [] and rs.suricata == []


def test_suspicious_downlevels_and_relabels():
    rs = generate_rules([{"ioc": "8.8.8.8", "verdict": "suspicious"}])
    d = yaml.safe_load(rs.sigma[0])
    assert d["level"] == "medium"
    assert "Suspicious" in d["title"] and "Malicious" not in d["title"]
    assert "Suspicious" in rs.suricata[0]
    assert "classtype:trojan-activity" in rs.suricata[0]


def test_unknown_is_low_and_misc_activity():
    rs = generate_rules([{"ioc": "evil.test", "verdict": "unknown"}])
    d = yaml.safe_load(rs.sigma[0])
    assert d["level"] == "low"
    assert "Suspected" in d["title"]
    assert "classtype:misc-activity" in rs.suricata[0]


def test_malicious_default_unchanged():
    # no verdict passed -> defaults to malicious, level high, trojan-activity
    rs = generate_rules([{"ioc": "193.36.119.48"}])
    d = yaml.safe_load(rs.sigma[0])
    assert d["level"] == "high" and "Malicious" in d["title"]
    assert "classtype:trojan-activity" in rs.suricata[0]


def test_mixed_batch_keeps_sid_contiguous_after_benign_skip():
    rs = generate_rules([
        {"ioc": "1.2.3.4", "verdict": "benign"},      # suppressed
        {"ioc": "5.6.7.8", "verdict": "malicious"},   # sid 1000000
        {"ioc": "9.10.11.12", "verdict": "suspicious"},  # sid 1000001
    ])
    assert len(rs.suricata) == 2
    assert "sid:1000000" in rs.suricata[0]
    assert "sid:1000001" in rs.suricata[1]


# ---- Detection-as-code hygiene: pySigma validation + correlation rules ----
import pytest

try:
    from sigma.collection import SigmaCollection
    _HAVE_PYSIGMA = True
except Exception:
    _HAVE_PYSIGMA = False

pysigma = pytest.mark.skipif(not _HAVE_PYSIGMA, reason="pysigma not installed")


@pysigma
def test_generated_sigma_parses_with_pysigma():
    items = [{"ioc": "8.8.8.8", "verdict": "malicious", "tags": ["T1071"]},
             {"ioc": "evil.com", "verdict": "suspicious"},
             {"ioc": "a" * 64, "verdict": "malicious"}]
    rs = generate_rules(items)
    for r in rs.sigma:
        SigmaCollection.from_yaml(r)  # raises on invalid rule


@pysigma
def test_correlation_rule_resolves_referenced_names():
    rs = generate_rules([{"ioc": "1.2.3.4", "verdict": "malicious"},
                         {"ioc": "5.6.7.8", "verdict": "malicious"}])
    assert len(rs.sigma_correlation) == 1
    # correlation + base rules must resolve as one collection
    SigmaCollection.from_yaml("\n---\n".join(rs.sigma + rs.sigma_correlation))


def test_correlation_only_for_multiple_adverse_network_iocs():
    # single indicator -> no correlation rule
    assert generate_rules([{"ioc": "1.2.3.4", "verdict": "malicious"}]).sigma_correlation == []
    # benign indicators don't count toward a campaign
    rs = generate_rules([{"ioc": "1.2.3.4", "verdict": "benign"},
                         {"ioc": "5.6.7.8", "verdict": "malicious"}])
    assert rs.sigma_correlation == []
    # two adverse network indicators -> one correlation rule
    rs2 = generate_rules([{"ioc": "1.2.3.4", "verdict": "malicious"},
                          {"ioc": "evil.com", "verdict": "suspicious"}])
    assert len(rs2.sigma_correlation) == 1
    assert "type: temporal" in rs2.sigma_correlation[0]


def test_base_rules_have_referenceable_name():
    from ioc_enrich.detect import sigma as sig
    rs = generate_rules([{"ioc": "9.9.9.9", "verdict": "malicious"}])
    assert f"name: {sig.rule_name('9.9.9.9')}" in rs.sigma[0]
