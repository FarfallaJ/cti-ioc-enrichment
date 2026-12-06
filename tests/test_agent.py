"""Agent orchestration test — mocks enrichment, no network/keys."""
import ioc_enrich.agent.orchestrate as orch
from ioc_enrich.aggregate import Assessment
from ioc_enrich.sources.base import SourceResult, Verdict


def _fake(ioc, sources=None):
    s = [SourceResult("otx", ioc, "ipv4", Verdict.MALICIOUS, 0.9,
                      "6 pulses; adversary: Volt Typhoon.", ["Volt Typhoon", "T1595"],
                      "https://otx.alienvault.com/x")]
    return Assessment(ioc, "ipv4", Verdict.MALICIOUS, 74, s,
                      ["Volt Typhoon", "T1595"], "now")


def test_produce_brief_deterministic(monkeypatch):
    monkeypatch.setattr(orch, "enrich", _fake)
    monkeypatch.setattr(orch, "synthesize", lambda s, u: None)  # force no-LLM
    b = orch.produce_brief(["1.2.3.4"], title="Test Brief")
    assert not b.used_llm
    assert "BLUF" in b.markdown
    assert "Volt Typhoon" in b.markdown
    assert "T1595" in b.markdown
    assert "Recommended Actions" in b.markdown


def test_brief_uses_typed_pivots(monkeypatch):
    def _fake_typed(ioc, sources=None):
        s = [SourceResult("otx", ioc, "ipv4", Verdict.MALICIOUS, 0.9, "6 pulses",
                          ["HiatusRat", "Volt Typhoon", "T1090"], "https://otx/x")]
        a = Assessment(ioc, "ipv4", Verdict.MALICIOUS, 74, s,
                       ["HiatusRat", "Volt Typhoon", "T1090"], "now")
        a.pivots = {"malware": ["HiatusRat"], "actor": ["Volt Typhoon"],
                    "attack": ["T1090"]}
        return a
    monkeypatch.setattr(orch, "enrich", _fake_typed)
    monkeypatch.setattr(orch, "synthesize", lambda s, u: None)
    md = orch.produce_brief(["1.2.3.4"], title="T").markdown
    assert "## Attribution" in md and "Volt Typhoon" in md
    assert "## Associated Malware" in md and "HiatusRat" in md
    assert "T1090" in md
    # typed actor/malware shouldn't also appear in the untyped fallback block
    assert "## Attribution & Malware Signals" not in md


def test_prompt_pack_is_vendor_neutral(monkeypatch):
    import ioc_enrich.agent.orchestrate as o
    monkeypatch.setattr(o, "enrich", _fake)
    monkeypatch.setattr(o, "synthesize", lambda s, u: None)
    b = o.produce_brief(["1.2.3.4"], title="T", synthesize_llm=False)
    pack = o.to_prompt_pack(b)
    assert not b.used_llm
    # names multiple vendors, favors none
    for ai in ("ChatGPT", "Claude", "Gemini"):
        assert ai in pack
    assert "ROLE / SYSTEM" in pack and "TASK" in pack


def test_llm_provider_autodetect(monkeypatch):
    from ioc_enrich.agent import llm
    for k in ("LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "LLM_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    assert llm.active_provider() == "none"
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    assert llm.active_provider() == "openai"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "y")
    assert llm.active_provider() == "anthropic"      # precedence
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    assert llm.active_provider() == "openai"          # forced override


def test_confidence_from_source_agreement():
    from ioc_enrich.agent.orchestrate import _confidence

    def mk(n):
        srcs = [SourceResult(f"s{i}", "1.2.3.4", "ipv4", Verdict.MALICIOUS, 0.9, "x")
                for i in range(n)]
        return Assessment("1.2.3.4", "ipv4", Verdict.MALICIOUS, 80, srcs, [], "now")

    assert _confidence(mk(1)) == "Low"
    assert _confidence(mk(2)) == "Moderate"
    assert _confidence(mk(3)) == "High"


def test_brief_has_analyst_skeleton():
    from ioc_enrich.agent.orchestrate import _deterministic_brief
    a_ip = Assessment("9.9.9.9", "ipv4", Verdict.MALICIOUS, 80,
                      [SourceResult("vt", "9.9.9.9", "ipv4", Verdict.MALICIOUS, 0.9, "bad")],
                      ["port:443", "shared-cdn:Cloudflare"], "now")
    a_hash = Assessment("44d88612fea8a8f36de82e1278abb02f", "md5", Verdict.SUSPICIOUS,
                        40, [], [], "now")
    md = _deterministic_brief("Test Brief", [a_ip, a_hash])
    # new analyst sections
    assert "## BLUF" in md and "## Key Findings" in md
    assert "Overall analytic confidence" in md
    assert "Pyramid of Pain" in md
    assert "## About This Brief" in md and "TLP:AMBER" in md and "### Changelog" in md
    assert "Intelligence requirement" in md          # PIR table
    # Pyramid of Pain ordering: the hash row precedes the IP row
    assert md.index("44d88612fea8a8f36de82e1278abb02f") < md.index("9.9.9.9")
    # hosting/attributability surfaced from the shared-cdn tag
    assert "Hosting & Attributability" in md and "shared-cdn:Cloudflare" in md
