"""Orchestrate a full intel-production run over one or more IOCs."""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ..engine import enrich
from ..aggregate import Assessment
from ..sources.base import Verdict
from ..admiralty import grading_table
from ..tlp import label as _tlp_label
from ..decay import decay_block
from ..corroboration import corroboration
from ..tradecraft import diamond_model, ach_scaffold
from .prompt import build_prompt
from .llm import synthesize

_EMOJI = {"malicious": "🔴", "suspicious": "🟠", "benign": "🟢",
          "unknown": "⚪", "error": "⚠️"}

# Pyramid of Pain order for the IOC table (hashes are cheapest to change -> first).
_PYRAMID = {"md5": 0, "sha1": 0, "sha256": 0, "ipv4": 1, "domain": 2, "url": 3}

_HOST_LABEL = {
    "shared-cdn": "fronted by a CDN — origin hidden, not attributable",
    "shared-hosting": "shared / parking host — co-tenancy is a lead, not proof",
    "bulletproof": "bulletproof / abuse-tolerant host — co-tenancy is a real signal",
}


@dataclass
class Brief:
    title: str
    assessments: list[Assessment] = field(default_factory=list)
    narrative: str = ""          # LLM output, if any
    deterministic: str = ""      # always produced
    used_llm: bool = False

    @property
    def markdown(self) -> str:
        return self.narrative if self.used_llm else self.deterministic


def _confidence(a: Assessment) -> str:
    """ICD-203 confidence from how many sources concur with the aggregate verdict."""
    agree = [s for s in a.sources
             if s.verdict.value in ("malicious", "suspicious", "benign")
             and s.verdict == a.verdict]
    n = len(agree)
    return "High" if n >= 3 else "Moderate" if n == 2 else "Low"


def _overall_confidence(assessments: list[Assessment]) -> str:
    drivers = [a for a in assessments
               if a.verdict.value in ("malicious", "suspicious")] or list(assessments)
    rank = {"High": 3, "Moderate": 2, "Low": 1}
    best = max((rank[_confidence(a)] for a in drivers), default=1)
    return {3: "High", 2: "Moderate", 1: "Low"}[best]


def _hosting_notes(assessments: list[Assessment]) -> list[tuple[str, str, str]]:
    out = []
    for a in assessments:
        for t in a.tags:
            for pre in ("bulletproof:", "shared-cdn:", "shared-hosting:"):
                if t.startswith(pre):
                    out.append((a.ioc, pre[:-1], t.split(":", 1)[1]))
                    break
    return out


def _deterministic_brief(title: str, assessments: list[Assessment],
                         tlp: str = "AMBER", author: str = "FarfallaJ",
                         version: str = "1.0") -> str:
    worst = max((a.risk_score for a in assessments), default=0)
    mal = [a for a in assessments if a.verdict == Verdict.MALICIOUS]
    susp = [a for a in assessments if a.verdict == Verdict.SUSPICIOUS]
    overall_conf = _overall_confidence(assessments)
    tlp_full = _tlp_label(tlp)        # e.g. TLP:AMBER+STRICT
    tlp_short = tlp_full.split(":", 1)[1]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # Typed pivots (preferred), merged across all indicators.
    def _merge(key: str) -> list[str]:
        out: list[str] = []
        for a in assessments:
            for v in (a.pivots or {}).get(key, []):
                if v and v not in out:
                    out.append(v)
        return out
    piv_malware = _merge("malware")
    piv_actor = _merge("actor")
    piv_attack = _merge("attack")
    piv_cve = _merge("cve")
    ports: set[str] = set()
    for a in assessments:
        for t in a.tags:
            if t.startswith("port:"):
                ports.add(t.split(":", 1)[1])
    # Tag fallbacks so ATT&CK/CVE still show if a source didn't type them.
    for a in assessments:
        for t in a.tags:
            tu = t.upper()
            if tu.startswith("T") and t[1:2].isdigit() and t not in piv_attack:
                piv_attack.append(t)
            elif tu.startswith("CVE") and tu not in (c.upper() for c in piv_cve):
                piv_cve.append(t)
    # If no source typed malware/actor, fall back to untyped named tags.
    untyped: list[str] = []
    if not piv_actor and not piv_malware:
        _noise = ("internet-scanner", "common-business-service", "tor-exit",
                  "data-center/web-hosting/transit")
        for a in assessments:
            for t in a.tags:
                tu = t.upper()
                if (t.startswith("port:") or tu.startswith("CVE")
                        or (tu.startswith("T") and t[1:2].isdigit())
                        or t.startswith(("shared-cdn:", "shared-hosting:", "bulletproof:"))
                        or t in _noise):
                    continue
                if t not in untyped:
                    untyped.append(t)
    hosting = _hosting_notes(assessments)

    def _ports_sorted(n=None):
        p = sorted(ports, key=lambda x: int(x) if x.isdigit() else 0)
        return p[:n] if n else p

    L = []
    L.append(f"# {title}")
    L.append("")
    L.append(f"*Generated {now} · {len(assessments)} indicator(s) · peak risk "
             f"{worst}/100 · {tlp_full}*")
    L.append("")

    # ---- BLUF (kept) + overall confidence (ICD-203) ----
    L.append("## BLUF")
    if mal:
        L.append(f"Of {len(assessments)} indicator(s) assessed, **{len(mal)} are "
                 f"malicious** and {len(susp)} suspicious (peak risk {worst}/100). "
                 "Recommend blocking the malicious indicators and hunting for the "
                 "associated activity described below.")
    elif susp:
        L.append(f"No indicators reached a malicious verdict; **{len(susp)} are "
                 f"suspicious** (peak risk {worst}/100). Recommend monitoring and "
                 "corroborating against internal telemetry.")
    else:
        L.append("No indicators reached suspicious or malicious thresholds across "
                 "the configured sources. Treat as informational.")
    L.append("")
    L.append(f"Overall analytic confidence: **{overall_conf}** (ICD-203; reflects "
             "source concurrence). Likelihood: *n/a (observed)* — these are "
             "retrospective verdicts, not forecasts.")
    L.append("")

    # ---- Key Findings: PIR-driven decision table ----
    L.append("## Key Findings")
    L.append("")
    L.append("| Intelligence requirement | Finding | Confidence |")
    L.append("|---|---|---|")
    if mal:
        f1 = f"Yes — {len(mal)} malicious, {len(susp)} suspicious of {len(assessments)}"
    elif susp:
        f1 = f"No malicious; {len(susp)} suspicious of {len(assessments)}"
    else:
        f1 = f"No — none reached suspicious/malicious ({len(assessments)} assessed)"
    L.append(f"| Is any indicator malicious? | {f1} | {overall_conf} |")
    if hosting:
        cats = {c for _, c, _ in hosting}
        if "bulletproof" in cats:
            f2, c2 = "On bulletproof / abuse-tolerant hosting — co-tenancy is a real signal", "Moderate"
        elif "shared-cdn" in cats:
            f2, c2 = "Fronted by a CDN — origin hidden, not attributable", "High"
        else:
            f2, c2 = "On shared / parking hosting — co-tenants are leads only", "Moderate"
    else:
        f2, c2 = "No shared-infra markers; hosting unclassified", "Low"
    L.append(f"| Is the infrastructure attributable? | {f2} | {c2} |")
    if ports:
        f3 = f"{len(ports)} exposed service(s): {', '.join(_ports_sorted(6))}"
        c3 = "High"
    else:
        f3, c3 = "No exposed services observed", "Moderate"
    L.append(f"| What is the exposure? | {f3} | {c3} |")
    if mal:
        f4 = "Block malicious indicators; hunt logs for contact"
    elif susp:
        f4 = "Watchlist and corroborate before blocking"
    else:
        f4 = "No action; retain for reference"
    L.append(f"| What response is warranted? | {f4} | {overall_conf} |")
    L.append("")

    # ---- Indicator verdicts (Pyramid of Pain order + confidence) ----
    L.append("## Indicator Verdicts")
    L.append("")
    L.append("*Ordered by the Pyramid of Pain — hash values first, then IPs, "
             "domains, URLs.*")
    L.append("")
    L.append("| Indicator | Type | Verdict | Risk | Confidence |")
    L.append("|---|---|---|---|---|")
    for a in sorted(assessments, key=lambda x: (_PYRAMID.get(x.ioc_type, 9), x.ioc)):
        L.append(f"| `{a.ioc}` | {a.ioc_type} | {_EMOJI[a.verdict.value]} "
                 f"{a.verdict.value} | {a.risk_score}/100 | {_confidence(a)} |")
    L.append("")

    # ---- Decay-adjusted risk (age-weighted lifecycle) ----
    decay_rows = []
    for a in assessments:
        db = decay_block(a.ioc_type, a.risk_score, a.sources)
        if db and db["decayed_risk"] != a.risk_score:
            decay_rows.append((a.ioc, a.risk_score, db))
    if decay_rows:
        L.append("*Decay-adjusted risk (age-weighted; volatile IOCs decay faster "
                 "per the Pyramid of Pain):*")
        L.append("")
        for ioc, base, db in decay_rows:
            L.append(f"- `{ioc}`: {base} \u2192 **{db['decayed_risk']}** "
                     f"(last activity {db['age_days']}d ago, "
                     f"{db['half_life_days']}d half-life)")
        L.append("")

    # ---- Notable source findings ----
    L.append("## Notable Source Findings")
    L.append("")
    any_adverse = False
    for a in assessments:
        for s in a.sources:
            if s.verdict.value in ("malicious", "suspicious") and s.summary:
                L.append(f"- **`{a.ioc}`** — {s.summary} *(source: {s.source})*")
                any_adverse = True
    if not any_adverse:
        L.append("- No adverse findings from the configured sources.")
    L.append("")

    # ---- Source reliability (Admiralty / STANAG 2511) ----
    grades = grading_table(assessments)
    if grades:
        L.append("## Source Reliability (Admiralty)")
        L.append("")
        L.append("*NATO STANAG 2511 grading \u2014 source reliability (A\u2013F) and "
                 "information credibility (1\u20136), stated separately from the "
                 "analytic confidence above.*")
        L.append("")
        L.append("| Source | Rating | Reliability | Credibility |")
        L.append("|---|---|---|---|")
        for g in grades:
            L.append(f"| {g['source']} | **{g['rating']}** | {g['reliability']} "
                     f"| {g['credibility']} |")
        L.append("")

    # ---- Corroboration & conflicts ----
    conflicted = [(a, corroboration(a)) for a in assessments]
    conflicted = [(a, c) for a, c in conflicted if c["conflicts"]]
    if conflicted:
        L.append("## Corroboration & Conflicts")
        L.append("")
        L.append("*Sources that disagree with the aggregate verdict \u2014 unresolved, "
                 "surfaced rather than averaged away.*")
        L.append("")
        for a, c in conflicted:
            srcs = ", ".join(f"{s} ({v})" for s, v in c["conflicts"])
            L.append(f"- **`{a.ioc}`** \u2014 aggregate **{a.verdict.value}**, "
                     f"corroboration {c['score']} ({c['label']}); "
                     f"conflicting: {srcs}")
        L.append("")

    # ---- Hosting & attributability ----
    if hosting:
        L.append("## Hosting & Attributability")
        L.append("")
        for ioc, cat, name in hosting:
            L.append(f"- `{ioc}` — **{cat}:{name}** — {_HOST_LABEL.get(cat, '')}")
        L.append("")

    # ---- Attribution / malware / ATT&CK (kept) ----
    if piv_actor:
        L.append("## Attribution")
        L.append("")
        L.append("Linked threat actor(s): "
                 + ", ".join(f"`{x}`" for x in piv_actor)
                 + " *(enrichment leads — corroborate before relying on them)*.")
        L.append("")
    if piv_malware:
        L.append("## Associated Malware")
        L.append("")
        L.append(", ".join(f"`{x}`" for x in piv_malware) + ".")
        L.append("")
    if untyped:
        L.append("## Attribution & Malware Signals")
        L.append("")
        L.append("Pivots surfaced by enrichment (treat as leads, verify independently): "
                 + ", ".join(f"`{t}`" for t in untyped))
        L.append("")
    # ---- Structured analysis: Diamond Model + ACH (adverse verdicts only) ----
    ach = ach_scaffold(assessments)
    if ach:
        dm = diamond_model(assessments)
        L.append("## Structured Analysis")
        L.append("")
        L.append("*First-pass scaffolds (Diamond Model + Analysis of Competing "
                 "Hypotheses) for the analyst to confirm \u2014 not conclusions.*")
        L.append("")
        L.append("**Diamond Model**")
        L.append("")
        L.append(f"- **Adversary:** {', '.join(dm['adversary'])}")
        L.append(f"- **Capability:** {', '.join(dm['capability'])}")
        infra = "; ".join(f"{i['ioc']} ({i['hosting']})" for i in dm['infrastructure'][:8])
        L.append(f"- **Infrastructure:** {infra or 'n/a'}")
        L.append(f"- **Victim:** {dm['victim']}")
        L.append("")
        hdr = ach["hypotheses"]
        L.append("**Analysis of Competing Hypotheses**")
        L.append("")
        for hid, htext in hdr:
            L.append(f"- **{hid}** \u2014 {htext}")
        L.append("")
        L.append("| Evidence | H1 | H2 | H3 |")
        L.append("|---|:--:|:--:|:--:|")
        for r in ach["rows"]:
            L.append(f"| {r['evidence']} | {r['H1']} | {r['H2']} | {r['H3']} |")
        L.append(f"| **Inconsistencies** | **{ach['inconsistency']['H1']}** "
                 f"| **{ach['inconsistency']['H2']}** | **{ach['inconsistency']['H3']}** |")
        L.append("")
        lead = ach["leading"]
        lead_txt = dict(hdr)[lead]
        L.append(f"*Least-inconsistent hypothesis: **{lead}** \u2014 {lead_txt}. "
                 "ACH favors the hypothesis with the fewest inconsistencies; "
                 "C=consistent, I=inconsistent, N=neutral.*")
        L.append("")

    # ---- MITRE ATT&CK techniques ----
    if piv_attack:
        from ..attack import ttp_table
        L.append("## MITRE ATT&CK Techniques")
        L.append("")
        L.append("| Tactic | Technique | Name |")
        L.append("|---|---|---|")
        for r in ttp_table(piv_attack):
            L.append(f"| {r['tactic']} | `{r['technique_id']}` | {r['name']} |")
        L.append("")
    if piv_cve:
        L.append("## CVE References")
        L.append("")
        L.append(" ".join(f"`{c}`" for c in sorted({c.upper() for c in piv_cve})))
        L.append("")
    if ports:
        L.append("## Exposed Services (Shodan)")
        L.append("")
        L.append("Open ports observed: " + ", ".join(f"`{p}`" for p in _ports_sorted()))
        L.append("")

    # ---- Recommended actions (kept) ----
    L.append("## Recommended Actions")
    L.append("")
    if mal:
        L.append("1. Block the malicious indicators at the perimeter and EDR.")
        L.append("2. Hunt historical logs (proxy, DNS, firewall) for any contact.")
        L.append("3. Pivot on the surfaced malware/adversary tags for related infrastructure.")
    elif susp:
        L.append("1. Add suspicious indicators to a watchlist.")
        L.append("2. Corroborate against internal telemetry before blocking.")
    else:
        L.append("1. No action required; retain for reference.")
    L.append("")

    # ---- Reference links ----
    L.append("## Reference Links")
    L.append("")
    for a in assessments:
        for s in a.sources:
            if s.link:
                L.append(f"- `{a.ioc}` / {s.source}: {s.link}")
    L.append("")

    # ---- About + changelog (TLP, author, version, confidence basis) ----
    L.append("## About This Brief")
    L.append("")
    L.append(f"- **TLP:** {tlp_short}")
    L.append(f"- **Author:** {author}")
    L.append(f"- **Version:** {version}")
    L.append(f"- **Generated:** {now}")
    L.append("- **Confidence basis:** weighted multi-source aggregation. Confidence "
             "reflects source concurrence (High = 3+ sources agree, Moderate = 2, "
             "Low = 1 or conflicting) and is stated separately from likelihood per "
             "ICD-203; retrospective verdicts carry likelihood \"n/a (observed).\"")
    L.append("- **Source grading:** each feed is rated per the Admiralty code "
             "(NATO STANAG 2511) \u2014 reliability A\u2013F, credibility 1\u20136 \u2014 "
             "kept distinct from analytic confidence.")
    L.append("")
    L.append("### Changelog")
    L.append("")
    L.append("| Version | Date | Change |")
    L.append("|---|---|---|")
    L.append(f"| {version} | {today} | Initial automated brief |")
    L.append("")
    L.append("---")
    L.append("*Automated first-pass intelligence product. Verdicts are weighted "
             "aggregates of open sources; confirm against primary sources before action.*")
    return "\n".join(L)


def brief_from_assessments(assessments: list[Assessment], title: str | None = None,
                           synthesize_llm: bool = True) -> Brief:
    """Build a Brief from already-enriched assessments (no re-enrichment)."""
    title = title or f"Tactical Threat Brief — {len(assessments)} indicator(s)"
    deterministic = _deterministic_brief(title, assessments)
    data = json.dumps([a.to_dict() for a in assessments], indent=2)
    system, user = build_prompt(title, data)
    narrative = synthesize(system, user) if synthesize_llm else None
    return Brief(
        title=title, assessments=assessments,
        narrative=narrative or "", deterministic=deterministic,
        used_llm=bool(narrative),
    )


def produce_brief(iocs: list[str], title: str | None = None,
                  sources: list[str] | None = None,
                  synthesize_llm: bool = True) -> Brief:
    assessments = [enrich(i, sources) for i in iocs]
    return brief_from_assessments(assessments, title, synthesize_llm)


def to_prompt_pack(brief: "Brief") -> str:
    """A portable, AI-agnostic prompt pack: paste into ANY LLM to get the
    narrative brief. This calls no AI itself."""
    data = json.dumps([a.to_dict() for a in brief.assessments], indent=2)
    system, user = build_prompt(brief.title, data)
    bar = "=" * 63
    return (
        f"# Analyst Prompt Pack — {brief.title}\n\n"
        "Copy everything below into any AI assistant (ChatGPT, Claude, Gemini,\n"
        "a local model, ...) to generate the narrative brief. This export calls\n"
        "no AI itself and favors no vendor.\n\n"
        f"{bar}\nROLE / SYSTEM\n{bar}\n{system}\n\n"
        f"{bar}\nTASK\n{bar}\n{user}\n"
    )
