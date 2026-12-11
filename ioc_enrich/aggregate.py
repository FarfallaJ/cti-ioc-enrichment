"""Combine per-source results into a single weighted verdict."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from .sources.base import SourceResult, Verdict
from .ioctypes import IPV4
from .cdn import cdn_provider
from .hosting import hosting_provider
from .decay import decay_block
from .corroboration import corroboration

# How much each source's score counts toward the aggregate.
WEIGHTS = {
    "virustotal": 1.0,  # authoritative multi-engine reputation
    "abusech": 1.0,     # known-malware / campaign membership
    "otx": 0.9,         # community pulses tying IOC to known campaigns
    "abuseipdb": 0.9,   # crowd-sourced abuse reports
    "greynoise": 0.8,   # scanner / noise classification
    "urlscan": 0.6,     # historical sandboxed scans
    "shodan": 0.5,      # exposure context
    "internetdb": 0.4,  # keyless exposure context
    "rdap": 0.2,        # registration age signal
    "crtsh": 0.0,       # pure pivot/context, no verdict weight
}

# On a shared-CDN IP, only these blocklist sources are trusted to score it;
# everything else describes shared infrastructure, not the site.
AUTHORITATIVE = {"virustotal", "abuseipdb", "abusech"}


@dataclass
class Assessment:
    ioc: str
    ioc_type: str
    verdict: Verdict
    risk_score: int               # 0..100
    sources: list[SourceResult] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    generated: str = ""
    # Typed threat pivots (malware / actor / attack / cve).
    pivots: dict[str, list[str]] = field(default_factory=dict)
    # Kept last so positional construction stays compatible.
    cleaned_ioc: str = ""   # for URLs: the tracking-stripped URL actually queried
    hosting: str = ""       # e.g. "shared-cdn:Cloudflare" — infra not attributable
    skipped_sources: list[str] = field(default_factory=list)  # quota-skipped

    def to_dict(self) -> dict[str, Any]:
        d = {
            "ioc": self.ioc,
            "ioc_type": self.ioc_type,
            "verdict": self.verdict.value,
            "risk_score": self.risk_score,
            "tags": self.tags,
            "pivots": self.pivots,
            "cleaned_ioc": self.cleaned_ioc,
            "hosting": self.hosting,
            "generated": self.generated,
            "sources": [s.to_dict() for s in self.sources],
        }
        if self.skipped_sources:
            d["skipped_sources"] = list(self.skipped_sources)
        decay = decay_block(self.ioc_type, self.risk_score, self.sources)
        if decay:
            d["decay"] = decay
        corr = corroboration(self)
        if corr["score"] is not None:
            d["corroboration"] = corr
        return d


def assess(ioc: str, ioc_type: str, results: list[SourceResult]) -> Assessment:
    num = 0.0
    den = 0.0
    tags: list[str] = []
    pivots: dict[str, list[str]] = {}
    malicious_hits = 0

    # A shared-CDN IP is not attributable: only authoritative sources score it.
    cdn = cdn_provider(results) if ioc_type == IPV4 else None
    authoritative_only = bool(cdn)
    # Shared/parking vs bulletproof hosting (only when it's not a CDN).
    hosting_class = hosting_provider(results) if (ioc_type == IPV4 and not cdn) else None

    for res in results:
        for t in res.tags:
            if t and t not in tags:
                tags.append(t)
        for kind, vals in (res.pivots or {}).items():
            bucket = pivots.setdefault(kind, [])
            for v in vals:
                if v and v not in bucket:
                    bucket.append(v)
        if res.verdict in (Verdict.ERROR,):
            continue
        if authoritative_only and res.source not in AUTHORITATIVE:
            continue  # context source on shared CDN -> excluded from the score
        if res.verdict == Verdict.MALICIOUS:
            malicious_hits += 1
        w = WEIGHTS.get(res.source, 0.5)
        if res.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.BENIGN):
            num += res.score * w
            den += w

    score01 = (num / den) if den else 0.0
    risk = round(score01 * 100)
    if malicious_hits >= 2 or risk >= 70:
        verdict = Verdict.MALICIOUS
    elif risk >= 35 or malicious_hits == 1:
        verdict = Verdict.SUSPICIOUS
    elif den == 0:
        verdict = Verdict.UNKNOWN
    else:
        verdict = Verdict.BENIGN

    if cdn:
        cdn_tag = f"shared-cdn:{cdn}"
        if cdn_tag not in tags:
            tags.insert(0, cdn_tag)
    elif hosting_class:
        htag = f"{hosting_class[0]}:{hosting_class[1]}"
        if htag not in tags:
            tags.insert(0, htag)

    a = Assessment(
        ioc=ioc, ioc_type=ioc_type, verdict=verdict, risk_score=risk,
        sources=results, tags=tags, pivots=pivots,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
    if cdn:
        a.hosting = f"shared-cdn:{cdn}"
    elif hosting_class:
        a.hosting = f"{hosting_class[0]}:{hosting_class[1]}"
    return a
