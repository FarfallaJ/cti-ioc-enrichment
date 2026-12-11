"""Composite triage: one call, one structured intelligence product.

Runs the full pipeline over a set of indicators and returns everything an
analyst (or a SOAR playbook) needs in a single structured response:

    summary       counts, verdict breakdown, peak risk
    assessments   per-indicator enrichment (verdict, score, sources, pivots)
    brief         tactical brief markdown + a portable, vendor-neutral prompt pack
    detections    draft Sigma / YARA / Suricata rules
    stix          a STIX 2.1 bundle (optionally a MISP event too)

Indicators are enriched exactly once; the brief, detections, and exports are
all derived from that single enrichment pass.
"""
from __future__ import annotations
from typing import Optional

from .bulk import enrich_bulk
from .agent.orchestrate import brief_from_assessments, to_prompt_pack
from .detect.generate import generate_rules
from .attack import ttp_table, navigator_layer
from .export import to_stix_bundle, to_misp_event

_VERDICTS = ("malicious", "suspicious", "benign", "unknown", "error")


def _detection_items(assessments) -> list[dict]:
    items = []
    for a in assessments:
        pv = a.pivots or {}
        bits = []
        if pv.get("actor"):
            bits.append("actor: " + ", ".join(pv["actor"]))
        if pv.get("malware"):
            bits.append("malware: " + ", ".join(pv["malware"]))
        context = "; ".join(bits) or f"{a.verdict.value} (risk {a.risk_score}/100)"
        items.append({
            "ioc": a.ioc,
            "ioc_type": a.ioc_type,
            "context": context,
            "tags": a.tags,
            "links": [s.link for s in a.sources if s.link],
            "verdict": a.verdict.value,
        })
    return items


def triage(iocs: list[str], sources: Optional[list[str]] = None,
           use_llm: bool = False, tlp: str = "amber",
           author: str = "DG", title: Optional[str] = None,
           include_misp: bool = False, prioritize_cves: bool = False,
           hash_c2: bool = True, ledger=None) -> dict:
    """Enrich `iocs` once and return the complete intelligence product.

    With hash_c2=True (default) every file hash (up to MAX_HASH_C2) is also
    pivoted to the C2 its sample talks to (`hash_c2`, see ioc_enrich.c2).

    Every metered lookup draws on a per-run quota ledger (budgets from
    STATION_BUDGET_<SOURCE>); pass `ledger` to share one across a larger run.
    The product's `quota` block reports usage and any `skipped_sources`."""
    if ledger is None:
        from .quota import new_ledger
        ledger = new_ledger()
    assessments = [a for a in enrich_bulk(iocs, sources=sources, workers=4,
                                          ledger=ledger)
                   if a is not None]

    brief = brief_from_assessments(assessments, title=title, synthesize_llm=use_llm)
    rules = generate_rules(_detection_items(assessments), author=author)

    product = {
        "summary": {
            "indicators": len(assessments),
            "peak_risk": max((a.risk_score for a in assessments), default=0),
            "verdicts": {v: sum(1 for a in assessments if a.verdict.value == v)
                         for v in _VERDICTS
                         if any(a.verdict.value == v for a in assessments)},
        },
        "assessments": [a.to_dict() for a in assessments],
        "brief": {
            "title": brief.title,
            "markdown": brief.markdown,
            "used_llm": brief.used_llm,
            "prompt_pack": to_prompt_pack(brief),
        },
        "detections": {
            "sigma": rules.sigma,
            "sigma_correlation": rules.sigma_correlation,
            "yara": rules.yara,
            "suricata": rules.suricata,
        },
        "stix": to_stix_bundle(assessments, tlp=tlp),
    }
    tech_ids: list[str] = []
    for a in assessments:
        for t in (a.pivots or {}).get("attack", []):
            if t and t not in tech_ids:
                tech_ids.append(t)
        for t in a.tags:
            tu = t.upper()
            if tu.startswith("T") and len(t) > 1 and t[1:2].isdigit() and t not in tech_ids:
                tech_ids.append(t)
    product["attack"] = {
        "techniques": ttp_table(tech_ids),
        "navigator_layer": navigator_layer(tech_ids, name=title or "Station ATT&CK layer"),
    }
    if prioritize_cves:
        cves = []
        for a in assessments:
            for c in (a.pivots or {}).get("cve", []) or []:
                if c and c.upper() not in cves:
                    cves.append(c.upper())
            for t in a.tags:
                if t.upper().startswith("CVE") and t.upper() not in cves:
                    cves.append(t.upper())
        if cves:
            from .vuln import prioritize
            product["vuln_priorities"] = prioritize(cves)
    if include_misp:
        product["misp"] = to_misp_event(assessments, info=title, tlp=tlp)
    if hash_c2:
        hashes = [a.ioc for a in assessments if a.ioc_type in _HASH_TYPES]
        if hashes:
            out = {}
            for h in hashes[:MAX_HASH_C2]:
                try:
                    out[h] = _hash_to_c2(h)
                except Exception as e:  # noqa: BLE001 - never break triage
                    out[h] = {"hash": h, "error": f"{type(e).__name__}: {e}", "c2": []}
            product["hash_c2"] = out
            if len(hashes) > MAX_HASH_C2:
                product["hash_c2_truncated"] = len(hashes) - MAX_HASH_C2
    product["quota"] = ledger.to_dict()
    return product


_HASH_TYPES = {"md5", "sha1", "sha256"}
MAX_HASH_C2 = 10


def _hash_to_c2(h: str) -> dict:
    from .c2 import hash_to_c2
    return hash_to_c2(h)
