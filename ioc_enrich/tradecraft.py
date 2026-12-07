"""Structured Analytic Techniques: Diamond Model + ACH scaffold.

Automated tools rarely emit tradecraft. This builds, deterministically from the
enrichment data, (1) a Diamond Model event (adversary / capability /
infrastructure / victim) and (2) an Analysis of Competing Hypotheses scaffold
that scores a few competing explanations by *inconsistency* (the ACH mechanic)
and names the least-inconsistent one. Both are explicitly first-pass scaffolds
for the analyst to finish, not conclusions.
"""
from __future__ import annotations

from .corroboration import corroboration

_ADVERSE = {"malicious", "suspicious"}


def _techniques(a) -> list[str]:
    out = []
    for t in a.tags or []:
        tu = t.upper()
        if tu.startswith("T") and tu[1:2].isdigit():
            out.append(tu)
    return out


def diamond_model(assessments) -> dict:
    adv, cap, tech = set(), set(), set()
    infra = []
    for a in assessments:
        if getattr(a.verdict, "value", "") not in _ADVERSE:
            continue
        pv = a.pivots or {}
        adv.update(pv.get("actor", []) or [])
        cap.update(pv.get("malware", []) or [])
        tech.update(_techniques(a))
        infra.append({"ioc": a.ioc, "type": a.ioc_type,
                      "hosting": a.hosting or "unclassified"})
    capability = sorted(cap)
    if not capability and tech:
        capability = ["ATT&CK: " + ", ".join(sorted(tech))]
    return {
        "adversary": sorted(adv) or ["Unattributed"],
        "capability": capability or ["Undetermined"],
        "infrastructure": infra,
        "victim": "Not observed in this dataset",
    }


# hypotheses (ACH): H-labels kept stable for the matrix header
HYPOTHESES = [
    ("H1", "Adversary-owned malicious infrastructure (active threat)"),
    ("H2", "Compromised legitimate infrastructure (victim host/relay)"),
    ("H3", "False positive / benign misclassification"),
]


def ach_scaffold(assessments) -> dict | None:
    """Evidence x hypothesis consistency matrix + least-inconsistent hypothesis."""
    adverse = [a for a in assessments if getattr(a.verdict, "value", "") in _ADVERSE]
    if not adverse:
        return None
    worst = max((a.risk_score for a in assessments), default=0)
    multi = any(
        sum(1 for s in a.sources if getattr(s.verdict, "value", "") in _ADVERSE) >= 2
        for a in adverse)
    has_malware = any((a.pivots or {}).get("malware") for a in adverse)
    bulletproof = any(t.startswith("bulletproof:") for a in assessments for t in a.tags)
    shared = any(t.startswith(("shared-hosting:", "shared-cdn:"))
                 for a in assessments for t in a.tags)
    conflict = any(corroboration(a)["conflicts"] for a in assessments)

    # (text, consistency vs H1/H2/H3) — C consistent, I inconsistent, N neutral
    candidates = [
        (multi, "Multiple independent sources flag it adverse", ("C", "C", "I")),
        (has_malware, "Associated with a known malware family", ("C", "C", "I")),
        (bulletproof, "Hosted on bulletproof / abuse-tolerant infrastructure",
         ("C", "I", "I")),
        (shared, "On shared / CDN infrastructure (co-tenancy)", ("N", "C", "N")),
        (conflict, "A source dissents (reports benign)", ("N", "C", "C")),
        (worst >= 70, "High aggregate risk score (>=70)", ("C", "N", "I")),
    ]
    rows = [{"evidence": txt, "H1": cons[0], "H2": cons[1], "H3": cons[2]}
            for present, txt, cons in candidates if present]
    if not rows:
        return None
    inconsistency = {h: sum(1 for r in rows if r[h] == "I") for h in ("H1", "H2", "H3")}
    leading = min(inconsistency, key=inconsistency.get)
    return {"rows": rows, "inconsistency": inconsistency, "leading": leading,
            "hypotheses": HYPOTHESES}
