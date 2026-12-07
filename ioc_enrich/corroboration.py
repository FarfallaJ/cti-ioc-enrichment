"""Corroboration scoring + source-conflict detection.

Multi-source aggregation is only trustworthy if disagreement is made visible.
This measures how strongly the sources corroborate the aggregate verdict and
surfaces explicit conflicts (e.g. one feed says malicious, another says benign)
rather than silently averaging them away. Mirrors the direction OpenCTI is
taking with provenance/corroboration on every fact.
"""
from __future__ import annotations

_ADVERSE = {"malicious", "suspicious"}
_IGNORE = {"", "unknown", "error", None}


def _verdict(obj) -> str:
    return getattr(getattr(obj, "verdict", None), "value", "") or ""


def corroboration(assessment) -> dict:
    """{agree, disagree, score, conflicts:[(source, verdict)], label}."""
    agg = _verdict(assessment)
    agree = disagree = 0
    conflicts: list[tuple[str, str]] = []
    for s in getattr(assessment, "sources", []) or []:
        v = _verdict(s)
        if v in _IGNORE:
            continue
        if agg == "benign":
            if v == "benign":
                agree += 1
            elif v in _ADVERSE:
                disagree += 1
                conflicts.append((getattr(s, "source", ""), v))
        elif agg in _ADVERSE:
            if v in _ADVERSE:
                agree += 1
            elif v == "benign":
                disagree += 1
                conflicts.append((getattr(s, "source", ""), v))
    total = agree + disagree
    score = round(agree / total, 2) if total else None
    if score is None:
        label = "n/a"
    elif disagree == 0:
        label = "uncontested"
    elif score >= 0.5:
        label = "contested"
    else:
        label = "conflicted"
    return {"agree": agree, "disagree": disagree, "score": score,
            "conflicts": conflicts, "label": label}
