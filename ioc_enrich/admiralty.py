"""Admiralty / NATO (STANAG 2511) source grading.

Pairs *source reliability* (A-F) with *information credibility* (1-6), kept
distinct from ICD-203 analytic confidence. Reliability is a fixed property of
each enrichment feed; credibility is judged per result from the content the
source actually returned.
"""
from __future__ import annotations

# Reliability of each enrichment source (A best ... F cannot judge) + rationale.
RELIABILITY: dict[str, tuple[str, str]] = {
    "virustotal":   ("B", "multi-engine aggregate, usually reliable"),
    "abusech":      ("A", "curated, analyst-vetted malware/C2 feed"),
    "threatfox":    ("A", "curated, analyst-vetted IOC feed"),
    "crtsh":        ("A", "authoritative certificate-transparency record"),
    "rdap":         ("A", "authoritative registration record"),
    "urlscan":      ("B", "automated scan evidence, usually reliable"),
    "shodan":       ("B", "automated banner scan, point-in-time"),
    "greynoise":    ("B", "automated internet-scan context"),
    "abuseipdb":    ("B", "aggregated abuse reports, usually reliable"),
    "internetdb":   ("B", "Shodan InternetDB, automated scan, point-in-time"),
    "safebrowsing": ("B", "Google reputation, usually reliable"),
    "phishtank":    ("C", "community-submitted, fairly reliable"),
    "otx":          ("C", "community pulses, variable quality"),
}

RELIABILITY_LABEL = {
    "A": "Completely reliable", "B": "Usually reliable", "C": "Fairly reliable",
    "D": "Not usually reliable", "E": "Unreliable", "F": "Reliability cannot be judged",
}
CREDIBILITY_LABEL = {
    1: "Confirmed", 2: "Probably true", 3: "Possibly true",
    4: "Doubtful", 5: "Improbable", 6: "Credibility cannot be judged",
}


def reliability(source: str) -> tuple[str, str]:
    return RELIABILITY.get((source or "").lower(), ("F", "unrecognized source"))


def credibility(source_result) -> int:
    """Judge information credibility (1-6) from what the source returned.

    A per-source result tops out at 'probably true' (2); '1 Confirmed' is
    reserved for cross-source corroboration, handled at the assessment level.
    """
    verdict = getattr(getattr(source_result, "verdict", None), "value", "") or ""
    raw = getattr(source_result, "raw", None) or {}
    err = getattr(source_result, "error", "") or ""
    if err or (not raw and verdict in ("", "unknown")):
        return 6
    if verdict == "suspicious":
        return 3
    if verdict in ("malicious", "benign"):
        return 2
    # unknown verdict but a factual record (certs, registration, scans) was returned
    return 2 if raw else 4


def grade(source_result) -> str:
    """Admiralty rating string for one source result, e.g. 'B2'."""
    rel, _ = reliability(getattr(source_result, "source", ""))
    return f"{rel}{credibility(source_result)}"


def grading_table(assessments) -> list[dict]:
    """Collapse per-source grades across all assessments (most-credible wins)."""
    best: dict[str, int] = {}
    for a in assessments:
        for s in getattr(a, "sources", []) or []:
            src = getattr(s, "source", "")
            if not src:
                continue
            c = credibility(s)
            if src not in best or c < best[src]:
                best[src] = c
    rows = []
    for src in sorted(best):
        rel, why = reliability(src)
        c = best[src]
        rows.append({
            "source": src,
            "rating": f"{rel}{c}",
            "reliability": RELIABILITY_LABEL[rel],
            "credibility": CREDIBILITY_LABEL[c],
            "note": why,
        })
    return rows
