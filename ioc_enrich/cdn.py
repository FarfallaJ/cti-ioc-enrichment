"""Detect shared CDN / edge-provider infrastructure.

A Cloudflare/Akamai/Fastly IP fronts millions of unrelated sites, so scanner noise
or open-port context on such an IP must not be attributed to the site being
investigated. Detection is by provider token in the IP's org / ASN / net name.
"""
from __future__ import annotations

# token (lowercased, matched as a substring of org/ASN/net name) -> display label
CDN_TOKENS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "cloudfront": "Amazon CloudFront",
    "incapsula": "Imperva Incapsula",
    "imperva": "Imperva",
    "sucuri": "Sucuri",
    "stackpath": "StackPath",
    "highwinds": "StackPath (Highwinds)",
    "bunnycdn": "BunnyCDN",
    "bunny.net": "BunnyCDN",
    "cdn77": "CDN77",
    "keycdn": "KeyCDN",
    "edgecast": "Edgecast",
    "edgio": "Edgio",
    "limelight": "Edgio (Limelight)",
    "cachefly": "CacheFly",
    "gcore": "Gcore",
    "g-core": "Gcore",
    "section.io": "Section",
    "quantil": "Quantil",
    "cdnetworks": "CDNetworks",
}


def cdn_from_text(*texts: str) -> str | None:
    blob = " ".join(t.lower() for t in texts if isinstance(t, str) and t)
    for token, label in CDN_TOKENS.items():
        if token in blob:
            return label
    return None


def cdn_provider(results) -> str | None:
    """Inspect enrichment results (org / ASN / net name / tags) for a known CDN."""
    for res in results:
        raw = getattr(res, "raw", None) or {}
        texts: list[str] = []
        for k in ("org", "asn", "isp", "name", "autonomous_system", "as_name", "netname"):
            v = raw.get(k)
            if isinstance(v, str):
                texts.append(v)
            elif isinstance(v, dict):
                texts.extend(str(x) for x in v.values() if isinstance(x, str))
        texts.extend(t for t in getattr(res, "tags", []) if isinstance(t, str))
        hit = cdn_from_text(*texts)
        if hit:
            return hit
    return None
