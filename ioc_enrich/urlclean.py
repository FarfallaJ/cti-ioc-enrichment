"""Strip ad/click tracking parameters from a URL before enrichment lookups.

Tracking params (utm_*, gclid, gbraid, ...) make OTX / VirusTotal / urlscan miss
or 404 on an otherwise-valid URL, so Station queries the cleaned URL. The original
is kept in the output; the removed params are reported for transparency (and later
ad-network explanation).
"""
from __future__ import annotations
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from .ioctypes import defang

# Exact param names to drop (compared lowercased).
TRACKING_PARAMS = {
    "gclid", "gclsrc", "gbraid", "wbraid", "dclid",
    "gad_source", "gad_campaignid", "gad_adgroupid",
    "fbclid", "msclkid", "yclid", "twclid", "ttclid", "scid",
    "mc_cid", "mc_eid", "_hsenc", "_hsmi", "hsctatracking",
    "igshid", "igsh", "vero_id", "vero_conv",
    "oly_anon_id", "oly_enc_id", "_openstat", "wickedid",
    "ir_clickid", "irclickid", "cjevent", "epik", "s_kwcid",
    "mkt_tok", "trk", "trkcampaign", "rb_clickid", "ef_id", "spm",
}
# Param-name prefixes to drop.
TRACKING_PREFIXES = ("utm_", "pk_", "piwik_", "matomo_", "ga_", "hsa_")


def _is_tracking(key: str) -> bool:
    k = key.lower()
    return k in TRACKING_PARAMS or any(k.startswith(p) for p in TRACKING_PREFIXES)


def split_tracking(url: str) -> tuple[str, dict[str, str]]:
    """Return (cleaned_url, {removed_param: value}). Non-tracking params and the
    path are preserved; the fragment is dropped (it is never sent to a server)."""
    u = defang(url).strip()
    parts = urlsplit(u)
    kept: list[tuple[str, str]] = []
    removed: dict[str, str] = {}
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if _is_tracking(k):
            removed[k] = v
        else:
            kept.append((k, v))
    cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), ""))
    return cleaned, removed


def clean_url(url: str) -> str:
    return split_tracking(url)[0]
