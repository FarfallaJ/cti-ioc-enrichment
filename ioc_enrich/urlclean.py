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


# param (or prefix) -> (what it is, who it reports to) — for the ad-click explainer
_PARAM_INFO = {
    "gclid": ("Google Ads click ID", "Google Ads"),
    "gclsrc": ("Google Ads click source", "Google Ads"),
    "gbraid": ("Google Ads click ID (app/iOS, privacy-safe)", "Google Ads"),
    "wbraid": ("Google Ads click ID (web-to-app, iOS)", "Google Ads"),
    "gad_source": ("Google Ads traffic source", "Google Ads"),
    "gad_campaignid": ("Google Ads campaign ID", "Google Ads"),
    "gad_adgroupid": ("Google Ads ad-group ID", "Google Ads"),
    "dclid": ("Google Display / DoubleClick click ID", "Google Marketing Platform"),
    "fbclid": ("Meta / Facebook click ID", "Meta (Facebook/Instagram)"),
    "igshid": ("Instagram share ID", "Meta (Instagram)"),
    "igsh": ("Instagram share ID", "Meta (Instagram)"),
    "msclkid": ("Microsoft Ads click ID", "Microsoft Advertising / Bing"),
    "yclid": ("Yandex click ID", "Yandex"),
    "twclid": ("X / Twitter click ID", "X (Twitter)"),
    "ttclid": ("TikTok click ID", "TikTok"),
    "scid": ("Snapchat click ID", "Snap"),
    "mc_cid": ("Mailchimp campaign ID", "Mailchimp (the sender's account)"),
    "mc_eid": ("Mailchimp recipient/email ID (identifies the recipient)", "Mailchimp (the sender's account)"),
    "_hsenc": ("HubSpot encrypted contact token (identifies the recipient)", "HubSpot (the sender's account)"),
    "_hsmi": ("HubSpot email ID", "HubSpot (the sender's account)"),
    "hsctatracking": ("HubSpot CTA tracking ID", "HubSpot"),
    "mkt_tok": ("Marketo tracking token (identifies the recipient)", "Marketo / Adobe"),
    "vero_id": ("Vero recipient ID", "Vero"),
    "vero_conv": ("Vero conversion ID", "Vero"),
    "oly_anon_id": ("Omeda anonymous ID", "Omeda"),
    "oly_enc_id": ("Omeda encoded ID", "Omeda"),
    "_openstat": ("OpenStat campaign tag", "OpenStat"),
    "ir_clickid": ("Impact Radius affiliate click ID", "Impact"),
    "irclickid": ("Impact Radius affiliate click ID", "Impact"),
    "cjevent": ("Commission Junction affiliate click ID", "CJ Affiliate"),
    "epik": ("Pinterest click ID", "Pinterest"),
    "s_kwcid": ("Adobe / search keyword campaign ID", "Adobe Advertising"),
    "ef_id": ("Adobe Advertising attribution ID", "Adobe Advertising"),
    "rb_clickid": ("affiliate / redirect click ID", "an affiliate network"),
    "wickedid": ("WickedReports attribution ID", "WickedReports"),
    "spm": ("Alibaba 'super position model' tracking path", "Alibaba"),
    "trk": ("tracking tag", "the sender's platform (e.g. LinkedIn)"),
    "trkcampaign": ("campaign tracking tag", "the sender's platform"),
    "cjevent": ("Commission Junction affiliate click ID", "CJ Affiliate"),
    "ef_id": ("Adobe Advertising attribution ID", "Adobe Advertising"),
}
_PREFIX_INFO = {
    "utm_": ("UTM campaign tag (source / medium / campaign / term / content)",
             "the destination site's own analytics (e.g. Google Analytics)"),
    "pk_": ("Matomo / Piwik campaign tag", "the site's Matomo analytics"),
    "piwik_": ("Piwik campaign tag", "the site's Piwik analytics"),
    "matomo_": ("Matomo campaign tag", "the site's Matomo analytics"),
    "ga_": ("Google Analytics parameter", "Google Analytics"),
    "hsa_": ("HubSpot Ads parameter", "HubSpot"),
}


def _param_meaning(param: str) -> tuple[str, str]:
    k = param.lower()
    if k in _PARAM_INFO:
        return _PARAM_INFO[k]
    for pre, info in _PREFIX_INFO.items():
        if k.startswith(pre):
            return info
    return ("unrecognized tracking parameter", "an unknown third party")


def explain(url: str) -> dict:
    """Explain the ad/click tracking parameters on a URL: the cleaned URL, and for
    each stripped param what it is and who it reports to."""
    cleaned, removed = split_tracking(url)
    params = []
    for p, v in removed.items():
        purpose, who = _param_meaning(p)
        params.append({"param": p, "value": v, "purpose": purpose, "reports_to": who})
    params.sort(key=lambda x: x["param"])
    return {"original": defang(url).strip(), "cleaned": cleaned,
            "tracking_params": params, "count": len(params)}
