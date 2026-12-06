"""Classify an IP's hosting as shared/parking or bulletproof — the counterpart to
cdn.py's CDN detection.

Why it matters for pivoting: a CDN edge IP fronts millions of unrelated sites, so
co-tenancy there is noise (see cdn.py — refuse it). Shared/parking/VPS hosting is
weaker: co-tenants are usually unrelated, so a co-tenant is a *lead*, not proof.
But on abuse-tolerant ("bulletproof") hosting, co-tenancy is a real signal — the
other tenants are often the same actor or campaign. This module tags which case
an IP falls into (by org / ASN / net-name token) so the hunter can weight pivots
accordingly. Bulletproof tagging is heuristic and advisory — verify before you act.
"""
from __future__ import annotations

# token (lowercased substring of org/ASN/ISP/net name) -> display name.
SHARED_HOSTING_TOKENS = {
    "trellian": "Trellian (parking)", "above.com": "Above.com (parking)",
    "sedo": "Sedo (parking)", "bodis": "Bodis (parking)",
    "parkingcrew": "ParkingCrew", "parking crew": "ParkingCrew",
    "dan.com": "Dan.com (parking)", "godaddy": "GoDaddy",
    "secureserver": "GoDaddy", "namecheap": "Namecheap",
    "hostinger": "Hostinger", "bluehost": "Bluehost", "hostgator": "HostGator",
    "ionos": "IONOS", "1and1": "IONOS", "ovh": "OVH", "hetzner": "Hetzner",
    "digitalocean": "DigitalOcean", "linode": "Linode", "vultr": "Vultr",
    "contabo": "Contabo", "scaleway": "Scaleway", "cloudways": "Cloudways",
    "namecheaphosting": "Namecheap", "unified layer": "EIG", "endurance": "EIG",
    "a2 hosting": "A2 Hosting", "dreamhost": "DreamHost", "siteground": "SiteGround",
    "leaseweb": "Leaseweb", "worldstream": "Worldstream",
}

# Abuse-tolerant / commonly-cited bulletproof or abuse-heavy networks. Advisory.
BULLETPROOF_TOKENS = {
    "ddos-guard": "DDoS-Guard", "ddosguard": "DDoS-Guard",
    "stark industries": "Stark Industries Solutions", "stark-industries": "Stark Industries Solutions",
    "pq hosting": "PQ Hosting", "pqhosting": "PQ Hosting", "pq.hosting": "PQ Hosting",
    "shinjiru": "Shinjiru", "aeza": "Aeza", "mivocloud": "MivoCloud",
    "flyservers": "FlyServers", "chang way": "Chang Way Technologies",
    "ipvolume": "IP Volume (ex-Ecatel)", "ip volume": "IP Volume (ex-Ecatel)",
    "ecatel": "Ecatel", "quasi networks": "Quasi Networks",
    "virtualine": "Virtualine", "railnet": "Railnet", "green floid": "GreenFloid",
    "inferno solutions": "Inferno Solutions", "nicenic": "NiceNIC",
    "baxet": "Baxet", "selectel": "Selectel", "global layer": "Global Layer",
}


def _tokens_from_results(results) -> str:
    texts: list[str] = []
    for res in results:
        raw = getattr(res, "raw", None) or {}
        for k in ("org", "asn", "isp", "name", "autonomous_system", "as_name", "netname"):
            v = raw.get(k)
            if isinstance(v, str):
                texts.append(v)
            elif isinstance(v, dict):
                texts.extend(str(x) for x in v.values() if isinstance(x, str))
        texts.extend(t for t in getattr(res, "tags", []) if isinstance(t, str))
    return " ".join(t.lower() for t in texts if t)


def hosting_from_text(*texts: str) -> tuple[str, str] | None:
    """Return (category, provider) where category is 'bulletproof' or
    'shared-hosting', or None. Bulletproof wins over generic shared hosting."""
    blob = " ".join(t.lower() for t in texts if isinstance(t, str) and t)
    for token, name in BULLETPROOF_TOKENS.items():
        if token in blob:
            return ("bulletproof", name)
    for token, name in SHARED_HOSTING_TOKENS.items():
        if token in blob:
            return ("shared-hosting", name)
    return None


def hosting_provider(results) -> tuple[str, str] | None:
    """Inspect enrichment results for a shared/parking or bulletproof host."""
    return hosting_from_text(_tokens_from_results(results))
