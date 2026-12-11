"""Hash-to-C2 source adapters. Lookups only.

Every adapter takes (hash, hash_type, http, key) and returns a SourceReport.
None of them downloads, submits or executes a sample: the only abuse.ch queries
used are ThreatFox ``search_hash`` and MalwareBazaar ``get_info``; Triage is
searched, never submitted to (public-cloud submissions are public); VirusTotal
relationships are read-only. ``ALLOWED_QUERIES`` is asserted in the tests.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Optional

from .http import Http
from .model import (Observation, SourceReport, normalize_c2, parse_date,
                    METHOD_CONFIG, METHOD_REPORT, METHOD_SANDBOX)

TF_URL = "https://threatfox-api.abuse.ch/api/v1/"
MB_URL = "https://mb-api.abuse.ch/api/v1/"
TRIAGE_BASE = "https://tria.ge/api/v0"
VT_BASE = "https://www.virustotal.com/api/v3"

# The only abuse.ch query verbs this module may send (no get_file, no submit).
ALLOWED_QUERIES = {"search_hash", "get_info"}

_TF_C2_TYPES = {"ip:port", "domain", "url"}
_TRIAGE_MAX_SAMPLES = 3
_VT_LIMIT = 40


def _obs(raw: str, **kw) -> Optional[Observation]:
    n = normalize_c2(raw)
    if not n:
        return None
    return Observation(value=n["value"], ioc_type=n["ioc_type"], host=n["host"],
                       port=n["port"], protocol=n["protocol"], **kw)


# --------------------------------------------------------------------------- #
# ThreatFox — C2 IOCs that reporters linked to this sample.
# --------------------------------------------------------------------------- #
def threatfox(h: str, htype: str, http: Http, key: Optional[str]) -> SourceReport:
    rep = SourceReport("threatfox",
                       link=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{h}")
    if not key:
        rep.status, rep.note = "skipped", "abuse.ch Auth-Key not configured"
        return rep
    if htype not in ("md5", "sha256"):
        rep.status, rep.note = "skipped", "ThreatFox search_hash takes MD5 or SHA256"
        return rep
    r = http.request("POST", TF_URL, headers={"Auth-Key": key},
                     json_body={"query": "search_hash", "hash": h})
    if not r.ok:
        rep.status, rep.note = "error", r.error
        return rep
    body = r.data if isinstance(r.data, dict) else {}
    status = body.get("query_status")
    rows = body.get("data") if isinstance(body.get("data"), list) else []
    if status != "ok" or not rows:
        rep.status = "no_result"
        rep.note = ("No ThreatFox IOCs linked to this hash (ThreatFox exposes "
                    "only the last 6 months).") if status in ("no_result", "ok", None) \
            else f"ThreatFox query_status: {status}"
        return rep
    fams: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("ioc_type") not in _TF_C2_TYPES:
            continue
        fam = row.get("malware_printable") or row.get("malware")
        if fam and fam not in fams:
            fams.append(fam)
        conf = row.get("confidence_level")
        o = _obs(str(row.get("ioc", "")), source="threatfox", independence="threatfox",
                 method=METHOD_REPORT, family=fam,
                 first_seen=parse_date(row.get("first_seen")),
                 last_seen=parse_date(row.get("last_seen")) or parse_date(row.get("first_seen")),
                 date_basis="c2",
                 link=f"https://threatfox.abuse.ch/ioc/{row.get('id')}/" if row.get("id") else rep.link,
                 reporter=row.get("reporter"),
                 raw_confidence=int(conf) if str(conf or "").isdigit() else None,
                 note=str(row.get("threat_type_desc") or row.get("threat_type") or ""))
        if o:
            rep.observations.append(o)
    rep.families = fams
    if not rep.observations:
        rep.status = "no_result"
        rep.note = "ThreatFox entries found, but none were C2 (ip:port/domain/url)."
    return rep


# --------------------------------------------------------------------------- #
# MalwareBazaar — sample metadata + C2 that vendor sandboxes extracted.
# --------------------------------------------------------------------------- #
_C2_KEY = re.compile(r"^(c2|c2s|c2_?servers?|cncs?|cnc_?servers?|command_and_control)$", re.I)
_CONFIG_HINT = re.compile(r"config|extract", re.I)
_FAMILY_KEYS = ("malware_family", "family", "family_name", "malware", "verdict_family")
_MAX_DEPTH = 6


def _walk_c2(obj: Any, path: str = "", depth: int = 0) -> Iterable[tuple[str, str]]:
    """Yield (path, c2_string) for every C2-looking value in a vendor blob."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            if _C2_KEY.match(str(k)):
                for val in (v if isinstance(v, list) else [v]):
                    if isinstance(val, str):
                        yield p, val
                    elif isinstance(val, dict):  # {"host":..,"port":..}
                        host = val.get("host") or val.get("ip") or val.get("domain")
                        if host:
                            port = val.get("port")
                            yield p, f"{host}:{port}" if port else str(host)
            elif isinstance(v, (dict, list)):
                yield from _walk_c2(v, p, depth + 1)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            yield from _walk_c2(item, f"{path}[{i}]", depth + 1)


def _vendor_family(blob: Any) -> Optional[str]:
    items = blob if isinstance(blob, list) else [blob]
    for it in items:
        if isinstance(it, dict):
            for k in _FAMILY_KEYS:
                v = it.get(k)
                if isinstance(v, str) and v.strip() and v.lower() not in ("n/a", "none", "unknown"):
                    return v.strip()
    return None


def malwarebazaar(h: str, htype: str, http: Http, key: Optional[str]) -> SourceReport:
    rep = SourceReport("malwarebazaar", link=f"https://bazaar.abuse.ch/sample/{h}/")
    if not key:
        rep.status, rep.note = "skipped", "abuse.ch Auth-Key not configured"
        return rep
    r = http.request("POST", MB_URL, headers={"Auth-Key": key},
                     form={"query": "get_info", "hash": h})
    if not r.ok:
        rep.status, rep.note = "error", r.error
        return rep
    body = r.data if isinstance(r.data, dict) else {}
    rows = body.get("data") if isinstance(body.get("data"), list) else []
    if body.get("query_status") != "ok" or not rows or not isinstance(rows[0], dict):
        rep.status = "no_result"
        rep.note = f"Not in MalwareBazaar ({body.get('query_status') or 'no data'})."
        return rep
    info = rows[0]
    sha = info.get("sha256_hash")
    if sha:
        rep.link = f"https://bazaar.abuse.ch/sample/{sha}/"
    first, last = parse_date(info.get("first_seen")), parse_date(info.get("last_seen"))
    rep.sample = {k: info.get(k) for k in ("sha256_hash", "sha1_hash", "md5_hash",
                                            "file_type", "signature", "tags")}
    rep.sample.update({"first_seen": first, "last_seen": last or first})
    if info.get("signature"):
        rep.families.append(info["signature"])
    vi = info.get("vendor_intel") if isinstance(info.get("vendor_intel"), dict) else {}
    for vendor, blob in vi.items():
        vfam = _vendor_family(blob)
        if vfam and vfam.lower() not in {f.lower() for f in rep.families}:
            rep.families.append(vfam)
        for path, c2 in _walk_c2(blob):
            method = METHOD_CONFIG if _CONFIG_HINT.search(path) or \
                str(vendor).lower() in ("triage", "cape", "cert-pl_mwdb") else METHOD_REPORT
            o = _obs(c2, source="malwarebazaar", independence=_vendor_id(vendor),
                     method=method, family=vfam or info.get("signature"),
                     first_seen=first, last_seen=last or first, date_basis="sample",
                     link=rep.link, reporter=f"MalwareBazaar vendor_intel: {vendor}",
                     note=f"vendor_intel{path}")
            if o:
                rep.observations.append(o)
    if not rep.observations:
        rep.note = "Sample known; no vendor-extracted C2 in vendor_intel."
    return rep


def _vendor_id(vendor: str) -> str:
    v = str(vendor).lower().replace(" ", "").replace(".", "").replace("-", "")
    return {"triage": "triage", "cape": "cape", "certpl_mwdb": "mwdb",
            "anyrun": "anyrun"}.get(v, v)


# --------------------------------------------------------------------------- #
# Recorded Future Triage — config extracted from the sample by Triage itself.
# --------------------------------------------------------------------------- #
def triage(h: str, htype: str, http: Http, key: Optional[str]) -> SourceReport:
    rep = SourceReport("triage", link=f"https://tria.ge/s?q={htype}:{h}")
    if not key:
        rep.status, rep.note = "skipped", "TRIAGE_API_KEY not configured (optional)"
        return rep
    hdr = {"Authorization": f"Bearer {key}"}
    r = http.request("GET", f"{TRIAGE_BASE}/search", headers=hdr,
                     params={"query": f"{htype}:{h}"})
    if not r.ok:
        rep.status, rep.note = "error", r.error
        return rep
    samples = (r.data or {}).get("data") if isinstance(r.data, dict) else None
    samples = [s for s in (samples or []) if isinstance(s, dict) and s.get("id")]
    if not samples:
        rep.status, rep.note = "no_result", "No public Triage analysis of this hash."
        return rep
    analysed = 0
    for s in samples[:_TRIAGE_MAX_SAMPLES]:
        sid = str(s["id"])
        if not re.fullmatch(r"[A-Za-z0-9\-]{4,64}", sid):
            continue
        ov = http.request("GET", f"{TRIAGE_BASE}/samples/{sid}/overview.json", headers=hdr)
        if not ov.ok or not isinstance(ov.data, dict):
            rep.note = (rep.note + f" overview {sid}: {ov.error or 'no data'};").strip()
            continue
        analysed += 1
        doc = ov.data
        smp = doc.get("sample") if isinstance(doc.get("sample"), dict) else {}
        when = parse_date(smp.get("completed") or smp.get("submitted")
                          or s.get("completed") or s.get("submitted"))
        for fam in ((doc.get("analysis") or {}).get("family") or []):
            if isinstance(fam, str) and fam not in rep.families:
                rep.families.append(fam)
        link = f"https://tria.ge/{sid}"
        for ex in doc.get("extracted") or []:
            cfg = ex.get("config") if isinstance(ex, dict) else None
            if not isinstance(cfg, dict):
                continue
            fam = cfg.get("family")
            if fam and fam not in rep.families:
                rep.families.append(fam)
            for c2 in cfg.get("c2") or []:
                o = _obs(str(c2), source="triage", independence="triage",
                         method=METHOD_CONFIG, family=fam, first_seen=when,
                         last_seen=when, date_basis="sample", link=link,
                         reporter="Recorded Future Triage",
                         note="; ".join(f"{k}={cfg[k]}" for k in ("botnet", "version", "campaign")
                                        if cfg.get(k)))
                if o:
                    rep.observations.append(o)
    if not analysed:
        rep.status = "error" if rep.note else "no_result"
    elif not rep.observations:
        rep.note = (rep.note + " Analysed, but Triage extracted no C2 config.").strip()
    return rep


# --------------------------------------------------------------------------- #
# VirusTotal — hosts the sandboxes saw the sample contact (noisy; opt-in).
# --------------------------------------------------------------------------- #
# Hosts a sandboxed sample routinely touches that are not C2: OS / PKI /
# connectivity checks, big CDNs, and public "what is my IP" services (recon,
# not C2). Suffix match on domains.
SANDBOX_NOISE_DOMAINS = (
    "microsoft.com", "windowsupdate.com", "windows.com", "msftncsi.com",
    "msftconnecttest.com", "msedge.net", "live.com", "office.com", "office.net",
    "bing.com", "azureedge.net", "trafficmanager.net", "digicert.com",
    "verisign.com", "globalsign.com", "sectigo.com", "usertrust.com",
    "comodoca.com", "letsencrypt.org", "lencr.org", "identrust.com",
    "google.com", "gstatic.com", "googleapis.com", "1e100.net", "apple.com",
    "akamaitechnologies.com", "akamaiedge.net", "akamai.net", "cloudflare.com",
    "amazonaws.com", "cloudfront.net", "ipify.org", "ip-api.com", "ipinfo.io",
    "icanhazip.com", "ifconfig.me", "checkip.amazonaws.com", "myexternalip.com",
    "wtfismyip.com", "ipwho.is", "geoplugin.net",
)
SANDBOX_NOISE_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
                     "208.67.222.222", "208.67.220.220"}


def is_sandbox_noise(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if h in SANDBOX_NOISE_IPS:
        return True
    return any(h == d or h.endswith("." + d) for d in SANDBOX_NOISE_DOMAINS)


def virustotal(h: str, htype: str, http: Http, key: Optional[str]) -> SourceReport:
    rep = SourceReport("virustotal", link=f"https://www.virustotal.com/gui/file/{h}/relations")
    if not key:
        rep.status, rep.note = "skipped", "VT_API_KEY not configured"
        return rep
    hdr = {"x-apikey": key}
    dropped = 0
    errors = []
    for rel in ("contacted_ips", "contacted_domains"):
        r = http.request("GET", f"{VT_BASE}/files/{h}/{rel}", headers=hdr,
                         params={"limit": _VT_LIMIT})
        if not r.ok:
            errors.append(f"{rel}: {r.error}")
            continue
        if r.status == 404:
            continue
        items = r.data.get("data") if isinstance(r.data, dict) else None
        for item in (items if isinstance(items, list) else []):
            if not isinstance(item, dict):
                continue
            host = str(item.get("id") or "")
            if is_sandbox_noise(host):
                dropped += 1
                continue
            attrs = item.get("attributes") or {}
            o = _obs(host, source="virustotal", independence="virustotal",
                     method=METHOD_SANDBOX, date_basis="sample",
                     link=rep.link, reporter="VirusTotal sandbox relations",
                     note=str(attrs.get("as_owner") or ""))
            if o:
                rep.observations.append(o)
    notes = []
    if dropped:
        notes.append(f"{dropped} routine sandbox contact(s) filtered as noise")
    if errors:
        notes.append("; ".join(errors))
    rep.note = "; ".join(notes)
    if errors and not rep.observations:
        rep.status = "error"
    elif not rep.observations:
        rep.status = "no_result"
    return rep


# Order matters: MalwareBazaar runs first so a SHA1 can be resolved to the
# SHA256 that ThreatFox needs.
ADAPTERS = {
    "malwarebazaar": malwarebazaar,
    "threatfox": threatfox,
    "triage": triage,
    "virustotal": virustotal,
}
# adapter -> config key name (Station's get_key)
KEY_FOR = {"threatfox": "abusech", "malwarebazaar": "abusech",
           "triage": "triage", "virustotal": "virustotal"}
