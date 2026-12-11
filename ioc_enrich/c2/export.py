"""STIX 2.1 and MISP export of a hash_to_c2 result.

STIX: the sample (indicator on its hash) and its family (malware SDO); for each
C2 an indicator + an infrastructure SDO (command-and-control), linked
malware -uses-> infrastructure, indicator -indicates-> malware/infrastructure.
Confidence maps high/moderate/low -> 85/60/30; valid_until is last_seen + 30 d,
so a historical C2 exports as already expired. Per-source provenance rides in
external_references and x_ properties.

MISP: one event, one attribute per C2 (ip-dst|port, ip-dst, domain, url) with
first_seen/last_seen and an estimative-language confidence tag. to_ids is
always False: indicators need validation before they block anything.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..export.stix import _oid, _relationship
from ..tlp import stix_marking, stix_marking_id, normalize as tlp_norm
from .model import to_dt

CONF_NUM = {"high": 85, "moderate": 60, "low": 30}
VALIDITY_DAYS = 30


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _pattern(rec: dict) -> str:
    v = rec["indicator"].replace("\\", "\\\\").replace("'", "\\'")
    if rec["type"] == "ipv4":
        return f"[ipv4-addr:value = '{v}']"
    if rec["type"] == "domain":
        return f"[domain-name:value = '{v}']"
    return f"[url:value = '{v}']"


def _primary_family(res: dict) -> str | None:
    fams = (res.get("sample") or {}).get("families") or []
    for pref in ("triage", "malwarebazaar", "threatfox"):
        for f in fams:
            if f["source"] == pref:
                return f["family"]
    return fams[0]["family"] if fams else None


def to_stix(res: dict, tlp: str = "amber") -> dict:
    now = datetime.now(timezone.utc)
    nows = _ts(now)
    tlp_id = stix_marking_id(tlp)
    ident = _oid("identity", "cti-ioc-enrichment")
    objs: list[dict] = [stix_marking(tlp), {
        "type": "identity", "spec_version": "2.1", "id": ident,
        "created": nows, "modified": nows, "name": "CTI IOC Enrichment",
        "identity_class": "system",
        "description": "Station hash-to-C2 (lookups only; no sample executed)."}]
    common = {"spec_version": "2.1", "created": nows, "modified": nows,
              "created_by_ref": ident, "object_marking_refs": [tlp_id]}

    sha = (res.get("sample") or {}).get("sha256") or res.get("hash")
    algo = "SHA-256" if len(sha or "") == 64 else ("SHA-1" if len(sha or "") == 40 else "MD5")
    fam = _primary_family(res)
    mal_id = None
    if fam:
        mal_id = _oid("malware", fam.lower())
        objs.append({"type": "malware", "id": mal_id, **common, "name": fam,
                     "is_family": True,
                     "x_family_labels": (res.get("sample") or {}).get("families", [])})
    sample_ind = _oid("indicator", f"file:{sha}")
    objs.append({"type": "indicator", "id": sample_ind, **common,
                 "name": f"Sample {sha}", "pattern_type": "stix",
                 "pattern": f"[file:hashes.'{algo}' = '{sha}']",
                 "valid_from": nows, "indicator_types": ["malicious-activity"]})
    if mal_id:
        objs.append(_relationship("indicates", sample_ind, mal_id, nows, ident))

    for rec in res.get("c2") or []:
        first = to_dt(rec.get("first_seen")) or now
        last = to_dt(rec.get("last_seen")) or first
        until = max(last, first) + timedelta(days=VALIDITY_DAYS)
        refs = []
        for s in rec["sources"]:
            ref = {"source_name": s["source"] if s["source"] == s["independence"]
                   else f"{s['source']}/{s['independence']}"}
            if s.get("link"):
                ref["url"] = s["link"]
            if s.get("reporter") or s.get("method"):
                ref["description"] = f"{s.get('method')}; {s.get('reporter') or ''}".strip("; ")
            if ref not in refs:
                refs.append(ref)
        xprops = {"x_c2_status": rec["status"], "x_confidence_level": rec["confidence"],
                  "x_confidence_rationale": rec["confidence_rationale"],
                  "x_independent_sources": rec["independent_sources"],
                  "x_ports": rec["ports"], "x_hunt_eligible": rec["hunt_eligible"]}
        ind_id = _oid("indicator", f"c2:{rec['type']}:{rec['indicator']}")
        objs.append({"type": "indicator", "id": ind_id, **common,
                     "name": f"C2 {rec['indicator']}",
                     "description": (f"C2 for sample {sha}; ports "
                                     f"{','.join(map(str, rec['ports'])) or 'n/a'}; "
                                     f"{rec['status']}. Validate before blocking."),
                     "pattern_type": "stix", "pattern": _pattern(rec),
                     "valid_from": _ts(first), "valid_until": _ts(until),
                     "indicator_types": ["malicious-activity"],
                     "confidence": CONF_NUM[rec["confidence"]],
                     "labels": sorted(set(rec["families"])),
                     "external_references": refs, **xprops})
        inf_id = _oid("infrastructure", f"c2:{rec['indicator']}")
        objs.append({"type": "infrastructure", "id": inf_id, **common,
                     "name": rec["indicator"],
                     "infrastructure_types": ["command-and-control"],
                     "first_seen": _ts(first), "last_seen": _ts(max(last, first)),
                     "confidence": CONF_NUM[rec["confidence"]], **xprops})
        objs.append(_relationship("indicates", ind_id, inf_id, nows, ident))
        if mal_id:
            objs.append(_relationship("indicates", ind_id, mal_id, nows, ident))
            objs.append(_relationship("uses", mal_id, inf_id, nows, ident))
    import uuid
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}


def to_misp(res: dict, tlp: str = "amber") -> dict:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fam = _primary_family(res)
    sample = res.get("sample") or {}
    tags = [{"name": f"tlp:{tlp_norm(tlp)}"}]
    if fam:
        tags.append({"name": f'misp-galaxy:malpedia="{fam}"'})
    attrs = []
    for algo in ("sha256", "sha1", "md5"):
        if sample.get(algo):
            attrs.append({"type": algo, "category": "Payload delivery",
                          "value": sample[algo], "to_ids": False,
                          "comment": "Sample (lookup only; not executed)"})
    for rec in res.get("c2") or []:
        if rec["type"] == "ipv4":
            if rec["ports"]:
                vals = [("ip-dst|port", f"{rec['indicator']}|{p}") for p in rec["ports"]]
            else:
                vals = [("ip-dst", rec["indicator"])]
        elif rec["type"] == "domain":
            vals = [("domain", rec["indicator"])]
        else:
            vals = [("url", rec["indicator"])]
        srcs = ", ".join(sorted({s["source"] if s["source"] == s["independence"]
                                 else f"{s['source']}/{s['independence']}"
                                 for s in rec["sources"]}))
        for atype, val in vals:
            a = {"type": atype, "category": "Network activity", "value": val,
                 "to_ids": False,
                 "comment": (f"C2 conf={rec['confidence']} status={rec['status']} "
                             f"sources={srcs}. Validate before blocking."),
                 "Tag": [{"name": "estimative-language:confidence-in-analytic-judgment="
                                  f"\"{rec['confidence']}\""},
                         {"name": "kill-chain:Command and Control"}]}
            if rec.get("first_seen"):
                a["first_seen"] = rec["first_seen"]
            if rec.get("last_seen"):
                a["last_seen"] = rec["last_seen"]
            attrs.append(a)
    return {"Event": {
        "info": f"Hash to C2: {sample.get('sha256') or res.get('hash')}",
        "date": today, "analysis": "1", "threat_level_id": "2",
        "distribution": "0", "Attribute": attrs, "Tag": tags}}
