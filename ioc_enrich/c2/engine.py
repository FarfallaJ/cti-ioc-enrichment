"""hash_to_c2: a file hash in, the C2 infrastructure its sample talks to out.

Pipeline: MalwareBazaar (sample metadata, resolves SHA1 -> SHA256) ->
ThreatFox -> Triage -> [VirusTotal sandbox contacts, opt-in] -> merge per C2 ->
confidence / corroboration / status -> hosting attributability -> hunt
eligibility. Lookups only: no sample is ever downloaded, submitted or run.

Confidence model (per C2, proposal for the analyst to sign):
  * config-extraction (parsed from the malware's own config)  -> high
  * linked-report (ThreatFox / vendor linked the C2 to sample) -> moderate;
    high when a source's own confidence >= 75 AND an independent source agrees
  * sandbox-contact only (VT relations, noise filtered)        -> low;
    moderate if an independent non-sandbox source agrees
Independence is by producer, not adapter: Triage seen directly and Triage seen
through MalwareBazaar's vendor_intel count once.

Status (from the most recent date any source gives):
  active <= 30 d, aging <= 90 d, historical > 90 d, undated = no date at all.
Only active/aging, moderate+ confidence, attributable C2s are hunt-eligible.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Optional

from ..config import get_key
from ..ioctypes import detect_ioc_type, normalize, MD5, SHA1, SHA256, IPV4, DOMAIN
from .http import Http, TTLCache
from .model import (Observation, SourceReport, to_dt, METHOD_CONFIG,
                    METHOD_REPORT, METHOD_SANDBOX, METHOD_RANK)
from . import sources as S

ACTIVE_DAYS = 30
AGING_DAYS = 90
MAX_C2 = 100
MAX_HOSTING_LOOKUPS = 15
DEFAULT_SOURCES = ("malwarebazaar", "threatfox", "triage")
_LEVELS = ["low", "moderate", "high"]

# A ThreatFox/vendor confidence at or above this counts as a strong report.
STRONG_REPORT = 75


def _family_key(name: str) -> str:
    return "".join(ch for ch in (name or "").lower() if ch.isalnum())


def _status(age_days: Optional[float]) -> str:
    if age_days is None:
        return "undated"
    if age_days <= ACTIVE_DAYS:
        return "active"
    if age_days <= AGING_DAYS:
        return "aging"
    return "historical"


def _confidence(obs: list[Observation]) -> tuple[str, str]:
    """(level, rationale) for one C2 from all its observations."""
    producers = {o.independence for o in obs}
    best = max(obs, key=lambda o: METHOD_RANK.get(o.method, 0)).method
    non_sandbox = {o.independence for o in obs if o.method != METHOD_SANDBOX}
    if best == METHOD_CONFIG:
        return "high", "extracted from the malware's own configuration"
    if best == METHOD_REPORT:
        strong = any((o.raw_confidence or 0) >= STRONG_REPORT for o in obs)
        if strong and len(producers) >= 2:
            return "high", (f"linked report (source confidence >= {STRONG_REPORT}) "
                            f"corroborated by {len(producers)} independent sources")
        return "moderate", "linked to the sample by a report, not config-extracted"
    if non_sandbox:
        return "moderate", "sandbox contact corroborated by a non-sandbox source"
    return "low", "sandbox network contact only (may be benign traffic)"


def _merge(observations: list[Observation], now: datetime) -> list[dict]:
    groups: dict[tuple, list[Observation]] = {}
    for o in observations:
        groups.setdefault((o.ioc_type, o.value), []).append(o)
    out = []
    for (itype, value), obs in groups.items():
        firsts = [d for d in (to_dt(o.first_seen) for o in obs) if d]
        lasts = [d for d in (to_dt(o.last_seen) or to_dt(o.first_seen) for o in obs) if d]
        last = max(lasts) if lasts else None
        age = round((now - last).total_seconds() / 86400.0, 1) if last else None
        level, why = _confidence(obs)
        fams, fam_by_src = [], {}
        for o in obs:
            if o.family:
                if o.family not in fams:
                    fams.append(o.family)
                label = (o.source if o.source == o.independence
                         else f"{o.source}/{o.independence}")
                fam_by_src.setdefault(label, o.family)
        ports = sorted({o.port for o in obs if o.port})
        protos = sorted({o.protocol for o in obs if o.protocol})
        producers = sorted({o.independence for o in obs})
        rec = {
            "indicator": value,
            "type": itype,
            "host": obs[0].host,
            "ports": ports,
            "protocols": protos,
            "families": fams,
            "methods": sorted({o.method for o in obs},
                              key=lambda m: -METHOD_RANK.get(m, 0)),
            "confidence": level,
            "confidence_rationale": why,
            "independent_sources": len(producers),
            "producers": producers,
            "first_seen": min(firsts).strftime("%Y-%m-%dT%H:%M:%SZ") if firsts else None,
            "last_seen": last.strftime("%Y-%m-%dT%H:%M:%SZ") if last else None,
            "date_basis": ("c2" if any(o.date_basis == "c2" and o.last_seen for o in obs)
                           else ("sample" if last else None)),
            "age_days": age,
            "status": _status(age),
            "sources": [o.to_dict() for o in obs],
            "family_conflict": None,
        }
        keys = {_family_key(f) for f in fam_by_src.values()}
        if len(keys) > 1:
            rec["family_conflict"] = fam_by_src
        out.append(rec)
    order = {"high": 0, "moderate": 1, "low": 2}
    stat = {"active": 0, "aging": 1, "undated": 2, "historical": 3}
    out.sort(key=lambda r: (order[r["confidence"]], stat[r["status"]],
                            -r["independent_sources"], r["indicator"]))
    return out


def default_hosting_fn(indicator: str, ioc_type: str) -> Optional[dict]:
    """RDAP (keyless) -> {cdn, hosting_category, hosting_provider, org}."""
    if ioc_type != IPV4:
        return None
    from ..sources import rdap
    from ..cdn import cdn_provider
    from ..hosting import hosting_provider
    res = rdap.query(indicator, IPV4)
    if res.error:
        return None
    hp = hosting_provider([res])
    return {"cdn": cdn_provider([res]),
            "hosting_category": hp[0] if hp else None,
            "hosting_provider": hp[1] if hp else None,
            "org": (res.raw or {}).get("name")}


def _hunt_decision(rec: dict) -> tuple[bool, str]:
    if rec.get("cdn"):
        return False, f"shared CDN edge ({rec['cdn']}): not attributable"
    if rec["confidence"] == "low":
        return False, "low confidence (sandbox contact only)"
    if rec["status"] == "historical":
        return False, "historical (> %d days): report only" % AGING_DAYS
    if rec["status"] == "undated":
        return False, "no first/last-seen date from any source"
    if rec["type"] not in (IPV4, DOMAIN, "url"):
        return False, f"{rec['type']} is not huntable"
    note = "eligible"
    if rec.get("hosting_category") == "shared-hosting":
        note = "eligible; shared hosting - co-tenants are leads, not attribution"
    elif rec.get("hosting_category") == "bulletproof":
        note = "eligible; bulletproof hosting - co-tenancy is a real signal"
    return True, note


def _sample_conflicts(reports: list[SourceReport]) -> list[dict]:
    """Family names that disagree across sources, side by side (never merged)."""
    by_src = {r.source: r.families for r in reports if r.families}
    keys = {_family_key(f) for fams in by_src.values() for f in fams[:1]}
    if len(keys) > 1:
        return [{"field": "family", "values": {s: f[0] for s, f in by_src.items()},
                 "note": "Sources name the family differently; check aliases "
                         "(Malpedia) before choosing one."}]
    return []


def hash_to_c2(file_hash: str, sources: Optional[list[str]] = None,
               include_sandbox_contacts: bool = False, *,
               http: Optional[Http] = None,
               key_fn: Callable[[str], Optional[str]] = get_key,
               hosting_fn: Optional[Callable[[str, str], Optional[dict]]] = default_hosting_fn,
               now: Optional[datetime] = None) -> dict:
    """Return the C2 infrastructure tied to a sample hash (see module doc)."""
    now = now or datetime.now(timezone.utc)
    h = normalize(file_hash or "")
    htype = detect_ioc_type(h)
    base = {"hash": h, "hash_type": htype,
            "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if htype not in (MD5, SHA1, SHA256):
        return {**base, "error": "not an MD5, SHA1 or SHA256 hash", "c2": []}
    http = http or Http(cache=TTLCache())

    wanted = list(sources) if sources else list(DEFAULT_SOURCES)
    if include_sandbox_contacts and "virustotal" not in wanted:
        wanted.append("virustotal")
    unknown = [s for s in wanted if s not in S.ADAPTERS]
    wanted = [s for s in S.ADAPTERS if s in wanted]   # canonical order, MB first

    reports: list[SourceReport] = []
    sample: dict = {}
    for name in wanted:
        q, qtype = h, htype
        # ThreatFox only accepts MD5/SHA256: use MalwareBazaar's SHA256 for SHA1.
        if name == "threatfox" and htype == SHA1 and sample.get("sha256_hash"):
            q, qtype = sample["sha256_hash"].lower(), SHA256
        try:
            rep = S.ADAPTERS[name](q, qtype, http, key_fn(S.KEY_FOR[name]))
        except Exception as e:  # noqa: BLE001 - one source never breaks the run
            rep = SourceReport(name, status="error", note=f"{type(e).__name__}: {e}")
        if name == "malwarebazaar" and rep.sample:
            sample = rep.sample
        reports.append(rep)

    observations = [o for r in reports for o in r.observations]
    c2 = _merge(observations, now)
    truncated = max(0, len(c2) - MAX_C2)
    c2 = c2[:MAX_C2]

    lookups = 0
    for rec in c2:
        rec.update({"cdn": None, "hosting_category": None, "hosting_provider": None,
                    "org": None})
        if hosting_fn and rec["type"] == IPV4 and lookups < MAX_HOSTING_LOOKUPS:
            lookups += 1
            try:
                info = hosting_fn(rec["indicator"], rec["type"]) or {}
            except Exception:  # noqa: BLE001
                info = {}
            for k in ("cdn", "hosting_category", "hosting_provider", "org"):
                rec[k] = info.get(k)
        rec["attributable"] = not rec["cdn"]
        rec["hunt_eligible"], rec["hunt_reason"] = _hunt_decision(rec)
        rec["seed"] = rec["host"] if rec["hunt_eligible"] else None

    families: list[dict] = []
    for r in reports:
        for f in r.families:
            families.append({"family": f, "source": r.source})

    conflicts = _sample_conflicts(reports)
    for rec in c2:
        if rec["family_conflict"]:
            conflicts.append({"field": "family", "indicator": rec["indicator"],
                              "values": rec["family_conflict"],
                              "note": "Sources attribute this C2 to different families."})

    sample_out = {
        "sha256": (sample.get("sha256_hash") or (h if htype == SHA256 else None)),
        "sha1": sample.get("sha1_hash") or (h if htype == SHA1 else None),
        "md5": sample.get("md5_hash") or (h if htype == MD5 else None),
        "file_type": sample.get("file_type"),
        "tags": sample.get("tags") or [],
        "first_seen": sample.get("first_seen"),
        "last_seen": sample.get("last_seen"),
        "families": families,
    }
    summary = {
        "c2_total": len(c2),
        "by_confidence": {lv: sum(1 for r in c2 if r["confidence"] == lv)
                          for lv in reversed(_LEVELS)},
        "by_status": {st: sum(1 for r in c2 if r["status"] == st)
                      for st in ("active", "aging", "historical", "undated")},
        "hunt_eligible": sum(1 for r in c2 if r["hunt_eligible"]),
        "sources_ok": [r.source for r in reports if r.status == "ok"],
        "live_calls": http.calls,
    }
    notes = [
        "Lookups only: no sample was downloaded, submitted or executed.",
        "Indicators need validation before blocking; confidence levels are "
        "proposals for the analyst to sign.",
        "Dates with date_basis='sample' are when the sample was seen or "
        "analysed, not proof the C2 was live then.",
    ]
    if not c2:
        notes.append("No C2 found. A fresh, private or non-commodity sample is "
                     "often absent from these sources: absence is not evidence "
                     "the sample is benign.")
    if unknown:
        notes.append(f"Unknown source(s) ignored: {', '.join(unknown)}.")
    if truncated:
        notes.append(f"{truncated} lower-ranked C2 entr(ies) truncated (cap {MAX_C2}).")
    result = {
        **base,
        "sample": sample_out,
        "summary": summary,
        "c2": c2,
        "conflicts": conflicts,
        "sources": {r.source: r.to_dict() for r in reports},
        "skipped_sources": [f"{r.source}: {r.note}" for r in reports
                            if r.status in ("skipped", "error")],
        "notes": notes,
    }
    result["markdown"] = c2_markdown(result)
    return result


def c2_markdown(res: dict) -> str:
    """Analyst-facing table; every row keeps its source, dates and confidence."""
    lines = [f"### Hash to C2: `{res.get('hash')}` (as of {res.get('as_of')})", ""]
    fams = sorted({f["family"] for f in (res.get("sample") or {}).get("families", [])})
    if fams:
        lines.append(f"Family labels reported: {', '.join(fams)}")
    c2 = res.get("c2") or []
    if not c2:
        lines.append("No C2 infrastructure found in the queried sources.")
    else:
        lines += ["", "| C2 | Ports | Confidence | Status | Last seen | Sources | Hunt |",
                  "|---|---|---|---|---|---|---|"]
        for r in c2:
            srcs = ", ".join(sorted({f"{s['source']}"
                                     + (f"/{s['independence']}" if s["independence"] != s["source"] else "")
                                     for s in r["sources"]}))
            ports = ",".join(str(p) for p in r["ports"]) or "-"
            hunt = "yes" if r["hunt_eligible"] else f"no ({r['hunt_reason']})"
            lines.append(f"| `{r['indicator']}` | {ports} | {r['confidence']} | "
                         f"{r['status']} | {r['last_seen'] or '-'} ({r['date_basis'] or 'n/a'}) | "
                         f"{srcs} | {hunt} |")
    for c in res.get("conflicts") or []:
        vals = "; ".join(f"{k}: {v}" for k, v in c["values"].items())
        where = f" for `{c['indicator']}`" if c.get("indicator") else ""
        lines.append(f"- Conflict ({c['field']}){where}: {vals}")
    for s in res.get("skipped_sources") or []:
        lines.append(f"- Source not used: {s}")
    for n in res.get("notes") or []:
        lines.append(f"- {n}")
    return "\n".join(lines)
