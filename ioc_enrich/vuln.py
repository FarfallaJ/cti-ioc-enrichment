"""SSVC-style vulnerability prioritisation for exposed-service CVEs.

Layers the four signals the way current practice recommends, exploitation
first:  KEV (is it being exploited now?)  ->  SSVC exploitation state  ->
FIRST EPSS percentile (how likely soon?)  ->  CVSS base score (impact only),
resolving each CVE to an action tier P1-P4.

All network fetchers are injectable so the engine is fully testable offline;
the live defaults hit only free sources (CISA KEV catalog, FIRST EPSS API, NVD).
Every fetcher fails soft (returns no-data) so an outage never breaks analysis.

Optional VulnCheck Community enrichment (free token, VULNCHECK_API_TOKEN):
  * VulnCheck KEV — a superset of CISA KEV (~80% more CVEs reported exploited in
    the wild) with exploitation evidence. A VulnCheck-KEV listing counts as
    active exploitation, exactly like CISA KEV.
  * NVD++ (nist-nvd2) — VulnCheck's mirror of NIST NVD 2.0, used first for CVSS
    because the NIST API is slow and aggressively rate-limited; NIST stays the
    fallback.
Without a token nothing changes. Output that uses VulnCheck KEV carries the
attribution VulnCheck asks for.
"""
from __future__ import annotations
import os
import re
import time

try:
    import requests
except Exception:  # pragma: no cover - requests is a runtime dep
    requests = None

_KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json")
_EPSS_URL = "https://api.first.org/data/v1/epss"
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_VC_INDEX_URL = "https://api.vulncheck.com/v3/index"
_TIMEOUT = 20
# Accept only well-formed CVE ids before any outbound query.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
# Cap CVEs per call so a huge list can't hammer the rate-limited NVD API.
MAX_CVES = 200
# Cache the KEV catalog per process (it is a multi-MB download).
_KEV_TTL = 3600
_kev_cache: dict = {"set": None, "ts": 0.0}
# Cache VulnCheck per-CVE lookups per process: (index, cve) -> (ts, doc | None).
# A "not listed" answer is cached too; failures are not.
_VC_TTL = 3600
_vc_cache: dict = {}
VULNCHECK_ATTRIBUTION = ("Exploitation data includes VulnCheck KEV (VulnCheck Known "
                         "Exploited Vulnerabilities) — https://vulncheck.com/kev")

# EPSS percentile at/above which exploitation is "likely soon" (top decile).
EPSS_PRIORITY_PCT = 0.90
# EPSS percentile used as a loose proxy for an SSVC 'poc' exploitation state
# when CISA Vulnrichment SSVC is not supplied.
_EPSS_POC_PCT = 0.50

PRIORITY_LABEL = {
    "P1": "Fix now", "P2": "Fix this week", "P3": "Schedule", "P4": "Monitor",
}


# ---------------------------------------------------------------- live fetchers
def _load_kev() -> set[str]:
    if not requests:
        return set()
    now = time.time()
    if _kev_cache["set"] is not None and (now - _kev_cache["ts"]) < _KEV_TTL:
        return _kev_cache["set"]
    try:
        r = requests.get(_KEV_URL, timeout=_TIMEOUT)
        r.raise_for_status()
        data = r.json() or {}
        kev = {v.get("cveID", "").upper() for v in data.get("vulnerabilities", [])}
        _kev_cache["set"] = kev
        _kev_cache["ts"] = now
        return kev
    except Exception:
        return _kev_cache["set"] or set()


def _epss(cve: str):
    if not requests:
        return (None, None)
    try:
        r = requests.get(_EPSS_URL, params={"cve": cve}, timeout=_TIMEOUT)
        r.raise_for_status()
        rows = (r.json() or {}).get("data") or []
        if not rows:
            return (None, None)
        row = rows[0]
        return (float(row.get("epss")), float(row.get("percentile")))
    except Exception:
        return (None, None)


def _cvss_from_metrics(metrics: dict):
    """(base score, severity) from an NVD 2.0 `metrics` block, preferring
    CVSS 4.0, then 3.1, then 3.0, then 2.0."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        m = (metrics or {}).get(key)
        if m:
            data = m[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or m[0].get("baseSeverity")
            return (float(score) if score is not None else None, sev)
    return (None, None)


def _vulncheck_token():
    """VULNCHECK_API_TOKEN from the OS keyring or env / .env (config's loader)."""
    try:
        from .config import get_key
        return get_key("vulncheck")
    except Exception:  # noqa: BLE001
        return None


def _vc_get(index: str, cve: str, token):
    """First document a VulnCheck index holds for a CVE, or None. Fails soft."""
    if not (requests and token):
        return None
    key = (index, cve)
    now = time.time()
    hit = _vc_cache.get(key)
    if hit and (now - hit[0]) < _VC_TTL:
        return hit[1]
    try:
        r = requests.get(f"{_VC_INDEX_URL}/{index}", params={"cve": cve},
                         headers={"Authorization": f"Bearer {token}",
                                  "Accept": "application/json"},
                         timeout=_TIMEOUT)
        r.raise_for_status()
        rows = (r.json() or {}).get("data") or []
        doc = rows[0] if rows and isinstance(rows[0], dict) else None
    except Exception:  # noqa: BLE001
        return None
    _vc_cache[key] = (now, doc)
    return doc


def vulncheck_kev_summary(doc) -> dict | None:
    """Condense a VulnCheck KEV record into the evidence an analyst needs."""
    if not doc:
        return None
    return {
        "listed": True,
        "in_cisa_kev": bool(doc.get("cisa_date_added")),
        "date_added": doc.get("date_added"),
        "ransomware": (doc.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        "exploit_count": len(doc.get("vulncheck_xdb") or []),
        "exploitation_reports": len(doc.get("vulncheck_reported_exploitation") or []),
        "canary_exploitation": bool(doc.get("reported_exploited_by_vulncheck_canaries")),
    }


def make_vulncheck_kev(token):
    """Live VulnCheck KEV lookup bound to a token: cve -> summary dict | None."""
    return lambda cve: vulncheck_kev_summary(_vc_get("vulncheck-kev", cve, token))


def _nvd(cve: str, vc_token=None):
    # NVD++ first when a VulnCheck token is set; NIST NVD is the fallback.
    if vc_token:
        doc = _vc_get("nist-nvd2", cve, vc_token)
        if doc:
            res = _cvss_from_metrics(doc.get("metrics") or {})
            if res[0] is not None:
                return res
    if not requests:
        return (None, None)
    try:
        headers = {}
        key = os.environ.get("NVD_API_KEY")
        if key:
            headers["apiKey"] = key
        r = requests.get(_NVD_URL, params={"cveId": cve}, headers=headers,
                         timeout=_TIMEOUT)
        r.raise_for_status()
        vulns = (r.json() or {}).get("vulnerabilities") or []
        if not vulns:
            return (None, None)
        return _cvss_from_metrics(vulns[0].get("cve", {}).get("metrics", {}))
    except Exception:
        return (None, None)


# ------------------------------------------------------------------- decision
def _derive_ssvc(kev: bool, epss_pct) -> str:
    """Proxy SSVC exploitation state when CISA Vulnrichment is not supplied."""
    if kev:
        return "active"
    if epss_pct is not None and epss_pct >= _EPSS_POC_PCT:
        return "poc"
    return "none"


def classify(kev: bool, ssvc_exploit: str, cvss, epss_pct) -> tuple[str, str]:
    """Return (priority, rationale) — exploitation-first, severity as impact."""
    active = kev or ssvc_exploit == "active"
    c = cvss or 0.0
    p = epss_pct or 0.0
    if active and c >= 9.0:
        return "P1", "Actively exploited (KEV/SSVC) and critical severity — fix now."
    if active:
        return "P2", "Actively exploited (KEV/SSVC) — fix this week regardless of CVSS."
    if c >= 7.0 or p >= EPSS_PRIORITY_PCT or ssvc_exploit == "poc":
        bits = []
        if c >= 7.0:
            bits.append(f"high severity (CVSS {c})")
        if p >= EPSS_PRIORITY_PCT:
            bits.append(f"top-decile exploit likelihood (EPSS {p:.2f} pctl)")
        if ssvc_exploit == "poc":
            bits.append("public PoC (SSVC)")
        return "P3", "Schedule remediation — " + "; ".join(bits) + "."
    return "P4", "Monitor — no exploitation signal and sub-high severity."


def assess_cve(cve, *, kev_set, epss_fn, nvd_fn, ssvc_fn=None,
               vc_kev_fn=None) -> dict:
    cve = (cve or "").upper()
    vc = vc_kev_fn(cve) if vc_kev_fn else None
    cisa = cve in kev_set or bool(vc and vc.get("in_cisa_kev"))
    kev_sources = (["CISA"] if cisa else []) + (["VulnCheck"] if vc else [])
    kev = bool(kev_sources)
    epss, epss_pct = epss_fn(cve)
    cvss, severity = nvd_fn(cve)
    ssvc = ssvc_fn(cve) if ssvc_fn else _derive_ssvc(kev, epss_pct)
    priority, rationale = classify(kev, ssvc, cvss, epss_pct)
    if vc and not cisa:
        rationale += " Exploitation evidence from VulnCheck KEV (not yet in CISA KEV)."
    if vc and vc.get("ransomware"):
        rationale += " Known ransomware campaign use."
    return {
        "cve": cve, "priority": priority, "priority_label": PRIORITY_LABEL[priority],
        "kev": kev, "kev_sources": kev_sources, "ssvc_exploitation": ssvc,
        "epss": epss, "epss_percentile": epss_pct,
        "cvss": cvss, "severity": severity, "rationale": rationale,
        "vulncheck": vc,
    }


def prioritize(cves, *, kev_loader=None, epss_fn=None, nvd_fn=None,
               ssvc_fn=None, vc_kev_fn=None) -> dict:
    cves = sorted({(c or "").upper() for c in (cves or []) if c and _CVE_RE.match((c or "").strip())})
    cves = cves[:MAX_CVES]
    if not cves:
        return {"results": [], "summary": {}, "markdown": ""}
    kev_set = (kev_loader or _load_kev)()
    epss_fn = epss_fn or _epss
    # VulnCheck is only used live when a token is configured (and not injected).
    token = _vulncheck_token() if (vc_kev_fn is None or nvd_fn is None) else None
    if vc_kev_fn is None and token:
        vc_kev_fn = make_vulncheck_kev(token)
    nvd_fn = nvd_fn or (lambda c: _nvd(c, vc_token=token))
    results = [assess_cve(c, kev_set=kev_set, epss_fn=epss_fn, nvd_fn=nvd_fn,
                          ssvc_fn=ssvc_fn, vc_kev_fn=vc_kev_fn) for c in cves]
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    results.sort(key=lambda r: (order[r["priority"]], -(r["cvss"] or 0)))
    summary = {p: sum(1 for r in results if r["priority"] == p)
               for p in ("P1", "P2", "P3", "P4")}
    data_sources = ["CISA KEV"] + (["VulnCheck KEV"] if vc_kev_fn else [])
    return {"results": results, "summary": summary, "data_sources": data_sources,
            "markdown": vuln_markdown(results, summary)}


def vuln_markdown(results: list[dict], summary: dict | None = None) -> str:
    if not results:
        return ""
    L = ["## Vulnerability Prioritisation (SSVC-style)", ""]
    if summary:
        L.append("Action tiers: " + ", ".join(
            f"**{p}** {summary.get(p, 0)}" for p in ("P1", "P2", "P3", "P4")) + ".")
        L.append("")
    L.append("*KEV/SSVC exploitation first, EPSS likelihood next, CVSS as impact.*")
    L.append("")
    L.append("| CVE | Tier | KEV | SSVC | EPSS pctl | CVSS | Rationale |")
    L.append("|---|---|:--:|---|---|---|---|")
    for r in results:
        epss_p = f"{r['epss_percentile']:.2f}" if r["epss_percentile"] is not None else "—"
        cvss = r["cvss"] if r["cvss"] is not None else "—"
        kev = "+".join(r.get("kev_sources") or []) or ("✓" if r["kev"] else "—")
        L.append(f"| `{r['cve']}` | **{r['priority']}** ({r['priority_label']}) "
                 f"| {kev} | {r['ssvc_exploitation']} | {epss_p} | {cvss} "
                 f"| {r['rationale']} |")
    L.append("")
    if any(r.get("vulncheck") for r in results):
        L.append(f"*{VULNCHECK_ATTRIBUTION}*")
        L.append("")
    return "\n".join(L)
