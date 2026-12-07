"""SSVC-style vulnerability prioritisation for exposed-service CVEs.

Layers the four signals the way current practice recommends, exploitation
first:  CISA KEV (is it being exploited now?)  ->  SSVC exploitation state  ->
FIRST EPSS percentile (how likely soon?)  ->  CVSS base score (impact only),
resolving each CVE to an action tier P1-P4.

All network fetchers are injectable so the engine is fully testable offline;
the live defaults hit only free sources (CISA KEV catalog, FIRST EPSS API, NVD).
Every fetcher fails soft (returns no-data) so an outage never breaks analysis.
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
_TIMEOUT = 20
# Accept only well-formed CVE ids before any outbound query.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
# Cap CVEs per call so a huge list can't hammer the rate-limited NVD API.
MAX_CVES = 200
# Cache the KEV catalog per process (it is a multi-MB download).
_KEV_TTL = 3600
_kev_cache: dict = {"set": None, "ts": 0.0}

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


def _nvd(cve: str):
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
        metrics = vulns[0].get("cve", {}).get("metrics", {})
        # prefer CVSS 4.0, then 3.1, then 3.0, then 2.0
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m = metrics.get(key)
            if m:
                data = m[0].get("cvssData", {})
                score = data.get("baseScore")
                sev = data.get("baseSeverity") or m[0].get("baseSeverity")
                return (float(score) if score is not None else None, sev)
        return (None, None)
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


def assess_cve(cve, *, kev_set, epss_fn, nvd_fn, ssvc_fn=None) -> dict:
    cve = (cve or "").upper()
    kev = cve in kev_set
    epss, epss_pct = epss_fn(cve)
    cvss, severity = nvd_fn(cve)
    ssvc = ssvc_fn(cve) if ssvc_fn else _derive_ssvc(kev, epss_pct)
    priority, rationale = classify(kev, ssvc, cvss, epss_pct)
    return {
        "cve": cve, "priority": priority, "priority_label": PRIORITY_LABEL[priority],
        "kev": kev, "ssvc_exploitation": ssvc,
        "epss": epss, "epss_percentile": epss_pct,
        "cvss": cvss, "severity": severity, "rationale": rationale,
    }


def prioritize(cves, *, kev_loader=None, epss_fn=None, nvd_fn=None,
               ssvc_fn=None) -> dict:
    cves = sorted({(c or "").upper() for c in (cves or []) if c and _CVE_RE.match((c or "").strip())})
    cves = cves[:MAX_CVES]
    if not cves:
        return {"results": [], "summary": {}, "markdown": ""}
    kev_set = (kev_loader or _load_kev)()
    epss_fn = epss_fn or _epss
    nvd_fn = nvd_fn or _nvd
    results = [assess_cve(c, kev_set=kev_set, epss_fn=epss_fn, nvd_fn=nvd_fn,
                          ssvc_fn=ssvc_fn) for c in cves]
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    results.sort(key=lambda r: (order[r["priority"]], -(r["cvss"] or 0)))
    summary = {p: sum(1 for r in results if r["priority"] == p)
               for p in ("P1", "P2", "P3", "P4")}
    return {"results": results, "summary": summary,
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
        kev = "✓" if r["kev"] else "—"
        L.append(f"| `{r['cve']}` | **{r['priority']}** ({r['priority_label']}) "
                 f"| {kev} | {r['ssvc_exploitation']} | {epss_p} | {cvss} "
                 f"| {r['rationale']} |")
    L.append("")
    return "\n".join(L)
