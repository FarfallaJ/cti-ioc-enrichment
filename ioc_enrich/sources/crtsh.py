"""Certificate transparency for subdomain discovery / pivoting.

crt.sh is the primary source (keyless) but is flaky (502s), so Certspotter's
issuances API (also keyless) is a transparent fallback.
"""
from __future__ import annotations
import requests
from ..config import KEYLESS  # noqa: F401  (marks this as always-on)
from ..ioctypes import DOMAIN, normalize
from .base import SourceResult, Verdict

SUPPORTS = {DOMAIN}
REQUIRES_KEY = False


def _crtsh(dom: str) -> tuple[int, set[str]]:
    resp = requests.get("https://crt.sh/", params={"q": f"%.{dom}", "output": "json"},
                        timeout=30)
    resp.raise_for_status()
    data = resp.json()
    names = set()
    for row in data:
        for n in (row.get("name_value", "") or "").splitlines():
            n = n.strip().lstrip("*.").lower()
            if n and n.endswith(dom):
                names.add(n)
    return len(data), names


def _certspotter(dom: str) -> tuple[int, set[str]]:
    resp = requests.get("https://api.certspotter.com/v1/issuances",
                        params={"domain": dom, "include_subdomains": "true",
                                "expand": "dns_names"}, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    names = set()
    for item in data:
        for n in (item.get("dns_names", []) or []):
            n = (n or "").strip().lstrip("*.").lower()
            if n and n.endswith(dom):
                names.add(n)
    return len(data), names


def query(ioc: str, ioc_type: str) -> SourceResult:
    r = SourceResult(source="crtsh", ioc=ioc, ioc_type=ioc_type)
    if ioc_type not in SUPPORTS:
        r.summary = "crt.sh supports domains only."
        return r
    dom = normalize(ioc)
    used = "crt.sh"
    try:
        count, names = _crtsh(dom)
    except Exception as e:  # noqa: BLE001  crt.sh is flaky — fall back to Certspotter
        try:
            count, names = _certspotter(dom)
            used = "Certspotter (crt.sh unavailable)"
        except Exception as e2:  # noqa: BLE001
            r.verdict = Verdict.ERROR
            r.error = f"crt.sh: {e}; certspotter: {e2}"
            return r
    r.verdict = Verdict.UNKNOWN  # context source, not a verdict
    r.link = f"https://crt.sh/?q=%25.{dom}"
    r.raw = {"certificate_count": count, "unique_names": len(names), "source": used}
    r.summary = (f"{count} certificate(s), {len(names)} unique subdomain(s) in "
                 f"certificate transparency logs (via {used}).")
    for n in sorted(names)[:15]:
        r.tags.append(n)
    return r
