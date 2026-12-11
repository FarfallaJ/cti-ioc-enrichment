"""Orchestrate: detect type, fan out to supported sources, aggregate."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor, as_completed
from .ioctypes import detect_ioc_type, normalize, UNKNOWN, URL
from .urlclean import clean_url
from .config import available_sources
from .sources import REGISTRY, SUPPORTS
from .sources.base import SourceResult, Verdict
from .aggregate import assess, Assessment


def enrich(ioc: str, sources: list[str] | None = None, *, ledger=None,
           prior: list[SourceResult] | None = None) -> Assessment:
    """Enrich one indicator.

    ledger: an optional ``quota.QuotaLedger``; each metered source asks it first
    and is skipped (listed in ``skipped_sources``) once its per-run budget is spent.
    prior: SourceResults from an earlier pass (e.g. the cheap tier) to merge into
    this assessment, so a second, scarce-source pass doesn't repeat lookups.
    """
    ioc_type = detect_ioc_type(ioc)
    if ioc_type == UNKNOWN:
        raise ValueError(f"Could not determine IOC type for: {ioc!r}")

    # Strip ad/click tracking params from URLs before lookups (utm_*, gclid, ...),
    # which otherwise make OTX / VirusTotal / urlscan 404 or miss.
    query_ioc = ioc
    cleaned = ""
    if ioc_type == URL:
        c = clean_url(ioc)
        if normalize(c) != normalize(ioc):
            cleaned = c
            query_ioc = c

    chosen = sources or available_sources() or list(REGISTRY)
    use = [s for s in chosen if s in REGISTRY and ioc_type in SUPPORTS.get(s, set())]
    results: list[SourceResult] = list(prior or [])
    done = {r.source for r in results}
    use = [s for s in use if s not in done]
    skipped: list[str] = []
    if ledger is not None:
        allowed = []
        for s in use:
            (allowed if ledger.allow(s) else skipped).append(s)
        use = allowed
    if use:
        with ThreadPoolExecutor(max_workers=len(use)) as pool:
            futs = {pool.submit(REGISTRY[s], query_ioc, ioc_type): s for s in use}
            for fut in as_completed(futs):
                s = futs[fut]
                try:
                    results.append(fut.result())
                except Exception as e:  # noqa: BLE001
                    results.append(SourceResult(source=s, ioc=query_ioc, ioc_type=ioc_type,
                                                verdict=Verdict.ERROR, error=str(e)))
    order = list(REGISTRY)
    results.sort(key=lambda r: order.index(r.source) if r.source in order else 99)
    a = assess(normalize(ioc), ioc_type, results)
    if cleaned:
        a.cleaned_ioc = normalize(cleaned)
    a.skipped_sources = sorted(set(skipped) | set(getattr(a, "skipped_sources", [])))
    return a
