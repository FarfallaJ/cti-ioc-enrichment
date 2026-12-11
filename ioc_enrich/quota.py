"""Per-source API quota ledger.

Metered sources (VirusTotal, GreyNoise, Shodan, AbuseIPDB, OTX, urlscan, abuse.ch)
each get a per-run lookup budget. A run (one triage, one hunt, one investigation)
shares one ``QuotaLedger``; every lookup asks it first. When a source's budget is
spent the lookup is skipped and the source is listed in ``skipped_sources`` with
a count — never failed silently, never retried.

Budgets come from ``STATION_BUDGET_<SOURCE>`` (e.g. ``STATION_BUDGET_GREYNOISE=10``)
in the environment / shared ``.env``. ``0`` disables a source for the run;
``unlimited`` (or ``-1``) removes the cap. Keyless sources (InternetDB, RDAP,
crt.sh) are not metered.

A budget counts lookups (one per indicator per source), which is what each
adapter sends; it is a per-run cap, not a view of the provider's remaining
daily/monthly allowance.

Sources split into two tiers for cluster enrichment (see Gray Fox): ``CHEAP``
sources run on every enriched node, ``SCARCE`` ones only on the top nodes or on
request. ``STATION_SCARCE_SOURCES`` (comma list) overrides the scarce set.
"""
from __future__ import annotations

import os
import threading
from typing import Iterable, Optional

from . import config as _config  # noqa: F401  (loads the shared .env)

# Per-run lookup budgets. Generous enough for a full Oxcart report (max 60
# indicators) on the high-allowance sources; tight on the scarce ones.
DEFAULT_BUDGETS: dict[str, Optional[int]] = {
    "virustotal": 60,
    "greynoise": 25,
    "shodan": 60,
    "abuseipdb": 100,
    "otx": 100,
    "urlscan": 60,
    "abusech": 100,
}

UNMETERED = {"internetdb", "rdap", "crtsh"}

DEFAULT_SCARCE = ("virustotal", "greynoise", "shodan", "urlscan")


def scarce_sources() -> set[str]:
    raw = os.environ.get("STATION_SCARCE_SOURCES")
    if raw is None or not raw.strip():
        return set(DEFAULT_SCARCE)
    return {s.strip().lower() for s in raw.split(",") if s.strip()}


def cheap_sources(sources: Iterable[str]) -> list[str]:
    scarce = scarce_sources()
    return [s for s in sources if s not in scarce]


def _parse_budget(raw: str | None, default: Optional[int]) -> Optional[int]:
    if raw is None or raw.strip() == "":
        return default
    v = raw.strip().lower()
    if v in ("unlimited", "none", "inf", "-1"):
        return None
    try:
        n = int(v)
    except ValueError:
        return default
    return None if n < 0 else n


def budgets_from_env(defaults: dict[str, Optional[int]] | None = None) -> dict[str, Optional[int]]:
    base = dict(DEFAULT_BUDGETS if defaults is None else defaults)
    return {src: _parse_budget(os.environ.get(f"STATION_BUDGET_{src.upper()}"), val)
            for src, val in base.items()}


class QuotaLedger:
    """Thread-safe per-run lookup counter. ``None`` budget = unlimited."""

    def __init__(self, budgets: dict[str, Optional[int]] | None = None) -> None:
        self._budgets: dict[str, Optional[int]] = dict(budgets or {})
        self._used: dict[str, int] = {}
        self._skipped: dict[str, int] = {}
        self._external: dict[str, tuple[int, Optional[int]]] = {}
        self._lock = threading.Lock()

    # -- spending ----------------------------------------------------------
    def allow(self, source: str) -> bool:
        """Spend one lookup if budget remains; otherwise record a skip."""
        if source in UNMETERED:
            return True
        with self._lock:
            cap = self._budgets.get(source)
            used = self._used.get(source, 0)
            if cap is not None and used >= cap:
                self._skipped[source] = self._skipped.get(source, 0) + 1
                return False
            self._used[source] = used + 1
            return True

    def filter(self, sources: Iterable[str]) -> list[str]:
        """Return the sources that may run now (spending one lookup each)."""
        return [s for s in sources if self.allow(s)]

    def note(self, meter: str, used: int, budget: Optional[int]) -> None:
        """Record a meter capped elsewhere (e.g. Gray Fox's Shodan query credits)."""
        with self._lock:
            prev, _ = self._external.get(meter, (0, budget))
            self._external[meter] = (prev + int(used or 0), budget)

    # -- reading -----------------------------------------------------------
    def used(self, source: str) -> int:
        return self._used.get(source, 0)

    def budget(self, source: str) -> Optional[int]:
        return self._budgets.get(source)

    def remaining(self, source: str) -> Optional[int]:
        cap = self._budgets.get(source)
        return None if cap is None else max(0, cap - self._used.get(source, 0))

    def exhausted(self, source: str) -> bool:
        r = self.remaining(source)
        return r is not None and r <= 0

    def skipped_sources(self) -> list[dict]:
        return [{"source": s, "skipped_lookups": n,
                 "reason": f"per-run budget spent ({self._budgets.get(s)} lookups)"}
                for s, n in sorted(self._skipped.items())]

    def line(self) -> str:
        """Compact summary, e.g. ``shodan-query 2/25 · greynoise 4/25 · virustotal 6/60``."""
        parts = []
        for meter, (used, cap) in self._external.items():
            parts.append(f"{meter} {used}/{'∞' if cap is None else cap}")
        for src in sorted(set(self._used) | set(self._skipped)):
            cap = self._budgets.get(src)
            parts.append(f"{src} {self._used.get(src, 0)}/{'∞' if cap is None else cap}")
        return " · ".join(parts) if parts else "no metered lookups"

    def to_dict(self) -> dict:
        meters = {m: {"used": u, "budget": c} for m, (u, c) in self._external.items()}
        for src in sorted(set(self._used) | set(self._skipped)):
            meters[src] = {"used": self._used.get(src, 0), "budget": self._budgets.get(src)}
        return {"line": self.line(), "meters": meters,
                "skipped_sources": self.skipped_sources()}


def new_ledger(**overrides: Optional[int]) -> QuotaLedger:
    """A ledger with budgets from the environment, plus explicit overrides."""
    b = budgets_from_env()
    b.update(overrides)
    return QuotaLedger(b)
