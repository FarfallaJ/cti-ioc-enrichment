"""Indicator decay / lifecycle scoring (OpenCTI-style).

Open-source IOC verdicts age at very different rates: a scanning IP or phishing
URL loses relevance in days, a file hash stays relevant for a long time. This
applies a per-type exponential half-life decay to a base risk score so stale
indicators are automatically de-prioritised, following the Pyramid of Pain
(volatile network IOCs decay fast, durable host IOCs decay slow).

Decay needs an observation age. When none can be derived from enrichment, the
base score is returned unchanged and no decay block is produced — persistent
first-seen tracking (the knowledge-graph phase) will make this exact.
"""
from __future__ import annotations
from datetime import datetime, timezone

# Half-life in days by indicator type (shorter = more volatile).
HALF_LIFE_DAYS = {
    "url": 15, "ipv4": 30, "domain": 60,
    "md5": 365, "sha1": 365, "sha256": 365,
}
_DEFAULT_HALF_LIFE = 45
# While inside the retention window a strong indicator never falls below this.
FLOOR = 10
# Older than this (days): treat as expired / revoke candidate -> score 0.
MAX_AGE_DAYS = 365 * 2

# raw-dict keys that indicate *most recent activity* (not registration age).
_ACTIVITY_KEYS = (
    "last_analysis_date", "last_submission_date", "first_submission_date",
    "last_seen", "last_scan", "last_scan_date", "modified", "updated",
)


def half_life(ioc_type: str) -> int:
    return HALF_LIFE_DAYS.get((ioc_type or "").lower(), _DEFAULT_HALF_LIFE)


def decay_factor(ioc_type: str, age_days: float) -> float:
    """Exponential decay multiplier in (0,1]; 0.5 at exactly one half-life."""
    if age_days is None or age_days <= 0:
        return 1.0
    return 0.5 ** (age_days / half_life(ioc_type))


def decayed_score(base_score: int, ioc_type: str, age_days: float | None) -> int:
    """Base risk decayed by age; floored while retained, 0 once expired."""
    if age_days is None or age_days <= 0:
        return base_score
    if age_days >= MAX_AGE_DAYS:
        return 0
    floor = min(FLOOR, base_score)
    return max(int(round(base_score * decay_factor(ioc_type, age_days))), floor)


def _parse_date(val) -> datetime | None:
    """Accept epoch seconds (int/float/str) or ISO-8601 strings -> aware UTC."""
    if val is None:
        return None
    try:
        if isinstance(val, (int, float)) or (isinstance(val, str) and val.isdigit()):
            return datetime.fromtimestamp(int(val), tz=timezone.utc)
        if isinstance(val, str):
            s = val.strip().replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001 — a malformed date must never break analysis
        return None
    return None


_MAX_WALK_DEPTH = 8


def _walk_dates(obj, _depth=0):
    """Yield datetimes for any recognised activity-date key, nested dicts included.
    Depth-capped so a pathologically nested response cannot exhaust the stack."""
    if _depth > _MAX_WALK_DEPTH:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from _walk_dates(v, _depth + 1)
            elif k.lower() in _ACTIVITY_KEYS:
                dt = _parse_date(v)
                if dt:
                    yield dt
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_dates(item, _depth + 1)


def age_from_sources(sources) -> float | None:
    """Days since the *most recent* observed activity across sources, or None."""
    latest = None
    for s in sources or []:
        raw = getattr(s, "raw", None) or {}
        for dt in _walk_dates(raw):
            if latest is None or dt > latest:
                latest = dt
    if latest is None:
        return None
    age = (datetime.now(timezone.utc) - latest).total_seconds() / 86400.0
    return max(age, 0.0)


def decay_block(ioc_type: str, base_score: int, sources) -> dict | None:
    """{age_days, half_life_days, decayed_risk, factor} or None if age unknown."""
    age = age_from_sources(sources)
    if age is None:
        return None
    return {
        "age_days": round(age, 1),
        "half_life_days": half_life(ioc_type),
        "decayed_risk": decayed_score(base_score, ioc_type, age),
        "factor": round(decay_factor(ioc_type, age), 3),
    }
