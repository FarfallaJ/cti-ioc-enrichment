"""Indicator decay / lifecycle tests (no network)."""
from types import SimpleNamespace as NS
from datetime import datetime, timezone, timedelta
from ioc_enrich.decay import (half_life, decay_factor, decayed_score,
                              age_from_sources, decay_block)


def test_half_life_by_type():
    assert half_life("url") < half_life("ipv4") < half_life("domain") < half_life("sha256")
    assert half_life("weird") == 45  # default


def test_decay_factor_halves_at_half_life():
    assert abs(decay_factor("ipv4", 30) - 0.5) < 1e-9
    assert abs(decay_factor("ipv4", 60) - 0.25) < 1e-9
    assert decay_factor("ipv4", 0) == 1.0


def test_decayed_score_floor_and_expiry():
    assert decayed_score(80, "ipv4", 0) == 80            # fresh -> unchanged
    assert decayed_score(80, "ipv4", 30) == 40           # one half-life
    assert decayed_score(80, "ipv4", 10000) == 0         # expired
    assert decayed_score(80, "ipv4", 365) >= 10          # floored while retained


def _src_with_date(dt):
    return NS(raw={"last_analysis_date": int(dt.timestamp())})


def test_age_from_sources_uses_most_recent():
    now = datetime.now(timezone.utc)
    old = _src_with_date(now - timedelta(days=100))
    recent = _src_with_date(now - timedelta(days=5))
    age = age_from_sources([old, recent])
    assert 4 < age < 7   # ~5 days, from the most recent activity


def test_age_none_when_no_dates():
    assert age_from_sources([NS(raw={"stats": {"malicious": 3}})]) is None


def test_decay_block_shape_and_none():
    now = datetime.now(timezone.utc)
    s = _src_with_date(now - timedelta(days=30))
    db = decay_block("ipv4", 80, [s])
    assert db["decayed_risk"] == 40 and db["half_life_days"] == 30
    assert decay_block("ipv4", 80, [NS(raw={})]) is None


def test_iso_string_dates_parse():
    iso = (datetime.now(timezone.utc) - timedelta(days=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    age = age_from_sources([NS(raw={"last_seen": iso})])
    assert 14 < age < 16
