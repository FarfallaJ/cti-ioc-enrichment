"""Network plumbing for hash-to-C2: one injectable transport, per-host rate
limiting and a small on-disk TTL cache.

Design rules (same as the rest of Station):
  * every network call goes through an injectable ``transport`` so tests pass
    fakes and never touch the network;
  * nothing here raises on a network failure - callers get an ``HttpResult``
    with ``ok=False`` and an error string, and decide how to degrade;
  * API keys travel only in request headers and are never written to the cache,
    the cache key, a log line or a result.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional


@dataclass
class HttpResult:
    ok: bool
    status: int = 0
    data: Any = None
    error: str = ""
    cached: bool = False


# transport(method, url, headers, params, json_body, form) -> (status, parsed_json)
Transport = Callable[..., tuple]


def requests_transport(method: str, url: str, headers: dict | None = None,
                       params: dict | None = None, json_body: Any = None,
                       form: dict | None = None, timeout: float = 25.0) -> tuple:
    """Default transport (requests). Redirects stay on; TLS verification on."""
    import requests
    resp = requests.request(method, url, headers=headers or {}, params=params,
                            json=json_body, data=form, timeout=timeout)
    try:
        body = resp.json()
    except ValueError:
        body = None
    return resp.status_code, body


class RateLimiter:
    """Minimum interval between calls to the same host (thread-safe).

    Defaults are deliberately polite: abuse.ch asks for fair use, Triage's free
    tier is small, and VirusTotal's public API allows 4 requests a minute."""

    DEFAULT_INTERVALS = {
        "threatfox-api.abuse.ch": 1.0,
        "mb-api.abuse.ch": 1.0,
        "tria.ge": 2.0,
        "www.virustotal.com": 15.0,
        "rdap.org": 1.0,
    }

    def __init__(self, intervals: dict | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.intervals = dict(self.DEFAULT_INTERVALS)
        self.intervals.update(intervals or {})
        self._clock, self._sleep = clock, sleep
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> float:
        """Block until `host` may be called again; returns seconds slept."""
        gap = self.intervals.get(host, 0.0)
        with self._lock:
            now = self._clock()
            last = self._last.get(host)
            delay = 0.0 if last is None else max(0.0, last + gap - now)
            self._last[host] = now + delay
        if delay:
            self._sleep(delay)
        return delay


def _default_cache_path() -> Path:
    explicit = os.environ.get("STATION_C2_CACHE")
    if explicit:
        return Path(explicit)
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME") \
        or str(Path.home() / ".cache")
    return Path(base) / "cti-ioc-enrichment" / "c2_cache.sqlite"


def _default_ttl() -> int:
    try:
        return int(os.environ.get("STATION_C2_CACHE_TTL", 86400))
    except ValueError:
        return 86400


class TTLCache:
    """SQLite-backed response cache. ``ttl<=0`` or ``path=None`` disables it.

    Only successful JSON bodies are stored, keyed by a SHA-256 of
    (method, url, params, body) - never headers, so keys can't leak into it."""

    def __init__(self, path: Optional[Path | str] = "default", ttl: int | None = None,
                 clock: Callable[[], float] = time.time):
        self.ttl = _default_ttl() if ttl is None else ttl
        self._clock = clock
        self._db = None
        if path is None or self.ttl <= 0:
            return
        p = _default_cache_path() if path == "default" else Path(path)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(p), check_same_thread=False)
            self._db.execute("CREATE TABLE IF NOT EXISTS c2cache "
                             "(k TEXT PRIMARY KEY, ts REAL, body TEXT)")
            self._db.commit()
        except Exception:  # noqa: BLE001 - a broken cache must never break a lookup
            self._db = None
        self._lock = threading.Lock()

    @staticmethod
    def key(method: str, url: str, params: Any = None, body: Any = None) -> str:
        blob = json.dumps([method.upper(), url, params, body], sort_keys=True,
                          default=str)
        return hashlib.sha256(blob.encode()).hexdigest()

    def get(self, k: str):
        if not self._db:
            return None
        try:
            with self._lock:
                row = self._db.execute("SELECT ts, body FROM c2cache WHERE k=?",
                                       (k,)).fetchone()
            if row and self._clock() - row[0] < self.ttl:
                return json.loads(row[1])
        except Exception:  # noqa: BLE001
            return None
        return None

    def put(self, k: str, data: Any) -> None:
        if not self._db:
            return
        try:
            with self._lock:
                self._db.execute("INSERT OR REPLACE INTO c2cache VALUES (?,?,?)",
                                 (k, self._clock(), json.dumps(data)))
                self._db.commit()
        except Exception:  # noqa: BLE001
            pass


class Http:
    """Rate-limited, cached, fail-soft JSON client used by every C2 source."""

    def __init__(self, transport: Transport | None = None,
                 limiter: RateLimiter | None = None,
                 cache: TTLCache | None = None):
        self.transport = transport or requests_transport
        self.limiter = limiter or RateLimiter()
        self.cache = cache if cache is not None else TTLCache(path=None)
        self.calls = 0          # live calls made (cache hits excluded)

    def request(self, method: str, url: str, *, headers: dict | None = None,
                params: dict | None = None, json_body: Any = None,
                form: dict | None = None, use_cache: bool = True) -> HttpResult:
        k = TTLCache.key(method, url, params, json_body if json_body is not None else form)
        if use_cache:
            hit = self.cache.get(k)
            if hit is not None:
                return HttpResult(True, 200, hit, cached=True)
        host = url.split("/")[2] if "://" in url else url
        self.limiter.wait(host)
        self.calls += 1
        try:
            status, body = self.transport(method, url, headers=headers, params=params,
                                          json_body=json_body, form=form)
        except Exception as e:  # noqa: BLE001 - fail soft, never raise
            return HttpResult(False, 0, None, f"{type(e).__name__}: {e}")
        if status == 404:
            return HttpResult(True, 404, body)
        if status >= 400:
            return HttpResult(False, status, body, _status_error(status))
        if use_cache and body is not None:
            self.cache.put(k, body)
        return HttpResult(True, status, body)


def _status_error(status: int) -> str:
    if status in (401, 403):
        return f"HTTP {status}: key rejected or endpoint not permitted for this tier"
    if status == 429:
        return "HTTP 429: rate limited"
    return f"HTTP {status}"
