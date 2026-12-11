"""Data model and normalisation for hash-to-C2 observations."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

from ..ioctypes import defang, detect_ioc_type, IPV4, DOMAIN, URL

# How the C2 was obtained, strongest first.
METHOD_CONFIG = "config-extraction"      # parsed out of the malware's own config
METHOD_REPORT = "linked-report"          # a feed/vendor linked this C2 to the sample
METHOD_SANDBOX = "sandbox-contact"       # the sandbox saw the sample connect to it

METHOD_RANK = {METHOD_CONFIG: 3, METHOD_REPORT: 2, METHOD_SANDBOX: 1}


@dataclass
class Observation:
    """One source's claim that `value` is C2 for the sample."""
    value: str                    # merge key: URL for url, else bare host
    ioc_type: str                 # ipv4 | domain | url
    host: str
    port: Optional[int]
    protocol: Optional[str]
    source: str                   # adapter that returned it (threatfox, malwarebazaar, ...)
    independence: str             # who actually produced it (triage, cape, threatfox ...)
    method: str
    family: Optional[str] = None
    first_seen: Optional[str] = None   # ISO-8601 UTC
    last_seen: Optional[str] = None
    date_basis: str = "c2"        # "c2" (C2 seen) or "sample" (sample analysed/seen)
    link: str = ""
    reporter: Optional[str] = None
    raw_confidence: Optional[int] = None   # source's own 0-100, if it gives one
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SourceReport:
    """Per-source outcome so a skipped or failed source is always visible."""
    source: str
    status: str = "ok"            # ok | no_result | skipped | error
    note: str = ""
    link: str = ""
    families: list[str] = field(default_factory=list)
    sample: dict = field(default_factory=dict)
    observations: list[Observation] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("observations", None)
        d["c2_count"] = len(self.observations)
        return d


def parse_date(val) -> Optional[str]:
    """Accept abuse.ch 'YYYY-MM-DD HH:MM:SS UTC', ISO-8601 or epoch -> ISO UTC."""
    if val in (None, "", 0):
        return None
    try:
        if isinstance(val, (int, float)) or (isinstance(val, str) and val.isdigit()):
            dt = datetime.fromtimestamp(int(val), tz=timezone.utc)
        else:
            s = str(val).strip().replace(" UTC", "").replace("Z", "+00:00")
            if "T" not in s and " " in s:
                s = s.replace(" ", "T", 1)
            dt = datetime.fromisoformat(s)
            if not dt.tzinfo:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001 - a malformed date never breaks a lookup
        return None


def to_dt(iso: Optional[str]) -> Optional[datetime]:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None


_HOSTPORT = re.compile(r"^\[?(?P<host>[^\[\]/]+?)\]?(?::(?P<port>\d{1,5}))?$")
_MAX_LEN = 2048


def normalize_c2(raw: str) -> Optional[dict]:
    """'198.51.100.7:443', 'hxxp://evil[.]example/gate', 'c2.example:8080' ->
    {value, ioc_type, host, port, protocol}. None for junk, private or reserved
    addresses (a sample talking to 10.0.0.1 is not attributable infrastructure)."""
    if not isinstance(raw, str):
        return None
    s = defang(raw.strip())
    if not s or len(s) > _MAX_LEN or any(c.isspace() for c in s):
        return None
    protocol = None
    if "://" in s:
        try:
            parts = urlsplit(s)
            host = (parts.hostname or "").lower()
            port = parts.port
        except ValueError:
            return None
        protocol = parts.scheme.lower() or None
        if not host:
            return None
        if protocol in ("http", "https"):
            path_bits = (parts.path or "") not in ("", "/") or parts.query
            if path_bits:
                url = s if detect_ioc_type(s) == URL else None
                if url and _public_host(host):
                    return {"value": url, "ioc_type": URL, "host": host,
                            "port": port, "protocol": protocol}
        # scheme-only or non-http scheme (tcp://, tls://): keep the host
    else:
        m = _HOSTPORT.match(s)
        if not m:
            return None
        host = m.group("host").lower().rstrip(".")
        port = int(m.group("port")) if m.group("port") else None
    if port is not None and not (0 < port < 65536):
        return None
    kind = detect_ioc_type(host)
    if kind not in (IPV4, DOMAIN) or not _public_host(host):
        return None
    return {"value": host, "ioc_type": kind, "host": host, "port": port,
            "protocol": protocol}


# RFC 5737 documentation ranges. Never real C2, so they are dropped - except in
# tests, which flip this so fixtures can use documentation-reserved values.
ALLOW_DOCUMENTATION_RANGES = False
_DOC_NETS = tuple(ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def _public_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # domains: refuse obviously-internal names
        return not host.endswith((".local", ".lan", ".internal", ".localhost",
                                  ".arpa")) and "." in host
    if ALLOW_DOCUMENTATION_RANGES and any(ip in n for n in _DOC_NETS):
        return True
    return ip.is_global and not ip.is_multicast
