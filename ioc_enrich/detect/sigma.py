"""Generate Sigma detection rules (log-based) from IOCs."""
from __future__ import annotations
import hashlib
import uuid
from datetime import date
from ..ioctypes import IPV4, DOMAIN, URL, MD5, SHA1, SHA256, normalize, rule_safe

# Verdict-driven rule tuning: a clean indicator gets no detection, and
# unconfirmed ones ship softer than confirmed-malicious.
_LEVEL = {"malicious": "high", "suspicious": "medium", "unknown": "low"}
_WORD = {"malicious": "Malicious", "suspicious": "Suspicious", "unknown": "Suspected"}


def rule_name(ioc: str) -> str:
    """The stable `name:` of the base rule for an indicator (correlation ref)."""
    return "ioc_" + _uuid_for(normalize(ioc)).replace("-", "")[:12]


def correlation_rule(rule_names: list[str], timespan: str = "1h",
                     title: str = "Campaign co-occurrence",
                     author: str = "DG") -> str:
    """A Sigma *correlation* rule (temporal): fires when several campaign base
    rules match within the timespan. group-by is left to the deployer to map to
    their host/src field, so it is emitted as a tunable comment."""
    refs = "\n".join(f"        - {n}" for n in rule_names)
    return (
        f"title: {title}\n"
        "status: experimental\n"
        f"description: Fires when {len(rule_names)} campaign indicators are seen "
        f"within {timespan}; tune group-by to your environment's host/src field.\n"
        f"author: {author}\n"
        "correlation:\n"
        "    type: temporal\n"
        "    rules:\n"
        f"{refs}\n"
        f"    timespan: {timespan}\n"
    )


def _uuid_for(ioc: str) -> str:
    # Deterministic UUID so re-running yields stable rule IDs
    return str(uuid.UUID(hashlib.md5(ioc.encode()).hexdigest()))


def _attack_tags(tags: list[str]) -> list[str]:
    out = []
    for t in tags:
        tu = t.upper()
        if tu.startswith("T") and tu[1:2].isdigit():
            out.append("attack." + t.lower().replace(".", "."))
    return out


def rule_for(ioc: str, ioc_type: str, author: str = "DG",
             context: str = "", links: list[str] | None = None,
             tags: list[str] | None = None, verdict: str = "malicious") -> str | None:
    verdict = (verdict or "malicious").lower()
    if verdict == "benign":
        return None  # no detection rule for an indicator we assessed as clean
    word = _WORD.get(verdict, "Malicious")
    level = _LEVEL.get(verdict, "high")
    ind = rule_safe(normalize(ioc))
    context = rule_safe(context)
    links = links or []
    tags = tags or []
    desc = context or f"Detects activity involving {word.lower()} indicator {ind}"
    rid = _uuid_for(ind)
    refs = "\n".join(f"    - {l}" for l in links if l.startswith("http"))
    refs_block = f"references:\n{refs}\n" if refs else ""
    attack = _attack_tags(tags)
    tag_block = ("tags:\n" + "\n".join(f"    - {a}" for a in attack) + "\n") if attack else ""

    if ioc_type == IPV4:
        logsource = "category: firewall"
        detection = (f"    selection:\n        dst_ip:\n            - '{ind}'\n"
                     "    condition: selection")
        title = f"Connection to {word} IP {ind}"
    elif ioc_type == DOMAIN:
        logsource = "category: dns"
        detection = (f"    selection:\n        query:\n            - '{ind}'\n"
                     "    condition: selection")
        title = f"DNS Query to {word} Domain {ind}"
    elif ioc_type == URL:
        logsource = "category: proxy"
        detection = (f"    selection:\n        c-uri|contains:\n            - '{ind}'\n"
                     "    condition: selection")
        title = f"Proxy Request to {word} URL {ind}"
    elif ioc_type in (MD5, SHA1, SHA256):
        logsource = "category: process_creation\n    product: windows"
        field = {MD5: "md5", SHA1: "sha1", SHA256: "sha256"}[ioc_type]
        detection = (f"    selection:\n        Hashes|contains:\n            - '{field.upper()}={ind}'\n"
                     "    condition: selection")
        title = f"Execution of File with {word} {ioc_type.upper()} Hash"
    else:
        return None

    rname = "ioc_" + rid.replace("-", "")[:12]
    return (
        f"title: {title}\n"
        f"id: {rid}\n"
        f"name: {rname}\n"
        "status: experimental\n"
        f"description: {desc}\n"
        f"author: {author}\n"
        f"date: {date.today().strftime('%Y/%m/%d')}\n"
        f"{refs_block}"
        f"{tag_block}"
        f"logsource:\n    {logsource}\n"
        f"detection:\n{detection}\n"
        f"level: {level}"
    )
