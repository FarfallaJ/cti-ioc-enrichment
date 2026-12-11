"""Station — an MCP server that exposes the CTI IOC Enrichment toolkit to any
Model Context Protocol client (Claude Desktop, IDEs, custom agents, ...).

Station wraps the library's existing public functions as MCP tools:

    enrich_ioc          enrich one indicator -> weighted verdict + score
    enrich_batch        enrich many indicators at once
    generate_brief      produce a tactical threat brief (+ portable prompt pack)
    generate_detections draft Sigma / YARA / Suricata rules from indicators
    list_sources        show configured sources, supported types, LLM provider
    hash_to_c2          file hash -> C2 infrastructure from malware configs

Design note — why Station does not call its own LLM by default:
the client talking to Station *is* already a capable model. `generate_brief`
therefore returns a deterministic brief plus a `prompt_pack` the calling model
can synthesize itself, instead of nesting a second LLM call inside the tool.
Set use_llm=True only if you want Station to call a configured backend directly.

Run it:
    pip install "cti-ioc-enrichment[mcp]"
    ioc-enrich-mcp            # stdio transport (default)
"""
from __future__ import annotations

from typing import Optional

from . import __version__
from .engine import enrich
from .bulk import enrich_bulk
from .agent.orchestrate import produce_brief, to_prompt_pack
from .detect.generate import generate_rules
from .sources import SUPPORTS
from .config import source_status
from .agent.llm import active_provider

SERVER_NAME = "Station"


# --------------------------------------------------------------------------- #
# Pure logic — no MCP dependency, so these are directly unit-testable.
# --------------------------------------------------------------------------- #
def _enrich_ioc(ioc: str, sources: Optional[list[str]] = None) -> dict:
    try:
        return enrich(ioc, sources=sources).to_dict()
    except ValueError as e:
        return {"ioc": ioc, "verdict": "unknown", "error": str(e)}


def _enrich_batch(iocs: list[str], sources: Optional[list[str]] = None,
                  workers: int = 4) -> list[dict]:
    assessments = enrich_bulk(iocs, sources=sources, workers=workers)
    out: list[dict] = []
    for ioc, a in zip(iocs, assessments):
        if a is None:
            out.append({"ioc": ioc, "verdict": "unknown",
                        "error": "unrecognized indicator type"})
        else:
            out.append(a.to_dict())
    return out


def _generate_brief(iocs: list[str], title: Optional[str] = None,
                    sources: Optional[list[str]] = None,
                    use_llm: bool = False) -> dict:
    brief = produce_brief(iocs, title=title, sources=sources,
                          synthesize_llm=use_llm)
    return {
        "title": brief.title,
        "markdown": brief.markdown,
        "used_llm": brief.used_llm,
        "prompt_pack": to_prompt_pack(brief),
        "assessments": [a.to_dict() for a in brief.assessments],
    }


def _generate_detections(iocs: list[str], context: str = "",
                         author: str = "DG") -> dict:
    items = [{"ioc": i, "context": context} for i in iocs]
    rs = generate_rules(items, author=author)
    return {"sigma": rs.sigma, "sigma_correlation": rs.sigma_correlation, "yara": rs.yara, "suricata": rs.suricata}


def _export_indicators(iocs: list[str], fmt: str = "stix",
                       sources: Optional[list[str]] = None,
                       tlp: str = "amber") -> dict:
    from .export import to_stix_bundle, to_misp_event
    assessments = [a for a in enrich_bulk(iocs, sources=sources, workers=4)
                   if a is not None]
    if fmt.lower() == "misp":
        return to_misp_event(assessments, tlp=tlp)
    return to_stix_bundle(assessments, tlp=tlp)


def _triage(iocs: list[str], sources: Optional[list[str]] = None,
            use_llm: bool = False, tlp: str = "amber",
            include_misp: bool = False, prioritize_cves: bool = False,
            hash_c2: bool = True) -> dict:
    from .triage import triage
    return triage(iocs, sources=sources, use_llm=use_llm, tlp=tlp,
                  include_misp=include_misp, prioritize_cves=prioritize_cves,
                  hash_c2=hash_c2)


def _hash_to_c2(file_hash: str, sources: Optional[list[str]] = None,
                include_sandbox_contacts: bool = False,
                export: Optional[str] = None, tlp: str = "amber") -> dict:
    from .c2 import hash_to_c2, to_stix, to_misp
    res = hash_to_c2(file_hash, sources=sources,
                     include_sandbox_contacts=include_sandbox_contacts)
    fmt = (export or "").lower()
    if res.get("error"):
        return res
    if fmt in ("stix", "both"):
        res["stix"] = to_stix(res, tlp=tlp)
    if fmt in ("misp", "both"):
        res["misp"] = to_misp(res, tlp=tlp)
    return res


def _list_sources(check: bool = False) -> dict:
    out = {
        "version": __version__,
        "status": source_status(),
        "supports": {name: sorted(types) for name, types in SUPPORTS.items()},
        "active_llm_provider": active_provider(),
    }
    if check:
        from .check import check_sources
        out["health"] = check_sources()
    return out


def _prioritize_vulns(cves: list[str]) -> dict:
    from .vuln import prioritize
    return prioritize(cves)


# --------------------------------------------------------------------------- #
# MCP wiring — imported lazily so the module (and its tests) load even when the
# optional `mcp` package is not installed. Supports both the current SDK
# (mcp >= 2, where the server class is MCPServer) and the legacy 1.x API
# (FastMCP). Both expose the same .tool() decorator and .run() entry point.
# --------------------------------------------------------------------------- #
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server
except Exception:  # noqa: BLE001
    try:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as _Server
    except Exception:  # noqa: BLE001 — mcp is an optional extra
        _Server = None


def build_server():
    """Construct and return the configured MCP server."""
    if _Server is None:
        raise RuntimeError(
            "The 'mcp' package is required to run the Station server. "
            "Install it with:  pip install \"cti-ioc-enrichment[mcp]\""
        )

    mcp = _Server(SERVER_NAME)

    @mcp.tool()
    def enrich_ioc(ioc: str, sources: list[str] | None = None) -> dict:
        """Enrich a single indicator (IPv4, domain, URL, or file hash) across all
        configured sources. Returns a weighted verdict, a 0-100 risk score,
        per-source findings, and pivot tags (ATT&CK techniques, malware, ports).
        `sources` optionally restricts which sources run (e.g. ["virustotal",
        "otx"]); omit it to use every configured and keyless source."""
        return _enrich_ioc(ioc, sources)

    @mcp.tool()
    def explain_tracking(url: str) -> dict:
        """Explain the ad/click tracking parameters on a URL: return the cleaned URL
        and, for each stripped parameter (utm_*, gclid, gbraid, fbclid, mc_eid, ...),
        what it is and which ad network / platform it reports to."""
        from .urlclean import explain
        return explain(url)

    @mcp.tool()
    def enrich_batch(iocs: list[str], sources: list[str] | None = None,
                     workers: int = 4) -> list[dict]:
        """Enrich many indicators in one call. Returns one assessment per input,
        in the same order; any indicator whose type can't be recognized comes
        back with an `error` field instead of a verdict."""
        return _enrich_batch(iocs, sources, workers)

    @mcp.tool()
    def generate_brief(iocs: list[str], title: str | None = None,
                       sources: list[str] | None = None,
                       use_llm: bool = False) -> dict:
        """Produce a tactical threat brief over one or more indicators. Returns a
        deterministic Markdown brief plus a `prompt_pack` — a portable,
        vendor-neutral prompt you (the calling model) can use to write the
        narrative yourself. Leave `use_llm` False so the server does not call a
        second model; set it True only to have Station invoke a configured
        LLM backend directly."""
        return _generate_brief(iocs, title, sources, use_llm)

    @mcp.tool()
    def generate_detections(iocs: list[str], context: str = "",
                            author: str = "DG") -> dict:
        """Generate draft Sigma, YARA, and Suricata detection rules from the
        given indicators, routed automatically by indicator type (network
        indicators -> Sigma/Suricata, hashes -> Sigma/YARA). `context` is a
        shared label applied to the rules. Rules are drafts — review before
        deploying."""
        return _generate_detections(iocs, context, author)

    @mcp.tool()
    def triage(iocs: list[str], sources: list[str] | None = None,
               use_llm: bool = False, tlp: str = "amber",
               include_misp: bool = False, prioritize_cves: bool = False,
               hash_c2: bool = True) -> dict:
        """One-call triage: enrich the indicators once and return a single
        structured intelligence product — `summary` (counts, verdict
        breakdown, peak risk), `assessments` (per-indicator enrichment with
        typed pivots), `brief` (tactical Markdown + a portable prompt pack),
        `detections` (Sigma/YARA/Suricata), and `stix` (a STIX 2.1 bundle;
        set include_misp=True to add a MISP event). Set prioritize_cves=True to
        also rank every CVE found on the indicators into P1-P4 action tiers
        (`vuln_priorities`, same engine as prioritize_vulns). Use this to get
        everything on a set of indicators in one response instead of calling
        the other tools separately. File hashes are also pivoted to their C2
        (`hash_c2`, same engine as hash_to_c2; hash_c2=False skips it)."""
        return _triage(iocs, sources, use_llm, tlp, include_misp, prioritize_cves,
                       hash_c2)

    @mcp.tool()
    def export_indicators(iocs: list[str], fmt: str = "stix",
                          sources: list[str] | None = None,
                          tlp: str = "amber") -> dict:
        """Enrich indicators and export them in a threat-intel interchange
        format. fmt='stix' returns a STIX 2.1 bundle (Indicator SDOs with
        patterns and confidence, ATT&CK attack-patterns, CVE vulnerabilities,
        and relationships); fmt='misp' returns a MISP event. `tlp` sets the
        marking (white/green/amber/red). Import the result into OpenCTI, MISP,
        a TAXII server, or any platform that reads these standards."""
        return _export_indicators(iocs, fmt, sources, tlp)

    @mcp.tool()
    def prioritize_vulns(cves: list[str]) -> dict:
        """Prioritise CVEs the SSVC way — exploitation first, then FIRST EPSS
        percentile, with CVSS as the impact term — resolving each CVE to an
        action tier P1 (fix now), P2 (fix this week), P3 (schedule) or P4
        (monitor). Also answers "is this CVE known exploited / used by
        ransomware / publicly exploited?".

        Exploitation comes from CISA KEV and, when a VulnCheck token is
        configured, VulnCheck KEV (a superset of CISA KEV with evidence); a
        listing in either counts as active exploitation. CVSS comes from
        VulnCheck NVD++ first, then NIST NVD. Without a token: CISA KEV, EPSS
        and NIST NVD only. All sources are free.

        Per-CVE result fields: priority / priority_label, kev, kev_sources
        (["CISA"], ["VulnCheck"] or both — VulnCheck-only means exploited but
        not yet in CISA KEV), ssvc_exploitation, epss, epss_percentile, cvss,
        severity, rationale, and `vulncheck` (null unless VulnCheck-listed):
        ransomware (known ransomware campaign use), exploit_count (public
        exploits), exploitation_reports (in-the-wild reports),
        canary_exploitation (seen hitting VulnCheck honeypots), date_added.
        Also returns a tier summary, `data_sources`, and a Markdown table.
        When VulnCheck data is used, keep its attribution line when quoting
        results."""
        return _prioritize_vulns(cves)

    @mcp.tool()
    def hash_to_c2(file_hash: str, sources: list[str] | None = None,
                   include_sandbox_contacts: bool = False,
                   export: str | None = None, tlp: str = "amber") -> dict:
        """Pivot a malware file hash (MD5/SHA1/SHA256) to the C2 servers its
        sample talks to. Lookups only: never downloads, submits or runs the
        sample. Sources: MalwareBazaar (sample metadata + C2 that vendor
        sandboxes extracted), ThreatFox (C2 linked to the sample), Recorded
        Future Triage (config extraction; needs optional TRIAGE_API_KEY), and
        with include_sandbox_contacts=True VirusTotal sandbox contacts (noisy,
        low confidence, uses VT quota). `sources` limits to a subset of
        malwarebazaar / threatfox / triage / virustotal.

        Each C2 has: indicator, type, ports, families, methods
        (config-extraction > linked-report > sandbox-contact), per-source
        provenance (link, reporter, first/last seen, source confidence),
        independent_sources, confidence (high/moderate/low + rationale),
        status (active <=30d / aging <=90d / historical / undated, from
        last_seen; date_basis says whether the date is the C2's or the
        sample's), hosting (CDN / shared / bulletproof), attributable,
        hunt_eligible + hunt_reason and `seed` (feed it to Gray Fox hunt).
        Also: sample hashes and family labels per source, `conflicts` (family
        disagreements, shown side by side), skipped_sources, notes, and a
        Markdown table. export='stix' | 'misp' | 'both' adds STIX 2.1 / MISP
        (to_ids off: validate before blocking). Confidence is a proposal for
        the analyst. No result means the sources don't know the sample, not
        that it is benign."""
        return _hash_to_c2(file_hash, sources, include_sandbox_contacts, export, tlp)

    @mcp.tool()
    def list_sources(check: bool = False) -> dict:
        """List every enrichment source, whether its API key is configured
        ('configured' / 'missing-key' / 'keyless'), which indicator types each
        supports, and the active LLM provider (if any). Use this to see what
        Station can do before enriching. Set check=True to also live-probe each
        source (one API call each) and include a 'health' map marking keys as
        ok / invalid-key / rate-limited / unreachable — use it to catch an
        expired key, which otherwise still shows as 'configured'."""
        return _list_sources(check)

    return mcp


def main() -> None:
    """Console entry point: run the Station server over stdio."""
    build_server().run()


if __name__ == "__main__":
    main()
