# CTI IOC Enrichment

A multi-source **indicator-of-compromise enrichment and scoring engine** for
cyber threat intelligence work. Give it an IP, domain, URL, or file hash and it
fans out — in parallel — across **ten** sources, normalizes every response, and
produces a single weighted verdict, an analyst-ready brief, and deployable
detection rules.

Built to turn the repetitive first minutes of triage — "is this IOC bad, and
why?" — into one command.

![tests](https://github.com/FarfallaJ/cti-ioc-enrichment/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

---

## Quick start (bring your own keys)

This is a bring-your-own-keys tool: it ships with **no** API keys, and you add
your own. Keys live only on your machine (OS keyring or a gitignored `.env`) and
are never committed.

```bash
git clone https://github.com/FarfallaJ/cti-ioc-enrichment.git
cd cti-ioc-enrichment
pip install -e .                  # installs deps + the ioc-enrich commands

# It already works with zero keys (crt.sh, RDAP, Shodan InternetDB are keyless):
ioc-enrich 8.8.8.8

# Add your own keys to unlock the other seven sources:
python setup_keys.py              # stores keys in your OS keyring, or
cp .env.example .env              # paste keys into a local gitignored file

# See which sources are active for you:
ioc-enrich --status
```

After `pip install -e .` you get the `ioc-enrich`, `ioc-enrich-agent`, and
`ioc-enrich-detect` commands (the `python -m ioc_enrich …` form still works too).

Every source is optional. The more keys you add, the more coverage you get — but
nothing is required to start. See [SECURITY.md](SECURITY.md) for how keys are
stored and when to rotate them.

---

## Example

`python -m ioc_enrich 193.36.119.48` — a known KV-botnet / Volt Typhoon node:

> **`193.36.119.48`** &middot; type: ipv4 &middot; verdict: 🔴 **MALICIOUS** &middot; risk score: **69 / 100**

| Source | Verdict | Score | Summary |
|---|---|---|---|
| otx | 🔴 malicious | 0.90 | 6 OTX pulses; adversary: Volt Typhoon |
| abuseipdb | 🔴 malicious | 0.88 | Abuse confidence 88% from 142 reports |
| greynoise | 🟠 suspicious | 0.40 | Internet scanner noise; not targeted |
| shodan | 🟠 suspicious | 0.40 | 4 open ports; 1 known CVE |

**Tags / pivots:** `Volt Typhoon` · `KV-botnet` · `T1595` · `T1105` · `CVE-2023-27997`

Full samples — the agent's tactical brief and generated detection rules — are in
[`examples/`](examples/).

---

## Sources

| Source | Key | IP | Domain | URL | Hash | Signal |
|---|:--:|:--:|:--:|:--:|:--:|---|
| VirusTotal | yes | ✓ | ✓ | ✓ | ✓ | multi-engine reputation |
| abuse.ch (ThreatFox) | yes | ✓ | ✓ | ✓ | ✓ | known-malware / campaign |
| AlienVault OTX | yes | ✓ | ✓ | ✓ | ✓ | community pulses, attribution |
| AbuseIPDB | yes | ✓ | | | | IP abuse confidence |
| GreyNoise | yes | ✓ | | | | scanner-noise classification |
| urlscan.io | yes | ✓ | ✓ | ✓ | | sandboxed scans, infra |
| Shodan | yes | ✓ | | | | exposed services, CVEs |
| Shodan InternetDB | **no** | ✓ | | | | keyless host exposure |
| crt.sh | **no** | | ✓ | | | cert-transparency subdomains |
| RDAP | **no** | ✓ | ✓ | | | registration & domain age |

The three keyless sources always run. Each IOC is routed only to the sources
that support its type, so a hash lookup never wastes a call on an IP-only feed.

## Quota budgets

Every metered lookup draws on a per-run ledger (`ioc_enrich/quota.py`). One
triage, Gray Fox hunt or Oxcart investigation shares one ledger; when a source's
budget is spent the source is skipped and listed in `skipped_sources`, never
failed silently. `triage` returns a `quota` block, e.g.
`greynoise 4/25 · virustotal 6/60`.

| Setting | Default | |
|---|---|---|
| `STATION_BUDGET_VIRUSTOTAL` | 60 | lookups per run |
| `STATION_BUDGET_GREYNOISE` | 25 | |
| `STATION_BUDGET_SHODAN` | 60 | host lookups (Gray Fox query credits are capped separately) |
| `STATION_BUDGET_URLSCAN` | 60 | |
| `STATION_BUDGET_ABUSEIPDB` / `_OTX` / `_ABUSECH` | 100 | |
| `STATION_SCARCE_SOURCES` | `virustotal,greynoise,shodan,urlscan` | used only on top cluster nodes |

`0` disables a source for the run; `unlimited` removes the cap. InternetDB,
RDAP and crt.sh are keyless and not metered.

## Hash to C2

`hash_to_c2` turns a file hash (MD5/SHA1/SHA256) into the command-and-control
servers its sample talks to, ready to seed a Gray Fox hunt. It only **looks
up** what others have already analysed: it never downloads, submits or runs a
sample (the only abuse.ch verbs it sends are `get_info` and `search_hash`;
Triage is searched, never submitted to, because public-cloud submissions are
public).

| Source | Key | What it gives |
|---|---|---|
| MalwareBazaar `get_info` | abuse.ch (`ABUSECH_API_KEY`) | sample metadata, family, first/last seen, C2 that vendor sandboxes extracted (`vendor_intel`) |
| ThreatFox `search_hash` | abuse.ch (same key) | C2 IOCs reporters linked to the sample, with dates, reporter and confidence (last 6 months only) |
| Recorded Future Triage | `TRIAGE_API_KEY` (optional, free researcher account) | C2 parsed from the malware's own config (`extracted[].config.c2`) |
| VirusTotal relations | `VT_API_KEY` (opt-in: `include_sandbox_contacts=True`) | hosts the sandbox saw the sample contact; OS/PKI/CDN/IP-check noise filtered |

**Confidence** (a proposal for the analyst, with a rationale on every C2):
config-extracted → high; linked report → moderate (high if the source's own
confidence ≥ 75 *and* an independent source agrees); sandbox contact only →
low. Independence is counted by producer, so Triage seen directly and Triage
seen through MalwareBazaar count once.
**Status** from the latest date any source gives: active ≤ 30 d, aging ≤ 90 d,
historical > 90 d, or undated; `date_basis` says whether that date is the
C2's own or only when the sample was seen.
**Hunt eligibility**: moderate+ confidence, active/aging, not a shared-CDN
edge (RDAP check). Shared hosting is eligible but flagged (co-tenants are
leads); bulletproof hosting is flagged as a real signal.
**Conflicts**: family names that disagree across sources are listed side by
side, never merged. **Exports**: STIX 2.1 (malware, indicator, infrastructure
`command-and-control`, relationships; `valid_until` = last seen + 30 d) and
MISP (`ip-dst|port` / `domain` / `url` with first/last seen and an
estimative-language tag; `to_ids` always off until validated).

Plumbing: per-host rate limits (abuse.ch 1 s, Triage 2 s, VT 15 s), a 24 h
SQLite response cache (`STATION_C2_CACHE`, `STATION_C2_CACHE_TTL`; keys are
never cached), every call injectable and fail-soft (`skipped_sources` says why).

> OPSEC: a hash lookup tells the provider you're interested in that hash. Don't
> query hashes from sensitive internal incidents unless that's acceptable.

## Features

- **One input, any IOC** — auto-detects IPv4, domain, URL, MD5/SHA1/SHA256.
- **Defang-aware** — accepts `193[.]36[.]119[.]48`, `hxxp://`, `[dot]`, etc.
- **Parallel, type-routed enrichment** across ten sources behind one adapter interface.
- **Weighted verdict** — transparent 0–100 scoring, "2+ sources malicious floors
  the verdict," per-source weights you can read in `aggregate.py`.
- **Orchestration agent** — chains enrichment into a tactical brief (BLUF,
  attribution, ATT&CK mapping, actions); deterministic, LLM-enhanced when a key is set.
- **Detection generator** — emits Sigma, YARA, and Suricata rules from IOCs.
- **Vulnerability prioritisation** — ranks exposed-service CVEs P1–P4 (KEV → SSVC →
  EPSS → CVSS). Add a free [VulnCheck Community](https://vulncheck.com/community) token
  (`VULNCHECK_API_TOKEN`) to use VulnCheck KEV (CISA KEV plus ~80% more exploited CVEs)
  and NVD++ for CVSS; without it, CISA KEV and NIST NVD are used.
- **Optional GUI** — a local Streamlit console (`streamlit run app.py`).
- **Secrets stay out of git** — keys load from the OS keyring or a gitignored
  `.env`; see [SECURITY.md](SECURITY.md).

## Architecture

```
ioc_enrich/
├── ioctypes.py      # IOC detection + defanging
├── config.py        # keys from OS keyring / .env; keyless registry
├── sources/         # one adapter per feed -> normalized SourceResult
│   ├── virustotal.py  urlscan.py   abusech.py
│   ├── otx.py         abuseipdb.py greynoise.py  shodan.py
│   └── internetdb.py  crtsh.py     rdap.py        (keyless)
├── engine.py        # parallel, type-routed fan-out
├── aggregate.py     # weighted scoring -> single verdict
├── report.py        # Markdown brief
├── agent/           # enrichment -> synthesized intel brief
├── c2/              # hash -> C2: sources, cache/rate limit, scoring, STIX/MISP
├── detect/          # Sigma / YARA / Suricata generation
└── cli.py
```

## Usage

```bash
# Check which sources are configured for you
python -m ioc_enrich --status

# Live-probe each key to catch invalid/expired ones (1 API call per source)
python -m ioc_enrich --status --check

# Enrich a single indicator (Markdown brief)
python -m ioc_enrich 193.36.119.48

# JSON for piping
python -m ioc_enrich evil-domain[.]com --json

# Orchestration agent: multiple IOCs -> one tactical brief
python -m ioc_enrich.agent 193.36.119.48 evil[.]com --title "Campaign X"

# Export a vendor-neutral prompt pack to paste into ANY AI (calls no AI itself)
python -m ioc_enrich.agent 193.36.119.48 evil[.]com --format prompt-pack --out pack.md

# Raw enrichment JSON (no AI)
python -m ioc_enrich.agent 193.36.119.48 --format json

# Detection rules from IOCs
python -m ioc_enrich.detect 193.36.119.48 --context "Volt Typhoon" --out rules/vt/

# Composite triage: one structured product (enrichment + brief + detections + STIX)
python -m ioc_enrich.agent 193.36.119.48 --format triage --out triage.json

# Interop export: STIX 2.1 bundle or MISP event (for OpenCTI / MISP / TAXII)
python -m ioc_enrich.agent 193.36.119.48 evil[.]com --format stix --out iocs.stix.json
python -m ioc_enrich.agent 193.36.119.48 --format misp --title "Campaign X" --out event.json

# Bulk: a file of indicators -> a results CSV (+ optional per-IOC briefs)
ioc-enrich-bulk indicators.csv --out results.csv --briefs briefs/
```

Sample outputs: [`examples/`](examples/). Starter detections: [`rules/`](rules/).

### Narrative synthesis is optional and vendor-neutral

The agent produces a solid brief with **no AI at all**. Two ways to add narrative
analysis, neither tied to any vendor:

- `--format prompt-pack` outputs a portable pack you paste into **any** assistant
  (ChatGPT, Claude, Gemini, a local model). The tool calls no AI.
- For a fully automated brief, set one of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
  or an OpenAI-compatible `LLM_BASE_URL` (e.g. a local Ollama server). The agent
  auto-detects the provider; force it with `LLM_PROVIDER`. Bring whichever you prefer.

## GUI (optional)

![IOC Enrichment Console — live enrichment of a KV-botnet node](docs/console.png)

Prefer a point-and-click console? A Streamlit GUI wraps the same engine — enrich
an indicator, generate a tactical brief, build detections, or bulk-enrich an
uploaded file, all in the browser.

```bash
pip install -e ".[gui]"
streamlit run app.py
```

It runs locally and reads your keys exactly like the CLI — nothing is sent
anywhere but the source APIs.

## MCP server (Station)

**Station** exposes the whole toolkit to any [Model Context Protocol](https://modelcontextprotocol.io)
client — Claude Desktop, MCP-aware IDEs, or your own agents — so an assistant can
enrich indicators, write briefs, and draft detections as native tools.

```bash
pip install -e ".[mcp]"
ioc-enrich-mcp            # runs over stdio
```

Add it to Claude Desktop's `claude_desktop_config.json`. Point `IOC_ENRICH_ENV`
at your existing `.env` so Station reuses the same keys as the CLI — no need to
copy secrets into the config:

```json
{
  "mcpServers": {
    "station": {
      "command": "ioc-enrich-mcp",
      "env": {
        "IOC_ENRICH_ENV": "/absolute/path/to/your/.env"
      }
    }
  }
}
```

Keys are optional — the three keyless sources always run. Station loads keys
from (highest priority first) real environment variables, then `$IOC_ENRICH_ENV`,
then a project-local `.env`, then `~/.config/cti-ioc-enrichment/.env`. You can
also list individual keys directly in the `env` block instead of using a file.
Station publishes ten tools:

| Tool | What it does |
|---|---|
| `triage` | **One call → one product**: enrich once and return summary, assessments, a brief (+ prompt pack), Sigma/YARA/Suricata detections, and a STIX 2.1 bundle (optionally a MISP event and P1–P4 CVE priorities); file hashes are also pivoted to their C2 |
| `enrich_ioc` | Enrich one indicator → weighted verdict, 0–100 risk, per-source findings, pivot tags |
| `enrich_batch` | Enrich many indicators at once, results in input order |
| `generate_brief` | Produce a tactical threat brief + a portable, vendor-neutral prompt pack |
| `generate_detections` | Draft Sigma / YARA / Suricata rules, routed by indicator type |
| `export_indicators` | Enrich and export as a STIX 2.1 bundle (Indicators + malware / intrusion-set / ATT&CK / CVE objects and relationships) or a MISP event — for OpenCTI / MISP / TAXII |
| `prioritize_vulns` | Rank CVEs into P1–P4 action tiers (KEV → SSVC → EPSS → CVSS); uses VulnCheck KEV + NVD++ when a token is set, else CISA KEV + NIST NVD |
| `explain_tracking` | Strip ad/click tracking parameters (utm_*, gclid, fbclid, …) from a URL and explain which platform each reports to |
| `hash_to_c2` | File hash → the C2 its sample talks to, with per-source provenance, confidence, active/aging/historical status, conflicts and hunt seeds; optional STIX 2.1 / MISP export |
| `list_sources` | Show configured sources, supported types, and the active LLM provider; `check=true` live-probes each key and flags invalid/expired ones |

By design, `generate_brief` returns a deterministic brief **and** a `prompt_pack`
rather than calling a second model — the client talking to Station is already an
LLM, so it synthesizes the narrative itself. (Set `use_llm=True` to have Station
call a configured backend directly instead.)

## Testing

```bash
python -m pytest        # 195 tests, all HTTP mocked (no keys or network needed)
```

CI runs the suite on Python 3.10–3.12 on every push.

## Roadmap

- [x] Multi-source enrichment engine (10 sources)
- [x] Orchestration agent (enrichment → tactical brief)
- [x] Detection-rule generator (Sigma / YARA / Suricata)
- [x] OS-keyring secret storage + CI
- [x] Streamlit GUI
- [x] pip-installable package (pyproject, console commands)
- [x] Bulk mode (CSV in, CSV + per-IOC briefs out)
- [x] MCP server (Station) — expose the toolkit to any MCP client
- [x] STIX 2.1 / MISP export for threat-intel platform interoperability
- [x] Composite triage (one call → enrichment + brief + detections + STIX)
- [x] Hash → C2 pivoting (MalwareBazaar, ThreatFox, Triage, VT relations)
- [ ] Censys + passive-DNS sources

## Disclaimer

For defensive and research use. Automated verdicts are a first pass — always
confirm against primary sources before acting on an indicator.

## License

MIT — see [LICENSE](LICENSE).
