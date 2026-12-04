<div align="center">

<img src="assets/readme/nowrecon-banner.webp" alt="NoWRecon banner" width="820">

**Subdomain discovery and infrastructure reconnaissance**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)](#requirements)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Created by Rebellionkid**

[GitHub Repository](https://github.com/Rebellionxkid/NoWRecon)

</div>

---

NoWRecon maps an authorized domain's external footprint. It combines passive hostname discovery with DNS resolution, optional active enumeration, service checks, technology detection, cloud storage discovery, and structured reporting.

It provides an interactive terminal workflow and a command-line interface. Results can be exported as JSON, CSV, text, AI-readable reports, or an Obsidian vault with a native Canvas graph.

> **Use only on domains and infrastructure you own or are explicitly authorized to assess.** Active modes send traffic to target systems and, in some cases, third-party providers.

## Features

- **Subdomain discovery:** certificate transparency, passive DNS, URL archives, and other public sources.
- **DNS analysis:** resolution, wildcard detection, DNS records, AXFR checks, and optional wordlist discovery.
- **Host enrichment:** HTTP, HTTPS, TLS certificates, ports, PTR, virtual hosts, and infrastructure details.
- **Technology fingerprinting:** identify technologies from available HTTP responses, headers, cookies, HTML, and JavaScript.
- **Cloud storage discovery:** inspect storage references and optionally check generated bucket-name candidates across supported providers.
- **Relationship leads:** correlate evidence that may point to related root domains.
- **Reports and history:** JSON, CSV, TXT, SQLite history, AI-readable JSON/Markdown, and Obsidian export.
- **Interactive console:** configure a scan, run it, review findings, and export results without restarting the program.

## Screenshots

### Terminal discovery

The scan output shows discovered hosts, resolved addresses, and the current stage for each host.

<p align="center">
  <img src="assets/readme/scan-discovery.webp" alt="NoWRecon host discovery output" width="850">
</p>

### Host details

Resolved hosts can include detected ports, HTTP status, technologies, and infrastructure information.

<p align="center">
  <img src="assets/readme/host-details.webp" alt="NoWRecon host enrichment details" width="820">
</p>

### Scan modes

Choose a workflow based on the scope and depth permitted for the assessment.

<p align="center">
  <img src="assets/readme/scan-modes.webp" alt="NoWRecon scan mode selection" width="820">
</p>

### Obsidian export

The Obsidian exporter creates linked notes and a native `Network.canvas` graph for exploring discovered assets and relationships.

<p align="center">
  <img src="assets/readme/obsidian-network.webp" alt="NoWRecon Obsidian Canvas network graph" width="100%">
</p>

## Requirements

- Linux
- Python 3.10 or newer
- `pip` and Python virtual environment support
- Network access for DNS and HTTP-based discovery

Dependencies are declared in `requirements.txt` and `pyproject.toml`.

## Installation

Clone the repository:

```bash
git clone https://github.com/Rebellionxkid/NoWRecon.git
cd NoWRecon
```

### Run with the launcher

```bash
chmod +x run.sh
./run.sh
```

The launcher creates a virtual environment and installs the project requirements when needed.

### Manual installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Start the interactive console:

```bash
python -m subscout
```

View command-line options:

```bash
python -m subscout --help
```

## Quick start

Start the interactive console:

```bash
./run.sh
```

Select a scan mode in the guided setup, enter an authorized target domain, review the configuration, and start the scan.

The console remains open after a scan. You can change settings and run another scan in the same session.

For a first pass, use `PASSIVE`. Use `ACTIVE` or `DEEP` only when direct interaction with the target is allowed.

## Scan modes

| Mode | What it does |
|---|---|
| `PASSIVE` | Collects hostnames from OSINT, certificate transparency, public DNS data, and other passive sources. No direct target probing. |
| `ACTIVE` | Adds DNS permutations and wordlist-based discovery. |
| `DEEP` | Adds deeper checks such as TLS, HTTP, crawling, PTR, virtual-host probing, ports, and technology correlation. |
| `CUSTOM` | Lets you configure the available settings manually. |

Some features have separate switches. Selecting `DEEP` does not automatically enable guessed bucket discovery or scanning of related domains.

## Interactive console

Useful commands:

| Command | Action |
|---|---|
| `help` | Show available commands |
| `setup` | Start guided setup |
| `show options` | Display current settings |
| `set OPTION VALUE` | Change a setting |
| `unset OPTION` | Restore a setting's default |
| `run` / `scan` | Start the scan |
| `banner` | Display the banner |
| `exit` / `quit` | Close the console |

Example:

```text
nowrecon (example.com) > show options
nowrecon (example.com) > set MODE deep
nowrecon (example.com) > set BUCKETS true
nowrecon (example.com) > run
nowrecon (example.com) > help
```

Boolean values accept forms such as `true`/`false`, `yes`/`no`, `1`/`0`, and `on`/`off`.

## Command-line usage

Run a passive scan:

```bash
./run.sh example.com --mode passive
```

Run a deeper scan:

```bash
./run.sh example.com --mode deep
```

Enable bucket-name discovery:

```bash
./run.sh example.com --mode deep --buckets --bucket-mode normal
```

Enable pattern-based hostname mutation:

```bash
./run.sh example.com --mode deep --deep-brute
```

Scan candidate related domains only when they are independently in scope:

```bash
./run.sh example.com --mode deep --expand-org --expand-mode passive
```

Show all CLI options:

```bash
./run.sh --help
```

The CLI and interactive console use the same scan engine.

## Configuration

Common options:

| Option | Purpose |
|---|---|
| `--mode` | Select `passive`, `active`, or `deep` |
| `--out-dir` | Set the report output directory |
| `--wordlist` | Use a custom wordlist |
| `--db` | Set the SQLite history database |
| `--dns-rate` | Set the DNS query rate limit per resolver |
| `--ip-rate` | Set the HTTP request rate limit per target IP |
| `--connect-timeout` | Set the TCP connection timeout |
| `--buckets` | Enable guessed cloud bucket discovery |
| `--bucket-mode` | Set bucket discovery depth: `fast`, `normal`, or `thorough` |
| `--expand-org` | Enable a separate scan of candidate related domains |
| `--expand-mode` | Choose the mode for related-domain scans |
| `--deep-brute` | Enable pattern-based hostname mutation |
| `--github-token` | Provide a token for GitHub public code search |
| `--nsec-walk` | Attempt a walk on zones using plain NSEC |
| `--user-agent` | Set a custom HTTP User-Agent |
| `--random-user-agent` | Select a browser-style User-Agent |
| `--verbose` | Show additional stage output |
| `--debug` | Show per-host discovery source details |

Run `./run.sh --help` for the complete option list.

### Scope and rate controls

- DNS and HTTP rate limits are applied by resolver or target IP, not as one universal global limit.
- PTR sweeps apply additional scope and shared-infrastructure checks.
- Related-domain expansion is disabled by default. A relationship signal does not grant permission to scan another domain.
- Guessed bucket discovery contacts cloud provider endpoints.
- NSEC walking can generate many DNS queries and is disabled by default.

## Output

The default report directory is `subscout-output/`.

| Output | Contents |
|---|---|
| `<domain>.json` | Structured scan report |
| `<domain>.csv` | Host inventory |
| `<domain>.txt` | Human-readable report |
| `subscout.db` | Local SQLite scan history |

The SQLite database and generated scan output are local runtime data. They are excluded from Git by the default `.gitignore`.

### AI-readable reports

The optional AI export creates JSON, Markdown, or both. The JSON report uses the `nowrecon.ai-scan.v1` schema and includes scan metadata, hosts, bucket findings, related-domain leads, source errors, and interpretation notes.

### AI analysis skill

The repository also includes a ready-to-use analysis skill:

- **Skill:** `skills/nowrecon/SKILL.md`
- **Name:** `nowrecon-analysis`

The skill explains how a compatible AI assistant or agent should read NoWRecon exports, prioritize the canonical `*.ai.json` report, cross-check other formats, interpret findings without overstating evidence, and produce asset inventories, technology summaries, bucket reviews, related-domain analysis, and source-health reports.

To use it, provide the skill file and the scan export to an AI environment that supports custom skills or instructions. Include the `*.ai.json` file when available. The skill is included in this repository; it is not a separate hosted service or an automatic upload of scan data.

### Obsidian

The Obsidian export creates a collection of linked Markdown notes and a native `Network.canvas` graph. It can include a scan dashboard, host and IP notes, port and technology notes, cloud bucket findings, related-domain leads, DNS records, and source health.

Export into an existing Obsidian vault, then open `Network.canvas` from Obsidian's file explorer.

## Project structure

```text
NoWRecon/
├── subscout/
│   ├── cli.py
│   ├── console.py
│   ├── runner.py
│   ├── core/
│   ├── sources/
│   ├── enrich/
│   └── storage/
├── skills/
│   └── nowrecon/
├── tests/
├── wordlists/
├── assets/
│   └── readme/
├── run.sh
├── requirements.txt
├── pyproject.toml
├── LICENSE
└── README.md
```

## Testing

Install the dependencies and run:

```bash
python -m pytest
```

Run a focused test module:

```bash
python -m pytest tests/test_obsidian_export.py
```

Tests are designed to run without scanning a real external target. Network behavior should be checked only in an authorized test environment.

## Notes on findings

- An HTTP 4xx or 5xx response still means the host responded. It does not mean the host is unreachable.
- No detected technology means no configured fingerprint matched. It does not prove that the service uses no technology.
- A bucket existing does not mean its contents are publicly readable or writable.
- Related-domain candidates are leads, not proof of common ownership.
- A passive source failing or returning no data does not prove that no additional subdomains exist.
- Shared cloud or CDN infrastructure does not establish common ownership.

## Limitations

NoWRecon is an asset discovery and reconnaissance tool, not a vulnerability scanner. It does not establish exploitability. Results depend on source availability, DNS behavior, network conditions, and the fingerprint signatures implemented by the project. Findings should be reviewed and verified before being treated as confirmed facts.

## Responsible use

Use NoWRecon only against domains and infrastructure you own or have explicit permission to assess.

Before a scan:

1. Define the authorized domains and IP ranges.
2. Confirm which active techniques are permitted.
3. Set conservative rate limits when required.
4. Keep related-domain expansion disabled unless every candidate is separately authorized.
5. Handle collected data according to the engagement's rules.

The operator is responsible for authorization, scope, and compliance with applicable laws.

---

<div align="center">

**NoWRecon** by **Rebellionkid**

[github.com/Rebellionxkid/NoWRecon](https://github.com/Rebellionxkid/NoWRecon)

</div>
