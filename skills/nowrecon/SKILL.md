---
name: nowrecon-analysis
description: Read and analyze NoWRecon reconnaissance exports. Use when a user provides NoWRecon JSON, AI Markdown, CSV/TXT, or an Obsidian export and asks for asset inventory, relationship analysis, technology summaries, bucket interpretation, source-health review, or next-step planning.
---

# NoWRecon Analysis Skill

## Purpose

Use this skill to interpret NoWRecon output accurately and turn it into a clear, evidence-based asset inventory. NoWRecon is a reconnaissance and discovery tool. Its output is not, by itself, proof of ownership, authorization, exploitability, or vulnerability.

## Input files and priority

Prefer inputs in this order:

1. `*.ai.json` - canonical structured export. Read this first when available.
2. `*.ai.md` - human-readable AI-oriented summary.
3. `*.json` - original host inventory. It may not include all run-level discovery metadata.
4. `*.csv` and `*.txt` - useful for quick inventory and cross-checking.
5. Obsidian export:
   - Start with the run's `README.md`.
   - Open `Network.canvas` for the visual relationship map.
   - Follow host notes in `Hosts/`, and linked records in `IPs/`, `Ports/`, `Technologies/`, `Buckets/`, and `Related-Domains/`.
   - Read `DNS.md` and `Sources.md` for DNS posture and collection failures.
   - `Raw-Exports/` contains copies of the original JSON/CSV/TXT when available.

If multiple formats are supplied, use `*.ai.json` as the factual source of record and cross-check notable claims against the original exports. Do not assume missing fields are negative findings.

## Recommended workflow

1. Identify the scan root domain, mode, duration, and schema version.
2. Summarize discovery coverage:
   - candidate count and wildcard filtering;
   - permutation, deep-brute, and deep-correlation hits;
   - live HTTP hosts, non-HTTP services, and hosts with no open ports;
   - crawl pages, VHost hits, DNSSEC status, and nameservers when present.
3. Build an asset inventory:
   - hostname and resolution state;
   - IP addresses and infrastructure labels;
   - open ports and service labels;
   - HTTP status, title, server headers, redirects, and TLS details;
   - technology fingerprints, keeping exact product/version strings.
4. Review cloud storage:
   - provider, bucket/container name, URL, status, and discovery method;
   - distinguish public listing from existence without public listing;
   - never infer write access from a read-only discovery result.
5. Review related-domain leads:
   - preserve confidence, score, DNS state, similarity, and evidence;
   - explicitly label weak/medium leads as unconfirmed;
   - do not describe a related-domain lead as common ownership without corroboration.
6. Review source health:
   - list each failed source and its exact error;
   - distinguish service-side 403/rate limits, timeouts, DNS failures, and network failures;
   - explain how missing sources limit coverage.
7. Identify contradictions and uncertainty:
   - compare DNS resolution, HTTP status, ports, and fingerprints;
   - do not treat a 4xx/5xx response as proof a host is dead;
   - do not treat an ASN/CDN/shared IP as proof of common ownership.
8. Produce a concise summary first, then detailed tables or grouped lists. Cite exact hostnames, IPs, ports, and evidence fields from the supplied data.

## Interpretation rules

- `live=true` means the scanner classified the host as live according to its checks; it is not a vulnerability verdict.
- An HTTP 4xx or 5xx is still an observed HTTP response. Preserve the status and any technology fingerprints.
- An empty `tech_stack` means no configured fingerprint matched; it does not prove the host has no technology.
- `public_listing=true` means the provider response allowed public listing at scan time. `false` does not establish that the bucket is private in every context, and it does not indicate write access.
- `related_domain_leads` are discovery leads. Treat their evidence and confidence as-is; do not silently upgrade confidence.
- A failed passive source means that source did not contribute reliable results in this run. It does not mean the target has no additional subdomains.
- Missing values mean not collected, not available in the output, or not confirmed. Do not rewrite them as `false`, `closed`, or `none` unless the data explicitly says so.
- Keep the distinction between observed facts, scanner classifications, and your own inferences.

## Safe and useful analysis outputs

When asked to analyze a scan, prefer:

- Executive summary with coverage limitations.
- Host inventory grouped by live HTTP, non-HTTP services, and unresolved/dead candidates.
- Technology matrix with host, port/URL, fingerprint, and version.
- Cloud storage table with provider, name, status, public-listing state, and evidence.
- Related-domain lead table with confidence and supporting evidence.
- Source-health table with error type and impact on coverage.
- Prioritized verification checklist for assets the user is authorized to assess.

Only recommend active follow-up against assets the user owns or is explicitly authorized to test. If authorization is unclear, keep recommendations to passive review and validation planning.

## Operating NoWRecon

For interactive use:

1. Start with `./run.sh` from the project directory.
2. Choose `passive`, `active`, `deep`, or `custom`.
3. Set the root domain and review `show options`.
4. Use `set OPTION VALUE` to change a setting. Boolean values accept `true/false`, `yes/no`, `y/n`, `1/0`, and `on/off`.
5. Use `help` for commands, `run` to start, and `exit` to leave.
6. After the scan, choose whether to create an AI-readable export:
   - `json`: canonical structured data;
   - `markdown`: readable summary;
   - `both`: both files.
7. Optionally export to an existing Obsidian vault.

For one-shot CLI use, run `./run.sh --help` to inspect the supported options. Use `--mode deep` for deep discovery and `--deep-brute` to enable the pattern-mutation round when using the CLI. Do not invent flags or assume interactive defaults apply to the CLI.

## Configuration validation

The console validates domain syntax, numeric ranges, path types, wordlist existence, and enum/boolean choices. On invalid input, it should repeat the current setup prompt or reject `set` without changing the previous value. Do not bypass validation by editing generated configuration values manually.
