"""Structured, model-friendly exports for NoWRecon scan outcomes."""
from __future__ import annotations

import dataclasses
import enum
import json
from pathlib import Path
from typing import Any


def _plain(value: Any) -> Any:
    """Convert project models into stable JSON values without dropping fields."""
    if dataclasses.is_dataclass(value):
        return {field.name: _plain(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(v) for v in value), key=lambda x: str(x))
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "__dict__"):
        return {k: _plain(v) for k, v in vars(value).items() if not k.startswith("_")}
    return str(value)


def build_ai_payload(outcome: Any) -> dict[str, Any]:
    report = outcome.report
    hosts = [_plain(host) for host in outcome.hosts]
    buckets = [_plain(item) for item in (report.buckets_from_cname + report.buckets_guessed)]
    siblings = [_plain(item) for item in report.sibling_domains]
    return {
        "schema": "nowrecon.ai-scan.v1",
        "purpose": "Structured reconnaissance inventory for analysis by an AI assistant.",
        "interpretation_rules": [
            "Treat discovered assets as observations, not proof of ownership or authorization.",
            "Related domains are leads only; confidence and evidence must be considered.",
            "A bucket marked public_listing=false is not publicly listable; do not infer write access.",
            "Missing values mean the scanner did not collect or confirm that data.",
            "HTTP status codes and technology fingerprints are observations, not vulnerability verdicts.",
        ],
        "scan": {
            "domain": report.domain,
            "mode": _plain(report.mode),
            "elapsed_seconds": outcome.elapsed,
            "candidate_count": report.total_candidates,
            "wildcard_filtered": report.wildcard_filtered,
            "permutation_hits": report.permutation_hits,
            "deep_brute_hits": report.deep_brute_hits,
            "deep_correlation_hits": report.deep_hits,
            "hosts_finalized": report.hosts_finalized,
            "hosts_live_http": report.hosts_live,
            "hosts_alive_nonhttp": report.hosts_alive_nonhttp,
            "hosts_dead": report.hosts_dead,
            "crawl_pages_fetched": report.crawl_pages_fetched,
            "vhost_hits": report.vhost_hits,
            "dnssec_status": report.nsec_status,
            "nameservers": _plain(report.nameservers),
        },
        "hosts": hosts,
        "cloud_buckets": buckets,
        "related_domain_leads": siblings,
        "discovery_sources": _plain(report.sources),
        "github_references": _plain(report.github_hits),
        "limitations": [
            _plain(source) for source in report.sources if getattr(source, "error", None)
        ],
        "original_exports": {
            "json": str(outcome.json_path),
            "csv": str(outcome.csv_path),
            "text": str(outcome.txt_path),
        },
    }


def _markdown(payload: dict[str, Any]) -> str:
    scan = payload["scan"]
    lines = [
        f"# NoWRecon AI report: {scan['domain']}", "",
        f"- Schema: `{payload['schema']}`",
        f"- Mode: `{scan['mode']}`",
        f"- Duration: `{scan['elapsed_seconds']:.1f}s`",
        f"- Candidates: {scan['candidate_count']}",
        f"- Hosts: {len(payload['hosts'])}",
        f"- Buckets: {len(payload['cloud_buckets'])}",
        f"- Related-domain leads: {len(payload['related_domain_leads'])}",
        "", "## Host inventory",
    ]
    for host in payload["hosts"]:
        lines += [
            f"### {host.get('name', 'unknown')}",
            f"- Resolved: `{host.get('resolved')}`",
            f"- Live: `{host.get('live')}`",
            f"- IPs: {', '.join(host.get('ips') or []) or 'not recorded'}",
            f"- Open ports: {', '.join(f'{p}/{v}' for p, v in (host.get('open_ports') or {}).items()) or 'none recorded'}",
            f"- HTTP ports: `{json.dumps(host.get('http_ports', {}), ensure_ascii=False)}`",
            f"- Technologies: {', '.join(host.get('tech_stack') or []) or 'none fingerprinted'}",
            f"- Infrastructure: {host.get('infra_label') or 'unknown'}",
            "",
        ]
    lines.append("## Cloud buckets")
    if payload["cloud_buckets"]:
        for bucket in payload["cloud_buckets"]:
            lines.append(
                f"- `{bucket.get('provider')}` / `{bucket.get('bucket')}`: "
                f"HTTP {bucket.get('status')}, public_listing={bucket.get('public_listing')}, "
                f"URL={bucket.get('url')}"
            )
    else:
        lines.append("- None reported")
    lines += ["", "## Related-domain leads"]
    if payload["related_domain_leads"]:
        for item in payload["related_domain_leads"]:
            lines.append(
                f"- `{item.get('domain')}`: confidence={item.get('confidence')}, "
                f"score={item.get('score')}, evidence={json.dumps(item.get('evidence', []), ensure_ascii=False)}"
            )
    else:
        lines.append("- None reported")
    lines += ["", "## Source failures / limitations"]
    if payload["limitations"]:
        for item in payload["limitations"]:
            lines.append(f"- `{item.get('name')}`: {item.get('error')}")
    else:
        lines.append("- No source errors were recorded")
    lines += ["", "## Interpretation rules"]
    lines += [f"- {rule}" for rule in payload["interpretation_rules"]]
    return "\n".join(lines) + "\n"


def export_ai(outcome: Any, out_dir: Path, formats: str = "both") -> list[Path]:
    """Write JSON, Markdown, or both into the scan output directory."""
    formats = formats.strip().lower()
    if formats not in {"json", "markdown", "both"}:
        raise ValueError("formats must be json, markdown or both")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = build_ai_payload(outcome)
    domain = str(payload["scan"]["domain"])
    paths: list[Path] = []
    if formats in {"json", "both"}:
        path = out_dir / f"{domain}.ai.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths.append(path)
    if formats in {"markdown", "both"}:
        path = out_dir / f"{domain}.ai.md"
        path.write_text(_markdown(payload), encoding="utf-8")
        paths.append(path)
    return paths
