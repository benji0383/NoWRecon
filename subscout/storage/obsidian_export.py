"""Export a NoWRecon scan as a navigable Obsidian vault section.

The export is deliberately plain Markdown plus the public Obsidian Canvas
JSON format. It does not require a community plugin.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _slug(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip()).strip("-")
    return value[:100] or "item"


def _id(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest()[:16]


def _link(path: str, label: str | None = None) -> str:
    target = path.removesuffix(".md")
    return f"[[{target}|{label}]]" if label else f"[[{target}]]"


def export_obsidian(outcome: Any, vault_path: Path) -> Path:
    """Write an organized scan folder inside an existing Obsidian vault."""
    vault = Path(vault_path).expanduser().resolve()
    if not vault.is_dir():
        raise ValueError(f"Obsidian vault directory does not exist: {vault}")

    domain = outcome.report.domain
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    root = vault / "NoWRecon" / _slug(domain) / stamp
    vault_prefix = root.relative_to(vault).as_posix()

    def vault_link(path: str, label: str | None = None) -> str:
        target = f"{vault_prefix}/{path.removesuffix('.md')}"
        return f"[[{target}|{label}]]" if label else f"[[{target}]]"

    for folder in ("Hosts", "IPs", "Ports", "Technologies", "Buckets", "Related-Domains", "Raw-Exports"):
        (root / folder).mkdir(parents=True, exist_ok=True)

    hosts = sorted(outcome.hosts, key=lambda h: h.name)
    report = outcome.report
    canvas_nodes: list[dict[str, Any]] = []
    canvas_edges: list[dict[str, Any]] = []
    node_files: dict[str, str] = {}

    def add_node(key: str, rel_file: str, x: int, y: int, width: int = 300, height: int = 180) -> str:
        node_id = _id(key)
        node_files[key] = rel_file
        # Compact text cards are much more readable than Obsidian file cards,
        # which display the full vault path and become unreadable when zoomed out.
        title = key.split(":", 1)[-1].replace(":", " · ")
        canvas_nodes.append({
            "id": node_id, "type": "text",
            "text": f"### {title}\\n\\n[[{vault_prefix}/{rel_file.removesuffix('.md')}|Open details]]",
            "x": x, "y": y, "width": width, "height": height,
        })
        return node_id

    def edge(source: str, target: str, label: str = "") -> None:
        if source == target:
            return
        item = {
            "id": _id(f"{source}>{target}:{label}"),
            "fromNode": _id(source), "fromSide": "right",
            "toNode": _id(target), "toSide": "left",
        }
        if label:
            item["label"] = label
        canvas_edges.append(item)

    # Root/domain overview node.
    root_rel = "README.md"
    root_key = f"domain:{domain}"
    root_node = add_node(root_key, root_rel, 0, 0, 380, 300)

    ip_hosts: dict[str, list[str]] = {}
    tech_hosts: dict[str, list[str]] = {}
    port_records: list[tuple[str, int, str, int | None]] = []
    host_note_rel: dict[str, str] = {}

    for index, host in enumerate(hosts):
        rel = f"Hosts/{_slug(host.name)}.md"
        host_note_rel[host.name] = rel
        host_key = f"host:{host.name}"
        host_node = add_node(host_key, rel, 520, index * 250, 380, 210)
        edge(root_key, host_key, "discovered asset")

        for ip in sorted(host.ips):
            ip_hosts.setdefault(ip, []).append(host.name)
        for tech in sorted(host.tech_stack):
            tech_hosts.setdefault(tech, []).append(host.name)
        for port, label in sorted(host.open_ports.items()):
            status = host.http_ports.get(port)
            port_records.append((host.name, port, label, status))

        lines = [
            f"# {host.name}", "",
            f"- **Confidence:** `{host.confidence.value}`",
            f"- **Resolved:** `{host.resolved}`",
            f"- **Live:** `{host.live}`",
            f"- **HTTP status:** `{host.http_status if host.http_status is not None else 'n/a'}`",
            f"- **Infrastructure:** {host.infra_label or 'Unknown'}",
            f"- **Port scan method:** {host.port_scan_method or 'n/a'}",
            "",
            "## IP addresses",
        ]
        lines += [f"- {vault_link(f'IPs/{_slug(ip)}.md', ip)}" for ip in sorted(host.ips)] or ["- None recorded"]
        lines += ["", "## Ports"]
        if host.open_ports:
            for port, label in sorted(host.open_ports.items()):
                status = host.http_ports.get(port)
                suffix = f" · HTTP {status}" if status is not None else ""
                lines.append(f"- {vault_link(f'Ports/{_slug(host.name)}-{port}.md', f'{port}/{label}{suffix}')}")
        else:
            lines.append("- No open ports recorded")
        lines += ["", "## Technologies"]
        lines += [f"- {vault_link(f'Technologies/{_slug(tech)}.md', tech)}" for tech in sorted(host.tech_stack)] or ["- No fingerprints"]
        lines += ["", "## DNS"]
        lines += [f"- **CNAME:** `{c}`" for c in host.cnames] or ["- No CNAME records"]
        lines += [f"- **MX:** `{x}`" for x in sorted(host.mx)]
        lines += [f"- **NS:** `{x}`" for x in sorted(host.ns)]
        lines += [f"- **TXT:** `{x}`" for x in sorted(host.txt)]
        if host.tls:
            lines += ["", "## TLS", f"- Issuer: {host.tls.issuer or 'n/a'}",
                      f"- Subject: {host.tls.subject or 'n/a'}",
                      f"- Version: {host.tls.version or 'n/a'}",
                      f"- Valid: {host.tls.not_before or 'n/a'} → {host.tls.not_after or 'n/a'}",
                      "- SANs: " + (", ".join(sorted(host.tls.san)) or "none")]
        lines += ["", "## HTTP profiles"]
        if host.http:
            for key, profile in sorted(host.http.items()):
                lines += [f"### {key}", f"- Status: {profile.status}",
                          f"- Title: {profile.title or 'n/a'}",
                          f"- Server: {profile.server or 'n/a'}",
                          f"- Content length: {profile.content_length if profile.content_length is not None else 'n/a'}",
                          f"- Favicon hash: {profile.favicon_hash or 'n/a'}",
                          f"- Redirect chain: {' → '.join(profile.redirect_chain) or 'none'}",
                          f"- Technologies: {', '.join(sorted(profile.technologies)) or 'none'}"]
                if profile.headers:
                    lines += ["", "#### Response headers"]
                    lines += [f"- `{key}`: `{value}`" for key, value in sorted(profile.headers.items())]
        else:
            lines.append("- No HTTP profiles")
        lines += ["", "## Discovery evidence"]
        if host.evidence:
            for ev in host.evidence:
                detail = f" · {ev.detail}" if ev.detail else ""
                lines.append(f"- `{ev.source}` / `{ev.method}`{detail}")
        else:
            lines.append("- No evidence records")
        (root / rel).write_text("\n".join(lines) + "\n", encoding="utf-8")

    # IP notes and host-to-IP relationships.
    for index, (ip, names) in enumerate(sorted(ip_hosts.items())):
        rel = f"IPs/{_slug(ip)}.md"
        key = f"ip:{ip}"
        ip_node = add_node(key, rel, 1050, index * 220, 320, 160)
        for name in names:
            edge(f"host:{name}", key, "resolves to")
        lines = [f"# {ip}", "", "## Associated hosts"]
        lines += [f"- {vault_link(host_note_rel[n], n)}" for n in sorted(names)]
        (root / rel).write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Port/service notes, one node per host+port so the graph preserves attribution.
    for index, (host_name, port, label, status) in enumerate(sorted(port_records)):
        rel = f"Ports/{_slug(host_name)}-{port}.md"
        key = f"port:{host_name}:{port}"
        add_node(key, rel, 1050, (len(ip_hosts) + index) * 190, 320, 140)
        edge(f"host:{host_name}", key, "exposes")
        (root / rel).write_text(
            f"# {host_name}:{port}\n\n"
            f"- **Host:** {vault_link(host_note_rel[host_name], host_name)}\n"
            f"- **Port:** `{port}`\n- **Service:** `{label}`\n"
            f"- **HTTP status:** `{status if status is not None else 'not confirmed as HTTP'}`\n",
            encoding="utf-8",
        )

    # Technology notes.
    for index, (tech, names) in enumerate(sorted(tech_hosts.items())):
        rel = f"Technologies/{_slug(tech)}.md"
        key = f"tech:{tech}"
        add_node(key, rel, 1570, index * 210, 340, 160)
        for name in names:
            edge(f"host:{name}", key, "fingerprinted")
        lines = [f"# {tech}", "", "## Hosts"]
        lines += [f"- {vault_link(host_note_rel[n], n)}" for n in sorted(names)]
        (root / rel).write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Buckets from CNAME and guessing.
    all_buckets = list(report.buckets_from_cname) + list(report.buckets_guessed)
    for index, bucket in enumerate(sorted(all_buckets, key=lambda b: (b.provider, b.bucket))):
        rel = f"Buckets/{_slug(bucket.provider + '-' + bucket.bucket)}.md"
        key = f"bucket:{bucket.provider}:{bucket.bucket}"
        add_node(key, rel, 1570, (len(tech_hosts) + index) * 210, 360, 170)
        edge(root_key, key, "storage discovery")
        visibility = "Public listing" if bucket.public_listing else "Exists, listing not public"
        source = "CNAME-derived" if bucket in report.buckets_from_cname else "Guessed candidate"
        (root / rel).write_text(
            f"# {bucket.bucket}\n\n- **Provider:** `{bucket.provider}`\n"
            f"- **Discovery:** {source}\n- **Visibility:** {visibility}\n- **HTTP status:** `{bucket.status}`\n"
            f"- **URL:** {bucket.url}\n- **Evidence:** {bucket.note or 'n/a'}\n",
            encoding="utf-8",
        )

    # Related root domains are leads, never represented as confirmed ownership.
    for index, sibling in enumerate(sorted(report.sibling_domains, key=lambda s: s.domain)):
        rel = f"Related-Domains/{_slug(sibling.domain)}.md"
        key = f"sibling:{sibling.domain}"
        add_node(key, rel, 520, (len(hosts) + index) * 250, 380, 170)
        edge(root_key, key, "possible relationship")
        evidence = "\n".join(f"- `{ev}`" for ev in sibling.evidence) or "- No evidence detail"
        (root / rel).write_text(
            f"# {sibling.domain}\n\n"
            f"> [!warning] Discovery lead, not confirmed ownership\n\n"
            f"- **Confidence:** `{sibling.confidence}`\n"
            f"- **Score:** `{sibling.score}`\n"
            f"- **DNS resolves:** `{sibling.dns_resolves}`\n"
            f"- **Text similarity:** `{sibling.similarity}`\n\n"
            f"## Evidence\n{evidence}\n",
            encoding="utf-8",
        )

    # Global DNS and source diagnostics are preserved too, not just host cards.
    dns_rel = "DNS.md"
    dns_key = f"dns:{domain}"
    add_node(dns_key, dns_rel, 0, 420, 380, 210)
    edge(root_key, dns_key, "DNS posture")
    dns_lines = [
        f"# DNS posture · {domain}", "",
        f"- **DNSSEC denial status:** `{report.nsec_status}`",
        f"- **NSEC walk discoveries:** `{report.nsec_walk_new_names}`", "",
        "## Nameservers",
    ]
    dns_lines += [f"- `{ns}` · {provider}" for ns, provider in report.nameservers] or ["- None recorded"]
    (root / dns_rel).write_text("\n".join(dns_lines) + "\n", encoding="utf-8")

    sources_rel = "Sources.md"
    sources_key = f"sources:{domain}"
    add_node(sources_key, sources_rel, 0, 680, 380, 210)
    edge(root_key, sources_key, "source health")
    source_lines = [f"# Discovery sources · {domain}", ""]
    if report.sources:
        for source in report.sources:
            status = "ERROR" if source.error else "OK"
            source_lines += [f"## {source.name}", f"- **Status:** `{status}`"]
            if source.error:
                source_lines.append(f"- **Error:** {source.error}")
            source_lines.append("")
    else:
        source_lines.append("No source diagnostics recorded.")
    (root / sources_rel).write_text("\n".join(source_lines) + "\n", encoding="utf-8")

    if report.github_hits:
        github_rel = "GitHub-References.md"
        github_key = f"github:{domain}"
        add_node(github_key, github_rel, 0, 940, 380, 210)
        edge(root_key, github_key, "code references")
        github_lines = [f"# GitHub references · {domain}", ""]
        for hit in report.github_hits:
            github_lines += [
                f"## {hit.repo}:{hit.path}",
                f"- URL: {hit.url}",
                f"- Hostnames: {', '.join(sorted(hit.hostnames)) or 'none'}", "",
            ]
        (root / github_rel).write_text("\n".join(github_lines) + "\n", encoding="utf-8")

    # Preserve the exact machine-readable and human-readable exports alongside
    # the navigable notes, so the vault contains the full original scan artifacts.
    raw_files = []
    for attr, suffix in (("json_path", ".json"), ("csv_path", ".csv"), ("txt_path", ".txt")):
        source_path = getattr(outcome, attr, None)
        if source_path and Path(source_path).is_file():
            rel = f"Raw-Exports/{_slug(domain)}{suffix}"
            shutil.copy2(Path(source_path), root / rel)
            raw_files.append(rel)
    for source_path in getattr(outcome, "ai_export_paths", []):
        if Path(source_path).is_file():
            rel = f"Raw-Exports/{Path(source_path).name}"
            shutil.copy2(Path(source_path), root / rel)
            raw_files.append(rel)

    # Dashboard: compact, readable starting point with links into every category.
    tech_count = len(tech_hosts)
    ip_count = len(ip_hosts)
    port_count = len(port_records)
    dashboard = [
        f"# NoWRecon report · {domain}", "",
        f"> Scan completed in **{outcome.elapsed:.1f}s** · mode `{report.mode}` · generated {stamp} UTC",
        "", "## Overview", "",
        "| Metric | Value |", "|---|---:|",
        f"| Hosts | {len(hosts)} |", f"| IP addresses | {ip_count} |",
        f"| Open ports | {port_count} |", f"| Technologies | {tech_count} |",
        f"| Buckets | {len(all_buckets)} |", f"| Related-domain leads | {len(report.sibling_domains)} |",
        f"| Discovery candidates | {report.total_candidates} |",
        f"| Wildcard-filtered | {report.wildcard_filtered} |",
        f"| Permutation hits | {report.permutation_hits} |",
        f"| Deep-brute hits | {report.deep_brute_hits} |",
        f"| Deep-correlation hits | {report.deep_hits} |",
        f"| Pages crawled | {report.crawl_pages_fetched} |",
        f"| VHost hits | {report.vhost_hits} |",
        "", "## Host inventory",
    ]
    dashboard += [f"- {vault_link(host_note_rel[h.name], h.name)}" for h in hosts] or ["- No hosts"]
    dashboard += ["", "## IP inventory"]
    dashboard += [f"- {vault_link(f'IPs/{_slug(ip)}.md', ip)}" for ip in sorted(ip_hosts)] or ["- No IPs"]
    dashboard += ["", "## Technologies"]
    dashboard += [f"- {vault_link(f'Technologies/{_slug(tech)}.md', tech)}" for tech in sorted(tech_hosts)] or ["- No technology fingerprints"]
    dashboard += ["", "## Cloud buckets"]
    dashboard += [f"- {vault_link(f'Buckets/{_slug(b.provider + '-' + b.bucket)}.md', b.bucket + ' (' + b.provider + ')')}" for b in sorted(all_buckets, key=lambda b: (b.provider, b.bucket))] or ["- None found"]
    dashboard += ["", "## Possible related domains"]
    dashboard += [f"- {vault_link(f'Related-Domains/{_slug(s.domain)}.md', s.domain)} · `{s.confidence}` · score `{s.score}`" for s in sorted(report.sibling_domains, key=lambda s: s.domain)] or ["- None found"]
    dashboard += [
        "", "## DNS and source diagnostics",
        "- [[DNS]]", "- [[Sources]]",
    ]
    if report.github_hits:
        dashboard += ["- [[GitHub-References]]"]
    dashboard += ["", "## Visual graph", "", f"Open [[{vault_prefix}/Network.canvas|Network.canvas]] for the relationship map.", ""]
    (root / "README.md").write_text("\n".join(dashboard), encoding="utf-8")

    # Rebuild the visual graph as a compact hierarchy.
    # Three host clusters per row prevent the huge single-line layout seen in
    # earlier versions. Each host's IPs, ports and technologies sit directly
    # beneath that host; shared resources are repeated visually but link to
    # the same underlying Markdown note.
    ip_rel_by_value = {ip: f"IPs/{_slug(ip)}.md" for ip in ip_hosts}
    tech_rel_by_value = {tech: f"Technologies/{_slug(tech)}.md" for tech in tech_hosts}

    # Remove global IP/technology nodes; local per-host cards are clearer.
    shared_ids = {
        _id(key) for key in list(node_files)
        if key.startswith("ip:") or key.startswith("tech:")
    }
    canvas_nodes = [n for n in canvas_nodes if n["id"] not in shared_ids]
    canvas_edges = [e for e in canvas_edges
                    if e["fromNode"] not in shared_ids and e["toNode"] not in shared_ids]
    for key in list(node_files):
        if key.startswith("ip:") or key.startswith("tech:"):
            node_files.pop(key, None)

    node_by_key = {key: next(n for n in canvas_nodes if n["id"] == _id(key))
                   for key in node_files}

    def place(key: str, x: int, y: int, width: int = 300, height: int = 120) -> None:
        node = node_by_key.get(key)
        if node is not None:
            node.update({"x": x, "y": y, "width": width, "height": height})

    # Overall zones. Keep the root at the top of the host hierarchy.
    place(root_key, 0, 0, 440, 190)
    place(dns_key, 760, -20, 330, 150)
    place(sources_key, 760, 170, 330, 150)
    if report.github_hits:
        place(f"github:{domain}", 760, 360, 330, 150)

    # Buckets form a compact band above the domain.
    buckets_sorted = sorted(all_buckets, key=lambda b: (b.provider, b.bucket))
    bucket_gap = 300
    bucket_start = -((len(buckets_sorted) - 1) * bucket_gap) // 2 if buckets_sorted else 0
    for i, bucket in enumerate(buckets_sorted):
        place(f"bucket:{bucket.provider}:{bucket.bucket}",
              bucket_start + i * bucket_gap, -420, 270, 125)

    # Related domains occupy a left-hand rail.
    siblings = sorted(report.sibling_domains, key=lambda item: item.domain)
    for i, sibling in enumerate(siblings):
        place(f"sibling:{sibling.domain}", -1050, i * 175 - 70, 300, 135)

    # Host clusters use a three-column grid. Cluster height is calculated from
    # its own child count so the next row never overlaps the previous one.
    columns = 3
    col_gap = 760
    row_gap = 180
    cluster_top = 420
    row_heights = []
    for row_start in range(0, len(hosts), columns):
        row_hosts = hosts[row_start:row_start + columns]
        heights = []
        for host in row_hosts:
            child_count = len(host.ips) + len(host.open_ports) + len(host.tech_stack)
            child_rows = max(1, (child_count + 1) // 2)
            heights.append(210 + child_rows * 145 + 70)
        row_heights.append(max(heights, default=500))

    row_y = cluster_top
    for row_index, row_start in enumerate(range(0, len(hosts), columns)):
        row_hosts = hosts[row_start:row_start + columns]
        row_width = (len(row_hosts) - 1) * col_gap
        row_x_start = -row_width // 2
        for col_index, host in enumerate(row_hosts):
            hx = row_x_start + col_index * col_gap
            hy = row_y
            host_key = f"host:{host.name}"
            place(host_key, hx, hy, 400, 175)

            # Two compact child columns beneath each host.
            child_items = []
            for ip in sorted(host.ips):
                child_items.append(("ip-view", ip, ip_rel_by_value[ip], "IP"))
            for port, label in sorted(host.open_ports.items()):
                child_items.append(("port", port, f"Ports/{_slug(host.name)}-{port}.md",
                                    f"Port {port}/{label}"))
            for tech in sorted(host.tech_stack):
                child_items.append(("tech-view", tech, tech_rel_by_value[tech], "Tech"))

            child_y = hy + 220
            for child_index, (kind, value, rel, label) in enumerate(child_items):
                child_col = child_index % 2
                child_row = child_index // 2
                cx = hx - 205 + child_col * 410
                cy = child_y + child_row * 145
                if kind == "port":
                    key = f"port:{host.name}:{value}"
                    # Port node already exists from the note-generation pass.
                    place(key, cx, cy, 195, 115)
                else:
                    key = f"{kind}:{host.name}:{value}"
                    node_id = add_node(key, rel, cx, cy, 195, 115)
                    node_by_key[key] = canvas_nodes[-1]
                edge(host_key, key, label)

        row_y += row_heights[row_index] + row_gap

    canvas = {"nodes": canvas_nodes, "edges": canvas_edges}
    (root / "Network.canvas").write_text(
        json.dumps(canvas, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # Include a short note about navigation and trust semantics.
    (root / "ABOUT.md").write_text(
        "# About this export\n\n"
        "- Start at `README.md`.\n- Open `Network.canvas` for the visual relationship graph.\n"
        "- Host notes link to IPs, ports and technologies.\n"
        "- Related domains are discovery leads, not proof of common ownership.\n"
        "- Bucket notes distinguish public listing from existence without public listing.\n"
        "- All data reflects the scan output; missing fields mean the scanner did not collect them.\n",
        encoding="utf-8",
    )
    return root
