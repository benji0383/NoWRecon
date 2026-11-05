"""Flat export formats for piping into other tools."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from subscout.core.models import Host


def export_json(hosts: list[Host], path: str | Path) -> None:
    data = [h.to_dict() for h in hosts]
    Path(path).write_text(json.dumps(data, indent=2, default=str, ensure_ascii=False))


def export_txt(hosts: list[Host], path: str | Path) -> None:
    names = sorted({h.name for h in hosts})
    Path(path).write_text("\n".join(names) + ("\n" if names else ""))


def export_csv(hosts: list[Host], path: str | Path) -> None:
    fields = [
        "name", "ips", "confidence", "tags", "sources",
        "live", "http_status", "http_ports", "open_ports", "port_scan_method",
        "infra", "tech_stack", "title",
    ]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for h in hosts:
            first_http = next(iter(h.http.values()), None)
            writer.writerow(
                {
                    "name": h.name,
                    "ips": ";".join(sorted(h.ips)),
                    "confidence": h.confidence.value,
                    "tags": ";".join(sorted(h.tags)),
                    "sources": ";".join(sorted(h.sources())),
                    "live": "" if h.live is None else h.live,
                    "http_status": h.http_status if h.http_status is not None else (
                        first_http.status if first_http else ""
                    ),
                    "http_ports": ";".join(f"{p}:{s}" for p, s in sorted(h.http_ports.items())),
                    "open_ports": ";".join(f"{p}/{n}" for p, n in sorted(h.open_ports.items())),
                    "port_scan_method": h.port_scan_method or "",
                    "infra": h.infra_label or "",
                    "tech_stack": ";".join(sorted(h.tech_stack)),
                    "title": first_http.title if first_http else "",
                }
            )
