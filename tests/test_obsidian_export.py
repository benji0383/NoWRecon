from __future__ import annotations

import json
from types import SimpleNamespace as NS

from subscout.storage.obsidian_export import export_obsidian


def test_export_creates_linked_markdown_and_canvas(tmp_path):
    host = NS(
        name="www.example.com", confidence=NS(value="confirmed"), resolved=True,
        live=True, http_status=200, infra_label="Example CDN",
        port_scan_method="connect", ips={"192.0.2.10"}, cnames=["edge.example.net"],
        mx={"mail.example.com"}, ns={"ns1.example.com"}, txt={"v=spf1 -all"},
        open_ports={443: "https"}, http_ports={443: 200}, tech_stack={"nginx"},
        tls=NS(issuer="Test CA", subject="www.example.com", version="TLSv1.3",
               not_before="2026-01-01", not_after="2027-01-01", san={"www.example.com"}),
        http={"https://www.example.com": NS(
            status=200, title="Example", server="nginx", content_length=123,
            favicon_hash="abc", redirect_chain=[], technologies={"nginx"}, headers={"server": "nginx"},
        )},
        evidence=[NS(source="crtsh", method="cert_san", detail="certificate")],
    )
    bucket = NS(provider="s3", bucket="example-assets",
                url="https://example-assets.s3.amazonaws.com/", status=403,
                public_listing=False, note="AccessDenied")
    sibling = NS(domain="other-example.com", confidence="weak", score=10,
                 dns_resolves=True, similarity=0.4, evidence=["crawled_link:1"])
    report = NS(
        domain="example.com", mode="deep", nsec_status="none", nsec_walk_new_names=0,
        total_candidates=12, wildcard_filtered=1, permutation_hits=2,
        deep_brute_hits=1, deep_hits=3, crawl_pages_fetched=4, vhost_hits=1,
        nameservers=[("ns1.example.com", "AWS")],
        sources=[NS(name="crtsh", error="ReadTimeout")],
        buckets_from_cname=[], buckets_guessed=[bucket], sibling_domains=[sibling],
        github_hits=[NS(repo="a/b", path="src/app.py", url="https://github.com/a/b",
                        hostnames={"api.example.com"})],
    )
    source_json = tmp_path / "source.json"
    source_csv = tmp_path / "source.csv"
    source_txt = tmp_path / "source.txt"
    source_json.write_text("{}", encoding="utf-8")
    source_csv.write_text("name\\nwww.example.com\\n", encoding="utf-8")
    source_txt.write_text("scan summary", encoding="utf-8")
    outcome = NS(
        report=report, hosts=[host], elapsed=12.5,
        json_path=source_json, csv_path=source_csv, txt_path=source_txt,
    )

    export_dir = export_obsidian(outcome, tmp_path)
    canvas = json.loads((export_dir / "Network.canvas").read_text(encoding="utf-8"))

    assert (export_dir / "README.md").exists()
    assert (export_dir / "Hosts/www.example.com.md").exists()
    assert (export_dir / "IPs/192.0.2.10.md").exists()
    assert (export_dir / "Ports/www.example.com-443.md").exists()
    assert (export_dir / "Technologies/nginx.md").exists()
    assert (export_dir / "Buckets/s3-example-assets.md").exists()
    assert (export_dir / "Related-Domains/other-example.com.md").exists()
    assert (export_dir / "Sources.md").exists()
    assert (export_dir / "DNS.md").exists()
    assert (export_dir / "GitHub-References.md").exists()
    assert (export_dir / "Raw-Exports/example.com.json").exists()
    assert (export_dir / "Raw-Exports/example.com.csv").exists()
    assert (export_dir / "Raw-Exports/example.com.txt").exists()

    node_ids = {node["id"] for node in canvas["nodes"]}
    assert canvas["nodes"]
    assert canvas["edges"]
    assert all(edge["fromNode"] in node_ids and edge["toNode"] in node_ids
               for edge in canvas["edges"])
    assert all(node["type"] == "text" and "Open details" in node["text"]
               for node in canvas["nodes"])
    host_node = next(n for n in canvas["nodes"] if n["text"].startswith("### www.example.com"))
    ip_node = next(n for n in canvas["nodes"] if "192.0.2.10" in n["text"])
    assert ip_node["y"] > host_node["y"]
    dashboard = (export_dir / "README.md").read_text(encoding="utf-8")
    assert f"[[NoWRecon/example.com/{export_dir.name}/Hosts/www.example.com|www.example.com]]" in dashboard
