from __future__ import annotations

import json
from types import SimpleNamespace as NS

from subscout.storage.ai_export import build_ai_payload, export_ai


def test_ai_export_writes_both_formats_with_structured_findings(tmp_path):
    host = NS(name="api.example.com", resolved=True, live=True,
              ips={"192.0.2.1"}, open_ports={443: "https"}, http_ports={443: 200},
              tech_stack={"nginx"}, infra_label="Example CDN")
    bucket = NS(provider="s3", bucket="example-assets", status=403,
                public_listing=False, url="https://example-assets.s3.amazonaws.com/",
                note="AccessDenied")
    sibling = NS(domain="sibling.example", confidence="weak", score=10,
                 evidence=["crawled_link:1"])
    report = NS(
        domain="example.com", mode="deep", total_candidates=20, wildcard_filtered=1,
        permutation_hits=2, deep_brute_hits=3, deep_hits=4, hosts_finalized=1,
        hosts_live=1, hosts_alive_nonhttp=0, hosts_dead=0, crawl_pages_fetched=2,
        vhost_hits=0, nsec_status="none", nameservers=[],
        buckets_from_cname=[], buckets_guessed=[bucket], sibling_domains=[sibling],
        sources=[NS(name="crtsh", error="ReadTimeout")], github_hits=[],
    )
    outcome = NS(report=report, hosts=[host], elapsed=12.5,
                 json_path=tmp_path/"original.json", csv_path=tmp_path/"original.csv",
                 txt_path=tmp_path/"original.txt")
    paths = export_ai(outcome, tmp_path, "both")
    assert len(paths) == 2
    data = json.loads((tmp_path/"example.com.ai.json").read_text())
    assert data["schema"] == "nowrecon.ai-scan.v1"
    assert data["hosts"][0]["name"] == "api.example.com"
    assert data["cloud_buckets"][0]["public_listing"] is False
    assert data["related_domain_leads"][0]["confidence"] == "weak"
    assert data["limitations"][0]["name"] == "crtsh"
    assert "Source failures" in (tmp_path/"example.com.ai.md").read_text()
