from subscout.core.org_graph import OrgGraph
from subscout.enrich.rdap import registrant_organizations


def test_org_graph_scores_evidence_and_keeps_weak_links_visible():
    graph = OrgGraph("example.com")
    graph.consider("partner.net", "crawled_link:1 host")
    graph.consider("mail.org", "spf_dmarc_txt")
    results = {item.domain: item for item in graph.results()}
    assert results["partner.net"].confidence == "weak"
    assert results["mail.org"].confidence == "strong"
    assert graph.stats["candidates_added"] == 2


def test_org_graph_counts_filtered_signals():
    graph = OrgGraph("example.com")
    graph.consider("api.example.com", "crawled_link:1 host")
    graph.consider("www.google.com", "mx_record")
    assert graph.results() == []
    assert graph.stats["primary_filtered"] == 1
    assert graph.stats["third_party_filtered"] == 1


def test_rdap_registrant_org_parser():
    data = {
        "entities": [{
            "roles": ["registrant"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["org", {}, "text", "Example Corporation"],
            ]],
        }]
    }
    assert "example corporation" in registrant_organizations(data)
