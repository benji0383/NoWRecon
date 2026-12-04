from subscout.core.models import Confidence, Evidence, Host, normalize_name


def test_normalize_name_strips_wildcard_dot_and_case():
    assert normalize_name("*.Example.COM.") == "example.com"
    assert normalize_name("  Sub.Example.com  ") == "sub.example.com"


def test_host_to_dict_serializes_cleanly():
    h = Host(name="api.example.com")
    h.add_evidence(Evidence(source="crtsh", method="enumerate"))
    h.ips.add("1.2.3.4")
    h.confidence = Confidence.CONFIRMED
    d = h.to_dict()
    assert d["name"] == "api.example.com"
    assert d["ips"] == ["1.2.3.4"]
    assert d["confidence"] == "confirmed"


def test_sources_dedupes_by_set():
    h = Host(name="api.example.com")
    h.add_evidence(Evidence(source="crtsh", method="enumerate"))
    h.add_evidence(Evidence(source="crtsh", method="enumerate"))
    h.add_evidence(Evidence(source="wayback", method="enumerate"))
    assert h.sources() == {"crtsh", "wayback"}
