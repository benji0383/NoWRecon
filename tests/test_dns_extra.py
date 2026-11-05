from subscout.core.dns_extra import extract_from_txt, srv_names


def test_extracts_spf_include():
    txt = {"v=spf1 include:_spf.mail.example.com ~all"}
    assert extract_from_txt(txt, "example.com") == {"_spf.mail.example.com"}


def test_extracts_spf_redirect():
    txt = {"v=spf1 redirect=spf2.example.com"}
    assert extract_from_txt(txt, "example.com") == {"spf2.example.com"}


def test_extracts_dmarc_report_domain():
    txt = {"v=DMARC1; p=reject; rua=mailto:dmarc@reports.example.com"}
    assert extract_from_txt(txt, "example.com") == {"reports.example.com"}


def test_drops_out_of_scope_matches():
    txt = {"v=spf1 include:_spf.google.com ~all"}
    assert extract_from_txt(txt, "example.com") == set()


def test_srv_names_builds_full_fqdns():
    names = srv_names("example.com")
    assert "_sip._tcp.example.com" in names
    assert all(n.endswith(".example.com") for n in names)
