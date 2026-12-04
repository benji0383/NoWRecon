from subscout.enrich.techstack import fingerprint


def test_error_page_reveals_server_without_header():
    assert fingerprint({}, b"<html><center>nginx</center></html>") == {"nginx"}


def test_versioned_header_wins_over_bare_name():
    assert fingerprint({"server": "nginx/1.18.0"}, b"<center>nginx</center>") == {"nginx/1.18.0"}


def test_cookie_and_cdn_hints():
    found = fingerprint({"set-cookie": "PHPSESSID=x", "cf-ray": "1"})
    assert {"PHP", "Cloudflare"} <= found


def test_cloudflare_cdn_script_is_not_cloudflare():
    body = b"<script src='https://cdnjs.cloudflare.com/ajax/libs/x/1/x.js'></script>"
    assert "Cloudflare" not in fingerprint({}, body)
