import httpx
import pytest

from subscout.enrich.crawl import crawl_page, extract_site_ids


class FakeResponse:
    def __init__(self, url, body=b"", headers=None, status=200):
        self.url = httpx.URL(url)
        self.content = body
        self.text = body.decode("utf-8", "ignore")
        self.headers = headers or {"content-type": "text/html"}
        self.status_code = status


@pytest.mark.asyncio
async def test_crawler_visits_bounded_same_host_pages_and_extracts_site_ids():
    requested = []

    async def fake_get(url, **kwargs):
        requested.append(str(url))
        path = httpx.URL(str(url)).path
        if path == "/":
            return FakeResponse(
                str(url),
                b'<html><a href="/about">About</a>'
                b'<a href="https://other.example.org/">External</a>'
                b'<script src="/app.js"></script>'
                b'<meta name="x" content="G-ABC1234567"></html> wp-content',
            )
        if path == "/about":
            return FakeResponse(str(url), b"<html>api.example.com</html>")
        if path == "/app.js":
            return FakeResponse(str(url), b"// api2.example.com", {"content-type": "application/javascript"})
        if path == "/favicon.ico":
            return FakeResponse(str(url), b"icon", {"content-type": "image/x-icon"})
        if path.endswith(".map"):
            return FakeResponse(str(url), b"", {"content-type": "application/json"}, 404)
        return FakeResponse(str(url), b"", status=404)

    client = httpx.AsyncClient()
    try:
        result = await crawl_page(
            client, "https://www.example.com/", "example.com", get=fake_get
        )
    finally:
        await client.aclose()

    assert result.pages_fetched == 2
    assert "api.example.com" in result.hosts
    assert "api2.example.com" in result.hosts
    assert "other.example.org" in result.external_links
    assert any("/about" in url for url in requested)
    assert not any("other.example.org" in url for url in requested)
    assert result.favicon_hash is not None
    assert "WordPress" in result.technologies


def test_extract_site_ids():
    found = extract_site_ids(
        b'gtag("config", "G-ABC1234567"); GTM-ABCD123; UA-12345-1'
    )
    assert {"G-ABC1234567", "GTM-ABCD123", "UA-12345-1"} <= found
