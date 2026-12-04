"""Bounded same-host web crawler for in-scope discovery.

Fetches a small number of same-host HTML pages (never follows links to
external hosts), extracts in-scope hostnames from HTML/JS/source maps,
collects weak organization-link evidence, and fingerprints technologies.
All network requests are bounded by page/script/map limits.
"""
from __future__ import annotations

import hashlib
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag

import httpx

from subscout.core.models import normalize_name
from subscout.core.org_graph import is_generic_web_noise, is_known_third_party
from subscout.core.textsim import strip_html
from subscout.enrich.techstack import fingerprint as fingerprint_tech

_HOSTNAME_RE = re.compile(
    r"(?:https?:\\?/\\?/|//)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
    re.IGNORECASE,
)
_BARE_HOSTNAME_RE = re.compile(
    r"(?<![a-z0-9_.-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![a-z0-9_.-])",
    re.IGNORECASE,
)
_SCRIPT_SRC_RE = re.compile(rb'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_SOURCEMAP_COMMENT_RE = re.compile(rb"//[#@]\s*sourceMappingURL=(\S+)")
_ANCHOR_HREF_RE = re.compile(rb'<a\s[^>]*?href=["\']([^"\']+)["\']', re.IGNORECASE)
_META_RE = re.compile(rb'<meta\b[^>]*>', re.IGNORECASE)
_MAX_MAP_BYTES = 3_000_000
_MAX_PAGE_BYTES = 500_000
_MAX_PAGES = 5
_MAX_SCRIPTS_PER_PAGE = 15
_MAX_LINKS_PER_PAGE = 100

# Stable site identifiers are useful only as corroborating evidence. They
# are never treated as proof of ownership by themselves.
_SITE_ID_PATTERNS = [
    re.compile(rb'\bG-[A-Z0-9]{6,}\b', re.I),       # GA4
    re.compile(rb'\bUA-\d{4,}-\d+\b', re.I),       # Universal Analytics
    re.compile(rb'\bGTM-[A-Z0-9]{4,}\b', re.I),    # Google Tag Manager
    re.compile(rb'\bAW-\d{5,}\b', re.I),          # Google Ads
    re.compile(rb'\bfbq\s*\(\s*["\']init["\']\s*,\s*["\'](\d{6,})', re.I),
]


def extract_site_ids(body: bytes) -> set[str]:
    found: set[str] = set()
    sample = body[:_MAX_PAGE_BYTES]
    for pattern in _SITE_ID_PATTERNS:
        for match in pattern.findall(sample):
            value = match.decode("ascii", "ignore") if isinstance(match, bytes) else match
            found.add(value.upper())
    return found


def _extract_hosts(text: str, root_domain: str) -> set[str]:
    found = set()
    root_domain = normalize_name(root_domain)
    candidates = set(_HOSTNAME_RE.findall(text)) | set(_BARE_HOSTNAME_RE.findall(text))
    for m in candidates:
        name = normalize_name(m)
        if name == root_domain or name.endswith("." + root_domain):
            found.add(name)
    return found


def _hostname_from_href(href: str, base_url: str) -> str | None:
    href = href.strip()
    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
        return None
    try:
        url = httpx.URL(href) if "://" in href or href.startswith("//") else httpx.URL(base_url).join(href)
    except Exception:
        return None
    if not url.host:
        return None
    return normalize_name(url.host)


def extract_external_links(html: bytes, base_url: str, root_domain: str) -> set[str]:
    """External anchor hosts, excluding known vendors and generic link noise."""
    root_domain = normalize_name(root_domain)
    found: set[str] = set()
    for m in _ANCHOR_HREF_RE.findall(html[:_MAX_PAGE_BYTES]):
        href = m.decode("utf-8", "ignore")
        host = _hostname_from_href(href, base_url)
        if not host or host == root_domain or host.endswith("." + root_domain):
            continue
        if is_known_third_party(host) or is_generic_web_noise(host):
            continue
        found.add(host)
    return found


def _internal_page_urls(body: bytes, page_url: str, root_domain: str) -> list[str]:
    """Return bounded same-host HTML navigation links only."""
    base = httpx.URL(page_url)
    root_domain = normalize_name(root_domain)
    urls: list[str] = []
    seen: set[str] = set()
    for raw in _ANCHOR_HREF_RE.findall(body[:_MAX_PAGE_BYTES]):
        href = raw.decode("utf-8", "ignore").strip()
        host = _hostname_from_href(href, page_url)
        if not host or host != normalize_name(base.host or ""):
            continue
        try:
            url = base.join(href)
            if url.scheme not in ("http", "https") or url.host != base.host:
                continue
            path = url.path.lower()
            if any(path.endswith(ext) for ext in (
                ".pdf", ".zip", ".gz", ".png", ".jpg", ".jpeg", ".gif",
                ".svg", ".webp", ".ico", ".mp4", ".mp3", ".css", ".js",
            )):
                continue
            # Ignore query strings and fragments so pagination/search URLs
            # cannot explode the crawl queue.
            clean = str(url.copy_with(query=None, fragment=None))
            if clean not in seen and clean != str(base.copy_with(query=None, fragment=None)):
                seen.add(clean)
                urls.append(clean)
        except Exception:
            continue
        if len(urls) >= _MAX_LINKS_PER_PAGE:
            break
    return urls


@dataclass
class CrawlResult:
    hosts: set[str] = field(default_factory=set)
    pages_fetched: int = 0
    pages_skipped_non_html: int = 0
    sourcemaps_checked: int = 0
    sourcemaps_found: int = 0
    sourcemap_hosts: set[str] = field(default_factory=set)
    external_links: set[str] = field(default_factory=set)
    technologies: set[str] = field(default_factory=set)
    site_ids: set[str] = field(default_factory=set)
    favicon_hash: str | None = None
    text: str = ""

    @property
    def all_hosts(self) -> set[str]:
        return self.hosts | self.sourcemap_hosts


async def _fetch_sourcemap_hosts(
    client: httpx.AsyncClient, script_url: str, js_bytes: bytes, root_domain: str, get=None
) -> tuple[bool, bool, set[str]]:
    map_url: str | None = None
    m = _SOURCEMAP_COMMENT_RE.search(js_bytes[-2000:])
    if m:
        ref = m.group(1).decode("utf-8", "ignore").strip()
        if ref.startswith("data:"):
            return False, False, set()
        map_url = ref if ref.startswith("http") else str(httpx.URL(script_url).join(ref))
    else:
        map_url = script_url + ".map"
    try:
        map_host = normalize_name(httpx.URL(map_url).host or "")
    except Exception:
        return False, False, set()
    root_domain = normalize_name(root_domain)
    if map_host != root_domain and not map_host.endswith("." + root_domain):
        return False, False, set()
    get = get or client.get
    try:
        resp = await get(map_url, timeout=8.0, follow_redirects=False)
    except httpx.HTTPError:
        return True, False, set()
    if resp.status_code != 200 or not resp.content:
        return True, False, set()
    text = resp.content[:_MAX_MAP_BYTES].decode("utf-8", "ignore")
    return True, True, _extract_hosts(text, root_domain)


async def crawl_page(
    client: httpx.AsyncClient,
    base_url: str,
    root_domain: str,
    get=None,
    *,
    max_pages: int = _MAX_PAGES,
) -> CrawlResult:
    """Crawl up to five same-host pages (one hop), plus bounded JS/maps."""
    result = CrawlResult()
    get = get or client.get
    try:
        base = httpx.URL(base_url)
    except Exception:
        return result
    if not base.host:
        return result

    queue = deque([(str(base), 0)])
    visited: set[str] = set()
    favicon_checked = False

    while queue and result.pages_fetched < max(1, min(max_pages, _MAX_PAGES)):
        page_url, depth = queue.popleft()
        page_url = urldefrag(page_url)[0]
        if page_url in visited:
            continue
        visited.add(page_url)
        try:
            resp = await get(page_url, timeout=8.0, follow_redirects=False)
        except httpx.HTTPError:
            continue
        if 300 <= resp.status_code < 400:
            location = resp.headers.get("location")
            if location:
                try:
                    redirected = resp.url.join(location)
                    if redirected.scheme in ("http", "https") and redirected.host == base.host:
                        queue.appendleft((str(redirected), depth))
                except Exception:
                    pass
            continue
        if resp.status_code < 200 or resp.status_code >= 400:
            # Error responses are fingerprinted by HTTP probe/finalize, but
            # error documents are not useful crawl pages.
            continue
        content_type = (resp.headers.get("content-type") or "").lower()
        body = resp.content[:_MAX_PAGE_BYTES]
        if content_type and not any(t in content_type for t in ("text/html", "application/xhtml")):
            result.pages_skipped_non_html += 1
            continue

        result.pages_fetched += 1
        result.hosts |= _extract_hosts(body.decode("utf-8", "ignore"), root_domain)
        result.external_links |= extract_external_links(body, str(resp.url), root_domain)
        result.site_ids |= extract_site_ids(body)
        result.technologies |= fingerprint_tech(
            {k.lower(): v for k, v in resp.headers.items()}, body
        )
        if not result.text:
            result.text = strip_html(body)[:20_000]

        if not favicon_checked:
            favicon_checked = True
            try:
                fav_url = str(httpx.URL(str(resp.url)).join("/favicon.ico"))
                fav = await get(fav_url, timeout=5.0, follow_redirects=False)
                if fav.status_code == 200 and fav.content:
                    result.favicon_hash = hashlib.md5(fav.content).hexdigest()
            except httpx.HTTPError:
                pass

        # Only one navigation hop from the landing page. This keeps the
        # crawler useful without turning it into an unbounded spider.
        if depth < 1:
            for url in _internal_page_urls(body, str(resp.url), root_domain):
                if url not in visited:
                    queue.append((url, depth + 1))

        script_urls: list[str] = []
        for m in _SCRIPT_SRC_RE.findall(body[:200000]):
            src = m.decode("utf-8", "ignore")
            if not src or src.startswith(("data:", "javascript:")):
                continue
            try:
                script_urls.append(str(resp.url.join(src)))
            except Exception:
                continue
        host = normalize_name(base.host or "")
        in_scope_scripts = [
            url for url in script_urls
            if (script_host := httpx.URL(url).host)
            and (normalize_name(script_host) == root_domain or normalize_name(script_host).endswith("." + root_domain))
        ][: _MAX_SCRIPTS_PER_PAGE]

        for script_url in in_scope_scripts:
            try:
                jsresp = await get(script_url, timeout=8.0, follow_redirects=False)
            except httpx.HTTPError:
                continue
            if jsresp.status_code < 200 or jsresp.status_code >= 400:
                continue
            js_bytes = jsresp.content[:_MAX_PAGE_BYTES]
            result.hosts |= _extract_hosts(js_bytes.decode("utf-8", "ignore"), root_domain)
            result.technologies |= fingerprint_tech(
                {k.lower(): v for k, v in jsresp.headers.items()}, js_bytes
            )
            attempted, map_existed, map_hosts = await _fetch_sourcemap_hosts(
                client, script_url, js_bytes, root_domain, get=get
            )
            if attempted:
                result.sourcemaps_checked += 1
                if map_existed:
                    result.sourcemaps_found += 1
                result.sourcemap_hosts |= map_hosts

    return result
