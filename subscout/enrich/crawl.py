"""Light single-page crawl: pull in-scope hostnames out of HTML, linked JS,
and (where published) JS source maps.

Not a spider -- one page plus its same-origin script files, and for each
script, its source map if one exists. Source maps ship the ORIGINAL,
unminified source tree: import paths, hardcoded API endpoints, comments --
routinely containing hostnames that never survive minification and so
never show up in a plain regex-over-JS pass. Bug hunters check for these
by hand; automated subdomain finders mostly don't bother.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from subscout.core.models import normalize_name
from subscout.core.org_graph import is_generic_web_noise, is_known_third_party
from subscout.core.textsim import strip_html

_HOSTNAME_RE = re.compile(
    r"(?:https?:\\?/\\?/|//)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
    re.IGNORECASE,
)
_SCRIPT_SRC_RE = re.compile(rb'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_SOURCEMAP_COMMENT_RE = re.compile(rb"//[#@]\s*sourceMappingURL=(\S+)")
# Deliberately only <a href="...">, not <script src>/<img src>/<link href>
# -- those are resources (already mined separately above), not a page
# author's own cross-reference to another site. An anchor link is a much
# better (if still imperfect) proxy for "someone chose to point at this
# other domain" than any embedded resource reference.
_ANCHOR_HREF_RE = re.compile(rb'<a\s[^>]*?href=["\']([^"\']+)["\']', re.IGNORECASE)

_MAX_MAP_BYTES = 3_000_000  # bound how much of a .map file gets regex-scanned


def _extract_hosts(text: str, root_domain: str) -> set[str]:
    found = set()
    for m in _HOSTNAME_RE.findall(text):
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
    """Out-of-scope hostnames linked via <a href> on this page -- the raw
    material for org-graph's crawl-link signal (see pipeline.py's
    _deep_round). Unfiltered by org_graph's own primary-domain check (the
    caller still owns that), but pre-filtered here against the known
    third-party and generic-web-noise blocklists, since otherwise almost
    every page would "find" facebook.com and google.com as sibling-domain
    candidates.
    """
    root_domain = normalize_name(root_domain)
    found: set[str] = set()
    for m in _ANCHOR_HREF_RE.findall(html[:500_000]):
        href = m.decode("utf-8", "ignore")
        host = _hostname_from_href(href, base_url)
        if not host or host == root_domain or host.endswith("." + root_domain):
            continue
        if is_known_third_party(host) or is_generic_web_noise(host):
            continue
        found.add(host)
    return found


@dataclass
class CrawlResult:
    hosts: set[str] = field(default_factory=set)
    pages_fetched: int = 0
    sourcemaps_checked: int = 0
    sourcemaps_found: int = 0
    sourcemap_hosts: set[str] = field(default_factory=set)
    # Out-of-scope hostnames found via <a href> on the crawled page(s) --
    # org-graph sibling-domain candidate material, kept separate from
    # `hosts` (in-scope subdomain hits) since it means something different
    # and needs its own repetition-based filtering before it's trusted
    # (see pipeline.py's _deep_round).
    external_links: set[str] = field(default_factory=set)
    # Tag-stripped body text of the main page, for content-similarity
    # scoring against org-graph sibling candidates (see core/textsim.py).
    # Not the JS/sourcemap text -- just what a visitor would actually read.
    text: str = ""

    @property
    def all_hosts(self) -> set[str]:
        return self.hosts | self.sourcemap_hosts


async def _fetch_sourcemap_hosts(
    client: httpx.AsyncClient, script_url: str, js_bytes: bytes, root_domain: str
) -> tuple[bool, bool, set[str]]:
    """Returns (attempted, map_existed, hosts).

    `attempted` is True whenever a request for a map was made at all (so
    callers can count "N scripts checked for a source map" even when none
    is found). `map_existed` is True only once a map was actually fetched
    (200 + non-empty body) -- separate from whether it yielded any
    in-scope hostnames, so "checked N, found M maps, 0 new hosts" can be
    told apart from "never actually found a map".
    """
    map_url: str | None = None
    m = _SOURCEMAP_COMMENT_RE.search(js_bytes[-2000:])
    if m:
        ref = m.group(1).decode("utf-8", "ignore").strip()
        if ref.startswith("data:"):
            return False, False, set()  # inline base64 map -- not worth decoding here
        if ref.startswith("http"):
            map_url = ref
        else:
            map_url = str(httpx.URL(script_url).join(ref))
    else:
        # Some servers still publish script.js.map even after the
        # referencing comment gets stripped by a build/minify step -- one
        # bounded extra request per script is cheap insurance for a real hit.
        map_url = script_url + ".map"

    try:
        resp = await client.get(map_url, timeout=8.0)
    except httpx.HTTPError:
        return True, False, set()
    if resp.status_code != 200 or not resp.content:
        return True, False, set()
    text = resp.content[:_MAX_MAP_BYTES].decode("utf-8", "ignore")
    return True, True, _extract_hosts(text, root_domain)


async def crawl_page(client: httpx.AsyncClient, base_url: str, root_domain: str) -> CrawlResult:
    result = CrawlResult()
    try:
        resp = await client.get(base_url, timeout=8.0, follow_redirects=True)
    except httpx.HTTPError:
        return result

    result.pages_fetched += 1
    body = resp.text
    result.hosts |= _extract_hosts(body, root_domain)
    result.external_links |= extract_external_links(resp.content, str(resp.url), root_domain)
    result.text = strip_html(resp.content)

    script_urls: list[str] = []
    for m in _SCRIPT_SRC_RE.findall(resp.content[:200000]):
        src = m.decode("utf-8", "ignore")
        if src.startswith("http"):
            script_urls.append(src)
        elif src.startswith("//"):
            script_urls.append("https:" + src)
        elif src.startswith("/"):
            script_urls.append(str(resp.url.join(src)))
    # same-origin / in-scope JS only, capped, to keep this a light touch
    in_scope_scripts = [u for u in script_urls if root_domain in u][:15]

    for script_url in in_scope_scripts:
        try:
            jsresp = await client.get(script_url, timeout=8.0)
        except httpx.HTTPError:
            continue
        js_bytes = jsresp.content
        result.hosts |= _extract_hosts(js_bytes[:500000].decode("utf-8", "ignore"), root_domain)

        attempted, map_existed, map_hosts = await _fetch_sourcemap_hosts(
            client, script_url, js_bytes, root_domain
        )
        if attempted:
            result.sourcemaps_checked += 1
            if map_existed:
                result.sourcemaps_found += 1
            result.sourcemap_hosts |= map_hosts

    return result
