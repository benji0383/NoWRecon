"""HTTP(S) probing: status, title, server header, redirect chain, favicon
hash, and a light header-based technology fingerprint -- no third-party
signature DB, just the handful of headers that reliably give something
away for free.
"""

from __future__ import annotations

import hashlib
import re

import httpx

from subscout.core.models import HttpProfile

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_TECH_HEADER_HINTS = {
    "x-powered-by": lambda v: {v.split("/")[0].strip()},
    "server": lambda v: {v.split("/")[0].strip()},
    "x-drupal-cache": lambda _v: {"Drupal"},
    "x-generator": lambda v: {v.strip()},
    "x-aspnet-version": lambda _v: {"ASP.NET"},
    "x-amz-cf-id": lambda _v: {"CloudFront"},
    "cf-ray": lambda _v: {"Cloudflare"},
}


async def probe(
    client: httpx.AsyncClient,
    host: str,
    scheme: str,
    port: int,
    get=None,
) -> HttpProfile | None:
    base = f"{scheme}://{host}" if port in (80, 443) else f"{scheme}://{host}:{port}"
    get = get or client.get
    try:
        # Do not silently fingerprint an off-scope redirect destination as
        # though it belonged to `host`.
        resp = await get(base, timeout=8.0, follow_redirects=False)
    except httpx.HTTPError:
        return None

    profile = HttpProfile(url=base, status=resp.status_code)
    profile.content_length = len(resp.content)
    profile.server = resp.headers.get("server")
    profile.headers = {k.lower(): v for k, v in resp.headers.items()}
    profile.redirect_chain = [str(r.url) for r in resp.history] + (
        [str(resp.url)] if resp.history else []
    )

    m = _TITLE_RE.search(resp.content[:20000])
    if m:
        profile.title = m.group(1).decode("utf-8", "ignore").strip()[:200]

    techs: set[str] = set()
    for header, extractor in _TECH_HEADER_HINTS.items():
        value = resp.headers.get(header)
        if value:
            techs |= extractor(value)
    profile.technologies = techs

    try:
        fav = await get(f"{base}/favicon.ico", timeout=5.0, follow_redirects=False)
        if fav.status_code == 200 and fav.content:
            profile.favicon_hash = hashlib.md5(fav.content).hexdigest()
    except httpx.HTTPError:
        pass

    return profile
