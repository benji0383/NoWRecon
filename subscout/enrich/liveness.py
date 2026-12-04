"""Confirm every open HTTP(S)-looking port with a real GET.

An earlier version of this stopped at the first HTTP(S) port that
answered, which hid every other live front end on the same host (an admin
panel on 8080 right next to the real site on 443, say). This takes the
open-port map from portscan.py's `discover_open_ports` and fires a GET at
every port in it that's a candidate HTTP(S) port, concurrently -- so a host
with three different web front ends on three different ports gets all
three reported, each with its own status, title, and headers+body tech
fingerprint, not just the first one found.
"""

from __future__ import annotations

import asyncio
import re

import httpx

from subscout.core.models import HttpProfile
from subscout.enrich.portscan import HTTP_PORTS
from subscout.enrich.techstack import fingerprint as fingerprint_tech

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Enough for a <head> plus a meaningful chunk of body for tech fingerprinting
# (meta generator tags, CMS asset paths, framework markers) without hauling
# a whole page across the wire for every port on every host.
_MAX_BODY_BYTES = 200_000


async def probe_http_port(client: httpx.AsyncClient, host_name: str, port: int, get=None) -> HttpProfile | None:
    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{host_name}" if port in (80, 443) else f"{scheme}://{host_name}:{port}"
    get = get or client.get
    try:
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

    body = resp.content[:_MAX_BODY_BYTES]
    m = _TITLE_RE.search(body[:20000])
    if m:
        profile.title = m.group(1).decode("utf-8", "ignore").strip()[:200]

    # Full headers+body fingerprint (versions kept, CMS/body signatures
    # included) -- a strict superset of http_probe.py's quick header-only
    # hints, since this is the dedicated final pass, not an opportunistic
    # probe mid-crawl.
    profile.technologies = fingerprint_tech(profile.headers, body)
    return profile


async def check_liveness(
    client: httpx.AsyncClient, host_name: str, open_ports: dict[int, str], get=None
) -> dict[int, HttpProfile]:
    """For every port in `open_ports` that's a candidate HTTP(S) port
    (per portscan.HTTP_PORTS), fires a real GET, concurrently. Returns
    {port: HttpProfile} only for ports that actually answered as HTTP --
    a port that's open but doesn't speak HTTP (e.g. SSH squatting on 8080)
    just isn't in the result, and stays a plain TCP hit in `open_ports`.
    """
    candidates = [p for p in open_ports if p in HTTP_PORTS]
    if not candidates:
        return {}

    async def probe_one(port: int) -> tuple[int, HttpProfile] | None:
        profile = await probe_http_port(client, host_name, port, get=get)
        return (port, profile) if profile else None

    results = await asyncio.gather(*(probe_one(p) for p in candidates))
    return {p: profile for r in results if r for p, profile in [r]}
