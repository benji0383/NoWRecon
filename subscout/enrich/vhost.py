"""Virtual-host probing: send a Host header the DNS never confirmed and see
if the server answers differently than it does for a nonsense Host.

Only meaningful against an IP we already believe belongs to the target
(i.e. `Scope.is_shared_infra` said no) -- on CDN/shared-hosting IPs this
would just discover thousands of unrelated tenants, which is exactly the
noise the user asked to avoid.
"""

from __future__ import annotations

import hashlib
import ipaddress
import random
import string

import httpx


def _fingerprint(status: int, body: bytes) -> str:
    return f"{status}:{hashlib.md5(body[:4096]).hexdigest()}"


def _format_host_for_url(ip: str) -> str:
    """IPv6 literals need square brackets in a URL authority
    (https://[::1]:443/), otherwise the address's own colons get parsed as
    the port separator -- which is exactly the 'Invalid port' crash this
    was hit by on a target with an AAAA record.
    """
    try:
        if ipaddress.ip_address(ip).version == 6:
            return f"[{ip}]"
    except ValueError:
        pass
    return ip


async def _probe_host(client: httpx.AsyncClient, ip: str, host: str, port: int, scheme: str) -> tuple[int, bytes] | None:
    url = f"{scheme}://{_format_host_for_url(ip)}:{port}/"
    try:
        resp = await client.get(
            url,
            headers={"Host": host},
            timeout=6.0,
            extensions={"sni_hostname": host} if scheme == "https" else {},
        )
    except httpx.HTTPError:
        return None
    return resp.status_code, resp.content


async def baseline_fingerprint(
    client: httpx.AsyncClient, ip: str, port: int, scheme: str
) -> str | None:
    """Response fingerprint for a Host header that cannot possibly be
    configured on this server -- this is the 'default vhost' signature we
    filter real guesses against.
    """
    nonsense = "".join(random.choices(string.ascii_lowercase, k=20)) + ".invalid"
    result = await _probe_host(client, ip, nonsense, port, scheme)
    if result is None:
        return None
    return _fingerprint(*result)


async def probe_candidate(
    client: httpx.AsyncClient,
    ip: str,
    candidate_host: str,
    port: int,
    scheme: str,
    baseline: str | None,
) -> bool:
    """True if `candidate_host` gets a response distinct from the default
    vhost on this IP -- i.e. the server actually recognizes that name.
    """
    result = await _probe_host(client, ip, candidate_host, port, scheme)
    if result is None:
        return False
    fp = _fingerprint(*result)
    return baseline is None or fp != baseline
