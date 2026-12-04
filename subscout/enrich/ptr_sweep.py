"""Deep-mode PTR sweep: reverse-resolve the /24 around a discovered IP,
keep only names that are forward-confirmed and in scope.

Skipped entirely when the IP's ASN looks like shared hosting/CDN (per
`Scope.is_shared_infra`) -- sweeping Cloudflare's /24 would return the PTR
records of thousands of unrelated customers, not the target's own hosts.
"""

from __future__ import annotations

import asyncio

from subscout.core.resolver import Resolver
from subscout.core.scope import Scope
from subscout.enrich.asn import lookup_asn


async def ptr_sweep(
    resolver: Resolver,
    scope: Scope,
    origin_ip: str,
    concurrency: int = 20,
    *,
    asn_org: str | None = None,
    asn_checked: bool = False,
) -> set[str]:
    if not asn_checked:
        _asn, asn_org, _country = await lookup_asn(resolver, origin_ip)
    if Scope.is_shared_infra(asn_org):
        return set()

    targets = scope.ptr_scan_targets(origin_ip)
    sem = asyncio.Semaphore(concurrency)
    accepted: set[str] = set()

    async def handle(ip: str) -> None:
        async with sem:
            names = await resolver.ptr(ip)
        for name in names:
            if not scope.in_scope_name(name):
                continue
            forward_ips = await resolver.resolve_a_aaaa(name)
            if scope.accept_ptr_result(name, origin_ip, forward_ips):
                accepted.add(name)

    await asyncio.gather(*(handle(ip) for ip in targets))
    return accepted
