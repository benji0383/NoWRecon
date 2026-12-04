"""Identify which organization actually answers for a host's IP, and
whether that's an edge/CDN/WAF hop or the real origin box.

Knowing this at a glance is the difference between "this is Cloudflare, the
real attack surface is somewhere else" and "this is the origin server
itself" when triaging a large host list -- previously the ASN lookup
(asn.py) only fed the PTR-sweep noise filter and was never surfaced to the
operator per host.
"""

from __future__ import annotations

from subscout.core.resolver import Resolver
from subscout.core.scope import Scope
from subscout.enrich.asn import lookup_asn

# Response headers that name the edge/CDN/WAF provider directly -- a
# stronger, more specific signal than the ASN org string alone (an ASN can
# say "Cloudflare, Inc." but a header like cf-ray proves THIS response
# actually passed through that provider's edge, not just that the IP
# happens to be numbered out of their range).
_EDGE_HEADER_HINTS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-amz-cf-id": "CloudFront",
    "x-akamai-transformed": "Akamai",
    "x-served-by": "Fastly",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Incapsula",
}


async def identify_infra(resolver: Resolver, ip: str, headers: dict[str, str] | None = None) -> str:
    """Best-effort one-line label, e.g. 'Cloudflare (edge)' or
    'origin -- DigitalOcean, LLC (AS14061)'. Never raises -- an ASN lookup
    failure just yields 'unknown org' rather than blowing up the finalize
    pass over one host.
    """
    edge_hint = None
    if headers:
        for header, name in _EDGE_HEADER_HINTS.items():
            if header in headers:
                edge_hint = name
                break

    asn, org, _country = await lookup_asn(resolver, ip)
    org_label = org or "unknown org"
    asn_label = f" (AS{asn})" if asn else ""

    if edge_hint:
        return f"{edge_hint} (edge){asn_label}"
    if Scope.is_shared_infra(org):
        return f"{org_label} (shared/CDN){asn_label}"
    return f"origin -- {org_label}{asn_label}"
