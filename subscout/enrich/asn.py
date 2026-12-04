"""ASN / organization lookup with no API key.

Team Cymru's DNS-based whois (`origin.asn.cymru.com` / `origin6...`) needs
nothing but a DNS query, and `asn.cymru.com` resolves an ASN number to its
org name/country the same way -- both free, both keyless, both fast enough
to run per-IP during a scan.
"""

from __future__ import annotations

import ipaddress

from subscout.core.resolver import Resolver


def _reverse_v4(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


async def lookup_asn(resolver: Resolver, ip: str) -> tuple[int | None, str | None, str | None]:
    """Returns (asn, org, country). Any lookup failure yields (None, None, None)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, None, None

    if addr.version != 4:
        return None, None, None  # IPv6 origin lookups use a different Cymru zone; skip for now

    origin_query = f"{_reverse_v4(ip)}.origin.asn.cymru.com"
    txt = await resolver._safe_query(origin_query, "TXT")
    if not txt:
        return None, None, None
    raw = txt[0].text
    raw = raw.decode() if isinstance(raw, bytes) else raw
    # format: "ASN | prefix | country | registry | allocated"
    parts = [p.strip() for p in raw.split("|")]
    if not parts or not parts[0]:
        return None, None, None
    try:
        asn = int(parts[0].split(" ")[0])
    except ValueError:
        return None, None, None
    country = parts[2] if len(parts) > 2 else None

    org = None
    asn_txt = await resolver._safe_query(f"AS{asn}.asn.cymru.com", "TXT")
    if asn_txt:
        raw2 = asn_txt[0].text
        raw2 = raw2.decode() if isinstance(raw2, bytes) else raw2
        # format: "ASN | country | registry | allocated | AS name"
        bits = [p.strip() for p in raw2.split("|")]
        if len(bits) >= 5:
            org = bits[4]
    return asn, org, country
