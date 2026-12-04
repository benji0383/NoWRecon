"""NSEC zone walking.

A DNSSEC-signed zone that uses NSEC (not the far more common NSEC3) proves
a name doesn't exist by returning an NSEC record naming the next REAL name
in the zone, in canonical sort order. Walking that chain -- starting at the
zone apex and repeatedly querying just past the last name found -- lists
every name in the zone directly off the authoritative server, no brute
force or wordlist involved: the single best-case result "touching the
org's own NS" can produce (see the AXFR source for the other one).

This only pays off when:
  - the zone is DNSSEC-signed, AND
  - it uses NSEC rather than NSEC3 (NSEC3 hashes owner names specifically
    to defeat this -- cracking those hashes is a different, much heavier
    technique this module does not attempt).

`detect()` is the cheap, safe, always-worth-running half: one query for an
almost-certainly-nonexistent name, reading back whatever denial-of-
existence record type (if any) comes back in the AUTHORITY section --
'nsec', 'nsec3', or 'none'. `walk_zone()` is the actual enumeration, opt-in
(--nsec-walk) since it's many sequential queries against the target's own
NS, and is flagged experimental here: written to the DNSSEC/NSEC spec and
the well-known technique other tools (ldns-walk, nsec3walker) use, but not
exercised against a live NSEC-signed zone from inside this sandbox (no
network access here) -- verify a walk's results independently the first
few times before trusting them blind.
"""

from __future__ import annotations

import asyncio

from subscout.core.models import normalize_name

_TIMEOUT = 4.0
# Backstop against a malformed/hostile reply looping forever -- a real
# walk terminates on its own once the chain wraps back to the start.
_MAX_STEPS = 5000


def _query_sync(nameserver_ip: str, qname: str):
    import dns.exception
    import dns.message
    import dns.query
    import dns.rdatatype

    try:
        q = dns.message.make_query(qname, dns.rdatatype.A, want_dnssec=True)
        return dns.query.udp(q, nameserver_ip, timeout=_TIMEOUT)
    except (dns.exception.DNSException, OSError, ConnectionError):
        return None


def _covering_nsec_next(response) -> str | None:
    """The "next owner name" field off the first NSEC record in the
    AUTHORITY section of a response, or None if there isn't one.
    """
    import dns.rdatatype

    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            for rr in rrset:
                return normalize_name(str(rr.next))
    return None


async def detect(nameserver_ip: str, zone: str) -> str:
    """Returns 'nsec', 'nsec3', or 'none' from a single query for an
    almost-certainly-nonexistent name under `zone`.
    """
    import dns.rdatatype

    zone = normalize_name(zone)
    probe = f"subscout-nsec-probe-{abs(hash(zone)) % 100000}.{zone}"
    loop = asyncio.get_running_loop()
    resp = await loop.run_in_executor(None, _query_sync, nameserver_ip, probe)
    if resp is None:
        return "none"
    rtypes = {rrset.rdtype for rrset in resp.authority}
    if dns.rdatatype.NSEC in rtypes:
        return "nsec"
    if dns.rdatatype.NSEC3 in rtypes:
        return "nsec3"
    return "none"


async def walk_zone(nameserver_ip: str, zone: str, max_steps: int = _MAX_STEPS) -> set[str]:
    """Walks the NSEC chain for `zone`, returning every in-scope hostname
    found. Experimental -- see module docstring. Safe to call speculatively
    (never raises; an unusable/unreachable server just yields an empty set).
    """
    zone = normalize_name(zone)
    found: set[str] = set()
    loop = asyncio.get_running_loop()

    chain_start: str | None = None
    current = zone
    for _ in range(max_steps):
        # A label that sorts before anything real (NUL byte) guarantees an
        # NXDOMAIN whose covering NSEC record is the one for `current`
        # itself, whose "next" field names the next real name after it --
        # the standard technique other NSEC-walking tools use.
        probe = "\x00." + current
        resp = await loop.run_in_executor(None, _query_sync, nameserver_ip, probe)
        if resp is None:
            break
        next_name = _covering_nsec_next(resp)
        if not next_name:
            break

        if chain_start is None:
            chain_start = next_name
        elif next_name in (chain_start, zone):
            break  # wrapped back to the start -- the whole chain is covered

        if next_name == zone or next_name.endswith("." + zone):
            found.add(next_name)
        else:
            # Left the zone entirely -- some servers' NSEC chains run past
            # the apex into parent/sibling delegation glue. Nothing more
            # to learn by continuing in that direction.
            break

        current = next_name

    return found
