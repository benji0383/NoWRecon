"""Active, no-API-key techniques: dictionary brute force and AXFR.

These touch the target's own infrastructure (unlike the passive sources),
so they belong to `deep`/`active` modes, not `passive`.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import httpx

from subscout.sources.base import Source

DEFAULT_WORDLIST = Path(__file__).resolve().parent.parent.parent / "wordlists" / "common.txt"


def _transfer_zone(ip: str, domain: str) -> list[str]:
    """Blocking dnspython AXFR work, kept out of the asyncio event loop."""
    import dns.query
    import dns.zone

    zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=10, lifetime=15))
    names: list[str] = []
    for name, _node in zone.nodes.items():
        label = str(name)
        names.append(domain if label == "@" else f"{label}.{domain}")
    return names


def load_wordlist(path: Path | str = DEFAULT_WORDLIST) -> list[str]:
    path = Path(path)
    if not path.exists():
        return []
    words = []
    for line in path.read_text().splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            words.append(line)
    return words


class BruteforceSource(Source):
    """Yields candidates straight from a wordlist -- resolution/wildcard
    filtering happens downstream in the pipeline, not here. This class
    deliberately does no network I/O itself so it fits the `Source`
    interface used by passive sources without pretending to be passive.
    """

    name = "bruteforce"

    def __init__(self, wordlist_path: Path | str = DEFAULT_WORDLIST, levels: int = 1):
        super().__init__()
        self.words = load_wordlist(wordlist_path)
        self.levels = max(1, levels)

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        for word in self.words:
            yield f"{word}.{domain}"


class AxfrSource(Source):
    """Attempts a zone transfer against every NS for the domain.

    Almost always refused on a correctly configured server -- but when it
    isn't, it hands over the entire zone in one shot, so it's always worth
    a try and costs nothing (no API, no brute force volume).
    """

    name = "axfr"

    def __init__(self, resolver):
        super().__init__()
        self._resolver = resolver

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        import dns.exception
        import dns.query
        import dns.zone

        dns_result = await self._resolver.resolve(domain)
        for ns in dns_result.ns:
            ns_ips = await self._resolver.resolve_a_aaaa(ns)
            for ip in ns_ips:
                try:
                    names = await asyncio.to_thread(_transfer_zone, ip, domain)
                except (dns.exception.DNSException, OSError, ConnectionError, EOFError) as exc:
                    self.last_error = f"AXFR refused/failed on {ns} ({ip}): {exc}"
                    continue
                for name in names:
                    yield name
