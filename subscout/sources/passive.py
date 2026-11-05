"""Passive, no-API-key sources.

Each of these is a free public endpoint. They're flaky by nature (format
changes, rate limits, occasional downtime) so every one is isolated: a
failure here only shows up as `last_error` and an empty yield, never an
exception that kills the run.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator

import httpx

from subscout.core.models import normalize_name
from subscout.sources.base import Source

_HOSTNAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


def _extract_candidates(text: str, domain: str) -> set[str]:
    """Pull anything hostname-shaped ending in the target domain out of free text."""
    found = set()
    for m in _HOSTNAME_RE.findall(text.lower()):
        name = normalize_name(m)
        if name == domain or name.endswith("." + domain):
            found.add(name)
    return found


class CrtShSource(Source):
    """Certificate Transparency via crt.sh. Usually the single richest free source."""

    name = "crtsh"
    timeout = 30.0

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://crt.sh/?q={domain}&output=json"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            rows = resp.json()
        except (ValueError, json.JSONDecodeError):
            # crt.sh sometimes streams NDJSON-ish broken output under load
            rows = []
            for line in resp.text.splitlines():
                line = line.strip().rstrip(",")
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for row in rows:
            name_value = row.get("name_value", "")
            for raw in name_value.split("\n"):
                raw = raw.strip()
                if raw:
                    yield normalize_name(raw)
            common_name = row.get("common_name")
            if common_name:
                yield normalize_name(common_name)


class CertSpotterSource(Source):
    """certspotter.com free, keyless CT search endpoint."""

    name = "certspotter"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = (
            "https://api.certspotter.com/v1/issuances"
            f"?domain={domain}&include_subdomains=true&expand=dns_names"
        )
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            rows = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for row in rows:
            for dns_name in row.get("dns_names", []):
                yield normalize_name(dns_name)


class WaybackSource(Source):
    """Hostnames seen in Wayback Machine's URL index (CDX API)."""

    name = "wayback"
    timeout = 30.0

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = (
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=100000"
        )
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            rows = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for row in rows[1:]:  # first row is the header ["original"]
            if not row:
                continue
            raw_url = row[0]
            host = httpx.URL(raw_url).host
            if host:
                yield normalize_name(host)


class OtxSource(Source):
    """AlienVault OTX passive DNS -- free, no key needed for this endpoint."""

    name = "otx"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for entry in data.get("passive_dns", []):
            hostname = entry.get("hostname")
            if hostname:
                yield normalize_name(hostname)


class HackerTargetSource(Source):
    """hackertarget.com free hostsearch endpoint (small daily limit, no key)."""

    name = "hackertarget"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
        resp = await self._get(client, url)
        if resp is None:
            return
        text = resp.text
        if "error" in text.lower() or "API count exceeded" in text:
            self.last_error = text.strip()[:200]
            return
        for line in text.splitlines():
            host = line.split(",")[0].strip()
            if host:
                yield normalize_name(host)


class RapidDnsSource(Source):
    """rapiddns.io sameip/subdomain HTML scraping fallback (no official API)."""

    name = "rapiddns"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://rapiddns.io/subdomain/{domain}?full=1"
        resp = await self._get(client, url)
        if resp is None:
            return
        for name in _extract_candidates(resp.text, domain):
            yield name


class AnubisSource(Source):
    """jldc.me Anubis DB -- free JSON list of known subdomains."""

    name = "anubis"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://jldc.me/anubis/subdomains/{domain}"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            rows = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for row in rows:
            yield normalize_name(row)


class UrlscanSource(Source):
    """urlscan.io public search -- free, rate-limited without a key."""

    name = "urlscan"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for result in data.get("results", []):
            page = result.get("page", {})
            for key in ("domain", "apexDomain"):
                host = page.get(key)
                if host:
                    yield normalize_name(host)


class BufferOverSource(Source):
    """dns.bufferover.run free passive-DNS endpoint, no key."""

    name = "bufferover"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://dns.bufferover.run/dns?q=.{domain}"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for key in ("FDNS_A", "RDNS"):
            for row in data.get(key) or []:
                # Rows look like "ip,hostname" -- the hostname is whatever
                # comes after the last comma.
                host = row.rsplit(",", 1)[-1].strip()
                if host:
                    yield normalize_name(host)


class ThreatMinerSource(Source):
    """threatminer.org free passive-DNS/subdomain endpoint, no key."""

    name = "threatminer"

    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        url = f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=5"
        resp = await self._get(client, url)
        if resp is None:
            return
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            return
        for host in data.get("results") or []:
            if host:
                yield normalize_name(host)


ALL_PASSIVE_SOURCES = [
    CrtShSource,
    CertSpotterSource,
    WaybackSource,
    OtxSource,
    HackerTargetSource,
    RapidDnsSource,
    AnubisSource,
    UrlscanSource,
    BufferOverSource,
    ThreatMinerSource,
]
