"""Resolver tests against a mocked aiodns backend -- no real network calls.

Requires `aiodns` to be installed to even import `subscout.core.resolver`
(it's a hard dependency of that module), so these only run once
`pip install -r requirements.txt` has been done.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from subscout.core.resolver import DnsResult, Resolver, parent_zone


def test_parent_zone():
    assert parent_zone("api.dev.example.com") == "dev.example.com"
    assert parent_zone("example.com") == "com"
    assert parent_zone("com") is None


class _FakeAns:
    def __init__(self, host):
        self.host = host


@pytest.mark.asyncio
async def test_wildcard_detected_and_filters_candidate():
    resolver = Resolver(nameservers=["127.0.0.1"])  # never actually contacted, we patch the query
    wildcard_ip = {"10.0.0.99"}

    async def fake_resolve_a_aaaa(name: str):
        # every name under dev.example.com resolves to the same catch-all IP
        if name.endswith(".dev.example.com"):
            return set(wildcard_ip)
        return set()

    with patch.object(resolver, "resolve_a_aaaa", side_effect=fake_resolve_a_aaaa):
        is_wc = await resolver.is_wildcard_answer("random123.dev.example.com", wildcard_ip)
        assert is_wc is True

        # a genuinely different IP under the same wildcard zone is NOT a wildcard match
        is_wc2 = await resolver.is_wildcard_answer("real.dev.example.com", {"1.2.3.4"})
        assert is_wc2 is False


@pytest.mark.asyncio
async def test_no_wildcard_zone_returns_false():
    resolver = Resolver(nameservers=["127.0.0.1"])

    async def fake_resolve_a_aaaa(name: str):
        return set()  # nothing resolves -- no wildcard anywhere

    with patch.object(resolver, "resolve_a_aaaa", side_effect=fake_resolve_a_aaaa):
        is_wc = await resolver.is_wildcard_answer("api.example.com", {"1.2.3.4"})
        assert is_wc is False


@pytest.mark.asyncio
async def test_wildcard_cache_only_probes_each_zone_once():
    resolver = Resolver(nameservers=["127.0.0.1"])
    calls = []

    async def fake_resolve_a_aaaa(name: str):
        calls.append(name)
        return {"10.0.0.99"}

    with patch.object(resolver, "resolve_a_aaaa", side_effect=fake_resolve_a_aaaa):
        await resolver.wildcard_ips("dev.example.com")
        await resolver.wildcard_ips("dev.example.com")
        # 3 probe samples on the first call, zero on the second (cached)
        assert len(calls) == 3


@pytest.mark.asyncio
async def test_concurrent_wildcard_callers_share_pending_probe():
    resolver = Resolver(nameservers=["127.0.0.1"])
    started = asyncio.Event()
    release = asyncio.Event()

    async def fake_resolve_a_aaaa(_name: str):
        started.set()
        await release.wait()
        return {"10.0.0.99"}

    with patch.object(resolver, "resolve_a_aaaa", side_effect=fake_resolve_a_aaaa):
        first = asyncio.create_task(resolver.wildcard_ips("dev.example.com"))
        await started.wait()
        second = asyncio.create_task(resolver.wildcard_ips("dev.example.com"))
        release.set()
        assert await first == {"10.0.0.99"}
        assert await second == {"10.0.0.99"}
