"""Pipeline-level tests with every network-touching piece mocked out.

Like test_resolver.py, importing `subscout.core.pipeline` pulls in aiodns
and httpx transitively, so this only runs once dependencies are installed.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from subscout.core.models import Confidence
from subscout.core.pipeline import HostRegistry, Mode, Pipeline
from subscout.core.resolver import DnsResult


def test_host_registry_merges_evidence_not_duplicates():
    reg = HostRegistry()
    reg.record_candidate("API.example.com.", "crtsh", "enumerate")
    reg.record_candidate("api.example.com", "wayback", "enumerate")
    assert len(reg.all()) == 1
    host = reg.get_or_create("api.example.com")
    assert host.sources() == {"crtsh", "wayback"}


@pytest.mark.asyncio
async def test_resolve_host_marks_wildcard_and_excludes_from_results():
    pipeline = Pipeline(domain="example.com", mode=Mode.PASSIVE)
    host = pipeline.registry.record_candidate("random.dev.example.com", "bruteforce", "enumerate")

    fake_result = DnsResult(name=host.name, a={"10.0.0.99"})
    fake_result.exists = True

    with patch.object(pipeline.resolver, "resolve", AsyncMock(return_value=fake_result)), patch.object(
        pipeline.resolver, "is_wildcard_answer", AsyncMock(return_value=True)
    ):
        await pipeline._resolve_host(host)

    assert host.resolved is True
    assert host.is_wildcard_match is True
    assert "wildcard" in host.tags
    assert host not in pipeline.hosts()  # filtered out of the final result set


@pytest.mark.asyncio
async def test_resolve_host_confirmed_when_multiple_sources():
    pipeline = Pipeline(domain="example.com", mode=Mode.PASSIVE)
    host = pipeline.registry.record_candidate("api.example.com", "crtsh", "enumerate")
    host.add_evidence(type(host.evidence[0])(source="wayback", method="enumerate"))

    fake_result = DnsResult(name=host.name, a={"1.2.3.4"})
    fake_result.exists = True

    with patch.object(pipeline.resolver, "resolve", AsyncMock(return_value=fake_result)), patch.object(
        pipeline.resolver, "is_wildcard_answer", AsyncMock(return_value=False)
    ):
        await pipeline._resolve_host(host)

    assert host.confidence == Confidence.CONFIRMED
    assert host in pipeline.hosts()


@pytest.mark.asyncio
async def test_resolve_host_likely_when_only_bruteforce():
    pipeline = Pipeline(domain="example.com", mode=Mode.PASSIVE)
    host = pipeline.registry.record_candidate("guess.example.com", "bruteforce", "enumerate")

    fake_result = DnsResult(name=host.name, a={"1.2.3.4"})
    fake_result.exists = True

    with patch.object(pipeline.resolver, "resolve", AsyncMock(return_value=fake_result)), patch.object(
        pipeline.resolver, "is_wildcard_answer", AsyncMock(return_value=False)
    ):
        await pipeline._resolve_host(host)

    assert host.confidence == Confidence.LIKELY
