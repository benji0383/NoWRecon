from __future__ import annotations

import httpx
import pytest

from subscout.enrich.buckets import _response_confirms_bucket, guess_candidates
from subscout.sources.base import Source


def response(status: int, body: str = "", headers: dict | None = None) -> httpx.Response:
    return httpx.Response(status, text=body, headers=headers or {})


def test_bucket_generic_403_is_not_a_confirmed_hit():
    assert _response_confirms_bucket(response(403, "Access denied by edge firewall"), "s3")[0] is False


def test_bucket_provider_access_denied_is_confirmed_but_not_public():
    ok, public, _ = _response_confirms_bucket(
        response(403, "<Error><Code>AccessDenied</Code></Error>"), "s3"
    )
    assert ok is True
    assert public is False


def test_bucket_public_200_is_confirmed_and_public():
    assert _response_confirms_bucket(response(200, "<ListBucketResult/>"), "gcs")[:2] == (True, True)


def test_bucket_candidates_prioritize_root_brand():
    names = guess_candidates("example.com", {"api", "assets"}, max_candidates=3)
    assert names == ["example", "example-assets", "example-static"]


class DummySource(Source):
    name = "dummy"

    async def enumerate(self, domain, client):
        if False:
            yield domain


@pytest.mark.asyncio
async def test_source_retries_transient_server_error():
    calls = 0

    async def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, request=request)
        return httpx.Response(200, text="ok", request=request)

    source = DummySource()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await source._get(client, "https://unit.test")
    assert result is not None
    assert result.text == "ok"
    assert calls == 2
