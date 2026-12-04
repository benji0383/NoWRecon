"""Common interface for all enumeration sources.

Every source is a small async generator plugin: given a root domain, yield
candidate hostnames (not yet resolved, not yet deduped -- the pipeline does
that). A source that fails or times out must not take the whole run down
with it, so the pipeline always wraps `enumerate()` in its own error
boundary; sources themselves should still catch what they can and simply
yield nothing on failure, leaving a note in `self.last_error` for the
run report.
"""

from __future__ import annotations

import abc
import asyncio
import random
from collections.abc import AsyncIterator

import httpx

USER_AGENT = "subscout/0.1 (+https://github.com/; recon tool, respects robots/rate-limits)"

# A handful of common, current-looking real-browser UAs -- picking ONE of
# these for the whole run (not rotating per-request) is enough to stop
# "subscout/0.1" itself from being the thing a target's WAF/logs flag on,
# without pretending to be a different browser on every single request
# (which would need per-call header overrides threaded through every
# source/enrich module, for a benefit that's mostly cosmetic anyway).
_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]


def pick_user_agent(custom: str | None = None, randomize: bool = False) -> str:
    """Resolves what User-Agent the whole run should use: an explicit
    `custom` string wins outright, `randomize` picks one real-browser UA
    out of `_UA_POOL` for this run, and the default is subscout's own
    (honest, identifiable) UA string.
    """
    if custom:
        return custom
    if randomize:
        return random.choice(_UA_POOL)
    return USER_AGENT


class Source(abc.ABC):
    name: str = "base"
    requires_api_key: bool = False
    timeout: float = 15.0

    def __init__(self):
        self.last_error: str | None = None

    @abc.abstractmethod
    async def enumerate(self, domain: str, client: httpx.AsyncClient) -> AsyncIterator[str]:
        """Yield raw candidate hostnames for `domain`. Not deduped/validated."""
        if False:  # pragma: no cover - makes this an async generator for subclasses
            yield ""

    async def _get(self, client: httpx.AsyncClient, url: str, **kwargs) -> httpx.Response | None:
        """GET with bounded retries for transient network/server failures.

        Permanent client errors (notably 403) are reported immediately instead
        of hammering a service that has explicitly denied the request.
        """
        attempts = 3
        for attempt in range(attempts):
            try:
                resp = await client.get(url, timeout=self.timeout, **kwargs)
                if resp.status_code == 429 or resp.status_code in (500, 502, 503, 504):
                    if attempt < attempts - 1:
                        retry_after = resp.headers.get("Retry-After")
                        try:
                            delay = min(float(retry_after), 8.0) if retry_after else (0.8 * (2 ** attempt))
                        except ValueError:
                            delay = 0.8 * (2 ** attempt)
                        await asyncio.sleep(delay)
                        continue
                resp.raise_for_status()
                self.last_error = None
                return resp
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                self.last_error = f"HTTP {status} (access denied / client error; no retry)" if status == 403 else f"HTTP {status} (after {attempt + 1} attempt(s))"
                if status in (429, 500, 502, 503, 504) and attempt < attempts - 1:
                    await asyncio.sleep(0.8 * (2 ** attempt))
                    continue
                return None
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                self.last_error = f"{type(exc).__name__}: {exc} (attempt {attempt + 1}/{attempts})"
                if attempt < attempts - 1:
                    await asyncio.sleep(0.6 * (2 ** attempt))
                    continue
                return None
            except httpx.HTTPError as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                return None
        return None


def _http2_available() -> bool:
    try:
        import h2  # noqa: F401
        return True
    except ImportError:
        return False


def make_client(user_agent: str | None = None) -> httpx.AsyncClient:
    # http2 is a nice-to-have (some sources respond faster/more reliably over
    # it), but the optional 'h2' package isn't always present depending on
    # how requirements.txt was installed -- degrade to HTTP/1.1 instead of
    # crashing the whole run over it.
    return httpx.AsyncClient(
        headers={"User-Agent": user_agent or USER_AGENT},
        follow_redirects=True,
        http2=_http2_available(),
    )
