"""Per-key (in practice: per-target-IP) rate limiting.

Every semaphore in this project so far is a GLOBAL budget -- `_http_sem`,
`_resolve_sem`, `_port_sem` all cap how much of the whole scan's traffic is
in flight at once, but say nothing about how that traffic is distributed
across destinations. That's fine as long as candidates spread across many
different IPs, but it breaks down in exactly the cases this tool creates on
purpose: vhost probing fires many different Host headers at a small set of
IPs, and plenty of real targets put several subdomains on one non-CDN'd
origin server. A scan that stays comfortably under its global concurrency
cap can still put far more simultaneous/rapid load on ONE origin than it
ever intended to -- this is the one place "speeding things up" needs active
care rather than just raising a number, since the thing being protected
isn't this tool's own concurrency budget, it's whatever's actually
listening on the other end.

PerKeyRateLimiter hands out an independent (small) concurrency + rate
budget per key, created lazily the first time that key is seen. Used with
an IP address as the key, it means "no more than N requests in flight, and
no more than R/sec, against any single IP" -- regardless of how many
different hostnames happen to resolve to it or how much headroom the
scan's global semaphores still have.
"""

from __future__ import annotations

import asyncio
import time


class PerKeyRateLimiter:
    def __init__(self, rate_per_sec: float = 5.0, concurrency: int = 2):
        self._interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._concurrency = concurrency
        self._sems: dict[str, asyncio.Semaphore] = {}
        self._next_slot: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        # Guards creation of a new key's state only -- not the per-key
        # wait/acquire itself, so different keys never block each other.
        self._create_lock = asyncio.Lock()

    async def _ensure_key(self, key: str) -> None:
        if key in self._sems:
            return
        async with self._create_lock:
            if key not in self._sems:
                self._sems[key] = asyncio.Semaphore(self._concurrency)
                self._next_slot[key] = 0.0
                self._locks[key] = asyncio.Lock()

    async def acquire(self, key: str) -> None:
        await self._ensure_key(key)
        await self._sems[key].acquire()
        if self._interval <= 0:
            return
        async with self._locks[key]:
            now = time.monotonic()
            start = max(now, self._next_slot[key])
            self._next_slot[key] = start + self._interval
            delay = start - now
        if delay > 0:
            await asyncio.sleep(delay)

    def release(self, key: str) -> None:
        self._sems[key].release()

    def limit(self, key: str) -> "_PerKeyGuard":
        return _PerKeyGuard(self, key)


class _PerKeyGuard:
    """Async context manager so call sites read `async with limiter.limit(ip):`
    instead of a manual try/finally around acquire/release.
    """

    def __init__(self, limiter: PerKeyRateLimiter, key: str):
        self._limiter = limiter
        self._key = key

    async def __aenter__(self) -> "_PerKeyGuard":
        await self._limiter.acquire(self._key)
        return self

    async def __aexit__(self, *exc_info) -> None:
        self._limiter.release(self._key)
