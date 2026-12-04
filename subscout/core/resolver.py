"""Async DNS resolver: pool of public resolvers, retries, rate limiting,
and per-zone wildcard detection.

Wildcard DNS is the single biggest source of garbage in subdomain
enumeration -- if `*.dev.example.com` resolves to some catch-all IP, naive
brute force will "find" thousands of fake subdomains. We detect it at
*every* zone level we touch (not just the root), cache the result per zone,
and filter candidates whose answer matches the wildcard answer.
"""

from __future__ import annotations

import asyncio
import random
import string
import time
from dataclasses import dataclass, field

import aiodns

DEFAULT_RESOLVERS = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222",
]

_RDTYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


def _random_label(n: int = 14) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def parent_zone(name: str) -> str | None:
    """Strip the leftmost label. 'api.dev.example.com' -> 'dev.example.com'."""
    parts = name.split(".", 1)
    return parts[1] if len(parts) > 1 else None


@dataclass
class DnsResult:
    name: str
    a: set[str] = field(default_factory=set)
    aaaa: set[str] = field(default_factory=set)
    cname: list[str] = field(default_factory=list)  # chain, closest first
    mx: set[str] = field(default_factory=set)
    ns: set[str] = field(default_factory=set)
    txt: set[str] = field(default_factory=set)
    exists: bool = False  # True if ANY record type returned data / NOERROR

    @property
    def ips(self) -> set[str]:
        return self.a | self.aaaa


class RateLimiter:
    """Simple token-bucket limiter shared across all lookups for one resolver pool."""

    def __init__(self, rate_per_sec: float):
        self._interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next_slot = 0.0

    async def wait(self) -> None:
        if self._interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            start = max(now, self._next_slot)
            self._next_slot = start + self._interval
            delay = start - now
        if delay > 0:
            await asyncio.sleep(delay)


class Resolver:
    """Async resolver backed by aiodns, with rotation, backoff and wildcard filtering."""

    def __init__(
        self,
        nameservers: list[str] | None = None,
        concurrency: int = 40,
        rate_per_sec: float = 200.0,
        timeout: float = 3.0,
        retries: int = 2,
    ):
        # 200/sec is still conservative for a pool of major public resolvers
        # (1.1.1.1, 8.8.8.8, 9.9.9.9, etc. each handle vastly more than this
        # routinely) but cuts way down on self-inflicted slowness: a 60/sec
        # cap turns a modest permutation round (a few thousand candidates x
        # 6 record types each) into 5-10+ minutes of otherwise-idle waiting,
        # as seen scanning zonetransfer.me (4932 permutations -> 494s at the
        # old limit).
        #
        # concurrency/rate_per_sec are PER-RESOLVER budgets, not shared
        # across the whole pool: each of the N nameservers below gets its
        # own independent Semaphore + RateLimiter. One shared pair would
        # mean round-robin fan-out just spreads a single budget across N
        # servers instead of actually using all of them -- splitting it per
        # resolver is what lets the round-robin pool's total throughput
        # scale with the pool size (~Nx) instead of being capped at one
        # server's worth of budget regardless of how many back it.
        self.nameservers = nameservers or DEFAULT_RESOLVERS
        self._timeout = timeout
        self._retries = retries
        self._sems = [asyncio.Semaphore(concurrency) for _ in self.nameservers]
        self._limiters = [RateLimiter(rate_per_sec) for _ in self.nameservers]
        # aiodns.DNSResolver grabs the running event loop at construction time,
        # so these are built lazily on first use from inside async methods
        # instead of here -- building them eagerly breaks under asyncio.run()
        # (and newer Python's stricter get_event_loop()) when `Resolver()` is
        # constructed before the loop exists, e.g. in a CLI's sync setup code.
        self._resolvers: list[aiodns.DNSResolver | None] = [None] * len(self.nameservers)
        self._rr_index = 0
        self._wildcard_cache: dict[str, set[str]] = {}
        # A wildcard probe can be relatively expensive (three random names,
        # each with A + AAAA).  More importantly, an empty set is a valid
        # finished result, so it cannot also be used as an "in progress"
        # sentinel: concurrent callers would otherwise mistake a pending
        # probe for proof that no wildcard exists.
        self._wildcard_tasks: dict[str, asyncio.Task[set[str]]] = {}
        self._wildcard_lock = asyncio.Lock()

    def _next_idx(self) -> int:
        idx = self._rr_index % len(self.nameservers)
        self._rr_index += 1
        return idx

    def _resolver_at(self, idx: int) -> aiodns.DNSResolver:
        if self._resolvers[idx] is None:
            self._resolvers[idx] = aiodns.DNSResolver(
                nameservers=[self.nameservers[idx]], timeout=self._timeout
            )
        return self._resolvers[idx]

    async def _query(self, name: str, rdtype: str):
        last_exc = None
        for _ in range(self._retries + 1):
            idx = self._next_idx()
            resolver = self._resolver_at(idx)
            await self._limiters[idx].wait()
            try:
                async with self._sems[idx]:
                    return await resolver.query(name, rdtype)
            except aiodns.error.DNSError as exc:
                last_exc = exc
                # NXDOMAIN / NODATA are real answers, not failures -- don't retry those
                if exc.args and exc.args[0] in (4, 3):  # ARES_ENOTFOUND, ARES_ENODATA-ish
                    raise
                await asyncio.sleep(0.2)
        if last_exc:
            raise last_exc
        return []

    async def resolve(self, name: str) -> DnsResult:
        """Resolve all record types we care about for one name."""
        result = DnsResult(name=name)
        tasks = {rdtype: asyncio.ensure_future(self._safe_query(name, rdtype)) for rdtype in _RDTYPES}
        answers = dict(zip(tasks.keys(), await asyncio.gather(*tasks.values())))

        if answers["A"]:
            result.a = {r.host for r in answers["A"]}
            result.exists = True
        if answers["AAAA"]:
            result.aaaa = {r.host for r in answers["AAAA"]}
            result.exists = True
        if answers["CNAME"]:
            # pycares returns a single result object for CNAME (a name can only
            # have one), unlike A/AAAA/MX/NS/TXT which come back as lists --
            # handle both shapes defensively since that's changed across
            # pycares versions. Chain-walking (if needed) happens by the
            # caller re-resolving the target.
            cname = answers["CNAME"]
            cname_obj = cname[0] if isinstance(cname, (list, tuple)) else cname
            target = cname_obj.cname if hasattr(cname_obj, "cname") else str(cname_obj)
            result.cname = [target.rstrip(".")]
            result.exists = True
        if answers["MX"]:
            result.mx = {r.host.rstrip(".") for r in answers["MX"]}
            result.exists = True
        if answers["NS"]:
            result.ns = {r.host.rstrip(".") for r in answers["NS"]}
            result.exists = True
        if answers["TXT"]:
            result.txt = {
                (r.text.decode() if isinstance(r.text, bytes) else r.text) for r in answers["TXT"]
            }
            result.exists = True
        return result

    async def _safe_query(self, name: str, rdtype: str):
        try:
            return await self._query(name, rdtype)
        except aiodns.error.DNSError:
            return []
        except Exception:
            return []

    async def resolve_a_aaaa(self, name: str) -> set[str]:
        """Fast path used heavily by wildcard detection and brute force."""
        a, aaaa = await asyncio.gather(
            self._safe_query(name, "A"), self._safe_query(name, "AAAA")
        )
        ips = set()
        ips.update(r.host for r in a)
        ips.update(r.host for r in aaaa)
        return ips

    async def ptr(self, ip: str) -> set[str]:
        try:
            idx = self._next_idx()
            # Match _query's ordering: do not occupy a scarce resolver
            # connection while merely waiting for the rate-limit slot.
            await self._limiters[idx].wait()
            async with self._sems[idx]:
                res = await self._resolver_at(idx).gethostbyaddr(ip)
            names = set()
            if getattr(res, "name", None):
                names.add(res.name.rstrip("."))
            for alias in getattr(res, "aliases", []) or []:
                names.add(alias.rstrip("."))
            return names
        except Exception:
            return set()

    # -- wildcard detection -------------------------------------------------

    async def wildcard_ips(self, zone: str, samples: int = 3) -> set[str]:
        """IPs that random, almost-certainly-nonexistent labels under `zone`
        resolve to. Empty set = no wildcard at this zone. Cached per zone
        for the lifetime of this resolver instance.
        """
        async with self._wildcard_lock:
            if zone in self._wildcard_cache:
                return self._wildcard_cache[zone]
            task = self._wildcard_tasks.get(zone)
            if task is None:
                task = asyncio.create_task(self._probe_wildcard_ips(zone, samples))
                self._wildcard_tasks[zone] = task

        try:
            # A caller may be cancelled when the operator skips a stage;
            # that must not cancel the shared probe other resolving hosts
            # are awaiting.
            ips = await asyncio.shield(task)
        except Exception:
            async with self._wildcard_lock:
                if self._wildcard_tasks.get(zone) is task:
                    self._wildcard_tasks.pop(zone, None)
            raise

        async with self._wildcard_lock:
            self._wildcard_cache[zone] = ips
            if self._wildcard_tasks.get(zone) is task:
                self._wildcard_tasks.pop(zone, None)
        return ips

    async def _probe_wildcard_ips(self, zone: str, samples: int) -> set[str]:
        probes = [f"{_random_label()}.{zone}" for _ in range(samples)]
        results = await asyncio.gather(*(self.resolve_a_aaaa(p) for p in probes))
        ips: set[str] = set()
        for result in results:
            ips |= result
        return ips

    async def is_wildcard_answer(self, name: str, ips: set[str]) -> bool:
        """True if `ips` look like they came from a wildcard at name's parent zone
        (or any ancestor zone up to the registrable root we've already probed).
        """
        if not ips:
            return False
        zone = parent_zone(name)
        while zone:
            wc_ips = await self.wildcard_ips(zone)
            if wc_ips and ips <= wc_ips:
                return True
            # a wildcard at a shallower zone also catches deeper names, but we
            # only climb if the immediate zone itself had no wildcard, to
            # avoid mislabeling a genuinely distinct deeper record.
            if wc_ips:
                return False
            zone = parent_zone(zone)
        return False

    async def close(self) -> None:
        for r in self._resolvers:
            if r is not None:
                r.cancel()
