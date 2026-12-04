"""Orchestrates one full scan: source fan-out -> resolution with wildcard
filtering -> permutation round -> deep correlation (TLS/HTTP/crawl/PTR/vhost)
-> final host registry.

Everything that decides what counts as "found" goes through `Scope` and the
wildcard-aware resolver, so deep mode's aggressive expansion doesn't drown
the result in noise -- that was the explicit requirement this design is
built around.
"""

from __future__ import annotations

import asyncio
import logging
import select
import sys
import threading
from dataclasses import dataclass, field
from enum import Enum

import httpx

from subscout.core.deep_brute import generate as generate_deep_brute
from subscout.core.dns_extra import extract_all_domains, extract_from_txt, srv_names
from subscout.core.iplimit import PerKeyRateLimiter
from subscout.core.models import Confidence, Evidence, Host, normalize_name
from subscout.output import TerminalRenderer
from subscout.core.org_graph import OrgGraph, SiblingDomain
from subscout.core.textsim import cosine_similarity, strip_html
from subscout.core.permutations import generate as generate_permutations
from subscout.core.progress import ProgressReporter, gather_with_progress
from subscout.core.resolver import Resolver
from subscout.core.scope import Scope
from subscout.enrich.asn import lookup_asn
from subscout.enrich.buckets import (
    PROVIDER_COUNT,
    BucketHit,
    check_candidates,
    check_cname_hints,
    guess_candidates,
    hints_from_cname,
)
from subscout.enrich.github_recon import CodeHit, search_domain_mentions
from subscout.enrich.crawl import CrawlResult, crawl_page, extract_site_ids
from subscout.enrich.csp import extract_hosts_from_csp
from subscout.enrich.http_probe import probe as http_probe
from subscout.enrich.infra_id import identify_infra
from subscout.enrich.liveness import check_liveness
from subscout.enrich.ns_id import identify_ns_provider
from subscout.enrich.nsec_walk import detect as detect_nsec, walk_zone as nsec_walk_zone
from subscout.enrich.portscan import DEFAULT_CONNECT_TIMEOUT, discover_open_ports
from subscout.enrich.ptr_sweep import ptr_sweep
from subscout.enrich.rdap import lookup_registrant_org
from subscout.enrich.tls_probe import fetch_tls_profile
from subscout.enrich.vhost import baseline_fingerprint, probe_candidate
from subscout.sources.active import AxfrSource, BruteforceSource
from subscout.sources.base import Source, make_client
from subscout.sources.passive import ALL_PASSIVE_SOURCES

log = logging.getLogger("subscout")

class Mode(str, Enum):
    PASSIVE = "passive"
    ACTIVE = "active"
    DEEP = "deep"


@dataclass
class SourceReport:
    name: str
    candidates_yielded: int = 0
    error: str | None = None


@dataclass
class RunReport:
    domain: str
    mode: str
    sources: list[SourceReport] = field(default_factory=list)
    total_candidates: int = 0
    resolved_hosts: int = 0
    wildcard_filtered: int = 0
    permutation_hits: int = 0
    deep_brute_hits: int = 0
    deep_hits: int = 0
    # Per-technique breakdown of the deep round, so "0 new hosts" can be told
    # apart from "the probe never actually ran/succeeded" -- deep_hits alone
    # conflates TLS SAN, HTTP crawl, and PTR into one number, which is what
    # made it impossible to tell whether crawling actually happened.
    tls_hosts_checked: int = 0
    tls_san_new_names: int = 0
    http_hosts_probed: int = 0
    http_probe_failures: int = 0
    crawl_pages_fetched: int = 0
    crawl_new_names: int = 0
    crawl_pages_skipped_non_html: int = 0
    crawl_technologies_found: int = 0
    crawl_site_ids_found: int = 0
    ptr_ips_swept: int = 0
    ptr_new_names: int = 0
    vhost_hits: int = 0
    csp_headers_checked: int = 0
    csp_new_names: int = 0
    sourcemap_files_checked: int = 0
    sourcemap_files_found: int = 0
    sourcemap_new_names: int = 0
    # Candidate sibling root domains the org graph turned up (SPF/DMARC/MX
    # includes, shared TLS cert SANs) -- always populated for visibility,
    # but never auto-scanned unless the operator opts in with --expand-org.
    sibling_domains: list[SiblingDomain] = field(default_factory=list)
    # How many of those sibling-domain candidates came (at least partly)
    # from the crawl-link signal, i.e. cleared the repetition gate in
    # _deep_round -- for visibility into whether that signal is actually
    # contributing anything on a given scan.
    crawl_link_sibling_hints: int = 0
    org_signals_seen: int = 0
    org_candidates_added: int = 0
    org_primary_filtered: int = 0
    org_third_party_filtered: int = 0
    org_rdap_checks: int = 0
    org_rdap_matches: int = 0
    org_favicon_matches: int = 0
    org_site_id_matches: int = 0
    org_shared_ip_matches: int = 0
    # (nameserver hostname, best-effort provider label) for every NS the
    # root domain has -- always collected, zero extra cost (the hostnames
    # are already resolved in _collect_dns_extra, this is just pattern
    # matching). See enrich/ns_id.py.
    nameservers: list[tuple[str, str]] = field(default_factory=list)
    # DNSSEC denial-of-existence mechanism detected on this zone --
    # 'nsec', 'nsec3', 'none', or 'not checked' if the single cheap probe
    # never ran (deep mode only). See enrich/nsec_walk.py.
    nsec_status: str = "not checked"
    nsec_walk_new_names: int = 0
    # Final pass (see Pipeline._finalize_one): liveness/status/infra/tech
    # for the complete, settled host list.
    hosts_finalized: int = 0
    hosts_live: int = 0
    hosts_dead: int = 0
    hosts_alive_nonhttp: int = 0  # no HTTP front, but a TCP port scan found something listening
    # Cloud storage buckets (S3/GCS/Azure Blob/DO Spaces) -- see
    # Pipeline._bucket_scan. `buckets_from_cname` are confirmed from the
    # org's own DNS (high confidence); `buckets_guessed` come from
    # brand-name guessing and only run when bucket_guessing is opted in.
    buckets_from_cname: list[BucketHit] = field(default_factory=list)
    buckets_guessed: list[BucketHit] = field(default_factory=list)
    # GitHub code search (see Pipeline._github_scan) -- only runs with a
    # token (--github-token), since GitHub's code search API requires one.
    github_hits: list[CodeHit] = field(default_factory=list)
    github_new_names: int = 0


class HostRegistry:
    """Accumulates Host objects, merging new evidence onto existing entries
    instead of creating duplicates.
    """

    def __init__(self):
        self._hosts: dict[str, Host] = {}

    def get_or_create(self, name: str) -> Host:
        name = normalize_name(name)
        if name not in self._hosts:
            self._hosts[name] = Host(name=name)
        return self._hosts[name]

    def record_candidate(self, name: str, source: str, method: str, detail: str = "") -> Host:
        host = self.get_or_create(name)
        host.add_evidence(Evidence(source=source, method=method, detail=detail))
        return host

    def all(self) -> list[Host]:
        return list(self._hosts.values())

    def names(self) -> set[str]:
        return set(self._hosts.keys())

    def __contains__(self, name: str) -> bool:
        return normalize_name(name) in self._hosts


class Pipeline:
    def __init__(
        self,
        domain: str,
        mode: Mode | str = Mode.DEEP,
        resolver: Resolver | None = None,
        scope: Scope | None = None,
        wordlist_path: str | None = None,
        resolve_concurrency: int = 60,
        http_concurrency: int = 15,
        vhost_enabled: bool = True,
        expand_org: bool = False,
        expand_mode: "Mode | str" = Mode.PASSIVE,
        bucket_guessing: bool = False,
        bucket_mode: str = "normal",
        deep_brute: bool = False,
        github_token: str | None = None,
        ip_rate_per_sec: float = 5.0,
        ip_concurrency: int = 2,
        nsec_walk: bool = False,
        user_agent: str | None = None,
        debug: bool = False,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        output: "TerminalRenderer | None" = None,
    ):
        self.domain = normalize_name(domain)
        self.mode = Mode(mode)
        self.resolver = resolver or Resolver()
        self.scope = scope or Scope(root_domains={self.domain})
        self.wordlist_path = wordlist_path
        self.registry = HostRegistry()
        self.report = RunReport(domain=self.domain, mode=self.mode.value)
        self._resolve_sem = asyncio.Semaphore(resolve_concurrency)
        self._http_sem = asyncio.Semaphore(http_concurrency)
        # Separate, smaller cap for the non-HTTP TCP port scan in
        # _finalize_one -- each host there can open up to ~25 simultaneous
        # connections on its own (portscan.py's internal concurrency), so
        # this limits how many hosts get scanned in parallel on top of that.
        self._port_sem = asyncio.Semaphore(8)
        # Per-target-IP budget, independent of the global semaphores above
        # (see core/iplimit.py): the global caps bound how much of the
        # SCAN's traffic is in flight at once, this bounds how much of it
        # lands on any ONE destination at once -- the gap that matters most
        # for vhost probing (many names, few IPs) and for any origin server
        # that isn't CDN-fronted and ends up hosting several of the
        # candidates this run turns up.
        self._ip_limiter = PerKeyRateLimiter(rate_per_sec=ip_rate_per_sec, concurrency=ip_concurrency)
        self.vhost_enabled = vhost_enabled
        self.expand_org = expand_org
        self.expand_mode = Mode(expand_mode)
        self.bucket_guessing = bucket_guessing
        self.bucket_mode = bucket_mode if bucket_mode in {"fast", "normal", "thorough"} else "normal"
        self.deep_brute = deep_brute
        self.github_token = github_token
        self.nsec_walk = nsec_walk
        self.user_agent = user_agent
        # Without --debug, per-source attribution (where a name came from,
        # the bare discovery line in `_announce`) is noise for a working
        # operator -- the single consolidated line each host gets once
        # finalize settles (`_announce_finalize`) already carries the full
        # picture (ips/ports/infra/tech) together, which is the output
        # shape asked for. Debug mode restores the early "+ name ..." line
        # too, for anyone who wants to see things show up as they're found.
        self.debug = debug
        # Per-port timeout for the fallback TCP-connect port scan (no raw
        # sockets, see enrich/portscan.py) -- tunable because a target
        # under load, a slow path, or this machine itself being busy with
        # a big concurrent permutation/finalize round can make a genuinely
        # open port miss the default window and get reported DEAD.
        self.connect_timeout = connect_timeout
        self.org_graph = OrgGraph(self.domain)
        # One progress bar for the whole run: every stage reuses this same
        # instance (via gather_with_progress's `reporter=` param), which
        # relabels and restarts it in place instead of a new bar appearing
        # under the last one after every stage. Owned by this Pipeline --
        # `run()` is responsible for calling `.finish()` on it exactly once,
        # at the very end of the whole scan.
        # Live dashboard renderer. Must exist BEFORE the reporter below, which
        # is disabled while the dashboard owns the terminal.
        # A sibling sub-scan shares its parent's renderer: only one live
        # display can own the terminal at a time.
        self._output = output or TerminalRenderer()
        self._reporter = ProgressReporter("starting", 1, enabled=not self._output.dashboard_active)
        # Streaming finalize: a host's port-scan/liveness/infra/tech pass
        # (see _finalize_one) fires the moment it's confirmed, instead of
        # waiting for the whole scan to settle -- so its result line shows
        # up shortly after its "+ host" discovery line, while the rest of
        # discovery keeps running in parallel. `_client` is set once run()
        # opens the shared httpx client; scheduling before that is a no-op
        # caught by the final sweep in `_await_finalize`.
        self._client: httpx.AsyncClient | None = None
        self._finalize_tasks: list[asyncio.Task] = []
        self._finalize_scheduled: set[str] = set()
        self._infra_cache: dict[str, str] = {}
        self._port_scan_cache: dict[str, tuple[dict[int, str], str]] = {}
        self._port_scan_tasks: dict[str, asyncio.Task[tuple[dict[int, str], str]]] = {}
        # "Skip this stage" support: Enter on stdin during a long-running
        # stage (brute force resolution, deep correlation, vhost probing,
        # ...) sets this, which gather_with_progress reacts to by
        # abandoning whatever's still in flight for THAT stage and moving
        # straight to the next one -- not a kill switch for the whole scan,
        # just an escape hatch for a stage that's clearly not worth
        # finishing (e.g. a huge wordlist against a target that's mostly
        # dead). See _start_skip_listener.
        self._skip_event = asyncio.Event()
        self._skip_listener_thread: threading.Thread | None = None
        self._skip_listener_stop = threading.Event()
        # The target's own crawled page text, accumulated across every
        # host _deep_round crawls -- the corpus content-similarity scoring
        # (core/textsim.py) compares candidate sibling domains against.
        # Capped in length per append, not overall; a long deep scan with
        # many crawled pages stays bounded by how many hosts actually get
        # crawled, not an explicit limit here.
        self._org_text_corpus: list[str] = []
        self._org_site_ids: set[str] = set()
        self._org_favicon_hashes: set[str] = set()
        self._deep_processed_hosts: set[str] = set()
        self._deep_ptr_swept_ips: set[str] = set()

    # -- source fan-out -------------------------------------------------

    def _build_sources(self) -> list[Source]:
        sources: list[Source] = list(s() for s in ALL_PASSIVE_SOURCES)
        if self.mode in (Mode.ACTIVE, Mode.DEEP):
            kwargs = {"wordlist_path": self.wordlist_path} if self.wordlist_path else {}
            sources.append(BruteforceSource(**kwargs))
            sources.append(AxfrSource(self.resolver))
        return sources

    async def _run_source(self, source: Source, client: httpx.AsyncClient) -> None:
        count = 0
        try:
            async for raw_name in source.enumerate(self.domain, client):
                name = normalize_name(raw_name)
                if not name or not self.scope.in_scope_name(name):
                    continue
                self.registry.record_candidate(name, source.name, "enumerate")
                count += 1
        except Exception as exc:  # a single source must never take the run down
            source.last_error = f"{type(exc).__name__}: {exc}"
            log.warning("source %s failed: %s", source.name, source.last_error)
        self.report.sources.append(
            SourceReport(name=source.name, candidates_yielded=count, error=source.last_error)
        )
        if source.last_error:
            log.info("source %-12s: %3d candidate(s)  (issue: %s)", source.name, count, source.last_error)
        else:
            log.info("source %-12s: %3d candidate(s)", source.name, count)

    async def _collect_dns_extra(self) -> None:
        """SRV probes + SPF/DMARC TXT parsing for the root domain."""
        root_result = await self.resolver.resolve(self.domain)
        for name in extract_from_txt(root_result.txt, self.domain):
            self.registry.record_candidate(name, "dns_txt", "spf_dmarc")

        # Org graph: every SPF/DMARC domain regardless of scope (an
        # out-of-scope include/report address is exactly the cross-domain
        # signal this is for), plus every MX host -- a shared mail provider
        # hostname that isn't on the known-third-party list is a strong hint
        # of common ownership.
        for name in extract_all_domains(root_result.txt):
            self.org_graph.consider(name, "spf_dmarc_txt")
        for mx in root_result.mx:
            self.org_graph.consider(mx, "mx_record")

        # Nameservers + who (best guess) actually runs them -- always
        # collected, zero extra network cost since the hostnames are
        # already in hand from this same resolve.
        self.report.nameservers = sorted(
            (ns, identify_ns_provider(ns)) for ns in root_result.ns
        )

        async def check_srv(srv_name: str) -> None:
            result = await self.resolver._safe_query(srv_name, "SRV")
            if result:
                self.registry.record_candidate(srv_name, "dns_srv", "srv_record")

        await asyncio.gather(*(check_srv(n) for n in srv_names(self.domain)))

    # -- authoritative NS: DNSSEC/NSEC ---------------------------------------

    async def _nsec_scan(self) -> None:
        """One cheap, always-safe probe against the zone's own authoritative
        NS to see whether it's DNSSEC-signed with NSEC (vs NSEC3, vs no
        DNSSEC at all) -- see enrich/nsec_walk.py for why that matters. The
        actual walk (many sequential queries against the target's own NS)
        only runs with --nsec-walk; detection alone is free and always
        worth knowing.
        """
        if not self.report.nameservers:
            return
        ns_name = self.report.nameservers[0][0]
        ns_ips = await self.resolver.resolve_a_aaaa(ns_name)
        if not ns_ips:
            return
        ns_ip = sorted(ns_ips)[0]

        status = await detect_nsec(ns_ip, self.domain)
        self.report.nsec_status = status
        log.info("DNSSEC denial-of-existence on %s (via %s): %s", self.domain, ns_name, status)

        if status != "nsec" or not self.nsec_walk:
            return

        log.info("NSEC walk: zone uses plain NSEC -- attempting full walk via %s (%s)...", ns_name, ns_ip)
        walked = await nsec_walk_zone(ns_ip, self.domain)
        new_names = {n for n in walked if self.scope.in_scope_name(n)} - self.registry.names()
        for name in new_names:
            self.registry.record_candidate(name, "nsec_walk", "zone_walk", ns_name)
        self.report.nsec_walk_new_names = len(new_names)
        log.info("NSEC walk: %d name(s) walked, %d new", len(walked), len(new_names))
        if new_names:
            await self._resolve_all(new_names, label="Resolving NSEC-walked names")

    # -- skip-this-stage listener -------------------------------------------

    def _start_skip_listener(self) -> None:
        """Allow Enter to skip the current stage without leaving a reader
        thread blocked on stdin after the scan. The old readline loop stayed
        alive after run() returned and stole commands from the console.
        """
        if not sys.stdin.isatty():
            return
        loop = asyncio.get_running_loop()
        self._skip_listener_stop.clear()

        def _reader() -> None:
            while not self._skip_listener_stop.is_set():
                try:
                    ready, _, _ = select.select([sys.stdin], [], [], 0.15)
                    if not ready:
                        continue
                    line = sys.stdin.readline()
                except (OSError, ValueError):
                    return
                except Exception:
                    return
                if not line:
                    return
                if not self._skip_listener_stop.is_set():
                    loop.call_soon_threadsafe(self._skip_event.set)

        self._skip_listener_thread = threading.Thread(
            target=_reader, name="nowrecon-skip-listener", daemon=True
        )
        self._skip_listener_thread.start()
        log.info("(press Enter to skip the current stage; console prompt returns after scan)")

    def _stop_skip_listener(self) -> None:
        self._skip_listener_stop.set()
        thread = self._skip_listener_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=0.35)
        self._skip_listener_thread = None

    # -- resolution -------------------------------------------------------

    def _announce(self, host: Host) -> None:
        """Show a confirmed name immediately; detail follows on finalize."""
        self._output.discovered(host, debug=self.debug)

    async def _resolve_host(self, host: Host) -> None:
        async with self._resolve_sem:
            result = await self.resolver.resolve(host.name)
        host.resolved = result.exists
        if not result.exists:
            return

        is_wc = await self.resolver.is_wildcard_answer(host.name, result.ips)
        host.is_wildcard_match = is_wc
        if is_wc:
            self.report.wildcard_filtered += 1
            host.tags.add("wildcard")
            host.confidence = Confidence.UNCONFIRMED
            return

        host.ips |= result.ips
        host.cnames = result.cname
        host.mx |= result.mx
        host.ns |= result.ns
        host.txt |= result.txt
        # a name that resolves and came from more than pure brute force is trustworthy
        host.confidence = (
            Confidence.CONFIRMED
            if host.sources() - {"bruteforce"}
            else Confidence.LIKELY
        )
        self.report.resolved_hosts += 1
        self._announce(host)
        self._schedule_finalize(host)

    async def _resolve_all(self, names: set[str] | None = None, label: str = "Resolving DNS") -> None:
        targets = [
            self.registry.get_or_create(n) for n in (names if names is not None else self.registry.names())
        ]
        pending = [h for h in targets if h.resolved is None]
        if not pending:
            return
        await gather_with_progress(
            label, [self._resolve_host(h) for h in pending], log,
            skip_event=self._skip_event, reporter=self._reporter,
        )

    # -- permutations -------------------------------------------------------

    async def _permutation_round(self) -> None:
        confirmed = {
            h.name for h in self.registry.all() if h.resolved and not h.is_wildcard_match
        }
        candidates = generate_permutations(confirmed, self.domain, exclude=self.registry.names())
        new_names = candidates - self.registry.names()
        for name in new_names:
            self.registry.record_candidate(name, "permutation", "label_mutation")
        await self._resolve_all(new_names, label="Resolving permutations")
        self.report.permutation_hits = sum(
            1
            for n in new_names
            if n in self.registry
            and self.registry.get_or_create(n).resolved
            and not self.registry.get_or_create(n).is_wildcard_match
        )

    async def _deep_brute_round(self) -> None:
        """Pattern-aware mutation (see core/deep_brute.py), on top of the
        plain affix-swap above. Opt-in and heavier -- runs over whatever
        the normal permutation round already confirmed, so it mines
        whatever naming convention this target's own names turned out to
        follow, including anything the permutation round itself just found.
        """
        confirmed = {
            h.name for h in self.registry.all() if h.resolved and not h.is_wildcard_match
        }
        candidates = generate_deep_brute(confirmed, self.domain, exclude=self.registry.names())
        new_names = candidates - self.registry.names()
        for name in new_names:
            self.registry.record_candidate(name, "deep_brute", "pattern_mutation")
        await self._resolve_all(new_names, label="Resolving deep-brute candidates")
        self.report.deep_brute_hits = sum(
            1
            for n in new_names
            if n in self.registry
            and self.registry.get_or_create(n).resolved
            and not self.registry.get_or_create(n).is_wildcard_match
        )

    # -- deep correlation ---------------------------------------------------

    async def _deep_round(self, client: httpx.AsyncClient) -> None:
        live_hosts = [
            h for h in self.registry.all()
            if h.resolved and not h.is_wildcard_match and h.ips
            and h.name not in self._deep_processed_hosts
        ]
        self._deep_processed_hosts.update(h.name for h in live_hosts)
        if not live_hosts:
            log.info("Deep correlation: no newly discovered live hosts to enrich")
            return

        new_names: set[str] = set()
        ip_org_cache: dict[str, str | None] = {}
        ip_org_tasks: dict[str, asyncio.Task[str | None]] = {}
        ptr_swept_ips = self._deep_ptr_swept_ips
        # external domain -> set of this target's OWN host names that
        # linked it. Populated inside enrich_host, consumed after the
        # whole round finishes, then weak/repeated link evidence is scored.
        crawl_link_hits: dict[str, set[str]] = {}

        async def org_for_ip(ip: str) -> str | None:
            if ip in ip_org_cache:
                return ip_org_cache[ip]
            task = ip_org_tasks.get(ip)
            if task is None:
                async def lookup() -> str | None:
                    _asn, org, _country = await lookup_asn(self.resolver, ip)
                    return org
                task = asyncio.create_task(lookup())
                ip_org_tasks[ip] = task
            try:
                org = await asyncio.shield(task)
            finally:
                if task.done():
                    ip_org_tasks.pop(ip, None)
            ip_org_cache[ip] = org
            return org

        async def _enrich_host(host: Host) -> None:
            async with self._http_sem:
                self._output.activity(host, "deep", "crawling web", True)  # left the queue
                # TLS SAN
                self.report.tls_hosts_checked += 1
                tls = await fetch_tls_profile(host.name)
                if tls:
                    host.tls = tls
                    for san in tls.san:
                        if self.scope.in_scope_name(san):
                            if san not in self.registry:
                                new_names.add(san)
                                self.report.tls_san_new_names += 1
                                self.registry.record_candidate(san, "tls_san", "cert_san", host.name)
                        else:
                            # A SAN that doesn't belong to this scan's domain is
                            # noise for subdomain enumeration, but it's exactly
                            # the signal org_graph wants: the same cert covering
                            # an unrelated-looking name means the same org (or
                            # the same hosting customer) controls both.
                            self.org_graph.consider(san, f"shared_tls_cert:{host.name}")

                # HTTP probe + crawl (https then http).  Every HTTP request
                # below takes its own per-IP limiter slot, including scripts
                # and source maps fetched by the crawler.
                self.report.http_hosts_probed += 1
                probed_ok = False
                ip_for_limit = next(iter(sorted(host.ips)), None)

                async def limited_get(url: str, **kwargs):
                    # One limiter acquisition per request, including the
                    # crawler's scripts and source maps, rather than one for
                    # an entire multi-request crawl burst.
                    async with self._ip_limiter.limit(ip_for_limit or host.name):
                        return await client.get(url, **kwargs)

                for scheme, port in (("https", 443), ("http", 80)):
                    profile = await http_probe(client, host.name, scheme, port, get=limited_get)
                    if profile:
                        probed_ok = True
                        host.http[f"{scheme}:{port}"] = profile
                        host.tech_stack |= set(profile.technologies)
                        if profile.favicon_hash:
                            self._org_favicon_hashes.add(profile.favicon_hash)

                        csp_header = profile.headers.get(
                            "content-security-policy"
                        ) or profile.headers.get("content-security-policy-report-only")
                        if csp_header:
                            self.report.csp_headers_checked += 1
                            for name in extract_hosts_from_csp(csp_header, self.domain):
                                if name not in self.registry:
                                    new_names.add(name)
                                    self.report.csp_new_names += 1
                                    self.registry.record_candidate(
                                        name, "csp", "header_directive", host.name
                                    )

                        # A 4xx/5xx proves an HTTP service exists, but it is
                        # not a successful crawl document. Try the other
                        # scheme before giving up on page discovery.
                        if profile.status is not None and profile.status >= 400:
                            continue

                        crawled: CrawlResult = await crawl_page(
                            client, profile.url, self.domain, get=limited_get
                        )
                        self.report.crawl_pages_fetched += crawled.pages_fetched
                        self.report.crawl_pages_skipped_non_html += crawled.pages_skipped_non_html
                        before_tech = len(host.tech_stack)
                        host.tech_stack |= crawled.technologies
                        self.report.crawl_technologies_found += max(0, len(host.tech_stack) - before_tech)
                        self._org_site_ids |= crawled.site_ids
                        self.report.crawl_site_ids_found = len(self._org_site_ids)
                        if crawled.favicon_hash:
                            self._org_favicon_hashes.add(crawled.favicon_hash)
                        if crawled.text:
                            self._org_text_corpus.append(crawled.text)
                        for name in crawled.hosts:
                            if name not in self.registry:
                                new_names.add(name)
                                self.report.crawl_new_names += 1
                                self.registry.record_candidate(name, "crawl", "page_link", host.name)
                        self.report.sourcemap_files_checked += crawled.sourcemaps_checked
                        self.report.sourcemap_files_found += crawled.sourcemaps_found
                        for name in crawled.sourcemap_hosts:
                            if name not in self.registry:
                                new_names.add(name)
                                self.report.sourcemap_new_names += 1
                                self.registry.record_candidate(
                                    name, "sourcemap", "js_sourcemap", host.name
                                )
                        # Org-graph candidate material: out-of-scope
                        # hostnames linked from this page. Not trusted yet --
                        # just recorded against which host(s) linked them.
                        for ext in crawled.external_links:
                            crawl_link_hits.setdefault(ext, set()).add(host.name)
                    if profile and (profile.status is None or profile.status < 400):
                        break  # first crawlable scheme is enough for this host
                if not probed_ok:
                    self.report.http_probe_failures += 1

            # ASN / shared-infra check, then PTR sweep (per unique IP, once)
            for ip in host.ips:
                org = await org_for_ip(ip)
                if Scope.is_shared_infra(org):
                    host.tags.add("shared-infra-ip")
                    continue
                if ip in ptr_swept_ips:
                    continue
                ptr_swept_ips.add(ip)
                self.report.ptr_ips_swept += 1
                swept = await ptr_sweep(
                    self.resolver, self.scope, ip, asn_org=org, asn_checked=True
                )
                for name in swept:
                    if name not in self.registry:
                        new_names.add(name)
                        self.report.ptr_new_names += 1
                        host2 = self.registry.record_candidate(name, "ptr", "fcrdns", ip)
                        # FCrDNS already forward-confirmed this -- resolve to fill in data
                        host2.resolved = None

        async def enrich_host(host: Host) -> None:
            # try/finally so the dashboard's "crawling web..." marker can never
            # get stuck on a row after an error or an Enter-to-skip cancel.
            self._output.activity(host, "deep", "crawl queued", True)
            try:
                await _enrich_host(host)
            finally:
                self._output.activity(host, "deep", "crawling web", False)

        await gather_with_progress(
            "Deep correlation (TLS/HTTP/PTR)",
            [enrich_host(h) for h in live_hosts],
            log,
            skip_event=self._skip_event,
            reporter=self._reporter,
        )

        # Keep single-page outbound links as weak manual-review candidates.
        # Repeated links across distinct in-scope hosts receive stronger evidence.
        for ext_domain, sources in crawl_link_hits.items():
            sample = ", ".join(sorted(sources)[:3])
            if len(sources) >= 2:
                self.report.crawl_link_sibling_hints += 1
                note = f"crawled_link_repeated:{len(sources)} host(s) e.g. {sample}"
            else:
                note = f"crawled_link:1 host e.g. {sample}"
            self.org_graph.consider(ext_domain, note)

        log.info(
            "  TLS SAN: %d host(s) checked, %d new name(s)",
            self.report.tls_hosts_checked, self.report.tls_san_new_names,
        )
        log.info(
            "  HTTP/crawl: %d probed, %d failed to respond, %d page(s) crawled, %d new name(s)",
            self.report.http_hosts_probed, self.report.http_probe_failures,
            self.report.crawl_pages_fetched, self.report.crawl_new_names,
        )
        log.info(
            "  PTR sweep: %d ip(s) swept, %d new name(s)",
            self.report.ptr_ips_swept, self.report.ptr_new_names,
        )
        if new_names:
            await self._resolve_all(new_names, label="Resolving deep-correlation hits")
            self.report.deep_hits += sum(
                1
                for n in new_names
                if self.registry.get_or_create(n).resolved
                and not self.registry.get_or_create(n).is_wildcard_match
            )

        if self.vhost_enabled:
            await self._vhost_round(client, live_hosts, ip_org_cache)

    async def _vhost_round(
        self, client: httpx.AsyncClient, live_hosts: list[Host], ip_org_cache: dict[str, str | None]
    ) -> None:
        """Try still-unconfirmed candidates (failed DNS) as Host headers on
        each target IP we already trust -- catches names that only exist as
        a vhost binding with no DNS record of their own.
        """
        unresolved_names = [
            h.name
            for h in self.registry.all()
            if h.resolved is False and self.scope.in_scope_name(h.name)
        ]
        if not unresolved_names:
            return

        target_ips = {ip for h in live_hosts for ip in h.ips if not Scope.is_shared_infra(ip_org_cache.get(ip))}
        if not target_ips:
            return

        baselines: dict[str, str | None] = {}

        async def get_baseline(ip: str) -> None:
            baselines[ip] = await baseline_fingerprint(client, ip, 443, "https")

        await gather_with_progress(
            "vhost baseline", [get_baseline(ip) for ip in target_ips], log,
            skip_event=self._skip_event, reporter=self._reporter,
        )

        # An IP with no baseline fingerprint didn't answer a plain HTTPS
        # request at all (closed/filtered port, connection refused, no TLS
        # service there) -- probing hundreds of candidate names against it
        # one by one would just re-time-out hundreds of times for zero
        # signal. Skipping these IPs entirely is what keeps this round from
        # scaling with "candidates x every IP a PTR sweep ever found" (which
        # is what made this crawl to 79000+ probes and visibly slow down on
        # a domain like zonetransfer.me that deliberately exposes a large
        # zone via AXFR).
        reachable_ips = [ip for ip in target_ips if baselines.get(ip) is not None]
        skipped = len(target_ips) - len(reachable_ips)
        if skipped:
            log.info("vhost probing: skipping %d unreachable ip(s) (no HTTPS response)", skipped)
        if not reachable_ips:
            return

        log.info(
            "vhost probing: %d candidate name(s) x %d reachable ip(s) = %d probe(s)",
            len(unresolved_names), len(reachable_ips), len(unresolved_names) * len(reachable_ips),
        )

        async def probe_pair(ip: str, name: str) -> None:
            # This is the sharpest case the per-IP limiter exists for:
            # dozens-to-hundreds of different candidate names all probed
            # against the SAME small set of IPs. _http_sem alone bounds the
            # scan's total in-flight requests, not how many of them land on
            # one IP at once.
            async with self._http_sem, self._ip_limiter.limit(ip):
                hit = await probe_candidate(client, ip, name, 443, "https", baselines.get(ip))
            if hit:
                host = self.registry.get_or_create(name)
                host.ips.add(ip)
                host.resolved = True
                host.tags.add("vhost-only")
                host.confidence = Confidence.LIKELY
                host.add_evidence(Evidence(source="vhost", method="host_header_probe", detail=ip))
                self.report.vhost_hits += 1
                self._announce(host)
                self._schedule_finalize(host)

        # Do not materialize one Task for every IP x name pair: AXFR or a
        # large wordlist can otherwise turn this into hundreds of thousands
        # of sleeping tasks.  A small worker pool retains concurrency and
        # per-IP limiting while bounding memory and scheduler overhead.
        total_pairs = len(reachable_ips) * len(unresolved_names)
        pair_iter = iter((ip, name) for name in unresolved_names for ip in reachable_ips)
        self._reporter.reset("vhost probing", total_pairs)

        async def worker() -> None:
            while not self._skip_event.is_set():
                try:
                    ip, name = next(pair_iter)
                except StopIteration:
                    return
                try:
                    await probe_pair(ip, name)
                except Exception as exc:  # isolate a bad IP/request
                    log.debug("vhost probe %s on %s failed: %s", name, ip, exc)
                finally:
                    self._reporter.advance()

        workers = [
            asyncio.create_task(worker())
            for _ in range(min(15, total_pairs))
        ]
        await asyncio.gather(*workers)
        if self._skip_event.is_set():
            log.info(
                "vhost probing: skipped (%d/%d done) -- moving on",
                self._reporter.done, total_pairs,
            )
            self._skip_event.clear()
        log.info("  vhost probing: %d hit(s)", self.report.vhost_hits)

    # -- org graph --------------------------------------------------------

    @staticmethod
    @staticmethod
    async def _fetch_org_page_signals(
        client: httpx.AsyncClient, domain: str
    ) -> tuple[str, set[str], str | None]:
        """One bounded homepage + favicon fetch for a discovered candidate."""
        for scheme in ("https", "http"):
            try:
                resp = await client.get(
                    f"{scheme}://{domain}", timeout=8.0, follow_redirects=True
                )
                if resp.status_code < 200 or resp.status_code >= 400:
                    continue
                body = resp.content[:200_000]
                text = strip_html(body)[:20_000]
                site_ids = extract_site_ids(body)
                favicon_hash = None
                try:
                    import hashlib
                    fav_url = str(httpx.URL(str(resp.url)).join("/favicon.ico"))
                    fav = await client.get(fav_url, timeout=5.0, follow_redirects=True)
                    if fav.status_code == 200 and fav.content:
                        favicon_hash = hashlib.md5(fav.content).hexdigest()
                except httpx.HTTPError:
                    pass
                return text, site_ids, favicon_hash
            except httpx.HTTPError:
                continue
        return "", set(), None

    async def _expand_org(self, client: httpx.AsyncClient) -> None:
        """Detect and report related root-domain candidates.

        Discovery is passive and evidence-scored. A candidate is never
        recursively scanned unless --expand-org was explicitly supplied.
        """
        self.report.sibling_domains = self.org_graph.results()
        stats = self.org_graph.stats
        self.report.org_signals_seen = stats["signals_seen"]
        self.report.org_candidates_added = stats["candidates_added"]
        self.report.org_primary_filtered = stats["primary_filtered"]
        self.report.org_third_party_filtered = stats["third_party_filtered"]

        if not self.report.sibling_domains:
            log.info(
                "Org graph: 0 candidates | %d signals | %d primary and %d third-party/noise filtered",
                stats["signals_seen"], stats["primary_filtered"], stats["third_party_filtered"],
            )
            return

        target_orgs = await lookup_registrant_org(client, self.domain)
        org_text = " ".join(self._org_text_corpus)
        resolved_sibs: list[SiblingDomain] = []
        target_ips = {
            ip for host in self.registry.all()
            if self.scope.in_scope_name(host.name)
            for ip in host.ips
        }
        log.info(
            "Org graph: %d candidate(s) from %d signals | filtered: %d primary, %d third-party/noise",
            len(self.report.sibling_domains), stats["signals_seen"],
            stats["primary_filtered"], stats["third_party_filtered"],
        )

        for index, sib in enumerate(self.report.sibling_domains):
            result = await self.resolver.resolve(sib.domain)
            sib.dns_resolves = bool(result.exists)
            if not result.exists:
                log.info(
                    "  %-30s %-6s DNS unresolved | evidence: %s",
                    sib.domain, sib.confidence.upper(), ", ".join(sib.evidence),
                )
                continue
            resolved_sibs.append(sib)

            # Exact IP overlap is only weak evidence, and is ignored for
            # shared/CDN/cloud hosting where unrelated tenants commonly share IPs.
            shared_ips = target_ips & result.ips
            for shared_ip in sorted(shared_ips):
                _asn, asn_org, _country = await lookup_asn(self.resolver, shared_ip)
                if asn_org and not Scope.is_shared_infra(asn_org):
                    self.org_graph.consider(
                        sib.domain, f"shared_ip_nonshared_asn:{shared_ip} ({asn_org})"
                    )
                    self.report.org_shared_ip_matches += 1
                    break

            sample, candidate_ids, candidate_favicon = await self._fetch_org_page_signals(
                client, sib.domain
            )
            if org_text and sample:
                sib.similarity = cosine_similarity(org_text, sample)

            shared_ids = self._org_site_ids & candidate_ids
            if shared_ids:
                for token in sorted(shared_ids)[:3]:
                    self.org_graph.consider(sib.domain, f"shared_site_id:{token}")
                self.report.org_site_id_matches += 1

            if candidate_favicon and candidate_favicon in self._org_favicon_hashes:
                self.org_graph.consider(sib.domain, "favicon_match:shared favicon hash")
                self.report.org_favicon_matches += 1

            # RDAP is enrichment, not reverse-WHOIS: it can only compare
            # registrant data for candidates already discovered elsewhere.
            if target_orgs and index < 10:
                self.report.org_rdap_checks += 1
                candidate_orgs = await lookup_registrant_org(client, sib.domain)
                matches = target_orgs & candidate_orgs
                if matches:
                    self.org_graph.consider(
                        sib.domain, "rdap_org_match:" + sorted(matches)[0]
                    )
                    self.report.org_rdap_matches += 1

            sim_note = f" | text {sib.similarity * 100:.0f}%" if sib.similarity is not None else ""
            log.info(
                "  %-30s %-6s score %3d | %s%s",
                sib.domain, sib.confidence.upper(), sib.score,
                ", ".join(sib.evidence), sim_note,
            )

        self.report.sibling_domains = self.org_graph.results()
        self.report.org_signals_seen = self.org_graph.stats["signals_seen"]
        self.report.org_candidates_added = self.org_graph.stats["candidates_added"]
        self.report.org_primary_filtered = self.org_graph.stats["primary_filtered"]
        self.report.org_third_party_filtered = self.org_graph.stats["third_party_filtered"]
        if not self.expand_org:
            log.info("  Related domains are discovery leads, not authorization; not scanned.")
            log.info("  Use --expand-org only for domains you are authorized to assess.")
            return

        for sib in resolved_sibs:
            log.info("  expanding into sibling domain %s (mode=%s)...", sib.domain, self.expand_mode.value)
            sub_scope = Scope(root_domains={sib.domain}, ptr_cidr_prefix=self.scope.ptr_cidr_prefix)
            sub_pipeline = Pipeline(
                domain=sib.domain,
                mode=self.expand_mode,
                resolver=self.resolver,
                scope=sub_scope,
                vhost_enabled=self.vhost_enabled,
                expand_org=False,
                user_agent=self.user_agent,
                connect_timeout=self.connect_timeout,
                output=self._output,
            )
            try:
                await sub_pipeline.run()
            except Exception as exc:
                log.warning("sibling scan of %s failed: %s", sib.domain, exc)
                continue

            tag = f"org-sibling:{sib.domain}"
            for host in sub_pipeline.hosts():
                if host.name not in self.registry:
                    merged = self.registry.record_candidate(host.name, "org-sibling", "expand_org", sib.domain)
                    merged.ips |= host.ips
                    merged.cnames = host.cnames or merged.cnames
                    merged.mx |= host.mx
                    merged.ns |= host.ns
                    merged.txt |= host.txt
                    merged.tls = host.tls or merged.tls
                    merged.http = {**merged.http, **host.http}
                    merged.resolved = host.resolved
                    merged.is_wildcard_match = host.is_wildcard_match
                    merged.confidence = host.confidence
                    merged.tags.add(tag)
                    merged.tags |= host.tags

    # -- finalize -----------------------------------------------------------
    #
    # Streaming by design: `_schedule_finalize` is called the instant a host
    # is confirmed (from `_resolve_host` and `_vhost_round`'s probe hits),
    # firing `_finalize_one` as a background task rather than waiting for
    # the whole scan to settle first. The rest of discovery keeps running
    # concurrently -- a host's "+ name ..." announce line gets followed,
    # shortly after and not in lockstep, by its own port/liveness/infra/tech
    # result, instead of every host's result arriving in one lump at the end.

    def _schedule_finalize(self, host: Host) -> None:
        if host.name in self._finalize_scheduled:
            return
        self._finalize_scheduled.add(host.name)
        if not host.ips:
            # Nothing to finalize (no IP yet) -- shouldn't normally happen
            # for a confirmed host, but count it dead rather than queue a
            # task that can never do anything.
            self.report.hosts_dead += 1
            self.report.hosts_finalized += 1
            self._output.no_ip(host)
            return
        if self._client is None:
            # Called before run() opened the shared client -- can't happen
            # on the normal call paths, but `_await_finalize`'s sweep over
            # `self.hosts()` catches anything that slips through.
            return
        task = asyncio.ensure_future(self._finalize_one(host))
        self._finalize_tasks.append(task)

    async def _get_infra(self, ip: str, headers: dict[str, str] | None) -> str:
        if ip not in self._infra_cache:
            self._infra_cache[ip] = await identify_infra(self.resolver, ip, headers)
        return self._infra_cache[ip]

    async def _ports_for_ip(self, ip: str) -> tuple[dict[int, str], str]:
        """Scan an IP once, even when many virtual hostnames resolve to it."""
        if ip in self._port_scan_cache:
            ports, method = self._port_scan_cache[ip]
            return dict(ports), method

        task = self._port_scan_tasks.get(ip)
        if task is None:
            async def scan() -> tuple[dict[int, str], str]:
                async with self._port_sem:
                    return await discover_open_ports(ip, connect_timeout=self.connect_timeout)
            task = asyncio.create_task(scan())
            self._port_scan_tasks[ip] = task

        try:
            ports, method = await asyncio.shield(task)
        finally:
            if task.done():
                self._port_scan_tasks.pop(ip, None)
        self._port_scan_cache[ip] = (dict(ports), method)
        return dict(ports), method

    async def _finalize_one(self, host: Host) -> None:
        """Which ports are actually open (one combined SYN/connect scan
        covering HTTP and non-HTTP ports together), which of those open
        ports really speak HTTP and with what status (every one of them,
        not just the first), which org/reverse-proxy answers for the IP,
        and what stack/CMS/version the headers+body give away.
        """
        ip = sorted(host.ips)[0]

        self._output.activity(host, "ports", "scanning ports", True)
        try:
            open_ports, method = await self._ports_for_ip(ip)
        finally:
            self._output.activity(host, "ports", "scanning ports", False)
        host.open_ports = open_ports
        host.port_scan_method = method

        if not open_ports:
            self.report.hosts_dead += 1
            host.infra_label = await self._get_infra(ip, None)
            self.report.hosts_finalized += 1
            self._announce_finalize(host)
            return

        async def limited_get(url: str, **kwargs):
            async with self._ip_limiter.limit(ip):
                return await self._client.get(url, **kwargs)

        self._output.activity(host, "web", "probing web", True)
        try:
            async with self._http_sem:
                http_hits = await check_liveness(self._client, host.name, open_ports, get=limited_get)
        finally:
            self._output.activity(host, "web", "probing web", False)

        headers_for_infra: dict[str, str] | None = None
        if http_hits:
            host.live = True
            self.report.hosts_live += 1
            tech: set[str] = set()
            for port, profile in http_hits.items():
                scheme = "https" if port in (443, 8443) else "http"
                host.http[f"{scheme}:{port}"] = profile
                host.http_ports[port] = profile.status
                host.open_ports[port] = scheme  # confirmed, not just port-scan guess
                tech |= profile.technologies
                if headers_for_infra is None:
                    headers_for_infra = profile.headers
            host.tech_stack |= tech
            host.http_status = http_hits[min(http_hits)].status
        else:
            self.report.hosts_alive_nonhttp += 1

        host.infra_label = await self._get_infra(ip, headers_for_infra)
        self.report.hosts_finalized += 1
        self._announce_finalize(host)

    def _announce_finalize(self, host: Host) -> None:
        """Render the complete live result as soon as async enrichment ends."""
        self._output.finalized(host)

    async def _await_finalize(self) -> None:
        """Catch up anything not yet scheduled (shouldn't be much -- almost
        every confirmed host is scheduled immediately on confirmation),
        then wait for every in-flight finalize task so the returned report
        reflects a fully settled state.
        """
        for host in self.hosts():
            self._schedule_finalize(host)
        if self._finalize_tasks:
            await gather_with_progress(
                "Finalizing (ports/liveness/infra/tech)",
                self._finalize_tasks,
                log,
                skip_event=self._skip_event,
                reporter=self._reporter,
            )
        log.info(
            "Finalize: %d host(s) checked -- %d live (HTTP), %d live (non-HTTP port), %d dead",
            self.report.hosts_finalized, self.report.hosts_live,
            self.report.hosts_alive_nonhttp, self.report.hosts_dead,
        )

    # -- cloud buckets ------------------------------------------------------

    async def _bucket_scan(self) -> None:
        """Cloud storage bucket discovery. CNAME-derived hints always run --
        they're read straight off the organization's own DNS, already
        collected, and cost nothing extra to confirm. Brand-name guessing
        only runs with bucket_guessing=True (--buckets), since it makes
        real requests against AWS/Google/Azure/DigitalOcean's own
        infrastructure rather than the target's.
        """
        hints: list[tuple[str, str]] = []
        for host in self.hosts():
            hints.extend(hints_from_cname(host.name, host.cnames))

        if hints:
            self.report.buckets_from_cname = await check_cname_hints(self._client, hints)
            if self.report.buckets_from_cname:
                log.info(
                    "Buckets (from CNAME): %d confirmed", len(self.report.buckets_from_cname)
                )

        if not self.bucket_guessing:
            return

        labels = {
            name.split(".")[0] for name in self.registry.names() if name != self.domain
        }
        candidate_limit = {"fast": 60, "normal": 400, "thorough": 800}[self.bucket_mode]
        candidates = guess_candidates(self.domain, labels, max_candidates=candidate_limit)
        provider_count = 3 if self.bucket_mode == "fast" else PROVIDER_COUNT
        log.info(
            "Bucket scan [%s]: %d prioritized candidate(s) across %d provider(s)...",
            self.bucket_mode.upper(), len(candidates), provider_count,
        )
        self.report.buckets_guessed = await check_candidates(
            self._client, candidates, reporter=self._reporter, skip_event=self._skip_event,
            logger=log, mode=self.bucket_mode,
        )
        log.info("Buckets (guessed): %d confirmed", len(self.report.buckets_guessed))

    # -- github recon ---------------------------------------------------

    async def _github_scan(self) -> None:
        """GitHub code search for the domain string (see
        enrich/github_recon.py). No-ops without a token -- GitHub's code
        search API requires one, so there's nothing to try without it.
        """
        if not self.github_token:
            return

        hits = await search_domain_mentions(self._client, self.domain, self.github_token)
        self.report.github_hits = hits
        if not hits:
            log.info("GitHub code search: no mentions found")
            return

        found_hostnames: set[str] = set()
        for hit in hits:
            found_hostnames |= hit.hostnames
        new_names = found_hostnames - self.registry.names()
        for name in new_names:
            self.registry.record_candidate(name, "github", "code_search")
        self.report.github_new_names = len(new_names)
        log.info(
            "GitHub code search: %d file(s) matched, %d new hostname(s) mentioned",
            len(hits), len(new_names),
        )
        if new_names:
            await self._resolve_all(new_names, label="Resolving GitHub-mentioned hostnames")

    # -- entrypoint -----------------------------------------------------

    async def run(self) -> RunReport:
        self._start_skip_listener()
        sources = self._build_sources()
        log.info("Querying %d source(s) for %s...", len(sources), self.domain)
        try:
            self._output.start()
            async with make_client(user_agent=self.user_agent) as client:
                self._client = client
                await asyncio.gather(*(self._run_source(s, client) for s in sources))
                await self._collect_dns_extra()

                self.report.total_candidates = len(self.registry.names())
                log.info("Collected %d unique candidate name(s), resolving...", self.report.total_candidates)
                await self._resolve_all()
                log.info(
                    "Resolved %d of %d candidate(s) (%d filtered as wildcard matches)",
                    self.report.resolved_hosts, self.report.total_candidates, self.report.wildcard_filtered,
                )

                if self.mode in (Mode.ACTIVE, Mode.DEEP):
                    log.info("Checking authoritative NS for DNSSEC/NSEC...")
                    await self._nsec_scan()

                    log.info("Generating and resolving permutations...")
                    await self._permutation_round()
                    log.info("Permutation round found %d new host(s)", self.report.permutation_hits)

                # Start web/TLS enrichment before optional deep-brute so the
                # user sees crawling as soon as the first live hosts exist.
                if self.mode == Mode.DEEP:
                    log.info("Starting deep correlation (TLS SAN, HTTP crawl, ASN/PTR sweep, vhost probing)...")
                    await self._deep_round(client)
                    log.info("Deep correlation found %d new host(s)", self.report.deep_hits)

                if self.deep_brute:
                    log.info("Generating and resolving deep-brute pattern mutations...")
                    await self._deep_brute_round()
                    log.info("Deep-brute round found %d new host(s)", self.report.deep_brute_hits)
                    # Enrich only the newly discovered hosts; already crawled
                    # hosts are skipped by _deep_processed_hosts.
                    if self.mode == Mode.DEEP:
                        log.info("Enriching new deep-brute discoveries...")
                        await self._deep_round(client)

                await self._expand_org(client)

                if self.github_token:
                    log.info("Searching GitHub code for domain mentions...")
                    await self._github_scan()

                log.info("Waiting for finalize passes still in flight (ports/liveness/infra/tech)...")
                await self._await_finalize()

                log.info("Checking for cloud storage buckets...")
                await self._bucket_scan()
        finally:
            self._stop_skip_listener()
            # One shared bar for the whole scan (see __init__) -- this is
            # the single place that ends its line, however the run got
            # here (finished cleanly, raised, or a sub-pipeline's run()
            # returns control back to _expand_org's caller).
            self._reporter.finish()
            self._output.stop()

        return self.report

    def hosts(self, include_wildcards: bool = False) -> list[Host]:
        return [
            h
            for h in self.registry.all()
            if h.resolved and (include_wildcards or not h.is_wildcard_match)
        ]
