"""Shared scan-execution + result-printing code, used by both the one-shot
Typer CLI (`cli.py`) and the persistent interactive console (`console.py`)
so the two front-ends never duplicate (and drift out of sync on) the same
"build a Pipeline, run it, save it, print the summary" logic.

`ScanSettings` is the one place every tunable setting lives; both front
ends build one of these (from CLI flags, or from the console's `set`
commands) and hand it to `run_scan`.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from pathlib import Path

from subscout.core.models import Host
from subscout.output import heading
from subscout.core.pipeline import Mode, Pipeline, RunReport
from subscout.core.resolver import Resolver
from subscout.enrich.portscan import DEFAULT_CONNECT_TIMEOUT
from subscout.core.scope import Scope
from subscout.sources.base import pick_user_agent
from subscout.storage.exporters import export_csv, export_json, export_txt
from subscout.storage.sqlite_store import Store

log = logging.getLogger("subscout")


@dataclass
class ScanSettings:
    """Every setting a scan can be tuned with. Field defaults here are the
    tool's overall defaults -- the CLI's Typer options and the console's
    mode presets both start from `ScanSettings()` and override from there,
    so there's exactly one place that defines what "default" means.
    """

    domain: str = ""
    mode: Mode = Mode.DEEP
    out_dir: Path = Path("./subscout-output")
    wordlist: Path | None = None
    db: Path = Path("./subscout.db")
    ptr_prefix: int = 24
    no_vhost: bool = False
    dns_rate: float = 200.0
    ip_rate: float = 5.0
    expand_org: bool = False
    expand_mode: Mode = Mode.PASSIVE
    buckets: bool = False
    bucket_mode: str = "normal"
    deep_brute: bool = False
    github_token: str | None = None
    nsec_walk: bool = False
    user_agent: str | None = None
    random_user_agent: bool = False
    verbose: bool = False
    debug: bool = False
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT

    def describe(self) -> list[tuple[str, str, str]]:
        """(option name, current value, one-line description) for every
        setting -- what the console's `show options` table is built from.
        Kept here, next to the field definitions, so a new setting only
        has to be described in one place.
        """
        return [
            ("DOMAIN", self.domain or "(not set)", "Root domain to enumerate, e.g. example.com"),
            ("MODE", self.mode.value, "passive | active | deep"),
            ("OUT_DIR", str(self.out_dir), "Where to write JSON/CSV/TXT results"),
            ("WORDLIST", str(self.wordlist) if self.wordlist else "(default)", "Custom brute-force wordlist path"),
            ("DB", str(self.db), "SQLite history/diff database path"),
            ("PTR_PREFIX", str(self.ptr_prefix), "CIDR prefix for deep-mode PTR sweeps"),
            ("VHOST_PROBING", "enabled" if not self.no_vhost else "disabled", "Probe virtual hosts on reachable HTTPS IPs"),
            ("DNS_RATE", str(self.dns_rate), "Max DNS queries/sec per resolver"),
            ("IP_RATE", str(self.ip_rate), "Max HTTP requests/sec against any single target IP"),
            ("EXPAND_ORG", str(self.expand_org), "Also SCAN candidate sibling org domains (not just list them)"),
            ("EXPAND_MODE", self.expand_mode.value, "Mode used for sibling-domain sub-scans"),
            ("BUCKETS", str(self.buckets), "Also guess cloud storage bucket names"),
            ("BUCKET_MODE", self.bucket_mode, "Bucket scan depth: fast | normal | thorough"),
            ("DEEP_MUTATION", str(self.deep_brute), "Pattern-aware hostname mutations (ACTIVE/DEEP only)"),
            ("GITHUB_TOKEN", "(set)" if self.github_token else "(not set)", "GitHub token for code-search recon"),
            ("NSEC_WALK", str(self.nsec_walk), "Attempt full NSEC zone walking (ACTIVE/DEEP only)"),
            ("USER_AGENT", self.user_agent or "(default)", "Custom User-Agent; setting it disables randomization"),
            ("RANDOM_USER_AGENT", str(self.random_user_agent), "Random browser UA (used only when no custom UA is set)"),
            ("VERBOSE", str(self.verbose), "Show per-stage progress/summary log lines"),
            ("DEBUG", str(self.debug), "Show full per-host source attribution (where each name came from)"),
            (
                "CONNECT_TIMEOUT",
                str(self.connect_timeout),
                "Per-port timeout (sec) for the fallback TCP-connect port scan (no raw sockets)",
            ),
        ]


@dataclass
class ScanOutcome:
    report: RunReport
    hosts: list[Host]
    elapsed: float
    json_path: Path
    txt_path: Path
    csv_path: Path
    diff: tuple[set[str], set[str]] | None


def _configure_logging(settings: ScanSettings) -> None:
    level = logging.INFO if (settings.verbose or settings.debug) else logging.WARNING
    logging.basicConfig(level=level, format="%(message)s", force=True)
    # httpx/httpcore log one line per HTTP request at INFO -- deep mode makes
    # hundreds of requests, which would otherwise spam the terminal and
    # constantly interrupt the progress bar. The subscout logger's own
    # per-stage summaries are more useful here, so keep those and silence
    # the rest.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def build_pipeline(settings: ScanSettings) -> Pipeline:
    scope = Scope(root_domains={settings.domain}, ptr_cidr_prefix=settings.ptr_prefix)
    resolver = Resolver(rate_per_sec=settings.dns_rate)
    return Pipeline(
        domain=settings.domain,
        mode=settings.mode,
        resolver=resolver,
        scope=scope,
        wordlist_path=str(settings.wordlist) if settings.wordlist else None,
        vhost_enabled=not settings.no_vhost,
        expand_org=settings.expand_org,
        expand_mode=settings.expand_mode,
        bucket_guessing=settings.buckets,
        bucket_mode=settings.bucket_mode,
        deep_brute=settings.deep_brute,
        github_token=settings.github_token,
        ip_rate_per_sec=settings.ip_rate,
        nsec_walk=settings.nsec_walk,
        user_agent=pick_user_agent(custom=settings.user_agent, randomize=settings.random_user_agent),
        debug=settings.debug,
        connect_timeout=settings.connect_timeout,
    )


async def run_scan(settings: ScanSettings) -> ScanOutcome:
    """Build a Pipeline from `settings`, run it, persist to the SQLite
    history store, export JSON/CSV/TXT, and return everything the caller
    needs to print a summary. Does not print anything itself -- see
    `print_summary` -- so a caller that wants a different presentation
    (the console, say) can still reuse all of this.
    """
    _configure_logging(settings)
    settings.out_dir.mkdir(parents=True, exist_ok=True)

    pipeline = build_pipeline(settings)

    store = Store(settings.db)
    run_id = store.start_run(settings.domain, settings.mode.value)

    print(f"Scanning {settings.domain} (mode={settings.mode.value})...")
    if settings.user_agent or settings.random_user_agent:
        print(f"  User-Agent: {pipeline.user_agent}")

    t0 = time.monotonic()
    report = await pipeline.run()
    elapsed = time.monotonic() - t0

    hosts = pipeline.hosts()
    store.save_hosts(run_id, hosts)
    store.finish_run(run_id)

    json_path = settings.out_dir / f"{settings.domain}.json"
    txt_path = settings.out_dir / f"{settings.domain}.txt"
    csv_path = settings.out_dir / f"{settings.domain}.csv"
    export_json(hosts, json_path)
    export_txt(hosts, txt_path)
    export_csv(hosts, csv_path)

    diff = store.diff_latest(settings.domain)
    store.close()

    return ScanOutcome(
        report=report, hosts=hosts, elapsed=elapsed,
        json_path=json_path, txt_path=txt_path, csv_path=csv_path, diff=diff,
    )


def run_scan_sync(settings: ScanSettings) -> ScanOutcome:
    return asyncio.run(run_scan(settings))


# -- summary printing -----------------------------------------------------

def _print_host_table(hosts: list[Host]) -> None:
    """One aligned table: status, name, IP, who actually answers (edge vs
    origin), and whatever stack/CMS/version the headers+body gave away.
    """
    if not hosts:
        return

    rows = []
    for h in sorted(hosts, key=lambda h: h.name):
        http_parts = [f"{port}:{status}" for port, status in sorted(h.http_ports.items())]
        other_parts = sorted(
            {label for port, label in h.open_ports.items() if port not in h.http_ports}
        )
        parts = http_parts + other_parts
        if h.http_ports and all(code >= 400 for code in h.http_ports.values()):
            status = "HTTP ERROR (" + ", ".join(http_parts) + ")"
        else:
            status = ", ".join(parts) if parts else "DEAD"
        ip = next(iter(sorted(h.ips)), "-")
        infra = h.infra_label or "-"
        tech = ", ".join(sorted(h.tech_stack)) or "-"
        rows.append((status, h.name, ip, infra, tech))

    status_w = min(max([len(r[0]) for r in rows] + [len("STATUS")]), 28)
    name_w = max([len(r[1]) for r in rows] + [len("NAME")])
    ip_w = max([len(r[2]) for r in rows] + [len("IP")])
    infra_w = min(max([len(r[3]) for r in rows] + [len("INFRA")]), 42)

    header = f"{'STATUS':<{status_w}} {'NAME':<{name_w}} {'IP':<{ip_w}} {'INFRA':<{infra_w}} TECH"
    print(f"\n{header}")
    print("-" * len(header))
    for status, name, ip, infra, tech in rows:
        status_disp = status if len(status) <= status_w else status[: status_w - 1] + "…"
        infra_disp = infra if len(infra) <= infra_w else infra[: infra_w - 1] + "…"
        print(f"{status_disp:<{status_w}} {name:<{name_w}} {ip:<{ip_w}} {infra_disp:<{infra_w}} {tech}")


def print_summary(settings: ScanSettings, outcome: ScanOutcome) -> None:
    report = outcome.report
    hosts = outcome.hosts
    mode = settings.mode

    web_hosts = sum(1 for host in hosts if host.live)
    service_hosts = sum(1 for host in hosts if host.open_ports and not host.live)
    no_ports = sum(1 for host in hosts if not host.open_ports)
    print(f"\n{heading('SCAN COMPLETE')}  {settings.domain}  ·  {outcome.elapsed:.1f}s")
    print(
        f"  Assets: {len(hosts)} confirmed  |  {web_hosts} web  |  "
        f"{service_hosts} service-only  |  {no_ports} no open ports"
    )
    print(
        f"  Discovery: {report.total_candidates} candidates  |  "
        f"{report.wildcard_filtered} wildcard-filtered"
    )
    if mode in (Mode.ACTIVE, Mode.DEEP):
        print(f"  permutation hits : {report.permutation_hits}")
        if settings.deep_brute:
            print(f"  deep-brute hits  : {report.deep_brute_hits}")
    if mode == Mode.DEEP:
        print(f"  deep-correlation hits (TLS SAN / crawl / PTR): {report.deep_hits}")
        print(f"    tls san     : {report.tls_hosts_checked} host(s) checked -> {report.tls_san_new_names} new")
        print(
            f"    http/crawl  : {report.http_hosts_probed} probed "
            f"({report.http_probe_failures} no response), {report.crawl_pages_fetched} page(s) crawled "
            f"-> {report.crawl_new_names} new"
        )
        print(f"    ptr sweep   : {report.ptr_ips_swept} ip(s) swept -> {report.ptr_new_names} new")
        print(f"    vhost probe : {report.vhost_hits} hit(s)")
        print(f"    csp headers : {report.csp_headers_checked} checked -> {report.csp_new_names} new")
        print(
            f"    source maps : {report.sourcemap_files_checked} checked, "
            f"{report.sourcemap_files_found} found -> {report.sourcemap_new_names} new"
        )
        print(
            f"    crawl detail: {report.crawl_pages_skipped_non_html} non-HTML skipped | "
            f"{report.crawl_technologies_found} tech fingerprints | "
            f"{report.crawl_site_ids_found} site IDs"
        )

    print(
        f"  finalize (liveness/infra/tech): {report.hosts_finalized} host(s) checked -> "
        f"{report.hosts_live} live (HTTP), {report.hosts_alive_nonhttp} live (non-HTTP port), "
        f"{report.hosts_dead} dead"
    )
    print("  Live host cards were printed as each asynchronous check completed.")

    if mode == Mode.DEEP or report.org_signals_seen:
        print(
            f"\nOrg graph: {len(report.sibling_domains)} candidate(s) | "
            f"{report.org_signals_seen} signals | "
            f"filtered {report.org_primary_filtered} primary / "
            f"{report.org_third_party_filtered} third-party-noise"
        )
        if report.sibling_domains:
            for sib in report.sibling_domains:
                sim = f" | text {sib.similarity * 100:.0f}%" if sib.similarity is not None else ""
                dns_label = "DNS OK" if sib.dns_resolves is True else (
                    "NO DNS" if sib.dns_resolves is False else "DNS ?"
                )
                evidence_labels = list(dict.fromkeys(
                    note.split(":", 1)[0] for note in sib.evidence[:4]
                ))
                print(
                    f"  - {sib.domain:<28} {sib.confidence.upper():<6} "
                    f"{dns_label:<6} score {sib.score:>3} | "
                    f"{', '.join(evidence_labels)}{sim}"
                )
            if report.crawl_link_sibling_hints:
                print(f"  repeated crawl-link hints: {report.crawl_link_sibling_hints}")
            print(
                f"  corroboration: RDAP {report.org_rdap_matches}/{report.org_rdap_checks}, "
                f"favicon {report.org_favicon_matches}, site-ID {report.org_site_id_matches}, "
                f"dedicated-IP {report.org_shared_ip_matches}"
            )
            if not settings.expand_org:
                print("  Not scanned. Use --expand-org only for domains you are authorized to assess.")
        else:
            print("  No candidates survived the evidence filters; see signal/filter counts above.")

    all_buckets = report.buckets_from_cname + report.buckets_guessed
    if all_buckets:
        print(f"\nCloud storage buckets: {len(all_buckets)} confirmed:")
        for b in sorted(all_buckets, key=lambda b: (b.provider, b.bucket)):
            source = "cname" if b in report.buckets_from_cname else "guessed"
            visibility = "PUBLIC listing" if b.public_listing else "exists, not publicly listable"
            extra = f" ({b.note})" if b.note else ""
            print(f"  - [{b.provider}] {b.bucket}{extra} -- {visibility} ({source}, {b.url})")
    elif settings.buckets:
        print("\nCloud storage buckets: none found")

    if report.github_hits:
        print(
            f"\nGitHub code search: {len(report.github_hits)} file(s) matched, "
            f"{report.github_new_names} new hostname(s) mentioned in code"
        )
        for hit in report.github_hits:
            if hit.hostnames:
                print(f"  - {hit.repo}:{hit.path} -- {', '.join(sorted(hit.hostnames))}")
                print(f"    {hit.url}")
    elif settings.github_token:
        print("\nGitHub code search: no mentions found")

    failed = [s for s in report.sources if s.error]
    if failed:
        print("\nSources with issues:")
        for s in failed:
            print(f"  - {s.name}: {s.error}")

    if report.nameservers:
        print(f"\nNameservers ({len(report.nameservers)}):")
        for ns, provider in report.nameservers:
            print(f"  - {ns}  [{provider}]")
        if mode in (Mode.ACTIVE, Mode.DEEP):
            nsec_note = {
                "nsec": "plain NSEC -- zone walk possible"
                + ("" if settings.nsec_walk else " (set NSEC_WALK/--nsec-walk to try it)"),
                "nsec3": "NSEC3 (hashed) -- zone walk not viable",
                "none": "no DNSSEC denial-of-existence detected",
                "not checked": "not checked",
            }.get(report.nsec_status, report.nsec_status)
            print(f"  DNSSEC: {nsec_note}")
            if settings.nsec_walk and report.nsec_status == "nsec":
                print(f"  NSEC walk: {report.nsec_walk_new_names} new name(s) found")

    if outcome.diff:
        new, missing = outcome.diff
        if new:
            print(f"\nNew since last run (+{len(new)}): {', '.join(sorted(new)[:20])}")
        if missing:
            print(f"Missing since last run (-{len(missing)}): {', '.join(sorted(missing)[:20])}")

    print(f"\nWrote: {outcome.json_path}, {outcome.txt_path}, {outcome.csv_path}")


def run_scan_and_report(settings: ScanSettings) -> ScanOutcome:
    """Convenience wrapper: run the scan, print the summary, return the
    outcome in case the caller (console) wants to inspect it further.
    """
    outcome = run_scan_sync(settings)
    print_summary(settings, outcome)
    return outcome
