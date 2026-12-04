from __future__ import annotations

from pathlib import Path

import typer

from subscout.core.pipeline import Mode
from subscout.runner import ScanSettings, run_scan_and_report

app = typer.Typer(add_completion=False, help="NoWRecon -- subdomain enumeration and recon.")


@app.command()
def scan(
    domain: str | None = typer.Argument(
        None,
        help="Root domain to enumerate, e.g. example.com. Omit it to launch the interactive console instead.",
    ),
    mode: Mode = typer.Option(Mode.DEEP, help="passive | active | deep"),
    out_dir: Path = typer.Option(Path("./subscout-output"), help="Where to write results"),
    wordlist: Path | None = typer.Option(None, help="Custom brute-force wordlist"),
    db: Path = typer.Option(Path("./subscout.db"), help="SQLite history/diff database"),
    ptr_prefix: int = typer.Option(24, help="CIDR prefix for deep-mode PTR sweeps"),
    no_vhost: bool = typer.Option(False, help="Disable deep-mode vhost probing"),
    dns_rate: float = typer.Option(
        200.0,
        help=(
            "Max DNS queries/sec PER RESOLVER (each of the 6 public resolvers in the pool gets "
            "its own independent budget, so total throughput scales with the pool size -- lower "
            "this if you get a lot of timeouts)"
        ),
    ),
    ip_rate: float = typer.Option(
        5.0,
        "--ip-rate",
        help=(
            "Max HTTP requests/sec against any single target IP, independent of the global "
            "concurrency caps -- protects one non-CDN'd origin from disproportionate load just "
            "because several hostnames in this scan happen to share it (vhost probing especially). "
            "Lower for extra caution, raise only with real authorization to push harder"
        ),
    ),
    expand_org: bool = typer.Option(
        False,
        "--expand-org",
        help=(
            "Also scan candidate sibling domains the org graph finds via SPF/DMARC/MX/shared-TLS-cert "
            "evidence (off by default: evidence of common ownership is not the same as authorization to scan it)"
        ),
    ),
    expand_mode: Mode = typer.Option(
        Mode.PASSIVE, help="Mode to use for sibling-domain sub-scans when --expand-org is set"
    ),
    buckets: bool = typer.Option(
        False,
        "--buckets",
        help=(
            "Also guess cloud storage bucket names (S3/GCS/Azure Blob/DO Spaces) from the domain's "
            "brand and found labels (off by default: this hits AWS/Google/Azure/DO infra, not the "
            "target's own; CNAME-derived bucket hints from the target's own DNS always run regardless)"
        ),
    ),
    bucket_mode: str = typer.Option(
        "normal", "--bucket-mode",
        help="Bucket discovery depth: fast (small shortlist), normal, or thorough (larger candidate set).",
    ),
    deep_brute: bool = typer.Option(
        False,
        "--deep-brute",
        help=(
            "Extra pattern-aware mutation round on top of the normal permutation round: mines naming "
            "conventions from names already found at this target and from a curated dev/staging/CI "
            "wordlist (off by default -- heavier and still probabilistic, ACTIVE/DEEP mode only)"
        ),
    ),
    github_token: str | None = typer.Option(
        None,
        "--github-token",
        envvar="GITHUB_TOKEN",
        help=(
            "GitHub personal access token (no scopes needed) to search public code for domain "
            "mentions -- hardcoded hostnames in configs/CI files/docker-compose that never show up "
            "in DNS. Off without a token (GitHub's code search API requires one); also reads $GITHUB_TOKEN"
        ),
    ),
    nsec_walk: bool = typer.Option(
        False,
        "--nsec-walk",
        help=(
            "Attempt full NSEC zone walking if the target's DNSSEC setup allows it (ACTIVE/DEEP only) "
            "-- can enumerate the whole zone in one pass with no brute force, but only works on zones "
            "using plain NSEC (not NSEC3, which most modern setups use instead). Off by default: this "
            "is many direct queries against the target's own NS, and the walk itself is experimental "
            "(unverified against a live NSEC zone) -- the cheap one-query DNSSEC check always runs "
            "regardless of this flag"
        ),
    ),
    user_agent: str | None = typer.Option(
        None,
        "--user-agent",
        help="Use this exact User-Agent string for every HTTP request this run makes. Overrides --random-user-agent",
    ),
    random_user_agent: bool = typer.Option(
        False,
        "--random-user-agent",
        help=(
            "Pick one real-browser-looking User-Agent (Chrome/Firefox/Safari, desktop or mobile) for "
            "this whole run, instead of subscout's own identifiable UA string. Picked once per run, "
            "not rotated per request. Ignored if --user-agent is also given"
        ),
    ),
    connect_timeout: float | None = typer.Option(
        None,
        "--connect-timeout",
        help=(
            "Per-port timeout (seconds) for the fallback TCP-connect port scan used when raw "
            "sockets aren't available (no root/setcap) -- default 3.0s. Raise this if live hosts "
            "are coming back DEAD: a target under load, a slow path, or this machine itself being "
            "busy with a big concurrent scan can make a genuinely open port miss a short window. "
            "A port that doesn't answer on the first pass already gets one automatic retry "
            "regardless of this setting; this only changes how long each individual attempt waits"
        ),
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show per-stage progress/summary log lines"),
    debug: bool = typer.Option(
        False,
        "--debug",
        help=(
            "Show full per-host output: the early discovery line with which source(s) found each "
            "name, in addition to the consolidated result line every host already gets once its "
            "ports/infra/tech are known. Off by default -- that attribution breakdown is noise for "
            "a working scan, the consolidated line has the information that matters"
        ),
    ),
):
    """Run a scan against DOMAIN and write JSON/CSV/TXT to --out-dir.

    Run with no DOMAIN at all to launch NoWRecon's interactive console
    instead (a persistent `set`/`show`/`run` session, like msfconsole,
    rather than a one-shot scan).
    """
    if domain is None:
        from subscout.console import launch

        launch()
        return

    settings = ScanSettings(
        domain=domain,
        mode=mode,
        out_dir=out_dir,
        wordlist=wordlist,
        db=db,
        ptr_prefix=ptr_prefix,
        no_vhost=no_vhost,
        dns_rate=dns_rate,
        ip_rate=ip_rate,
        expand_org=expand_org,
        expand_mode=expand_mode,
        buckets=buckets,
        bucket_mode=bucket_mode,
        deep_brute=deep_brute,
        github_token=github_token,
        nsec_walk=nsec_walk,
        user_agent=user_agent,
        random_user_agent=random_user_agent,
        verbose=verbose,
        debug=debug,
        **({"connect_timeout": connect_timeout} if connect_timeout is not None else {}),
    )
    run_scan_and_report(settings)


if __name__ == "__main__":
    app()
