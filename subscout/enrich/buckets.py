"""Cloud storage bucket discovery: S3, GCS, Azure Blob, DigitalOcean Spaces,
Backblaze B2, Wasabi, Linode/Akamai Object Storage, Alibaba OSS, Scaleway.

Two independent ways a bucket ends up in the result, deliberately kept
separate because they have very different trust levels:

1. `hints_from_cname()` -- free and precise. A host's own CNAME chain
   (already collected by every DNS resolve this tool does) sometimes points
   straight at a cloud storage endpoint (`assets.example.com` ->
   `example-assets.s3.amazonaws.com`). That's not a guess, it's the
   organization's own DNS record naming its own bucket.

2. `guess_candidates()` -- brand-name guessing. Takes the root domain and
   labels already found during the scan (api, app, assets, cdn, static,
   backup, ...) and builds plausible bucket names
   (`company`, `company-assets`, `company-backup-prod`, ...), the same way
   a human operator would try a handful of obvious names by hand. This
   makes real HTTP requests against AWS/Google/Azure/DigitalOcean's own
   infrastructure (not the target's), so it's opt-in at the CLI level, not
   run by default.

Every check here is read-only (HEAD/GET) -- no write/PUT probing against
third-party infrastructure, ever. Existence + "is it publicly listable" is
reported; nothing is downloaded or modified.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass

import httpx

from subscout.core.progress import ProgressReporter, gather_with_progress

_CNAME_PATTERNS: list[tuple[re.Pattern, str]] = [
    # AWS S3 -- bucket name is the CNAME target's own leftmost label(s)
    (re.compile(r"^(?P<bucket>[a-z0-9.\-]+)\.s3[.-][a-z0-9-]*\.amazonaws\.com$", re.IGNORECASE), "s3"),
    (re.compile(r"^(?P<bucket>[a-z0-9.\-]+)\.s3\.amazonaws\.com$", re.IGNORECASE), "s3"),
    # DigitalOcean Spaces -- <bucket>.<region>.digitaloceanspaces.com
    (
        re.compile(r"^(?P<bucket>[a-z0-9-]+)\.[a-z0-9-]+\.digitaloceanspaces\.com$", re.IGNORECASE),
        "do_spaces",
    ),
    # Azure Blob -- <account>.blob.core.windows.net (bucket == storage account)
    (re.compile(r"^(?P<bucket>[a-z0-9]+)\.blob\.core\.windows\.net$", re.IGNORECASE), "azure_blob"),
    # Backblaze B2 (S3-compatible endpoint)
    (
        re.compile(r"^(?P<bucket>[a-z0-9.\-]+)\.s3\.[a-z0-9-]+\.backblazeb2\.com$", re.IGNORECASE),
        "b2",
    ),
    # Wasabi
    (
        re.compile(r"^(?P<bucket>[a-z0-9.\-]+)\.s3\.[a-z0-9-]+\.wasabisys\.com$", re.IGNORECASE),
        "wasabi",
    ),
    # Linode (now Akamai Cloud) Object Storage
    (
        re.compile(r"^(?P<bucket>[a-z0-9-]+)\.[a-z0-9-]+\.linodeobjects\.com$", re.IGNORECASE),
        "linode",
    ),
    # Alibaba Cloud OSS
    (
        re.compile(r"^(?P<bucket>[a-z0-9-]+)\.oss-[a-z0-9-]+\.aliyuncs\.com$", re.IGNORECASE),
        "oss",
    ),
    # Scaleway Object Storage
    (
        re.compile(r"^(?P<bucket>[a-z0-9.\-]+)\.s3\.[a-z0-9-]+\.scw\.cloud$", re.IGNORECASE),
        "scaleway",
    ),
]

# GCS static-website hosting CNAMEs the alias domain itself to this fixed
# target -- the "bucket name" there is the alias (source) hostname, not
# anything in the CNAME target, so it needs its own branch below rather
# than a bucket-in-target regex.
_GCS_WEBSITE_TARGETS = {"c.storage.googleapis.com", "storage.googleapis.com"}


def hints_from_cname(host_name: str, cnames: list[str]) -> list[tuple[str, str]]:
    """Returns [(provider, bucket_name), ...] implied by this host's own
    CNAME chain. Zero guessing -- every hit here is the organization's own
    DNS pointing at its own cloud storage.
    """
    hits: list[tuple[str, str]] = []
    for target in cnames:
        target = target.rstrip(".").lower()
        if target in _GCS_WEBSITE_TARGETS:
            hits.append(("gcs", host_name))
            continue
        for pattern, provider in _CNAME_PATTERNS:
            m = pattern.match(target)
            if m:
                hits.append((provider, m.group("bucket")))
                break
    return hits


# Suffixes that show up constantly on real company buckets -- kept short
# and curated (not combinatorially generated) specifically so this doesn't
# produce the kind of noise a blind cross-product would.
_BUCKET_SUFFIXES = [
    "", "-assets", "-static", "-media", "-uploads", "-files", "-data",
    "-backup", "-backups", "-archive", "-logs", "-prod", "-production",
    "-dev", "-staging", "-test", "-public", "-private", "-cdn", "-www",
    "-storage", "-s3", "-content",
]

# Region lists for the providers whose bucket hostname embeds the region --
# a handful of the most common ones per provider, not exhaustive, to keep
# the per-candidate request count bounded (same tradeoff as DO Spaces).
_DO_REGIONS = ["nyc3", "sfo3", "ams3", "sgp1", "fra1"]
_B2_REGIONS = ["us-west-000", "us-west-001", "us-west-002", "eu-central-003"]
_WASABI_REGIONS = ["us-east-1", "us-east-2", "us-west-1", "eu-central-1", "eu-west-1", "ap-northeast-1"]
_LINODE_REGIONS = ["us-east-1", "eu-central-1", "ap-south-1", "us-southeast-1"]
_OSS_REGIONS = ["cn-hangzhou", "cn-shanghai", "cn-beijing", "us-west-1", "ap-southeast-1"]
_SCALEWAY_REGIONS = ["fr-par", "nl-ams", "pl-waw"]


def _brand_tokens(domain: str, labels: set[str]) -> set[str]:
    """Base name(s) to build candidates from: the registrable domain's own
    name (without the TLD), plus any already-found subdomain labels that
    look like a real word rather than scan noise (short, alphanumeric).
    """
    root_label = domain.split(".")[0]
    tokens = {root_label}
    for label in labels:
        label = label.strip().lower()
        if 2 <= len(label) <= 20 and re.fullmatch(r"[a-z0-9]+", label):
            tokens.add(label)
    return tokens


def guess_candidates(domain: str, labels: set[str], max_candidates: int = 400) -> list[str]:
    """Bucket-name candidates from the domain's own brand + discovered
    labels, combined with a short curated suffix list -- not a blind
    cross-product: tokens come only from this target's own name and its
    own already-found subdomains, never from a generic dictionary.
    """
    root_label = domain.split(".")[0].lower()
    tokens = _brand_tokens(domain, labels)
    ordered_tokens = [root_label] + sorted(tokens - {root_label})
    candidates: list[str] = []
    seen: set[str] = set()
    for token in ordered_tokens:
        for suffix in _BUCKET_SUFFIXES:
            name = f"{token}{suffix}"
            if name not in seen:
                seen.add(name)
                candidates.append(name)
            if len(candidates) >= max_candidates:
                return candidates
    return candidates


def _response_confirms_bucket(resp: httpx.Response, provider: str) -> tuple[bool, bool, str]:
    """Conservative provider-aware existence and public-listing verdict.

    A generic 403/400/5xx is not proof that a bucket exists. Accept a 200
    response, a provider-specific access-denied code, or a region redirect
    carrying the provider's bucket-region header.
    """
    body = resp.text[:5000].lower()
    code = (resp.headers.get("x-ms-error-code") or "").lower()
    if resp.status_code == 200:
        return True, True, "public response"
    if provider == "azure_blob":
        known = ("authorizationfailure", "authenticationfailed", "containernotfound",
                 "invalidqueryparametervalue", "missingrequiredqueryparameter")
        if code in known or any(f"<code>{item}</code>" in body for item in known):
            return True, False, f"provider response: {code or 'Azure storage error'}"
        return False, False, "unverified Azure response"
    xml_codes = (
        "<code>accessdenied</code>", "<code>allaccessdisabled</code>",
        "<code>authorizationheadermalformed</code>", "<code>permanentredirect</code>",
    )
    region_header = any(k in resp.headers for k in (
        "x-amz-bucket-region", "x-amz-region", "x-goog-bucket-location"
    ))
    if resp.status_code in (301, 307) and region_header:
        return True, False, "provider region redirect"
    if resp.status_code in (400, 403) and any(code in body for code in xml_codes):
        return True, False, "provider access/error response"
    return False, False, "response does not confirm bucket"


@dataclass
class BucketHit:
    provider: str
    bucket: str
    url: str
    status: int | None
    public_listing: bool
    note: str = ""


async def _check_s3(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    url = f"https://{bucket}.s3.amazonaws.com/"
    try:
        resp = await client.get(url, timeout=6.0)
    except httpx.HTTPError:
        return None
    confirmed, public, note = _response_confirms_bucket(resp, "s3")
    if not confirmed:
        return None
    return BucketHit("s3", bucket, url, resp.status_code, public, note)


async def _check_gcs(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    url = f"https://storage.googleapis.com/{bucket}"
    try:
        resp = await client.get(url, timeout=6.0)
    except httpx.HTTPError:
        return None
    confirmed, public, note = _response_confirms_bucket(resp, "gcs")
    if not confirmed:
        return None
    return BucketHit("gcs", bucket, url, resp.status_code, public, note)


async def _check_azure(client: httpx.AsyncClient, account: str) -> BucketHit | None:
    # A storage account that doesn't exist fails DNS resolution outright
    # (each account gets its own subdomain only once created), which
    # httpx/the underlying resolver surfaces as a connect error here --
    # that's the real "doesn't exist" signal for Azure, not a status code.
    url = f"https://{account}.blob.core.windows.net/?comp=list"
    try:
        resp = await client.get(url, timeout=6.0)
    except httpx.HTTPError:
        return None
    # Anonymous container listing at the account root is unusual (normally
    # scoped per-container) -- 200 here means it's wide open; 400/403 still
    # confirm the account exists, just not openly listable this way.
    confirmed, public, note = _response_confirms_bucket(resp, "azure_blob")
    if not confirmed:
        return None
    return BucketHit("azure_blob", account, url, resp.status_code, public, note)


async def _check_region_based(
    client: httpx.AsyncClient, bucket: str, provider: str, host_template: str, regions: list[str]
) -> BucketHit | None:
    """Shared shape for every provider whose bucket hostname embeds a
    region (DO Spaces, B2, Wasabi, Linode, OSS, Scaleway) -- tries every
    candidate region's endpoint AT ONCE, not one after another.

    A region list only exists because the provider doesn't put the region
    in anything else we can look up -- it's not a sequence of likelihood,
    so trying them one at a time just stacks up timeouts for no benefit:
    a bucket that doesn't exist in ANY region (the overwhelming majority
    of guessed candidates) used to cost `len(regions)` sequential timeouts
    before this returned None. In parallel it costs one.
    """
    async def try_region(region: str) -> BucketHit | None:
        url = f"https://{host_template.format(bucket=bucket, region=region)}/"
        try:
            resp = await client.get(url, timeout=5.0)
        except httpx.HTTPError:
            return None
        confirmed, public, verdict = _response_confirms_bucket(resp, provider)
        if not confirmed:
            return None
        return BucketHit(provider, bucket, url, resp.status_code, public, note=f"region={region}; {verdict}")

    results = await asyncio.gather(*(try_region(r) for r in regions))
    # Deterministic pick (region list order), not completion order -- a
    # parallel gather can have the slower region's response land first.
    for hit in results:
        if hit is not None:
            return hit
    return None


async def _check_do_spaces(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "do_spaces", "{bucket}.{region}.digitaloceanspaces.com", _DO_REGIONS
    )


async def _check_b2(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "b2", "{bucket}.s3.{region}.backblazeb2.com", _B2_REGIONS
    )


async def _check_wasabi(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "wasabi", "{bucket}.s3.{region}.wasabisys.com", _WASABI_REGIONS
    )


async def _check_linode(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "linode", "{bucket}.{region}.linodeobjects.com", _LINODE_REGIONS
    )


async def _check_oss(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "oss", "{bucket}.oss-{region}.aliyuncs.com", _OSS_REGIONS
    )


async def _check_scaleway(client: httpx.AsyncClient, bucket: str) -> BucketHit | None:
    return await _check_region_based(
        client, bucket, "scaleway", "{bucket}.s3.{region}.scw.cloud", _SCALEWAY_REGIONS
    )


_CHECKERS = {
    "s3": _check_s3,
    "gcs": _check_gcs,
    "azure_blob": _check_azure,
    "do_spaces": _check_do_spaces,
    "b2": _check_b2,
    "wasabi": _check_wasabi,
    "linode": _check_linode,
    "oss": _check_oss,
    "scaleway": _check_scaleway,
}

# How many providers a full guess pass checks each candidate against --
# exported so callers (pipeline.py's log line) don't have to hardcode or
# guess this number, which is exactly what went stale last time a provider
# was added.
PROVIDER_COUNT = len(_CHECKERS)
# A single regional checker fans out to at most this many HTTP requests.
# Keep the outer semaphore below the advertised request budget accordingly.
_MAX_REGION_FANOUT = max(
    len(_DO_REGIONS), len(_B2_REGIONS), len(_WASABI_REGIONS), len(_LINODE_REGIONS),
    len(_OSS_REGIONS), len(_SCALEWAY_REGIONS),
)


async def check_candidates(
    client: httpx.AsyncClient,
    candidates: list[str],
    providers: list[str] | None = None,
    concurrency: int = 40,
    reporter: ProgressReporter | None = None,
    skip_event: "asyncio.Event | None" = None,
    logger=None,
    mode: str = "normal",
) -> list[BucketHit]:
    """Checks every candidate name against every provider in `providers`
    (default: all nine), concurrently but capped. Returns only confirmed
    hits -- a candidate that doesn't exist anywhere produces nothing.

    One task per CANDIDATE (not per candidate x provider pair): each task
    checks that candidate against every provider at once, so the progress
    bar advances in units a human actually cares about ("N of 400 brand
    names tried") instead of the much less meaningful candidate x provider
    total. `concurrency` is deliberately higher than the target-facing
    limiters elsewhere in this tool -- every request here lands on
    AWS/Google/Azure/DO/etc.'s own infrastructure, never the target's, so
    there's no reason to be as conservative as with the target itself.
    """
    mode = mode.strip().lower()
    if mode not in {"fast", "normal", "thorough"}:
        mode = "normal"
    if providers is None:
        providers = list(_CHECKERS.keys()) if mode != "fast" else ["s3", "gcs", "azure_blob"]
    if mode == "fast":
        candidates = candidates[:60]
        concurrency = min(concurrency, 24)
    elif mode == "thorough":
        concurrency = min(concurrency, 48)
    else:
        concurrency = min(concurrency, 40)
    # Regional providers make several simultaneous requests inside one
    # checker.  Limiting only checker coroutines to 40 used to permit up to
    # ~240 actual HTTP requests at once.  This cap bounds real fan-out too.
    sem = asyncio.Semaphore(max(1, concurrency // _MAX_REGION_FANOUT))

    async def probe(name: str, provider: str) -> BucketHit | None:
        async with sem:
            return await _CHECKERS[provider](client, name)

    async def check_one(name: str) -> list[BucketHit]:
        results = await asyncio.gather(*(probe(name, p) for p in providers))
        return [r for r in results if r]

    per_candidate = await gather_with_progress(
        "Guessing cloud storage buckets",
        [check_one(c) for c in candidates],
        logger,
        skip_event=skip_event,
        reporter=reporter,
    )
    hits: list[BucketHit] = []
    for r in per_candidate:
        if r:
            hits.extend(r)
    return hits


async def check_cname_hints(
    client: httpx.AsyncClient, hints: list[tuple[str, str]]
) -> list[BucketHit]:
    """Confirms every (provider, bucket) hint pulled from a host's own
    CNAME chain. These are already high-confidence (the org's own DNS
    named the bucket), so this is just a liveness/visibility check, not a
    guess -- still cheap to dedupe before hitting the network.
    """
    seen: set[tuple[str, str]] = set()
    deduped = []
    for provider, bucket in hints:
        key = (provider, bucket.lower())
        if key not in seen:
            seen.add(key)
            deduped.append((provider, bucket))

    sem = asyncio.Semaphore(max(1, 40 // _MAX_REGION_FANOUT))

    async def probe(provider: str, bucket: str) -> BucketHit | None:
        async with sem:
            return await _CHECKERS[provider](client, bucket)

    results = await asyncio.gather(*(probe(p, b) for p, b in deduped))
    return [r for r in results if r]
