"""GitHub code search recon.

Scans GitHub's public code search for mentions of the target domain --
hardcoded hostnames in configs, CI workflow files, docker-compose.yml,
.env.example, connection strings, Postman collections, ... routinely leak
internal or decommissioned hostnames that never show up in DNS, CT logs,
or anywhere else this tool looks.

Requires a GitHub personal access token. GitHub's code search API has
required authentication since 2021 and is heavily rate-limited even with
one (roughly 10 requests/minute for search endpoints). This is NOT a paid
key -- a free, classic PAT with zero scopes is enough for public code
search. Without a token, this module does nothing and says so, rather
than firing a request GitHub will just reject.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from subscout.core.models import normalize_name

_API_URL = "https://api.github.com/search/code"

_HOSTNAME_RE = re.compile(
    r"(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
    re.IGNORECASE,
)

# GitHub code search returns at most 100 results/page and is aggressively
# rate-limited -- this stays a single query per scan (not a sweep across
# multiple dorks), both to respect that limit and because a whole scan
# only needs one shot at "does this domain appear anywhere in public code".
_MAX_RESULTS = 30


@dataclass
class CodeHit:
    repo: str
    path: str
    url: str
    hostnames: set[str] = field(default_factory=set)


async def search_domain_mentions(
    client: httpx.AsyncClient, domain: str, token: str
) -> list[CodeHit]:
    """One GitHub code-search query for the domain string across all
    public repos. Returns one CodeHit per matching file, each carrying
    whatever in-scope-looking hostnames showed up in the matched snippet
    GitHub returns (not the whole file -- this never fetches full file
    contents, just what the search API's own text-match fragments give).
    """
    domain = normalize_name(domain)
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3.text-match+json",
    }
    params = {"q": f'"{domain}"', "per_page": str(_MAX_RESULTS)}

    try:
        resp = await client.get(_API_URL, headers=headers, params=params, timeout=15.0)
    except httpx.HTTPError:
        return []
    if resp.status_code != 200:
        return []

    try:
        data = resp.json()
    except ValueError:
        return []

    hits: list[CodeHit] = []
    for item in (data.get("items") or [])[:_MAX_RESULTS]:
        repo = (item.get("repository") or {}).get("full_name", "?")
        path = item.get("path", "?")
        url = item.get("html_url", "")
        hostnames: set[str] = set()
        for match in item.get("text_matches") or []:
            fragment = match.get("fragment", "")
            for m in _HOSTNAME_RE.findall(fragment):
                name = normalize_name(m)
                if name == domain or name.endswith("." + domain):
                    hostnames.add(name)
        hits.append(CodeHit(repo=repo, path=path, url=url, hostnames=hostnames))
    return hits


def hostnames_from_hits(hits: list[CodeHit]) -> set[str]:
    found: set[str] = set()
    for hit in hits:
        found |= hit.hostnames
    return found
