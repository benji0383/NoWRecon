"""Content-Security-Policy header parsing.

Most crawlers scrape page text/JS for hostname-shaped strings. A CSP header
is a much higher-signal source for the same job: the site operator
explicitly lists every origin the page is allowed to load from
(script-src, connect-src, frame-src, img-src, ...) -- effectively a
developer-maintained inventory of first- and third-party infrastructure,
already sitting in a header http_probe fetches anyway and was previously
left unused.
"""

from __future__ import annotations

import re

from subscout.core.models import normalize_name

_HOST_TOKEN_RE = re.compile(
    r"(?:https?://)?(?:\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
    re.IGNORECASE,
)

_SKIP_KEYWORDS = {
    "self", "none", "unsafe-inline", "unsafe-eval", "unsafe-hashes",
    "strict-dynamic", "report-sample",
}


def extract_hosts_from_csp(csp_header: str, root_domain: str) -> set[str]:
    """Pull in-scope hostnames out of a Content-Security-Policy value.

    Handles the common token shapes: bare hostnames, scheme-prefixed URLs,
    wildcard subdomain prefixes (*.example.com), and ignores keyword
    sources ('self', 'unsafe-inline', ...) and non-network schemes
    (data:, blob:).
    """
    found: set[str] = set()
    if not csp_header:
        return found
    root_domain = normalize_name(root_domain)

    for directive in csp_header.split(";"):
        tokens = directive.strip().split()
        if len(tokens) < 2:
            continue  # tokens[0] is the directive name; nothing to parse
        for token in tokens[1:]:
            token = token.strip("'\"")
            if not token or token.lower() in _SKIP_KEYWORDS:
                continue
            if token.startswith(("data:", "blob:", "filesystem:", "mediastream:")):
                continue
            m = _HOST_TOKEN_RE.match(token)
            if not m:
                continue
            name = normalize_name(m.group(1))
            if name == root_domain or name.endswith("." + root_domain):
                found.add(name)
    return found
