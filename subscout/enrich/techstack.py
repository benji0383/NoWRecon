"""Technology / CMS / version fingerprinting from a plain HTTP response.

Headers first -- Server, X-Powered-By, X-Generator, ... kept at FULL value
(version included) rather than trimmed to just the product name the way
http_probe.py's quick tech hints do, because the version number is exactly
what tells an operator what to go check for known CVEs. Then a light scan
of the response body for CMS/framework signatures that never show up in a
header at all (WordPress, Drupal, Joomla, Shopify, Magento, a few common JS
frameworks).

Pure, synchronous, no I/O of its own -- it works off the headers/body the
liveness check already fetched (enrich/liveness.py), so finalizing a host
costs exactly one HTTP round trip, not two.
"""

from __future__ import annotations

import re

_META_GENERATOR_RE = re.compile(
    rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.IGNORECASE
)

# Headers kept at their full raw value -- the version string is the point.
_RAW_HEADER_FIELDS = ("server", "x-powered-by")

# Headers whose value is a version/build string that's only meaningful with
# a product name prefixed on (the header itself doesn't say what it is).
_LABELED_HEADER_FIELDS = {
    "x-generator": None,  # value is usually self-describing already (e.g. "Drupal 10")
    "x-drupal-cache": "Drupal",
    "x-aspnet-version": "ASP.NET",
    "x-runtime": "Rack/Ruby",
}

_BODY_SIGNATURES: list[tuple[re.Pattern, str]] = [
    (re.compile(rb"wp-content|wp-includes", re.IGNORECASE), "WordPress"),
    (re.compile(rb"/sites/default/files|Drupal\.settings", re.IGNORECASE), "Drupal"),
    (re.compile(rb"Joomla!", re.IGNORECASE), "Joomla"),
    (re.compile(rb"cdn\.shopify\.com|Shopify\.theme", re.IGNORECASE), "Shopify"),
    (re.compile(rb"/skin/frontend/|Mage\.Cookies", re.IGNORECASE), "Magento"),
    (re.compile(rb"__NEXT_DATA__", re.IGNORECASE), "Next.js"),
    (re.compile(rb"ng-version=", re.IGNORECASE), "Angular"),
    (re.compile(rb"laravel_session|XSRF-TOKEN", re.IGNORECASE), "Laravel"),
    (re.compile(rb"csrfmiddlewaretoken", re.IGNORECASE), "Django"),
]


def fingerprint(headers: dict[str, str], body: bytes = b"") -> set[str]:
    """`headers` must already be lowercase-keyed (as liveness.py returns)."""
    found: set[str] = set()

    for h in _RAW_HEADER_FIELDS:
        v = headers.get(h)
        if v:
            found.add(v.strip())

    for h, label in _LABELED_HEADER_FIELDS.items():
        v = headers.get(h)
        if v:
            found.add(v.strip() if label is None else f"{label} {v.strip()}")

    if body:
        m = _META_GENERATOR_RE.search(body[:20000])
        if m:
            found.add(m.group(1).decode("utf-8", "ignore").strip())
        for pattern, label in _BODY_SIGNATURES:
            if pattern.search(body):
                found.add(label)

    return found
