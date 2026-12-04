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


# Products identified purely by the *presence* of a header (value irrelevant).
_HEADER_PRESENCE: list[tuple[str, str]] = [
    ("cf-ray", "Cloudflare"),
    ("x-amz-cf-id", "CloudFront"),
    ("x-vercel-id", "Vercel"),
    ("x-nf-request-id", "Netlify"),
    ("x-github-request-id", "GitHub Pages"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-akamai-transformed", "Akamai"),
    ("x-envoy-upstream-service-time", "Envoy"),
    ("x-varnish", "Varnish"),
    ("x-litespeed-cache", "LiteSpeed"),
    ("x-shopify-stage", "Shopify"),
    ("x-wix-request-id", "Wix"),
    ("x-sucuri-id", "Sucuri WAF"),
    ("x-iinfo", "Imperva"),
    ("x-pingback", "WordPress"),
    ("x-aspnetmvc-version", "ASP.NET MVC"),
    ("x-turbo-charged-by", "LiteSpeed"),
]

# (substring in a header value, product). Checked against the named header.
_HEADER_VALUE_HINTS: list[tuple[str, str, str]] = [
    ("via", "cloudfront", "CloudFront"),
    ("via", "varnish", "Varnish"),
    ("via", "akamai", "Akamai"),
    ("x-served-by", "cache-", "Fastly"),
    ("x-cache", "cloudfront", "CloudFront"),
    ("x-cache", "varnish", "Varnish"),
    ("link", "wp-json", "WordPress"),
    ("x-cdn", "incapsula", "Imperva"),
]

# Session-cookie names are a reliable stack giveaway even on error pages.
_COOKIE_HINTS: list[tuple[str, str]] = [
    ("phpsessid", "PHP"),
    ("jsessionid", "Java"),
    ("asp.net_sessionid", "ASP.NET"),
    ("aspsessionid", "Classic ASP"),
    ("connect.sid", "Express"),
    ("laravel_session", "Laravel"),
    ("csrftoken", "Django"),
    ("ci_session", "CodeIgniter"),
    ("rack.session", "Rack/Ruby"),
    ("awsalb", "AWS ALB"),
    ("awselb", "AWS ELB"),
    ("bigipserver", "F5 BIG-IP"),
    ("incap_ses", "Imperva"),
    ("visid_incap", "Imperva"),
    ("__cf_bm", "Cloudflare"),
    ("__cfduid", "Cloudflare"),
    ("arraffinity", "Azure App Service"),
    ("citrix_ns_id", "Citrix NetScaler"),
]

# Default / error pages leak the server even when the Server header is stripped
# (this is what makes a bare 400/403/404 still identifiable).
_ERROR_PAGE_SIGNATURES: list[tuple[re.Pattern, str]] = [
    (re.compile(rb"<center>\s*nginx", re.IGNORECASE), "nginx"),
    (re.compile(rb"welcome to nginx", re.IGNORECASE), "nginx"),
    (re.compile(rb"<center>\s*openresty", re.IGNORECASE), "openresty"),
    (re.compile(rb"Apache/[\d.]+[^<]{0,60}Server at", re.IGNORECASE), "Apache"),
    (re.compile(rb"Apache2? (Ubuntu|Debian)? ?Default Page|Test Page for the Apache", re.IGNORECASE), "Apache"),
    (re.compile(rb"Microsoft-IIS|IIS Windows Server|<title>IIS[ 0-9]", re.IGNORECASE), "IIS"),
    (re.compile(rb"<address>\s*lighttpd|lighttpd/\d", re.IGNORECASE), "lighttpd"),
    (re.compile(rb"Varnish cache server", re.IGNORECASE), "Varnish"),
    (re.compile(rb"Attention Required! \| Cloudflare|cf-error-details|Cloudflare Ray ID", re.IGNORECASE), "Cloudflare"),
    (re.compile(rb"<Code>(NoSuchBucket|AccessDenied)</Code>", re.IGNORECASE), "AWS S3"),
    (re.compile(rb"awselb", re.IGNORECASE), "AWS ELB"),
    (re.compile(rb"Apache Tomcat|Apache Coyote", re.IGNORECASE), "Tomcat"),
    (re.compile(rb"Powered by Jetty", re.IGNORECASE), "Jetty"),
]

_FRONTEND_SIGNATURES: list[tuple[re.Pattern, str]] = [
    (re.compile(rb"/_next/static", re.IGNORECASE), "Next.js"),
    (re.compile(rb"/_nuxt/", re.IGNORECASE), "Nuxt"),
    (re.compile(rb"/wp-json/", re.IGNORECASE), "WordPress"),
    (re.compile(rb"googletagmanager\.com", re.IGNORECASE), "Google Tag Manager"),
    (re.compile(rb"google-analytics\.com|gtag\(", re.IGNORECASE), "Google Analytics"),
    (re.compile(rb"jquery[-.]?v?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", re.IGNORECASE), "jQuery"),
    (re.compile(rb"bootstrap(?:\.min)?\.(?:css|js)", re.IGNORECASE), "Bootstrap"),
    (re.compile(rb"react(?:-dom)?(?:\.production)?(?:\.min)?\.js|data-reactroot", re.IGNORECASE), "React"),
    (re.compile(rb"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]{6,}", re.IGNORECASE), "Vue.js"),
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

    for h, product in _HEADER_PRESENCE:
        if h in headers:
            found.add(product)
    for h, needle, product in _HEADER_VALUE_HINTS:
        v = headers.get(h)
        if v and needle in v.lower():
            found.add(product)
    cookies = (headers.get("set-cookie") or "").lower()
    if cookies:
        for needle, product in _COOKIE_HINTS:
            if needle in cookies:
                found.add(product)
    if (headers.get("server") or "").lower().startswith("cloudflare"):
        found.add("Cloudflare")
    if body:
        head = body[:4096]  # default/error pages are tiny; avoids false hits in real pages
        for pattern, product in _ERROR_PAGE_SIGNATURES:
            if pattern.search(head):
                found.add(product)
        for pattern, product in _FRONTEND_SIGNATURES:
            if pattern.search(body):
                found.add(product)

    return _dedupe(found)


def _dedupe(found: set[str]) -> set[str]:
    """Drop a bare product name when a more specific entry already covers it
    ("nginx" next to "nginx/1.18.0"), and case-only duplicates."""
    out: dict[str, str] = {}
    for item in sorted(found, key=lambda x: (-len(x), x)):
        out.setdefault(item.lower(), item)
    names = set(out)
    for key in list(out):
        for other in names:
            if other != key and other.split("/")[0].split(" ")[0] == key:
                out.pop(key, None)
                break
    return set(out.values())
