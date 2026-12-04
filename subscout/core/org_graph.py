"""Organization-wide domain graph.

Every other technique in this tool answers "what else lives under
<domain>?". This one asks a different question: "what OTHER root domains
does this same organization control?" -- using SPF `include:`/`redirect=`,
DMARC report addresses, MX hosts, and shared TLS certificates (a cert whose
SAN list covers both the scanned domain and some unrelated-looking domain
is strong evidence they're run by the same org) as the signal.

This module only ever *detects and reports* candidate sibling domains with
their evidence -- it never decides on its own to scan them. A domain this
module turns up evidence for is not the same thing as a domain the
operator is authorized to test, so actually expanding the scan into a
sibling domain is a separate, explicit opt-in (see Pipeline's
`expand_org` / `--expand-org`), not something this module triggers.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from subscout.core.models import normalize_name

try:
    import tldextract
except ImportError:  # pragma: no cover - compatibility for partial installs
    tldextract = None

_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=()) if tldextract else None

# Second-level labels that, paired with a short country-code TLD, usually
# mean the registrable domain is 3 labels deep rather than 2
# (sub.example.co.uk -> example.co.uk, not co.uk). This is NOT the full
# Public Suffix List -- just enough common patterns to avoid the worst
# mis-truncations without embedding/fetching the whole PSL. Extend as needed.
_MULTI_PART_SECOND_LEVEL = {
    "co", "com", "net", "org", "gov", "edu", "ac", "mil", "info", "biz",
}

# Third-party providers that routinely show up in a legitimate organization's
# own SPF/DMARC/MX records (mail, CDN, cloud, ticketing/support) -- finding
# one of these says nothing about who else the target organization is, so
# they're never treated as sibling-domain evidence.
KNOWN_THIRD_PARTY_DOMAINS = {
    "google.com", "googlemail.com", "gmail.com", "googleusercontent.com",
    "outlook.com", "office365.com", "microsoft.com", "live.com", "hotmail.com",
    "protonmail.com", "proton.me", "zoho.com", "yahoo.com",
    "mailgun.org", "mailgun.com", "sendgrid.net", "sendgrid.com",
    "mimecast.com", "messagelabs.com", "pphosted.com", "barracudanetworks.com",
    "mailchimp.com", "mandrillapp.com", "amazonses.com", "constantcontact.com",
    "amazonaws.com", "cloudflare.com", "cloudflaressl.com",
    "akamai.net", "akamaiedge.net", "akamaitechnologies.com", "fastly.net",
    "azure.com", "azurewebsites.net", "trafficmanager.net",
    "github.io", "githubusercontent.com", "herokuapp.com", "herokudns.com",
    "digitaloceanspaces.com", "cdn77.org", "stackpathdns.com",
    "freshdesk.com", "zendesk.com", "salesforce.com", "force.com",
    "hubspot.com", "intercom.io", "statuspage.io",
}


def registrable_domain(hostname: str) -> str:
    """Registrable domain (eTLD+1), using the bundled Public Suffix List.

    `tldextract` is configured never to fetch its list at runtime.  The
    small fallback only keeps a source checkout usable before dependencies
    are installed; normal project installs use the PSL-backed path.
    """
    name = normalize_name(hostname)
    if _PSL_EXTRACTOR is not None:
        extracted = _PSL_EXTRACTOR(name)
        return extracted.top_domain_under_public_suffix or name

    # Compatibility fallback for an incomplete environment only.
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    tld = labels[-1]
    second = labels[-2]
    if len(tld) == 2 and second in _MULTI_PART_SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_known_third_party(domain: str) -> bool:
    return registrable_domain(domain) in KNOWN_THIRD_PARTY_DOMAINS


# Generic sites that show up as outbound <a href> links on almost any page
# regardless of who runs it -- social platforms, ad/analytics networks,
# payment processors, app stores, messaging apps, common asset CDNs/fonts.
# Unlike SPF/MX/shared-TLS-cert evidence, a hyperlink crawled off a page is
# inherently weak evidence of common ownership on its own (a page can link
# to an unrelated partner, a CDN, an ad network, ... none of which imply
# shared ownership the way a shared cert or SPF include does) -- these
# specifically carry none at all, no matter how many times they repeat, so
# they're filtered before a crawled link is ever even counted as a
# candidate (see enrich/crawl.py's extract_external_links).
GENERIC_WEB_LINK_NOISE = {
    "facebook.com", "fb.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "youtube.com", "youtu.be", "tiktok.com", "pinterest.com",
    "reddit.com", "whatsapp.com", "wa.me", "telegram.org", "t.me",
    "discord.com", "discord.gg", "snapchat.com", "vk.com", "medium.com",
    "google.com", "google-analytics.com", "googletagmanager.com",
    "doubleclick.net", "googleadservices.com", "googlesyndication.com",
    "play.google.com", "apps.apple.com", "itunes.apple.com", "apple.com",
    "paypal.com", "stripe.com", "visa.com", "mastercard.com",
    "wordpress.org", "wordpress.com", "gravatar.com", "schema.org", "w3.org",
    "bootstrapcdn.com", "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
    "fonts.googleapis.com", "fonts.gstatic.com", "gstatic.com", "googleapis.com",
    "recaptcha.net", "google.ru", "google.de", "bing.com", "yandex.ru",
}


def is_generic_web_noise(domain: str) -> bool:
    return registrable_domain(domain) in GENERIC_WEB_LINK_NOISE


@dataclass
class SiblingDomain:
    domain: str
    evidence: list[str] = field(default_factory=list)
    # Evidence score is a triage aid, not proof of common ownership.
    score: int = 0
    dns_resolves: bool | None = None
    # Content-similarity score (0.0-1.0) against the target's own crawled
    # text, filled in later by pipeline.py's _expand_org once the domain
    # is confirmed to resolve -- None until then, or if there was nothing
    # to compare against (see core/textsim.py). A secondary, advisory
    # signal, never what gates evidence/inclusion here.
    similarity: float | None = None

    def add(self, note: str) -> None:
        if note not in self.evidence:
            self.evidence.append(note)
            self.score = min(100, self.score + _evidence_weight(note))

    @property
    def confidence(self) -> str:
        if self.score >= 65:
            return "strong"
        if self.score >= 35:
            return "medium"
        return "weak"


def _evidence_weight(note: str) -> int:
    key = note.split(":", 1)[0].lower()
    return {
        "shared_tls_cert": 70,
        "spf_dmarc_txt": 65,
        "rdap_org_match": 60,
        "shared_site_id": 55,
        "favicon_match": 25,
        "shared_ip_nonshared_asn": 20,
        "mx_record": 25,
        "crawled_link_repeated": 25,
        "crawled_link": 10,
    }.get(key, 10)


class OrgGraph:
    """Accumulates candidate sibling root domains and the evidence for each."""

    def __init__(self, primary_domain: str):
        self.primary_domain = registrable_domain(primary_domain)
        self._siblings: dict[str, SiblingDomain] = {}
        self.stats = {
            "signals_seen": 0,
            "candidates_added": 0,
            "primary_filtered": 0,
            "third_party_filtered": 0,
        }

    def consider(self, hostname: str, note: str) -> None:
        self.stats["signals_seen"] += 1
        reg = registrable_domain(hostname)
        if reg == self.primary_domain:
            self.stats["primary_filtered"] += 1
            return
        if is_known_third_party(reg) or is_generic_web_noise(reg):
            self.stats["third_party_filtered"] += 1
            return
        if reg not in self._siblings:
            self._siblings[reg] = SiblingDomain(domain=reg)
            self.stats["candidates_added"] += 1
        self._siblings[reg].add(note)

    def results(self) -> list[SiblingDomain]:
        return sorted(self._siblings.values(), key=lambda s: s.domain)
