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
    """Best-effort registrable (eTLD+1) domain -- not a full Public Suffix
    List implementation, just the plain 2-label case plus the common
    cc-TLD + generic-second-level pattern (co.uk, com.ua, edu.ua, ...).
    Anything stranger falls back to the plain last-2-labels heuristic.
    """
    name = normalize_name(hostname)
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
    # Content-similarity score (0.0-1.0) against the target's own crawled
    # text, filled in later by pipeline.py's _expand_org once the domain
    # is confirmed to resolve -- None until then, or if there was nothing
    # to compare against (see core/textsim.py). A secondary, advisory
    # signal, never what gates evidence/inclusion here.
    similarity: float | None = None

    def add(self, note: str) -> None:
        if note not in self.evidence:
            self.evidence.append(note)


class OrgGraph:
    """Accumulates candidate sibling root domains and the evidence for each."""

    def __init__(self, primary_domain: str):
        self.primary_domain = registrable_domain(primary_domain)
        self._siblings: dict[str, SiblingDomain] = {}

    def consider(self, hostname: str, note: str) -> None:
        reg = registrable_domain(hostname)
        if reg == self.primary_domain or is_known_third_party(reg):
            return
        if reg not in self._siblings:
            self._siblings[reg] = SiblingDomain(domain=reg)
        self._siblings[reg].add(note)

    def results(self) -> list[SiblingDomain]:
        return sorted(self._siblings.values(), key=lambda s: s.domain)
