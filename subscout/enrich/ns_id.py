"""Best-effort identification of who operates a nameserver, from its
hostname alone.

Most major DNS providers use a recognizable, branded nameserver naming
convention (ns-xxx.awsdns-xx.com, ns1.cloudflare.com, ...) -- this needs no
network call, no API key, and no ASN lookup, just pattern matching against
that convention. Not exhaustive (smaller/regional providers and anything
genuinely self-hosted won't match anything here), but it answers the quick
question an operator actually wants: is this domain's DNS sitting with a
big third party (Cloudflare, AWS, Google, ...) or run by the org itself.
"""

from __future__ import annotations

# Ordered so a more specific match (e.g. "ns.cloudflare.com") never loses
# to a broader one that would also match it -- checked top to bottom,
# first hit wins.
_NS_PATTERNS: list[tuple[str, str]] = [
    ("awsdns", "AWS Route53"),
    ("azure-dns", "Azure DNS"),
    ("googledomains.com", "Google Domains / Cloud DNS"),
    ("google.com", "Google"),
    ("ns.cloudflare.com", "Cloudflare"),
    ("cloudflare.com", "Cloudflare"),
    ("domaincontrol.com", "GoDaddy"),
    ("registrar-servers.com", "Namecheap"),
    ("digitalocean.com", "DigitalOcean"),
    ("dnsmadeeasy.com", "DNS Made Easy"),
    ("ultradns", "UltraDNS (Neustar/Vercara)"),
    ("nsone.net", "NS1"),
    ("akam.net", "Akamai"),
    ("akamaidns.net", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("dynect.net", "Oracle Dyn"),
    ("oraclecloud.com", "Oracle Cloud"),
    ("hostgator.com", "HostGator"),
    ("bluehost.com", "Bluehost"),
    ("name.com", "Name.com"),
    ("ovh.net", "OVH"),
    ("he.net", "Hurricane Electric"),
    ("linode.com", "Linode / Akamai Cloud"),
    ("vercel-dns.com", "Vercel"),
    ("worldnic.com", "Network Solutions"),
    ("dreamhost.com", "DreamHost"),
    ("constellix.com", "Constellix"),
    ("easydns.com", "easyDNS"),
    ("gandi.net", "Gandi"),
    ("hetzner.com", "Hetzner"),
    ("hetzner.de", "Hetzner"),
]


def identify_ns_provider(ns_hostname: str) -> str:
    name = ns_hostname.lower().rstrip(".")
    for needle, label in _NS_PATTERNS:
        if needle in name:
            return label
    return "self-hosted / unrecognized"
