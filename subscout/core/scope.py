"""Scope control.

Deep mode expands aggressively (PTR sweeps, vhost brute force), which is
exactly how a recon tool starts pulling in random unrelated domains that
happen to share an IP or a hosting provider. Everything that decides
"is this actually part of the target" lives here so it's auditable in one
place instead of scattered `if` checks across sources.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from subscout.core.models import normalize_name

# ASN orgs / name fragments that indicate shared hosting, CDN or cloud LB --
# a PTR hit or vhost match here is near-meaningless without extra confirmation
# because thousands of unrelated sites share the same IP.
SHARED_INFRA_MARKERS = (
    "cloudflare",
    "akamai",
    "fastly",
    "amazon",
    "amazon.com",
    "aws",
    "google cloud",
    "google llc",
    "microsoft",
    "azure",
    "digitalocean",
    "ovh",
    "hetzner",
    "linode",
    "incapsula",
    "imperva",
    "sucuri",
    "stackpath",
    "gcore",
    "edgecast",
)


@dataclass
class Scope:
    """Root domains in scope, plus the policy for accepting derived hosts."""

    root_domains: set[str]
    ptr_cidr_prefix: int = 24  # "/24 around found IPs" per the agreed deep-mode limit
    allow_out_of_scope_ips: bool = False  # if False, PTR/vhost results must still
    #                                       resolve to a name under root_domains

    def __post_init__(self) -> None:
        self.root_domains = {normalize_name(d) for d in self.root_domains}

    def in_scope_name(self, name: str) -> bool:
        name = normalize_name(name)
        return any(name == root or name.endswith("." + root) for root in self.root_domains)

    def ptr_scan_targets(self, ip: str) -> list[str]:
        """IPs worth reverse-resolving around a discovered IP (deep mode).

        Capped to the /24 containing `ip`, per the user's explicit choice --
        this keeps PTR sweeps fast and avoids ASN-wide scans that go far
        beyond the target's own infrastructure.
        """
        try:
            net = ipaddress.ip_network(f"{ip}/{self.ptr_cidr_prefix}", strict=False)
        except ValueError:
            return []
        if net.version != 4:
            return [ip]
        return [str(host) for host in net.hosts()]

    @staticmethod
    def is_shared_infra(asn_org: str | None) -> bool:
        """True if an ASN org looks like CDN/cloud/shared hosting.

        Used to skip PTR-sweep expansion and vhost brute force on IPs that
        host unrelated third-party sites -- expanding there produces noise,
        not target infrastructure.
        """
        if not asn_org:
            return False
        low = asn_org.lower()
        return any(marker in low for marker in SHARED_INFRA_MARKERS)

    def accept_ptr_result(
        self, ptr_name: str, origin_ip: str, forward_ips: set[str]
    ) -> bool:
        """Forward-confirmed reverse DNS (FCrDNS).

        A PTR record alone is an unauthenticated claim -- anyone can set PTR
        for their IP to whatever.example.com. We only trust it once it:
          1. is lexically in scope, and
          2. forward-resolves back to an IP in the same /24 as the IP we
             reverse-looked-up (handles load-balanced pools without
             requiring an exact match).
        Both conditions must hold or the name is dropped, which is what
        keeps a /24 PTR sweep from polluting results with unrelated domains
        that happen to live on neighboring IPs.
        """
        if not self.in_scope_name(ptr_name):
            return False
        try:
            origin_net = ipaddress.ip_network(f"{origin_ip}/{self.ptr_cidr_prefix}", strict=False)
        except ValueError:
            return False
        return any(
            self._safe_ip(fip) in origin_net for fip in forward_ips if self._safe_ip(fip)
        )

    @staticmethod
    def _safe_ip(ip: str):
        try:
            return ipaddress.ip_address(ip)
        except ValueError:
            return None
