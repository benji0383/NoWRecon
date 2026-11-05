"""Core data model for subscout.

Everything the tool learns about a host is accumulated onto a single
`Host` object, keyed by its normalized name. Every fact carries an
`Evidence` record so we always know *why* something is in the result set --
this is what lets the storage/report layer show provenance and lets the
scope filter reason about trust (e.g. a PTR-derived name is weaker evidence
than a certificate SAN until it's forward-confirmed).
"""

from __future__ import annotations

import dataclasses
import time
from dataclasses import dataclass, field
from enum import Enum


def normalize_name(name: str) -> str:
    """Lowercase, strip trailing dot/whitespace, strip a leading wildcard label."""
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


class Confidence(str, Enum):
    """How much we trust that a discovered name is a real, in-scope asset."""

    CONFIRMED = "confirmed"  # resolves AND (in a trusted source OR forward-confirmed)
    LIKELY = "likely"  # resolves, came from a reputable source, not yet cross-checked
    UNCONFIRMED = "unconfirmed"  # found but not yet resolved, or resolved only via a
    #                              noisy technique (e.g. raw PTR on a shared-hosting IP)


@dataclass(frozen=True)
class Evidence:
    """One reason to believe a fact about a host is true."""

    source: str  # e.g. "crtsh", "bruteforce", "ptr", "san", "crawl"
    method: str  # short machine tag, e.g. "cert_san", "cname_chain", "vhost_probe"
    detail: str = ""  # free text, e.g. the parent host/IP that led here
    ts: float = field(default_factory=time.time)


@dataclass
class HttpProfile:
    url: str
    status: int | None = None
    title: str | None = None
    server: str | None = None
    content_length: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    favicon_hash: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    technologies: set[str] = field(default_factory=set)


@dataclass
class TlsProfile:
    issuer: str | None = None
    subject: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    san: set[str] = field(default_factory=set)
    version: str | None = None


@dataclass
class IpInfo:
    ip: str
    asn: int | None = None
    asn_org: str | None = None
    asn_country: str | None = None
    ptr: str | None = None
    cdn_or_cloud: str | None = None


@dataclass
class Host:
    name: str
    ips: set[str] = field(default_factory=set)
    cnames: list[str] = field(default_factory=list)  # ordered chain, first = closest
    mx: set[str] = field(default_factory=set)
    ns: set[str] = field(default_factory=set)
    txt: set[str] = field(default_factory=set)
    http: dict[str, HttpProfile] = field(default_factory=dict)  # keyed by scheme://port
    tls: TlsProfile | None = None
    tags: set[str] = field(default_factory=set)
    evidence: list[Evidence] = field(default_factory=list)
    confidence: Confidence = Confidence.UNCONFIRMED
    resolved: bool | None = None  # None = not attempted yet
    is_wildcard_match: bool = False
    # Final-pass fields (see Pipeline._finalize_one). Filled in as soon as
    # the host itself is confirmed -- scheduled in the background right
    # behind discovery rather than only once the whole scan settles, so
    # these can already be populated while other hosts are still being
    # found. By the time `run()` returns, every confirmed host's pass has
    # completed.
    live: bool | None = None  # None = not checked yet, True/False = checked
    http_status: int | None = None  # status of the lowest-numbered confirmed HTTP(S) port
    http_ports: dict[int, int] = field(default_factory=dict)  # EVERY confirmed HTTP(S) port -> status
    infra_label: str | None = None  # e.g. "Cloudflare (edge)" / "origin -- OVH SAS (AS16276)"
    tech_stack: set[str] = field(default_factory=set)  # headers + body fingerprint, versions kept
    # Every open port found by the port scan (HTTP-looking and not),
    # {port: label} -- a port only moves into `http_ports` once an actual
    # GET confirms it really speaks HTTP; until then (or if it never does,
    # e.g. SSH squatting on 8080) it's just a plain TCP hit here.
    open_ports: dict[int, str] = field(default_factory=dict)
    port_scan_method: str | None = None  # "syn" or "connect" -- which scan actually ran

    def add_evidence(self, ev: Evidence) -> None:
        self.evidence.append(ev)

    def sources(self) -> set[str]:
        return {e.source for e in self.evidence}

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["ips"] = sorted(self.ips)
        d["mx"] = sorted(self.mx)
        d["ns"] = sorted(self.ns)
        d["txt"] = sorted(self.txt)
        d["tags"] = sorted(self.tags)
        d["tech_stack"] = sorted(self.tech_stack)
        d["confidence"] = self.confidence.value
        if self.tls:
            d["tls"]["san"] = sorted(self.tls.san)
        for prof in d.get("http", {}).values():
            prof["technologies"] = sorted(prof.get("technologies", []))
        return d
