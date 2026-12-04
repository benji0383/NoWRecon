"""Extra hostnames hiding inside ordinary DNS records.

SPF `include:` mechanisms, DMARC `rua=`/`ruf=` report addresses, and SRV
service records routinely point at infrastructure subdomains that no CT log
or brute-force wordlist would guess (`_sip._tcp.example.com` ->
`sipdir.example.com`, an SPF include for `_spf.mail.example.com`, etc.).
"""

from __future__ import annotations

import re

from subscout.core.models import normalize_name

SRV_SERVICES = [
    "_sip._tcp", "_sips._tcp", "_sip._udp", "_xmpp-client._tcp",
    "_xmpp-server._tcp", "_ldap._tcp", "_kerberos._tcp", "_autodiscover._tcp",
    "_caldav._tcp", "_carddav._tcp", "_matrix._tcp", "_minecraft._tcp",
    "_imaps._tcp", "_submission._tcp",
]

_SPF_INCLUDE_RE = re.compile(r"include:([a-z0-9._-]+)", re.IGNORECASE)
_SPF_REDIRECT_RE = re.compile(r"redirect=([a-z0-9._-]+)", re.IGNORECASE)
_EMAIL_DOMAIN_RE = re.compile(r"[a-z0-9._%+-]+@([a-z0-9.-]+)", re.IGNORECASE)


def srv_names(root_domain: str) -> list[str]:
    return [f"{svc}.{root_domain}" for svc in SRV_SERVICES]


def extract_all_domains(txt_records: set[str]) -> set[str]:
    """Pull every domain mentioned in SPF/DMARC TXT records, with NO
    filtering by scope. An out-of-scope domain here is not noise to
    discard -- it is exactly the signal org_graph.py uses to find sibling
    domains the same organization controls (a mail provider include or a
    DMARC report address pointing at a totally different root domain).
    """
    found: set[str] = set()
    for txt in txt_records:
        low = txt.lower()
        if low.startswith("v=spf1") or " include:" in low:
            for m in _SPF_INCLUDE_RE.findall(low):
                found.add(normalize_name(m))
            for m in _SPF_REDIRECT_RE.findall(low):
                found.add(normalize_name(m))
        if low.startswith("v=dmarc1"):
            for m in _EMAIL_DOMAIN_RE.findall(low):
                found.add(normalize_name(m))
    return found


def extract_from_txt(txt_records: set[str], root_domain: str) -> set[str]:
    """Pull in-scope hostnames out of SPF/DMARC/verification TXT records."""
    root_domain = normalize_name(root_domain)
    found = extract_all_domains(txt_records)
    return {n for n in found if n == root_domain or n.endswith("." + root_domain)}
