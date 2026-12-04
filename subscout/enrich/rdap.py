"""Small, best-effort RDAP registrant organization lookup.

RDAP is enrichment only: it does not perform reverse-WHOIS discovery and
missing/redacted registrant data is not treated as negative evidence.
"""
from __future__ import annotations

import re
import httpx


def _clean(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def _entity_org(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if len(item) >= 4 and str(item[0]).lower() in {"org", "fn"}:
                value = item[3]
                if isinstance(value, list):
                    value = " ".join(str(x) for x in value)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    for key in ("name", "org", "organization"):
        value = entity.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def registrant_organizations(data: dict) -> set[str]:
    found: set[str] = set()
    stack = list(data.get("entities") or [])
    while stack:
        entity = stack.pop()
        if not isinstance(entity, dict):
            continue
        roles = {str(x).lower() for x in entity.get("roles", [])}
        if not roles or "registrant" in roles or "administrative" in roles:
            value = _entity_org(entity)
            if value and len(_clean(value)) >= 4:
                found.add(_clean(value))
        stack.extend(entity.get("entities") or [])
    # Some RDAP servers put registrant details directly at the top level.
    for key in ("name", "org", "organization"):
        value = data.get(key)
        if isinstance(value, str) and len(_clean(value)) >= 4:
            found.add(_clean(value))
    return found


async def lookup_registrant_org(client: httpx.AsyncClient, domain: str) -> set[str]:
    try:
        response = await client.get(
            f"https://rdap.org/domain/{domain}",
            timeout=6.0,
            follow_redirects=True,
            headers={"Accept": "application/rdap+json, application/json"},
        )
        if response.status_code != 200:
            return set()
        data = response.json()
        return registrant_organizations(data) if isinstance(data, dict) else set()
    except (httpx.HTTPError, ValueError, TypeError):
        return set()
