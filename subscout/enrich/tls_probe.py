"""TLS certificate inspection: pulls SAN entries straight off the live cert.

This is a correlation source as much as an enrichment step -- a single
certificate's SAN list routinely names sibling hosts no passive index
ever saw. Pure stdlib `ssl`, run off the event loop since it's blocking.
"""

from __future__ import annotations

import asyncio
import socket
import ssl

from subscout.core.models import TlsProfile


def _fetch_cert_sync(host: str, port: int, timeout: float) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
    except (OSError, ssl.SSLError, socket.timeout):
        return None
    if cert is None:
        return None
    return {"cert": cert, "version": version}


async def fetch_tls_profile(host: str, port: int = 443, timeout: float = 5.0) -> TlsProfile | None:
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(None, _fetch_cert_sync, host, port, timeout)
    if result is None:
        return None
    cert = result["cert"]

    san = set()
    for typ, value in cert.get("subjectAltName", ()):
        if typ == "DNS":
            san.add(value.lower().lstrip("*."))

    def _name(field_tuples) -> str | None:
        parts = []
        for rdn in field_tuples or ():
            for key, value in rdn:
                parts.append(f"{key}={value}")
        return ", ".join(parts) if parts else None

    return TlsProfile(
        issuer=_name(cert.get("issuer")),
        subject=_name(cert.get("subject")),
        not_before=cert.get("notBefore"),
        not_after=cert.get("notAfter"),
        san=san,
        version=result["version"],
    )
