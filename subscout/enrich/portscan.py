"""Port discovery for the final host-finalize pass: one combined port list
covering both HTTP(S)-looking ports and common non-HTTP services, scanned
in a single pass per host.

Tries a raw SYN scan first (synscan.py -- fast, half-open, needs root).
When that's not usable (no CAP_NET_RAW, i.e. not running as root), falls
back automatically to a plain TCP connect scan here, which needs no
privilege but does a full handshake per port and so is slower.
"""

from __future__ import annotations

import asyncio

from subscout.enrich.synscan import syn_scan

# Ports worth a real HTTP(S) GET once found open -- scheme is inferred by
# the caller (443/8443 -> https, everything else -> http). Beyond the
# obvious handful, this leans toward dev/admin/alt-http ports specifically
# -- an exposed dev server, dashboard, or admin panel on a non-standard
# port is exactly the kind of "лишнее в сети" a recon pass should catch,
# and is a better use of extra ports than generic TCP services below.
HTTP_PORTS: dict[int, str] = {
    443: "https",
    80: "http",
    8443: "https",
    8080: "http",
    8000: "http",
    8888: "http",
    3000: "http",
    5000: "http",
    9000: "http",
    9090: "http",
    81: "http",
    3001: "http",
    4000: "http",
    4443: "https",
    4444: "http",
    5001: "http",
    5601: "http",   # Kibana
    5984: "http",   # CouchDB
    7000: "http",
    8001: "http",
    8081: "http",
    8083: "http",
    8086: "http",   # InfluxDB
    8880: "http",
    9443: "https",
}

# Common non-HTTP services worth a plain port-open check -- short and
# fixed on purpose; this stays a liveness signal, not a real service scan
# (no banner grabbing, no protocol handshake beyond "did it open").
COMMON_TCP_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    445: "smb",
    465: "smtps",
    587: "smtp-submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1099: "java-rmi",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    9092: "kafka",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
    27018: "mongodb",
}

ALL_PORTS: dict[int, str] = {**HTTP_PORTS, **COMMON_TCP_PORTS}


# Default per-port connect timeout for the fallback TCP-connect scan (no
# raw sockets needed, used whenever syn_scan() isn't usable -- see
# discover_open_ports below). Operator-tunable (--connect-timeout /
# CONNECT_TIMEOUT in the console): a target under real load, a slow path,
# or a scan machine itself busy with a big concurrent permutation round
# can all make a genuinely-open port miss a 3s window, which reads as a
# false DEAD. Raising this costs time only on ports that never respond at
# all (closed/filtered), not on ones that do.
DEFAULT_CONNECT_TIMEOUT = 3.0


async def _check_port(ip: str, port: int, timeout: float) -> bool:
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return True


async def scan_common_ports(
    ip: str,
    ports: dict[int, str] | None = None,
    concurrency: int = 10,
    timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> dict[int, str]:
    """Plain TCP-connect fallback. Returns {port: label} for every port
    that accepted a connection -- the label is just the conventional name
    for that port number, not a verified protocol identification.

    Two passes: a first pass over every port, then a single retry over
    whichever ports didn't answer. A port that never responds on either
    pass is treated as closed/filtered; a port that only needed the retry
    is exactly the case this exists for -- a genuinely open port that
    missed the first pass's timeout window because of transient
    congestion (on this machine or the target's), not because it's
    actually closed. Doubling the pass count on the minority of ports
    that miss the first one is cheap next to misreporting a live host as
    dead.
    """
    ports = ports or ALL_PORTS
    sem = asyncio.Semaphore(concurrency)

    async def probe(port: int) -> bool:
        async with sem:
            return await _check_port(ip, port, timeout)

    pending = dict(ports)
    found: dict[int, str] = {}
    for _pass in range(2):
        if not pending:
            break
        items = list(pending.items())
        results = await asyncio.gather(*(probe(p) for p, _label in items))
        still_pending: dict[int, str] = {}
        for (port, label), ok in zip(items, results):
            if ok:
                found[port] = label
            else:
                still_pending[port] = label
        pending = still_pending

    return found


async def discover_open_ports(
    ip: str,
    ports: dict[int, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
) -> tuple[dict[int, str], str]:
    """Returns ({port: label}, method), where method is 'syn' when the raw
    SYN scan actually ran, or 'connect' when it fell back to a plain TCP
    connect scan (most commonly: this process isn't running as root).
    `connect_timeout` only affects the connect-scan fallback path.
    """
    ports = ports or ALL_PORTS
    syn_result = await syn_scan(ip, list(ports.keys()))
    if syn_result is not None:
        return ({p: ports[p] for p, is_open in syn_result.items() if is_open}, "syn")
    connect_result = await scan_common_ports(ip, ports, timeout=connect_timeout)
    return (connect_result, "connect")
