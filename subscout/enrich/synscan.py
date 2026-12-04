"""Raw TCP SYN scan (half-open scan, like nmap -sS) across a combined list
of HTTP and non-HTTP ports in a single pass.

A SYN scan never completes the handshake: it sends a bare SYN, reads
whether the reply is SYN-ACK (open) or RST (closed/filtered), then RSTs
the half-open connection itself instead of ACKing it -- lighter and faster
per-port than a full TCP connect, and the kind of scan a recon/red-team
tool is expected to default to.

CAVEAT -- read before relying on this: raw sockets need CAP_NET_RAW (root
on Linux). If this process isn't running with that privilege,
`syn_scan()` returns None and the caller is expected to fall back to a
plain TCP connect scan (see portscan.py's `discover_open_ports`), which is
exactly what pipeline.py does. Separately, even as root, Linux's own TCP
stack sees these unsolicited SYN-ACK replies (since the raw socket bypasses
it on the way out) and may fire its own RST at the target before this
module gets a clean read on the port -- a well-known rough edge of
hand-rolled SYN scanning in Python. If results look inconsistent, the fix
is a local firewall rule that drops the kernel's own outgoing RSTs for the
scan's source port range, e.g.:
    iptables -A OUTPUT -p tcp --tcp-flags RST RST --sport 40000:60000 -j DROP
This module does not set that rule itself -- it only sends/reads packets.
"""

from __future__ import annotations

import asyncio
import random
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

# Python's default executor (the one `loop.run_in_executor(None, ...)` uses)
# caps at min(32, os.cpu_count() + 4) threads -- a silent concurrency
# ceiling on SYN scanning that has nothing to do with the caller's own
# budget (pipeline.py's `_port_sem`), and that executor is also shared with
# anything else in the process that happens to use `run_in_executor(None, ...)`.
# A dedicated, larger pool removes that invisible cap and keeps SYN-scan
# threads from competing with unrelated blocking calls elsewhere. Built
# lazily (not at import time) so importing this module never spins up
# threads nothing asked for.
_MAX_WORKERS = 64
_executor: ThreadPoolExecutor | None = None


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=_MAX_WORKERS, thread_name_prefix="synscan")
    return _executor


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    *,
    ack: int = 0,
    flags: int = 0x02,
) -> bytes:
    ip_ver_ihl = (4 << 4) + 5
    ip_tos = 0
    ip_total_len = 40  # 20 IP header + 20 TCP header, no options/payload
    ip_id = random.randint(0, 65535)
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_saddr = socket.inet_aton(src_ip)
    ip_daddr = socket.inet_aton(dst_ip)

    def build_ip(check: int) -> bytes:
        return struct.pack(
            "!BBHHHBBH4s4s",
            ip_ver_ihl, ip_tos, ip_total_len, ip_id, ip_frag_off,
            ip_ttl, ip_proto, check, ip_saddr, ip_daddr,
        )

    ip_header = build_ip(_checksum(build_ip(0)))

    tcp_ack = ack
    tcp_offset_res = 5 << 4
    tcp_flags = flags
    tcp_window = 5840
    tcp_urg_ptr = 0

    def build_tcp(check: int) -> bytes:
        return struct.pack(
            "!HHLLBBHHH",
            src_port, dst_port, seq, tcp_ack, tcp_offset_res, tcp_flags,
            tcp_window, check, tcp_urg_ptr,
        )

    pseudo_header = struct.pack("!4s4sBBH", ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP, 20)
    tcp_check = _checksum(pseudo_header + build_tcp(0))
    tcp_header = build_tcp(tcp_check)

    return ip_header + tcp_header


def _local_ip_for(dst_ip: str) -> str:
    """No packet actually sent -- a UDP connect() just asks the kernel
    which local address/interface would be used to reach dst_ip.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst_ip, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def _syn_scan_blocking(ip: str, ports: list[int], timeout: float) -> dict[int, bool] | None:
    """Returns {port: is_open}, or None if raw sockets can't be used here
    (missing privilege, or any other OS-level failure) so the caller falls
    back to a plain connect scan instead of crashing the run.
    """
    try:
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except (PermissionError, OSError):
        return None

    try:
        src_ip = _local_ip_for(ip)
        src_port = random.randint(40000, 60000)
        seq = random.randint(0, 2**32 - 1)

        for port in ports:
            pkt = _build_tcp_packet(src_ip, ip, src_port, port, seq)
            try:
                send_sock.sendto(pkt, (ip, 0))
            except OSError:
                pass

        results: dict[int, bool] = {p: False for p in ports}
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            recv_sock.settimeout(remaining)
            try:
                packet, addr = recv_sock.recvfrom(65535)
            except (socket.timeout, OSError):
                break
            if addr[0] != ip or len(packet) < 40:
                continue
            tcp_header = packet[20:40]
            try:
                resp_src_port, resp_dst_port, response_seq, response_ack, _off, flags = struct.unpack(
                    "!HHLLBB", tcp_header[:14]
                )
            except struct.error:
                continue
            if resp_dst_port != src_port or resp_src_port not in results:
                continue
            # SYN+ACK (flags 0x12) = open. RST-only or RST+ACK = closed,
            # left as False. Anything else is ignored, not guessed at.
            if flags & 0x12 == 0x12 and not results[resp_src_port]:
                results[resp_src_port] = True
                # Half-open close: RST+ACK the connection we never finished.
                # This must not reuse the SYN packet builder defaults: doing
                # so would send a second SYN, not close anything.
                rst = _build_tcp_packet(
                    src_ip, ip, src_port, resp_src_port, response_ack,
                    ack=(response_seq + 1) & 0xFFFFFFFF, flags=0x14,
                )
                try:
                    send_sock.sendto(rst, (ip, 0))
                except OSError:
                    pass
        return results
    except Exception:
        # Never let a scan-level bug (unexpected packet shape, a transient
        # OS error mid-scan, ...) take the whole host-finalize pass down --
        # the caller treats None exactly like "can't use raw sockets here".
        return None
    finally:
        send_sock.close()
        recv_sock.close()


async def syn_scan(ip: str, ports: list[int], timeout: float = 4.0) -> dict[int, bool] | None:
    """Async wrapper -- raw sockets are blocking, so the actual scan runs
    in a worker thread. Returns None (never raises) whenever a SYN scan
    isn't usable here, so the caller knows to fall back to portscan.py's
    plain TCP connect scan instead.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_get_executor(), _syn_scan_blocking, ip, ports, timeout)
