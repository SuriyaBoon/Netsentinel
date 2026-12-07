"""
scanner.py — Core port scanning engine.

Implements three scan modes to mirror how Nmap's internals work:

  * TCP connect scan  — full three-way handshake via socket.connect_ex().
                         No special privileges required. Reliable, slightly
                         noisier (completes the handshake, so it is logged
                         by the target).
  * TCP SYN scan      — "half-open" scan. Crafts raw IP/TCP packets, sends
                         a SYN, and inspects the response (SYN/ACK = open,
                         RST = closed, no response = filtered) without
                         completing the handshake. Requires raw sockets
                         (root / CAP_NET_RAW on Linux).
  * UDP scan          — sends an empty UDP datagram. No response = open|
                         filtered. ICMP port-unreachable = closed.

All scans are multithreaded via ThreadPoolExecutor with a configurable
thread count and per-socket timeout.
"""

import os
import random
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Optional, Set


@dataclass
class PortResult:
    port: int
    protocol: str          # "tcp" or "udp"
    state: str              # "open", "closed", "filtered", "open|filtered"
    banner: Optional[str] = None
    service_guess: Optional[str] = None


def parse_port_spec(spec: str) -> List[int]:
    """
    Parse a port spec like '22,80,443' or '1-1024' or '1-100,443,8000-8100'
    into a sorted list of unique ports.

    Raises ValueError for malformed specs: empty specs or tokens, non-numeric
    values, incomplete or multi-dash ranges, and reversed ranges (start > end).
    """
    if not spec or not spec.strip():
        raise ValueError("Empty port specification")

    ports: Set[int] = set()
    for raw_chunk in spec.split(","):
        chunk = raw_chunk.strip()
        if not chunk:
            raise ValueError(f"Invalid port specification: empty token in {spec!r}")
        if "-" in chunk:
            parts = chunk.split("-")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(f"Invalid port range token: {chunk!r}")
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                raise ValueError(f"Invalid port range token: {chunk!r}") from None
            if start > end:
                raise ValueError(f"Invalid port range token: {chunk!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(chunk))
            except ValueError:
                raise ValueError(f"Invalid port token: {chunk!r}") from None
    return sorted(p for p in ports if 0 < p <= 65535)


# --------------------------------------------------------------------------
# TCP connect scan (default — no root required)
# --------------------------------------------------------------------------

def _tcp_connect_probe(host: str, port: int, timeout: float) -> PortResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        state = "open" if result == 0 else "closed"
    except socket.timeout:
        state = "filtered"
    except OSError:
        state = "filtered"
    finally:
        sock.close()
    return PortResult(port=port, protocol="tcp", state=state)


def tcp_connect_scan(host: str, ports: List[int], threads: int, timeout: float) -> List[PortResult]:
    results = []
    # Clamp defensively: direct callers (not just argparse) may pass 0 or a
    # negative thread count, which ThreadPoolExecutor rejects.
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(_tcp_connect_probe, host, p, timeout) for p in ports]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# --------------------------------------------------------------------------
# TCP SYN scan (raw sockets — requires root / CAP_NET_RAW)
# --------------------------------------------------------------------------

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_flags: int = 0x02,
    tcp_seq: Optional[int] = None,
    tcp_ack_seq: int = 0,
) -> bytes:
    # --- IP header ---
    ip_ihl_ver = (4 << 4) + 5
    ip_tos = 0
    ip_tot_len = 40
    ip_id = random.randint(0, 65535)
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(src_ip)
    ip_daddr = socket.inet_aton(dst_ip)

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off,
        ip_ttl, ip_proto, ip_check, ip_saddr, ip_daddr,
    )

    # --- TCP header ---
    if tcp_seq is None:
        tcp_seq = random.randint(0, 4294967295)
    tcp_doff = 5
    tcp_window = 5840  # packed below with network byte order
    tcp_check = 0
    tcp_urg_ptr = 0
    offset_res = (tcp_doff << 4) + 0

    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, tcp_seq, tcp_ack_seq,
        offset_res, tcp_flags, tcp_window, tcp_check, tcp_urg_ptr,
    )

    pseudo_header = struct.pack(
        "!4s4sBBH", ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP, len(tcp_header)
    )
    tcp_check = _checksum(pseudo_header + tcp_header)

    tcp_header = struct.pack(
        "!HHLLBBH",
        src_port, dst_port, tcp_seq, tcp_ack_seq, offset_res, tcp_flags, tcp_window,
    ) + struct.pack("!H", tcp_check) + struct.pack("!H", tcp_urg_ptr)

    return ip_header + tcp_header


def _get_local_ip(dst_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst_ip, 80))
        return s.getsockname()[0]
    finally:
        s.close()


def _syn_probe_one(
    host: str,
    port: int,
    timeout: float,
    src_ip: str,
    src_port: Optional[int] = None,
) -> PortResult:
    """
    Send one raw SYN packet and listen for a reply on a separate raw
    socket. Falls back to 'filtered' on timeout (no distinguishable
    response), matching Nmap's convention for a silently dropped SYN.

    `host` must already be an IPv4 dotted-quad (tcp_syn_scan resolves
    hostnames once before dispatching probes).

    Handles variable IPv4 header length (IP options) by computing IHL
    from the version/IHL byte, and treats any RST flag (0x04) as 'closed'.
    """
    if src_port is None:
        src_port = random.randint(1025, 65534)

    # Both sockets are created inside the try block so a failure while opening
    # the receive socket still runs the finally block, which closes whichever
    # socket(s) were already opened instead of leaking a file descriptor.
    send_sock: Optional[socket.socket] = None
    recv_sock: Optional[socket.socket] = None

    state = "filtered"
    try:
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        recv_sock.settimeout(timeout)

        packet = _build_tcp_packet(src_ip, host, src_port, port)
        send_sock.sendto(packet, (host, 0))

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, _ = recv_sock.recvfrom(65535)
            except socket.timeout:
                break
            # Guard: minimum IPv4 header (20 bytes)
            if len(data) < 20:
                continue
            ip_version_ihl = data[0]
            ihl = (ip_version_ihl & 0x0F) * 4  # IHL is in 32-bit words
            if ihl < 20 or len(data) < ihl + 20:
                continue
            ip_header = data[:ihl]
            iph = struct.unpack("!BBHHHBBH4s4s", ip_header[:20])
            if socket.inet_ntoa(iph[8]) != host:
                continue
            tcp_header = data[ihl:ihl + 20]
            if len(tcp_header) < 20:
                continue
            tcph = struct.unpack("!HHLLBBHHH", tcp_header)
            resp_src_port, resp_dst_port, resp_ack, flags = tcph[0], tcph[1], tcph[3], tcph[5]
            if resp_src_port == port and resp_dst_port == src_port:
                if flags & 0x12 == 0x12:      # SYN+ACK
                    state = "open"
                    # Send a RST (seq = peer's ACK) to close the half-open
                    # connection cleanly instead of leaving it dangling.
                    rst = _build_tcp_packet(
                        src_ip, host, src_port, port,
                        tcp_flags=0x04, tcp_seq=resp_ack,
                    )
                    send_sock.sendto(rst, (host, 0))
                    break
                if flags & 0x04:              # RST (bare or RST+ACK)
                    state = "closed"
                    break
                # Stray packet on our port pair (e.g. a bare ACK): not a
                # definitive answer, so keep listening until the deadline.
                continue
    except PermissionError:
        state = "error:permission-denied (run as root/CAP_NET_RAW)"
    except OSError as exc:
        state = f"error:{exc}"
    finally:
        if send_sock is not None:
            send_sock.close()
        if recv_sock is not None:
            recv_sock.close()

    return PortResult(port=port, protocol="tcp", state=state)


def _require_raw_socket_privileges() -> None:
    """Raise PermissionError unless the process may open raw sockets."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        # os.geteuid does not exist on Windows; raw sockets there need an
        # elevated shell, which we cannot detect portably.
        raise PermissionError(
            "TCP SYN scan requires raw sockets and elevated privileges. "
            "On Windows, run from an Administrator shell, or use --mode tcp "
            "for a connect scan instead."
        )
    if geteuid() != 0:
        raise PermissionError(
            "TCP SYN scan requires root privileges (raw sockets). "
            "Re-run with sudo, or use --mode tcp for a connect scan instead."
        )


def tcp_syn_scan(host: str, ports: List[int], threads: int, timeout: float) -> List[PortResult]:
    _require_raw_socket_privileges()
    # NetSentinel crafts AF_INET packets by hand, so resolve the target to an
    # IPv4 dotted-quad once up front: inet_aton() (src/dst packing) and the
    # inet_ntoa(iph[8]) reply check below both require an IP literal, and a
    # hostname such as "localhost" must never reach them raw.
    try:
        dst_ip = socket.gethostbyname(host)
    except (socket.gaierror, OSError) as exc:
        # Unresolvable target is a per-port error, not a crash.
        return [
            PortResult(port=p, protocol="tcp", state=f"error:{exc}")
            for p in sorted(ports)
        ]
    src_ip = _get_local_ip(dst_ip)
    # Give every target port its own source port so concurrent probes never
    # collide on an ephemeral port (which would mis-attribute replies).
    if len(ports) <= 64510:
        src_ports = random.sample(range(1025, 65535), len(ports))
    else:
        src_ports = [random.randint(1025, 65534) for _ in ports]
    results = []
    # SYN scan is intentionally lower-concurrency by default since all
    # threads share the same raw receive socket path per host. Clamp to >= 1
    # so direct callers passing threads=0 cannot crash the executor.
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 20))) as pool:
        futures = [
            pool.submit(_syn_probe_one, dst_ip, port, timeout, src_ip, src_port)
            for port, src_port in zip(ports, src_ports)
        ]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# --------------------------------------------------------------------------
# UDP scan
# --------------------------------------------------------------------------

def _udp_probe(host: str, port: int, timeout: float) -> PortResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    state = "open|filtered"
    try:
        sock.sendto(b"", (host, port))
        try:
            sock.recvfrom(1024)
            state = "open"
        except socket.timeout:
            state = "open|filtered"
    except ConnectionResetError:
        # ICMP port-unreachable surfaces as a connection reset on some OSes
        state = "closed"
    except OSError:
        state = "closed"
    finally:
        sock.close()
    return PortResult(port=port, protocol="udp", state=state)


def udp_scan(host: str, ports: List[int], threads: int, timeout: float) -> List[PortResult]:
    results = []
    # Clamp defensively for direct callers that bypass argparse validation.
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        futures = [pool.submit(_udp_probe, host, p, timeout) for p in ports]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)
