"""
Basic test suite for NetSentinel.

Run with: pytest tests/ -v

These tests spin up a local TCP/HTTP server on loopback so they run
anywhere (CI, laptop, VM) without needing real network targets.
"""

import http.server
import json
import socket
import socketserver
import ssl
import struct
import threading
import time

import pytest

from netsentinel import banner, cli, discovery, scanner


# --------------------------------------------------------------------------
# parse_port_spec
# --------------------------------------------------------------------------

def test_parse_single_ports():
    assert scanner.parse_port_spec("22,80,443") == [22, 80, 443]


def test_parse_range():
    assert scanner.parse_port_spec("1-5") == [1, 2, 3, 4, 5]


def test_parse_mixed():
    assert scanner.parse_port_spec("22,80,1000-1003") == [22, 80, 1000, 1001, 1002, 1003]


def test_parse_dedupes_and_sorts():
    assert scanner.parse_port_spec("80,22,80,22") == [22, 80]


def test_parse_ignores_out_of_range():
    result = scanner.parse_port_spec("0,70000,443")
    assert result == [443]


@pytest.mark.parametrize(
    "spec, fragment",
    [
        ("abc", "abc"),
        ("80-", "80-"),
        ("-80", "-80"),
        ("80-90-100", "80-90-100"),
        ("80,,443", "empty"),
        ("", "Empty"),
        ("443-80", "443-80"),  # reversed range (T-11b)
    ],
)
def test_parse_rejects_malformed_specs(spec, fragment):
    with pytest.raises(ValueError) as excinfo:
        scanner.parse_port_spec(spec)
    assert fragment in str(excinfo.value)


# --------------------------------------------------------------------------
# parse_port_spec reversed range (T-11b)
# --------------------------------------------------------------------------

def test_parse_rejects_reversed_range():
    with pytest.raises(ValueError, match="443-80"):
        scanner.parse_port_spec("443-80")
    with pytest.raises(ValueError, match="1000-100"):
        scanner.parse_port_spec("1000-100")


# --------------------------------------------------------------------------
# expand_targets
# --------------------------------------------------------------------------

def test_expand_single_ip():
    assert discovery.expand_targets("192.168.1.10") == ["192.168.1.10"]


def test_expand_cidr():
    hosts = discovery.expand_targets("192.168.1.0/30")
    # /30 has 2 usable host addresses
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_expand_hostname_passthrough():
    assert discovery.expand_targets("example.internal") == ["example.internal"]


# --------------------------------------------------------------------------
# expand_targets validation (T-11a)
# --------------------------------------------------------------------------

def test_expand_rejects_empty_target():
    with pytest.raises(ValueError, match="Empty target"):
        discovery.expand_targets("")

def test_expand_rejects_whitespace_target():
    # Whitespace-only is caught by whitespace check
    with pytest.raises(ValueError, match="whitespace"):
        discovery.expand_targets("  ")
    # Target with trailing whitespace
    with pytest.raises(ValueError, match="whitespace"):
        discovery.expand_targets("192.168.1.1 ")

def test_expand_rejects_flag_like_targets():
    with pytest.raises(ValueError, match="cannot start with '-'"):
        discovery.expand_targets("-t")
    with pytest.raises(ValueError, match="cannot start with '-'"):
        discovery.expand_targets("--help")

def test_expand_rejects_oversized_cidr():
    with pytest.raises(ValueError, match="65536"):
        discovery.expand_targets("10.0.0.0/8")

def test_expand_valid_cidr_under_limit():
    # /30 = 2 usable hosts, well under the 65536 limit
    hosts = discovery.expand_targets("192.168.1.0/30")
    assert hosts == ["192.168.1.1", "192.168.1.2"]

def test_expand_hostname_passthrough_still_works():
    assert discovery.expand_targets("example.internal") == ["example.internal"]


# --------------------------------------------------------------------------
# CLI --target validation (T-11a)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("bad_target", ["", "  ", "10.0.0.0/8"])
def test_cli_rejects_invalid_targets(bad_target, capsys):
    exit_code = cli.main(["--target", bad_target, "--ports", "22", "--skip-discovery"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!]" in captured.out
    assert "Invalid --target value" in captured.out


# --------------------------------------------------------------------------
# Windows TCP fallback, CIDR/IP validation, hostname-safe sweep sorting (T-12)
# --------------------------------------------------------------------------

def test_tcp_fallback_ping_treats_windows_refused_as_alive(monkeypatch):
    class FakeSocket:
        def settimeout(self, value):
            pass

        def connect_ex(self, address):
            return 10061  # WSAECONNREFUSED on Windows

        def close(self):
            pass

    monkeypatch.setattr(discovery.socket, "socket", lambda *a, **k: FakeSocket())
    assert discovery._tcp_fallback_ping("192.0.2.10", 800) is True


def test_expand_rejects_malformed_slash_cidr():
    with pytest.raises(ValueError, match="Invalid CIDR target"):
        discovery.expand_targets("10.0.0.0/99")
    with pytest.raises(ValueError, match="Invalid CIDR target"):
        discovery.expand_targets("not-a-network/24")


def test_expand_rejects_invalid_numeric_dotted_quad():
    with pytest.raises(ValueError, match="Invalid IP address"):
        discovery.expand_targets("999.999.999.999")
    with pytest.raises(ValueError, match="Invalid IP address"):
        discovery.expand_targets("192.168.1.999")


@pytest.mark.parametrize("bad_target", ["10.0.0.0/99", "999.999.999.999"])
def test_cli_rejects_malformed_cidr_and_numeric_targets(bad_target, capsys):
    exit_code = cli.main(["--target", bad_target, "--ports", "22", "--skip-discovery"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "Invalid --target value" in captured.out


def test_sweep_sorts_mixed_ips_and_hostnames(monkeypatch):
    monkeypatch.setattr(discovery, "_ping_once", lambda host, timeout_ms=800: True)
    alive = discovery.sweep(["8.8.8.8", "a.b.c.example", "1.1.1.1"])
    assert alive == ["1.1.1.1", "8.8.8.8", "a.b.c.example"]



# --------------------------------------------------------------------------
# Live scan tests against a local test server
# --------------------------------------------------------------------------

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


class _TestHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "NetSentinelTestServer/1.0")
        self.end_headers()

    def log_message(self, *args):
        pass  # silence test output


@pytest.fixture
def test_server():
    httpd = ReusableTCPServer(("127.0.0.1", 0), _TestHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    time.sleep(0.2)
    yield "127.0.0.1", port
    httpd.shutdown()


def test_tcp_connect_scan_finds_open_port(test_server):
    host, open_port = test_server
    closed_port = open_port + 1  # nothing listening here
    results = scanner.tcp_connect_scan(host, [open_port, closed_port], threads=5, timeout=1.0)
    states = {r.port: r.state for r in results}
    assert states[open_port] == "open"
    assert states[closed_port] == "closed"


def test_banner_grab_returns_http_response(test_server):
    host, port = test_server
    result = banner.grab_banner(host, port, timeout=1.5)
    assert result is not None
    assert "200" in result


def test_guess_service_uses_banner_over_port():
    assert banner.guess_service(9999, "SSH-2.0-OpenSSH_8.9") == "ssh"


def test_guess_service_falls_back_to_port_table():
    assert banner.guess_service(22, None) == "ssh"
    assert banner.guess_service(59999, None) == "unknown"


# --------------------------------------------------------------------------
# Platform guards
# --------------------------------------------------------------------------

def test_syn_scan_raises_permission_error_without_geteuid(monkeypatch):
    """Windows has no os.geteuid; the SYN scan must fail cleanly, not crash."""
    monkeypatch.delattr(scanner.os, "geteuid", raising=False)
    with pytest.raises(PermissionError, match="--mode tcp"):
        scanner.tcp_syn_scan("127.0.0.1", [80], threads=1, timeout=0.1)


# --------------------------------------------------------------------------
# Raw TCP packet construction (pure functions, no raw sockets)
# --------------------------------------------------------------------------

def test_syn_packet_defaults_to_syn_flag():
    packet = scanner._build_tcp_packet("10.0.0.1", "10.0.0.2", 40000, 80, tcp_seq=1000)
    tcp_header = struct.unpack("!HHLLBBHHH", packet[20:40])
    assert tcp_header[5] == 0x02


def test_rst_teardown_packet_has_rst_flag_and_valid_checksum():
    packet = scanner._build_tcp_packet(
        "10.0.0.1", "10.0.0.2", 40000, 80,
        tcp_flags=0x04, tcp_seq=123456,
    )
    ip_header = struct.unpack("!BBHHHBBH4s4s", packet[:20])
    tcp_header = struct.unpack("!HHLLBBHHH", packet[20:40])

    assert tcp_header[5] == 0x04          # RST flag
    assert tcp_header[2] == 123456        # seq mirrors the peer's ACK

    pseudo_header = struct.pack(
        "!4s4sBBH",
        ip_header[8], ip_header[9], 0, socket.IPPROTO_TCP, len(packet) - 20,
    )
    assert scanner._checksum(pseudo_header + packet[20:]) == 0


# --------------------------------------------------------------------------
# CLI error handling
# --------------------------------------------------------------------------

@pytest.mark.parametrize("bad_ports", ["abc", "80-", "-80", ""])
def test_cli_rejects_malformed_ports(bad_ports, capsys):
    exit_code = cli.main(["--target", "127.0.0.1", "--ports", bad_ports])
    captured = capsys.readouterr()
    assert exit_code != 0
    assert "[!]" in captured.out
    assert "Invalid --ports value" in captured.out


# --------------------------------------------------------------------------#
# CLI orchestration helpers (discover-only / skip-discovery)
# --------------------------------------------------------------------------#

def test_discover_only_stops_before_scanning(test_server, capsys):
    host, port = test_server
    exit_code = cli.main(["--target", host, "--discover-only", "--ports", str(port)])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Discovering live hosts" in captured.out
    # discover-only returns before port scanning, so the port number is never printed
    assert str(port) not in captured.out


def test_skip_discovery_scans_directly(test_server, capsys):
    host, port = test_server
    exit_code = cli.main(
        ["--target", host, "--skip-discovery", "--ports", str(port), "--mode", "tcp"]
    )
    assert exit_code == 0
    captured = capsys.readouterr()
    assert str(port) in captured.out


# --------------------------------------------------------------------------#
# TLS inspection (verified handshake + unverified fallback)
# --------------------------------------------------------------------------

class _FakeRawSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class _FakeTLSSocket:
    def __init__(self, version="TLSv1.3", cert=None, response=b"HTTP/1.0 200 OK\r\n"):
        self._version = version
        self._cert = cert if cert is not None else {}
        self._response = response
        self.sent = b""
        self.closed = False

    def settimeout(self, value):
        pass

    def version(self):
        return self._version

    def getpeercert(self):
        return self._cert

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        return self._response

    def close(self):
        self.closed = True


class _FakeContext:
    def __init__(self, ssock=None, error=None):
        self._ssock = ssock
        self._error = error

    def wrap_socket(self, raw, server_hostname=None):
        if self._error is not None:
            raise self._error
        return self._ssock


def test_grab_tls_banner_verified_metadata(monkeypatch):
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "subjectAltName": (("DNS", "example.com"),),
        "notAfter": "Dec 31 23:59:59 2026 GMT",
    }
    fake_tls = _FakeTLSSocket(cert=cert, response=b"HTTP/1.0 200 OK\r\nServer: test\r\n")
    monkeypatch.setattr(banner.socket, "create_connection", lambda *a, **k: _FakeRawSocket())
    monkeypatch.setattr(banner.ssl, "create_default_context", lambda: _FakeContext(fake_tls))

    result = banner.grab_tls_banner("example.com", 443, timeout=0.1)

    assert result is not None
    assert "TLSv1.3" in result
    assert "CN=example.com" in result
    assert "Dec 31 23:59:59 2026 GMT" in result
    assert "HTTP/1.0 200 OK" in result
    assert "[unverified-cert]" not in result
    assert len(result) <= 200


def test_grab_tls_banner_falls_back_on_verification_error(monkeypatch):
    fake_tls = _FakeTLSSocket(
        version="TLSv1.2", cert={}, response=b"HTTP/1.0 403 Forbidden\r\n"
    )
    monkeypatch.setattr(banner.socket, "create_connection", lambda *a, **k: _FakeRawSocket())
    monkeypatch.setattr(
        banner.ssl,
        "create_default_context",
        lambda: _FakeContext(error=ssl.SSLCertVerificationError("self-signed certificate")),
    )
    monkeypatch.setattr(banner.ssl, "SSLContext", lambda protocol: _FakeContext(fake_tls))

    result = banner.grab_tls_banner("192.0.2.10", 8443, timeout=0.1)

    assert result is not None
    assert "[unverified-cert]" in result
    assert "TLSv1.2" in result
    assert "HTTP/1.0 403 Forbidden" in result


def test_grab_tls_banner_returns_none_on_handshake_error(monkeypatch):
    monkeypatch.setattr(banner.socket, "create_connection", lambda *a, **k: _FakeRawSocket())
    monkeypatch.setattr(
        banner.ssl,
        "create_default_context",
        lambda: _FakeContext(error=ssl.SSLError("handshake failed")),
    )

    assert banner.grab_tls_banner("192.0.2.10", 443, timeout=0.1) is None


def test_guess_service_recognizes_tls():
    assert banner.guess_service(443, "TLS TLSv1.3 | CN=example.com | HTTP/1.0 200 OK") == "https"
    assert banner.guess_service(465, "TLS TLSv1.2 | CN=mail.example.com") == "smtps"
    assert banner.guess_service(993, "TLS TLSv1.3 | [unverified-cert]") == "imaps"
    assert banner.guess_service(995, None) == "pop3s"


def test_open_filter_limits_json_to_open_ports(test_server, tmp_path, capsys):
    host, open_port = test_server
    closed_port = open_port + 1
    out = tmp_path / "open-only.json"

    exit_code = cli.main([
        "--target", host, "--skip-discovery", "--mode", "tcp",
        "--ports", "{},{}".format(open_port, closed_port),
        "--open", "-o", str(out),
    ])

    assert exit_code == 0
    payload = json.loads(out.read_text())
    ports = [r["port"] for r in payload["hosts"][host]]
    assert open_port in ports
    assert closed_port not in ports
    assert all(r["state"] == "open" for r in payload["hosts"][host])

    captured = capsys.readouterr()
    assert "1 open / 1 scanned" in captured.out


# --------------------------------------------------------------------------
# SYN reply parsing with variable IHL & bare RST (T-11b / T-11d)
# --------------------------------------------------------------------------

def test_syn_probe_handles_ipv4_options_and_sends_rst(monkeypatch):
    """
    Test _syn_probe_one handles IPv4 options (IHL=6) and sends checksum-correct RST.
    Mocks both send and recv sockets; feeds a synthetic SYN+ACK with 4-byte IP options.
    """
    # Build a synthetic SYN/ACK reply with 4-byte IP options (IHL=6 -> 24-byte IP header)
    # IP header (24 bytes): version=4, IHL=6, TTL=64, proto=TCP, src=10.0.0.2, dst=10.0.0.1
    # TCP header (20 bytes): sport=80, dport=40000, seq=1000, ack=2000, flags=SYN+ACK(0x12)
    src_ip = "10.0.0.1"
    dst_ip = "10.0.0.2"
    src_port = 40000
    dst_port = 80

    # IP header with 4 bytes of options (IHL=6)
    ip_ihl_ver = (4 << 4) + 6
    ip_tos = 0
    ip_tot_len = 24 + 20
    ip_id = 0
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(dst_ip)
    ip_daddr = socket.inet_aton(src_ip)
    ip_options = b"\x00\x00\x00\x00"  # 4 bytes of NOP options
    ip_header_base = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off,
        ip_ttl, ip_proto, ip_check, ip_saddr, ip_daddr,
    )
    # Recompute checksum for the full IP header including options
    ip_header_full = ip_header_base + ip_options
    ip_check = scanner._checksum(ip_header_full)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off,
        ip_ttl, ip_proto, ip_check, ip_saddr, ip_daddr,
    ) + ip_options

    # TCP header: SYN+ACK
    tcp_seq = 1000
    tcp_ack_seq = 2000
    offset_res = (5 << 4) + 0
    tcp_flags = 0x12  # SYN+ACK
    tcp_window = 5840
    tcp_check = 0
    tcp_urg_ptr = 0
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        dst_port, src_port, tcp_seq, tcp_ack_seq,
        offset_res, tcp_flags, tcp_window, tcp_check, tcp_urg_ptr,
    )
    pseudo = struct.pack(
        "!4s4sBBH", ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP, len(tcp_header)
    )
    tcp_check = scanner._checksum(pseudo + tcp_header)
    tcp_header = struct.pack(
        "!HHLLBBH",
        dst_port, src_port, tcp_seq, tcp_ack_seq, offset_res, tcp_flags, tcp_window,
    ) + struct.pack("!H", tcp_check) + struct.pack("!H", tcp_urg_ptr)

    synack_packet = ip_header + tcp_header

    # Mock sockets: track what gets sent; feed the SYN+ACK on recv
    class MockRecvSock:
        def __init__(self, data):
            self._data = data
            self._called = False
        def settimeout(self, v): pass
        def recvfrom(self, size):
            if self._called:
                raise socket.timeout
            self._called = True
            return self._data, ("10.0.0.2", 0)
        def close(self): pass

    class MockSendSock:
        def __init__(self):
            self.sent_packets = []
        def setsockopt(self, *a, **k): pass
        def sendto(self, data, addr):
            self.sent_packets.append(data)
        def close(self): pass

    send_sock = MockSendSock()
    recv_sock = MockRecvSock(synack_packet)
    socks = iter([send_sock, recv_sock])
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **k: next(socks))
    # Pin src_port deterministically so the mock recv matches the src_port check
    monkeypatch.setattr(scanner.random, "randint", lambda a, b: 40000)

    # Call the actual function under test
    res = scanner._syn_probe_one(dst_ip, dst_port, 0.2, src_ip)

    # Assertions
    assert res.state == "open"
    assert len(send_sock.sent_packets) == 2  # SYN sent, then RST teardown sent
    # 2nd packet is the RST teardown; its TCP header starts at byte 20 (no IP options on outbound)
    rst_packet = send_sock.sent_packets[1]
    rst_tcp_header = rst_packet[20:40]
    rst_tcph = struct.unpack("!HHLLBBHHH", rst_tcp_header)
    assert rst_tcph[5] == 0x04  # RST flag
    assert rst_tcph[2] == 2000  # seq == peer's ACK


def test_syn_probe_treats_bare_rst_as_closed(monkeypatch):
    """
    Test _syn_probe_one treats bare RST (0x04, no ACK) as closed.
    Feeds a synthetic RST with standard IHL=5 (no IP options).
    """
    src_ip = "10.0.0.1"
    dst_ip = "10.0.0.2"
    src_port = 40000
    dst_port = 80

    # IP header standard (IHL=5, no options)
    ip_ihl_ver = (4 << 4) + 5
    ip_tos = 0
    ip_tot_len = 20 + 20
    ip_id = 0
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(dst_ip)
    ip_daddr = socket.inet_aton(src_ip)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off,
        ip_ttl, ip_proto, ip_check, ip_saddr, ip_daddr,
    )
    ip_check = scanner._checksum(ip_header)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off,
        ip_ttl, ip_proto, ip_check, ip_saddr, ip_daddr,
    )

    # TCP header: bare RST (0x04) — no ACK bit
    tcp_seq = 1000
    tcp_ack_seq = 0
    offset_res = (5 << 4) + 0
    tcp_flags = 0x04  # bare RST
    tcp_window = 5840
    tcp_check = 0
    tcp_urg_ptr = 0
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        dst_port, src_port, tcp_seq, tcp_ack_seq,
        offset_res, tcp_flags, tcp_window, tcp_check, tcp_urg_ptr,
    )
    pseudo = struct.pack(
        "!4s4sBBH", ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP, len(tcp_header)
    )
    tcp_check = scanner._checksum(pseudo + tcp_header)
    tcp_header = struct.pack(
        "!HHLLBBH",
        dst_port, src_port, tcp_seq, tcp_ack_seq, offset_res, tcp_flags, tcp_window,
    ) + struct.pack("!H", tcp_check) + struct.pack("!H", tcp_urg_ptr)

    rst_packet = ip_header + tcp_header

    # Mock sockets
    class MockRecvSock:
        def __init__(self, data):
            self._data = data
            self._called = False
        def settimeout(self, v): pass
        def recvfrom(self, size):
            if self._called:
                raise socket.timeout
            self._called = True
            return self._data, ("10.0.0.2", 0)
        def close(self): pass

    class MockSendSock:
        def __init__(self):
            self.sent_packets = []
        def setsockopt(self, *a, **k): pass
        def sendto(self, data, addr):
            self.sent_packets.append(data)
        def close(self): pass

    send_sock = MockSendSock()
    recv_sock = MockRecvSock(rst_packet)
    socks = iter([send_sock, recv_sock])
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **k: next(socks))
    monkeypatch.setattr(scanner.random, "randint", lambda a, b: 40000)

    res = scanner._syn_probe_one(dst_ip, dst_port, 0.2, src_ip)

    # Assertions
    assert res.state == "closed"
    assert len(send_sock.sent_packets) == 1  # Only SYN sent; no RST teardown needed for RST response


def _build_reply_packet(src_ip, dst_ip, src_port, dst_port, flags, seq=1000, ack=2000):
    """Craft a synthetic IPv4/TCP reply (standard IHL=5) for SYN probe tests."""
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) + 5, 0, 40, 0, 0, 64, socket.IPPROTO_TCP, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq, ack, (5 << 4), flags, 5840, 0, 0,
    )
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, socket.IPPROTO_TCP, len(tcp_header),
    )
    checksum = scanner._checksum(pseudo + tcp_header)
    tcp_header = tcp_header[:16] + struct.pack("!H", checksum) + tcp_header[18:]
    return ip_header + tcp_header


def test_syn_probe_ignores_stray_bare_ack(monkeypatch):
    """A stray bare ACK on our port pair must not end the wait as 'filtered'."""
    src_ip, dst_ip = "10.0.0.1", "10.0.0.2"
    src_port, dst_port = 40000, 80
    stray_ack = _build_reply_packet(dst_ip, src_ip, dst_port, src_port, 0x10)
    syn_ack = _build_reply_packet(dst_ip, src_ip, dst_port, src_port, 0x12)

    class MockRecvSock:
        def __init__(self, packets):
            self._packets = list(packets)

        def settimeout(self, value):
            pass

        def recvfrom(self, size):
            if not self._packets:
                raise socket.timeout
            return self._packets.pop(0), (dst_ip, 0)

        def close(self):
            pass

    class MockSendSock:
        def __init__(self):
            self.sent_packets = []

        def setsockopt(self, *a, **k):
            pass

        def sendto(self, data, addr):
            self.sent_packets.append(data)

        def close(self):
            pass

    send_sock = MockSendSock()
    recv_sock = MockRecvSock([stray_ack, syn_ack])
    socks = iter([send_sock, recv_sock])
    monkeypatch.setattr(scanner.socket, "socket", lambda *a, **k: next(socks))

    res = scanner._syn_probe_one(dst_ip, dst_port, 0.5, src_ip, src_port=src_port)

    assert res.state == "open"
    assert len(send_sock.sent_packets) == 2  # SYN, then RST teardown after SYN+ACK


def test_shodan_enrich_rejects_private_ip(monkeypatch):
    from netsentinel import shodan_enrich
    # Private IPs should return None without making a request
    assert shodan_enrich.enrich("192.168.1.1", "test-key") is None
    assert shodan_enrich.enrich("10.0.0.1", "test-key") is None
    assert shodan_enrich.enrich("172.16.0.1", "test-key") is None
    assert shodan_enrich.enrich("127.0.0.1", "test-key") is None
    assert shodan_enrich.enrich("169.254.0.1", "test-key") is None  # link-local

def test_shodan_enrich_rejects_empty_key(monkeypatch):
    from netsentinel import shodan_enrich
    assert shodan_enrich.enrich("8.8.8.8", "") is None
    # Skip None test due to type signature; empty string covers the boundary

def test_shodan_enrich_url_encoding(monkeypatch):
    from netsentinel import shodan_enrich

    # Verify URL encoding by checking the constructed URL
    captured_url = {}
    def mock_urlopen(url, timeout=5.0):
        captured_url['url'] = url
        class MockResp:
            def read(self): return b'{"org":"test","ports":[80],"country_name":"US"}'
            def decode(self): return '{"org":"test","ports":[80],"country_name":"US"}'
            def __enter__(self): return self
            def __exit__(self, *a): pass
        return MockResp()

    monkeypatch.setattr(shodan_enrich.urllib.request, "urlopen", mock_urlopen)
    result = shodan_enrich.enrich("8.8.8.8", "test-key-with/special&chars")
    assert result is not None
    assert "test-key-with%2Fspecial%26chars" in captured_url['url']
    assert "8.8.8.8" in captured_url['url']  # IP gets encoded too


# --------------------------------------------------------------------------
# UTF-8 JSON export (T-11c)
# --------------------------------------------------------------------------

def test_write_json_report_utf8(tmp_path):
    """Verify write_json_report writes valid UTF-8 with non-ASCII banners."""
    from netsentinel import report, scanner
    results = {
        "127.0.0.1": [
            scanner.PortResult(
                port=443, protocol="tcp", state="open",
                banner="TLS TLSv1.3 | CN=测试.com | expires Dec 31 2026 GMT | HTTP/1.0 200 OK",
                service_guess="https"
            ),
        ]
    }
    meta = {"target": "127.0.0.1", "ports_scanned": 1, "mode": ["tcp"], "timestamp": "2026-11-25T00:00:00"}
    out_path = tmp_path / "utf8-report.json"
    report.write_json_report(str(out_path), results, meta)
    # Read back as raw bytes and decode as UTF-8
    content = out_path.read_bytes()
    text = content.decode("utf-8")
    assert "测试.com" in text
    # Ensure it's valid JSON
    import json
    parsed = json.loads(text)
    assert parsed["hosts"]["127.0.0.1"][0]["banner"] == "TLS TLSv1.3 | CN=测试.com | expires Dec 31 2026 GMT | HTTP/1.0 200 OK"


# --------------------------------------------------------------------------
# CLI result collection: multi-mode dedup & concurrent banner grabbing (T-12)
# --------------------------------------------------------------------------

def test_collect_port_results_dedupes_overlapping_tcp_and_syn(monkeypatch):
    def fake_tcp(host, ports, threads, timeout):
        return [
            scanner.PortResult(port=80, protocol="tcp", state="closed"),
            scanner.PortResult(port=443, protocol="tcp", state="open"),
        ]

    def fake_syn(host, ports, threads, timeout):
        return [
            scanner.PortResult(port=80, protocol="tcp", state="open"),
            scanner.PortResult(port=443, protocol="tcp", state="filtered"),
        ]

    monkeypatch.setattr(cli.scanner, "tcp_connect_scan", fake_tcp)
    monkeypatch.setattr(cli.scanner, "tcp_syn_scan", fake_syn)

    results = cli._collect_port_results(
        "127.0.0.1", [80, 443], {"tcp", "syn"}, threads=4, timeout=0.2
    )

    assert len(results) == 2
    states = {(r.protocol, r.port): r.state for r in results}
    assert states[("tcp", 80)] == "open"
    assert states[("tcp", 443)] == "open"


def test_populate_banners_grabs_open_tcp_ports_concurrently(monkeypatch):
    results = [
        scanner.PortResult(port=p, protocol="tcp", state="open")
        for p in (80, 443, 8080)
    ]
    # A barrier only releases when all three grabs run at the same time.
    barrier = threading.Barrier(len(results), timeout=5)

    def fake_grab(host, port, timeout=2.0):
        barrier.wait()
        return "banner-{}".format(port)

    monkeypatch.setattr(cli.banner, "grab_banner", fake_grab)

    cli._populate_banners("127.0.0.1", results, True, threads=3, timeout=0.5)

    assert [r.banner for r in results] == ["banner-80", "banner-443", "banner-8080"]
    assert all(r.service_guess is not None for r in results)


# --------------------------------------------------------------------------
# SYN hostname resolution & raw socket cleanup (T-13)
# --------------------------------------------------------------------------

def test_tcp_syn_scan_resolves_hostname_once_to_ipv4(monkeypatch):
    """A hostname target must be resolved once and the IPv4 form used downstream."""
    calls = {"gethostbyname": 0}
    probe_hosts = []
    seen = {}

    def fake_gethostbyname(host):
        calls["gethostbyname"] += 1
        return "127.0.0.1"

    def fake_local_ip(dst_ip):
        seen["local_ip_arg"] = dst_ip
        return "127.0.0.1"

    def fake_probe(host, port, timeout, src_ip, src_port=None):
        probe_hosts.append(host)
        return scanner.PortResult(port=port, protocol="tcp", state="open")

    monkeypatch.setattr(scanner, "_require_raw_socket_privileges", lambda: None)
    monkeypatch.setattr(scanner.socket, "gethostbyname", fake_gethostbyname)
    monkeypatch.setattr(scanner, "_get_local_ip", fake_local_ip)
    monkeypatch.setattr(scanner, "_syn_probe_one", fake_probe)

    results = scanner.tcp_syn_scan("localhost", [443, 80], threads=2, timeout=0.1)

    assert calls["gethostbyname"] == 1
    assert seen["local_ip_arg"] == "127.0.0.1"
    assert probe_hosts == ["127.0.0.1", "127.0.0.1"]
    assert [r.port for r in results] == [80, 443]


def test_tcp_syn_scan_returns_error_results_for_unresolvable_host(monkeypatch):
    """A failed DNS lookup is reported per port instead of raising."""

    def fake_gethostbyname(host):
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr(scanner, "_require_raw_socket_privileges", lambda: None)
    monkeypatch.setattr(scanner.socket, "gethostbyname", fake_gethostbyname)

    results = scanner.tcp_syn_scan(
        "does-not-exist.invalid", [443, 80], threads=1, timeout=0.1
    )

    assert [r.port for r in results] == [80, 443]
    assert all(r.state.startswith("error:") for r in results)


def test_syn_probe_closes_send_socket_when_recv_socket_creation_fails(monkeypatch):
    """If the second socket() call fails, the already-open send socket is closed."""

    class MockSendSock:
        def __init__(self):
            self.closed = False

        def setsockopt(self, *args, **kwargs):
            pass

        def close(self):
            self.closed = True

    send_sock = MockSendSock()
    created = {"count": 0}

    def fake_socket(*args, **kwargs):
        created["count"] += 1
        if created["count"] == 1:
            return send_sock
        raise OSError("cannot allocate receive socket")

    monkeypatch.setattr(scanner.socket, "socket", fake_socket)

    result = scanner._syn_probe_one(
        "10.0.0.2", 80, 0.1, "10.0.0.1", src_port=40000
    )

    assert created["count"] == 2
    assert send_sock.closed is True
    assert result.state.startswith("error:")


# --------------------------------------------------------------------------
# CLI --mode / --threads / --timeout validation & idle banner pool skip (T-13)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["tpc", "", "tcp,tpc", " , "])
def test_cli_rejects_invalid_modes(mode, capsys):
    exit_code = cli.main(["--target", "127.0.0.1", "--mode", mode])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --mode value" in captured.out
    # Valid modes are advertised in the error message.
    assert "tcp" in captured.out and "syn" in captured.out


def test_cli_rejects_zero_threads(capsys):
    exit_code = cli.main(["--target", "127.0.0.1", "--threads", "0"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --threads value: must be >= 1" in captured.out


def test_cli_rejects_zero_timeout(capsys):
    exit_code = cli.main(["--target", "127.0.0.1", "--timeout", "0"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --timeout value: must be > 0" in captured.out


@pytest.mark.parametrize("mode", ["banner", "banner,banner"])
def test_cli_rejects_banner_only_mode(mode, capsys):
    """Banner grabbing is an annotation pass, so it cannot run alone (T-14)."""
    exit_code = cli.main(["--target", "127.0.0.1", "--mode", mode])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --mode value" in captured.out
    assert "tcp, syn, or udp" in captured.out


@pytest.mark.parametrize("timeout", ["nan", "inf", "-inf"])
def test_cli_rejects_non_finite_timeout(timeout, capsys):
    """NaN/inf parse as floats but would poison every socket timeout (T-14)."""
    # "=" form so argparse does not read "-inf" as an option flag.
    exit_code = cli.main(["--target", "127.0.0.1", "--timeout={}".format(timeout)])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --timeout value: must be > 0" in captured.out


def test_populate_banners_skips_pool_without_open_tcp_ports(monkeypatch):
    """No open TCP ports means no ThreadPoolExecutor should be constructed."""

    class BoomPool:
        def __init__(self, *args, **kwargs):
            raise AssertionError("ThreadPoolExecutor should not be created")

    monkeypatch.setattr(cli, "ThreadPoolExecutor", BoomPool)
    results = [
        scanner.PortResult(port=80, protocol="tcp", state="closed"),
        scanner.PortResult(port=53, protocol="udp", state="open"),
    ]

    cli._populate_banners("127.0.0.1", results, True, threads=4, timeout=0.2)

    assert all(r.banner is None for r in results)
    assert all(r.service_guess is not None for r in results)


# --------------------------------------------------------------------------
# IPv6 / host:port target rejection (T-13)
# --------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_target, fragment",
    [
        ("2001:db8::zzzz", "Invalid target"),
        ("2001:db8::1", "IPv6 target not supported"),
        ("example.com:8080", "Invalid target"),
    ],
)
def test_expand_rejects_ipv6_and_host_port_targets(bad_target, fragment):
    with pytest.raises(ValueError, match=fragment):
        discovery.expand_targets(bad_target)


@pytest.mark.parametrize("bad_target", ["2001:db8::zzzz", "2001:db8::1", "example.com:8080"])
def test_cli_rejects_ipv6_and_host_port_targets(bad_target, capsys):
    exit_code = cli.main(["--target", bad_target, "--ports", "22"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "[!] Invalid --target value" in captured.out


