"""Zero-dependency synthetic PCAP and PCAPNG fixture generator.

Generates controlled, realistic, RFC-compliant synthetic packet captures
in ``tests/fixtures/`` using only the Python standard library (``struct``,
``random``, ``hashlib``, ``argparse``, ``pathlib``). No real or confidential
data is used; all IP addresses use RFC 1918 / RFC 5737 TEST-NET ranges and
all domains use RFC 2606 reserved names (``.invalid``, ``.example.*``).

Usage:
    python scripts/generate_fixtures.py
    python scripts/generate_fixtures.py --output-dir tests/fixtures
"""

from __future__ import annotations

import argparse
import hashlib
import random
import socket
import struct
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PCAP_MAGIC_MICROSECONDS = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
LINKTYPE_ETHERNET = 1
SNAPLEN = 65535

PCAPNG_SHB_TYPE = 0x0A0D0D0A
PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D
PCAPNG_IDB_TYPE = 0x00000001
PCAPNG_EPB_TYPE = 0x00000006

ETHERTYPE_IPV4 = 0x0800
IP_PROTO_TCP = 6
IP_PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

BASE_TS = 1_735_000_000  # 2024-12-24T00:26:40Z (deterministic synthetic epoch)

# Deterministic synthetic MAC mapping
MAC_GATEWAY = b"\x00\x50\x56\xaa\x00\x01"
MAC_DNS_SRV = b"\x00\x50\x56\xaa\x00\x02"
MAC_EXTERNAL = b"\x00\x50\x56\xbb\x00\xff"


def mac_for_ip(ip: str) -> bytes:
    """Return a deterministic synthetic unicast MAC address for an IPv4 string."""
    if ip == "192.168.10.2":
        return MAC_DNS_SRV
    if not ip.startswith("192.168."):
        return MAC_EXTERNAL
    last_octet = int(ip.split(".")[-1])
    return bytes([0x02, 0x00, 0x5E, 0x10, 0x00, last_octet & 0xFF])


# ---------------------------------------------------------------------------
# Checksum & Low-Level Framing Helpers
# ---------------------------------------------------------------------------


def ones_complement_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ethernet(src_mac: bytes, dst_mac: bytes, ethertype: int = ETHERTYPE_IPV4) -> bytes:
    """Build a 14-byte Ethernet II header."""
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype)


def build_ipv4(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    payload: bytes,
    ip_id: int = 1,
    ttl: int = 64,
) -> bytes:
    """Build a 20-byte IPv4 header with valid header checksum + payload."""
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    total_len = 20 + len(payload)
    header_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version 4, IHL 5
        0x00,  # DSCP/ECN
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # Don't Fragment
        ttl,
        protocol,
        0,  # Checksum placeholder
        src_bytes,
        dst_bytes,
    )
    csum = ones_complement_checksum(header_no_csum)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        total_len,
        ip_id & 0xFFFF,
        0x4000,
        ttl,
        protocol,
        csum,
        src_bytes,
        dst_bytes,
    )
    return header + payload


def build_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Build a UDP segment with valid IPv4 pseudo-header checksum."""
    length = 8 + len(payload)
    udp_no_csum = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        IP_PROTO_UDP,
        length,
    )
    csum = ones_complement_checksum(pseudo + udp_no_csum + payload)
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, csum) + payload


def build_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    window: int = 65535,
) -> bytes:
    """Build a TCP segment with valid IPv4 pseudo-header checksum."""
    tcp_len = 20 + len(payload)
    tcp_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,  # Data offset 5 (20 bytes)
        flags,
        window,
        0,  # Checksum placeholder
        0,  # Urgent pointer
    )
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        IP_PROTO_TCP,
        tcp_len,
    )
    csum = ones_complement_checksum(pseudo + tcp_no_csum + payload)
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags,
        window,
        csum,
        0,
    )
    return tcp_header + payload


def frame_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
    ip_id: int = 1,
) -> bytes:
    """Build a complete Ethernet/IPv4/UDP frame."""
    udp_seg = build_udp(src_ip, dst_ip, src_port, dst_port, payload)
    ip_pkt = build_ipv4(src_ip, dst_ip, IP_PROTO_UDP, udp_seg, ip_id=ip_id)
    return build_ethernet(mac_for_ip(src_ip), mac_for_ip(dst_ip)) + ip_pkt


def frame_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    ip_id: int = 1,
) -> bytes:
    """Build a complete Ethernet/IPv4/TCP frame."""
    tcp_seg = build_tcp(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload)
    ip_pkt = build_ipv4(src_ip, dst_ip, IP_PROTO_TCP, tcp_seg, ip_id=ip_id)
    return build_ethernet(mac_for_ip(src_ip), mac_for_ip(dst_ip)) + ip_pkt


# ---------------------------------------------------------------------------
# DNS Payload Builders
# ---------------------------------------------------------------------------


def encode_dns_name(domain: str) -> bytes:
    """Encode a domain name into DNS wire-format length-prefixed labels."""
    parts = [p for p in domain.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        encoded = part.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_dns_query(txid: int, domain: str, qtype: int = 1) -> bytes:
    """Build a standard recursive DNS query payload."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + question


def build_dns_response_a(
    txid: int,
    domain: str,
    resolved_ip: str,
    ttl: int = 300,
) -> bytes:
    """Build a DNS NOERROR response with a single A record answer."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8180, 1, 1, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", 1, 1)
    answer = (
        struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(resolved_ip)
    )
    return header + question + answer


def build_dns_response_nxdomain(txid: int, domain: str, qtype: int = 1) -> bytes:
    """Build a DNS NXDOMAIN (RCODE=3) response."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8183, 1, 0, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return header + question


# ---------------------------------------------------------------------------
# TLS Handshake Payload Builders
# ---------------------------------------------------------------------------


def build_tls_client_hello(
    sni: str,
    seed: int = 1,
    include_tls13: bool = True,
) -> bytes:
    """Build a valid TLS ClientHello record with SNI and cipher suites."""
    rng = random.Random(seed)
    client_random = bytes(rng.getrandbits(8) for _ in range(32))
    session_id = bytes(rng.getrandbits(8) for _ in range(32))

    # Cipher suites: TLS 1.3 + ECDHE-RSA AES-GCM
    cipher_suites = struct.pack(
        "!HHHH",
        0x1301,  # TLS_AES_128_GCM_SHA256
        0x1302,  # TLS_AES_256_GCM_SHA384
        0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    )
    cipher_suites_block = struct.pack("!H", len(cipher_suites)) + cipher_suites
    compression_methods = b"\x01\x00"

    # SNI extension (0x0000)
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # Supported groups extension (0x000a)
    groups = struct.pack("!HHH", 0x001D, 0x0017, 0x0018)  # x25519, secp256r1, secp384r1
    groups_data = struct.pack("!H", len(groups)) + groups
    ext_groups = struct.pack("!HH", 0x000A, len(groups_data)) + groups_data

    # Signature algorithms extension (0x000d)
    sig_algs = struct.pack("!HHHH", 0x0403, 0x0804, 0x0401, 0x0501)
    sig_data = struct.pack("!H", len(sig_algs)) + sig_algs
    ext_sig = struct.pack("!HH", 0x000D, len(sig_data)) + sig_data

    extensions = ext_sni + ext_groups + ext_sig

    if include_tls13:
        versions = struct.pack("!HH", 0x0304, 0x0303)  # TLS 1.3, TLS 1.2
        ver_data = struct.pack("!B", len(versions)) + versions
        ext_ver = struct.pack("!HH", 0x002B, len(ver_data)) + ver_data
        extensions += ext_ver

    ext_block = struct.pack("!H", len(extensions)) + extensions

    legacy_version = 0x0303 if include_tls13 else 0x0301
    body = (
        struct.pack("!H", legacy_version)
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + cipher_suites_block
        + compression_methods
        + ext_block
    )

    # Handshake header: type=1 (ClientHello), 24-bit length
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    # TLS record header: type=22 (Handshake), version=0x0301 (TLS 1.0 record)
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def build_tls_server_hello(
    seed: int = 2,
    use_tls13: bool = True,
) -> bytes:
    """Build a valid TLS ServerHello record."""
    rng = random.Random(seed)
    server_random = bytes(rng.getrandbits(8) for _ in range(32))
    session_id = bytes(rng.getrandbits(8) for _ in range(32))

    if use_tls13:
        legacy_version = 0x0303
        cipher_suite = 0x1301  # TLS_AES_128_GCM_SHA256
        ext_ver = struct.pack("!HHH", 0x002B, 2, 0x0304)  # supported_versions = TLS 1.3
        ext_block = struct.pack("!H", len(ext_ver)) + ext_ver
    else:
        legacy_version = 0x0303  # TLS 1.2
        cipher_suite = 0xC02F  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        ext_block = b"\x00\x00"

    body = (
        struct.pack("!H", legacy_version)
        + server_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!HB", cipher_suite, 0x00)
        + ext_block
    )

    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs


# ---------------------------------------------------------------------------
# PCAP & PCAPNG Writers
# ---------------------------------------------------------------------------


def split_ts(ts_float: float) -> tuple[int, int]:
    """Convert float epoch timestamp to (sec, usec)."""
    sec = int(ts_float)
    usec = int(round((ts_float - sec) * 1_000_000))
    if usec >= 1_000_000:
        sec += 1
        usec -= 1_000_000
    return sec, usec


def write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> int:
    """Write packets [(timestamp, frame_bytes), ...] in standard libpcap format."""
    global_hdr = struct.pack(
        "<IHHIIII",
        PCAP_MAGIC_MICROSECONDS,
        PCAP_VERSION_MAJOR,
        PCAP_VERSION_MINOR,
        0,
        0,
        SNAPLEN,
        LINKTYPE_ETHERNET,
    )
    chunks = [global_hdr]
    for ts, frame in packets:
        sec, usec = split_ts(ts)
        pkt_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
        chunks.append(pkt_hdr)
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))
    return len(packets)


def _pad4(data: bytes) -> bytes:
    """Pad bytes to a 4-byte boundary with NUL bytes."""
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _pcapng_option(code: int, value: bytes) -> bytes:
    """Encode a PCAPNG TLV option padded to 32-bit boundary."""
    return struct.pack("<HH", code, len(value)) + _pad4(value)


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    """Wrap a PCAPNG block body with type and leading/trailing total length."""
    total_len = 12 + len(body)
    return struct.pack("<II", block_type, total_len) + body + struct.pack("<I", total_len)


def write_pcapng(path: Path, packets: list[tuple[float, bytes]]) -> int:
    """Write packets [(timestamp, frame_bytes), ...] in PCAPNG format (SHB+IDB+EPB)."""
    shb_opts = (
        _pcapng_option(4, b"mcp-wireshark-enterprise fixture generator")
        + struct.pack("<HH", 0, 0)
    )
    shb_body = struct.pack("<IHHq", PCAPNG_BYTE_ORDER_MAGIC, 1, 0, -1) + shb_opts
    shb = _pcapng_block(PCAPNG_SHB_TYPE, shb_body)

    idb_opts = (
        _pcapng_option(2, b"eth0")
        + _pcapng_option(9, b"\x06")  # if_tsresol: 10^-6 s (microseconds)
        + struct.pack("<HH", 0, 0)
    )
    idb_body = struct.pack("<HHI", LINKTYPE_ETHERNET, 0, SNAPLEN) + idb_opts
    idb = _pcapng_block(PCAPNG_IDB_TYPE, idb_body)

    blocks = [shb, idb]
    for ts, frame in packets:
        sec, usec = split_ts(ts)
        ts_us = sec * 1_000_000 + usec
        ts_high = (ts_us >> 32) & 0xFFFFFFFF
        ts_low = ts_us & 0xFFFFFFFF
        epb_body = (
            struct.pack("<IIIII", 0, ts_high, ts_low, len(frame), len(frame))
            + _pad4(frame)
        )
        blocks.append(_pcapng_block(PCAPNG_EPB_TYPE, epb_body))

    path.write_bytes(b"".join(blocks))
    return len(packets)


# ---------------------------------------------------------------------------
# TCP Conversation Helper
# ---------------------------------------------------------------------------


def build_tcp_exchange(
    ts: float,
    client_ip: str,
    server_ip: str,
    client_port: int,
    server_port: int,
    client_payloads: list[bytes],
    server_payloads: list[bytes],
    ip_id_start: int = 100,
    client_seq_start: int = 1000,
    server_seq_start: int = 5000,
    close_cleanly: bool = True,
    step: float = 0.002,
) -> tuple[list[tuple[float, bytes]], float, int]:
    """Generate a complete TCP 3-way handshake, payload exchange, and optional FIN teardown."""
    pkts: list[tuple[float, bytes]] = []
    c_seq = client_seq_start
    s_seq = server_seq_start
    ip_id = ip_id_start

    # SYN
    pkts.append(
        (ts, frame_tcp(client_ip, server_ip, client_port, server_port, c_seq, 0, TCP_SYN, ip_id=ip_id))
    )
    ts += step
    ip_id += 1
    c_seq += 1

    # SYN-ACK
    pkts.append(
        (
            ts,
            frame_tcp(
                server_ip,
                client_ip,
                server_port,
                client_port,
                s_seq,
                c_seq,
                TCP_SYN | TCP_ACK,
                ip_id=ip_id,
            ),
        )
    )
    ts += step
    ip_id += 1
    s_seq += 1

    # ACK
    pkts.append(
        (ts, frame_tcp(client_ip, server_ip, client_port, server_port, c_seq, s_seq, TCP_ACK, ip_id=ip_id))
    )
    ts += step
    ip_id += 1

    for idx in range(max(len(client_payloads), len(server_payloads))):
        if idx < len(client_payloads) and client_payloads[idx]:
            data = client_payloads[idx]
            pkts.append(
                (
                    ts,
                    frame_tcp(
                        client_ip,
                        server_ip,
                        client_port,
                        server_port,
                        c_seq,
                        s_seq,
                        TCP_PSH | TCP_ACK,
                        data,
                        ip_id=ip_id,
                    ),
                )
            )
            ts += step
            ip_id += 1
            c_seq += len(data)
            pkts.append(
                (
                    ts,
                    frame_tcp(
                        server_ip,
                        client_ip,
                        server_port,
                        client_port,
                        s_seq,
                        c_seq,
                        TCP_ACK,
                        ip_id=ip_id,
                    ),
                )
            )
            ts += step
            ip_id += 1

        if idx < len(server_payloads) and server_payloads[idx]:
            data = server_payloads[idx]
            pkts.append(
                (
                    ts,
                    frame_tcp(
                        server_ip,
                        client_ip,
                        server_port,
                        client_port,
                        s_seq,
                        c_seq,
                        TCP_PSH | TCP_ACK,
                        data,
                        ip_id=ip_id,
                    ),
                )
            )
            ts += step
            ip_id += 1
            s_seq += len(data)
            pkts.append(
                (
                    ts,
                    frame_tcp(
                        client_ip,
                        server_ip,
                        client_port,
                        server_port,
                        c_seq,
                        s_seq,
                        TCP_ACK,
                        ip_id=ip_id,
                    ),
                )
            )
            ts += step
            ip_id += 1

    if close_cleanly:
        pkts.append(
            (
                ts,
                frame_tcp(
                    client_ip,
                    server_ip,
                    client_port,
                    server_port,
                    c_seq,
                    s_seq,
                    TCP_FIN | TCP_ACK,
                    ip_id=ip_id,
                ),
            )
        )
        ts += step
        ip_id += 1
        c_seq += 1

        pkts.append(
            (
                ts,
                frame_tcp(
                    server_ip,
                    client_ip,
                    server_port,
                    client_port,
                    s_seq,
                    c_seq,
                    TCP_FIN | TCP_ACK,
                    ip_id=ip_id,
                ),
            )
        )
        ts += step
        ip_id += 1
        s_seq += 1

        pkts.append(
            (ts, frame_tcp(client_ip, server_ip, client_port, server_port, c_seq, s_seq, TCP_ACK, ip_id=ip_id))
        )
        ts += step
        ip_id += 1

    return pkts, ts, ip_id


# ---------------------------------------------------------------------------
# Fixture Builders (1..10)
# ---------------------------------------------------------------------------


def build_normal_traffic() -> list[tuple[float, bytes]]:
    """1. Valid Ethernet/IPv4/DNS/TCP/HTTP/UDP clean baseline traffic."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS)
    ip_id = 100

    # DNS query + response
    pkts.append((ts, frame_udp("192.168.10.10", "192.168.10.2", 53100, 53, build_dns_query(0x1001, "portal.example.com"), ip_id)))
    ts += 0.005
    ip_id += 1
    pkts.append((ts, frame_udp("192.168.10.2", "192.168.10.10", 53, 53100, build_dns_response_a(0x1001, "portal.example.com", "198.51.100.10"), ip_id)))
    ts += 0.010
    ip_id += 1

    # Clean HTTP GET + 200 OK
    http_req = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: portal.example.com\r\n"
        b"User-Agent: SyntheticClient/1.0\r\n"
        b"Connection: close\r\n\r\n"
    )
    http_body = b"<html><body>OK</body></html>"
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        + f"Content-Length: {len(http_body)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + http_body
    )
    tcp_pkts, ts, ip_id = build_tcp_exchange(
        ts,
        "192.168.10.10",
        "198.51.100.10",
        49152,
        80,
        [http_req],
        [http_resp],
        ip_id_start=ip_id,
    )
    pkts.extend(tcp_pkts)

    # Clean non-DNS UDP telemetry exchange
    pkts.append((ts, frame_udp("192.168.10.10", "192.168.10.20", 50000, 9000, b'{"status":"healthy","seq":1}', ip_id)))
    ts += 0.005
    ip_id += 1
    pkts.append((ts, frame_udp("192.168.10.20", "192.168.10.10", 9000, 50000, b'{"ack":1}', ip_id)))

    return pkts


def build_normal_traffic_pcapng() -> list[tuple[float, bytes]]:
    """2. Valid PCAPNG baseline with Ethernet/IPv4/UDP/DNS + TCP/HTTP packets."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 100)
    ip_id = 200

    pkts.append((ts, frame_udp("192.168.10.15", "192.168.10.2", 54200, 53, build_dns_query(0x2001, "app.example.org"), ip_id)))
    ts += 0.004
    ip_id += 1
    pkts.append((ts, frame_udp("192.168.10.2", "192.168.10.15", 53, 54200, build_dns_response_a(0x2001, "app.example.org", "198.51.100.20"), ip_id)))
    ts += 0.008
    ip_id += 1

    http_req = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: app.example.org\r\n"
        b"Accept: application/json\r\n\r\n"
    )
    http_body = b'{"alive":true}\n'
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(http_body)}\r\n\r\n".encode("ascii")
        + http_body
    )
    tcp_pkts, ts, ip_id = build_tcp_exchange(
        ts,
        "192.168.10.15",
        "198.51.100.20",
        50100,
        80,
        [http_req],
        [http_resp],
        ip_id_start=ip_id,
    )
    pkts.extend(tcp_pkts)

    pkts.append((ts, frame_udp("192.168.10.15", "192.168.10.20", 40000, 9000, b"PING", ip_id)))
    ts += 0.003
    ip_id += 1
    pkts.append((ts, frame_udp("192.168.10.20", "192.168.10.15", 9000, 40000, b"PONG", ip_id)))

    return pkts


def build_dns_anomalies() -> list[tuple[float, bytes]]:
    """3. Normal DNS + multiple NXDOMAINs + high-entropy tunneling + high query rate."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 200)
    ip_id = 300
    txid = 0x3000

    # Normal baseline queries from 192.168.10.20
    normal_domains = [
        ("intra.example.com", "192.168.10.10"),
        ("mail.example.com", "192.168.10.11"),
        ("cdn.example.net", "198.51.100.15"),
        ("docs.example.org", "198.51.100.16"),
    ]
    for i, (dom, ans_ip) in enumerate(normal_domains):
        sport = 55000 + i
        pkts.append((ts, frame_udp("192.168.10.20", "192.168.10.2", sport, 53, build_dns_query(txid, dom), ip_id)))
        ts += 0.005
        ip_id += 1
        pkts.append((ts, frame_udp("192.168.10.2", "192.168.10.20", 53, sport, build_dns_response_a(txid, dom, ans_ip), ip_id)))
        ts += 0.050
        ip_id += 1
        txid += 1

    # Multiple NXDOMAIN bursts from 192.168.10.33 (DGA-like / probing)
    nx_domains = [
        "xqz91a7k.missing.invalid",
        "m4p82v1n.missing.invalid",
        "k9r34w8c.missing.invalid",
        "t2b76y5j.missing.invalid",
        "q7n19d4z.dga-sim.example.invalid",
        "w5c83h2f.dga-sim.example.invalid",
        "v8l40s6p.dga-sim.example.invalid",
        "b3g65m9x.dga-sim.example.invalid",
    ]
    for i, dom in enumerate(nx_domains):
        sport = 56000 + i
        pkts.append((ts, frame_udp("192.168.10.33", "192.168.10.2", sport, 53, build_dns_query(txid, dom), ip_id)))
        ts += 0.004
        ip_id += 1
        pkts.append((ts, frame_udp("192.168.10.2", "192.168.10.33", 53, sport, build_dns_response_nxdomain(txid, dom), ip_id)))
        ts += 0.025
        ip_id += 1
        txid += 1

    # High-entropy long subdomain queries simulating DNS tunneling at high frequency
    for i in range(20):
        digest_a = hashlib.sha256(f"tunnel-chunk-{i}-a".encode()).hexdigest()[:36]
        digest_b = hashlib.sha256(f"tunnel-chunk-{i}-b".encode()).hexdigest()[:24]
        tunnel_domain = f"{digest_a}.{digest_b}.tunnel.example.invalid"
        sport = 57000 + i
        pkts.append((ts, frame_udp("192.168.10.33", "192.168.10.2", sport, 53, build_dns_query(txid, tunnel_domain, qtype=16), ip_id)))
        ts += 0.003
        ip_id += 1
        pkts.append((ts, frame_udp("192.168.10.2", "192.168.10.33", 53, sport, build_dns_response_nxdomain(txid, tunnel_domain, qtype=16), ip_id)))
        ts += 0.015
        ip_id += 1
        txid += 1

    return pkts


def build_tcp_anomalies_and_scan() -> list[tuple[float, bytes]]:
    """4. TCP SYN port scan (30 ports) + TCP retransmissions + unexpected RSTs."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 300)
    ip_id = 400

    scanner_ip = "192.168.10.60"
    target_ip = "192.168.10.10"
    scan_ports = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
        5985, 6379, 8000, 8080, 8443, 9000, 9200, 27017, 31337, 50000,
    ]
    for idx, dport in enumerate(scan_ports):
        sport = 41000 + idx
        seq = 10000 + idx * 100
        pkts.append((ts, frame_tcp(scanner_ip, target_ip, sport, dport, seq, 0, TCP_SYN, ip_id=ip_id)))
        ts += 0.002
        ip_id += 1
        if dport == 80:
            pkts.append((ts, frame_tcp(target_ip, scanner_ip, dport, sport, 90000, seq + 1, TCP_SYN | TCP_ACK, ip_id=ip_id)))
            ts += 0.002
            ip_id += 1
            pkts.append((ts, frame_tcp(scanner_ip, target_ip, sport, dport, seq + 1, 90001, TCP_RST, ip_id=ip_id)))
        else:
            pkts.append((ts, frame_tcp(target_ip, scanner_ip, dport, sport, 0, seq + 1, TCP_RST | TCP_ACK, ip_id=ip_id)))
        ts += 0.005
        ip_id += 1

    # TCP Retransmissions on active stream 192.168.10.61:51000 -> 198.51.100.30:80
    retrans_client = "192.168.10.61"
    retrans_server = "198.51.100.30"
    c_seq = 20000
    s_seq = 70000
    pkts.append((ts, frame_tcp(retrans_client, retrans_server, 51000, 80, c_seq, 0, TCP_SYN, ip_id=ip_id)))
    ts += 0.003
    ip_id += 1
    c_seq += 1
    pkts.append((ts, frame_tcp(retrans_server, retrans_client, 80, 51000, s_seq, c_seq, TCP_SYN | TCP_ACK, ip_id=ip_id)))
    ts += 0.003
    ip_id += 1
    s_seq += 1
    pkts.append((ts, frame_tcp(retrans_client, retrans_server, 51000, 80, c_seq, s_seq, TCP_ACK, ip_id=ip_id)))
    ts += 0.005
    ip_id += 1

    http_chunk = b"GET /status HTTP/1.1\r\nHost: status.example.invalid\r\n\r\n"
    for _ in range(4):  # 1 original + 3 exact retransmissions (same seq/payload)
        pkts.append((ts, frame_tcp(retrans_client, retrans_server, 51000, 80, c_seq, s_seq, TCP_PSH | TCP_ACK, http_chunk, ip_id=ip_id)))
        ts += 0.250
        ip_id += 1

    # Unexpected RSTs mid-stream / unsolicited
    pkts.append((ts, frame_tcp(retrans_server, retrans_client, 80, 51000, s_seq, c_seq + len(http_chunk), TCP_RST | TCP_ACK, ip_id=ip_id)))
    ts += 0.010
    ip_id += 1
    for j in range(4):
        pkts.append((ts, frame_tcp("198.51.100.31", "192.168.10.62", 443, 52000 + j, 55500 + j, 12345, TCP_RST, ip_id=ip_id)))
        ts += 0.010
        ip_id += 1

    return pkts


def build_c2_beaconing() -> list[tuple[float, bytes]]:
    """5. Periodic C2 beaconing every 10.0s +-0.15s across 15 beacons."""
    pkts: list[tuple[float, bytes]] = []
    rng = random.Random(42)
    ts = float(BASE_TS + 400)
    ip_id = 500
    internal_ip = "192.168.10.50"
    c2_ip = "198.51.100.77"

    for i in range(15):
        sport = 53000 + i
        beacon_req = (
            f"POST /api/v1/beacon?id=host50&seq={i:02d} HTTP/1.1\r\n"
            f"Host: {c2_ip}\r\n"
            f"Content-Length: 16\r\n\r\n"
            f"HB:{i:04d}:OK_ALIVE"
        ).encode("ascii")
        beacon_resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 4\r\n\r\n"
            b"NOOP"
        )
        conv_pkts, _, ip_id = build_tcp_exchange(
            ts,
            internal_ip,
            c2_ip,
            sport,
            8080,
            [beacon_req],
            [beacon_resp],
            ip_id_start=ip_id,
            client_seq_start=30000 + i * 1000,
            server_seq_start=80000 + i * 1000,
            step=0.003,
        )
        pkts.extend(conv_pkts)
        # Advance by 10.0s +- 0.15s jitter
        ts += 10.0 + rng.uniform(-0.15, 0.15)

    return pkts


def build_data_exfiltration() -> list[tuple[float, bytes]]:
    """6. High-volume outbound TCP stream from 192.168.10.25 to 203.0.113.88."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 600)
    ip_id = 700
    src_ip = "192.168.10.25"
    dst_ip = "203.0.113.88"
    sport = 54000
    dport = 8443

    c_seq = 100000
    s_seq = 200000

    # Handshake
    pkts.append((ts, frame_tcp(src_ip, dst_ip, sport, dport, c_seq, 0, TCP_SYN, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1
    c_seq += 1
    pkts.append((ts, frame_tcp(dst_ip, src_ip, dport, sport, s_seq, c_seq, TCP_SYN | TCP_ACK, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1
    s_seq += 1
    pkts.append((ts, frame_tcp(src_ip, dst_ip, sport, dport, c_seq, s_seq, TCP_ACK, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1

    # 220 outbound segments * 1400 bytes = 308,000 bytes outbound payload
    chunk = (b"EXFIL_SYNTHETIC_ARCHIVE_BLOCK_" * 48)[:1400]
    for i in range(220):
        pkts.append((ts, frame_tcp(src_ip, dst_ip, sport, dport, c_seq, s_seq, TCP_PSH | TCP_ACK, chunk, ip_id=ip_id)))
        ts += 0.001
        ip_id += 1
        c_seq += len(chunk)
        # Server sends pure ACKs every 4 packets (0 payload bytes inbound)
        if (i + 1) % 4 == 0:
            pkts.append((ts, frame_tcp(dst_ip, src_ip, dport, sport, s_seq, c_seq, TCP_ACK, ip_id=ip_id)))
            ts += 0.001
            ip_id += 1

    # Tiny server acknowledgment response + FIN
    ack_msg = b"RECEIVED"
    pkts.append((ts, frame_tcp(dst_ip, src_ip, dport, sport, s_seq, c_seq, TCP_PSH | TCP_ACK, ack_msg, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1
    s_seq += len(ack_msg)
    pkts.append((ts, frame_tcp(src_ip, dst_ip, sport, dport, c_seq, s_seq, TCP_FIN | TCP_ACK, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1
    c_seq += 1
    pkts.append((ts, frame_tcp(dst_ip, src_ip, dport, sport, s_seq, c_seq, TCP_FIN | TCP_ACK, ip_id=ip_id)))
    ts += 0.002
    ip_id += 1
    s_seq += 1
    pkts.append((ts, frame_tcp(src_ip, dst_ip, sport, dport, c_seq, s_seq, TCP_ACK, ip_id=ip_id)))

    return pkts


def build_lateral_movement() -> list[tuple[float, bytes]]:
    """7. Internal host 192.168.10.40 probing/connecting to 7 internal hosts on admin ports."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 800)
    ip_id = 900
    attacker = "192.168.10.40"

    targets = [
        ("192.168.10.10", 445, b"\x00\x00\x00\x20SMB2_NEGOTIATE_SYNTHETIC_TEST_"),
        ("192.168.10.11", 3389, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"),
        ("192.168.10.12", 5985, b"POST /wsman HTTP/1.1\r\nHost: 192.168.10.12:5985\r\nContent-Length: 0\r\n\r\n"),
        ("192.168.10.13", 22, b"SSH-2.0-SyntheticClient_1.0\r\n"),
        ("192.168.10.14", 445, b"\x00\x00\x00\x20SMB2_NEGOTIATE_SYNTHETIC_TEST_"),
        ("192.168.10.15", 3389, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"),
        ("192.168.10.16", 22, b"SSH-2.0-SyntheticClient_1.0\r\n"),
        ("192.168.10.10", 5985, b"POST /wsman HTTP/1.1\r\nHost: 192.168.10.10:5985\r\nContent-Length: 0\r\n\r\n"),
        ("192.168.10.11", 445, b"\x00\x00\x00\x20SMB2_NEGOTIATE_SYNTHETIC_TEST_"),
    ]

    for idx, (dst_ip, dport, req_payload) in enumerate(targets):
        sport = 55000 + idx
        resp_payload = b"ACK_ADMIN_PORT"
        conv_pkts, ts, ip_id = build_tcp_exchange(
            ts,
            attacker,
            dst_ip,
            sport,
            dport,
            [req_payload],
            [resp_payload],
            ip_id_start=ip_id,
            client_seq_start=40000 + idx * 500,
            server_seq_start=90000 + idx * 500,
            step=0.004,
        )
        pkts.extend(conv_pkts)
        ts += 0.5

    return pkts


def build_dos_pattern() -> list[tuple[float, bytes]]:
    """8. High-rate SYN flood (200 SYNs in 0.5s) targeting 192.168.10.100:80."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 900)
    ip_id = 1100
    target_ip = "192.168.10.100"
    target_port = 80

    # 200 SYN packets over 0.5 seconds (2.5ms spacing -> 400 pps)
    for i in range(200):
        src_ip = f"203.0.113.{10 + (i % 50)}"
        sport = 30000 + i
        pkts.append((ts, frame_tcp(src_ip, target_ip, sport, target_port, 1000 + i * 17, 0, TCP_SYN, ip_id=ip_id)))
        ts += 0.0025
        ip_id += 1

    return pkts


def build_http_tls_sensitive() -> list[tuple[float, bytes]]:
    """9. Cleartext HTTP with sensitive headers + valid TLS ClientHello/ServerHello."""
    pkts: list[tuple[float, bytes]] = []
    ts = float(BASE_TS + 1000)
    ip_id = 1400

    # Cleartext HTTP with Authorization and Cookie headers
    http_req = (
        b"GET /api/v1/account HTTP/1.1\r\n"
        b"Host: api.example.invalid\r\n"
        b"Authorization: Bearer secret-token-123\r\n"
        b"Cookie: sessionid=xyz987\r\n"
        b"X-API-Key: synthetic-key-9999\r\n"
        b"User-Agent: SyntheticApp/2.0\r\n\r\n"
    )
    http_body = b'{"account":"alice","ok":true}\n'
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Set-Cookie: sessionid=xyz987; Path=/; HttpOnly\r\n"
        + f"Content-Length: {len(http_body)}\r\n\r\n".encode("ascii")
        + http_body
    )
    http_pkts, ts, ip_id = build_tcp_exchange(
        ts,
        "192.168.10.70",
        "198.51.100.90",
        52100,
        80,
        [http_req],
        [http_resp],
        ip_id_start=ip_id,
    )
    pkts.extend(http_pkts)
    ts += 0.1

    # TLS 1.3 handshake (ClientHello with SNI + ServerHello)
    tls13_ch = build_tls_client_hello("secure.example.invalid", seed=101, include_tls13=True)
    tls13_sh = build_tls_server_hello(seed=102, use_tls13=True)
    tls13_pkts, ts, ip_id = build_tcp_exchange(
        ts,
        "192.168.10.70",
        "198.51.100.91",
        52101,
        443,
        [tls13_ch],
        [tls13_sh],
        ip_id_start=ip_id,
    )
    pkts.extend(tls13_pkts)
    ts += 0.1

    # TLS 1.2 handshake (ClientHello with SNI + ServerHello)
    tls12_ch = build_tls_client_hello("legacy.example.invalid", seed=201, include_tls13=False)
    tls12_sh = build_tls_server_hello(seed=202, use_tls13=False)
    tls12_pkts, ts, ip_id = build_tcp_exchange(
        ts,
        "192.168.10.71",
        "198.51.100.92",
        52102,
        443,
        [tls12_ch],
        [tls12_sh],
        ip_id_start=ip_id,
    )
    pkts.extend(tls12_pkts)

    return pkts


def write_malformed_pcap(path: Path) -> int:
    """10. Write intentionally truncated/corrupted PCAP bytes for error handling tests."""
    global_hdr = struct.pack(
        "<IHHIIII",
        PCAP_MAGIC_MICROSECONDS,
        PCAP_VERSION_MAJOR,
        PCAP_VERSION_MINOR,
        0,
        0,
        SNAPLEN,
        LINKTYPE_ETHERNET,
    )
    # Valid-looking packet header claiming 1500 bytes, followed by only 17 garbage bytes
    corrupt_pkt_hdr = struct.pack("<IIII", BASE_TS, 0, 1500, 1500)
    corrupt_payload = b"\xff\x00\xde\xad\xbe\xefTRUNCATED_PCAP_DATA"[:17]
    path.write_bytes(global_hdr + corrupt_pkt_hdr + corrupt_payload)
    return 0


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


def generate_all(output_dir: Path) -> dict[str, int]:
    """Generate all 10 synthetic fixtures into ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    pcap_specs = [
        ("normal_traffic.pcap", build_normal_traffic),
        ("dns_anomalies.pcap", build_dns_anomalies),
        ("tcp_anomalies_and_scan.pcap", build_tcp_anomalies_and_scan),
        ("c2_beaconing.pcap", build_c2_beaconing),
        ("data_exfiltration.pcap", build_data_exfiltration),
        ("lateral_movement.pcap", build_lateral_movement),
        ("dos_pattern.pcap", build_dos_pattern),
        ("http_tls_sensitive.pcap", build_http_tls_sensitive),
    ]

    for filename, builder in pcap_specs:
        pkts = builder()
        counts[filename] = write_pcap(output_dir / filename, pkts)

    ng_pkts = build_normal_traffic_pcapng()
    counts["normal_traffic.pcapng"] = write_pcapng(output_dir / "normal_traffic.pcapng", ng_pkts)

    counts["malformed.pcap"] = write_malformed_pcap(output_dir / "malformed.pcap")
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic PCAP/PCAPNG test fixtures.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "tests" / "fixtures",
        help="Destination directory for generated fixture files.",
    )
    args = parser.parse_args()
    counts = generate_all(args.output_dir)
    for name, count in counts.items():
        size = (args.output_dir / name).stat().st_size
        print(f"Generated {name}: {count} packets ({size} bytes)")


if __name__ == "__main__":
    main()
