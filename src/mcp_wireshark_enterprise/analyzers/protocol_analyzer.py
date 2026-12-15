"""Protocol hierarchy, conversation, endpoint, and shared TShark parsing utilities."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import Confidence, EvidenceItem, Severity
from mcp_wireshark_enterprise.utils.exceptions import ValidationError
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_PHS_LINE_RE = re.compile(r"^(\s*)([^\s]+)\s+frames:(\d+)\s+bytes:(\d+)\s*$")
_CONV_ROW_RE = re.compile(
    r"^(.+?)\s+<->\s+(.+?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"([0-9.,]+)\s+([0-9.,]+)\s*$"
)
_ENDPOINT_WITH_PORT_RE = re.compile(
    r"^(\S+)\s+(\d+)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s*$"
)
_ENDPOINT_NO_PORT_RE = re.compile(
    r"^(\S+)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s+"
    r"(\d+)\s+([0-9.,]+(?:\s*[kKmMgG]?i?[Bb](?:ytes)?)?)\s*$"
)
_SIZE_UNIT_RE = re.compile(r"^\s*([0-9.,]+)\s*([a-zA-Z]*)\s*$")

_SIZE_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "byte": 1,
    "bytes": 1,
    "kb": 1000,
    "kib": 1024,
    "mb": 1_000_000,
    "mib": 1_048_576,
    "gb": 1_000_000_000,
    "gib": 1_073_741_824,
}

_VALID_CONV_PROTOCOLS = frozenset({"all", "ip", "ipv6", "tcp", "udp", "eth"})
_VALID_ENDPOINT_TYPES = frozenset({"all", "ip", "ipv6", "tcp", "udp", "eth"})


def parse_tshark_float(raw: Any, default: float = 0.0) -> float:
    """Parse numeric string from TShark handling locale-specific comma decimals."""
    if raw is None:
        return default
    text = str(raw).strip()
    if not text:
        return default
    if "," in text and "." not in text:
        text = text.replace(",", ".")
    elif "," in text and "." in text:
        text = text.replace(",", "")
    try:
        return float(text)
    except ValueError:
        return default


def parse_tshark_int(raw: Any, default: int = 0) -> int:
    """Parse integer value from TShark field text safely."""
    if raw is None:
        return default
    text = str(raw).strip()
    if not text:
        return default
    if "," in text:
        # Handle TShark multi-occurrence strings by taking the first value
        text = text.split(",", 1)[0].strip()
    try:
        return int(text, 0) if text.lower().startswith("0x") else int(float(text))
    except ValueError:
        return default


def parse_tshark_size_bytes(raw: Any) -> int:
    """Parse TShark statistics byte strings like `1050 bytes` or `1,2 kB` into integer bytes."""
    if raw is None:
        return 0
    text = str(raw).strip()
    if not text:
        return 0
    match = _SIZE_UNIT_RE.match(text)
    if not match:
        return 0
    num = parse_tshark_float(match.group(1), 0.0)
    unit = match.group(2).lower()
    multiplier = _SIZE_MULTIPLIERS.get(unit, 1)
    return round(num * multiplier)


def is_truthy_flag(raw: Any) -> bool:
    """Return True if a TShark boolean/flag field represents a set state."""
    if raw is None:
        return False
    text = str(raw).strip().lower()
    if not text:
        return False
    first = text.split(",", 1)[0].strip()
    return first in {"1", "true", "yes"}


def split_multi_value(raw: Any) -> list[str]:
    """Split TShark `-E occurrence=a` comma-joined values into clean non-empty strings."""
    if raw is None:
        return []
    text = str(raw).strip()
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def extract_ips(row: dict[str, Any]) -> tuple[str, str]:
    """Extract (src_ip, dst_ip) from IPv4 or IPv6 TShark row fields."""
    src = str(row.get("ip.src") or row.get("ipv6.src") or "").strip()
    dst = str(row.get("ip.dst") or row.get("ipv6.dst") or "").strip()
    if "," in src:
        src = src.split(",", 1)[0].strip()
    if "," in dst:
        dst = dst.split(",", 1)[0].strip()
    return src, dst


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


_TEST_NET_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def _is_documentation_test_net(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP belongs to RFC 5737 / RFC 3849 documentation test ranges."""
    return any(addr in net for net in _TEST_NET_NETWORKS if addr.version == net.version)


def classify_ip(ip_str: str) -> dict[str, Any]:
    """Classify an IPv4/IPv6 address using Python's standard ipaddress module."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return {
            "valid": False,
            "version": None,
            "is_private": False,
            "is_loopback": False,
            "is_link_local": False,
            "is_multicast": False,
            "is_global": False,
            "scope": "unknown",
        }
    is_doc_net = _is_documentation_test_net(addr)
    if addr.is_loopback:
        scope = "loopback"
    elif addr.is_link_local:
        scope = "link_local"
    elif addr.is_multicast:
        scope = "multicast"
    elif is_doc_net:
        scope = "documentation_test_net"
    elif addr.is_private:
        scope = "private"
    elif addr.is_global:
        scope = "public"
    else:
        scope = "reserved"
    return {
        "valid": True,
        "version": addr.version,
        "is_private": addr.is_private,
        "is_loopback": addr.is_loopback,
        "is_link_local": addr.is_link_local,
        "is_multicast": addr.is_multicast,
        "is_global": addr.is_global,
        "scope": scope,
    }


def is_internal_ip(ip_str: str) -> bool:
    """Return True for RFC1918/ULA private, loopback, or link-local addresses (not TEST-NETs)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if _is_documentation_test_net(addr):
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def split_endpoint_host_port(endpoint: str) -> tuple[str, int | None]:
    """Split a TShark endpoint token (`1.2.3.4:80` or `[::1]:443`) into (host, port)."""
    cleaned = endpoint.strip()
    if cleaned.startswith("[") and "]:" in cleaned:
        host_part, port_part = cleaned[1:].split("]:", 1)
        return host_part, parse_tshark_int(port_part) if port_part.isdigit() else None
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.split(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return cleaned, None


def parse_protocol_hierarchy(stdout: str) -> list[dict[str, Any]]:
    """Parse TShark `-z io,phs` output into a structured protocol hierarchy list."""
    entries: list[dict[str, Any]] = []
    stack: list[tuple[int, str]] = []
    total_frames = 0
    total_bytes = 0

    for line in stdout.splitlines():
        match = _PHS_LINE_RE.match(line)
        if not match:
            continue
        indent = len(match.group(1))
        protocol = match.group(2).strip()
        frames = int(match.group(3))
        byte_count = int(match.group(4))

        if protocol == "frame" and indent == 0:
            total_frames = frames
            total_bytes = byte_count

        while stack and stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1] if stack else None
        depth = len(stack)
        stack.append((indent, protocol))

        entries.append(
            {
                "protocol": protocol,
                "parent": parent,
                "depth": depth,
                "frames": frames,
                "bytes": byte_count,
                "frame_pct": round((frames / total_frames) * 100.0, 2) if total_frames else 0.0,
                "byte_pct": round((byte_count / total_bytes) * 100.0, 2) if total_bytes else 0.0,
            }
        )
    return entries


def parse_conversations_table(stdout: str, protocol: str) -> list[dict[str, Any]]:
    """Parse TShark `-z conv,<protocol>` tabular output into conversation records."""
    conversations: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or "<->" not in line:
            continue
        match = _CONV_ROW_RE.match(line)
        if not match:
            continue
        ep_a = match.group(1).strip()
        ep_b = match.group(2).strip()
        host_a, port_a = split_endpoint_host_port(ep_a)
        host_b, port_b = split_endpoint_host_port(ep_b)

        frames_b_to_a = int(match.group(3))
        bytes_b_to_a = parse_tshark_size_bytes(match.group(4))
        frames_a_to_b = int(match.group(5))
        bytes_a_to_b = parse_tshark_size_bytes(match.group(6))
        total_frames = int(match.group(7))
        total_bytes = parse_tshark_size_bytes(match.group(8))
        rel_start = parse_tshark_float(match.group(9))
        duration = parse_tshark_float(match.group(10))

        conversations.append(
            {
                "protocol": protocol,
                "endpoint_a": ep_a,
                "endpoint_b": ep_b,
                "address_a": host_a,
                "port_a": port_a,
                "address_b": host_b,
                "port_b": port_b,
                "frames_a_to_b": frames_a_to_b,
                "bytes_a_to_b": bytes_a_to_b,
                "frames_b_to_a": frames_b_to_a,
                "bytes_b_to_a": bytes_b_to_a,
                "total_frames": total_frames,
                "total_bytes": total_bytes,
                "relative_start_seconds": round(rel_start, 6),
                "duration_seconds": round(duration, 6),
            }
        )
    return conversations


def parse_endpoints_table(stdout: str, endpoint_type: str) -> list[dict[str, Any]]:
    """Parse TShark `-z endpoints,<type>` tabular output into endpoint records."""
    endpoints: list[dict[str, Any]] = []
    has_port = endpoint_type in {"tcp", "udp"}

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("=", "Filter:", "|")) or line.endswith("Endpoints"):
            continue

        if has_port:
            match = _ENDPOINT_WITH_PORT_RE.match(line)
            if not match:
                continue
            address = match.group(1)
            port: int | None = int(match.group(2))
            packets = int(match.group(3))
            total_bytes = parse_tshark_size_bytes(match.group(4))
            tx_packets = int(match.group(5))
            tx_bytes = parse_tshark_size_bytes(match.group(6))
            rx_packets = int(match.group(7))
            rx_bytes = parse_tshark_size_bytes(match.group(8))
        else:
            match = _ENDPOINT_NO_PORT_RE.match(line)
            if not match:
                continue
            address = match.group(1)
            port = None
            packets = int(match.group(2))
            total_bytes = parse_tshark_size_bytes(match.group(3))
            tx_packets = int(match.group(4))
            tx_bytes = parse_tshark_size_bytes(match.group(5))
            rx_packets = int(match.group(6))
            rx_bytes = parse_tshark_size_bytes(match.group(7))

        entry: dict[str, Any] = {
            "endpoint_type": endpoint_type,
            "address": address,
            "packets": packets,
            "bytes": total_bytes,
            "tx_packets": tx_packets,
            "tx_bytes": tx_bytes,
            "rx_packets": rx_packets,
            "rx_bytes": rx_bytes,
        }
        if port is not None:
            entry["port"] = port
        if endpoint_type in {"ip", "ipv6", "tcp", "udp"}:
            entry["ip_scope"] = classify_ip(address)["scope"]
        endpoints.append(entry)
    return endpoints


class ProtocolAnalyzer:
    """Analyze protocol hierarchy, conversations, and endpoints from capture files."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def get_protocol_hierarchy(self, pcap_path: str | Path) -> ToolResponse:
        """Extract and summarize the protocol hierarchy (`io,phs`) for a capture."""
        target = str(pcap_path)
        raw_phs = self._runner.run_statistics(target, "io,phs")
        hierarchy = parse_protocol_hierarchy(raw_phs)

        total_frames = hierarchy[0]["frames"] if hierarchy else 0
        total_bytes = hierarchy[0]["bytes"] if hierarchy else 0
        parents = {entry["parent"] for entry in hierarchy if entry["parent"]}
        leaf_protocols = [
            entry
            for entry in hierarchy
            if entry["protocol"] not in parents and entry["protocol"] != "frame"
        ]
        protocol_names = {entry["protocol"] for entry in hierarchy}

        cleartext_seen = sorted(
            proto
            for proto in ("http", "dns", "ftp", "telnet", "smtp", "pop", "imap")
            if proto in protocol_names
        )
        encrypted_seen = sorted(
            proto for proto in ("tls", "ssl", "ssh", "quic") if proto in protocol_names
        )

        evidence = [
            EvidenceItem(
                source="tshark -z io,phs",
                summary=(
                    f"Protocol '{entry['protocol']}' observed in {entry['frames']} frames "
                    f"({entry['bytes']} bytes, {entry['byte_pct']}% of capture bytes)."
                ),
                fields=entry,
            )
            for entry in leaf_protocols[:15]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_frames": total_frames,
                "total_bytes": total_bytes,
                "protocol_count": len(hierarchy),
                "leaf_protocols": [entry["protocol"] for entry in leaf_protocols],
                "cleartext_protocols_observed": cleartext_seen,
                "encrypted_protocols_observed": encrypted_seen,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Protocol identification relies on TShark dissector heuristics and "
                    "port/payload signatures."
                ),
                (
                    "Encapsulated or non-standard port protocols may be reported as 'data' "
                    "without a dissector match."
                ),
            ],
            recommendations=[
                (
                    "Inspect leaf protocols and unexpected 'data' streams using packet or "
                    "TCP/UDP analyzers."
                )
            ],
            data={
                "hierarchy": hierarchy,
                "leaf_protocols": leaf_protocols,
            },
        )

    def get_conversations(
        self,
        pcap_path: str | Path,
        protocol: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Extract network/transport conversations sorted by byte volume."""
        proto = protocol.strip().lower()
        if proto not in _VALID_CONV_PROTOCOLS:
            raise ValidationError(
                f"Unsupported conversation protocol '{protocol}'. "
                f"Expected one of: {sorted(_VALID_CONV_PROTOCOLS)}."
            )

        effective_limit = (
            min(limit, self._settings.max_packet_results)
            if limit is not None
            else self._settings.max_packet_results
        )
        if effective_limit < 1:
            effective_limit = 1

        target = str(pcap_path)
        targets = ["ip", "ipv6", "tcp", "udp"] if proto == "all" else [proto]
        all_conversations: list[dict[str, Any]] = []
        counts_by_proto: dict[str, int] = {}

        for stat_proto in targets:
            stdout = self._runner.run_statistics(target, f"conv,{stat_proto}")
            parsed = parse_conversations_table(stdout, stat_proto)
            counts_by_proto[stat_proto] = len(parsed)
            all_conversations.extend(parsed)

        all_conversations.sort(
            key=lambda item: (item["total_bytes"], item["total_frames"]), reverse=True
        )
        total_count = len(all_conversations)
        truncated = total_count > effective_limit
        bounded = all_conversations[:effective_limit]

        evidence = [
            EvidenceItem(
                source=f"tshark -z conv,{conv['protocol']}",
                summary=(
                    f"{conv['protocol'].upper()} conversation {conv['endpoint_a']} <-> "
                    f"{conv['endpoint_b']}: {conv['total_frames']} frames, "
                    f"{conv['total_bytes']} bytes."
                ),
                fields=conv,
            )
            for conv in bounded[:10]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "protocol_filter": proto,
                "total_conversations": total_count,
                "returned_conversations": len(bounded),
                "counts_by_protocol": counts_by_proto,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Conversation statistics aggregate packets across the capture window without "
                    "decrypting payloads."
                ),
            ],
            recommendations=[
                (
                    "Review high-volume or asymmetric conversations for potential bulk transfers "
                    "or scanning."
                )
            ],
            truncated=truncated,
            data={"conversations": bounded, "total_count": total_count},
        )

    def get_endpoints(
        self,
        pcap_path: str | Path,
        endpoint_type: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Extract network/transport endpoints sorted by total bytes observed."""
        ep_type = endpoint_type.strip().lower()
        if ep_type not in _VALID_ENDPOINT_TYPES:
            raise ValidationError(
                f"Unsupported endpoint_type '{endpoint_type}'. "
                f"Expected one of: {sorted(_VALID_ENDPOINT_TYPES)}."
            )

        effective_limit = (
            min(limit, self._settings.max_packet_results)
            if limit is not None
            else self._settings.max_packet_results
        )
        if effective_limit < 1:
            effective_limit = 1

        target = str(pcap_path)
        targets = ["ip", "ipv6", "tcp", "udp", "eth"] if ep_type == "all" else [ep_type]
        all_endpoints: list[dict[str, Any]] = []
        counts_by_type: dict[str, int] = {}

        for stat_type in targets:
            stdout = self._runner.run_statistics(target, f"endpoints,{stat_type}")
            parsed = parse_endpoints_table(stdout, stat_type)
            counts_by_type[stat_type] = len(parsed)
            all_endpoints.extend(parsed)

        all_endpoints.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)
        total_count = len(all_endpoints)
        truncated = total_count > effective_limit
        bounded = all_endpoints[:effective_limit]

        evidence = [
            EvidenceItem(
                source=f"tshark -z endpoints,{ep['endpoint_type']}",
                summary=(
                    f"{ep['endpoint_type'].upper()} endpoint {ep['address']}"
                    f"{':' + str(ep['port']) if 'port' in ep else ''}: "
                    f"{ep['packets']} packets, {ep['bytes']} bytes "
                    f"(Tx={ep['tx_bytes']}B, Rx={ep['rx_bytes']}B)."
                ),
                fields=ep,
            )
            for ep in bounded[:10]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "endpoint_type_filter": ep_type,
                "total_endpoints": total_count,
                "returned_endpoints": len(bounded),
                "counts_by_type": counts_by_type,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Endpoint IP scope classification uses RFC address ranges; NAT or VPN "
                    "topology is not visible in the capture."
                ),
            ],
            recommendations=["Examine top talkers with strongly asymmetric Tx/Rx byte ratios."],
            truncated=truncated,
            data={"endpoints": bounded, "total_count": total_count},
        )
