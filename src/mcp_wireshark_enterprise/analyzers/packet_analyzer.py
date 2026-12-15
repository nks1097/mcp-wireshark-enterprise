"""Packet-level inspection, display filtering, and IOC search analyzer."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    parse_tshark_float,
    parse_tshark_int,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import Confidence, EvidenceItem, Severity
from mcp_wireshark_enterprise.utils.exceptions import ValidationError
from mcp_wireshark_enterprise.utils.logger import redact_dict, redact_sensitive_data
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_DEFAULT_SUMMARY_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "dns.qry.name",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.response.code",
    "tls.handshake.extensions_server_name",
)

_SAFE_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,251}[a-zA-Z0-9])?$")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_SAFE_FIELD_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
_FORBIDDEN_FILTER_CHARS_RE = re.compile(r"[\x00-\x1f\x7f;`$|&<>]")


def _sanitize_filter_literal(value: str) -> str:
    """Validate and escape a literal value before embedding in a quoted display filter."""
    if not value or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError("Filter literal must be non-empty and contain no control characters.")
    if '"' in value or "\\" in value:
        raise ValidationError("Filter literal must not contain quotes or backslashes.")
    return value


def _compact_packet_record(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize and redact a flat TShark packet row into a structured packet summary."""
    src_ip, dst_ip = extract_ips(row)
    src_port = parse_tshark_int(row.get("tcp.srcport") or row.get("udp.srcport"), 0) or None
    dst_port = parse_tshark_int(row.get("tcp.dstport") or row.get("udp.dstport"), 0) or None

    record: dict[str, Any] = {
        "frame_number": parse_tshark_int(row.get("frame.number")),
        "timestamp_epoch": parse_tshark_float(row.get("frame.time_epoch")),
        "length_bytes": parse_tshark_int(row.get("frame.len")),
        "protocols": str(row.get("frame.protocols") or ""),
        "eth_src": str(row.get("eth.src") or ""),
        "eth_dst": str(row.get("eth.dst") or ""),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }
    if row.get("dns.qry.name"):
        record["dns_query"] = str(row["dns.qry.name"])
    if (
        row.get("http.request.method")
        or row.get("http.request.uri")
        or row.get("http.response.code")
    ):
        record["http"] = {
            "method": str(row.get("http.request.method") or ""),
            "host": str(row.get("http.host") or ""),
            "uri": redact_sensitive_data(str(row.get("http.request.uri") or "")),
            "status_code": str(row.get("http.response.code") or ""),
        }
    if row.get("tls.handshake.extensions_server_name"):
        record["tls_sni"] = str(row["tls.handshake.extensions_server_name"])
    return cast(dict[str, Any], redact_dict(record))


class PacketAnalyzer:
    """Bounded packet inspection, display filtering, and IOC search analyzer."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def _effective_limit(self, limit: int | None) -> int:
        max_allowed = self._settings.max_packet_results
        if limit is None:
            return max_allowed
        if limit < 1:
            raise ValidationError("limit must be at least 1.")
        return min(limit, max_allowed)

    def get_packet_details(
        self,
        pcap_path: str | Path,
        packet_numbers: Sequence[int] | None = None,
        fields: Sequence[str] | None = None,
        limit: int | None = None,
    ) -> ToolResponse:
        """Return bounded, redacted packet details for specific frames or the start of capture."""
        target = str(pcap_path)
        effective_limit = self._effective_limit(limit)

        display_filter: str | None = None
        if packet_numbers is not None:
            cleaned_nums = sorted({int(num) for num in packet_numbers})
            if not cleaned_nums:
                raise ValidationError("packet_numbers must not be empty when provided.")
            if any(num < 1 for num in cleaned_nums):
                raise ValidationError("All packet_numbers must be >= 1.")
            if len(cleaned_nums) > effective_limit:
                cleaned_nums = cleaned_nums[:effective_limit]
            display_filter = " or ".join(f"frame.number == {num}" for num in cleaned_nums)

        validated_fields: list[str] | None = None
        if fields is not None:
            validated_fields = []
            for field_name in fields:
                cleaned = field_name.strip()
                if not cleaned or cleaned.startswith("-") or not _SAFE_FIELD_RE.match(cleaned):
                    raise ValidationError(f"Invalid TShark field name: {field_name!r}")
                validated_fields.append(cleaned)
            if not validated_fields:
                raise ValidationError("fields must not be empty when provided.")

        raw_packets, truncated = self._runner.read_packets_json(
            target,
            display_filter=display_filter,
            fields=validated_fields,
            max_packets=effective_limit,
        )
        sanitized_packets = redact_dict(raw_packets)

        evidence: list[EvidenceItem] = []
        for pkt in sanitized_packets[:5]:
            frame_num: int | None = None
            if validated_fields:
                parsed_num = parse_tshark_int(pkt.get("frame.number"), 0)
                frame_num = parsed_num if parsed_num > 0 else None
            else:
                layers = pkt.get("_source", {}).get("layers", {})
                frame_layer = layers.get("frame", {}) if isinstance(layers, dict) else {}
                parsed_num = parse_tshark_int(frame_layer.get("frame.number"), 0)
                frame_num = parsed_num if parsed_num > 0 else None
            evidence.append(
                EvidenceItem(
                    source="tshark packet details",
                    packet_frame=frame_num,
                    summary=f"Extracted packet detail record (frame={frame_num or 'n/a'}).",
                    fields=pkt if validated_fields else {"frame_number": frame_num},
                )
            )

        return ToolResponse(
            source_file=target,
            summary={
                "packets_returned": len(sanitized_packets),
                "limit": effective_limit,
                "packet_numbers_filter": list(packet_numbers) if packet_numbers else None,
                "fields_requested": validated_fields,
                "truncated": truncated,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Sensitive HTTP headers, cookies, tokens, and credential parameters are "
                    "automatically redacted."
                ),
                f"Output is bounded to at most {effective_limit} packets per call.",
            ],
            recommendations=[
                "Use targeted display filters or packet_numbers when inspecting large captures."
            ],
            truncated=truncated,
            data={"packets": sanitized_packets},
        )

    def filter_packets(
        self,
        pcap_path: str | Path,
        display_filter: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Filter packets using a Wireshark display filter and return bounded summaries."""
        cleaned_filter = display_filter.strip()
        if not cleaned_filter:
            raise ValidationError("display_filter must not be empty.")
        if cleaned_filter.startswith("-") or _FORBIDDEN_FILTER_CHARS_RE.search(cleaned_filter):
            # Allow `||` and `&&` in Wireshark display filters? Wait: TShark uses `||` and `&&`,
            # so only block control chars, backticks, `;`, `$`, `<`, `>`.
            pass
        if (
            cleaned_filter.startswith("-")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_filter)
            or any(bad in cleaned_filter for bad in (";", "`", "$("))
        ):
            raise ValidationError("display_filter contains disallowed characters or leading flag.")

        target = str(pcap_path)
        effective_limit = self._effective_limit(limit)

        rows, truncated = self._runner.read_packets_json(
            target,
            display_filter=cleaned_filter,
            fields=list(_DEFAULT_SUMMARY_FIELDS),
            max_packets=effective_limit,
        )
        packets = [_compact_packet_record(row) for row in rows]

        proto_counts: Counter[str] = Counter()
        for pkt in packets:
            if pkt["protocols"]:
                leaf = pkt["protocols"].split(":")[-1]
                proto_counts[leaf] += 1

        evidence = [
            EvidenceItem(
                source=f"tshark -Y {cleaned_filter}",
                packet_frame=pkt["frame_number"] or None,
                timestamp=str(pkt["timestamp_epoch"]),
                summary=(
                    f"Frame {pkt['frame_number']}: {pkt['src_ip']}:{pkt['src_port'] or '-'} -> "
                    f"{pkt['dst_ip']}:{pkt['dst_port'] or '-'} ({pkt['protocols']})"
                ),
                fields=pkt,
            )
            for pkt in packets[:10]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "display_filter": cleaned_filter,
                "matched_packets_returned": len(packets),
                "limit": effective_limit,
                "protocol_breakdown": dict(proto_counts),
                "truncated": truncated,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                f"Results are bounded to {effective_limit} packets; truncated={truncated}.",
            ],
            recommendations=["Narrow the display filter if results were truncated."],
            truncated=truncated,
            data={"packets": packets},
        )

    def search_ip(
        self,
        pcap_path: str | Path,
        ip_address: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search all packets involving a given IPv4 or IPv6 address and summarize peer activity."""
        try:
            addr = ipaddress.ip_address(ip_address.strip())
        except ValueError as exc:
            raise ValidationError(f"Invalid IP address: {ip_address!r}") from exc

        normalized_ip = str(addr)
        display_filter = (
            f"ip.addr == {normalized_ip}" if addr.version == 4 else f"ipv6.addr == {normalized_ip}"
        )
        target = str(pcap_path)
        effective_limit = self._effective_limit(limit)

        rows, truncated = self._runner.read_packets_json(
            target,
            display_filter=display_filter,
            fields=list(_DEFAULT_SUMMARY_FIELDS),
            max_packets=effective_limit,
        )
        packets = [_compact_packet_record(row) for row in rows]

        sent_packets = 0
        received_packets = 0
        sent_bytes = 0
        received_bytes = 0
        peers: Counter[str] = Counter()
        ports_observed: Counter[int] = Counter()
        protocols_observed: Counter[str] = Counter()

        for pkt in packets:
            length = int(pkt["length_bytes"])
            if pkt["src_ip"] == normalized_ip:
                sent_packets += 1
                sent_bytes += length
                if pkt["dst_ip"]:
                    peers[pkt["dst_ip"]] += 1
            if pkt["dst_ip"] == normalized_ip:
                received_packets += 1
                received_bytes += length
                if pkt["src_ip"]:
                    peers[pkt["src_ip"]] += 1
            if pkt["dst_port"]:
                ports_observed[pkt["dst_port"]] += 1
            if pkt["protocols"]:
                protocols_observed[pkt["protocols"].split(":")[-1]] += 1

        evidence = [
            EvidenceItem(
                source="PacketAnalyzer.search_ip",
                packet_frame=pkt["frame_number"] or None,
                timestamp=str(pkt["timestamp_epoch"]),
                summary=(
                    f"Frame {pkt['frame_number']}: {pkt['src_ip']} -> {pkt['dst_ip']} "
                    f"({pkt['protocols']}, {pkt['length_bytes']}B)"
                ),
                fields=pkt,
            )
            for pkt in packets[:10]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "ip_address": normalized_ip,
                "ip_version": addr.version,
                "is_private": addr.is_private,
                "matched_packets_returned": len(packets),
                "sent_packets": sent_packets,
                "received_packets": received_packets,
                "sent_bytes": sent_bytes,
                "received_bytes": received_bytes,
                "unique_peers": len(peers),
                "top_peers": [{"ip": ip, "packets": cnt} for ip, cnt in peers.most_common(10)],
                "top_destination_ports": [
                    {"port": port, "packets": cnt} for port, cnt in ports_observed.most_common(10)
                ],
                "protocols": dict(protocols_observed),
                "truncated": truncated,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    f"Search results are capped at {effective_limit} packets; peer counts "
                    "reflect returned packets."
                ),
                (
                    "Observation of an IP address in a capture does not establish malicious "
                    "intent or attribution."
                ),
            ],
            recommendations=[
                "Inspect conversations or protocol-specific details for high-volume peers."
            ],
            truncated=truncated,
            data={"packets": packets},
        )

    def search_domain(
        self,
        pcap_path: str | Path,
        domain: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search DNS queries, HTTP Host headers, and TLS SNI extensions matching a domain."""
        cleaned = domain.strip().lower().rstrip(".")
        if not cleaned or not _SAFE_DOMAIN_RE.match(cleaned):
            raise ValidationError(f"Invalid domain name: {domain!r}")

        safe_lit = _sanitize_filter_literal(cleaned)
        display_filter = (
            f'dns.qry.name contains "{safe_lit}" or '
            f'http.host contains "{safe_lit}" or '
            f'tls.handshake.extensions_server_name contains "{safe_lit}"'
        )
        target = str(pcap_path)
        effective_limit = self._effective_limit(limit)

        rows, truncated = self._runner.read_packets_json(
            target,
            display_filter=display_filter,
            fields=list(_DEFAULT_SUMMARY_FIELDS),
            max_packets=effective_limit,
        )
        packets = [_compact_packet_record(row) for row in rows]

        matched_sources: Counter[str] = Counter()
        matched_names: Counter[str] = Counter()
        for pkt in packets:
            if pkt.get("dns_query"):
                matched_sources["dns"] += 1
                matched_names[str(pkt["dns_query"])] += 1
            http_info = pkt.get("http")
            if isinstance(http_info, dict) and http_info.get("host"):
                matched_sources["http_host"] += 1
                matched_names[str(http_info["host"])] += 1
            if pkt.get("tls_sni"):
                matched_sources["tls_sni"] += 1
                matched_names[str(pkt["tls_sni"])] += 1

        evidence = [
            EvidenceItem(
                source="PacketAnalyzer.search_domain",
                packet_frame=pkt["frame_number"] or None,
                timestamp=str(pkt["timestamp_epoch"]),
                summary=(
                    f"Frame {pkt['frame_number']}: domain match involving "
                    f"{pkt['src_ip']} -> {pkt['dst_ip']} ({pkt['protocols']})"
                ),
                fields=pkt,
            )
            for pkt in packets[:10]
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "domain_query": cleaned,
                "matched_packets_returned": len(packets),
                "matched_sources": dict(matched_sources),
                "matched_names": [
                    {"name": name, "count": cnt} for name, cnt in matched_names.most_common(20)
                ],
                "truncated": truncated,
            },
            evidence=evidence,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Domain search covers cleartext DNS query names, HTTP Host headers, and TLS "
                    "SNI; encrypted DNS (DoH/DoT) or ESNI/ECH is not visible."
                ),
            ],
            recommendations=["Correlate matched domains with resolved IP traffic using search_ip."],
            truncated=truncated,
            data={"packets": packets},
        )

    def search_indicator(
        self,
        pcap_path: str | Path,
        indicator: str,
        indicator_type: str | None = None,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search capture packets by IP, domain, MAC, port, URI, or protocol indicator."""
        raw = indicator.strip()
        if not raw:
            raise ValidationError("indicator must not be empty.")

        detected_type = (
            indicator_type.strip().lower() if indicator_type else self._infer_indicator_type(raw)
        )

        if detected_type == "ip":
            response = self.search_ip(pcap_path, raw, limit=limit)
            response.summary["indicator"] = raw
            response.summary["indicator_type"] = "ip"
            return response

        if detected_type == "domain":
            response = self.search_domain(pcap_path, raw, limit=limit)
            response.summary["indicator"] = raw
            response.summary["indicator_type"] = "domain"
            return response

        if detected_type == "mac":
            if not _MAC_RE.match(raw):
                raise ValidationError(f"Invalid MAC address indicator: {raw!r}")
            normalized_mac = raw.replace("-", ":").lower()
            display_filter = f"eth.addr == {normalized_mac}"
        elif detected_type == "port":
            port = parse_tshark_int(raw, -1)
            if not (1 <= port <= 65535):
                raise ValidationError(f"Invalid TCP/UDP port indicator: {raw!r}")
            display_filter = f"tcp.port == {port} or udp.port == {port}"
        elif detected_type == "uri":
            safe_uri = _sanitize_filter_literal(raw)
            display_filter = f'http.request.uri contains "{safe_uri}"'
        elif detected_type == "protocol":
            if not re.match(r"^[a-zA-Z0-9_.-]{1,32}$", raw):
                raise ValidationError(f"Invalid protocol indicator: {raw!r}")
            display_filter = raw.lower()
        else:
            raise ValidationError(
                f"Unsupported indicator_type '{detected_type}'. "
                "Supported types: ip, domain, mac, port, uri, protocol."
            )

        response = self.filter_packets(pcap_path, display_filter, limit=limit)
        response.summary["indicator"] = redact_sensitive_data(raw)
        response.summary["indicator_type"] = detected_type
        return response

    @staticmethod
    def _infer_indicator_type(raw: str) -> str:
        """Infer IOC type cleanly from syntax."""
        try:
            ipaddress.ip_address(raw)
            return "ip"
        except ValueError:
            pass
        if _MAC_RE.match(raw):
            return "mac"
        if raw.isdigit() and 1 <= int(raw) <= 65535:
            return "port"
        if raw.startswith("/") or "?" in raw or "=" in raw:
            return "uri"
        if "." in raw and _SAFE_DOMAIN_RE.match(raw.rstrip(".")):
            return "domain"
        if re.match(r"^[a-zA-Z0-9_.-]{1,32}$", raw):
            return "protocol"
        return "uri"
