"""TLS cleartext metadata analyzer (versions, cipher suites, SNI, ALPN, certificate metadata)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    parse_tshark_float,
    parse_tshark_int,
    split_multi_value,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_MAX_TLS_PACKETS = 100_000

_TLS_VERSION_NAMES: dict[str, str] = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}

_LEGACY_TLS_CODES = frozenset({"0x0300", "0x0301", "0x0302"})

_CIPHER_SUITE_NAMES: dict[str, str] = {
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x1304": "TLS_AES_128_CCM_SHA256",
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xc02b": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "0xc02c": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "0xcca8": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xcca9": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "0x002f": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA",
    "0x000a": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x0004": "TLS_RSA_WITH_RC4_128_MD5",
    "0x0005": "TLS_RSA_WITH_RC4_128_SHA",
}

_WEAK_CIPHER_CODES = frozenset({"0x0000", "0x0001", "0x0002", "0x0004", "0x0005", "0x000a"})

_TLS_HANDSHAKE_TYPES: dict[int, str] = {
    1: "ClientHello",
    2: "ServerHello",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
}

_TLS_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tls.record.version",
    "tls.handshake.type",
    "tls.handshake.version",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.ciphersuite",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_alpn_str",
    "x509sat.uTF8String",
    "x509sat.printableString",
    "x509ce.dNSName",
]


def _normalize_hex_code(raw: str) -> str:
    text = raw.strip().lower()
    if text.startswith("0x"):
        return f"0x{text[2:].zfill(4)}"
    if text.isdigit():
        return f"0x{int(text):04x}"
    return text


def _resolve_tls_version(
    handshake_ver: str,
    supported_versions: list[str],
    record_ver: str,
) -> tuple[str, str]:
    """Determine effective observable TLS version code and human label."""
    norm_supported = [_normalize_hex_code(v) for v in supported_versions if v]
    if "0x0304" in norm_supported:
        return "0x0304", _TLS_VERSION_NAMES["0x0304"]
    if handshake_ver:
        norm_hs = _normalize_hex_code(handshake_ver)
        return norm_hs, _TLS_VERSION_NAMES.get(norm_hs, norm_hs)
    if norm_supported:
        first = norm_supported[0]
        return first, _TLS_VERSION_NAMES.get(first, first)
    if record_ver:
        norm_rec = _normalize_hex_code(record_ver)
        return norm_rec, _TLS_VERSION_NAMES.get(norm_rec, norm_rec)
    return "unknown", "unknown"


class TlsAnalyzer:
    """Analyze observable TLS handshake metadata without performing decryption."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def analyze_tls(self, pcap_path: str | Path) -> ToolResponse:
        """Extract observable TLS versions, cipher suites, SNI, ALPN, and cert metadata."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="tls",
            fields=_TLS_FIELDS,
            max_packets=_MAX_TLS_PACKETS,
        )

        version_counts: Counter[str] = Counter()
        cipher_counts: Counter[str] = Counter()
        sni_counts: Counter[str] = Counter()
        alpn_counts: Counter[str] = Counter()
        cert_dns_names: Counter[str] = Counter()
        cert_subjects: Counter[str] = Counter()

        handshakes: list[dict[str, Any]] = []
        legacy_tls_events: list[dict[str, Any]] = []
        weak_cipher_events: list[dict[str, Any]] = []
        missing_sni_client_hellos: list[dict[str, Any]] = []

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, dst_ip = extract_ips(row)
            src_port = parse_tshark_int(row.get("tcp.srcport"))
            dst_port = parse_tshark_int(row.get("tcp.dstport"))

            hs_types = [
                parse_tshark_int(t, 0) for t in split_multi_value(row.get("tls.handshake.type"))
            ]
            hs_type_names = [_TLS_HANDSHAKE_TYPES.get(t, f"Type{t}") for t in hs_types if t > 0]
            hs_ver = str(row.get("tls.handshake.version") or "").strip()
            if "," in hs_ver:
                hs_ver = hs_ver.split(",", 1)[0].strip()
            supported_vers = split_multi_value(
                row.get("tls.handshake.extensions.supported_version")
            )
            record_ver = str(row.get("tls.record.version") or "").strip()
            if "," in record_ver:
                record_ver = record_ver.split(",", 1)[0].strip()

            ver_code, ver_name = _resolve_tls_version(hs_ver, supported_vers, record_ver)
            if ver_name != "unknown" and hs_type_names:
                version_counts[ver_name] += 1

            raw_ciphers = [
                _normalize_hex_code(c)
                for c in split_multi_value(row.get("tls.handshake.ciphersuite"))
            ]
            cipher_names = [f"{_CIPHER_SUITE_NAMES.get(c, 'UNKNOWN')} ({c})" for c in raw_ciphers]

            # Count selected cipher on ServerHello (type=2), or offered ciphers summary
            if 2 in hs_types:
                for c_name in cipher_names:
                    cipher_counts[c_name] += 1
            elif 1 in hs_types and raw_ciphers:
                for c_name in cipher_names:
                    cipher_counts.setdefault(c_name, 0)

            sni = str(row.get("tls.handshake.extensions_server_name") or "").strip()
            alpn_list = split_multi_value(row.get("tls.handshake.extensions_alpn_str"))
            if sni:
                sni_counts[sni] += 1
            for alpn in alpn_list:
                alpn_counts[alpn] += 1

            dns_sans = split_multi_value(row.get("x509ce.dNSName"))
            subject_strings = split_multi_value(row.get("x509sat.uTF8String")) + split_multi_value(
                row.get("x509sat.printableString")
            )
            for name in dns_sans:
                cert_dns_names[name] += 1
            for subj in subject_strings:
                cert_subjects[subj] += 1

            if hs_type_names or dns_sans or subject_strings:
                event = {
                    "frame_number": frame_num,
                    "timestamp_epoch": epoch,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "handshake_types": hs_type_names,
                    "tls_version": ver_name,
                    "tls_version_code": ver_code,
                    "ciphersuites": cipher_names[:10],
                    "sni": sni or None,
                    "alpn": alpn_list,
                    "certificate_dns_names": dns_sans[:10],
                }
                handshakes.append(event)

                if ver_code in _LEGACY_TLS_CODES:
                    legacy_tls_events.append(event)

                if 1 in hs_types and not sni:
                    missing_sni_client_hellos.append(event)

                if 2 in hs_types and any(c in _WEAK_CIPHER_CODES for c in raw_ciphers):
                    weak_cipher_events.append(event)

        findings: list[ThreatFinding] = []

        if legacy_tls_events:
            findings.append(
                ThreatFinding(
                    title="Deprecated TLS Protocol Version (< TLS 1.2) Observed",
                    category="legacy_tls_version",
                    what_observed=(
                        f"Observed {len(legacy_tls_events)} TLS handshake message(s) using "
                        "legacy protocol versions "
                        f"({', '.join(sorted({e['tls_version'] for e in legacy_tls_events}))})."
                    ),
                    why_suspicious=(
                        "SSL 3.0, TLS 1.0, and TLS 1.1 are deprecated due to cryptographic "
                        "vulnerabilities and fail modern security compliance standards."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TlsAnalyzer handshake version check",
                            packet_frame=ev["frame_number"] or None,
                            timestamp=str(ev["timestamp_epoch"]),
                            summary=(
                                f"Frame {ev['frame_number']}: {ev['src_ip']} -> "
                                f"{ev['dst_ip']}:{ev['dst_port']} "
                                f"({', '.join(ev['handshake_types'])}, "
                                f"version={ev['tls_version']}, sni={ev['sni']})"
                            ),
                            fields=ev,
                        )
                        for ev in legacy_tls_events[:10]
                    ],
                    rule_triggered="tls_handshake_version in {0x0300, 0x0301, 0x0302}",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed cleartext TLS handshake "
                            "metadata; no traffic decryption was performed."
                        ),
                        (
                            "In TLS 1.2/1.3, some ClientHello messages advertise a legacy record "
                            "version while negotiating higher versions via extensions; this "
                            "check inspects handshake version and supported_versions."
                        ),
                    ],
                    recommendations=[
                        "Upgrade client/server TLS configuration to require TLS 1.2 or TLS 1.3.",
                    ],
                    source_ips=sorted({e["src_ip"] for e in legacy_tls_events if e["src_ip"]})[:10],
                    destination_ips=sorted({e["dst_ip"] for e in legacy_tls_events if e["dst_ip"]})[
                        :10
                    ],
                    ports=sorted({e["dst_port"] for e in legacy_tls_events if e["dst_port"]})[:10],
                    protocols=["tls", "tcp"],
                )
            )

        if weak_cipher_events:
            findings.append(
                ThreatFinding(
                    title="Weak or Legacy TLS Cipher Suite Negotiated",
                    category="weak_tls_cipher",
                    what_observed=(
                        f"Observed {len(weak_cipher_events)} ServerHello message(s) negotiating "
                        "weak cipher suites (e.g., RC4, 3DES, or NULL)."
                    ),
                    why_suspicious=(
                        "Weak cipher suites expose encrypted sessions to practical cryptanalysis."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TlsAnalyzer cipher check",
                            packet_frame=ev["frame_number"] or None,
                            summary=f"Frame {ev['frame_number']}: negotiated {ev['ciphersuites']}.",
                            fields=ev,
                        )
                        for ev in weak_cipher_events[:10]
                    ],
                    rule_triggered="server_hello_ciphersuite in WEAK_CIPHERS",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed ServerHello metadata without "
                            "decrypting application data."
                        ),
                    ],
                    recommendations=[
                        "Disable RC4, 3DES, EXPORT, and NULL cipher suites on the TLS server."
                    ],
                    protocols=["tls", "tcp"],
                )
            )

        if missing_sni_client_hellos:
            findings.append(
                ThreatFinding(
                    title="TLS ClientHello Without SNI Server Name Extension",
                    category="tls_missing_sni",
                    what_observed=(
                        f"Observed {len(missing_sni_client_hellos)} TLS ClientHello packet(s) "
                        "lacking a Server Name Indication (SNI) extension."
                    ),
                    why_suspicious=(
                        "Direct-IP TLS connections and some custom malware/C2 implants omit SNI, "
                        "though internal appliances and IP-literal clients also omit SNI "
                        "legitimately."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="TlsAnalyzer SNI check",
                            packet_frame=ev["frame_number"] or None,
                            summary=(
                                f"Frame {ev['frame_number']}: {ev['src_ip']} -> "
                                f"{ev['dst_ip']}:{ev['dst_port']} "
                                "ClientHello missing SNI."
                            ),
                            fields=ev,
                        )
                        for ev in missing_sni_client_hellos[:10]
                    ],
                    rule_triggered="tls_handshake_type == ClientHello AND sni is empty",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; connecting "
                            "to an IP literal or certain embedded/legacy clients legitimately "
                            "omits SNI."
                        ),
                    ],
                    recommendations=[
                        (
                            "Review destination IPs and certificates for ClientHello sessions "
                            "without SNI."
                        )
                    ],
                    source_ips=sorted(
                        {e["src_ip"] for e in missing_sni_client_hellos if e["src_ip"]}
                    )[:10],
                    destination_ips=sorted(
                        {e["dst_ip"] for e in missing_sni_client_hellos if e["dst_ip"]}
                    )[:10],
                    ports=sorted(
                        {e["dst_port"] for e in missing_sni_client_hellos if e["dst_port"]}
                    )[:10],
                    protocols=["tls", "tcp"],
                )
            )

        limit = self._settings.max_packet_results
        list_truncated = truncated_read or len(handshakes) > limit

        evidence = [
            EvidenceItem(
                source="TlsAnalyzer summary",
                summary=(
                    f"Analyzed {len(rows)} TLS packets ({len(handshakes)} handshake/cert records); "
                    f"versions={dict(version_counts)}, SNIs={list(sni_counts.keys())[:10]}."
                ),
                fields={
                    "total_tls_packets": len(rows),
                    "handshake_records": len(handshakes),
                    "versions": dict(version_counts),
                    "sni_server_names": dict(sni_counts.most_common(20)),
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_tls_packets": len(rows),
                "handshake_record_count": len(handshakes),
                "tls_versions": dict(version_counts),
                "sni_server_names": [
                    {"server_name": name, "count": cnt} for name, cnt in sni_counts.most_common(25)
                ],
                "alpn_protocols": dict(alpn_counts),
                "negotiated_ciphers": {k: v for k, v in cipher_counts.items() if v > 0},
                "legacy_tls_count": len(legacy_tls_events),
                "missing_sni_count": len(missing_sni_client_hellos),
                "decryption_performed": False,
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "No TLS decryption was performed; analysis uses only cleartext TLS "
                    "record/handshake metadata and X.509 certificate fields (when visible in TLS "
                    "<= 1.2)."
                ),
                (
                    "TLS 1.3 encrypts server certificates, so X.509 certificate metadata is "
                    "unavailable for TLS 1.3 handshakes."
                ),
            ],
            recommendations=[
                "Eliminate deprecated TLS < 1.2 usage and inspect unexpected SNI destinations."
            ],
            truncated=list_truncated,
            data={
                "handshakes": handshakes[:limit],
                "tls_versions": dict(version_counts),
                "cipher_suites": dict(cipher_counts),
                "sni_server_names": dict(sni_counts),
                "alpn_protocols": dict(alpn_counts),
                "certificate_dns_names": dict(cert_dns_names),
                "certificate_subjects": dict(cert_subjects),
                "legacy_tls_events": legacy_tls_events[:limit],
            },
        )
