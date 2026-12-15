"""HTTP traffic analyzer with strict redaction of credentials, cookies, and API keys."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    parse_tshark_float,
    parse_tshark_int,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.utils.logger import redact_dict, redact_sensitive_data
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_MAX_HTTP_PACKETS = 100_000

_HTTP_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.response.code",
    "http.response.phrase",
    "http.user_agent",
    "http.authorization",
    "http.cookie",
    "http.set_cookie",
    "http.request.line",
    "http.content_type",
    "http.content_length",
]

_SENSITIVE_HEADER_LINE_RE = re.compile(
    r"(?i)(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token)\s*:"
)
_CREDENTIAL_URI_PARAM_RE = re.compile(
    r"(?i)(?:[?&])(?:password|passwd|pwd|secret|token|api_key|apikey|access_token|sessionid|session_id|auth)="
)
_SUSPICIOUS_URI_RE = re.compile(
    r"(?i)(?:\.\./|\.\.%2f|/etc/passwd|cmd\.exe|powershell|/bin/sh|<script|union\s+select|\.(?:exe|ps1|bat|dll|sh)\b)"
)


class HttpAnalyzer:
    """Analyze visible HTTP methods, hosts, URIs, status codes, and sensitive cleartext headers."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def analyze_http(self, pcap_path: str | Path) -> ToolResponse:
        """Analyze HTTP requests/responses with mandatory sensitive header/credential redaction."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="http",
            fields=_HTTP_FIELDS,
            max_packets=_MAX_HTTP_PACKETS,
        )

        method_counts: Counter[str] = Counter()
        host_counts: Counter[str] = Counter()
        status_counts: Counter[str] = Counter()
        user_agent_counts: Counter[str] = Counter()
        uri_counts: Counter[str] = Counter()

        transactions: list[dict[str, Any]] = []
        cleartext_sensitive_events: list[dict[str, Any]] = []
        error_status_events: list[dict[str, Any]] = []
        suspicious_uri_events: list[dict[str, Any]] = []

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, dst_ip = extract_ips(row)
            src_port = parse_tshark_int(row.get("tcp.srcport"))
            dst_port = parse_tshark_int(row.get("tcp.dstport"))

            method = str(row.get("http.request.method") or "").strip().upper()
            host = str(row.get("http.host") or "").strip()
            raw_uri = str(row.get("http.request.uri") or "").strip()
            status_code = parse_tshark_int(row.get("http.response.code"), 0)
            status_phrase = str(row.get("http.response.phrase") or "").strip()
            raw_ua = str(row.get("http.user_agent") or "").strip()
            raw_auth = str(row.get("http.authorization") or "").strip()
            raw_cookie = str(row.get("http.cookie") or "").strip()
            raw_set_cookie = str(row.get("http.set_cookie") or "").strip()
            raw_req_lines = str(row.get("http.request.line") or "").strip()
            content_type = str(row.get("http.content_type") or "").strip()
            content_length = parse_tshark_int(row.get("http.content_length"), 0)

            # Detect presence of sensitive headers/params BEFORE redacting
            sensitive_reasons: list[str] = []
            if raw_auth:
                sensitive_reasons.append("Authorization")
            if raw_cookie:
                sensitive_reasons.append("Cookie")
            if raw_set_cookie:
                sensitive_reasons.append("Set-Cookie")
            if raw_req_lines and "x-api-key" in raw_req_lines.lower():
                sensitive_reasons.append("X-API-Key")
            elif raw_req_lines and _SENSITIVE_HEADER_LINE_RE.search(raw_req_lines):
                for hdr in ("X-Auth-Token", "X-Access-Token"):
                    if hdr.lower() in raw_req_lines.lower():
                        sensitive_reasons.append(hdr)
            if raw_uri and _CREDENTIAL_URI_PARAM_RE.search(raw_uri):
                sensitive_reasons.append("credential_query_param")

            # Strictly redact all potentially sensitive fields immediately
            redacted_uri = redact_sensitive_data(raw_uri)
            redacted_ua = redact_sensitive_data(raw_ua)

            if method:
                method_counts[method] += 1
            if host:
                host_counts[host] += 1
            if redacted_uri:
                uri_counts[redacted_uri] += 1
            if status_code > 0:
                status_counts[str(status_code)] += 1
            if redacted_ua:
                user_agent_counts[redacted_ua] += 1

            record: dict[str, Any] = redact_dict(
                {
                    "frame_number": frame_num,
                    "timestamp_epoch": epoch,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "type": "request" if method else ("response" if status_code > 0 else "http"),
                    "method": method or None,
                    "host": host or None,
                    "uri": redacted_uri or None,
                    "status_code": status_code or None,
                    "status_phrase": status_phrase or None,
                    "user_agent": redacted_ua or None,
                    "content_type": content_type or None,
                    "content_length": content_length or None,
                    "redacted_sensitive_headers": sorted(set(sensitive_reasons)),
                }
            )
            transactions.append(record)

            if sensitive_reasons:
                cleartext_sensitive_events.append(record)
            if status_code >= 400:
                error_status_events.append(record)
            if redacted_uri and _SUSPICIOUS_URI_RE.search(redacted_uri):
                suspicious_uri_events.append(record)

        findings: list[ThreatFinding] = []
        if cleartext_sensitive_events:
            header_types = sorted(
                {
                    hdr
                    for ev in cleartext_sensitive_events
                    for hdr in ev.get("redacted_sensitive_headers", [])
                }
            )
            findings.append(
                ThreatFinding(
                    title="Cleartext HTTP Credentials, Cookies, or API Keys Observed",
                    category="cleartext_http_credentials",
                    what_observed=(
                        f"Observed {len(cleartext_sensitive_events)} cleartext HTTP packet(s) "
                        f"transmitting sensitive headers/parameters ({', '.join(header_types)}). "
                        "All secret values have been redacted from output."
                    ),
                    why_suspicious=(
                        "Transmitting bearer tokens, session cookies, API keys, or "
                        "credentials over "
                        "unencrypted HTTP exposes them to passive interception and session "
                        "hijacking."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="HttpAnalyzer header inspection (redacted)",
                            packet_frame=ev["frame_number"] or None,
                            timestamp=str(ev["timestamp_epoch"]),
                            summary=(
                                f"Frame {ev['frame_number']}: {ev['src_ip']} -> "
                                f"{ev['dst_ip']}:{ev['dst_port']} "
                                f"sensitive fields={ev['redacted_sensitive_headers']} "
                                "(values [REDACTED])"
                            ),
                            fields=ev,
                        )
                        for ev in cleartext_sensitive_events[:10]
                    ],
                    rule_triggered=(
                        "presence of Authorization, Cookie, Set-Cookie, X-API-Key, or "
                        "credential query parameter over cleartext HTTP"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; internal "
                            "service-mesh or loopback TLS-offloaded traffic cannot be "
                            "distinguished from external cleartext exposure without network "
                            "architecture context."
                        ),
                    ],
                    recommendations=[
                        (
                            "Migrate HTTP endpoints to HTTPS/TLS and mark session cookies with "
                            "Secure and HttpOnly attributes."
                        ),
                        (
                            "Rotate any credentials, tokens, or API keys observed in cleartext "
                            "captures."
                        ),
                    ],
                    mitre_technique="T1552.001",
                    source_ips=sorted(
                        {e["src_ip"] for e in cleartext_sensitive_events if e["src_ip"]}
                    )[:10],
                    destination_ips=sorted(
                        {e["dst_ip"] for e in cleartext_sensitive_events if e["dst_ip"]}
                    )[:10],
                    ports=sorted(
                        {e["dst_port"] for e in cleartext_sensitive_events if e["dst_port"]}
                    )[:10],
                    protocols=["http", "tcp"],
                )
            )

        total_responses = sum(status_counts.values())
        if len(error_status_events) >= 5 or (
            total_responses >= 3 and (len(error_status_events) / total_responses) >= 0.5
        ):
            findings.append(
                ThreatFinding(
                    title="Elevated HTTP 4xx/5xx Error Responses",
                    category="http_error_spike",
                    what_observed=(
                        f"Observed {len(error_status_events)} HTTP 4xx/5xx error response(s) "
                        "out of "
                        f"{total_responses} total HTTP responses."
                    ),
                    why_suspicious=(
                        "Spikes in 4xx/5xx responses can indicate web "
                        "directory/vulnerability scanning, "
                        "brute-force authentication attempts, or application faults."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="HttpAnalyzer status code analysis",
                            packet_frame=ev["frame_number"] or None,
                            summary=(
                                f"Frame {ev['frame_number']}: HTTP {ev['status_code']} "
                                f"{ev['status_phrase']} ({ev['uri']})"
                            ),
                            fields=ev,
                        )
                        for ev in error_status_events[:10]
                    ],
                    rule_triggered=(
                        "http_4xx_5xx_count >= 5 OR (total_responses >= 3 AND error_ratio >= 0.5)"
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; expected "
                            "client 404/401 flows cannot be ruled out without server logs."
                        ),
                    ],
                    recommendations=[
                        (
                            "Review URIs and client IPs associated with repeated 401/403/404/500 "
                            "responses."
                        )
                    ],
                    protocols=["http", "tcp"],
                )
            )

        if suspicious_uri_events:
            findings.append(
                ThreatFinding(
                    title="Potentially Suspicious HTTP URI Patterns Observed",
                    category="http_suspicious_uri",
                    what_observed=(
                        f"Observed {len(suspicious_uri_events)} HTTP request(s) matching "
                        "path-traversal, "
                        "script/executable, or injection-like URI patterns."
                    ),
                    why_suspicious=(
                        "URIs containing traversal sequences, executable extensions, or "
                        "shell tokens "
                        "may indicate web probing or payload staging."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="HttpAnalyzer URI pattern match",
                            packet_frame=ev["frame_number"] or None,
                            summary=f"Frame {ev['frame_number']}: {ev['method']} {ev['uri']}",
                            fields=ev,
                        )
                        for ev in suspicious_uri_events[:10]
                    ],
                    rule_triggered="URI matches traversal/shell/executable regex",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; benign web "
                            "APIs or static asset paths can trigger pattern matches."
                        ),
                    ],
                    recommendations=[
                        (
                            "Inspect full HTTP request/response context and server logs for the "
                            "flagged URIs."
                        )
                    ],
                    protocols=["http", "tcp"],
                )
            )

        limit = self._settings.max_packet_results
        list_truncated = truncated_read or len(transactions) > limit

        evidence = [
            EvidenceItem(
                source="HttpAnalyzer summary",
                summary=(
                    f"Analyzed {len(rows)} HTTP packets: methods={dict(method_counts)}, "
                    f"status_codes={dict(status_counts)}, "
                    f"sensitive_cleartext={len(cleartext_sensitive_events)}."
                ),
                fields={
                    "total_http_packets": len(rows),
                    "methods": dict(method_counts),
                    "status_codes": dict(status_counts),
                    "cleartext_sensitive_count": len(cleartext_sensitive_events),
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_http_packets": len(rows),
                "request_count": sum(method_counts.values()),
                "response_count": total_responses,
                "methods": dict(method_counts),
                "hosts": [{"host": h, "count": c} for h, c in host_counts.most_common(20)],
                "status_codes": dict(status_counts),
                "user_agents": [
                    {"user_agent": ua, "count": c} for ua, c in user_agent_counts.most_common(15)
                ],
                "cleartext_sensitive_count": len(cleartext_sensitive_events),
                "error_response_count": len(error_status_events),
                "suspicious_uri_count": len(suspicious_uri_events),
                "redaction_applied": True,
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Only unencrypted HTTP traffic is visible; HTTPS traffic is encrypted and "
                    "analyzed separately via TLS metadata."
                ),
                (
                    "Authorization, Cookie, Set-Cookie, X-API-Key, and credential parameters are "
                    "redacted in all outputs."
                ),
            ],
            recommendations=[
                (
                    "Enforce TLS for any endpoints carrying authentication headers, session "
                    "cookies, or API keys."
                )
            ],
            truncated=list_truncated,
            data={
                "transactions": transactions[:limit],
                "methods": dict(method_counts),
                "hosts": dict(host_counts),
                "uris": [{"uri": u, "count": c} for u, c in uri_counts.most_common(limit)],
                "status_codes": dict(status_counts),
                "user_agents": dict(user_agent_counts),
                "cleartext_sensitive_events": cleartext_sensitive_events[:limit],
            },
        )
