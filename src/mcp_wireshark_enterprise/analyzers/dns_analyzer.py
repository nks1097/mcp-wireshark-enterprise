"""DNS protocol analyzer for queries, responses, RCODE spikes, and suspicious patterns."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    extract_ips,
    is_truthy_flag,
    parse_tshark_float,
    parse_tshark_int,
    shannon_entropy,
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

_MAX_DNS_PACKETS = 100_000

_DNS_QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}

_DNS_RCODE_MAP: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_DNS_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.response",
    "dns.flags.rcode",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "dns.txt",
    "dns.resp.ttl",
]


def _base_domain(qname: str) -> str:
    """Extract a conservative two-label base domain for aggregation."""
    parts = [p for p in qname.lower().strip(".").split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return qname.lower().strip(".")


def _leftmost_subdomain(qname: str) -> str:
    """Return subdomain labels excluding the 2-label base domain."""
    parts = [p for p in qname.lower().strip(".").split(".") if p]
    if len(parts) > 2:
        return ".".join(parts[:-2])
    return ""


class DnsAnalyzer:
    """Analyze DNS queries, responses, error codes, and tunneling/DGA indicators."""

    def __init__(
        self,
        runner: TSharkRunner | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)

    def analyze_dns(self, pcap_path: str | Path) -> ToolResponse:
        """Analyze DNS traffic in a capture and return structured statistics and findings."""
        target = str(pcap_path)
        rows, truncated_read = self._runner.read_packets_json(
            target,
            display_filter="dns",
            fields=_DNS_FIELDS,
            max_packets=_MAX_DNS_PACKETS,
        )

        queries: list[dict[str, Any]] = []
        responses: list[dict[str, Any]] = []
        domain_counts: Counter[str] = Counter()
        base_domain_counts: Counter[str] = Counter()
        qtype_counts: Counter[str] = Counter()
        rcode_counts: Counter[str] = Counter()
        client_query_counts: Counter[str] = Counter()
        client_nxdomain_counts: Counter[str] = Counter()
        nxdomain_domains: Counter[str] = Counter()
        resolved_records: dict[str, set[str]] = defaultdict(set)
        high_entropy_queries: list[dict[str, Any]] = []
        unusual_qtype_queries: list[dict[str, Any]] = []

        entropy_threshold = self._settings.dns_entropy_threshold

        for row in rows:
            frame_num = parse_tshark_int(row.get("frame.number"))
            epoch = parse_tshark_float(row.get("frame.time_epoch"))
            src_ip, dst_ip = extract_ips(row)
            qname = str(row.get("dns.qry.name") or "").strip().lower()
            qtype_num = parse_tshark_int(row.get("dns.qry.type"), 0)
            qtype_name = _DNS_QTYPE_MAP.get(
                qtype_num, f"TYPE{qtype_num}" if qtype_num else "UNKNOWN"
            )
            is_response = is_truthy_flag(row.get("dns.flags.response"))

            if not is_response:
                if qname:
                    domain_counts[qname] += 1
                    base_domain_counts[_base_domain(qname)] += 1
                qtype_counts[qtype_name] += 1
                if src_ip:
                    client_query_counts[src_ip] += 1

                subdomain = _leftmost_subdomain(qname)
                subdomain_entropy = shannon_entropy(subdomain) if subdomain else 0.0
                if qname and (
                    (subdomain_entropy >= entropy_threshold and len(subdomain) >= 16)
                    or len(qname) >= 60
                ):
                    high_entropy_queries.append(
                        {
                            "frame_number": frame_num,
                            "timestamp_epoch": epoch,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "qname": qname,
                            "base_domain": _base_domain(qname),
                            "qtype": qtype_name,
                            "subdomain_length": len(subdomain),
                            "subdomain_entropy": subdomain_entropy,
                        }
                    )
                if qtype_name in {"TXT", "NULL", "CNAME"} and qname:
                    unusual_qtype_queries.append(
                        {
                            "frame_number": frame_num,
                            "src_ip": src_ip,
                            "qname": qname,
                            "qtype": qtype_name,
                        }
                    )

                queries.append(
                    {
                        "frame_number": frame_num,
                        "timestamp_epoch": epoch,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "qname": qname,
                        "qtype": qtype_name,
                    }
                )
            else:
                rcode_num = parse_tshark_int(row.get("dns.flags.rcode"), 0)
                rcode_name = _DNS_RCODE_MAP.get(rcode_num, f"RCODE{rcode_num}")
                rcode_counts[rcode_name] += 1

                if rcode_num == 3:
                    if dst_ip:
                        client_nxdomain_counts[dst_ip] += 1
                    if qname:
                        nxdomain_domains[qname] += 1

                answers = (
                    split_multi_value(row.get("dns.a"))
                    + split_multi_value(row.get("dns.aaaa"))
                    + split_multi_value(row.get("dns.cname"))
                )
                if qname and answers:
                    resolved_records[qname].update(answers)

                responses.append(
                    {
                        "frame_number": frame_num,
                        "timestamp_epoch": epoch,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "qname": qname,
                        "qtype": qtype_name,
                        "rcode": rcode_name,
                        "answers": answers,
                    }
                )

        findings: list[ThreatFinding] = []
        nxdomain_total = rcode_counts.get("NXDOMAIN", 0)
        servfail_total = rcode_counts.get("SERVFAIL", 0)
        total_responses = len(responses)

        # Rule 1: NXDOMAIN spike
        if nxdomain_total >= 5 and total_responses > 0:
            nx_ratio = nxdomain_total / total_responses
            if nx_ratio >= 0.25 or nxdomain_total >= 10:
                affected_clients = [
                    ip for ip, count in client_nxdomain_counts.most_common(10) if count >= 3
                ]
                sample_frames = [r["frame_number"] for r in responses if r["rcode"] == "NXDOMAIN"][
                    :10
                ]
                findings.append(
                    ThreatFinding(
                        title="Elevated DNS NXDOMAIN Response Rate",
                        category="dns_nxdomain_spike",
                        what_observed=(
                            f"Observed {nxdomain_total} NXDOMAIN responses out of "
                            f"{total_responses} "
                            f"DNS responses ({nx_ratio:.1%}), targeting domains such as "
                            f"{', '.join(d for d, _ in nxdomain_domains.most_common(5))}."
                        ),
                        why_suspicious=(
                            "Repeated NXDOMAIN responses can indicate domain generation algorithms "
                            "(DGAs), broken C2 infrastructure, or DNS probing/tunneling."
                        ),
                        evidence=[
                            EvidenceItem(
                                source="DnsAnalyzer rcode statistics",
                                packet_frame=sample_frames[0] if sample_frames else None,
                                summary=(
                                    f"NXDOMAIN={nxdomain_total}/{total_responses} "
                                    f"({nx_ratio:.1%}); "
                                    "top NXDOMAIN hosts: "
                                    f"{dict(client_nxdomain_counts.most_common(5))}."
                                ),
                                fields={
                                    "nxdomain_count": nxdomain_total,
                                    "total_responses": total_responses,
                                    "nxdomain_ratio": round(nx_ratio, 4),
                                    "sample_frames": sample_frames,
                                    "top_nxdomain_domains": dict(nxdomain_domains.most_common(10)),
                                },
                            )
                        ],
                        rule_triggered=(
                            "nxdomain_count >= 5 AND (nxdomain_ratio >= 0.25 OR "
                            "nxdomain_count >= 10)"
                        ),
                        severity=Severity.MEDIUM if nxdomain_total >= 15 else Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        limitations=[
                            (
                                "Findings are based solely on observed capture traffic; typos, "
                                "stale service configs, or OS search-suffix resolution can cause "
                                "legitimate NXDOMAIN bursts."
                            ),
                        ],
                        recommendations=[
                            (
                                "Inspect querying client hosts for unauthorized processes or "
                                "misconfigured DNS suffixes."
                            ),
                            "Correlate queried domains with ThreatDetector.detect_dns_tunneling.",
                        ],
                        mitre_technique="T1568.002",
                        source_ips=affected_clients,
                        ports=[53],
                        protocols=["dns", "udp"],
                    )
                )

        # Rule 2: High-entropy / long subdomain pattern
        if len(high_entropy_queries) >= 3:
            src_counter = Counter(item["src_ip"] for item in high_entropy_queries if item["src_ip"])
            base_counter = Counter(item["base_domain"] for item in high_entropy_queries)
            max_entropy = max(item["subdomain_entropy"] for item in high_entropy_queries)
            findings.append(
                ThreatFinding(
                    title="High-Entropy or Long Subdomain DNS Queries Observed",
                    category="dns_suspicious_subdomains",
                    what_observed=(
                        f"Observed {len(high_entropy_queries)} DNS queries with subdomain "
                        "entropy >= "
                        f"{entropy_threshold} bits/char (max={max_entropy:.2f}) or length >= "
                        "60 chars, "
                        "concentrated under base domain(s) "
                        f"{', '.join(d for d, _ in base_counter.most_common(5))}."
                    ),
                    why_suspicious=(
                        "Encoded payloads in DNS tunneling and DGA hostnames exhibit elevated "
                        "Shannon entropy and unusually long subdomain labels."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="DnsAnalyzer entropy/length heuristic",
                            packet_frame=item["frame_number"] or None,
                            timestamp=str(item["timestamp_epoch"]),
                            summary=(
                                f"Frame {item['frame_number']}: {item['src_ip']} queried "
                                f"{item['qname']} "
                                f"({item['qtype']}, entropy={item['subdomain_entropy']}, "
                                f"len={item['subdomain_length']})"
                            ),
                            fields=item,
                        )
                        for item in high_entropy_queries[:10]
                    ],
                    rule_triggered=(
                        f"(subdomain_entropy >= {entropy_threshold} AND subdomain_length >= 16) "
                        "OR qname_length >= 60 across >= 3 queries"
                    ),
                    severity=Severity.HIGH if len(high_entropy_queries) >= 10 else Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic; CDNs, "
                            "DKIM/SPF checks, anti-spam lookups, and cloud telemetry "
                            "legitimately use high-entropy subdomains."
                        ),
                    ],
                    recommendations=[
                        (
                            "Verify whether the base domain belongs to an authorized CDN, "
                            "security vendor, or telemetry service."
                        ),
                        (
                            "Run ThreatDetector.detect_dns_tunneling for full multi-signal "
                            "correlation."
                        ),
                    ],
                    mitre_technique="T1071.004",
                    source_ips=[ip for ip, _ in src_counter.most_common(10)],
                    ports=[53],
                    protocols=["dns", "udp"],
                )
            )

        # Rule 3: SERVFAIL / REFUSED
        refused_total = rcode_counts.get("REFUSED", 0)
        if servfail_total >= 3 or refused_total >= 3:
            findings.append(
                ThreatFinding(
                    title="DNS Resolution Failures (SERVFAIL/REFUSED)",
                    category="dns_resolution_errors",
                    what_observed=(
                        f"Observed SERVFAIL={servfail_total} and REFUSED={refused_total} DNS "
                        "responses."
                    ),
                    why_suspicious=(
                        "Repeated SERVFAIL or REFUSED responses can indicate upstream resolver "
                        "misconfiguration, DNSSEC failures, or blocked query attempts."
                    ),
                    evidence=[
                        EvidenceItem(
                            source="DnsAnalyzer rcode statistics",
                            summary=f"RCODE breakdown: {dict(rcode_counts)}.",
                            fields={"rcode_counts": dict(rcode_counts)},
                        )
                    ],
                    rule_triggered="servfail_count >= 3 OR refused_count >= 3",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    limitations=[
                        (
                            "Findings are based solely on observed capture traffic without "
                            "resolver logs."
                        ),
                    ],
                    recommendations=["Verify upstream DNS resolver health and ACL policies."],
                    ports=[53],
                    protocols=["dns", "udp"],
                )
            )

        limit = self._settings.max_packet_results
        list_truncated = truncated_read or len(queries) > limit or len(responses) > limit

        evidence = [
            EvidenceItem(
                source="DnsAnalyzer summary",
                summary=(
                    f"Analyzed {len(queries)} DNS queries and {len(responses)} responses across "
                    f"{len(domain_counts)} unique domain names."
                ),
                fields={
                    "query_count": len(queries),
                    "response_count": len(responses),
                    "rcode_counts": dict(rcode_counts),
                    "qtype_counts": dict(qtype_counts),
                },
            )
        ]

        return ToolResponse(
            source_file=target,
            summary={
                "total_dns_packets": len(rows),
                "query_count": len(queries),
                "response_count": len(responses),
                "unique_domains_queried": len(domain_counts),
                "unique_base_domains": len(base_domain_counts),
                "rcode_counts": dict(rcode_counts),
                "query_type_counts": dict(qtype_counts),
                "high_entropy_query_count": len(high_entropy_queries),
                "unusual_qtype_query_count": len(unusual_qtype_queries),
                "top_queried_domains": [
                    {"domain": dom, "count": cnt} for dom, cnt in domain_counts.most_common(25)
                ],
                "top_client_ips": [
                    {"ip": ip, "queries": cnt} for ip, cnt in client_query_counts.most_common(10)
                ],
                "finding_count": len(findings),
            },
            findings=findings,
            evidence=evidence,
            severity=Severity.highest([f.severity for f in findings]),
            confidence=Confidence.HIGH,
            limitations=[
                (
                    "Analysis covers unencrypted DNS packets visible in the capture; DoH/DoT "
                    "traffic is not decoded as DNS."
                ),
                "Entropy and RCODE heuristics alone do not prove malicious intent.",
            ],
            recommendations=[
                (
                    "Review flagged high-entropy or NXDOMAIN-heavy base domains against "
                    "organizational allowlists."
                )
            ],
            truncated=list_truncated,
            data={
                "top_queried_domains": [
                    {"domain": dom, "count": cnt} for dom, cnt in domain_counts.most_common(limit)
                ],
                "top_base_domains": [
                    {"base_domain": dom, "count": cnt}
                    for dom, cnt in base_domain_counts.most_common(50)
                ],
                "rcode_counts": dict(rcode_counts),
                "query_type_counts": dict(qtype_counts),
                "resolved_records": {
                    dom: sorted(vals) for dom, vals in list(resolved_records.items())[:100]
                },
                "high_entropy_queries": high_entropy_queries[:limit],
                "queries": queries[:limit],
                "responses": responses[:limit],
            },
        )
