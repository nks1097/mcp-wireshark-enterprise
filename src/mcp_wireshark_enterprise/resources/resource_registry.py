"""MCP resource and prompt registrations for MCP Wireshark Enterprise."""

from __future__ import annotations

import json

import anyio
from mcp.server.fastmcp import FastMCP

from mcp_wireshark_enterprise.services.analysis_service import AnalysisService


def register_resources(mcp: FastMCP, service: AnalysisService) -> None:
    """Register the 4 sanitized MCP resources on the FastMCP server."""

    @mcp.resource(
        "wireshark://environment",
        name="wireshark_environment",
        description=(
            "Sanitized snapshot of local TShark/Dumpcap/Capinfos availability, "
            "capture permissions, and active security policy configuration."
        ),
        mime_type="application/json",
    )
    async def get_environment_resource() -> str:
        """Return sanitized TShark and policy environment JSON."""
        payload = await anyio.to_thread.run_sync(service.get_environment_resource)
        return json.dumps(payload, indent=2, default=str)

    @mcp.resource(
        "wireshark://capabilities",
        name="wireshark_capabilities",
        description=(
            "Server capabilities, security guardrails, supported capture formats, "
            "detection thresholds, and analytical limitations."
        ),
        mime_type="application/json",
    )
    async def get_capabilities_resource() -> str:
        """Return server capabilities and security guardrail metadata JSON."""
        payload = await anyio.to_thread.run_sync(service.get_capabilities_resource)
        return json.dumps(payload, indent=2, default=str)

    @mcp.resource(
        "wireshark://sessions",
        name="wireshark_sessions",
        description=(
            "Sanitized active and recent live capture sessions alongside recent "
            "analysis summaries (no raw packet payloads)."
        ),
        mime_type="application/json",
    )
    async def get_sessions_resource() -> str:
        """Return sanitized capture session and recent analysis summaries JSON."""
        payload = await anyio.to_thread.run_sync(service.get_sessions_resource)
        return json.dumps(payload, indent=2, default=str)

    @mcp.resource(
        "wireshark://analysis",
        name="wireshark_analysis",
        description=(
            "Sanitized index of stored analysis records, findings counts, severities, "
            "and summary metadata."
        ),
        mime_type="application/json",
    )
    async def get_analysis_resource() -> str:
        """Return sanitized stored analysis summaries JSON."""
        payload = await anyio.to_thread.run_sync(service.get_analysis_resource)
        return json.dumps(payload, indent=2, default=str)


def register_prompts(mcp: FastMCP) -> None:
    """Register the 5 DFIR/SOC investigation prompt workflows on FastMCP."""

    @mcp.prompt(
        name="investigate_network_traffic",
        description=(
            "Guided first-response triage workflow for investigating network traffic "
            "in a PCAP/PCAPNG file using MCP Wireshark Enterprise tools."
        ),
    )
    def investigate_network_traffic(
        file_path: str | None = None,
        focus_ip: str | None = None,
        incident_context: str | None = None,
    ) -> str:
        """Build a step-by-step network traffic triage prompt."""
        target = file_path or "<provide allowed PCAP/PCAPNG file_path>"
        ip_clause = (
            f"- Focus specifically on IP `{focus_ip}` using `search_ip_in_capture`.\n"
            if focus_ip
            else ""
        )
        ctx_clause = f"Incident context: {incident_context}\n\n" if incident_context else ""
        return (
            f"You are conducting a structured network traffic investigation on `{target}`.\n"
            f"{ctx_clause}"
            "Strict grounding rules:\n"
            "- Only cite packet counts, IPs, domains, ports, findings, and metrics directly "
            "returned by MCP tool calls.\n"
            "- Never invent packet evidence, external threat intelligence, or TLS plaintext.\n\n"
            "Execute these MCP tools step-by-step:\n"
            f"1. Call `get_capture_file_info(file_path={target!r})` to verify file integrity "
            "(SHA-256), packet count, and capture duration.\n"
            f"2. Call `analyze_capture(file_path={target!r})` and "
            f"`get_protocol_hierarchy(file_path={target!r})` for traffic composition.\n"
            f"3. Call `get_conversations(file_path={target!r})` and "
            f"`get_endpoints(file_path={target!r})` to identify top talkers and ports.\n"
            f"{ip_clause}"
            f"4. Call `correlate_network_threats(file_path={target!r})` to evaluate correlated "
            "findings across protocol analyzers and threat detectors.\n"
            "5. Summarize verified observations, severity/confidence, limitations, and "
            "next defensive actions."
        )

    @mcp.prompt(
        name="analyze_pcap_forensics",
        description=(
            "Deep forensic PCAP/PCAPNG workflow covering integrity, protocol dissection, "
            "IOC pivoting, and evidence-backed reporting."
        ),
    )
    def analyze_pcap_forensics(
        file_path: str | None = None,
        focus_ip: str | None = None,
        domain: str | None = None,
        incident_context: str | None = None,
    ) -> str:
        """Build a deep-dive forensic analysis prompt."""
        target = file_path or "<provide allowed PCAP/PCAPNG file_path>"
        pivots: list[str] = []
        if focus_ip:
            pivots.append(
                f"call `search_ip_in_capture(file_path={target!r}, ip_address={focus_ip!r})`"
            )
        if domain:
            pivots.append(
                f"call `search_domain_in_capture(file_path={target!r}, domain={domain!r})`"
            )
        pivot_step = (
            f"4. Pivot on target indicators: {'; '.join(pivots)}, and inspect key frames "
            f"with `get_packet_details` or `filter_packets`.\n"
            if pivots
            else (
                "4. Pivot on top suspicious IPs/domains discovered in step 3 using "
                "`search_ip_in_capture`, `search_domain_in_capture`, `filter_packets`, or "
                "`get_packet_details`.\n"
            )
        )
        ctx_clause = f"Incident context: {incident_context}\n\n" if incident_context else ""
        return (
            f"Perform a forensic packet investigation of `{target}`.\n"
            f"{ctx_clause}"
            "Strict grounding rules:\n"
            "- Rely exclusively on tool outputs; do not fabricate frames, timestamps, or "
            "attribution.\n"
            "- Note clearly that encrypted TLS payloads are not decrypted automatically.\n\n"
            "Execute these MCP tools step-by-step:\n"
            f"1. Call `get_capture_file_info(file_path={target!r})` to record forensic hashes "
            "and capture bounds.\n"
            f"2. Call `correlate_network_threats(file_path={target!r})` for full multi-signal "
            "triage.\n"
            f"3. Run protocol analyzers (`analyze_dns`, `analyze_tcp`, `analyze_tls`, "
            f"`analyze_http`) on `{target}` for protocol-specific artifacts.\n"
            f"{pivot_step}"
            "5. Call `generate_network_report` using the `analysis_id` from step 2 and "
            "present findings strictly backed by `evidence`."
        )

    @mcp.prompt(
        name="investigate_dns_anomalies",
        description=(
            "Focused DNS anomaly and tunneling investigation workflow using DNS dissection, "
            "entropy detection, and domain pivoting."
        ),
    )
    def investigate_dns_anomalies(
        file_path: str | None = None,
        domain: str | None = None,
        incident_context: str | None = None,
    ) -> str:
        """Build a DNS anomaly and tunneling investigation prompt."""
        target = file_path or "<provide allowed PCAP/PCAPNG file_path>"
        domain_step = (
            f"3. Call `search_domain_in_capture(file_path={target!r}, domain={domain!r})` to "
            "inspect all DNS/HTTP/TLS references to the target domain.\n"
            if domain
            else (
                "3. For any high-entropy or high-NXDOMAIN domain found in steps 1-2, call "
                "`search_domain_in_capture`.\n"
            )
        )
        ctx_clause = f"Incident context: {incident_context}\n\n" if incident_context else ""
        return (
            f"Investigate DNS anomalies and potential DNS tunneling in `{target}`.\n"
            f"{ctx_clause}"
            "Strict grounding rules:\n"
            "- Report only DNS queries, rcodes, entropy metrics, and packet evidence returned "
            "by MCP tools. Do not speculate beyond observed signals.\n\n"
            "Execute these MCP tools step-by-step:\n"
            f"1. Call `analyze_dns(file_path={target!r})` to inspect query volume, response "
            "codes (NXDOMAIN/SERVFAIL), record types, and top domains.\n"
            f"2. Call `detect_dns_tunneling(file_path={target!r})` to check subdomain Shannon "
            "entropy, label length, and TXT/NULL query anomalies.\n"
            f"{domain_step}"
            f"4. Optionally call `filter_packets(file_path={target!r}, "
            "display_filter='dns.flags.rcode != 0 || dns.qry.type == 16')` to examine "
            "non-OK responses and TXT records.\n"
            f"5. Call `correlate_network_threats(file_path={target!r})` if corroborating "
            "C2 or exfiltration signals are needed."
        )

    @mcp.prompt(
        name="investigate_tcp_connections",
        description=(
            "Transport-layer investigation workflow for TCP handshakes, port scans, "
            "beaconing, lateral movement, and DoS patterns."
        ),
    )
    def investigate_tcp_connections(
        file_path: str | None = None,
        focus_ip: str | None = None,
        incident_context: str | None = None,
    ) -> str:
        """Build a TCP/UDP connection and behavioral detection prompt."""
        target = file_path or "<provide allowed PCAP/PCAPNG file_path>"
        ip_step = (
            f"4. Call `search_ip_in_capture(file_path={target!r}, ip_address={focus_ip!r})` "
            "and `filter_packets` on `{focus_ip}` to inspect specific connection sequences.\n"
            if focus_ip
            else (
                "4. Pivot on flagged source or destination IPs using `search_ip_in_capture` and "
                "`get_packet_details`.\n"
            )
        )
        ctx_clause = f"Incident context: {incident_context}\n\n" if incident_context else ""
        return (
            f"Investigate TCP/UDP connection behavior and transport threats in `{target}`.\n"
            f"{ctx_clause}"
            "Strict grounding rules:\n"
            "- Use only metrics and findings returned by the MCP tools; never fabricate "
            "SYN/RST counts, jitter values, or host attribution.\n\n"
            "Execute these MCP tools step-by-step:\n"
            f"1. Call `analyze_tcp(file_path={target!r})` and "
            f"`analyze_tcp_udp_behavior(file_path={target!r})` for handshake, reset, "
            "retransmission, and statistical baselines.\n"
            f"2. Call `get_conversations(file_path={target!r}, protocol='tcp')` to rank "
            "highest-volume TCP flows.\n"
            f"3. Run targeted transport detectors on `{target}`: `detect_port_scanning`, "
            "`detect_c2_beaconing`, `detect_lateral_movement`, and `detect_dos_patterns`.\n"
            f"{ip_step}"
            "5. Present correlated transport findings, affected endpoints, and defensive "
            "remediation steps."
        )

    @mcp.prompt(
        name="generate_soc_network_report",
        description=(
            "Workflow to produce a technical DFIR/SOC or executive risk report and "
            "optionally export redacted JSON within OUTPUT_ALLOWED_DIRECTORY."
        ),
    )
    def generate_soc_network_report(
        file_path: str | None = None,
        analysis_id: str | None = None,
        report_type: str = "network",
        output_filename: str | None = None,
        incident_context: str | None = None,
    ) -> str:
        """Build a SOC/executive reporting and JSON export prompt."""
        source_desc = (
            f"stored analysis `{analysis_id}`"
            if analysis_id
            else f"capture `{file_path or '<provide file_path or analysis_id>'}`"
        )
        report_tool = (
            "generate_executive_report"
            if report_type.strip().lower() == "executive"
            else "generate_network_report"
        )
        export_step = (
            f"3. Call `export_analysis_json(output_filename={output_filename!r}, "
            f"file_path={file_path!r}, analysis_id={analysis_id!r})` to save the redacted "
            "JSON artifact inside the allowed output directory.\n"
            if output_filename
            else (
                "3. If a persistent artifact is needed, call `export_analysis_json` with a "
                "safe filename inside `OUTPUT_ALLOWED_DIRECTORY`.\n"
            )
        )
        ctx_clause = f"Incident context: {incident_context}\n\n" if incident_context else ""
        return (
            f"Generate a SOC network report for {source_desc}.\n"
            f"{ctx_clause}"
            "Strict grounding rules:\n"
            "- Only include findings, counts, hashes, and recommendations produced by the "
            "reporting tools; never invent metrics or omit tool-reported limitations.\n\n"
            "Execute these MCP tools step-by-step:\n"
            "1. If `analysis_id` is not yet available, call `correlate_network_threats` on "
            "the capture file first to obtain an evidence-backed `analysis_id`.\n"
            f"2. Call `{report_tool}` with `analysis_id` (or `file_path`) to build the "
            "structured report.\n"
            f"{export_step}"
            "4. Deliver the finalized summary with exact severity, confidence, key findings, "
            "limitations, and recommended actions."
        )


def register_resources_and_prompts(mcp: FastMCP, service: AnalysisService) -> None:
    """Register all 4 MCP resources and 5 MCP prompts on the FastMCP server."""
    register_resources(mcp, service)
    register_prompts(mcp)
