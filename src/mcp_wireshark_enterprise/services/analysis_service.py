"""Central application orchestrator for MCP Wireshark Enterprise tools and resources."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp_wireshark_enterprise.analyzers import (
    AnomalyAnalyzer,
    CaptureAnalyzer,
    DnsAnalyzer,
    HttpAnalyzer,
    PacketAnalyzer,
    ProtocolAnalyzer,
    TcpAnalyzer,
    ThreatDetector,
    TlsAnalyzer,
    UdpAnalyzer,
)
from mcp_wireshark_enterprise.capture import (
    CaptureLimitEnforcer,
    CaptureSessionManager,
    CircularBufferManager,
    ContinuousMonitorManager,
    InterfaceManager,
    LiveCaptureManager,
)
from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.analysis import AnalysisRecord, ToolResponse
from mcp_wireshark_enterprise.models.capture import CaptureSession
from mcp_wireshark_enterprise.models.findings import Confidence, Severity
from mcp_wireshark_enterprise.security import (
    AccessController,
    AuditLogger,
    validate_capture_filter,
    validate_display_filter,
    validate_domain,
    validate_interface_id,
    validate_ioc,
    validate_ip_address,
    validate_limit_offset,
    validate_packet_numbers,
    validate_tshark_fields,
    validate_uuid,
)
from mcp_wireshark_enterprise.services.correlation_service import CorrelationService
from mcp_wireshark_enterprise.services.evidence_service import EvidenceService
from mcp_wireshark_enterprise.services.reporting_service import ReportingService
from mcp_wireshark_enterprise.services.temporal_service import TemporalAnalysisService
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    CaptureDisabledError,
    FilterValidationError,
    PathSecurityError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger, redact_dict, redact_sensitive_data
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_LOGGER = get_logger("services.analysis_service")

_DEFAULT_MAX_RECORDS = 100
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_LIVE_ANALYSIS_TYPES = frozenset(
    {
        "full",
        "overview",
        "capture",
        "file_info",
        "dns",
        "tcp",
        "udp",
        "tls",
        "http",
        "anomalies",
        "port_scanning",
        "c2_beaconing",
        "dns_tunneling",
        "data_exfiltration",
        "lateral_movement",
        "dos_patterns",
    }
)


def _validate_generic_indicator(
    indicator: str,
    indicator_type: str | None,
) -> tuple[str, str | None]:
    """Validate search indicator inputs before passing to PacketAnalyzer."""
    if not isinstance(indicator, str):
        raise ValidationError("indicator must be a string.")
    if _CONTROL_CHAR_RE.search(indicator):
        raise ValidationError("indicator contains disallowed control characters.")
    cleaned = indicator.strip()
    if not cleaned:
        raise ValidationError("indicator must not be empty.")
    if len(cleaned) > 512:
        raise ValidationError("indicator exceeds maximum length of 512 characters.")

    if indicator_type is None:
        return cleaned, None

    if not isinstance(indicator_type, str) or not indicator_type.strip():
        raise ValidationError("indicator_type must be a non-empty string when provided.")
    norm_type = indicator_type.strip().lower()

    if norm_type in {"ip", "ipv4", "ipv6", "domain", "mac"}:
        resolved_type, norm_val = validate_ioc(cleaned, norm_type)
        mapped_type = "ip" if resolved_type in {"ipv4", "ipv6"} else resolved_type
        return norm_val, mapped_type

    if norm_type == "port":
        if not cleaned.isdigit() or not (1 <= int(cleaned) <= 65535):
            raise ValidationError(f"Invalid TCP/UDP port indicator: {cleaned!r}")
        return cleaned, "port"

    if norm_type in {"uri", "protocol"}:
        return cleaned, norm_type

    raise ValidationError(
        f"Unsupported indicator_type '{norm_type}'. "
        "Supported types: ip, domain, mac, port, uri, protocol."
    )


class AnalysisService:
    """Thread-safe central orchestrator backing all MCP tools and resources."""

    def __init__(
        self,
        settings: Settings | None = None,
        runner: TSharkRunner | None = None,
        *,
        max_records: int = _DEFAULT_MAX_RECORDS,
    ) -> None:
        self._settings = settings or (runner.settings if runner else get_settings())
        self._runner = runner or TSharkRunner(settings=self._settings)
        self._max_records = max(1, max_records)

        self._audit_logger = AuditLogger()
        self._access_controller = AccessController(
            settings=self._settings,
            audit_logger=self._audit_logger,
        )
        self._interface_manager = InterfaceManager(
            runner=self._runner,
            settings=self._settings,
        )
        self._limit_enforcer = CaptureLimitEnforcer(settings=self._settings)
        self._session_manager = CaptureSessionManager()
        self._live_capture_manager = LiveCaptureManager(
            runner=self._runner,
            settings=self._settings,
            session_manager=self._session_manager,
            interface_manager=self._interface_manager,
            limit_enforcer=self._limit_enforcer,
        )
        self._buffer_manager = CircularBufferManager(settings=self._settings)
        self._continuous_monitor_manager = ContinuousMonitorManager(
            runner=self._runner,
            settings=self._settings,
            buffer_manager=self._buffer_manager,
            interface_manager=self._interface_manager,
            access_controller=self._access_controller,
            audit_logger=self._audit_logger,
        )

        self._evidence_service = EvidenceService()
        self._capture_analyzer = CaptureAnalyzer(runner=self._runner, settings=self._settings)
        self._packet_analyzer = PacketAnalyzer(runner=self._runner, settings=self._settings)
        self._protocol_analyzer = ProtocolAnalyzer(runner=self._runner, settings=self._settings)
        self._dns_analyzer = DnsAnalyzer(runner=self._runner, settings=self._settings)
        self._tcp_analyzer = TcpAnalyzer(runner=self._runner, settings=self._settings)
        self._udp_analyzer = UdpAnalyzer(runner=self._runner, settings=self._settings)
        self._tls_analyzer = TlsAnalyzer(runner=self._runner, settings=self._settings)
        self._http_analyzer = HttpAnalyzer(runner=self._runner, settings=self._settings)
        self._anomaly_analyzer = AnomalyAnalyzer(runner=self._runner, settings=self._settings)
        self._threat_detector = ThreatDetector(runner=self._runner, settings=self._settings)
        self._correlation_service = CorrelationService(
            runner=self._runner,
            settings=self._settings,
            evidence_service=self._evidence_service,
        )
        self._reporting_service = ReportingService(
            settings=self._settings,
            audit_logger=self._audit_logger,
            evidence_service=self._evidence_service,
        )
        self._temporal_service = TemporalAnalysisService(
            runner=self._runner,
            settings=self._settings,
            buffer_manager=self._buffer_manager,
            monitor_manager=self._continuous_monitor_manager,
            correlation_service=self._correlation_service,
            evidence_service=self._evidence_service,
            audit_logger=self._audit_logger,
        )

        self._records_lock = threading.RLock()
        self._records: dict[str, AnalysisRecord] = {}

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def runner(self) -> TSharkRunner:
        return self._runner

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit_logger

    @property
    def access_controller(self) -> AccessController:
        return self._access_controller

    @property
    def interface_manager(self) -> InterfaceManager:
        return self._interface_manager

    @property
    def session_manager(self) -> CaptureSessionManager:
        return self._session_manager

    @property
    def live_capture_manager(self) -> LiveCaptureManager:
        return self._live_capture_manager

    @property
    def buffer_manager(self) -> CircularBufferManager:
        return self._buffer_manager

    @property
    def continuous_monitor_manager(self) -> ContinuousMonitorManager:
        return self._continuous_monitor_manager

    @property
    def temporal_service(self) -> TemporalAnalysisService:
        return self._temporal_service

    @property
    def evidence_service(self) -> EvidenceService:
        return self._evidence_service

    @property
    def correlation_service(self) -> CorrelationService:
        return self._correlation_service

    @property
    def reporting_service(self) -> ReportingService:
        return self._reporting_service

    # ------------------------------------------------------------------
    # Bounded in-memory AnalysisRecord store
    # ------------------------------------------------------------------

    def _store_record(
        self,
        tool_name: str,
        response: ToolResponse,
        *,
        parameters: dict[str, Any] | None = None,
    ) -> None:
        safe_params = redact_dict(parameters or {})
        record = AnalysisRecord(
            analysis_id=response.analysis_id,
            correlation_id=response.correlation_id,
            tool_name=tool_name,
            source_file=response.source_file,
            capture_id=response.capture_id,
            parameters=safe_params if isinstance(safe_params, dict) else {},
            response=response.model_copy(deep=True),
        )
        with self._records_lock:
            if record.analysis_id in self._records:
                del self._records[record.analysis_id]
            while len(self._records) >= self._max_records:
                oldest_key = next(iter(self._records))
                del self._records[oldest_key]
            self._records[record.analysis_id] = record

    def list_analysis_records(self, *, limit: int | None = None) -> list[AnalysisRecord]:
        """Return stored `AnalysisRecord` entries newest-first."""
        with self._records_lock:
            records = list(reversed(self._records.values()))
        if limit is not None:
            validated_limit, _ = validate_limit_offset(limit, max_limit=self._max_records)
            records = records[:validated_limit]
        return [record.model_copy(deep=True) for record in records]

    def get_analysis_record(self, analysis_id: str) -> AnalysisRecord:
        """Retrieve a stored `AnalysisRecord` by UUID or raise `ValidationError`."""
        cleaned_id = validate_uuid(analysis_id)
        with self._records_lock:
            record = self._records.get(cleaned_id)
            if record is None:
                raise ValidationError(
                    f"Analysis record not found: {cleaned_id}",
                    details={"analysis_id": cleaned_id},
                )
            return record.model_copy(deep=True)

    # ------------------------------------------------------------------
    # Internal guarded execution & error handling
    # ------------------------------------------------------------------

    def _handle_failure(
        self,
        tool_name: str,
        exc: Exception,
        *,
        correlation_id: str,
        source_file: str | None = None,
        capture_id: str | None = None,
    ) -> ToolResponse:
        if isinstance(exc, (CaptureDisabledError, AccessControlError)):
            self._audit_logger.log_access_denied(
                action=tool_name,
                reason=exc.message,
                correlation_id=correlation_id,
                details=exc.details,
            )
        elif isinstance(exc, (PathSecurityError, FilterValidationError, ValidationError)):
            self._audit_logger.log_validation_failed(
                validator=tool_name,
                reason=exc.message,
                correlation_id=correlation_id,
                details=exc.details,
            )
        else:
            _LOGGER.warning(
                "Tool %s failed (correlation_id=%s): %s",
                tool_name,
                correlation_id,
                redact_sensitive_data(str(exc)),
            )

        return self._evidence_service.build_error_response(
            exc,
            correlation_id=correlation_id,
            capture_id=capture_id,
            source_file=source_file,
            tool_name=tool_name,
        )

    def _run_pcap_tool(
        self,
        tool_name: str,
        file_path: str | Path,
        fn: Callable[[Path, str], ToolResponse],
        *,
        operation: str = "analyze",
        allow_output_dir: bool = False,
        parameters: dict[str, Any] | None = None,
    ) -> ToolResponse:
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path,
                allow_output_dir=allow_output_dir,
                operation=operation,
            )
            raw_response = fn(resolved_path, correlation_id)
            if raw_response.correlation_id != correlation_id:
                raw_response = raw_response.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_response)
            self._store_record(tool_name, normalized, parameters=parameters)
            self._audit_logger.log_analysis_executed(
                tool_name,
                analysis_id=normalized.analysis_id,
                correlation_id=normalized.correlation_id,
                source_file=resolved_path.name,
                details={
                    "finding_count": len(normalized.findings),
                    "severity": str(normalized.severity),
                },
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                tool_name,
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def _validate_optional_limit(self, limit: int | None, *, max_limit: int) -> int | None:
        if limit is None:
            return None
        validated_limit, _ = validate_limit_offset(limit, max_limit=max_limit)
        return validated_limit

    # ------------------------------------------------------------------
    # Diagnostics (3)
    # ------------------------------------------------------------------

    def get_tshark_version(self) -> ToolResponse:
        """Return installed TShark binary path and version metadata."""
        correlation_id = str(uuid4())
        try:
            version_info = self._runner.get_version()
            response = ToolResponse(
                correlation_id=correlation_id,
                summary=version_info,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=["Reflects local TShark installation only."],
                recommendations=[],
                data=version_info,
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure("get_tshark_version", exc, correlation_id=correlation_id)

    def get_wireshark_environment(self) -> ToolResponse:
        """Inspect TShark, Dumpcap, Capinfos, Npcap/permissions, and policy configuration."""
        correlation_id = str(uuid4())
        try:
            diagnostics = self._interface_manager.diagnose_capture_permissions()
            diagnostics["pcap_allowed_directories_configured"] = len(
                self._settings.pcap_allowed_directories
            )
            diagnostics["output_directory"] = str(self._settings.resolved_output_directory())
            diagnostics["max_capture_duration_seconds"] = (
                self._settings.max_capture_duration_seconds
            )
            diagnostics["max_capture_packets"] = self._settings.max_capture_packets
            diagnostics["max_capture_file_size_mb"] = self._settings.max_capture_file_size_mb
            diagnostics["max_concurrent_captures"] = self._settings.max_concurrent_captures

            monitor_status = self._continuous_monitor_manager.get_status()
            diagnostics["buffer_enabled"] = self._settings.buffer_enabled
            diagnostics["buffer_directory"] = str(self._settings.resolved_buffer_directory())
            diagnostics["buffer_retention_minutes"] = self._settings.buffer_retention_minutes
            diagnostics["buffer_rotation_seconds"] = self._settings.buffer_rotation_seconds
            diagnostics["buffer_max_size_mb"] = self._settings.buffer_max_size_mb
            diagnostics["buffer_max_files"] = self._settings.buffer_max_files
            diagnostics["continuous_monitoring_max_restarts"] = (
                self._settings.continuous_monitoring_max_restarts
            )
            diagnostics["continuous_monitoring"] = {
                "state": monitor_status.state.value,
                "interface": monitor_status.interface,
                "process_alive": monitor_status.process_alive,
                "uptime_seconds": monitor_status.uptime_seconds,
                "restart_count": monitor_status.restart_count,
                "buffer_total_files": monitor_status.buffer_status.total_files,
                "buffer_total_size_bytes": monitor_status.buffer_status.total_size_bytes,
                "buffer_coverage_minutes": monitor_status.buffer_status.coverage_minutes,
            }

            response = ToolResponse(
                correlation_id=correlation_id,
                summary={
                    "tshark_available": diagnostics.get("tshark_available"),
                    "tshark_version": diagnostics.get("tshark_version"),
                    "dumpcap_available": diagnostics.get("dumpcap_available"),
                    "can_enumerate_interfaces": diagnostics.get("can_enumerate_interfaces"),
                    "interface_count": diagnostics.get("interface_count"),
                    "live_capture_enabled": diagnostics.get("live_capture_enabled"),
                    "buffer_enabled": self._settings.buffer_enabled,
                    "monitoring_state": monitor_status.state.value,
                    "issue_count": len(diagnostics.get("issues", [])),
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[
                    "Environment check does not start any packet capture.",
                ],
                recommendations=[str(item) for item in diagnostics.get("guidance", [])],
                data=diagnostics,
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure(
                "get_wireshark_environment", exc, correlation_id=correlation_id
            )

    def list_capture_interfaces(self) -> ToolResponse:
        """List local network capture interfaces and their allowlist status."""
        correlation_id = str(uuid4())
        try:
            interfaces = self._interface_manager.list_interfaces()
            iface_dicts = [iface.model_dump(mode="json") for iface in interfaces]
            allowlisted_count = sum(1 for iface in interfaces if iface.allowlisted)
            response = ToolResponse(
                correlation_id=correlation_id,
                summary={
                    "interface_count": len(interfaces),
                    "allowlisted_count": allowlisted_count,
                    "live_capture_enabled": self._settings.enable_live_capture,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[
                    (
                        "Only interfaces present in ALLOWED_CAPTURE_INTERFACES can be captured "
                        "when ENABLE_LIVE_CAPTURE=true."
                    )
                ],
                recommendations=[],
                data={"interfaces": iface_dicts},
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure(
                "list_capture_interfaces", exc, correlation_id=correlation_id
            )

    # ------------------------------------------------------------------
    # PCAP Analysis (5)
    # ------------------------------------------------------------------

    def get_capture_file_info(self, file_path: str | Path) -> ToolResponse:
        """Return integrity hashes, encapsulation, packet count, and duration metadata."""
        return self._run_pcap_tool(
            "get_capture_file_info",
            file_path,
            lambda path, _: self._capture_analyzer.get_file_info(path),
            operation="inspect",
        )

    def analyze_capture(self, file_path: str | Path) -> ToolResponse:
        """Run high-level capture triage: metadata, protocol hierarchy, talkers, and anomalies."""
        return self._run_pcap_tool(
            "analyze_capture",
            file_path,
            lambda path, _: self._capture_analyzer.analyze_capture(path),
            operation="analyze",
        )

    def get_packet_details(
        self,
        file_path: str | Path,
        packet_numbers: Sequence[int] | None = None,
        fields: Sequence[str] | None = None,
        limit: int | None = None,
    ) -> ToolResponse:
        """Inspect bounded, redacted packet summaries or validated TShark fields."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="inspect"
            )
            clean_packets = (
                validate_packet_numbers(packet_numbers) if packet_numbers is not None else None
            )
            clean_fields = validate_tshark_fields(fields) if fields is not None else None
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)

            raw_resp = self._packet_analyzer.get_packet_details(
                resolved_path,
                packet_numbers=clean_packets,
                fields=clean_fields,
                limit=clean_limit,
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "get_packet_details",
                normalized,
                parameters={
                    "packet_numbers": clean_packets,
                    "fields": clean_fields,
                    "limit": clean_limit,
                },
            )
            self._audit_logger.log_analysis_executed(
                "get_packet_details",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_packet_details",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def filter_packets(
        self,
        file_path: str | Path,
        display_filter: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Filter packets using a validated Wireshark display filter (`-Y`)."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="inspect"
            )
            clean_filter = validate_display_filter(display_filter)
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)

            raw_resp = self._packet_analyzer.filter_packets(
                resolved_path,
                clean_filter,
                limit=clean_limit,
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "filter_packets",
                normalized,
                parameters={"display_filter": clean_filter, "limit": clean_limit},
            )
            self._audit_logger.log_analysis_executed(
                "filter_packets",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "filter_packets",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def get_protocol_hierarchy(self, file_path: str | Path) -> ToolResponse:
        """Extract protocol hierarchy frame and byte distribution (`io,phs`)."""
        return self._run_pcap_tool(
            "get_protocol_hierarchy",
            file_path,
            lambda path, _: self._protocol_analyzer.get_protocol_hierarchy(path),
            operation="stat",
        )

    # ------------------------------------------------------------------
    # Protocol & Network (6)
    # ------------------------------------------------------------------

    def get_conversations(
        self,
        file_path: str | Path,
        protocol: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Return bounded network conversations sorted by traffic volume."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(file_path, operation="stat")
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)
            clean_protocol = protocol.strip().lower() if isinstance(protocol, str) else ""

            raw_resp = self._protocol_analyzer.get_conversations(
                resolved_path,
                protocol=clean_protocol,
                limit=clean_limit,
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "get_conversations",
                normalized,
                parameters={"protocol": clean_protocol, "limit": clean_limit},
            )
            self._audit_logger.log_analysis_executed(
                "get_conversations",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_conversations",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def get_endpoints(
        self,
        file_path: str | Path,
        endpoint_type: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Return bounded host/port endpoint statistics sorted by traffic volume."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(file_path, operation="stat")
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)
            clean_type = endpoint_type.strip().lower() if isinstance(endpoint_type, str) else ""

            raw_resp = self._protocol_analyzer.get_endpoints(
                resolved_path,
                endpoint_type=clean_type,
                limit=clean_limit,
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "get_endpoints",
                normalized,
                parameters={"endpoint_type": clean_type, "limit": clean_limit},
            )
            self._audit_logger.log_analysis_executed(
                "get_endpoints",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_endpoints",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def analyze_dns(self, file_path: str | Path) -> ToolResponse:
        """Analyze DNS queries, response codes, top domains, and suspicious patterns."""
        return self._run_pcap_tool(
            "analyze_dns",
            file_path,
            lambda path, _: self._dns_analyzer.analyze_dns(path),
        )

    def analyze_tcp(self, file_path: str | Path) -> ToolResponse:
        """Analyze TCP flows, handshake completion, resets, retransmissions, and window flags."""
        return self._run_pcap_tool(
            "analyze_tcp",
            file_path,
            lambda path, _: self._tcp_analyzer.analyze_tcp(path),
        )

    def analyze_tls(self, file_path: str | Path) -> ToolResponse:
        """Analyze cleartext TLS handshake metadata (versions, ciphers, SNI, ALPN, SANs)."""
        return self._run_pcap_tool(
            "analyze_tls",
            file_path,
            lambda path, _: self._tls_analyzer.analyze_tls(path),
        )

    def analyze_http(self, file_path: str | Path) -> ToolResponse:
        """Analyze HTTP requests/responses with automatic credential and cookie redaction."""
        return self._run_pcap_tool(
            "analyze_http",
            file_path,
            lambda path, _: self._http_analyzer.analyze_http(path),
        )

    # ------------------------------------------------------------------
    # Threat Hunting (4)
    # ------------------------------------------------------------------

    def search_ip_in_capture(
        self,
        file_path: str | Path,
        ip_address: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search packets involving a validated IPv4 or IPv6 address."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="inspect"
            )
            clean_ip = validate_ip_address(ip_address)
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)

            raw_resp = self._packet_analyzer.search_ip(resolved_path, clean_ip, limit=clean_limit)
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "search_ip_in_capture",
                normalized,
                parameters={"ip_address": clean_ip, "limit": clean_limit},
            )
            self._audit_logger.log_analysis_executed(
                "search_ip_in_capture",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "search_ip_in_capture",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def search_domain_in_capture(
        self,
        file_path: str | Path,
        domain: str,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search DNS queries, HTTP Host headers, and TLS SNI matching a validated domain."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="inspect"
            )
            clean_domain = validate_domain(domain)
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)

            raw_resp = self._packet_analyzer.search_domain(
                resolved_path, clean_domain, limit=clean_limit
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "search_domain_in_capture",
                normalized,
                parameters={"domain": clean_domain, "limit": clean_limit},
            )
            self._audit_logger.log_analysis_executed(
                "search_domain_in_capture",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "search_domain_in_capture",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def search_indicator_in_capture(
        self,
        file_path: str | Path,
        indicator: str,
        indicator_type: str | None = None,
        limit: int | None = None,
    ) -> ToolResponse:
        """Search packets matching an IOC (IP, domain, MAC, port, URI, or protocol)."""
        correlation_id = str(uuid4())
        try:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="inspect"
            )
            clean_indicator, clean_type = _validate_generic_indicator(indicator, indicator_type)
            clean_limit = self._validate_optional_limit(limit, max_limit=5000)

            raw_resp = self._packet_analyzer.search_indicator(
                resolved_path,
                clean_indicator,
                indicator_type=clean_type,
                limit=clean_limit,
            )
            raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "search_indicator_in_capture",
                normalized,
                parameters={
                    "indicator": clean_indicator,
                    "indicator_type": clean_type,
                    "limit": clean_limit,
                },
            )
            self._audit_logger.log_analysis_executed(
                "search_indicator_in_capture",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "search_indicator_in_capture",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def detect_network_anomalies(self, file_path: str | Path) -> ToolResponse:
        """Run statistical baseline and anomaly detection across capture traffic."""
        return self._run_pcap_tool(
            "detect_network_anomalies",
            file_path,
            lambda path, _: self._anomaly_analyzer.detect_network_anomalies(path),
        )

    # ------------------------------------------------------------------
    # Live Capture (4)
    # ------------------------------------------------------------------

    def start_live_capture(
        self,
        interface_id: str,
        *,
        authorized: bool = False,
        duration_seconds: int | None = None,
        max_packets: int | None = None,
        max_file_size_mb: int | None = None,
        capture_filter: str | None = None,
    ) -> ToolResponse:
        """Start a policy-gated, resource-bounded live capture on an allowlisted interface."""
        correlation_id = str(uuid4())
        try:
            cleaned_iface = validate_interface_id(interface_id)
            clean_filter = (
                validate_capture_filter(capture_filter) if capture_filter is not None else None
            )

            aliases: tuple[str, ...] = ()
            if (
                self._settings.enable_live_capture
                and authorized is True
                and self._settings.allowed_capture_interfaces
            ):
                try:
                    iface = self._interface_manager.get_interface(
                        cleaned_iface, require_allowed=False
                    )
                    aliases = tuple(
                        val for val in (iface.name, iface.description, str(iface.index)) if val
                    )
                except ValidationError:
                    aliases = ()

            self._access_controller.require_live_capture_authorized(
                cleaned_iface,
                explicit_authorization=authorized,
                aliases=aliases,
            )

            session = self._live_capture_manager.start_capture(
                cleaned_iface,
                authorized=authorized,
                duration_seconds=duration_seconds,
                max_packets=max_packets,
                max_file_size_mb=max_file_size_mb,
                capture_filter=clean_filter,
            )

            self._audit_logger.log_live_capture_start(
                session.capture_id,
                session.interface,
                correlation_id=correlation_id,
                details={
                    "duration_limit_seconds": session.duration_limit_seconds,
                    "packet_limit": session.packet_limit,
                    "file_size_limit_mb": session.file_size_limit_mb,
                    "has_capture_filter": session.capture_filter is not None,
                },
            )

            session_dict = session.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=session.capture_id,
                source_file=session.output_file,
                summary={
                    "capture_id": session.capture_id,
                    "interface": session.interface,
                    "state": session.state.value,
                    "duration_limit_seconds": session.duration_limit_seconds,
                    "packet_limit": session.packet_limit,
                    "file_size_limit_mb": session.file_size_limit_mb,
                    "output_file": Path(session.output_file).name,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[
                    "Live capture is bounded by configured duration, packet, and size limits."
                ],
                recommendations=[
                    "Poll status via get_live_capture_status or stop early with stop_live_capture."
                ],
                data={"session": session_dict},
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure("start_live_capture", exc, correlation_id=correlation_id)

    def get_live_capture_status(self, capture_id: str) -> ToolResponse:
        """Retrieve current status and byte/packet counters for a capture session."""
        correlation_id = str(uuid4())
        try:
            cleaned_id = validate_uuid(capture_id)
            session = self._live_capture_manager.get_status(cleaned_id)
            session_dict = session.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=session.capture_id,
                source_file=session.output_file,
                summary={
                    "capture_id": session.capture_id,
                    "interface": session.interface,
                    "state": session.state.value,
                    "packets_captured": session.packets_captured,
                    "file_size_bytes": session.file_size_bytes,
                    "started_at": session.started_at,
                    "ended_at": session.ended_at,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[],
                recommendations=[],
                data={"session": session_dict},
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure(
                "get_live_capture_status",
                exc,
                correlation_id=correlation_id,
                capture_id=capture_id if isinstance(capture_id, str) else None,
            )

    def stop_live_capture(self, capture_id: str) -> ToolResponse:
        """Stop an active live capture session safely and collect output file statistics."""
        correlation_id = str(uuid4())
        try:
            cleaned_id = validate_uuid(capture_id)
            session = self._live_capture_manager.stop_capture(cleaned_id)
            self._audit_logger.log_live_capture_stop(
                session.capture_id,
                reason=session.state.value,
                correlation_id=correlation_id,
                details={
                    "packets_captured": session.packets_captured,
                    "file_size_bytes": session.file_size_bytes,
                },
            )
            session_dict = session.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=session.capture_id,
                source_file=session.output_file,
                summary={
                    "capture_id": session.capture_id,
                    "interface": session.interface,
                    "state": session.state.value,
                    "packets_captured": session.packets_captured,
                    "file_size_bytes": session.file_size_bytes,
                    "ended_at": session.ended_at,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[],
                recommendations=[
                    "Run analyze_live_capture with the capture_id to inspect captured traffic."
                ],
                data={"session": session_dict},
            )
            return self._evidence_service.normalize_response(response)
        except Exception as exc:
            return self._handle_failure(
                "stop_live_capture",
                exc,
                correlation_id=correlation_id,
                capture_id=capture_id if isinstance(capture_id, str) else None,
            )

    def analyze_live_capture(
        self,
        capture_id: str,
        analysis_type: str = "full",
    ) -> ToolResponse:
        """Analyze a live capture artifact (during or after capture) once valid on disk."""
        correlation_id = str(uuid4())
        try:
            cleaned_id = validate_uuid(capture_id)
            if not isinstance(analysis_type, str) or not analysis_type.strip():
                raise ValidationError("analysis_type must be a non-empty string.")
            mode = analysis_type.strip().lower()
            if mode not in _LIVE_ANALYSIS_TYPES:
                raise ValidationError(
                    f"Unsupported live analysis_type '{mode}'. "
                    f"Supported types: {sorted(_LIVE_ANALYSIS_TYPES)}.",
                    details={"analysis_type": mode},
                )

            session = self._live_capture_manager.get_status(cleaned_id)
            resolved_path = self._access_controller.authorize_pcap_read(
                session.output_file,
                allow_output_dir=True,
                operation="analyze",
            )

            dispatch: dict[str, Callable[[Path], ToolResponse]] = {
                "full": lambda p: self._correlation_service.correlate_network_threats(
                    p, correlation_id=correlation_id
                ),
                "overview": self._capture_analyzer.analyze_capture,
                "capture": self._capture_analyzer.analyze_capture,
                "file_info": self._capture_analyzer.get_file_info,
                "dns": self._dns_analyzer.analyze_dns,
                "tcp": self._tcp_analyzer.analyze_tcp,
                "udp": self._udp_analyzer.analyze_udp,
                "tls": self._tls_analyzer.analyze_tls,
                "http": self._http_analyzer.analyze_http,
                "anomalies": self._anomaly_analyzer.detect_network_anomalies,
                "port_scanning": self._threat_detector.detect_port_scanning,
                "c2_beaconing": self._threat_detector.detect_c2_beaconing,
                "dns_tunneling": self._threat_detector.detect_dns_tunneling,
                "data_exfiltration": self._threat_detector.detect_data_exfiltration,
                "lateral_movement": self._threat_detector.detect_lateral_movement,
                "dos_patterns": self._threat_detector.detect_dos_patterns,
            }

            raw_resp = dispatch[mode](resolved_path)
            updated_data = dict(raw_resp.data)
            updated_data["capture_session"] = session.model_dump(mode="json")
            updated_summary = dict(raw_resp.summary)
            updated_summary["capture_state"] = session.state.value
            updated_summary["analysis_type"] = mode

            enriched = raw_resp.model_copy(
                update={
                    "correlation_id": correlation_id,
                    "capture_id": cleaned_id,
                    "summary": updated_summary,
                    "data": updated_data,
                }
            )
            normalized = self._evidence_service.normalize_response(enriched)
            self._store_record(
                "analyze_live_capture",
                normalized,
                parameters={"capture_id": cleaned_id, "analysis_type": mode},
            )
            self._audit_logger.log_analysis_executed(
                "analyze_live_capture",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=resolved_path.name,
                details={"capture_id": cleaned_id, "analysis_type": mode},
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "analyze_live_capture",
                exc,
                correlation_id=correlation_id,
                capture_id=capture_id if isinstance(capture_id, str) else None,
            )

    # ------------------------------------------------------------------
    # Reporting (3)
    # ------------------------------------------------------------------

    def _resolve_report_source(
        self,
        *,
        file_path: str | Path | None,
        analysis_id: str | None,
        correlation_id: str,
    ) -> ToolResponse:
        if analysis_id is not None:
            record = self.get_analysis_record(analysis_id)
            return record.response
        if file_path is not None:
            resolved_path = self._access_controller.authorize_pcap_read(
                file_path, operation="analyze"
            )
            corr_resp = self._correlation_service.correlate_network_threats(
                resolved_path, correlation_id=correlation_id
            )
            normalized = self._evidence_service.normalize_response(corr_resp)
            self._store_record("correlate_network_threats", normalized)
            return normalized
        raise ValidationError(
            "Either 'file_path' or 'analysis_id' must be provided to generate or export a report."
        )

    def generate_network_report(
        self,
        file_path: str | Path | None = None,
        analysis_id: str | None = None,
        *,
        title: str | None = None,
    ) -> ToolResponse:
        """Generate a technical DFIR/SOC report from a PCAP file or stored `analysis_id`."""
        correlation_id = str(uuid4())
        try:
            source_resp = self._resolve_report_source(
                file_path=file_path,
                analysis_id=analysis_id,
                correlation_id=correlation_id,
            )
            report_resp = self._reporting_service.generate_network_report(source_resp, title=title)
            report_resp = report_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(report_resp)
            self._store_record(
                "generate_network_report",
                normalized,
                parameters={"analysis_id": analysis_id, "title": title},
            )
            self._audit_logger.log_analysis_executed(
                "generate_network_report",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=Path(normalized.source_file).name if normalized.source_file else None,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "generate_network_report",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def generate_executive_report(
        self,
        file_path: str | Path | None = None,
        analysis_id: str | None = None,
        *,
        title: str | None = None,
    ) -> ToolResponse:
        """Generate an executive risk summary report from a PCAP file or stored `analysis_id`."""
        correlation_id = str(uuid4())
        try:
            source_resp = self._resolve_report_source(
                file_path=file_path,
                analysis_id=analysis_id,
                correlation_id=correlation_id,
            )
            report_resp = self._reporting_service.generate_executive_report(
                source_resp, title=title
            )
            report_resp = report_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(report_resp)
            self._store_record(
                "generate_executive_report",
                normalized,
                parameters={"analysis_id": analysis_id, "title": title},
            )
            self._audit_logger.log_analysis_executed(
                "generate_executive_report",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=Path(normalized.source_file).name if normalized.source_file else None,
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "generate_executive_report",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    def export_analysis_json(
        self,
        output_filename: str,
        *,
        file_path: str | Path | None = None,
        analysis_id: str | None = None,
        overwrite: bool = False,
    ) -> ToolResponse:
        """Export a redacted analysis JSON report strictly inside `OUTPUT_ALLOWED_DIRECTORY`."""
        correlation_id = str(uuid4())
        try:
            source_resp = self._resolve_report_source(
                file_path=file_path,
                analysis_id=analysis_id,
                correlation_id=correlation_id,
            )
            export_resp = self._reporting_service.export_analysis_json(
                source_resp,
                output_filename,
                overwrite=overwrite,
            )
            export_resp = export_resp.model_copy(update={"correlation_id": correlation_id})
            return self._evidence_service.normalize_response(export_resp)
        except Exception as exc:
            return self._handle_failure(
                "export_analysis_json",
                exc,
                correlation_id=correlation_id,
                source_file=str(file_path) if isinstance(file_path, (str, Path)) else None,
            )

    # ------------------------------------------------------------------
    # Advanced TCP/UDP Threat Detection & Correlation (8)
    # ------------------------------------------------------------------

    def detect_port_scanning(self, file_path: str | Path) -> ToolResponse:
        """Detect TCP SYN/RST/UDP port scanning patterns with exact thresholds."""
        return self._run_pcap_tool(
            "detect_port_scanning",
            file_path,
            lambda path, _: self._threat_detector.detect_port_scanning(path),
        )

    def detect_c2_beaconing(self, file_path: str | Path) -> ToolResponse:
        """Detect periodic C2-like connection intervals and payload size consistency."""
        return self._run_pcap_tool(
            "detect_c2_beaconing",
            file_path,
            lambda path, _: self._threat_detector.detect_c2_beaconing(path),
        )

    def detect_dns_tunneling(self, file_path: str | Path) -> ToolResponse:
        """Detect high-entropy, long-subdomain, or TXT/NULL-heavy DNS tunneling patterns."""
        return self._run_pcap_tool(
            "detect_dns_tunneling",
            file_path,
            lambda path, _: self._threat_detector.detect_dns_tunneling(path),
        )

    def detect_data_exfiltration(self, file_path: str | Path) -> ToolResponse:
        """Detect high-volume outbound internal-to-external transfer asymmetries."""
        return self._run_pcap_tool(
            "detect_data_exfiltration",
            file_path,
            lambda path, _: self._threat_detector.detect_data_exfiltration(path),
        )

    def detect_lateral_movement(self, file_path: str | Path) -> ToolResponse:
        """Detect internal-to-internal fan-out across administrative/lateral ports."""
        return self._run_pcap_tool(
            "detect_lateral_movement",
            file_path,
            lambda path, _: self._threat_detector.detect_lateral_movement(path),
        )

    def detect_dos_patterns(self, file_path: str | Path) -> ToolResponse:
        """Detect high-PPS packet bursts and SYN flood indicators for defensive triage."""
        return self._run_pcap_tool(
            "detect_dos_patterns",
            file_path,
            lambda path, _: self._threat_detector.detect_dos_patterns(path),
        )

    def analyze_tcp_udp_behavior(self, file_path: str | Path) -> ToolResponse:
        """Combine TCP/UDP protocol metrics with statistical traffic behavior analysis."""
        return self._run_pcap_tool(
            "analyze_tcp_udp_behavior",
            file_path,
            lambda path, _: self._anomaly_analyzer.analyze_tcp_udp_behavior(path),
        )

    def correlate_network_threats(self, file_path: str | Path) -> ToolResponse:
        """Run all relevant analyzers/detectors and correlate findings into threat chains."""
        return self._run_pcap_tool(
            "correlate_network_threats",
            file_path,
            lambda path, corr_id: self._correlation_service.correlate_network_threats(
                path, correlation_id=corr_id
            ),
        )

    # ------------------------------------------------------------------
    # Continuous Monitoring & Temporal Window Analysis (6)
    # ------------------------------------------------------------------

    def start_continuous_monitoring(
        self,
        interface_id: str | Sequence[str] = "all",
        *,
        authorized: bool = False,
        capture_filter: str | None = None,
        rotation_seconds: int | None = None,
        retention_minutes: int | None = None,
        max_size_mb: int | None = None,
        max_files: int | None = None,
    ) -> ToolResponse:
        """Start policy-gated continuous ring-buffer monitoring on allowlisted interface(s)."""
        correlation_id = str(uuid4())
        try:
            status = self._continuous_monitor_manager.start_monitoring(
                interface_id,
                authorized=authorized,
                capture_filter=capture_filter,
                rotation_seconds=rotation_seconds,
                retention_minutes=retention_minutes,
                max_size_mb=max_size_mb,
                max_files=max_files,
            )
            status_dict = status.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=status.monitoring_id,
                summary={
                    "monitoring_id": status.monitoring_id,
                    "state": status.state.value,
                    "interface": status.interface,
                    "interfaces": status.interfaces,
                    "interface_count": len(status.interfaces),
                    "pid": status.pid,
                    "process_alive": status.process_alive,
                    "buffer_directory": Path(status.buffer_status.directory).name,
                    "retention_minutes": status.buffer_status.retention_minutes,
                    "rotation_seconds": status.buffer_status.rotation_seconds,
                    "max_size_mb": status.buffer_status.max_size_mb,
                    "max_files": status.buffer_status.max_files,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[
                    (
                        "Continuous monitoring writes rotating segments bounded by configured "
                        "retention, disk size, and file count limits."
                    )
                ],
                recommendations=[
                    (
                        "Check status with get_monitoring_status and query recent packets via "
                        "analyze_recent_traffic or get_recent_network_connections."
                    )
                ],
                data={"monitoring_status": status_dict},
            )
            normalized = self._evidence_service.normalize_response(response)
            self._store_record(
                "start_continuous_monitoring",
                normalized,
                parameters={
                    "interface_id": status.interface,
                    "authorized": authorized,
                    "has_capture_filter": capture_filter is not None,
                    "rotation_seconds": status.buffer_status.rotation_seconds,
                    "retention_minutes": status.buffer_status.retention_minutes,
                    "max_size_mb": status.buffer_status.max_size_mb,
                    "max_files": status.buffer_status.max_files,
                },
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "start_continuous_monitoring",
                exc,
                correlation_id=correlation_id,
            )

    def stop_continuous_monitoring(self) -> ToolResponse:
        """Stop the active continuous monitoring background process and watchdog."""
        correlation_id = str(uuid4())
        try:
            status = self._continuous_monitor_manager.stop_monitoring()
            status_dict = status.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=status.monitoring_id,
                summary={
                    "monitoring_id": status.monitoring_id,
                    "state": status.state.value,
                    "interface": status.interface,
                    "uptime_seconds": status.uptime_seconds,
                    "restart_count": status.restart_count,
                    "total_bytes_captured": status.total_bytes_captured,
                    "buffer_total_files": status.buffer_status.total_files,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[
                    (
                        "Existing circular buffer segments remain available for temporal queries "
                        "until retention cleanup."
                    )
                ],
                recommendations=[],
                data={"monitoring_status": status_dict},
            )
            normalized = self._evidence_service.normalize_response(response)
            self._store_record("stop_continuous_monitoring", normalized)
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "stop_continuous_monitoring",
                exc,
                correlation_id=correlation_id,
            )

    def get_monitoring_status(self) -> ToolResponse:
        """Return current continuous monitoring health, uptime, and circular buffer coverage."""
        correlation_id = str(uuid4())
        try:
            status = self._continuous_monitor_manager.get_status()
            status_dict = status.model_dump(mode="json")
            response = ToolResponse(
                correlation_id=correlation_id,
                capture_id=status.monitoring_id,
                summary={
                    "monitoring_id": status.monitoring_id,
                    "state": status.state.value,
                    "interface": status.interface,
                    "interfaces": status.interfaces,
                    "interface_count": len(status.interfaces),
                    "process_alive": status.process_alive,
                    "uptime_seconds": status.uptime_seconds,
                    "restart_count": status.restart_count,
                    "total_bytes_captured": status.total_bytes_captured,
                    "buffer_total_files": status.buffer_status.total_files,
                    "buffer_coverage_minutes": status.buffer_status.coverage_minutes,
                },
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=[],
                recommendations=[],
                data={"monitoring_status": status_dict},
            )
            normalized = self._evidence_service.normalize_response(response)
            self._store_record("get_monitoring_status", normalized)
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_monitoring_status",
                exc,
                correlation_id=correlation_id,
            )

    def analyze_recent_traffic(
        self,
        minutes: int = 5,
        *,
        focus: str = "all",
    ) -> ToolResponse:
        """Analyze recent buffered network traffic over the trailing ``minutes`` window."""
        correlation_id = str(uuid4())
        try:
            raw_resp = self._temporal_service.analyze_recent_traffic(minutes, focus=focus)
            if raw_resp.correlation_id != correlation_id:
                raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp, max_evidence=150)
            self._store_record(
                "analyze_recent_traffic",
                normalized,
                parameters={"minutes": minutes, "focus": focus},
            )
            self._audit_logger.log_analysis_executed(
                "analyze_recent_traffic",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=normalized.source_file,
                details={
                    "minutes": minutes,
                    "focus": focus,
                    "finding_count": len(normalized.findings),
                    "severity": str(normalized.severity),
                },
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "analyze_recent_traffic",
                exc,
                correlation_id=correlation_id,
            )

    def get_recent_network_connections(
        self,
        minutes: int = 5,
        *,
        ip_address: str | None = None,
        port: int | None = None,
        protocol: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Extract recent network conversations over the trailing ``minutes`` window."""
        correlation_id = str(uuid4())
        try:
            raw_resp = self._temporal_service.get_recent_network_connections(
                minutes,
                ip_address=ip_address,
                port=port,
                protocol=protocol,
                limit=limit,
            )
            if raw_resp.correlation_id != correlation_id:
                raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp)
            self._store_record(
                "get_recent_network_connections",
                normalized,
                parameters={
                    "minutes": minutes,
                    "ip_address": ip_address,
                    "port": port,
                    "protocol": protocol,
                    "limit": limit,
                },
            )
            self._audit_logger.log_analysis_executed(
                "get_recent_network_connections",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=normalized.source_file,
                details={
                    "minutes": minutes,
                    "protocol": protocol,
                    "returned_conversations": normalized.summary.get("returned_conversations", 0),
                },
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_recent_network_connections",
                exc,
                correlation_id=correlation_id,
            )

    def get_recent_network_alerts(
        self,
        minutes: int = 15,
        *,
        min_severity: str | None = None,
    ) -> ToolResponse:
        """Retrieve deduplicated security alerts within the trailing ``minutes`` window."""
        correlation_id = str(uuid4())
        try:
            raw_resp = self._temporal_service.get_recent_network_alerts(
                minutes,
                min_severity=min_severity,
            )
            if raw_resp.correlation_id != correlation_id:
                raw_resp = raw_resp.model_copy(update={"correlation_id": correlation_id})
            normalized = self._evidence_service.normalize_response(raw_resp, max_evidence=100)
            self._store_record(
                "get_recent_network_alerts",
                normalized,
                parameters={"minutes": minutes, "min_severity": min_severity},
            )
            self._audit_logger.log_analysis_executed(
                "get_recent_network_alerts",
                analysis_id=normalized.analysis_id,
                correlation_id=correlation_id,
                source_file=normalized.source_file,
                details={
                    "minutes": minutes,
                    "min_severity": min_severity,
                    "total_alerts": len(normalized.findings),
                },
            )
            return normalized
        except Exception as exc:
            return self._handle_failure(
                "get_recent_network_alerts",
                exc,
                correlation_id=correlation_id,
            )

    # ------------------------------------------------------------------
    # MCP Resource Helpers (4) - strictly sanitized, no raw payloads
    # ------------------------------------------------------------------

    def get_environment_resource(self) -> dict[str, Any]:
        """Return sanitized TShark/Npcap/policy environment snapshot for MCP resources."""
        resp = self.get_wireshark_environment()
        payload = resp.data if resp.success else {"error": resp.error}
        sanitized = redact_dict(payload)
        return sanitized if isinstance(sanitized, dict) else {}

    def get_capabilities_resource(self) -> dict[str, Any]:
        """Return server capabilities, security guardrails, and analytical limitations."""
        payload: dict[str, Any] = {
            "service": "mcp-wireshark-enterprise",
            "read_only_pcap_analysis": True,
            "automatic_tls_decryption": False,
            "external_threat_intel": False,
            "live_capture_enabled": self._settings.enable_live_capture,
            "allowed_capture_interfaces_count": len(self._settings.allowed_capture_interfaces),
            "pcap_allowed_directories_count": len(self._settings.pcap_allowed_directories),
            "supported_capture_formats": ["pcap", "pcapng"],
            "limits": {
                "max_packet_results": self._settings.max_packet_results,
                "max_pcap_file_size_mb": self._settings.max_pcap_file_size_mb,
                "tshark_timeout_seconds": self._settings.tshark_timeout_seconds,
                "max_capture_duration_seconds": self._settings.max_capture_duration_seconds,
                "max_capture_packets": self._settings.max_capture_packets,
                "max_capture_file_size_mb": self._settings.max_capture_file_size_mb,
                "max_concurrent_captures": self._settings.max_concurrent_captures,
                "buffer_enabled": self._settings.buffer_enabled,
                "buffer_retention_minutes": self._settings.buffer_retention_minutes,
                "buffer_rotation_seconds": self._settings.buffer_rotation_seconds,
                "buffer_max_size_mb": self._settings.buffer_max_size_mb,
                "buffer_max_files": self._settings.buffer_max_files,
                "continuous_monitoring_max_restarts": (
                    self._settings.continuous_monitoring_max_restarts
                ),
            },
            "detection_thresholds": {
                "port_scan_port_threshold": self._settings.port_scan_port_threshold,
                "dns_entropy_threshold": self._settings.dns_entropy_threshold,
                "beacon_jitter_threshold": self._settings.beacon_jitter_threshold,
                "exfil_bytes_threshold": self._settings.exfil_bytes_threshold,
                "dos_pps_threshold": self._settings.dos_pps_threshold,
                "lateral_movement_host_threshold": self._settings.lateral_movement_host_threshold,
            },
            "total_tools": 39,
            "tool_groups": {
                "diagnostics": 3,
                "pcap_analysis": 5,
                "protocol_and_network": 6,
                "threat_hunting": 4,
                "live_capture": 4,
                "reporting": 3,
                "advanced_detection_and_correlation": 8,
                "continuous_monitoring_and_temporal": 6,
            },
        }
        sanitized = redact_dict(payload)
        return sanitized if isinstance(sanitized, dict) else payload

    def get_sessions_resource(self) -> dict[str, Any]:
        """Return sanitized active/recent capture sessions and recent analysis summaries."""
        sessions = [
            {
                "capture_id": s.capture_id,
                "interface": s.interface,
                "state": s.state.value,
                "output_file_name": Path(s.output_file).name,
                "started_at": s.started_at,
                "ended_at": s.ended_at,
                "packets_captured": s.packets_captured,
                "file_size_bytes": s.file_size_bytes,
                "duration_limit_seconds": s.duration_limit_seconds,
                "packet_limit": s.packet_limit,
            }
            for s in self._session_manager.list_sessions(active_only=False)
        ]
        recent_analyses = [
            {
                "analysis_id": rec.analysis_id,
                "correlation_id": rec.correlation_id,
                "tool_name": rec.tool_name,
                "created_at": rec.created_at,
                "source_file_name": Path(rec.source_file).name if rec.source_file else None,
                "capture_id": rec.capture_id,
                "severity": rec.response.severity.value,
                "confidence": rec.response.confidence.value,
                "finding_count": len(rec.response.findings),
            }
            for rec in self.list_analysis_records(limit=25)
        ]
        mon_status = self._continuous_monitor_manager.get_status()
        payload = {
            "active_capture_count": self._session_manager.active_count(),
            "capture_sessions": sessions,
            "continuous_monitoring": {
                "monitoring_id": mon_status.monitoring_id,
                "state": mon_status.state.value,
                "interface": mon_status.interface,
                "interfaces": mon_status.interfaces,
                "capture_filter": mon_status.capture_filter,
                "started_at": mon_status.started_at,
                "stopped_at": mon_status.stopped_at,
                "uptime_seconds": mon_status.uptime_seconds,
                "process_alive": mon_status.process_alive,
                "restart_count": mon_status.restart_count,
                "last_error": mon_status.last_error,
                "total_bytes_captured": mon_status.total_bytes_captured,
            },
            "circular_buffer": {
                "enabled": mon_status.buffer_status.enabled,
                "directory_name": Path(mon_status.buffer_status.directory).name,
                "total_files": mon_status.buffer_status.total_files,
                "total_size_bytes": mon_status.buffer_status.total_size_bytes,
                "max_size_mb": mon_status.buffer_status.max_size_mb,
                "max_files": mon_status.buffer_status.max_files,
                "retention_minutes": mon_status.buffer_status.retention_minutes,
                "rotation_seconds": mon_status.buffer_status.rotation_seconds,
                "oldest_timestamp": mon_status.buffer_status.oldest_timestamp,
                "newest_timestamp": mon_status.buffer_status.newest_timestamp,
                "coverage_minutes": mon_status.buffer_status.coverage_minutes,
            },
            "stored_analysis_count": len(self._records),
            "recent_analyses": recent_analyses,
        }
        sanitized = redact_dict(payload)
        return sanitized if isinstance(sanitized, dict) else payload

    def get_analysis_resource(self, analysis_id: str | None = None) -> dict[str, Any]:
        """Return sanitized stored analysis summaries or a single stored analysis record."""
        if analysis_id is None:
            records = self.list_analysis_records()
            payload: dict[str, Any] = {
                "count": len(records),
                "analyses": [
                    {
                        "analysis_id": rec.analysis_id,
                        "correlation_id": rec.correlation_id,
                        "tool_name": rec.tool_name,
                        "created_at": rec.created_at,
                        "source_file_name": Path(rec.source_file).name if rec.source_file else None,
                        "capture_id": rec.capture_id,
                        "severity": rec.response.severity.value,
                        "confidence": rec.response.confidence.value,
                        "finding_count": len(rec.response.findings),
                        "summary": rec.response.summary,
                    }
                    for rec in records
                ],
            }
            sanitized = redact_dict(payload)
            return sanitized if isinstance(sanitized, dict) else payload

        try:
            rec = self.get_analysis_record(analysis_id)
        except ValidationError as exc:
            return {
                "found": False,
                "error": self._evidence_service.build_error_response(exc).error,
            }

        clean_resp = self._evidence_service.normalize_response(rec.response)
        payload = {
            "found": True,
            "analysis_id": rec.analysis_id,
            "correlation_id": rec.correlation_id,
            "tool_name": rec.tool_name,
            "created_at": rec.created_at,
            "source_file_name": Path(rec.source_file).name if rec.source_file else None,
            "capture_id": rec.capture_id,
            "summary": clean_resp.summary,
            "severity": clean_resp.severity.value,
            "confidence": clean_resp.confidence.value,
            "findings": [f.model_dump(mode="json") for f in clean_resp.findings],
            "limitations": clean_resp.limitations,
            "recommendations": clean_resp.recommendations,
            "truncated": clean_resp.truncated,
        }
        sanitized = redact_dict(payload)
        return sanitized if isinstance(sanitized, dict) else payload

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def auto_start_monitoring_if_configured(self) -> Any:
        """Start continuous monitoring automatically on server boot when explicitly enabled."""
        if (
            not self._settings.auto_start_continuous_monitoring
            or not self._settings.enable_live_capture
            or not self._settings.buffer_enabled
            or not self._settings.allowed_capture_interfaces
        ):
            return None

        target: str | list[str] = (
            list(self._settings.continuous_monitoring_interfaces)
            if self._settings.continuous_monitoring_interfaces
            else "all"
        )
        try:
            status = self._continuous_monitor_manager.start_monitoring(
                target,
                authorized=True,
            )
            _LOGGER.info(
                "Auto-started continuous monitoring %s on %s (PID %s)",
                status.monitoring_id,
                status.interface,
                status.pid,
            )
            return status
        except Exception as exc:
            _LOGGER.warning("Auto-start continuous monitoring failed: %s", exc)
            return None

    def shutdown(self) -> list[CaptureSession]:
        """Terminate active live captures and continuous monitoring cleanly on shutdown."""
        stopped_sessions: list[CaptureSession] = []
        try:
            stopped_sessions = self._live_capture_manager.shutdown_all()
        finally:
            self._continuous_monitor_manager.shutdown()
        return stopped_sessions
