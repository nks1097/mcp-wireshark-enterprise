"""Temporal window slicing and orchestration over circular PCAP buffer segments."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import shutil
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp_wireshark_enterprise.analyzers import (
    AnomalyAnalyzer,
    CaptureAnalyzer,
    DnsAnalyzer,
    HttpAnalyzer,
    ProtocolAnalyzer,
    TcpAnalyzer,
    ThreatDetector,
    TlsAnalyzer,
    UdpAnalyzer,
)
from mcp_wireshark_enterprise.analyzers.protocol_analyzer import parse_protocol_hierarchy
from mcp_wireshark_enterprise.capture.circular_buffer import (
    CircularBufferManager,
    WindowSelectionResult,
)
from mcp_wireshark_enterprise.capture.continuous_monitor import ContinuousMonitorManager
from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.models.capture import ContinuousMonitoringStatus
from mcp_wireshark_enterprise.models.findings import (
    Confidence,
    EvidenceItem,
    Severity,
    ThreatFinding,
)
from mcp_wireshark_enterprise.security.audit import AuditLogger
from mcp_wireshark_enterprise.security.validation import (
    validate_ip_address,
    validate_limit_offset,
)
from mcp_wireshark_enterprise.services.correlation_service import CorrelationService
from mcp_wireshark_enterprise.services.evidence_service import EvidenceService
from mcp_wireshark_enterprise.utils.exceptions import (
    TSharkExecutionError,
    TSharkNotFoundError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger
from mcp_wireshark_enterprise.utils.subprocess_manager import run_command, sanitize_error_message
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_LOGGER = get_logger("services.temporal_service")

_MIN_WINDOW_MINUTES = 1
_MAX_WINDOW_MINUTES = 10080
_MAX_ALERT_HISTORY = 1000
_MAX_RECENT_RUNS = 50
_AUTO_ANALYZE_FRESHNESS_SECONDS = 30.0

_SUPPORTED_FOCUS_MODES: frozenset[str] = frozenset(
    {
        "all",
        "overview",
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

_SUPPORTED_CONNECTION_PROTOCOLS: frozenset[str] = frozenset({"all", "tcp", "udp"})

_VALID_SEVERITIES: frozenset[str] = frozenset(sev.value for sev in Severity)

_PCAP_MAGIC_HEADERS: frozenset[bytes] = frozenset(
    {
        b"\xa1\xb2\xc3\xd4",
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x4d\x3c\xb2\xa1",
        b"\x0a\x0d\x0d\x0a",
    }
)

_TRUNCATED_TAIL_MARKERS: tuple[str, ...] = (
    "cut short",
    "truncated",
    "premature end",
    "unexpected eof",
)


@dataclass(slots=True)
class _AlertRecord:
    """Stored alert entry emitted by temporal analysis runs."""

    finding: ThreatFinding
    recorded_at: datetime
    window_start: datetime
    window_end: datetime
    time_bounds: tuple[float, float] | None
    focus: str


@dataclass(slots=True)
class _TemporalRunRecord:
    """Metadata describing a completed temporal analysis run."""

    monotonic_ts: float
    minutes: int
    focus: str


@dataclass(slots=True)
class _WindowSliceContext:
    """Prepared temporary capture file and metadata for a requested time window."""

    selection: WindowSelectionResult
    monitor_status: ContinuousMonitoringStatus
    window_pcap: Path | None
    packet_count: int
    slices_produced: int
    merged_with_mergecap: bool
    truncated_tail_handled: bool
    extra_limitations: list[str] = field(default_factory=list)


def _validate_minutes(minutes: int) -> int:
    """Validate that ``minutes`` is an integer within [1, 10080]."""
    if (
        isinstance(minutes, bool)
        or not isinstance(minutes, int)
        or minutes < _MIN_WINDOW_MINUTES
        or minutes > _MAX_WINDOW_MINUTES
    ):
        raise ValidationError(
            f"minutes must be an integer between {_MIN_WINDOW_MINUTES} and {_MAX_WINDOW_MINUTES}.",
            details={
                "minutes": minutes,
                "minimum": _MIN_WINDOW_MINUTES,
                "maximum": _MAX_WINDOW_MINUTES,
            },
        )
    return minutes


def _validate_focus(focus: str) -> str:
    """Validate and normalize temporal analysis focus mode."""
    if not isinstance(focus, str) or not focus.strip():
        raise ValidationError("focus must be a non-empty string.")
    normalized = focus.strip().lower()
    if normalized not in _SUPPORTED_FOCUS_MODES:
        raise ValidationError(
            f"Unsupported focus '{focus}'. Supported values: {sorted(_SUPPORTED_FOCUS_MODES)}.",
            details={"focus": focus, "supported": sorted(_SUPPORTED_FOCUS_MODES)},
        )
    return normalized


def _validate_port(port: int) -> int:
    """Validate an optional TCP/UDP port number within [1, 65535]."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValidationError(
            f"port must be an integer between 1 and 65535, got {port!r}.",
            details={"port": port},
        )
    return port


def _validate_connection_protocol(protocol: str) -> str:
    """Validate connection filter protocol ('all', 'tcp', or 'udp')."""
    if not isinstance(protocol, str) or not protocol.strip():
        raise ValidationError("protocol must be a non-empty string.")
    normalized = protocol.strip().lower()
    if normalized not in _SUPPORTED_CONNECTION_PROTOCOLS:
        raise ValidationError(
            f"Unsupported protocol '{protocol}'. "
            f"Supported protocols: {sorted(_SUPPORTED_CONNECTION_PROTOCOLS)}.",
            details={"protocol": protocol},
        )
    return normalized


def _validate_min_severity(min_severity: str) -> Severity:
    """Validate optional minimum severity filter string."""
    if not isinstance(min_severity, str) or not min_severity.strip():
        raise ValidationError("min_severity must be a non-empty string.")
    normalized = min_severity.strip().lower()
    if normalized not in _VALID_SEVERITIES:
        raise ValidationError(
            f"Unsupported min_severity '{min_severity}'. "
            f"Supported severities: {sorted(_VALID_SEVERITIES)}.",
            details={"min_severity": min_severity},
        )
    return Severity(normalized)


def _has_valid_pcap_header(path: Path) -> bool:
    """Return True if ``path`` starts with a recognized PCAP or PCAPNG magic header."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    return len(magic) == 4 and magic in _PCAP_MAGIC_HEADERS


def _copy_file_shared(src: Path, dst: Path) -> None:
    """Copy capture bytes cleanly even when another process is actively writing on Windows."""
    with src.open("rb") as reader, dst.open("wb") as writer:
        shutil.copyfileobj(reader, writer, length=65536)


def _is_truncated_tail_error(stderr_text: str) -> bool:
    """Return True if TShark stderr reflects an active capture file truncated mid-packet."""
    lowered = stderr_text.lower()
    return any(marker in lowered for marker in _TRUNCATED_TAIL_MARKERS)


def _parse_iso_utc(timestamp: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    parsed = datetime.fromisoformat(timestamp)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _parse_epoch(raw: str | None) -> float | None:
    """Parse an epoch float string or ISO-8601 timestamp string into epoch seconds."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None
    with contextlib.suppress(ValueError):
        return float(text)
    with contextlib.suppress(ValueError):
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    return None


def _finding_time_bounds(finding: ThreatFinding) -> tuple[float, float] | None:
    """Extract earliest and latest epoch seconds from a finding's range or evidence."""
    epochs: list[float] = []
    if finding.timestamp_range is not None:
        for item in finding.timestamp_range:
            parsed = _parse_epoch(item)
            if parsed is not None:
                epochs.append(parsed)
    for ev in finding.evidence:
        parsed = _parse_epoch(ev.timestamp)
        if parsed is not None:
            epochs.append(parsed)
    if not epochs:
        return None
    return (min(epochs), max(epochs))


def _normalize_ip_for_compare(raw_ip: str) -> str:
    """Normalize an IP string for comparison while tolerating non-IP endpoint labels."""
    text = raw_ip.strip()
    if not text:
        return ""
    with contextlib.suppress(ValueError):
        return str(ipaddress.ip_address(text))
    return text


def _resolve_mergecap_path(runner: TSharkRunner) -> Path | None:
    """Locate ``mergecap`` next to ``tshark`` or on system PATH."""
    binary = "mergecap.exe" if os.name == "nt" else "mergecap"
    try:
        tshark_path = runner.resolve_tshark_path()
        sibling = tshark_path.parent / binary
        if sibling.is_file():
            return sibling
    except (TSharkNotFoundError, OSError) as exc:
        _LOGGER.debug("Could not resolve sibling mergecap next to tshark: %s", exc)
    which_found = shutil.which("mergecap")
    if which_found:
        return Path(which_found).resolve()
    return None


def _count_packets_in_slice(runner: TSharkRunner, pcap_path: Path) -> int:
    """Return packet count inside a sliced PCAP/PCAPNG file cleanly and fast."""
    if not pcap_path.is_file() or pcap_path.stat().st_size <= 0:
        return 0
    phs_res = runner.run_tshark(
        ["-r", str(pcap_path), "-n", "-q", "-z", "io,phs"],
        check=False,
    )
    hierarchy = parse_protocol_hierarchy(phs_res.stdout)
    if hierarchy:
        frames = int(hierarchy[0].get("frames", 0) or 0)
        if frames > 0:
            return frames

    # Fallback check for at least one frame if io,phs returned no frame summary
    probe = runner.run_tshark(
        ["-r", str(pcap_path), "-n", "-c", "1", "-T", "fields", "-e", "frame.number"],
        check=False,
    )
    lines = [line.strip() for line in probe.stdout.splitlines() if line.strip()]
    return len(lines)


class TemporalAnalysisService:
    """Analyzes bounded recent time windows over circular buffer capture segments."""

    def __init__(
        self,
        runner: TSharkRunner,
        settings: Settings,
        buffer_manager: CircularBufferManager,
        monitor_manager: ContinuousMonitorManager,
        *,
        correlation_service: CorrelationService | None = None,
        evidence_service: EvidenceService | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._runner = runner
        self._settings = settings
        self._buffer_manager = buffer_manager
        self._monitor_manager = monitor_manager
        self._evidence_service = evidence_service or EvidenceService()
        self._correlation_service = correlation_service or CorrelationService(
            runner=self._runner,
            settings=self._settings,
            evidence_service=self._evidence_service,
        )
        self._audit_logger = audit_logger or AuditLogger()

        self._capture_analyzer = CaptureAnalyzer(runner=self._runner, settings=self._settings)
        self._protocol_analyzer = ProtocolAnalyzer(runner=self._runner, settings=self._settings)
        self._dns_analyzer = DnsAnalyzer(runner=self._runner, settings=self._settings)
        self._tcp_analyzer = TcpAnalyzer(runner=self._runner, settings=self._settings)
        self._udp_analyzer = UdpAnalyzer(runner=self._runner, settings=self._settings)
        self._tls_analyzer = TlsAnalyzer(runner=self._runner, settings=self._settings)
        self._http_analyzer = HttpAnalyzer(runner=self._runner, settings=self._settings)
        self._anomaly_analyzer = AnomalyAnalyzer(runner=self._runner, settings=self._settings)
        self._threat_detector = ThreatDetector(runner=self._runner, settings=self._settings)

        self._alert_lock = threading.RLock()
        self._alert_history: deque[_AlertRecord] = deque(maxlen=_MAX_ALERT_HISTORY)
        self._recent_runs: deque[_TemporalRunRecord] = deque(maxlen=_MAX_RECENT_RUNS)

    @property
    def buffer_manager(self) -> CircularBufferManager:
        return self._buffer_manager

    @property
    def monitor_manager(self) -> ContinuousMonitorManager:
        return self._monitor_manager

    def _build_temporal_summary(
        self,
        selection: WindowSelectionResult,
        monitor_status: ContinuousMonitoringStatus,
        *,
        packet_count: int,
        slices_produced: int = 0,
        merged_with_mergecap: bool = False,
    ) -> dict[str, Any]:
        """Construct common temporal window metadata included in summaries."""
        return {
            "requested_minutes": selection.requested_minutes,
            "window_start": selection.window_start,
            "window_end": selection.window_end,
            "packet_count": packet_count,
            "actual_available_minutes": selection.actual_available_minutes,
            "has_sufficient_history": selection.has_sufficient_history,
            "partial_history_reason": selection.partial_history_reason,
            "earliest_available_timestamp": selection.earliest_available_timestamp,
            "latest_available_timestamp": selection.latest_available_timestamp,
            "files_selected": len(selection.selected_paths),
            "files_skipped": len(selection.skipped_incomplete_files),
            "slices_produced": slices_produced,
            "merged_with_mergecap": merged_with_mergecap,
            "monitoring_state": str(monitor_status.state),
        }

    def _collect_window_limitations(
        self,
        selection: WindowSelectionResult,
        extra_limitations: list[str] | None = None,
    ) -> list[str]:
        """Build explicit analytical limitations for partial history or slice handling."""
        limitations: list[str] = []
        if not selection.has_sufficient_history:
            if selection.partial_history_reason:
                limitations.append(selection.partial_history_reason)
            else:
                limitations.append(
                    f"Circular buffer covers only {selection.actual_available_minutes:.2f} "
                    f"of {selection.requested_minutes} requested minutes."
                )
        elif selection.partial_history_reason:
            limitations.append(selection.partial_history_reason)

        if selection.skipped_incomplete_files:
            limitations.append(
                f"Skipped {len(selection.skipped_incomplete_files)} empty or incomplete "
                "capture segment(s) during window selection."
            )
        if extra_limitations:
            limitations.extend(extra_limitations)
        return limitations

    @contextmanager
    def _open_window_capture(self, minutes: int) -> Iterator[_WindowSliceContext]:
        """Select, pin, snapshot-copy, slice, and optionally merge window capture files."""
        monitor_status = self._monitor_manager.get_status()
        active_file = self._monitor_manager.get_active_file()
        selection = self._buffer_manager.select_files_for_window(
            minutes,
            active_file=active_file,
        )

        if not selection.selected_paths:
            yield _WindowSliceContext(
                selection=selection,
                monitor_status=monitor_status,
                window_pcap=None,
                packet_count=0,
                slices_produced=0,
                merged_with_mergecap=False,
                truncated_tail_handled=False,
                extra_limitations=[],
            )
            return

        start_epoch = _parse_iso_utc(selection.window_start).timestamp()
        end_epoch = _parse_iso_utc(selection.window_end).timestamp()
        display_filter = (
            f"frame.time_epoch >= {start_epoch:.6f} && frame.time_epoch <= {end_epoch:.6f}"
        )

        with (
            self._buffer_manager.pin_files(selection.selected_paths),
            tempfile.TemporaryDirectory(prefix="mcp_wireshark_temporal_") as tmp_dir_str,
        ):
            tmp_dir = Path(tmp_dir_str)
            non_empty_slices: list[tuple[Path, int]] = []
            extra_limitations: list[str] = []
            truncated_tail_handled = False
            hard_slice_errors: list[str] = []

            for idx, raw_path in enumerate(selection.selected_paths):
                src_path = Path(raw_path)
                snap_suffix = src_path.suffix if src_path.suffix else ".pcapng"
                snap_path = tmp_dir / f"snap_{idx:04d}{snap_suffix}"
                slice_path = tmp_dir / f"slice_{idx:04d}.pcapng"

                try:
                    _copy_file_shared(src_path, snap_path)
                except OSError as exc:
                    _LOGGER.debug("Failed copying buffer file %s: %s", src_path.name, exc)
                    extra_limitations.append(
                        f"Could not read buffer segment '{src_path.name}' during window copy."
                    )
                    continue

                if (
                    not snap_path.is_file()
                    or snap_path.stat().st_size <= 0
                    or not _has_valid_pcap_header(snap_path)
                ):
                    extra_limitations.append(
                        f"Buffer segment '{src_path.name}' had an empty or invalid header."
                    )
                    continue

                res = self._runner.run_tshark(
                    [
                        "-r",
                        str(snap_path),
                        "-Y",
                        display_filter,
                        "-w",
                        str(slice_path),
                    ],
                    check=False,
                )

                slice_valid = (
                    slice_path.is_file()
                    and slice_path.stat().st_size > 0
                    and _has_valid_pcap_header(slice_path)
                )

                if res.returncode != 0:
                    if slice_valid:
                        pkt_count = _count_packets_in_slice(self._runner, slice_path)
                        if pkt_count > 0:
                            truncated_tail_handled = True
                            extra_limitations.append(
                                f"Segment '{src_path.name}' ended mid-packet during active "
                                "capture; complete packets inside the time window were retained."
                            )
                            non_empty_slices.append((slice_path, pkt_count))
                            continue
                    if _is_truncated_tail_error(res.stderr):
                        truncated_tail_handled = True
                        extra_limitations.append(
                            f"Active segment '{src_path.name}' had no complete packets in window."
                        )
                        continue
                    hard_slice_errors.append(
                        sanitize_error_message(res.stderr) or f"exit status {res.returncode}"
                    )
                    continue

                if not slice_valid:
                    continue

                pkt_count = _count_packets_in_slice(self._runner, slice_path)
                if pkt_count > 0:
                    non_empty_slices.append((slice_path, pkt_count))

            if hard_slice_errors and not non_empty_slices and not truncated_tail_handled:
                raise TSharkExecutionError(
                    "Failed to slice circular buffer capture files for temporal analysis.",
                    stderr_excerpt=hard_slice_errors[0],
                )
            if hard_slice_errors and non_empty_slices:
                extra_limitations.append(
                    f"{len(hard_slice_errors)} buffer segment(s) failed time-window slicing."
                )

            if not non_empty_slices:
                yield _WindowSliceContext(
                    selection=selection,
                    monitor_status=monitor_status,
                    window_pcap=None,
                    packet_count=0,
                    slices_produced=0,
                    merged_with_mergecap=False,
                    truncated_tail_handled=truncated_tail_handled,
                    extra_limitations=extra_limitations,
                )
                return

            if len(non_empty_slices) == 1:
                only_slice, only_count = non_empty_slices[0]
                yield _WindowSliceContext(
                    selection=selection,
                    monitor_status=monitor_status,
                    window_pcap=only_slice,
                    packet_count=only_count,
                    slices_produced=1,
                    merged_with_mergecap=False,
                    truncated_tail_handled=truncated_tail_handled,
                    extra_limitations=extra_limitations,
                )
                return

            mergecap_path = _resolve_mergecap_path(self._runner)
            merged_path = tmp_dir / "window_merged.pcapng"
            if mergecap_path is not None:
                merge_cmd = [
                    str(mergecap_path),
                    "-w",
                    str(merged_path),
                    *[str(slice_file) for slice_file, _ in non_empty_slices],
                ]
                merge_res = run_command(
                    merge_cmd,
                    timeout=self._settings.tshark_timeout_seconds,
                )
                if (
                    merge_res.returncode == 0
                    and merged_path.is_file()
                    and merged_path.stat().st_size > 0
                    and _has_valid_pcap_header(merged_path)
                ):
                    total_packets = sum(cnt for _, cnt in non_empty_slices)
                    yield _WindowSliceContext(
                        selection=selection,
                        monitor_status=monitor_status,
                        window_pcap=merged_path,
                        packet_count=total_packets,
                        slices_produced=len(non_empty_slices),
                        merged_with_mergecap=True,
                        truncated_tail_handled=truncated_tail_handled,
                        extra_limitations=extra_limitations,
                    )
                    return
                extra_limitations.append(
                    "mergecap failed to merge window slices; fell back to the primary segment."
                )
            else:
                extra_limitations.append(
                    "mergecap binary was not found; fell back to the primary buffer slice "
                    "within the requested window."
                )

            fallback_slice, fallback_count = max(
                non_empty_slices,
                key=lambda item: (item[1], item[0].name),
            )
            yield _WindowSliceContext(
                selection=selection,
                monitor_status=monitor_status,
                window_pcap=fallback_slice,
                packet_count=fallback_count,
                slices_produced=len(non_empty_slices),
                merged_with_mergecap=False,
                truncated_tail_handled=truncated_tail_handled,
                extra_limitations=extra_limitations,
            )

    def _record_alerts(
        self,
        findings: list[ThreatFinding],
        selection: WindowSelectionResult,
        *,
        focus: str,
    ) -> None:
        """Record findings in the thread-safe bounded alert history."""
        now = datetime.now(UTC)
        win_start = _parse_iso_utc(selection.window_start)
        win_end = _parse_iso_utc(selection.window_end)
        with self._alert_lock:
            for finding in findings:
                self._alert_history.append(
                    _AlertRecord(
                        finding=finding.model_copy(deep=True),
                        recorded_at=now,
                        window_start=win_start,
                        window_end=win_end,
                        time_bounds=_finding_time_bounds(finding),
                        focus=focus,
                    )
                )
            if focus == "all":
                self._recent_runs.append(
                    _TemporalRunRecord(
                        monotonic_ts=time.monotonic(),
                        minutes=selection.requested_minutes,
                        focus=focus,
                    )
                )

    def _has_fresh_full_run(self, minutes: int) -> bool:
        """Return True if a recent ``focus='all'`` temporal run covers ``minutes``."""
        now_mono = time.monotonic()
        with self._alert_lock:
            for run in reversed(self._recent_runs):
                if (now_mono - run.monotonic_ts) > _AUTO_ANALYZE_FRESHNESS_SECONDS:
                    break
                if run.focus == "all" and run.minutes >= minutes:
                    return True
        return False

    def _dispatch_focus_analyzer(
        self,
        window_pcap: Path,
        focus: str,
        *,
        correlation_id: str,
    ) -> ToolResponse:
        """Dispatch temporal capture slice to the requested existing analyzer/service."""
        dispatch: dict[str, Callable[[Path], ToolResponse]] = {
            "all": lambda p: self._correlation_service.correlate_network_threats(
                p, correlation_id=correlation_id
            ),
            "overview": self._capture_analyzer.analyze_capture,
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
        return dispatch[focus](window_pcap)

    def analyze_recent_traffic(
        self,
        minutes: int = 5,
        *,
        focus: str = "all",
    ) -> ToolResponse:
        """Analyze recent buffered network traffic over the trailing ``minutes`` window."""
        valid_minutes = _validate_minutes(minutes)
        valid_focus = _validate_focus(focus)
        correlation_id = str(uuid4())
        virtual_source = f"circular_buffer_window_{valid_minutes}m.pcapng"

        with self._open_window_capture(valid_minutes) as ctx:
            base_summary = self._build_temporal_summary(
                ctx.selection,
                ctx.monitor_status,
                packet_count=ctx.packet_count,
                slices_produced=ctx.slices_produced,
                merged_with_mergecap=ctx.merged_with_mergecap,
            )
            base_summary["focus"] = valid_focus

            limitations = self._collect_window_limitations(ctx.selection, ctx.extra_limitations)

            if ctx.window_pcap is None or ctx.packet_count == 0:
                limitations.append(
                    f"No packets in the circular buffer matched the requested "
                    f"{valid_minutes}-minute time window."
                )
                recommendations = (
                    [
                        (
                            "Start continuous monitoring on an allowlisted interface to populate "
                            "the circular buffer."
                        )
                    ]
                    if str(ctx.monitor_status.state) != "running"
                    else [
                        (
                            "Continuous monitoring is running; generate or wait for network "
                            "traffic and re-query."
                        )
                    ]
                )
                empty_resp = ToolResponse(
                    success=True,
                    correlation_id=correlation_id,
                    source_file=virtual_source,
                    summary=base_summary,
                    findings=[],
                    evidence=[],
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    limitations=limitations,
                    recommendations=recommendations,
                    data={
                        "window_metadata": base_summary,
                        "monitoring_status": ctx.monitor_status.model_dump(mode="json"),
                    },
                )
                normalized_empty = self._evidence_service.normalize_response(empty_resp)
                self._audit_logger.log_event(
                    "temporal_analysis_executed",
                    outcome="completed_empty",
                    correlation_id=correlation_id,
                    details={
                        "minutes": valid_minutes,
                        "focus": valid_focus,
                        "packet_count": 0,
                        "files_selected": len(ctx.selection.selected_paths),
                    },
                )
                return normalized_empty

            raw_resp = self._dispatch_focus_analyzer(
                ctx.window_pcap,
                valid_focus,
                correlation_id=correlation_id,
            )

            merged_summary = dict(raw_resp.summary)
            merged_data = dict(raw_resp.data)

            # Enrich focus="all" summary with CaptureAnalyzer protocol/volume overview
            if valid_focus == "all":
                capture_overview = (
                    merged_data.get("analyzer_summaries", {}).get("capture")
                    if isinstance(merged_data.get("analyzer_summaries"), dict)
                    else None
                )
                if not isinstance(capture_overview, dict):
                    cap_resp = self._capture_analyzer.analyze_capture(ctx.window_pcap)
                    capture_overview = cap_resp.summary
                    merged_data.setdefault(
                        "protocol_hierarchy", cap_resp.data.get("protocol_hierarchy", [])
                    )
                    merged_data.setdefault(
                        "top_ip_talkers", cap_resp.data.get("top_ip_talkers", [])
                    )
                    merged_data.setdefault("top_ports", cap_resp.data.get("top_ports", []))
                for key in (
                    "avg_packets_per_second",
                    "avg_bits_per_second",
                    "unique_ip_endpoints",
                    "anomalies_overview",
                    "leaf_protocols",
                    "data_size_bytes",
                    "capture_duration_seconds",
                ):
                    if key in capture_overview and key not in merged_summary:
                        merged_summary[key] = capture_overview[key]

            merged_summary.update(base_summary)
            if isinstance(merged_data.get("file_info"), dict):
                safe_file_info = dict(merged_data["file_info"])
                safe_file_info["file_name"] = virtual_source
                safe_file_info["file_path"] = virtual_source
                merged_data["file_info"] = safe_file_info
            merged_data["window_metadata"] = base_summary
            merged_data["monitoring_status"] = ctx.monitor_status.model_dump(mode="json")

            combined_limitations = [*limitations, *raw_resp.limitations]
            enriched = raw_resp.model_copy(
                update={
                    "correlation_id": correlation_id,
                    "source_file": virtual_source,
                    "summary": merged_summary,
                    "limitations": combined_limitations,
                    "data": merged_data,
                }
            )
            normalized = self._evidence_service.normalize_response(enriched, max_evidence=150)

            self._record_alerts(normalized.findings, ctx.selection, focus=valid_focus)
            self._audit_logger.log_event(
                "temporal_analysis_executed",
                outcome="completed",
                correlation_id=correlation_id,
                details={
                    "minutes": valid_minutes,
                    "focus": valid_focus,
                    "packet_count": ctx.packet_count,
                    "finding_count": len(normalized.findings),
                    "severity": str(normalized.severity),
                    "has_sufficient_history": ctx.selection.has_sufficient_history,
                },
            )
            return normalized

    def get_recent_network_connections(
        self,
        minutes: int = 5,
        *,
        ip_address: str | None = None,
        port: int | None = None,
        protocol: str = "all",
        limit: int | None = None,
    ) -> ToolResponse:
        """Return bounded recent network conversations filtered by IP, port, and protocol."""
        valid_minutes = _validate_minutes(minutes)
        clean_ip = validate_ip_address(ip_address) if ip_address is not None else None
        clean_port = _validate_port(port) if port is not None else None
        clean_protocol = _validate_connection_protocol(protocol)
        clean_limit = (
            validate_limit_offset(limit, max_limit=5000)[0]
            if limit is not None
            else self._settings.max_packet_results
        )

        correlation_id = str(uuid4())
        virtual_source = f"circular_buffer_window_{valid_minutes}m.pcapng"

        with self._open_window_capture(valid_minutes) as ctx:
            base_summary = self._build_temporal_summary(
                ctx.selection,
                ctx.monitor_status,
                packet_count=ctx.packet_count,
                slices_produced=ctx.slices_produced,
                merged_with_mergecap=ctx.merged_with_mergecap,
            )
            base_summary.update(
                {
                    "protocol_filter": clean_protocol,
                    "ip_filter": clean_ip,
                    "port_filter": clean_port,
                }
            )
            limitations = self._collect_window_limitations(ctx.selection, ctx.extra_limitations)

            if ctx.window_pcap is None or ctx.packet_count == 0:
                base_summary.update(
                    {
                        "total_conversations": 0,
                        "returned_conversations": 0,
                    }
                )
                limitations.append(
                    f"No packets in the circular buffer matched the requested "
                    f"{valid_minutes}-minute time window."
                )
                empty_resp = ToolResponse(
                    success=True,
                    correlation_id=correlation_id,
                    source_file=virtual_source,
                    summary=base_summary,
                    findings=[],
                    evidence=[],
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    limitations=limitations,
                    recommendations=[
                        (
                            "Ensure continuous monitoring is active or wait for traffic before "
                            "querying."
                        )
                    ],
                    truncated=False,
                    data={
                        "connections": [],
                        "conversations": [],
                        "total_count": 0,
                        "window_metadata": base_summary,
                    },
                )
                return self._evidence_service.normalize_response(empty_resp)

            extract_limit = (
                self._settings.max_packet_results
                if (clean_ip is not None or clean_port is not None)
                else min(clean_limit, self._settings.max_packet_results)
            )
            conv_resp = self._protocol_analyzer.get_conversations(
                ctx.window_pcap,
                protocol=clean_protocol,
                limit=extract_limit,
            )

            raw_conversations = conv_resp.data.get("conversations", [])
            enriched_conns: list[dict[str, Any]] = []
            for item in raw_conversations:
                if not isinstance(item, dict):
                    continue
                src_ip = str(item.get("address_a") or "")
                dst_ip = str(item.get("address_b") or "")
                src_port = item.get("port_a")
                dst_port = item.get("port_b")

                if clean_ip is not None:
                    src_norm = _normalize_ip_for_compare(src_ip)
                    dst_norm = _normalize_ip_for_compare(dst_ip)
                    if src_norm != clean_ip and dst_norm != clean_ip:
                        continue

                if clean_port is not None and src_port != clean_port and dst_port != clean_port:
                    continue

                conn_entry = dict(item)
                conn_entry["source_ip"] = src_ip
                conn_entry["destination_ip"] = dst_ip
                conn_entry["source_port"] = src_port
                conn_entry["destination_port"] = dst_port
                enriched_conns.append(conn_entry)

            total_matching = len(enriched_conns)
            bounded = enriched_conns[:clean_limit]
            truncated = conv_resp.truncated or total_matching > clean_limit

            evidence = [
                EvidenceItem(
                    source=f"Temporal connections ({conn.get('protocol', clean_protocol)})",
                    summary=(
                        f"{str(conn.get('protocol', '')).upper()} "
                        f"{conn.get('endpoint_a')} <-> {conn.get('endpoint_b')}: "
                        f"{conn.get('total_frames', 0)} frames, {conn.get('total_bytes', 0)} bytes."
                    ),
                    fields=conn,
                )
                for conn in bounded[:10]
            ]

            base_summary.update(
                {
                    "total_conversations": total_matching,
                    "returned_conversations": len(bounded),
                    "counts_by_protocol": conv_resp.summary.get("counts_by_protocol", {}),
                }
            )
            combined_limitations = [*limitations, *conv_resp.limitations]
            resp = ToolResponse(
                success=True,
                correlation_id=correlation_id,
                source_file=virtual_source,
                summary=base_summary,
                findings=[],
                evidence=evidence,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                limitations=combined_limitations,
                recommendations=list(conv_resp.recommendations),
                truncated=truncated,
                data={
                    "connections": bounded,
                    "conversations": bounded,
                    "total_count": total_matching,
                    "window_metadata": base_summary,
                },
            )
            normalized = self._evidence_service.normalize_response(resp)
            self._audit_logger.log_event(
                "temporal_analysis_executed",
                outcome="connections_queried",
                correlation_id=correlation_id,
                details={
                    "minutes": valid_minutes,
                    "protocol": clean_protocol,
                    "ip_filtered": clean_ip is not None,
                    "port_filtered": clean_port is not None,
                    "returned_conversations": len(bounded),
                },
            )
            return normalized

    def get_recent_network_alerts(
        self,
        minutes: int = 15,
        *,
        min_severity: str | None = None,
        auto_analyze: bool = True,
    ) -> ToolResponse:
        """Retrieve deduplicated recent security alerts within the trailing ``minutes`` window."""
        valid_minutes = _validate_minutes(minutes)
        min_sev = _validate_min_severity(min_severity) if min_severity is not None else None
        correlation_id = str(uuid4())
        virtual_source = f"circular_buffer_alerts_{valid_minutes}m.pcapng"

        active_file = self._monitor_manager.get_active_file()
        selection = self._buffer_manager.select_files_for_window(
            valid_minutes,
            active_file=active_file,
        )
        monitor_status = self._monitor_manager.get_status()

        auto_analyzed = False
        auto_analyze_limitations: list[str] = []
        if (
            auto_analyze
            and selection.selected_paths
            and not self._has_fresh_full_run(valid_minutes)
        ):
            analysis_resp = self.analyze_recent_traffic(valid_minutes, focus="all")
            auto_analyzed = True
            auto_analyze_limitations.extend(analysis_resp.limitations)

        # Re-read selection/status if auto_analyze ran, or keep current snapshot
        req_end_dt = datetime.now(UTC)
        req_start_dt = req_end_dt - timedelta(minutes=valid_minutes)
        req_start_epoch = req_start_dt.timestamp()
        req_end_epoch = req_end_dt.timestamp()

        matched_findings: list[ThreatFinding] = []
        with self._alert_lock:
            for rec in self._alert_history:
                in_window = False
                if rec.time_bounds is not None:
                    b_start, b_end = rec.time_bounds
                    in_window = b_end >= req_start_epoch and b_start <= req_end_epoch
                else:
                    in_window = (
                        rec.recorded_at >= req_start_dt
                        and rec.window_end >= req_start_dt
                        and rec.window_start <= req_end_dt
                    )

                if not in_window:
                    continue
                if min_sev is not None and rec.finding.severity.rank < min_sev.rank:
                    continue
                matched_findings.append(rec.finding.model_copy(deep=True))

        deduped_findings = self._evidence_service.deduplicate_findings(matched_findings)
        severity_counts: dict[str, int] = {sev.value: 0 for sev in Severity}
        for finding in deduped_findings:
            severity_counts[finding.severity.value] += 1

        overall_severity = self._evidence_service.compute_overall_severity(deduped_findings)
        overall_confidence = (
            self._evidence_service.compute_overall_confidence(deduped_findings)
            if deduped_findings
            else Confidence.HIGH
        )

        limitations = self._collect_window_limitations(selection, auto_analyze_limitations)
        if not selection.selected_paths and not deduped_findings:
            limitations.append(
                f"No buffered capture files cover the requested {valid_minutes}-minute window."
            )

        summary: dict[str, Any] = {
            "requested_minutes": valid_minutes,
            "window_start": selection.window_start,
            "window_end": selection.window_end,
            "actual_available_minutes": selection.actual_available_minutes,
            "has_sufficient_history": selection.has_sufficient_history,
            "partial_history_reason": selection.partial_history_reason,
            "files_selected": len(selection.selected_paths),
            "files_skipped": len(selection.skipped_incomplete_files),
            "monitoring_state": str(monitor_status.state),
            "min_severity": min_sev.value if min_sev is not None else None,
            "auto_analyzed": auto_analyzed,
            "total_alerts": len(deduped_findings),
            "severity_breakdown": severity_counts,
        }

        recommendations = (
            ["Prioritize critical/high alerts and correlate affected hosts against endpoint logs."]
            if deduped_findings
            else ["No alerts matched the requested window and severity threshold."]
        )

        evidence = self._evidence_service.deduplicate_evidence(
            [ev for f in deduped_findings for ev in f.evidence],
            max_items=100,
        )

        resp = ToolResponse(
            success=True,
            correlation_id=correlation_id,
            source_file=virtual_source,
            summary=summary,
            findings=deduped_findings,
            evidence=evidence,
            severity=overall_severity,
            confidence=overall_confidence,
            limitations=limitations,
            recommendations=recommendations,
            data={
                "alerts": [f.model_dump(mode="json") for f in deduped_findings],
                "severity_breakdown": severity_counts,
                "window_metadata": summary,
            },
        )
        normalized = self._evidence_service.normalize_response(resp, max_evidence=100)
        self._audit_logger.log_event(
            "temporal_analysis_executed",
            outcome="alerts_queried",
            correlation_id=correlation_id,
            details={
                "minutes": valid_minutes,
                "min_severity": min_sev.value if min_sev is not None else None,
                "auto_analyzed": auto_analyzed,
                "total_alerts": len(normalized.findings),
            },
        )
        return normalized
