"""Unit tests for analyzer helpers, AnalysisService store, and server wiring."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_wireshark_enterprise.analyzers.anomaly_analyzer import _compute_z_outliers
from mcp_wireshark_enterprise.analyzers.dns_analyzer import _base_domain, _leftmost_subdomain
from mcp_wireshark_enterprise.analyzers.protocol_analyzer import (
    classify_ip,
    extract_ips,
    is_internal_ip,
    is_truthy_flag,
    parse_tshark_float,
    parse_tshark_int,
    parse_tshark_size_bytes,
    shannon_entropy,
    split_multi_value,
)
from mcp_wireshark_enterprise.config import Settings
from mcp_wireshark_enterprise.models.analysis import ToolResponse
from mcp_wireshark_enterprise.server import create_mcp_server, create_server
from mcp_wireshark_enterprise.services.analysis_service import (
    AnalysisService,
    _validate_generic_indicator,
)
from mcp_wireshark_enterprise.utils.exceptions import ValidationError
from mcp_wireshark_enterprise.utils.logger import (
    StructuredStderrFormatter,
    redact_dict,
    redact_sensitive_data,
)


def test_shannon_entropy_and_domain_helpers() -> None:
    """Shannon entropy and domain label helpers behave accurately."""
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaa") == 0.0
    high = shannon_entropy("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    assert high > 3.5

    assert _base_domain("a.b.tunnel.example.invalid.") == "example.invalid"
    assert _leftmost_subdomain("a.b.tunnel.example.invalid.") == "a.b.tunnel"
    assert _leftmost_subdomain("example.com") == ""


def test_protocol_parsing_and_ip_classification_helpers() -> None:
    """Numeric parsing, flags, multi-values, and IP classification work across variants."""
    assert parse_tshark_float("1,25") == pytest.approx(1.25)
    assert parse_tshark_float("1,234.5") == pytest.approx(1234.5)
    assert parse_tshark_float("bad", -1.0) == -1.0

    assert parse_tshark_int("0x10") == 16
    assert parse_tshark_int("42, 43") == 42
    assert parse_tshark_int("bad", 9) == 9

    assert parse_tshark_size_bytes("1050 bytes") == 1050
    assert parse_tshark_size_bytes("2 KiB") == 2048

    assert is_truthy_flag("1") is True
    assert is_truthy_flag("True") is True
    assert is_truthy_flag("0") is False
    assert split_multi_value("a, b, ") == ["a", "b"]

    assert extract_ips({"ip.src": "10.0.0.1,10.0.0.2", "ip.dst": "1.1.1.1"}) == (
        "10.0.0.1",
        "1.1.1.1",
    )
    assert is_internal_ip("192.168.10.10") is True
    assert is_internal_ip("198.51.100.10") is False
    assert classify_ip("198.51.100.10")["scope"] == "documentation_test_net"
    assert classify_ip("not-an-ip")["valid"] is False
    assert classify_ip("127.0.0.1")["scope"] == "loopback"
    assert classify_ip("169.254.1.1")["scope"] == "link_local"
    assert classify_ip("224.0.0.1")["scope"] == "multicast"
    assert classify_ip("8.8.8.8")["scope"] == "public"


def test_z_score_outliers() -> None:
    """Population z-score outlier detection requires >=3 samples and flags sharp spikes."""
    assert _compute_z_outliers({"a": 1.0, "b": 2.0}) == []
    assert _compute_z_outliers({"a": 5.0, "b": 5.0, "c": 5.0}) == []
    outliers = _compute_z_outliers(
        {"h1": 10.0, "h2": 11.0, "h3": 10.0, "h4": 12.0, "h5": 11.0, "h6": 200.0},
        z_threshold=2.0,
    )
    assert len(outliers) == 1
    assert outliers[0]["key"] == "h6"


def test_redaction_and_structured_stderr_formatter() -> None:
    """Redaction masks Authorization, Cookie, X-API-Key, passwords, and log lines."""
    sample = (
        "Authorization: Bearer secret-token-123\n"
        "Cookie: sessionid=xyz987\n"
        "X-API-Key: synthetic-key-9999\n"
        "GET /login?password=hunter2&token=abc123"
    )
    redacted = redact_sensitive_data(sample)
    for secret in ("secret-token-123", "xyz987", "synthetic-key-9999", "hunter2", "abc123"):
        assert secret not in redacted
    assert "[REDACTED]" in redacted

    d = redact_dict({"Authorization": "Bearer abc", "nested": [{"x-api-key": "k999"}]})
    assert d["Authorization"] == "[REDACTED]"
    assert d["nested"][0]["x-api-key"] == "[REDACTED]"

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(StructuredStderrFormatter())
    logger = logging.getLogger("test_redaction_logger")
    logger.handlers = [handler]
    logger.setLevel(logging.INFO)
    logger.info(
        "Header Authorization: Bearer secret-token-123",
        extra={"extra_fields": {"Cookie": "sessionid=xyz987"}},
    )
    output = stream.getvalue()
    assert "secret-token-123" not in output
    assert "xyz987" not in output
    parsed = json.loads(output)
    assert parsed["context"]["Cookie"] == "[REDACTED]"


def test_validate_generic_indicator_and_record_store(test_settings: Settings) -> None:
    """_validate_generic_indicator validates IOC types and AnalysisService bounds records."""
    assert _validate_generic_indicator("192.168.10.10", "ip") == ("192.168.10.10", "ip")
    assert _validate_generic_indicator("80", "port") == ("80", "port")
    assert _validate_generic_indicator("/api/v1", "uri") == ("/api/v1", "uri")

    with pytest.raises(ValidationError):
        _validate_generic_indicator("99999", "port")
    with pytest.raises(ValidationError):
        _validate_generic_indicator("bad\x00val", None)
    with pytest.raises(ValidationError):
        _validate_generic_indicator("abc", "unsupported_type")

    svc = AnalysisService(settings=test_settings, runner=MagicMock(), max_records=2)
    r1 = ToolResponse(summary={"n": 1})
    r2 = ToolResponse(summary={"n": 2})
    r3 = ToolResponse(summary={"n": 3})
    svc._store_record("t1", r1, parameters={"Authorization": "Bearer secret-abc"})
    svc._store_record("t2", r2)
    svc._store_record("t3", r3)

    listed = svc.list_analysis_records()
    assert len(listed) == 2
    assert listed[0].analysis_id == r3.analysis_id
    with pytest.raises(ValidationError):
        svc.get_analysis_record(r1.analysis_id)


def test_create_server_registers_39_tools_4_resources_5_prompts(
    test_settings: Settings,
) -> None:
    """create_server wires all 39 tools, 4 resources, and 5 prompts cleanly."""
    assert create_mcp_server is create_server
    mcp, service = create_server(settings=test_settings)
    assert isinstance(service, AnalysisService)
    # FastMCP internal registries expose tool/resource/prompt counts
    tools = mcp._tool_manager.list_tools()
    tool_names = {tool.name for tool in tools}
    assert len(tools) == 39
    assert {
        "start_continuous_monitoring",
        "stop_continuous_monitoring",
        "get_monitoring_status",
        "analyze_recent_traffic",
        "get_recent_network_connections",
        "get_recent_network_alerts",
    }.issubset(tool_names)
    assert len(mcp._resource_manager.list_resources()) == 4
    assert len(mcp._prompt_manager.list_prompts()) == 5
    # Sanitized resource payloads work without touching disk
    caps = service.get_capabilities_resource()
    assert caps["service"] == "mcp-wireshark-enterprise"
    assert caps["live_capture_enabled"] is False
    assert caps["total_tools"] == 39
    assert sum(caps["tool_groups"].values()) == 39
    assert service.get_sessions_resource()["active_capture_count"] == 0
    assert service.get_analysis_resource()["count"] == 0
    assert service.get_analysis_resource(analysis_id="not-a-uuid")["found"] is False

    # Cover get_analysis_resource with an actual stored record
    svc = AnalysisService(settings=test_settings, runner=MagicMock(), max_records=5)
    rec_resp = ToolResponse(summary={"ok": True})
    svc._store_record("get_tshark_version", rec_resp)
    found_res = svc.get_analysis_resource(analysis_id=rec_resp.analysis_id)
    assert found_res["found"] is True
    assert found_res["analysis_id"] == rec_resp.analysis_id
    assert svc.get_analysis_resource()["count"] == 1
    assert Path(test_settings.resolved_output_directory()).name == "allowed_outputs"
