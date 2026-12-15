"""Unit tests for configuration and environment loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError as PydanticValidationError

from mcp_wireshark_enterprise.config import (
    Settings,
    _parse_str_list,
    get_settings,
    reset_settings_cache,
)


def test_safe_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default Settings keep live capture disabled and interface allowlist empty."""
    for var in (
        "ENABLE_LIVE_CAPTURE",
        "ALLOWED_CAPTURE_INTERFACES",
        "PCAP_ALLOWED_DIRECTORIES",
        "OUTPUT_ALLOWED_DIRECTORY",
        "LOG_LEVEL",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = Settings(_env_file=None)
    assert settings.enable_live_capture is False
    assert settings.allowed_capture_interfaces == []
    assert settings.pcap_allowed_directories == ["./captures"]
    assert settings.output_allowed_directory == "./reports"
    assert settings.tshark_timeout_seconds == 30
    assert settings.max_packet_results == 200
    assert settings.max_capture_duration_seconds == 60
    assert settings.max_capture_packets == 10000
    assert settings.max_capture_file_size_mb == 50
    assert settings.max_concurrent_captures == 1
    assert settings.log_level == "INFO"


def test_parse_str_list_variants() -> None:
    """_parse_str_list supports None, empty strings, CSV, JSON arrays, and sequences."""
    assert _parse_str_list(None) == []
    assert _parse_str_list("   ") == []
    assert _parse_str_list("eth0, wlan0 , , lo") == ["eth0", "wlan0", "lo"]
    assert _parse_str_list('["/pcaps/a", " /pcaps/b "]') == ["/pcaps/a", "/pcaps/b"]
    assert _parse_str_list(("a", " b ", "")) == ["a", "b"]

    with pytest.raises(json.JSONDecodeError):
        _parse_str_list("[not-valid-json")

    with pytest.raises(ValueError, match="Unsupported value type"):
        _parse_str_list(12345)


def test_env_loading_comma_and_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Settings loads comma-separated and JSON list env vars and normalizes values."""
    dir_a = tmp_path / "pcaps_a"
    dir_b = tmp_path / "pcaps_b"
    out_dir = tmp_path / "out"

    monkeypatch.setenv("PCAP_ALLOWED_DIRECTORIES", f"{dir_a}, {dir_b}")
    monkeypatch.setenv("ALLOWED_CAPTURE_INTERFACES", '["eth0", "1"]')
    monkeypatch.setenv("OUTPUT_ALLOWED_DIRECTORY", str(out_dir))
    monkeypatch.setenv("ENABLE_LIVE_CAPTURE", "true")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("TSHARK_PATH", "   ")

    settings = Settings(_env_file=None)
    assert settings.enable_live_capture is True
    assert settings.allowed_capture_interfaces == ["eth0", "1"]
    assert settings.pcap_allowed_directories == [str(dir_a), str(dir_b)]
    assert settings.log_level == "DEBUG"
    assert settings.tshark_path is None
    assert settings.resolved_pcap_allowed_directories() == [dir_a.resolve(), dir_b.resolve()]
    assert settings.resolved_output_directory() == out_dir.resolve()


def test_dotenv_file_parsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings parses a `.env` file properly when env vars are unset."""
    monkeypatch.delenv("ENABLE_LIVE_CAPTURE", raising=False)
    monkeypatch.delenv("ALLOWED_CAPTURE_INTERFACES", raising=False)
    monkeypatch.delenv("PCAP_ALLOWED_DIRECTORIES", raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "ENABLE_LIVE_CAPTURE=false",
                'PCAP_ALLOWED_DIRECTORIES=["./cap1", "./cap2"]',
                "ALLOWED_CAPTURE_INTERFACES=eth0,eth1",
                "PORT_SCAN_PORT_THRESHOLD=25",
                "DNS_ENTROPY_THRESHOLD=3.8",
            ]
        ),
        encoding="utf-8",
    )

    settings = Settings(_env_file=env_file)
    assert settings.enable_live_capture is False
    assert settings.pcap_allowed_directories == ["./cap1", "./cap2"]
    assert settings.allowed_capture_interfaces == ["eth0", "eth1"]
    assert settings.port_scan_port_threshold == 25
    assert settings.dns_entropy_threshold == pytest.approx(3.8)


def test_invalid_bounds_raise_validation_error() -> None:
    """Out-of-range numeric settings and invalid log levels are rejected."""
    with pytest.raises(PydanticValidationError):
        Settings(_env_file=None, tshark_timeout_seconds=0)
    with pytest.raises(PydanticValidationError):
        Settings(_env_file=None, log_level="TRACE")  # type: ignore[arg-type]


def test_settings_cache_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_settings caches until reset_settings_cache is called."""
    reset_settings_cache()
    monkeypatch.setenv("PORT_SCAN_PORT_THRESHOLD", "33")
    first = get_settings()
    assert first.port_scan_port_threshold == 33

    monkeypatch.setenv("PORT_SCAN_PORT_THRESHOLD", "44")
    second = get_settings()
    assert second is first

    reset_settings_cache()
    third = get_settings()
    assert third.port_scan_port_threshold == 44
