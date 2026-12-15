"""Configuration management for MCP Wireshark Enterprise."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


def _parse_str_list(value: Any) -> list[str]:
    """Parse comma-separated strings, JSON arrays, or sequences into a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if not isinstance(parsed, list):
                raise ValueError("JSON list expected for string list setting.")
            return [str(item).strip() for item in parsed if str(item).strip()]
        return [item.strip() for item in stripped.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError(f"Unsupported value type for list[str] setting: {type(value).__name__}")


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # TShark & Subprocess execution
    tshark_path: str | None = Field(
        default=None,
        description="Optional explicit path to the tshark executable.",
    )
    tshark_timeout_seconds: int = Field(
        default=30,
        ge=1,
        le=600,
        description="Subprocess timeout in seconds for tshark analysis commands.",
    )
    max_stdout_bytes: int = Field(
        default=10_485_760,
        ge=1024,
        le=104_857_600,
        description="Maximum bytes buffered from tshark stdout per invocation.",
    )
    max_packet_results: int = Field(
        default=200,
        ge=1,
        le=5000,
        description="Maximum packets returned in detailed packet inspection responses.",
    )

    # Filesystem & Path Guardrails
    pcap_allowed_directories: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["./captures"],
        description="Allowed directories for reading PCAP/PCAPNG files.",
    )
    output_allowed_directory: str = Field(
        default="./reports",
        description="Allowed directory for writing reports and capture artifacts.",
    )
    max_pcap_file_size_mb: int = Field(
        default=500,
        ge=1,
        le=10240,
        description="Maximum allowed PCAP/PCAPNG file size in MB.",
    )
    retention_days: int = Field(
        default=7,
        ge=1,
        le=365,
        description="Retention period in days for temporary capture and report files.",
    )

    # Live Capture Guardrails (disabled by default)
    enable_live_capture: bool = Field(
        default=False,
        description="Must be explicitly true to permit live packet capture.",
    )
    allowed_capture_interfaces: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description="Explicit allowlist of capture interface names/IDs.",
    )
    max_capture_duration_seconds: int = Field(
        default=60,
        ge=1,
        le=3600,
        description="Hard upper bound on live capture duration in seconds.",
    )
    max_capture_file_size_mb: int = Field(
        default=50,
        ge=1,
        le=1024,
        description="Hard upper bound on live capture file size in MB.",
    )
    max_capture_packets: int = Field(
        default=10000,
        ge=1,
        le=1_000_000,
        description="Hard upper bound on packet count for a live capture session.",
    )
    max_concurrent_captures: int = Field(
        default=1,
        ge=1,
        le=10,
        description="Maximum simultaneous live capture sessions.",
    )

    # Continuous Monitoring & Circular PCAP Buffer
    buffer_enabled: bool = Field(
        default=True,
        description="Enable circular PCAP ring-buffer management for continuous monitoring.",
    )
    buffer_directory: str = Field(
        default="./buffer",
        description="Directory where circular-buffer PCAP/PCAPNG segments are stored.",
    )
    buffer_retention_minutes: int = Field(
        default=60,
        ge=1,
        le=10080,
        description="Retention window in minutes for circular-buffer capture files.",
    )
    buffer_rotation_seconds: int = Field(
        default=60,
        ge=5,
        le=3600,
        description="Rotation interval in seconds for circular-buffer capture segments.",
    )
    buffer_max_size_mb: int = Field(
        default=2048,
        ge=10,
        le=102400,
        description="Maximum total disk size in MB for circular-buffer capture files.",
    )
    buffer_max_files: int = Field(
        default=120,
        ge=2,
        le=10000,
        description="Maximum number of rotating ring-buffer files retained on disk.",
    )
    continuous_monitoring_max_restarts: int = Field(
        default=3,
        ge=0,
        le=20,
        description="Maximum automatic restart attempts on unexpected monitoring failure.",
    )
    auto_start_continuous_monitoring: bool = Field(
        default=False,
        description=(
            "Automatically start continuous ring-buffer monitoring on server startup when "
            "ENABLE_LIVE_CAPTURE=true, BUFFER_ENABLED=true, and ALLOWED_CAPTURE_INTERFACES is set."
        ),
    )
    continuous_monitoring_interfaces: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        description=(
            "Target interfaces for automatic continuous monitoring startup (supports '*' / 'all' "
            "for all allowlisted interfaces; defaults to all allowlisted interfaces when empty)."
        ),
    )

    # Logging
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Logging level emitted strictly to STDERR.",
    )

    # Threat Hunting & Detection Thresholds
    port_scan_port_threshold: int = Field(
        default=20,
        ge=2,
        description="Distinct destination ports from one source to flag port scanning.",
    )
    dns_entropy_threshold: float = Field(
        default=3.5,
        ge=0.0,
        le=8.0,
        description="Minimum Shannon entropy for DNS subdomains to flag potential tunneling.",
    )
    beacon_jitter_threshold: float = Field(
        default=0.20,
        ge=0.0,
        le=1.0,
        description="Maximum jitter ratio (std/mean) to flag periodic C2 beaconing.",
    )
    exfil_bytes_threshold: int = Field(
        default=1_048_576,
        ge=1024,
        description="Outbound byte volume threshold for potential data exfiltration.",
    )
    dos_pps_threshold: int = Field(
        default=100,
        ge=1,
        description="Packets-per-second threshold for DoS/flood burst detection.",
    )
    lateral_movement_host_threshold: int = Field(
        default=5,
        ge=2,
        description="Distinct internal destination hosts on admin ports to flag lateral movement.",
    )

    @field_validator("tshark_path", mode="before")
    @classmethod
    def _normalize_optional_str(cls, value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @field_validator(
        "pcap_allowed_directories",
        "allowed_capture_interfaces",
        "continuous_monitoring_interfaces",
        mode="before",
    )
    @classmethod
    def _validate_str_list(cls, value: Any) -> list[str]:
        return _parse_str_list(value)

    @field_validator("buffer_directory", mode="before")
    @classmethod
    def _validate_buffer_directory(cls, value: Any) -> str:
        if value is None:
            return "./buffer"
        text = str(value).strip()
        if not text:
            raise ValueError("buffer_directory must not be empty.")
        return text

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: Any) -> str:
        return str(value).strip().upper() if value is not None else "INFO"

    def resolved_pcap_allowed_directories(self) -> list[Path]:
        """Return resolved filesystem Paths for allowed PCAP directories."""
        return [
            Path(directory).expanduser().resolve() for directory in self.pcap_allowed_directories
        ]

    def resolved_output_directory(self) -> Path:
        """Return resolved filesystem Path for the allowed output directory."""
        return Path(self.output_allowed_directory).expanduser().resolve()

    def resolved_buffer_directory(self) -> Path:
        """Return resolved filesystem Path for the circular capture buffer directory."""
        return Path(self.buffer_directory).expanduser().resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


def reset_settings_cache() -> None:
    """Clear the cached Settings instance (primarily for testing)."""
    get_settings.cache_clear()
