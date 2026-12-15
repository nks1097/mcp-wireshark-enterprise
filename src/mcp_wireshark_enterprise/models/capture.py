"""Pydantic models for live packet capture interfaces, limits, and session state."""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


class CaptureInterface(BaseModel):
    """Represents a local network interface discovered via TShark/Dumpcap."""

    index: int = Field(..., ge=1)
    name: str
    description: str = ""
    is_loopback: bool = False
    is_virtual: bool = False
    allowlisted: bool = False


class CaptureSessionState(StrEnum):
    """Lifecycle states for a managed live capture session."""

    PENDING = "pending"
    RUNNING = "running"
    STOPPED = "stopped"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"


class CaptureLimits(BaseModel):
    """Configured safety boundaries enforced for live captures."""

    max_duration_seconds: int = Field(..., ge=1)
    max_file_size_mb: int = Field(..., ge=1)
    max_packets: int = Field(..., ge=1)
    max_concurrent_captures: int = Field(..., ge=1)


class CaptureSession(BaseModel):
    """Metadata and status of an active or historical live capture session."""

    capture_id: str = Field(default_factory=lambda: str(uuid4()))
    interface: str
    state: CaptureSessionState = CaptureSessionState.PENDING
    output_file: str
    capture_filter: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    duration_limit_seconds: int = Field(..., ge=1)
    packet_limit: int = Field(..., ge=1)
    file_size_limit_mb: int = Field(..., ge=1)
    packets_captured: int | None = None
    file_size_bytes: int | None = None
    pid: int | None = None
    error_message: str | None = None


class MonitoringState(StrEnum):
    """Lifecycle states for a continuous monitoring background session."""

    IDLE = "idle"
    RUNNING = "running"
    RECOVERING = "recovering"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


class BufferFileEntry(BaseModel):
    """Metadata for a single rotating PCAP/PCAPNG file inside the circular buffer."""

    file_path: str
    filename: str
    size_bytes: int = Field(..., ge=0)
    created_at: str
    modified_at: str
    start_timestamp: str | None = None
    end_timestamp: str | None = None
    packet_count: int | None = Field(default=None, ge=0)
    in_use: bool = False


class BufferStatus(BaseModel):
    """Summary of circular PCAP buffer capacity, retention, and temporal coverage."""

    enabled: bool
    directory: str
    total_files: int = Field(..., ge=0)
    total_size_bytes: int = Field(..., ge=0)
    max_size_mb: int = Field(..., ge=0)
    max_files: int = Field(..., ge=0)
    retention_minutes: int = Field(..., ge=0)
    rotation_seconds: int = Field(..., ge=0)
    oldest_timestamp: str | None = None
    newest_timestamp: str | None = None
    coverage_minutes: float = Field(default=0.0, ge=0.0)


class ContinuousMonitoringStatus(BaseModel):
    """Status snapshot of continuous network monitoring and its circular buffer."""

    monitoring_id: str | None = None
    state: MonitoringState = MonitoringState.IDLE
    interface: str | None = None
    interfaces: list[str] = Field(default_factory=list)
    capture_filter: str | None = None
    started_at: str | None = None
    stopped_at: str | None = None
    uptime_seconds: float = Field(default=0.0, ge=0.0)
    pid: int | None = None
    process_alive: bool = False
    restart_count: int = Field(default=0, ge=0)
    last_error: str | None = None
    total_bytes_captured: int = Field(default=0, ge=0)
    buffer_status: BufferStatus
