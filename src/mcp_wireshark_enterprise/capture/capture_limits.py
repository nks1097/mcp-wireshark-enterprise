"""Resource and concurrency limit enforcement for live packet captures."""

from __future__ import annotations

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import CaptureLimits
from mcp_wireshark_enterprise.utils.exceptions import CaptureLimitError, ValidationError


def _validate_positive_int(value: int, field_name: str) -> int:
    """Validate that an argument is a strict positive integer (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(
            f"{field_name} must be a positive integer (>= 1).",
            details={field_name: value},
        )
    return value


class CaptureLimitEnforcer:
    """Validates and enforces duration, packet, file size, and concurrency limits."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def settings(self) -> Settings:
        return self._settings

    def resolve_limits(
        self,
        duration_seconds: int | None = None,
        max_packets: int | None = None,
        max_file_size_mb: int | None = None,
    ) -> CaptureLimits:
        """Validate requested limits against configured hard upper bounds.

        Omitted limits default to the configured maximums. Requested limits that
        exceed the configured hard maximums raise ``CaptureLimitError``.
        """
        if duration_seconds is None:
            resolved_duration = self._settings.max_capture_duration_seconds
        else:
            resolved_duration = _validate_positive_int(duration_seconds, "duration_seconds")
            if resolved_duration > self._settings.max_capture_duration_seconds:
                raise CaptureLimitError(
                    f"Requested duration_seconds ({resolved_duration}) exceeds configured "
                    f"maximum ({self._settings.max_capture_duration_seconds}).",
                    details={
                        "duration_seconds": resolved_duration,
                        "max_capture_duration_seconds": (
                            self._settings.max_capture_duration_seconds
                        ),
                    },
                )

        if max_packets is None:
            resolved_packets = self._settings.max_capture_packets
        else:
            resolved_packets = _validate_positive_int(max_packets, "max_packets")
            if resolved_packets > self._settings.max_capture_packets:
                raise CaptureLimitError(
                    f"Requested max_packets ({resolved_packets}) exceeds configured "
                    f"maximum ({self._settings.max_capture_packets}).",
                    details={
                        "max_packets": resolved_packets,
                        "max_capture_packets": self._settings.max_capture_packets,
                    },
                )

        if max_file_size_mb is None:
            resolved_file_size_mb = self._settings.max_capture_file_size_mb
        else:
            resolved_file_size_mb = _validate_positive_int(max_file_size_mb, "max_file_size_mb")
            if resolved_file_size_mb > self._settings.max_capture_file_size_mb:
                raise CaptureLimitError(
                    f"Requested max_file_size_mb ({resolved_file_size_mb}) exceeds configured "
                    f"maximum ({self._settings.max_capture_file_size_mb}).",
                    details={
                        "max_file_size_mb": resolved_file_size_mb,
                        "max_capture_file_size_mb": self._settings.max_capture_file_size_mb,
                    },
                )

        return CaptureLimits(
            max_duration_seconds=resolved_duration,
            max_file_size_mb=resolved_file_size_mb,
            max_packets=resolved_packets,
            max_concurrent_captures=self._settings.max_concurrent_captures,
        )

    def check_concurrent_limit(self, active_count: int) -> None:
        """Verify that starting a new capture will not exceed max_concurrent_captures."""
        if isinstance(active_count, bool) or not isinstance(active_count, int) or active_count < 0:
            raise ValidationError(
                "active_count must be a non-negative integer.",
                details={"active_count": active_count},
            )
        if active_count >= self._settings.max_concurrent_captures:
            raise CaptureLimitError(
                f"Maximum concurrent live captures reached "
                f"({active_count}/{self._settings.max_concurrent_captures}).",
                details={
                    "active_count": active_count,
                    "max_concurrent_captures": self._settings.max_concurrent_captures,
                },
            )
