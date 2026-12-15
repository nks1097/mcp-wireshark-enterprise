"""Access control enforcement for read-only PCAP analysis and gated live captures."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.security.audit import AuditLogger
from mcp_wireshark_enterprise.security.path_validation import validate_pcap_input_path
from mcp_wireshark_enterprise.security.validation import validate_interface_id
from mcp_wireshark_enterprise.utils.exceptions import AccessControlError, CaptureDisabledError

_READ_ONLY_OPERATIONS = frozenset({"read", "inspect", "analyze", "stat", "export_from"})


class AccessController:
    """Enforces read-only PCAP access and live-capture authorization guardrails."""

    def __init__(
        self,
        settings: Settings | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._audit = audit_logger

    @property
    def settings(self) -> Settings:
        return self._settings

    def assert_read_only_operation(self, operation: str) -> None:
        """Reject any operation attempting to mutate or overwrite an input PCAP file."""
        normalized = operation.strip().lower()
        if normalized not in _READ_ONLY_OPERATIONS:
            if self._audit is not None:
                self._audit.log_access_denied(
                    action=f"pcap_{normalized}",
                    reason="Input capture files are strictly read-only.",
                )
            raise AccessControlError(
                f"Operation '{operation}' is forbidden on input capture files (read-only policy).",
                details={"operation": operation},
            )

    def authorize_pcap_read(
        self,
        raw_path: str | Path,
        *,
        allow_output_dir: bool = False,
        operation: str = "read",
    ) -> Path:
        """Enforce read-only policy and validate a PCAP/PCAPNG input path."""
        self.assert_read_only_operation(operation)
        return validate_pcap_input_path(
            raw_path,
            self._settings,
            allow_output_dir=allow_output_dir,
        )

    def has_wildcard_allowlist(self) -> bool:
        """Return True if ALLOWED_CAPTURE_INTERFACES allows all interfaces ('*'/'all')."""
        return any(
            entry.strip().lower() in {"*", "all"}
            for entry in self._settings.allowed_capture_interfaces
            if entry.strip()
        )

    def is_interface_allowed(
        self,
        interface_id: str,
        *,
        aliases: Sequence[str] = (),
    ) -> bool:
        """Return True if `interface_id` (or one of its aliases) is in the configured allowlist."""
        allowlist = {
            entry.strip() for entry in self._settings.allowed_capture_interfaces if entry.strip()
        }
        if not allowlist:
            return False
        if any(entry.lower() in {"*", "all"} for entry in allowlist):
            return True

        candidates = {interface_id.strip()} | {alias.strip() for alias in aliases if alias.strip()}
        return bool(candidates & allowlist)

    def require_live_capture_authorized(
        self,
        interface_id: str,
        explicit_authorization: bool = False,
        *,
        aliases: Sequence[str] = (),
    ) -> str:
        """Verify live capture is enabled, explicitly authorized, and interface-allowlisted."""
        cleaned_iface = validate_interface_id(interface_id)

        if not self._settings.enable_live_capture:
            if self._audit is not None:
                self._audit.log_access_denied(
                    action="live_capture_start",
                    reason="ENABLE_LIVE_CAPTURE is false.",
                    details={"interface_id": cleaned_iface},
                )
            raise CaptureDisabledError(
                "Live packet capture is disabled by security policy (ENABLE_LIVE_CAPTURE=false).",
                details={"interface_id": cleaned_iface},
            )

        if explicit_authorization is not True:
            if self._audit is not None:
                self._audit.log_access_denied(
                    action="live_capture_start",
                    reason="explicit_authorization is not True.",
                    details={"interface_id": cleaned_iface},
                )
            raise AccessControlError(
                "Live packet capture requires explicit_authorization=True.",
                details={"interface_id": cleaned_iface},
            )

        allowlist = [
            entry.strip() for entry in self._settings.allowed_capture_interfaces if entry.strip()
        ]
        if not allowlist:
            if self._audit is not None:
                self._audit.log_access_denied(
                    action="live_capture_start",
                    reason="ALLOWED_CAPTURE_INTERFACES is empty.",
                    details={"interface_id": cleaned_iface},
                )
            raise AccessControlError(
                "Live packet capture denied: ALLOWED_CAPTURE_INTERFACES allowlist is empty.",
                details={"interface_id": cleaned_iface},
            )

        if not self.is_interface_allowed(cleaned_iface, aliases=aliases):
            if self._audit is not None:
                self._audit.log_access_denied(
                    action="live_capture_start",
                    reason="Interface is not in ALLOWED_CAPTURE_INTERFACES.",
                    details={"interface_id": cleaned_iface},
                )
            raise AccessControlError(
                f"Capture interface '{cleaned_iface}' is not in ALLOWED_CAPTURE_INTERFACES.",
                details={"interface_id": cleaned_iface},
            )

        return cleaned_iface
