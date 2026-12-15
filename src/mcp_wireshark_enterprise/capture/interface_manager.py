"""Capture interface discovery, limits enforcement, and session lifecycle management."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import CaptureInterface
from mcp_wireshark_enterprise.utils.exceptions import (
    AccessControlError,
    McpWiresharkError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

_LOGGER = get_logger("capture.interface_manager")


def _validate_interface_identifier(interface_id: str) -> str:
    """Validate an interface name, index string, or description identifier."""
    if not isinstance(interface_id, str):
        raise ValidationError("Interface identifier must be a string.")
    stripped = interface_id.strip()
    if not stripped:
        raise ValidationError("Interface identifier must not be empty.")
    if len(stripped) > 256:
        raise ValidationError("Interface identifier exceeds maximum length of 256 characters.")
    if stripped.startswith("-"):
        raise ValidationError(
            "Interface identifier must not start with '-' (argument injection protection).",
            details={"interface_id": stripped},
        )
    for char in stripped:
        code = ord(char)
        if code < 32 or code == 127:
            raise ValidationError("Interface identifier contains disallowed control characters.")
    return stripped


def _is_windows_admin() -> bool | None:
    """Best-effort check for elevated Windows privileges without modifying state."""
    import os

    if os.name != "nt":
        return None
    try:
        import ctypes

        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return None
        return bool(windll.shell32.IsUserAnAdmin() != 0)
    except Exception:
        return None


def _posix_privilege_info(dumpcap_path: str | None) -> dict[str, Any]:
    """Inspect POSIX user privilege and dumpcap permission posture safely."""
    import os

    geteuid = getattr(os, "geteuid", None)
    is_root = bool(geteuid() == 0) if callable(geteuid) else False
    info: dict[str, Any] = {
        "is_privileged": is_root,
        "in_wireshark_group": None,
        "dumpcap_mode": None,
        "dumpcap_setuid": None,
        "dumpcap_group": None,
    }

    try:
        import grp

        getgroups = getattr(os, "getgroups", None)
        getgid = getattr(os, "getgid", None)
        getgrnam = getattr(grp, "getgrnam", None)
        getgrgid = getattr(grp, "getgrgid", None)
        if callable(getgroups) and callable(getgid) and callable(getgrnam):
            user_gids = set(getgroups())
            user_gids.add(getgid())
            try:
                ws_group = getgrnam("wireshark")
                info["in_wireshark_group"] = ws_group.gr_gid in user_gids
            except KeyError:
                info["in_wireshark_group"] = False

        if dumpcap_path:
            target = Path(dumpcap_path)
            if target.is_file():
                st = target.stat()
                info["dumpcap_mode"] = oct(st.st_mode & 0o7777)
                info["dumpcap_setuid"] = bool(st.st_mode & 0o4000)
                if callable(getgrgid):
                    try:
                        info["dumpcap_group"] = getgrgid(st.st_gid).gr_name
                    except KeyError:
                        info["dumpcap_group"] = str(st.st_gid)
    except ImportError:
        pass
    except OSError as exc:
        _LOGGER.debug("Failed to inspect POSIX dumpcap permissions: %s", exc)

    return info


class InterfaceManager:
    """Discovers capture interfaces, checks allowlists, and diagnoses permissions."""

    def __init__(
        self,
        runner: TSharkRunner,
        settings: Settings | None = None,
    ) -> None:
        self._runner = runner
        self._settings = settings or runner.settings or get_settings()

    @property
    def runner(self) -> TSharkRunner:
        return self._runner

    @property
    def settings(self) -> Settings:
        return self._settings

    def _allowlist_set(self) -> set[str]:
        return {item.strip() for item in self._settings.allowed_capture_interfaces if item.strip()}

    def _is_allowed(self, iface: CaptureInterface, allowlist: Iterable[str]) -> bool:
        allowed = set(allowlist)
        if not allowed:
            return False
        if any(entry.lower() in {"*", "all"} for entry in allowed):
            return True
        return (
            iface.name in allowed
            or (bool(iface.description) and iface.description in allowed)
            or str(iface.index) in allowed
        )

    def list_interfaces(self) -> list[CaptureInterface]:
        """List host capture interfaces via TShark without starting any capture.

        Marks each interface's ``allowlisted`` flag against
        ``settings.allowed_capture_interfaces``.
        """
        raw_interfaces = self._runner.list_interfaces()
        allowlist = self._allowlist_set()
        return [
            iface.model_copy(update={"allowlisted": self._is_allowed(iface, allowlist)})
            for iface in raw_interfaces
        ]

    def get_interface(
        self,
        interface_id: str,
        *,
        require_allowed: bool = True,
    ) -> CaptureInterface:
        """Resolve a capture interface by index, name, or description.

        Raises ``ValidationError`` if ``interface_id`` is invalid or not present on
        the host, and ``AccessControlError`` if ``require_allowed`` is True and the
        interface is not in ``settings.allowed_capture_interfaces``.
        """
        normalized = _validate_interface_identifier(interface_id)
        interfaces = self.list_interfaces()

        matched: CaptureInterface | None = None
        for iface in interfaces:
            if str(iface.index) == normalized or iface.name == normalized:
                matched = iface
                break

        if matched is None:
            for iface in interfaces:
                if iface.description and iface.description == normalized:
                    matched = iface
                    break

        if matched is None:
            lowered = normalized.lower()
            for iface in interfaces:
                if iface.name.lower() == lowered or (
                    iface.description and iface.description.lower() == lowered
                ):
                    matched = iface
                    break

        if matched is None:
            raise ValidationError(
                f"Capture interface not found on host: {normalized}",
                details={"interface_id": normalized},
            )

        if require_allowed and not matched.allowlisted:
            raise AccessControlError(
                f"Capture interface '{matched.name}' is not in ALLOWED_CAPTURE_INTERFACES.",
                details={
                    "interface_id": normalized,
                    "interface_name": matched.name,
                    "index": matched.index,
                },
            )

        return matched

    def resolve_target_interfaces(
        self,
        interface_spec: str | Sequence[str] = "all",
        *,
        require_allowed: bool = True,
        exclude_pseudo: bool = True,
    ) -> list[CaptureInterface]:
        """Resolve one, many, or wildcard ('*'/'all') capture interfaces safely.

        Excludes non-packet pseudo-readers such as ``etwdump`` when expanding
        wildcard specs so ``dumpcap`` can capture across all host packet adapters.
        """
        raw_tokens: list[str] = []
        if isinstance(interface_spec, str):
            raw_tokens = [
                _validate_interface_identifier(part)
                for part in interface_spec.split(",")
                if part.strip()
            ]
            if not raw_tokens:
                raise ValidationError("Interface identifier must not be empty.")
        else:
            for item in interface_spec:
                if not isinstance(item, str):
                    raise ValidationError("Interface identifiers must be strings.")
                for part in item.split(","):
                    if part.strip():
                        raw_tokens.append(_validate_interface_identifier(part))
            if not raw_tokens:
                raise ValidationError("At least one capture interface identifier is required.")

        is_wildcard = any(token.lower() in {"*", "all"} for token in raw_tokens)
        if is_wildcard:
            interfaces = self.list_interfaces()
            if exclude_pseudo:
                interfaces = [
                    iface for iface in interfaces if iface.name.strip().lower() != "etwdump"
                ]
            if require_allowed:
                interfaces = [iface for iface in interfaces if iface.allowlisted]
            if not interfaces:
                raise AccessControlError(
                    "No allowlisted capture interfaces are available on the host.",
                    details={"interface_spec": raw_tokens},
                )
            return interfaces

        resolved: list[CaptureInterface] = []
        seen_names: set[str] = set()
        for token in raw_tokens:
            iface = self.get_interface(token, require_allowed=require_allowed)
            if iface.name not in seen_names:
                seen_names.add(iface.name)
                resolved.append(iface)
        return resolved

    def diagnose_capture_permissions(self) -> dict[str, Any]:
        """Inspect host OS, Npcap/dumpcap, and policy readiness without capturing.

        Provides non-admin diagnostic guidance for both Windows (Npcap / dumpcap)
        and Linux/macOS (capabilities / wireshark group / ChmodBPF).
        """
        import os
        import sys

        env_issues: list[str] = []
        env_info: dict[str, Any] = {}
        try:
            env_info = self._runner.check_environment()
            raw_issues = env_info.get("issues", [])
            if isinstance(raw_issues, list):
                env_issues.extend(str(item) for item in raw_issues)
        except McpWiresharkError as exc:
            env_issues.append(exc.message)

        interfaces_enumerated = False
        interface_count = int(env_info.get("interface_count", 0) or 0)
        allowlisted_count = 0
        if env_info.get("tshark_available"):
            try:
                listed = self.list_interfaces()
                interfaces_enumerated = True
                interface_count = len(listed)
                allowlisted_count = sum(1 for iface in listed if iface.allowlisted)
            except McpWiresharkError as exc:
                env_issues.append(f"Interface enumeration failed: {exc.message}")

        dumpcap_path = env_info.get("dumpcap_path")
        tshark_available = bool(env_info.get("tshark_available"))
        dumpcap_available = bool(env_info.get("dumpcap_available"))
        npcap_detected = bool(env_info.get("npcap_detected"))

        guidance: list[str] = []
        platform_details: dict[str, Any] = {}

        if os.name == "nt":
            is_admin = _is_windows_admin()
            npcap_driver = (
                Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
                / "System32"
                / "drivers"
                / "npcap.sys"
            )
            platform_details = {
                "is_privileged": is_admin,
                "npcap_driver_present": npcap_driver.is_file(),
                "npcap_detected": npcap_detected,
                "npcap_version": env_info.get("npcap_version"),
            }
            if not npcap_detected:
                guidance.append(
                    "Install Npcap (https://npcap.com/) so dumpcap/tshark can access Windows "
                    "network adapters."
                )
            elif interface_count == 0:
                guidance.append(
                    "Npcap is present but zero interfaces were returned. Ensure the Npcap "
                    "service ('npcap') is running and that Npcap was not installed with "
                    "'Restrict Npcap driver's access to Administrators only' if unprivileged."
                )
            else:
                guidance.append(
                    "Windows Npcap/dumpcap is available. Non-admin capture works when Npcap "
                    "was installed without Administrator-only restriction."
                )
            if not dumpcap_available:
                guidance.append(
                    "dumpcap.exe was not found next to tshark.exe; verify the Wireshark "
                    "installation."
                )
        else:
            posix_info = _posix_privilege_info(
                str(dumpcap_path) if isinstance(dumpcap_path, str) else None
            )
            platform_details = posix_info
            if sys.platform == "darwin":
                guidance.append(
                    "On macOS, install Wireshark's ChmodBPF package or ensure the current user "
                    "belongs to the 'access_bpf' group for non-root packet capture."
                )
            else:
                if posix_info.get("in_wireshark_group") is False:
                    guidance.append(
                        "Add the service user to the 'wireshark' group "
                        "(e.g. `sudo usermod -aG wireshark $USER`) and start a new login session."
                    )
                if dumpcap_available and dumpcap_path:
                    guidance.append(
                        f"Verify dumpcap file capabilities (`getcap {dumpcap_path}` should show "
                        "`cap_net_raw,cap_net_admin=eip`, or run `sudo setcap "
                        f"cap_net_raw,cap_net_admin=eip {dumpcap_path}` / "
                        "`sudo dpkg-reconfigure wireshark-common`)."
                    )
                else:
                    guidance.append(
                        "Ensure `dumpcap` is installed with `cap_net_raw,cap_net_admin=eip` "
                        "and executable by the `wireshark` group; avoid running the MCP server "
                        "as root."
                    )

        if not self._settings.enable_live_capture:
            guidance.append(
                "Live capture is currently disabled by policy (ENABLE_LIVE_CAPTURE=false)."
            )
        if not self._settings.allowed_capture_interfaces:
            guidance.append(
                "ALLOWED_CAPTURE_INTERFACES is empty; configure explicit allowed interface "
                "names/IDs before starting any live capture."
            )

        return {
            "platform": sys.platform,
            "os_name": os.name,
            "tshark_available": tshark_available,
            "tshark_path": env_info.get("tshark_path"),
            "tshark_version": env_info.get("tshark_version"),
            "dumpcap_available": dumpcap_available,
            "dumpcap_path": dumpcap_path,
            "can_enumerate_interfaces": interfaces_enumerated and interface_count > 0,
            "interface_count": interface_count,
            "allowlisted_interface_count": allowlisted_count,
            "live_capture_enabled": self._settings.enable_live_capture,
            "allowed_interfaces_configured": list(self._settings.allowed_capture_interfaces),
            "platform_details": platform_details,
            "issues": env_issues,
            "guidance": guidance,
        }
