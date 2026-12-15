"""TShark, Dumpcap, and Capinfos discovery and safe invocation wrapper."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import CaptureInterface
from mcp_wireshark_enterprise.utils.exceptions import (
    TSharkExecutionError,
    TSharkNotFoundError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger
from mcp_wireshark_enterprise.utils.subprocess_manager import (
    SubprocessResult,
    run_command,
    sanitize_error_message,
)

_LOGGER = get_logger("tshark_runner")

_INTERFACE_LINE_RE = re.compile(r"^\s*(\d+)\.\s+([^\s]+)(?:\s+\((.+)\))?\s*$")
_VERSION_RE = re.compile(r"TShark\s+\(Wireshark\)\s+([^\s(]+)")

_WINDOWS_TSHARK_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Program Files\Wireshark\tshark.exe"),
    Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
)

_POSIX_TSHARK_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/bin/tshark"),
    Path("/usr/local/bin/tshark"),
    Path("/opt/homebrew/bin/tshark"),
    Path("/Applications/Wireshark.app/Contents/MacOS/tshark"),
)

_VIRTUAL_IFACE_HINTS = (
    "vmware",
    "vmnet",
    "virtual",
    "vbox",
    "hyper-v",
    "veth",
    "docker",
    "br-",
    "virbr",
    "etwdump",
    "nordlynx",
    "openvpn",
    "wintun",
    "tailscale",
    "zerotier",
)


def _binary_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def _parse_json_packets_resilient(raw_stdout: str) -> tuple[list[dict[str, Any]], bool]:
    """Parse TShark `-T json` output, recovering complete objects if stdout was truncated."""
    stripped = raw_stdout.strip()
    if not stripped:
        return [], False

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)], False
        return [], False
    except json.JSONDecodeError:
        # Attempt incremental recovery of complete JSON objects inside the top-level array
        decoder = json.JSONDecoder()
        idx = stripped.find("[")
        if idx == -1:
            raise
        idx += 1
        length = len(stripped)
        recovered: list[dict[str, Any]] = []
        while idx < length:
            while idx < length and stripped[idx] in " \t\r\n,":
                idx += 1
            if idx >= length or stripped[idx] == "]":
                break
            try:
                obj, next_idx = decoder.raw_decode(stripped, idx)
                if isinstance(obj, dict):
                    recovered.append(obj)
                idx = next_idx
            except json.JSONDecodeError:
                return recovered, True
        return recovered, True


class TSharkRunner:
    """Safe, cross-platform interface to TShark, Dumpcap, and Capinfos."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._tshark_path: Path | None = None
        self._dumpcap_path: Path | None = None
        self._capinfos_path: Path | None = None

    @property
    def settings(self) -> Settings:
        return self._settings

    def resolve_tshark_path(self) -> Path:
        """Locate the tshark binary from config, PATH, or standard OS installation directories."""
        if self._tshark_path is not None and self._tshark_path.is_file():
            return self._tshark_path

        configured = self._settings.tshark_path
        if configured:
            candidate = Path(configured).expanduser()
            if candidate.is_file():
                self._tshark_path = candidate.resolve()
                return self._tshark_path
            which_configured = shutil.which(configured)
            if which_configured:
                self._tshark_path = Path(which_configured).resolve()
                return self._tshark_path
            raise TSharkNotFoundError(
                f"Configured TSHARK_PATH does not exist or is not executable: {configured}",
                details={"configured_path": configured},
            )

        which_found = shutil.which("tshark")
        if which_found:
            self._tshark_path = Path(which_found).resolve()
            return self._tshark_path

        candidates = _WINDOWS_TSHARK_CANDIDATES if os.name == "nt" else _POSIX_TSHARK_CANDIDATES
        for candidate in candidates:
            if candidate.is_file():
                self._tshark_path = candidate.resolve()
                return self._tshark_path

        raise TSharkNotFoundError(
            "TShark executable not found in TSHARK_PATH, system PATH, "
            "or standard Wireshark directories."
        )

    def _resolve_companion_binary(self, name: str) -> Path | None:
        """Locate a Wireshark companion binary (`dumpcap` or `capinfos`)."""
        binary = _binary_name(name)
        try:
            tshark = self.resolve_tshark_path()
            sibling = tshark.parent / binary
            if sibling.is_file():
                return sibling
        except TSharkNotFoundError:
            pass

        which_found = shutil.which(name)
        if which_found:
            return Path(which_found).resolve()
        return None

    def resolve_dumpcap_path(self) -> Path | None:
        """Locate dumpcap if available."""
        if self._dumpcap_path is not None and self._dumpcap_path.is_file():
            return self._dumpcap_path
        self._dumpcap_path = self._resolve_companion_binary("dumpcap")
        return self._dumpcap_path

    def resolve_capinfos_path(self) -> Path | None:
        """Locate capinfos if available."""
        if self._capinfos_path is not None and self._capinfos_path.is_file():
            return self._capinfos_path
        self._capinfos_path = self._resolve_companion_binary("capinfos")
        return self._capinfos_path

    def run_tshark(
        self,
        args: Sequence[str],
        *,
        timeout: int | None = None,
        max_stdout_bytes: int | None = None,
        check: bool = True,
    ) -> SubprocessResult:
        """Execute tshark with explicit argument list (`shell=False`) and safety limits."""
        tshark = self.resolve_tshark_path()
        cmd = [str(tshark), *args]
        effective_timeout = (
            timeout if timeout is not None else self._settings.tshark_timeout_seconds
        )
        effective_max_stdout = (
            max_stdout_bytes if max_stdout_bytes is not None else self._settings.max_stdout_bytes
        )

        result = run_command(
            cmd,
            timeout=effective_timeout,
            max_stdout_bytes=effective_max_stdout,
        )

        if check and result.returncode != 0:
            raise TSharkExecutionError(
                f"TShark exited with status {result.returncode}.",
                returncode=result.returncode,
                stderr_excerpt=sanitize_error_message(result.stderr) or None,
            )
        return result

    def get_version(self) -> dict[str, Any]:
        """Return TShark version and runtime capability metadata."""
        tshark = self.resolve_tshark_path()
        result = self.run_tshark(["--version"], timeout=10)
        stdout = result.stdout
        match = _VERSION_RE.search(stdout)
        version = match.group(1) if match else "unknown"

        npcap_version: str | None = None
        npcap_match = re.search(r"\bNpcap\s+(\d+[^\s,)]*)", stdout)
        if npcap_match:
            npcap_version = npcap_match.group(1)

        libpcap_version: str | None = None
        libpcap_match = re.search(r"\blibpcap\s+(\d+[^\s,)]*)", stdout)
        if libpcap_match:
            libpcap_version = libpcap_match.group(1)

        return {
            "tshark_path": str(tshark),
            "version": version,
            "npcap_version": npcap_version,
            "libpcap_version": libpcap_version,
            "raw_header": stdout.splitlines()[0].strip() if stdout.splitlines() else "",
        }

    def detect_npcap(self, version_info: dict[str, Any] | None = None) -> bool:
        """Detect Npcap availability on Windows (or True if non-Windows)."""
        if os.name != "nt":
            return False
        if version_info and version_info.get("npcap_version"):
            return True
        npcap_dir = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "Npcap"
        return (npcap_dir / "wpcap.dll").is_file() or (npcap_dir / "Packet.dll").is_file()

    def list_interfaces(self) -> list[CaptureInterface]:
        """List local capture interfaces discovered via `tshark -D`."""
        result = self.run_tshark(["-D"], timeout=15)
        allowlist = {
            item.strip() for item in self._settings.allowed_capture_interfaces if item.strip()
        }
        interfaces: list[CaptureInterface] = []

        for line in result.stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            match = _INTERFACE_LINE_RE.match(stripped)
            if not match:
                continue
            index = int(match.group(1))
            name = match.group(2).strip()
            description = (match.group(3) or "").strip()

            combined_lower = f"{name} {description}".lower()
            is_loopback = "loopback" in combined_lower or name.lower() in {"lo", "lo0"}
            is_virtual = any(hint in combined_lower for hint in _VIRTUAL_IFACE_HINTS)
            allowlisted = bool(
                allowlist
                and (name in allowlist or description in allowlist or str(index) in allowlist)
            )
            interfaces.append(
                CaptureInterface(
                    index=index,
                    name=name,
                    description=description,
                    is_loopback=is_loopback,
                    is_virtual=is_virtual,
                    allowlisted=allowlisted,
                )
            )
        return interfaces

    def check_environment(self) -> dict[str, Any]:
        """Inspect TShark, Dumpcap, Capinfos, Npcap, and capture policy readiness."""
        issues: list[str] = []
        tshark_path_str: str | None = None
        version_info: dict[str, Any] | None = None
        interfaces: list[CaptureInterface] = []

        try:
            resolved = self.resolve_tshark_path()
            tshark_path_str = str(resolved)
            version_info = self.get_version()
        except (TSharkNotFoundError, TSharkExecutionError) as exc:
            issues.append(str(exc))

        if tshark_path_str is not None:
            try:
                interfaces = self.list_interfaces()
            except TSharkExecutionError as exc:
                issues.append(f"Failed to list interfaces: {exc.message}")

        dumpcap = self.resolve_dumpcap_path()
        capinfos = self.resolve_capinfos_path()
        npcap_detected = self.detect_npcap(version_info)
        if os.name == "nt" and not npcap_detected:
            issues.append(
                "Npcap was not detected; live packet capture on Windows may be unavailable."
            )

        return {
            "platform": os.name,
            "tshark_available": tshark_path_str is not None and version_info is not None,
            "tshark_path": tshark_path_str,
            "tshark_version": version_info.get("version") if version_info else None,
            "libpcap_version": version_info.get("libpcap_version") if version_info else None,
            "npcap_detected": npcap_detected,
            "npcap_version": version_info.get("npcap_version") if version_info else None,
            "dumpcap_available": dumpcap is not None,
            "dumpcap_path": str(dumpcap) if dumpcap else None,
            "capinfos_available": capinfos is not None,
            "capinfos_path": str(capinfos) if capinfos else None,
            "interface_count": len(interfaces),
            "live_capture_enabled": self._settings.enable_live_capture,
            "allowlisted_interface_count": sum(1 for iface in interfaces if iface.allowlisted),
            "issues": issues,
        }

    def read_packets_json(
        self,
        pcap_path: Path | str,
        *,
        display_filter: str | None = None,
        max_packets: int | None = None,
        fields: Sequence[str] | None = None,
        timeout: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read decoded packets from a capture file as structured dicts, plus truncation flag."""
        target = Path(pcap_path)
        limit = max_packets if max_packets is not None else self._settings.max_packet_results
        if limit < 1:
            limit = 1

        if fields:
            return self._read_packet_fields(
                target,
                fields=list(fields),
                display_filter=display_filter,
                limit=limit,
                timeout=timeout,
            )

        args: list[str] = ["-r", str(target), "-n"]
        if display_filter:
            args.extend(["-Y", display_filter])
        # Request one extra packet when no display filter is set to detect truncation cleanly;
        # when display_filter is set, rely on JSON length + stdout bounds.
        if not display_filter:
            args.extend(["-c", str(limit + 1)])
        args.extend(["-T", "json"])

        result = self.run_tshark(args, timeout=timeout)
        try:
            packets, json_truncated = _parse_json_packets_resilient(result.stdout)
        except json.JSONDecodeError as exc:
            raise TSharkExecutionError(
                f"Failed to parse TShark JSON output: {exc}",
                stderr_excerpt=sanitize_error_message(result.stderr) or None,
            ) from exc

        truncated = result.truncated or json_truncated or len(packets) > limit
        return packets[:limit], truncated

    def _read_packet_fields(
        self,
        pcap_path: Path,
        *,
        fields: list[str],
        display_filter: str | None,
        limit: int,
        timeout: int | None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read specific TShark fields via TSV (`-T fields`) for fast, bounded extraction."""
        args: list[str] = ["-r", str(pcap_path), "-n"]
        if display_filter:
            args.extend(["-Y", display_filter])
        if not display_filter:
            args.extend(["-c", str(limit + 1)])
        args.extend(["-T", "fields", "-E", "header=n", "-E", "separator=\t", "-E", "occurrence=a"])
        for field_name in fields:
            args.extend(["-e", field_name])

        result = self.run_tshark(args, timeout=timeout)
        raw_lines = result.stdout.splitlines()
        # If stdout was truncated mid-stream, drop the last potentially incomplete line
        if result.truncated and raw_lines and not result.stdout.endswith("\n"):
            raw_lines = raw_lines[:-1]

        rows: list[dict[str, Any]] = []
        for line in raw_lines:
            if not line:
                continue
            values = line.split("\t")
            row: dict[str, Any] = {}
            for idx, field_name in enumerate(fields):
                row[field_name] = values[idx] if idx < len(values) else ""
            rows.append(row)
            if len(rows) > limit:
                break

        truncated = result.truncated or len(rows) > limit
        return rows[:limit], truncated

    def run_statistics(
        self,
        pcap_path: Path | str,
        stat_type: str,
        *,
        display_filter: str | None = None,
        timeout: int | None = None,
    ) -> str:
        """Execute a TShark `-q -z <stat_type>` statistical report on a capture file."""
        target = Path(pcap_path)
        args: list[str] = ["-r", str(target), "-n", "-q"]
        if display_filter:
            args.extend(["-Y", display_filter])
        args.extend(["-z", stat_type])

        result = self.run_tshark(args, timeout=timeout)
        return result.stdout

    def get_file_info(
        self,
        pcap_path: Path | str,
        *,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Gather capture file hashes, byte size, encapsulation, packet count, and timestamps."""
        target = Path(pcap_path)
        if not target.is_file():
            raise TSharkExecutionError(
                f"Capture file does not exist: {target.name}",
                details={"file": str(target)},
            )

        file_size = target.stat().st_size
        sha256 = _compute_sha256(target)
        effective_timeout = (
            timeout if timeout is not None else self._settings.tshark_timeout_seconds
        )

        info: dict[str, Any] = {
            "file_name": target.name,
            "file_path": str(target),
            "file_size_bytes": file_size,
            "sha256": sha256,
        }

        capinfos = self.resolve_capinfos_path()
        if capinfos is not None:
            try:
                res = run_command(
                    [str(capinfos), "-M", "-A", str(target)],
                    timeout=effective_timeout,
                    max_stdout_bytes=1_048_576,
                )
                if res.returncode == 0:
                    parsed = _parse_capinfos_output(res.stdout)
                    info.update(parsed)
                    info["metadata_source"] = "capinfos"
                    return info
            except Exception as exc:
                _LOGGER.debug("capinfos failed on %s; falling back to tshark: %s", target.name, exc)

        # Fallback: extract packet count, duration, and timestamps via tshark
        rows, truncated = self._read_packet_fields(
            target,
            fields=["frame.time_epoch", "frame.len", "frame.encap_type"],
            display_filter=None,
            limit=500_000,
            timeout=effective_timeout,
        )
        epochs: list[float] = []
        total_packet_bytes = 0
        encap: str | None = None
        for row in rows:
            if encap is None and row.get("frame.encap_type"):
                encap = str(row["frame.encap_type"])
            with contextlib.suppress(ValueError):
                total_packet_bytes += int(row.get("frame.len") or 0)
            with contextlib.suppress(KeyError, ValueError, TypeError):
                epochs.append(float(row["frame.time_epoch"]))

        info["packet_count"] = len(rows)
        info["packet_count_truncated"] = truncated
        info["data_size_bytes"] = total_packet_bytes
        if encap is not None:
            info["encapsulation_type"] = encap
        if epochs:
            earliest = min(epochs)
            latest = max(epochs)
            info["earliest_epoch"] = earliest
            info["latest_epoch"] = latest
            info["capture_duration_seconds"] = round(max(0.0, latest - earliest), 6)
        info["metadata_source"] = "tshark_fallback"
        return info


def _compute_sha256(path: Path) -> str:
    """Stream-compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_capinfos_output(stdout: str) -> dict[str, Any]:
    """Parse `capinfos -M -A` key-value lines into normalized metadata."""
    parsed: dict[str, Any] = {}
    key_map = {
        "File type": "file_type",
        "File encapsulation": "file_encapsulation",
        "Number of packets": "packet_count",
        "File size": "capinfos_file_size",
        "Data size": "data_size_bytes",
        "Capture duration": "capture_duration_seconds",
        "First packet time": "first_packet_time",
        "Last packet time": "last_packet_time",
        "Data byte rate": "data_byte_rate",
        "Data bit rate": "data_bit_rate",
        "Average packet size": "average_packet_size",
        "Average packet rate": "average_packet_rate",
        "Packet size limit": "snapshot_length",
        "Strict time order": "strict_time_order",
    }

    for line in stdout.splitlines():
        if ":" not in line:
            continue
        raw_key, raw_val = line.split(":", 1)
        key = raw_key.strip()
        val = raw_val.strip()
        if key not in key_map:
            continue
        target_key = key_map[key]
        parsed[target_key] = _coerce_capinfos_value(target_key, val)
    return parsed


def _coerce_capinfos_value(key: str, value: str) -> Any:
    """Convert numeric capinfos fields when cleanly parseable."""
    if key == "packet_count":
        cleaned = value.replace(",", "").strip()
        try:
            return int(cleaned)
        except ValueError:
            return value
    if key in {"data_size_bytes", "capinfos_file_size"}:
        num = value.split()[0].replace(",", "")
        try:
            return int(num)
        except ValueError:
            return value
    if key in {"capture_duration_seconds", "average_packet_size", "average_packet_rate"}:
        num = value.split()[0].replace(",", "")
        try:
            return float(num)
        except ValueError:
            return value
    return value
