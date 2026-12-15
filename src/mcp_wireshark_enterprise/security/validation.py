"""Strict input validators for network identifiers, IOCs, pagination, and TShark fields."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from uuid import UUID

from mcp_wireshark_enterprise.utils.exceptions import ValidationError

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_MAC_COLON_HYPHEN_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_MAC_CISCO_RE = re.compile(r"^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$")
_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_TSHARK_FIELD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
_INTERFACE_DISALLOWED_RE = re.compile(r"[;&|`$><\r\n\x00]")

_SUPPORTED_IOC_TYPES = frozenset({"ip", "ipv4", "ipv6", "cidr", "domain", "mac", "hash"})


def _ensure_non_empty_text(value: object, field_name: str, *, max_length: int = 512) -> str:
    """Validate that `value` is a non-empty string without control characters."""
    if not isinstance(value, str):
        raise ValidationError(
            f"{field_name} must be a string.",
            details={"field": field_name},
        )
    if _CONTROL_CHAR_RE.search(value):
        raise ValidationError(
            f"{field_name} contains disallowed control characters.",
            details={"field": field_name},
        )
    stripped = value.strip()
    if not stripped:
        raise ValidationError(
            f"{field_name} must not be empty.",
            details={"field": field_name},
        )
    if len(stripped) > max_length:
        raise ValidationError(
            f"{field_name} exceeds maximum length of {max_length} characters.",
            details={"field": field_name, "max_length": max_length},
        )
    return stripped


def validate_ip_address(value: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    cleaned = _ensure_non_empty_text(value, "ip_address", max_length=64)
    if "/" in cleaned or "%" in cleaned:
        raise ValidationError(
            "IP address must not include CIDR prefix or zone identifier.",
            details={"value": cleaned},
        )
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid IP address: {cleaned}",
            details={"value": cleaned},
        ) from exc
    return str(parsed)


def validate_domain(value: str) -> str:
    """Validate and normalize a DNS domain or hostname."""
    cleaned = _ensure_non_empty_text(value, "domain", max_length=255)
    if cleaned.startswith("-") or "://" in cleaned or "/" in cleaned or "@" in cleaned:
        raise ValidationError(
            f"Invalid domain or hostname: {cleaned}",
            details={"value": cleaned},
        )

    normalized = cleaned.rstrip(".").lower()
    if not normalized or len(normalized) > 253 or ".." in normalized:
        raise ValidationError(
            f"Invalid domain or hostname length or structure: {cleaned}",
            details={"value": cleaned},
        )

    # Reject IP addresses masquerading as hostnames
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise ValidationError(
            f"Expected domain or hostname, received IP address: {cleaned}",
            details={"value": cleaned},
        )

    labels = normalized.split(".")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValidationError(
                f"Invalid domain label '{label}' in '{cleaned}'.",
                details={"value": cleaned, "label": label},
            )
    if len(labels) > 1 and labels[-1].isdigit():
        raise ValidationError(
            f"Top-level domain must not be purely numeric: {cleaned}",
            details={"value": cleaned},
        )
    return normalized


def validate_mac_address(value: str) -> str:
    """Validate a MAC address and normalize to lowercase colon-separated format."""
    cleaned = _ensure_non_empty_text(value, "mac_address", max_length=32)
    if _MAC_COLON_HYPHEN_RE.match(cleaned):
        hex_only = cleaned.replace(":", "").replace("-", "").lower()
    elif _MAC_CISCO_RE.match(cleaned):
        hex_only = cleaned.replace(".", "").lower()
    else:
        raise ValidationError(
            f"Invalid MAC address format: {cleaned}",
            details={"value": cleaned},
        )
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def validate_ioc(value: str, ioc_type: str | None = None) -> tuple[str, str]:
    """Validate an IOC and return `(normalized_type, normalized_value)`."""
    cleaned = _ensure_non_empty_text(value, "ioc", max_length=512)

    if ioc_type is not None:
        requested = _ensure_non_empty_text(ioc_type, "ioc_type", max_length=32).lower()
        if requested not in _SUPPORTED_IOC_TYPES:
            raise ValidationError(
                f"Unsupported IOC type: {ioc_type}",
                details={"ioc_type": ioc_type, "supported": sorted(_SUPPORTED_IOC_TYPES)},
            )
        if requested in {"ip", "ipv4", "ipv6"}:
            normalized_ip = validate_ip_address(cleaned)
            parsed = ipaddress.ip_address(normalized_ip)
            actual = f"ipv{parsed.version}"
            if requested in {"ipv4", "ipv6"} and actual != requested:
                raise ValidationError(
                    f"IOC value '{cleaned}' is {actual}, not {requested}.",
                    details={"value": cleaned, "expected_type": requested},
                )
            return actual, normalized_ip
        if requested == "cidr":
            return _validate_cidr(cleaned)
        if requested == "mac":
            return "mac", validate_mac_address(cleaned)
        if requested == "hash":
            if not _HASH_RE.match(cleaned):
                raise ValidationError(
                    f"Invalid cryptographic hash IOC: {cleaned}",
                    details={"value": cleaned},
                )
            return "hash", cleaned.lower()
        return "domain", validate_domain(cleaned)

    # Auto-detect IOC type in unambiguous priority order
    if _MAC_COLON_HYPHEN_RE.match(cleaned) or _MAC_CISCO_RE.match(cleaned):
        return "mac", validate_mac_address(cleaned)

    if "/" in cleaned:
        return _validate_cidr(cleaned)

    try:
        parsed_ip = ipaddress.ip_address(cleaned)
        return f"ipv{parsed_ip.version}", str(parsed_ip)
    except ValueError:
        pass

    if _HASH_RE.match(cleaned):
        return "hash", cleaned.lower()

    return "domain", validate_domain(cleaned)


def _validate_cidr(value: str) -> tuple[str, str]:
    """Validate an IPv4/IPv6 CIDR network block."""
    if "/" not in value:
        raise ValidationError(f"Invalid CIDR block: {value}", details={"value": value})
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValidationError(f"Invalid CIDR block: {value}", details={"value": value}) from exc
    return "cidr", str(network)


def validate_packet_numbers(
    packet_numbers: Sequence[int],
    *,
    max_count: int = 1000,
) -> list[int]:
    """Validate 1-based packet frame numbers and deduplicate while preserving order."""
    if isinstance(packet_numbers, (str, bytes)):
        raise ValidationError("packet_numbers must be a sequence of integers.")
    items = list(packet_numbers)
    if not items:
        raise ValidationError("packet_numbers must not be empty.")
    if len(items) > max_count:
        raise ValidationError(
            f"Too many packet numbers requested ({len(items)} > {max_count}).",
            details={"count": len(items), "max_count": max_count},
        )

    normalized: list[int] = []
    seen: set[int] = set()
    for item in items:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValidationError(f"Packet number must be an integer, got {type(item).__name__}.")
        if item < 1:
            raise ValidationError(
                f"Packet frame numbers must be >= 1, got {item}.",
                details={"packet_number": item},
            )
        if item not in seen:
            seen.add(item)
            normalized.append(item)
    return normalized


def validate_limit_offset(
    limit: int,
    offset: int = 0,
    *,
    max_limit: int = 5000,
) -> tuple[int, int]:
    """Validate pagination `limit` and `offset` bounds."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValidationError("limit must be an integer.")
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise ValidationError("offset must be an integer.")
    if limit < 1 or limit > max_limit:
        raise ValidationError(
            f"limit must be between 1 and {max_limit}, got {limit}.",
            details={"limit": limit, "max_limit": max_limit},
        )
    if offset < 0:
        raise ValidationError(
            f"offset must be >= 0, got {offset}.",
            details={"offset": offset},
        )
    return limit, offset


def validate_uuid(value: str) -> str:
    """Validate a UUID string and return canonical lowercase representation."""
    cleaned = _ensure_non_empty_text(value, "uuid", max_length=64)
    try:
        parsed = UUID(cleaned)
    except ValueError as exc:
        raise ValidationError(
            f"Invalid UUID: {cleaned}",
            details={"value": cleaned},
        ) from exc
    return str(parsed)


def validate_interface_id(value: str) -> str:
    """Validate a capture interface identifier, index, or device path."""
    cleaned = _ensure_non_empty_text(value, "interface_id", max_length=256)
    if cleaned.startswith("-"):
        raise ValidationError(
            "interface_id must not start with '-'.",
            details={"value": cleaned},
        )
    if _INTERFACE_DISALLOWED_RE.search(cleaned):
        raise ValidationError(
            "interface_id contains disallowed shell or control characters.",
            details={"value": cleaned},
        )
    if ".." in cleaned:
        raise ValidationError(
            "interface_id must not contain path traversal sequences.",
            details={"value": cleaned},
        )
    return cleaned


def validate_tshark_fields(
    fields: Sequence[str],
    *,
    max_fields: int = 64,
) -> list[str]:
    """Validate TShark `-e` protocol field names (`[a-z0-9_.-]+`, no leading `-`)."""
    if isinstance(fields, (str, bytes)):
        raise ValidationError("fields must be a sequence of field names, not a string.")
    field_list = list(fields)
    if not field_list:
        raise ValidationError("fields must not be empty.")
    if len(field_list) > max_fields:
        raise ValidationError(
            f"Too many TShark fields requested ({len(field_list)} > {max_fields}).",
            details={"count": len(field_list), "max_fields": max_fields},
        )

    validated: list[str] = []
    seen: set[str] = set()
    for raw_field in field_list:
        cleaned = _ensure_non_empty_text(raw_field, "tshark_field", max_length=128)
        if cleaned.startswith(("-", ".")) or ".." in cleaned:
            raise ValidationError(
                f"Invalid TShark field name: {cleaned}",
                details={"field": cleaned},
            )
        if not _TSHARK_FIELD_RE.match(cleaned):
            raise ValidationError(
                f"TShark field '{cleaned}' contains invalid characters; "
                "allowed characters are [a-z0-9_.-].",
                details={"field": cleaned},
            )
        if cleaned not in seen:
            seen.add(cleaned)
            validated.append(cleaned)
    return validated
