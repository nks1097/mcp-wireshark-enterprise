"""Filesystem path security guardrails for PCAP inputs and report/capture outputs."""

from __future__ import annotations

import re
import stat
from collections.abc import Sequence
from pathlib import Path

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.utils.exceptions import PathSecurityError, ValidationError

_PCAP_MAGIC_HEADERS: frozenset[bytes] = frozenset(
    {
        b"\xa1\xb2\xc3\xd4",  # PCAP big-endian (microseconds)
        b"\xd4\xc3\xb2\xa1",  # PCAP little-endian (microseconds)
        b"\xa1\xb2\x3c\x4d",  # PCAP big-endian (nanoseconds)
        b"\x4d\x3c\xb2\xa1",  # PCAP little-endian (nanoseconds)
        b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
    }
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_INVALID_FILENAME_CHARS_RE = re.compile(r'[<>:"|?*]')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def is_path_within_directory(path: Path, directory: Path) -> bool:
    """Return True if `path` resolves strictly inside `directory` (or equals it)."""
    try:
        return path.resolve().is_relative_to(directory.resolve())
    except OSError:
        return False


def _raw_path_to_text(raw_path: str | Path, label: str) -> str:
    """Validate raw path type, absence of null/control characters, and traversal segments."""
    if not isinstance(raw_path, (str, Path)):
        raise PathSecurityError(f"{label} must be a string or Path.")
    text = str(raw_path)
    if "\x00" in text:
        raise PathSecurityError(f"{label} contains a null byte.")
    if _CONTROL_CHAR_RE.search(text):
        raise PathSecurityError(f"{label} contains disallowed control characters.")
    stripped = text.strip()
    if not stripped:
        raise PathSecurityError(f"{label} must not be empty.")

    # Explicitly reject any '..' traversal component in POSIX or Windows separators
    segments = [seg for seg in re.split(r"[/\\]+", stripped) if seg]
    if ".." in segments or ".." in Path(stripped).parts:
        raise PathSecurityError(
            f"{label} contains disallowed path traversal ('..') component.",
            details={"path": stripped},
        )
    return stripped


def _ensure_no_escaping_symlinks(
    candidate: Path,
    allowed_dirs: Sequence[Path],
    *,
    reject_leaf_symlink: bool = False,
) -> None:
    """Verify neither `candidate` nor its parents use symlinks escaping `allowed_dirs`."""
    if reject_leaf_symlink and candidate.is_symlink():
        raise PathSecurityError(
            f"Symlink targets are not permitted: {candidate.name}",
            details={"path": str(candidate)},
        )

    for node in (candidate, *candidate.parents):
        if not node.is_symlink():
            continue
        try:
            resolved_node = node.resolve()
        except OSError as exc:
            raise PathSecurityError(
                f"Unable to resolve symbolic link safely: {node}",
                details={"path": str(node)},
            ) from exc

        # Allow canonical OS root aliases (e.g., /tmp -> /private/tmp) only if they are
        # an ancestor of an already-resolved allowed directory, or stay within allowed_dirs.
        inside_allowed = any(resolved_node.is_relative_to(allowed) for allowed in allowed_dirs)
        is_allowed_ancestor = any(
            allowed == resolved_node or allowed.is_relative_to(resolved_node)
            for allowed in allowed_dirs
        )
        if not inside_allowed and not is_allowed_ancestor:
            raise PathSecurityError(
                f"Symbolic link outside allowed directories is not permitted: {node}",
                details={"path": str(node)},
            )

        if node == candidate and not inside_allowed:
            raise PathSecurityError(
                f"Target symbolic link escapes allowed directories: {node}",
                details={"path": str(node)},
            )


def _check_pcap_magic_header(path: Path) -> None:
    """Verify the file begins with a valid PCAP or PCAPNG 4-byte magic header."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        raise PathSecurityError(
            f"Unable to open capture file for reading: {path.name}",
            details={"file": str(path)},
        ) from exc

    if len(magic) < 4:
        raise ValidationError(
            f"File '{path.name}' is too small to be a valid PCAP or PCAPNG capture.",
            details={"file": str(path), "bytes_read": len(magic)},
        )
    if magic not in _PCAP_MAGIC_HEADERS:
        raise ValidationError(
            f"File '{path.name}' does not have a valid PCAP or PCAPNG magic header.",
            details={"file": str(path), "magic_hex": magic.hex()},
        )


def validate_pcap_input_path(
    raw_path: str | Path,
    settings: Settings | None = None,
    *,
    allow_output_dir: bool = False,
    allow_buffer_dir: bool = False,
) -> Path:
    """Validate and resolve a read-only PCAP/PCAPNG input path against security guardrails."""
    effective_settings = settings or get_settings()
    raw_text = _raw_path_to_text(raw_path, "pcap_path")

    allowed_dirs = [
        directory.resolve() for directory in effective_settings.resolved_pcap_allowed_directories()
    ]
    if allow_output_dir:
        output_dir = effective_settings.resolved_output_directory().resolve()
        if output_dir not in allowed_dirs:
            allowed_dirs.append(output_dir)
    if allow_buffer_dir:
        buffer_dir = effective_settings.resolved_buffer_directory().resolve()
        if buffer_dir not in allowed_dirs:
            allowed_dirs.append(buffer_dir)

    if not allowed_dirs:
        raise PathSecurityError(
            "No allowed PCAP directories are configured (PCAP_ALLOWED_DIRECTORIES is empty)."
        )

    candidate = Path(raw_text).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate

    _ensure_no_escaping_symlinks(candidate, allowed_dirs)

    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathSecurityError(
            f"Failed to resolve capture path: {raw_text}",
            details={"path": raw_text},
        ) from exc

    if not any(
        resolved.is_relative_to(allowed) and resolved != allowed for allowed in allowed_dirs
    ):
        raise PathSecurityError(
            f"Capture path '{raw_text}' is outside configured allowed directories.",
            details={"path": raw_text},
        )

    if not resolved.exists():
        raise PathSecurityError(
            f"Capture file does not exist: {resolved.name}",
            details={"file": str(resolved)},
        )

    try:
        file_stat = resolved.stat()
    except OSError as exc:
        raise PathSecurityError(
            f"Unable to inspect capture file metadata: {resolved.name}",
            details={"file": str(resolved)},
        ) from exc

    if not stat.S_ISREG(file_stat.st_mode) or not resolved.is_file():
        raise PathSecurityError(
            f"Capture path is not a regular file: {resolved.name}",
            details={"file": str(resolved)},
        )

    size_bytes = file_stat.st_size
    if size_bytes == 0:
        raise ValidationError(
            f"Capture file '{resolved.name}' is empty (0 bytes).",
            details={"file": str(resolved)},
        )

    max_bytes = effective_settings.max_pcap_file_size_mb * 1024 * 1024
    if size_bytes > max_bytes:
        raise ValidationError(
            f"Capture file '{resolved.name}' ({size_bytes} bytes) exceeds maximum allowed size "
            f"of {effective_settings.max_pcap_file_size_mb} MB.",
            details={
                "file": str(resolved),
                "size_bytes": size_bytes,
                "max_bytes": max_bytes,
            },
        )

    _check_pcap_magic_header(resolved)
    return resolved


def _sanitize_output_filename(filename: str, allowed_extensions: Sequence[str]) -> str:
    """Validate output filename characters, reserved names, and extension."""
    if not filename or filename in {".", ".."}:
        raise PathSecurityError("Output filename must not be empty or relative marker.")
    if filename.startswith("-"):
        raise PathSecurityError(
            f"Output filename must not start with '-': {filename}",
            details={"filename": filename},
        )
    if _INVALID_FILENAME_CHARS_RE.search(filename):
        raise PathSecurityError(
            f"Output filename contains disallowed characters: {filename}",
            details={"filename": filename},
        )

    stem = Path(filename).stem.upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise PathSecurityError(
            f"Output filename uses a reserved OS device name: {filename}",
            details={"filename": filename},
        )

    normalized_exts = {
        ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in allowed_extensions
    }
    suffix = Path(filename).suffix.lower()
    if not suffix or suffix not in normalized_exts:
        raise PathSecurityError(
            f"Output file extension '{suffix or '(none)'}' is not permitted; "
            f"allowed extensions: {sorted(normalized_exts)}.",
            details={"filename": filename, "allowed_extensions": sorted(normalized_exts)},
        )
    return filename


def validate_output_path(
    raw_path_or_filename: str | Path,
    settings: Settings | None = None,
    *,
    allowed_extensions: Sequence[str] = (".json", ".md", ".pcapng", ".pcap"),
    overwrite: bool = False,
) -> Path:
    """Validate and resolve an output file path strictly inside `output_allowed_directory`."""
    effective_settings = settings or get_settings()
    raw_text = _raw_path_to_text(raw_path_or_filename, "output_path")
    output_dir = effective_settings.resolved_output_directory().resolve()

    raw_candidate = Path(raw_text).expanduser()
    if raw_candidate.is_absolute():
        candidate = raw_candidate
    else:
        cwd_candidate = Path.cwd() / raw_candidate
        if (
            is_path_within_directory(cwd_candidate, output_dir)
            and cwd_candidate.resolve() != output_dir
        ):
            candidate = cwd_candidate
        else:
            candidate = output_dir / raw_candidate

    _sanitize_output_filename(candidate.name, allowed_extensions)
    _ensure_no_escaping_symlinks(candidate, [output_dir], reject_leaf_symlink=True)

    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathSecurityError(
            f"Failed to resolve output path: {raw_text}",
            details={"path": raw_text},
        ) from exc

    if not resolved.is_relative_to(output_dir) or resolved == output_dir:
        raise PathSecurityError(
            f"Output path '{raw_text}' is outside allowed output directory.",
            details={"path": raw_text},
        )

    if resolved.exists():
        if resolved.is_dir():
            raise PathSecurityError(
                f"Output path points to a directory, not a file: {resolved.name}",
                details={"path": str(resolved)},
            )
        if not overwrite:
            raise PathSecurityError(
                f"Output file already exists and overwrite is disabled: {resolved.name}",
                details={"path": str(resolved)},
            )

    return resolved


def validate_buffer_directory(settings: Settings | None = None) -> Path:
    """Validate, check symlinks/traversal, and ensure the circular buffer directory exists."""
    effective_settings = settings or get_settings()
    raw_text = _raw_path_to_text(effective_settings.buffer_directory, "buffer_directory")

    raw_candidate = Path(raw_text).expanduser()
    is_relative = not raw_candidate.is_absolute()
    candidate = (Path.cwd().resolve() / raw_candidate) if is_relative else raw_candidate

    if is_relative:
        _ensure_no_escaping_symlinks(
            candidate,
            [Path.cwd().resolve()],
            reject_leaf_symlink=True,
        )
    else:
        if candidate.is_symlink():
            raise PathSecurityError(
                f"Buffer directory must not be a symbolic link: {candidate.name}",
                details={"path": str(candidate)},
            )
        for parent in candidate.parents:
            if parent.is_symlink() and parent.parent != Path(parent.anchor):
                raise PathSecurityError(
                    f"Symbolic link ancestor is not permitted in buffer directory: {parent}",
                    details={"path": str(parent)},
                )

    try:
        resolved = effective_settings.resolved_buffer_directory()
    except OSError as exc:
        raise PathSecurityError(
            f"Failed to resolve buffer directory: {raw_text}",
            details={"path": raw_text},
        ) from exc

    if resolved.is_symlink():
        raise PathSecurityError(
            f"Buffer directory must not be a symbolic link: {resolved.name}",
            details={"path": str(resolved)},
        )

    if resolved.exists():
        if not resolved.is_dir():
            raise PathSecurityError(
                f"Buffer directory path is not a directory: {resolved.name}",
                details={"path": str(resolved)},
            )
    else:
        try:
            resolved.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PathSecurityError(
                f"Unable to create circular buffer directory: {resolved}",
                details={"path": str(resolved)},
            ) from exc

    if not resolved.is_dir() or resolved.is_symlink():
        raise PathSecurityError(
            f"Validated buffer directory is not a safe directory: {resolved}",
            details={"path": str(resolved)},
        )

    return resolved
