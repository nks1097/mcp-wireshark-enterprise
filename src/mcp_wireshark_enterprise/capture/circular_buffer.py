"""Thread-safe circular PCAP/PCAPNG ring-buffer management and window selection."""

from __future__ import annotations

import contextlib
import re
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from mcp_wireshark_enterprise.config import Settings, get_settings
from mcp_wireshark_enterprise.models.capture import BufferFileEntry, BufferStatus
from mcp_wireshark_enterprise.security.path_validation import validate_buffer_directory
from mcp_wireshark_enterprise.utils.exceptions import ValidationError
from mcp_wireshark_enterprise.utils.logger import get_logger

_LOGGER = get_logger("capture.circular_buffer")

_CAPTURE_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng"})
_RING_TIMESTAMP_RE = re.compile(r"(?:^|_)(\d{14})(?=\.(?:pcapng|pcap)$)", re.IGNORECASE)
_PCAP_MAGIC_HEADERS: frozenset[bytes] = frozenset(
    {
        b"\xa1\xb2\xc3\xd4",  # PCAP big-endian (microseconds)
        b"\xd4\xc3\xb2\xa1",  # PCAP little-endian (microseconds)
        b"\xa1\xb2\x3c\x4d",  # PCAP big-endian (nanoseconds)
        b"\x4d\x3c\xb2\xa1",  # PCAP little-endian (nanoseconds)
        b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
    }
)
_SUFFICIENT_HISTORY_RATIO = 0.90


class WindowSelectionResult(BaseModel):
    """Result of selecting circular-buffer capture files for a requested time window."""

    requested_minutes: int = Field(..., ge=1)
    window_start: str
    window_end: str
    selected_files: list[BufferFileEntry] = Field(default_factory=list)
    selected_paths: list[str] = Field(default_factory=list)
    skipped_incomplete_files: list[str] = Field(default_factory=list)
    actual_available_minutes: float = Field(default=0.0, ge=0.0)
    has_sufficient_history: bool = False
    partial_history_reason: str | None = None
    earliest_available_timestamp: str | None = None
    latest_available_timestamp: str | None = None
    total_bytes_selected: int = Field(default=0, ge=0)


def _ensure_utc(dt: datetime | None) -> datetime:
    """Return a timezone-aware UTC datetime, defaulting to ``datetime.now(UTC)``."""
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_iso_utc(timestamp: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into UTC."""
    if not timestamp:
        return None
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    return _ensure_utc(parsed)


def _normalize_path_key(path: str | Path) -> Path:
    """Normalize a filesystem path for consistent pinning and equality checks."""
    return Path(path).expanduser().resolve(strict=False)


def _coerce_paths(paths: Iterable[str | Path] | str | Path) -> list[Path]:
    """Normalize single or iterable path inputs into resolved ``Path`` keys."""
    if isinstance(paths, (str, Path)):
        return [_normalize_path_key(paths)]
    return [_normalize_path_key(item) for item in paths]


def _validate_positive_int(value: int, name: str, *, minimum: int = 1) -> int:
    """Validate that an integer limit parameter is >= ``minimum`` (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValidationError(
            f"{name} must be an integer >= {minimum}.",
            details={name: value, "minimum": minimum},
        )
    return value


def _has_valid_pcap_header(path: Path) -> bool:
    """Return True if ``path`` can be opened and starts with a valid PCAP/PCAPNG magic."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    return len(magic) == 4 and magic in _PCAP_MAGIC_HEADERS


def _parse_ring_filename_timestamp(
    filename: str,
    ctime_utc: datetime,
    mtime_utc: datetime,
) -> datetime | None:
    """Parse ``YYYYMMDDHHMMSS`` from a TShark/dumpcap ring filename into UTC.

    Dumpcap formats ring-buffer timestamps in host local time, whereas synthetic
    test filenames may use UTC. When the timestamp is within two hours of the
    file's filesystem timestamps under either interpretation, the closer match is
    selected; otherwise UTC is assumed.
    """
    match = _RING_TIMESTAMP_RE.search(filename)
    if match is None:
        return None
    stamp = match.group(1)
    try:
        parsed_utc = datetime.strptime(stamp, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None

    local_tz = datetime.now(UTC).astimezone().tzinfo or UTC
    parsed_local_utc = parsed_utc.replace(tzinfo=local_tz).astimezone(UTC)

    diff_utc = min(
        abs((parsed_utc - ctime_utc).total_seconds()),
        abs((parsed_utc - mtime_utc).total_seconds()),
    )
    diff_local = min(
        abs((parsed_local_utc - ctime_utc).total_seconds()),
        abs((parsed_local_utc - mtime_utc).total_seconds()),
    )
    if min(diff_utc, diff_local) <= 7200.0:
        return parsed_local_utc if diff_local <= diff_utc else parsed_utc
    return parsed_utc


class CircularBufferManager:
    """Manages rotating PCAP/PCAPNG buffer files, pinning, retention, and window queries."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._lock = threading.RLock()
        self._in_use_counts: dict[Path, int] = {}

    @property
    def settings(self) -> Settings:
        return self._settings

    def ensure_directory(self) -> Path:
        """Validate and ensure the configured circular-buffer directory exists."""
        return validate_buffer_directory(self._settings)

    def acquire_files(self, paths: Iterable[str | Path]) -> list[Path]:
        """Pin buffer files as in-use so retention/capacity cleanup will not delete them."""
        normalized = _coerce_paths(paths)
        with self._lock:
            for key in normalized:
                self._in_use_counts[key] = self._in_use_counts.get(key, 0) + 1
        return normalized

    def release_files(self, paths: Iterable[str | Path]) -> None:
        """Release previously acquired in-use file pins."""
        normalized = _coerce_paths(paths)
        with self._lock:
            for key in normalized:
                current = self._in_use_counts.get(key, 0)
                if current <= 1:
                    self._in_use_counts.pop(key, None)
                else:
                    self._in_use_counts[key] = current - 1

    def is_file_in_use(self, path: str | Path) -> bool:
        """Return True if ``path`` currently has an active in-use pin."""
        key = _normalize_path_key(path)
        with self._lock:
            return self._in_use_counts.get(key, 0) > 0

    @contextmanager
    def pin_files(self, paths: Iterable[str | Path]) -> Iterator[list[Path]]:
        """Context manager pinning files for safe concurrent read/analysis."""
        acquired = self.acquire_files(paths)
        try:
            yield acquired
        finally:
            self.release_files(acquired)

    def _build_entry(self, file_path: Path) -> BufferFileEntry | None:
        """Inspect a capture segment on disk and construct a ``BufferFileEntry``."""
        try:
            stat_result = file_path.stat()
        except OSError:
            return None

        resolved = file_path.resolve()
        mtime_utc = datetime.fromtimestamp(stat_result.st_mtime, tz=UTC)
        ctime_raw = datetime.fromtimestamp(stat_result.st_ctime, tz=UTC)
        created_utc = min(ctime_raw, mtime_utc)

        parsed_start = _parse_ring_filename_timestamp(file_path.name, created_utc, mtime_utc)
        if parsed_start is not None:
            start_dt = parsed_start
            delta = (mtime_utc - start_dt).total_seconds()
            max_expected_span = max(self._settings.buffer_rotation_seconds * 2, 7200)
            if -60.0 <= delta <= max_expected_span:
                end_dt = max(start_dt, mtime_utc)
            else:
                end_dt = start_dt + timedelta(seconds=self._settings.buffer_rotation_seconds)
        else:
            start_dt = created_utc
            end_dt = max(start_dt, mtime_utc)

        in_use = self._in_use_counts.get(resolved, 0) > 0
        return BufferFileEntry(
            file_path=str(resolved),
            filename=file_path.name,
            size_bytes=stat_result.st_size,
            created_at=created_utc.isoformat(),
            modified_at=mtime_utc.isoformat(),
            start_timestamp=start_dt.isoformat(),
            end_timestamp=end_dt.isoformat(),
            packet_count=None,
            in_use=in_use,
        )

    def list_buffer_files(self) -> list[BufferFileEntry]:
        """Discover ``.pcap`` and ``.pcapng`` files in the buffer sorted chronologically."""
        buffer_dir = self.ensure_directory()
        with self._lock:
            entries: list[tuple[datetime, datetime, str, BufferFileEntry]] = []
            try:
                candidates = list(buffer_dir.iterdir())
            except OSError as exc:
                _LOGGER.warning("Failed to list buffer directory %s: %s", buffer_dir, exc)
                return []

            for candidate in candidates:
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                if candidate.suffix.lower() not in _CAPTURE_EXTENSIONS:
                    continue
                entry = self._build_entry(candidate)
                if entry is None:
                    continue
                start_dt = _parse_iso_utc(entry.start_timestamp) or datetime.min.replace(tzinfo=UTC)
                end_dt = _parse_iso_utc(entry.end_timestamp) or start_dt
                entries.append((start_dt, end_dt, entry.filename, entry))

            entries.sort(key=lambda item: (item[0], item[1], item[2]))
            return [item[3] for item in entries]

    def _delete_file_safely(self, path: Path) -> bool:
        """Delete a buffer segment while handling concurrent disappearance or OS locks."""
        try:
            path.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            _LOGGER.warning("Could not remove buffer file %s: %s", path.name, exc)
            return False

    def enforce_limits(
        self,
        *,
        retention_minutes: int | None = None,
        max_size_mb: int | None = None,
        max_files: int | None = None,
        active_file: str | Path | None = None,
        now: datetime | None = None,
    ) -> dict[str, int]:
        """Enforce retention age, file count, and disk capacity limits on the buffer.

        The currently active ring file (``active_file``) and any pinned ``in_use``
        files are never deleted.
        """
        eff_retention = (
            self._settings.buffer_retention_minutes
            if retention_minutes is None
            else _validate_positive_int(retention_minutes, "retention_minutes")
        )
        eff_max_size_mb = (
            self._settings.buffer_max_size_mb
            if max_size_mb is None
            else _validate_positive_int(max_size_mb, "max_size_mb")
        )
        eff_max_files = (
            self._settings.buffer_max_files
            if max_files is None
            else _validate_positive_int(max_files, "max_files")
        )

        current_time = _ensure_utc(now)
        retention_cutoff = current_time - timedelta(minutes=eff_retention)
        max_bytes = eff_max_size_mb * 1024 * 1024
        active_key = _normalize_path_key(active_file) if active_file is not None else None

        deleted_retention = 0
        deleted_capacity = 0
        skipped_in_use_paths: set[Path] = set()

        with self._lock:
            entries = self.list_buffer_files()
            remaining: list[BufferFileEntry] = []

            # Phase 1: Age-based retention cleanup
            for entry in entries:
                entry_key = _normalize_path_key(entry.file_path)
                is_active = active_key is not None and entry_key == active_key
                ref_end = _parse_iso_utc(entry.end_timestamp) or _parse_iso_utc(entry.modified_at)
                expired = ref_end is not None and ref_end < retention_cutoff

                if not expired:
                    remaining.append(entry)
                    continue
                if is_active:
                    remaining.append(entry)
                    continue
                if entry.in_use or self._in_use_counts.get(entry_key, 0) > 0:
                    skipped_in_use_paths.add(entry_key)
                    remaining.append(entry)
                    continue
                if self._delete_file_safely(Path(entry.file_path)):
                    deleted_retention += 1
                else:
                    remaining.append(entry)

            # Phase 2: Capacity cleanup (file count and total bytes), oldest first
            total_files = len(remaining)
            total_bytes = sum(item.size_bytes for item in remaining)

            for entry in remaining:
                if total_files <= eff_max_files and total_bytes <= max_bytes:
                    break
                entry_key = _normalize_path_key(entry.file_path)
                is_active = active_key is not None and entry_key == active_key
                if is_active:
                    continue
                if entry.in_use or self._in_use_counts.get(entry_key, 0) > 0:
                    skipped_in_use_paths.add(entry_key)
                    continue
                if self._delete_file_safely(Path(entry.file_path)):
                    deleted_capacity += 1
                    total_files -= 1
                    total_bytes -= entry.size_bytes

        return {
            "deleted_retention": deleted_retention,
            "deleted_capacity": deleted_capacity,
            "skipped_in_use": len(skipped_in_use_paths),
        }

    def select_files_for_window(
        self,
        minutes: int,
        *,
        now: datetime | None = None,
        active_file: str | Path | None = None,
    ) -> WindowSelectionResult:
        """Select valid capture files overlapping ``[now - minutes, now]``."""
        requested_minutes = _validate_positive_int(minutes, "minutes")
        window_end = _ensure_utc(now)
        window_start = window_end - timedelta(minutes=requested_minutes)
        active_key = _normalize_path_key(active_file) if active_file is not None else None

        with self._lock:
            entries = self.list_buffer_files()
            # Ensure an explicitly supplied active_file inside buffer_dir is accounted for
            if active_key is not None and active_key.is_file():
                known_keys = {_normalize_path_key(item.file_path) for item in entries}
                if (
                    active_key not in known_keys
                    and active_key.suffix.lower() in _CAPTURE_EXTENSIONS
                ):
                    extra_entry = self._build_entry(active_key)
                    if extra_entry is not None:
                        entries.append(extra_entry)

        selected: list[BufferFileEntry] = []
        skipped_incomplete: list[str] = []
        valid_starts: list[datetime] = []
        valid_ends: list[datetime] = []

        for entry in entries:
            file_start = _parse_iso_utc(entry.start_timestamp) or _parse_iso_utc(entry.created_at)
            file_end = _parse_iso_utc(entry.end_timestamp) or _parse_iso_utc(entry.modified_at)
            if file_start is None or file_end is None:
                continue

            overlaps = file_end >= window_start and file_start <= window_end
            if not overlaps:
                continue

            candidate_path = Path(entry.file_path)
            if entry.size_bytes <= 0 or not _has_valid_pcap_header(candidate_path):
                skipped_incomplete.append(entry.file_path)
                continue

            selected.append(entry)
            valid_starts.append(file_start)
            valid_ends.append(file_end)

        if not selected:
            reason_parts = [
                (
                    f"No valid buffered capture files cover the requested "
                    f"{requested_minutes}-minute window "
                    f"({window_start.isoformat()} to {window_end.isoformat()})."
                )
            ]
            if skipped_incomplete:
                reason_parts.append(
                    f"Skipped {len(skipped_incomplete)} empty or incomplete capture file(s)."
                )
            return WindowSelectionResult(
                requested_minutes=requested_minutes,
                window_start=window_start.isoformat(),
                window_end=window_end.isoformat(),
                selected_files=[],
                selected_paths=[],
                skipped_incomplete_files=skipped_incomplete,
                actual_available_minutes=0.0,
                has_sufficient_history=False,
                partial_history_reason=" ".join(reason_parts),
                earliest_available_timestamp=None,
                latest_available_timestamp=None,
                total_bytes_selected=0,
            )

        earliest_dt = min(valid_starts)
        latest_dt = max(valid_ends)
        raw_available_minutes = max(0.0, (window_end - earliest_dt).total_seconds() / 60.0)
        actual_available_minutes = round(min(float(requested_minutes), raw_available_minutes), 2)
        has_sufficient = actual_available_minutes >= (requested_minutes * _SUFFICIENT_HISTORY_RATIO)

        partial_reason: str | None = None
        if actual_available_minutes < float(requested_minutes):
            coverage_pct = min(
                100.0, round((actual_available_minutes / float(requested_minutes)) * 100.0, 1)
            )
            partial_reason = (
                f"Circular buffer covers {actual_available_minutes:.2f} of "
                f"{requested_minutes} requested minutes ({coverage_pct}%); earliest buffered "
                f"segment starts at {earliest_dt.isoformat()}."
            )
            if skipped_incomplete:
                partial_reason += (
                    f" Additionally, {len(skipped_incomplete)} "
                    "incomplete/empty file(s) were skipped."
                )

        return WindowSelectionResult(
            requested_minutes=requested_minutes,
            window_start=window_start.isoformat(),
            window_end=window_end.isoformat(),
            selected_files=selected,
            selected_paths=[item.file_path for item in selected],
            skipped_incomplete_files=skipped_incomplete,
            actual_available_minutes=actual_available_minutes,
            has_sufficient_history=has_sufficient,
            partial_history_reason=partial_reason,
            earliest_available_timestamp=earliest_dt.isoformat(),
            latest_available_timestamp=latest_dt.isoformat(),
            total_bytes_selected=sum(item.size_bytes for item in selected),
        )

    def get_status(self) -> BufferStatus:
        """Return a snapshot of circular buffer capacity, limits, and time coverage."""
        if not self._settings.buffer_enabled:
            resolved_dir = self._settings.resolved_buffer_directory()
            if resolved_dir.is_dir() and not resolved_dir.is_symlink():
                entries = self.list_buffer_files()
            else:
                entries = []
            directory_str = str(resolved_dir)
        else:
            directory_str = str(self.ensure_directory())
            entries = self.list_buffer_files()

        total_size = sum(item.size_bytes for item in entries)
        oldest_str = entries[0].start_timestamp if entries else None
        newest_str = entries[-1].end_timestamp if entries else None

        coverage_minutes = 0.0
        oldest_dt = _parse_iso_utc(oldest_str)
        newest_dt = _parse_iso_utc(newest_str)
        if oldest_dt is not None and newest_dt is not None:
            coverage_minutes = round(max(0.0, (newest_dt - oldest_dt).total_seconds() / 60.0), 2)

        return BufferStatus(
            enabled=self._settings.buffer_enabled,
            directory=directory_str,
            total_files=len(entries),
            total_size_bytes=total_size,
            max_size_mb=self._settings.buffer_max_size_mb,
            max_files=self._settings.buffer_max_files,
            retention_minutes=self._settings.buffer_retention_minutes,
            rotation_seconds=self._settings.buffer_rotation_seconds,
            oldest_timestamp=oldest_str,
            newest_timestamp=newest_str,
            coverage_minutes=coverage_minutes,
        )

    def count_valid_files(self) -> int:
        """Return the number of non-empty buffer files with valid PCAP/PCAPNG headers."""
        count = 0
        for entry in self.list_buffer_files():
            if entry.size_bytes > 0 and _has_valid_pcap_header(Path(entry.file_path)):
                count += 1
        return count

    def clear_unlocked(self) -> int:
        """Remove all unpinned capture files from the buffer directory (helper for cleanup)."""
        removed = 0
        with self._lock:
            for entry in self.list_buffer_files():
                if entry.in_use:
                    continue
                with contextlib.suppress(OSError):
                    Path(entry.file_path).unlink()
                    removed += 1
        return removed
