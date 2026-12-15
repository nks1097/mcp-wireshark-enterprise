"""Safe subprocess execution with process-tree cleanup, timeouts, and output bounds."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess  # nosec B404
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from mcp_wireshark_enterprise.utils.exceptions import (
    TSharkExecutionError,
    TSharkTimeoutError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.logger import get_logger, redact_sensitive_data

_LOGGER = get_logger("subprocess_manager")
_DRAIN_CHUNK_SIZE = 65536


@dataclass(slots=True)
class SubprocessResult:
    """Result returned by a completed bounded subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    truncated: bool
    timed_out: bool
    duration_seconds: float
    command: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ManagedProcess:
    """Handle for a long-running managed background process (e.g., live capture)."""

    process: subprocess.Popen[bytes]
    command: list[str]
    started_at: float

    @property
    def pid(self) -> int:
        return self.process.pid

    def is_running(self) -> bool:
        return self.process.poll() is None


def sanitize_error_message(text: str, max_length: int = 1000) -> str:
    """Redact sensitive data and bound error text length."""
    cleaned = redact_sensitive_data(text).strip()
    if len(cleaned) > max_length:
        return f"{cleaned[:max_length]}... [truncated]"
    return cleaned


def _validate_command_args(cmd: Sequence[str]) -> list[str]:
    """Validate command list before invoking subprocess without shell."""
    if isinstance(cmd, (str, bytes)):
        raise ValidationError("Command must be provided as a sequence of arguments, not a string.")
    args = list(cmd)
    if not args:
        raise ValidationError("Command argument list must not be empty.")
    for index, arg in enumerate(args):
        if not isinstance(arg, str):
            raise ValidationError(f"Command argument at index {index} must be a string.")
        if "\x00" in arg:
            raise ValidationError(f"Command argument at index {index} contains null byte.")
    return args


def _spawn_popen(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> subprocess.Popen[bytes]:
    """Spawn a Popen process with `shell=False` and an isolated process group."""
    cwd_str = str(cwd) if cwd is not None else None
    env_dict = dict(env) if env is not None else None
    if sys.platform == "win32":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0
        )
        # Rationale: args are validated via _validate_command_args and shell=False is enforced.
        return subprocess.Popen(  # nosec B603
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            cwd=cwd_str,
            env=env_dict,
            creationflags=creationflags,
        )
    # Rationale: args are validated via _validate_command_args and shell=False is enforced.
    return subprocess.Popen(  # nosec B603
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        cwd=cwd_str,
        env=env_dict,
        start_new_session=True,
    )


def terminate_process_tree(proc: subprocess.Popen[bytes], grace_seconds: float = 2.0) -> None:
    """Terminate a process and all its child processes cleanly across Windows and POSIX."""
    if proc.poll() is not None:
        return

    pid = proc.pid
    if sys.platform == "win32":
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.terminate()
            proc.wait(timeout=grace_seconds)
            return

        # Force-kill entire process tree via taskkill (shell=False)
        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            # Rationale: fixed Windows taskkill fallback with integer PID and shell=False.
            subprocess.run(  # nosec B603 B607
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                check=False,
                shell=False,
                timeout=5,
                creationflags=creationflags,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            _LOGGER.warning("taskkill fallback failed for PID %s: %s", pid, exc)
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)
        return

    # POSIX process group termination
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGTERM)
        proc.wait(timeout=grace_seconds)
        return
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=2.0)


def _read_bounded_stream(
    stream: object,
    max_bytes: int,
    chunks: list[bytes],
    truncated_flag: list[bool],
) -> None:
    """Read bytes from a binary pipe up to `max_bytes`, draining remaining bytes safely."""
    read_fn = getattr(stream, "read", None)
    if read_fn is None:
        return
    total = 0
    while True:
        data: bytes = read_fn(_DRAIN_CHUNK_SIZE)
        if not data:
            break
        remaining = max_bytes - total
        if remaining > 0:
            if len(data) <= remaining:
                chunks.append(data)
                total += len(data)
            else:
                chunks.append(data[:remaining])
                total += remaining
                truncated_flag[0] = True
        else:
            truncated_flag[0] = True


def run_command(
    cmd: Sequence[str],
    *,
    timeout: int = 30,
    max_stdout_bytes: int = 10_485_760,
    max_stderr_bytes: int = 1_048_576,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> SubprocessResult:
    """Execute a command safely with `shell=False`, timeout, and bounded output capture."""
    args = _validate_command_args(cmd)
    if timeout <= 0:
        raise ValidationError("Subprocess timeout must be greater than zero.")

    start = time.monotonic()

    try:
        proc = _spawn_popen(args, cwd=cwd, env=env)
    except FileNotFoundError as exc:
        raise TSharkExecutionError(
            f"Executable not found: {args[0]}",
            details={"executable": args[0]},
        ) from exc
    except OSError as exc:
        raise TSharkExecutionError(
            f"Failed to start subprocess {args[0]}: {sanitize_error_message(str(exc))}",
            details={"executable": args[0]},
        ) from exc

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_truncated = [False]
    stderr_truncated = [False]

    stdout_thread = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stdout, max_stdout_bytes, stdout_chunks, stdout_truncated),
        daemon=True,
    )
    stderr_thread = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stderr, max_stderr_bytes, stderr_chunks, stderr_truncated),
        daemon=True,
    )
    stdout_thread.start()
    stderr_thread.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _LOGGER.warning(
            "Subprocess timed out after %ss; terminating process tree (PID %s)",
            timeout,
            proc.pid,
        )
        terminate_process_tree(proc)
    finally:
        stdout_thread.join(timeout=2.0)
        stderr_thread.join(timeout=2.0)
        if proc.stdout is not None:
            with contextlib.suppress(OSError):
                proc.stdout.close()
        if proc.stderr is not None:
            with contextlib.suppress(OSError):
                proc.stderr.close()

    duration = time.monotonic() - start
    stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")

    if timed_out:
        raise TSharkTimeoutError(
            f"Subprocess timed out after {timeout} seconds.",
            timeout_seconds=timeout,
            stderr_excerpt=sanitize_error_message(stderr_text) or None,
        )

    return SubprocessResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout_text,
        stderr=stderr_text,
        truncated=stdout_truncated[0],
        timed_out=False,
        duration_seconds=round(duration, 4),
        command=args,
    )


def start_managed_process(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ManagedProcess:
    """Start a managed long-running subprocess (e.g., tshark/dumpcap live capture)."""
    args = _validate_command_args(cmd)

    try:
        proc = _spawn_popen(args, cwd=cwd, env=env)
    except OSError as exc:
        raise TSharkExecutionError(
            f"Failed to start managed subprocess {args[0]}: {sanitize_error_message(str(exc))}",
            details={"executable": args[0]},
        ) from exc

    return ManagedProcess(process=proc, command=args, started_at=time.monotonic())


def stop_managed_process(managed: ManagedProcess, grace_seconds: float = 2.0) -> SubprocessResult:
    """Stop a managed subprocess cleanly and return any buffered stderr/stdout."""
    terminate_process_tree(managed.process, grace_seconds=grace_seconds)

    stdout_bytes = b""
    stderr_bytes = b""
    if managed.process.stdout is not None:
        try:
            stdout_bytes = managed.process.stdout.read(65536)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                managed.process.stdout.close()
    if managed.process.stderr is not None:
        try:
            stderr_bytes = managed.process.stderr.read(65536)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                managed.process.stderr.close()

    duration = time.monotonic() - managed.started_at
    return SubprocessResult(
        returncode=managed.process.returncode if managed.process.returncode is not None else 0,
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
        truncated=False,
        timed_out=False,
        duration_seconds=round(duration, 4),
        command=managed.command,
    )
