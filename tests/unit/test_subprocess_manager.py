"""Unit tests for SubprocessManager process execution, timeouts, and cleanup."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_wireshark_enterprise.utils.exceptions import (
    TSharkExecutionError,
    TSharkTimeoutError,
    ValidationError,
)
from mcp_wireshark_enterprise.utils.subprocess_manager import (
    ManagedProcess,
    _validate_command_args,
    run_command,
    sanitize_error_message,
    start_managed_process,
    stop_managed_process,
    terminate_process_tree,
)


def test_validate_command_args_rejects_unsafe_inputs() -> None:
    """Command validation rejects string commands, empty lists, non-strings, and null bytes."""
    with pytest.raises(ValidationError, match="sequence of arguments"):
        _validate_command_args("echo hello")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="must not be empty"):
        _validate_command_args([])
    with pytest.raises(ValidationError, match="must be a string"):
        _validate_command_args(["python", 123])  # type: ignore[list-item]
    with pytest.raises(ValidationError, match="null byte"):
        _validate_command_args(["python", "arg\x00bad"])


def test_sanitize_error_message_redacts_and_truncates() -> None:
    """Error sanitization redacts Bearer tokens/secrets and enforces max_length."""
    raw = "Authorization: Bearer supersecret123\n" + ("x" * 200)
    sanitized = sanitize_error_message(raw, max_length=60)
    assert "supersecret123" not in sanitized
    assert "[REDACTED]" in sanitized
    assert sanitized.endswith("... [truncated]")


def test_run_command_executes_without_shell_and_truncates_stdout() -> None:
    """run_command runs with shell=False and caps stdout at max_stdout_bytes."""
    result = run_command(
        [sys.executable, "-c", "print('A' * 5000)"],
        timeout=10,
        max_stdout_bytes=1200,
    )
    assert result.returncode == 0
    assert result.timed_out is False
    assert result.truncated is True
    assert len(result.stdout.encode("utf-8")) == 1200


def test_run_command_shell_metacharacters_are_literal_not_interpreted() -> None:
    """Shell operators passed as arguments are never interpreted by a shell."""
    result = run_command(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", "hello; echo INJECTED"],
        timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == "hello; echo INJECTED"


def test_run_command_invalid_timeout_and_missing_executable() -> None:
    """Non-positive timeouts raise ValidationError; missing binaries raise TSharkExecutionError."""
    with pytest.raises(ValidationError, match="greater than zero"):
        run_command([sys.executable, "-V"], timeout=0)

    with pytest.raises(TSharkExecutionError, match="Executable not found"):
        run_command(["nonexistent_binary_xyz_12345"], timeout=5)


def test_run_command_oserror_on_spawn(monkeypatch: pytest.MonkeyPatch) -> None:
    """OSError during Popen spawn is wrapped in TSharkExecutionError with sanitized message."""

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise OSError("Bearer token999 failed")

    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager._spawn_popen",
        _boom,
    )
    with pytest.raises(TSharkExecutionError) as exc_info:
        run_command([sys.executable, "-V"], timeout=5)
    assert "token999" not in str(exc_info.value)


def test_run_command_timeout_terminates_process() -> None:
    """Timed-out commands raise TSharkTimeoutError and terminate the child process."""
    with pytest.raises(TSharkTimeoutError) as exc_info:
        run_command(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=1,
        )
    assert exc_info.value.timeout_seconds == 1


def test_managed_process_start_and_stop(tmp_path: Path) -> None:
    """Managed background processes can be started, checked, and cleanly terminated."""
    managed = start_managed_process(
        [sys.executable, "-c", "import sys, time; print('ready', flush=True); time.sleep(30)"],
        cwd=tmp_path,
    )
    assert isinstance(managed, ManagedProcess)
    assert managed.pid > 0
    assert managed.is_running() is True

    res = stop_managed_process(managed, grace_seconds=1.0)
    assert managed.is_running() is False
    assert res.timed_out is False


def test_start_managed_process_failure_raises_execution_error() -> None:
    """Starting a nonexistent managed executable raises TSharkExecutionError."""
    with pytest.raises(TSharkExecutionError, match="Failed to start managed subprocess"):
        start_managed_process(["nonexistent_capture_bin_xyz_999"])


def test_terminate_process_tree_posix_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    """POSIX process-group termination branch calls os.killpg cleanly when mocked."""
    proc = MagicMock(spec=subprocess.Popen)
    proc.pid = 99999
    proc.poll.return_value = None
    proc.wait.side_effect = [subprocess.TimeoutExpired("cmd", 1.0), None]

    killpg_calls: list[tuple[int, int]] = []
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.subprocess_manager.sys.platform", "linux")
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager.signal.SIGTERM", 15, raising=False
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager.signal.SIGKILL", 9, raising=False
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager.os.getpgid",
        lambda pid: pid,
        raising=False,
    )
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager.os.killpg",
        lambda pgid, sig: killpg_calls.append((pgid, sig)),
        raising=False,
    )

    terminate_process_tree(proc, grace_seconds=0.1)
    assert len(killpg_calls) == 2
    assert killpg_calls[0][0] == 99999


def test_terminate_process_tree_windows_taskkill_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows fallback invokes taskkill /F /T /PID when proc.wait times out."""
    proc = MagicMock(spec=subprocess.Popen)
    proc.pid = 77777
    proc.poll.return_value = None
    proc.wait.side_effect = [subprocess.TimeoutExpired("cmd", 1.0), None]

    run_calls: list[list[str]] = []
    monkeypatch.setattr("mcp_wireshark_enterprise.utils.subprocess_manager.sys.platform", "win32")
    monkeypatch.setattr(
        "mcp_wireshark_enterprise.utils.subprocess_manager.subprocess.run",
        lambda cmd, **_kwargs: run_calls.append(list(cmd)),
    )

    terminate_process_tree(proc, grace_seconds=0.1)
    assert run_calls == [["taskkill", "/F", "/T", "/PID", "77777"]]
    proc.kill.assert_called_once()
