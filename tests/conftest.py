"""Shared pytest fixtures for unit, security, and integration tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from mcp_wireshark_enterprise.config import Settings, reset_settings_cache
from mcp_wireshark_enterprise.services.analysis_service import AnalysisService
from mcp_wireshark_enterprise.utils.tshark_runner import TSharkRunner

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

ALL_FIXTURE_NAMES: tuple[str, ...] = (
    "normal_traffic.pcap",
    "normal_traffic.pcapng",
    "dns_anomalies.pcap",
    "tcp_anomalies_and_scan.pcap",
    "c2_beaconing.pcap",
    "data_exfiltration.pcap",
    "lateral_movement.pcap",
    "dos_pattern.pcap",
    "http_tls_sensitive.pcap",
    "malformed.pcap",
)


@pytest.fixture(autouse=True)
def _reset_settings_singleton() -> None:
    """Ensure cached Settings state never leaks across tests."""
    reset_settings_cache()
    yield
    reset_settings_cache()


@pytest.fixture
def fixtures_dir() -> Path:
    """Return the path to the synthetic PCAP/PCAPNG fixtures directory."""
    return FIXTURES_DIR


@pytest.fixture
def allowed_pcap_dir(tmp_path: Path) -> Path:
    """Create a temporary allowed directory for PCAP inputs."""
    pcap_dir = tmp_path / "allowed_pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    return pcap_dir


@pytest.fixture
def output_dir(tmp_path: Path) -> Path:
    """Create a temporary allowed directory for exports and live captures."""
    out_dir = tmp_path / "allowed_outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


@pytest.fixture
def outside_dir(tmp_path: Path) -> Path:
    """Create a directory outside PCAP_ALLOWED_DIRECTORIES and OUTPUT_ALLOWED_DIRECTORY."""
    other_dir = tmp_path / "outside_dir"
    other_dir.mkdir(parents=True, exist_ok=True)
    return other_dir


@pytest.fixture
def populate_fixtures(allowed_pcap_dir: Path) -> dict[str, Path]:
    """Copy all 10 synthetic fixtures into `allowed_pcap_dir` and return a name->Path map."""
    copied: dict[str, Path] = {}
    for name in ALL_FIXTURE_NAMES:
        src = FIXTURES_DIR / name
        dst = allowed_pcap_dir / name
        shutil.copy2(src, dst)
        copied[name] = dst
    return copied


@pytest.fixture
def test_settings(allowed_pcap_dir: Path, output_dir: Path) -> Settings:
    """Build an isolated Settings instance pointing to temp directories."""
    return Settings(
        _env_file=None,
        pcap_allowed_directories=[str(allowed_pcap_dir)],
        output_allowed_directory=str(output_dir),
        enable_live_capture=False,
        allowed_capture_interfaces=[],
        tshark_timeout_seconds=30,
        max_packet_results=200,
        log_level="INFO",
    )


@pytest.fixture
def live_capture_settings(allowed_pcap_dir: Path, output_dir: Path) -> Settings:
    """Build an isolated Settings instance with live capture enabled on `eth0` / `1`."""
    return Settings(
        _env_file=None,
        pcap_allowed_directories=[str(allowed_pcap_dir)],
        output_allowed_directory=str(output_dir),
        enable_live_capture=True,
        allowed_capture_interfaces=["eth0", "1"],
        max_capture_duration_seconds=30,
        max_capture_packets=500,
        max_capture_file_size_mb=10,
        max_concurrent_captures=1,
    )


@pytest.fixture
def tshark_runner(test_settings: Settings) -> TSharkRunner:
    """Create a TSharkRunner bound to `test_settings`."""
    return TSharkRunner(settings=test_settings)


@pytest.fixture
def analysis_service(test_settings: Settings) -> AnalysisService:
    """Create an isolated AnalysisService pointing to `allowed_pcap_dir` and `output_dir`."""
    return AnalysisService(settings=test_settings)


@pytest.fixture
def tshark_available(tshark_runner: TSharkRunner) -> Path:
    """Skip integration tests cleanly if local TShark is unavailable."""
    try:
        return tshark_runner.resolve_tshark_path()
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"Local TShark binary unavailable: {exc}")
