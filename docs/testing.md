# Testing, Synthetic Fixtures & CI/Security Checks

This guide explains how to regenerate synthetic packet captures, run the test suite, verify code quality and static security checks, and understand the repository's GitHub Actions workflows.

---

## 1. Test Environment Setup

Install the package with the `[dev]` extras defined in [pyproject.toml](../pyproject.toml):

```bash
# Windows (PowerShell)
.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Linux / macOS
.venv/bin/python -m pip install -e ".[dev]"
```

Included tools:
- `pytest` & `pytest-cov`
- `ruff` (linting and formatting)
- `mypy` (strict static type checking)
- `bandit` (Python SAST)
- `pip-audit` (dependency vulnerability audit)

---

## 2. Synthetic PCAP/PCAPNG Fixtures (`scripts/generate_fixtures.py`)

All test captures in `tests/fixtures/` are **100% synthetic, deterministic, and offline**—generated using only the Python standard library (`struct`, `random`, `hashlib`, `socket`, `pathlib`) with RFC 1918 / RFC 5737 test IP ranges and RFC 2606 reserved domains (`.invalid`, `.example.*`). No real or sensitive network traffic is included.

To regenerate all 10 fixtures:

```bash
python scripts/generate_fixtures.py
# Or specify a custom output directory:
python scripts/generate_fixtures.py --output-dir tests/fixtures
```

### Fixture Inventory

| Fixture File | Format | Scenario & Contents |
| --- | --- | --- |
| `normal_traffic.pcap` | PCAP | Clean baseline Ethernet/IPv4/DNS, HTTP (`GET /index.html` -> `200 OK`), and UDP telemetry. |
| `normal_traffic.pcapng` | PCAPNG | Valid PCAPNG (`SHB` + `IDB` + `EPB`) with DNS, HTTP (`GET /health`), and UDP traffic. |
| `dns_anomalies.pcap` | PCAP | Baseline DNS + `NXDOMAIN` bursts (`*.missing.invalid`, `*.dga-sim.example.invalid`) + 20 high-entropy TXT subdomain queries (`*.tunnel.example.invalid`). |
| `tcp_anomalies_and_scan.pcap` | PCAP | TCP SYN port scan across 25+ destination ports with RST responses, TCP retransmissions, and unexpected RSTs. |
| `c2_beaconing.pcap` | PCAP | Periodic connections (`192.168.10.50` -> `198.51.100.77`) at regular ~10s intervals with consistent small payloads. |
| `data_exfiltration.pcap` | PCAP | High-volume outbound TCP transfer (`192.168.10.25` -> `203.0.113.88`) exceeding outbound byte asymmetry heuristics. |
| `lateral_movement.pcap` | PCAP | Internal fan-out from `192.168.10.40` to multiple `192.168.10.*` hosts across admin ports (`445`, `3389`, `5985`, `22`). |
| `dos_pattern.pcap` | PCAP | High-rate SYN burst targeting `192.168.10.100:80` within a tight sub-second window. |
| `http_tls_sensitive.pcap` | PCAP | Cleartext HTTP with synthetic credentials (`Authorization: Bearer ...`, `Cookie: ...`) + valid TLS `ClientHello`/`ServerHello` with SNI for redaction and metadata tests. |
| `malformed.pcap` | PCAP | Intentionally truncated/corrupted bytes for testing graceful failure handling. |

---

## 3. Running Tests (`pytest`)

Pytest configuration in [pyproject.toml](../pyproject.toml) sets `testpaths = ["tests"]`, `pythonpath = ["src"]`, `addopts = "-ra --strict-markers"`, and defines two markers:
- `integration`: tests requiring a local `tshark` binary
- `slow`: longer-running tests

### Run the Full Suite with Coverage

```bash
pytest --cov=mcp_wireshark_enterprise --cov-report=term-missing --cov-report=xml --cov-fail-under=80
```

### Run Targeted Subsets

```bash
# Unit tests only (no TShark binary required if mocked)
pytest tests/unit

# Security guardrail tests (path traversal, filter/arg injection, redaction, live capture gates)
pytest tests/security

# Integration tests (requires local TShark)
pytest tests/integration -m integration

# Exclude TShark-dependent integration tests
pytest -m "not integration"
```

### Test Categories & Continuous Monitoring Coverage

The `tests/` directory is organized into three test tiers:

- **`tests/unit/`**:
  - `test_config.py`, `test_models.py`, `test_tshark_runner.py`, `test_subprocess_manager.py`: Configuration bounds (including `BUFFER_*` and `CONTINUOUS_MONITORING_MAX_RESTARTS`), Pydantic models (`MonitoringState`, `BufferStatus`, `ContinuousMonitoringStatus`, `BufferFileEntry`), binary resolution, and isolated process-tree cleanup.
  - `test_capture.py`: Single-shot `LiveCaptureManager` limits/sessions/diagnostics plus `CircularBufferManager` and `ContinuousMonitorManager` lifecycle checks (ring rotation args, in-use pinning, retention/capacity pruning, active-file protection, and bounded crash recovery).
  - `test_services.py` & `test_analyzers_and_server.py`: `EvidenceService` redaction/deduplication, `CorrelationService` clustering, `ReportingService` exports, `TemporalAnalysisService` window slicing, partial-history reporting, alert history filtering, and FastMCP server tool/resource/prompt registration.
- **`tests/security/`**:
  - `test_input_and_path_security.py` & `test_runtime_security_and_redaction.py`: Path traversal and symlink escape blocking (including `validate_buffer_directory`), BPF vs. display filter separation, argument injection prevention, magic-header checks, live-capture/continuous-monitoring authorization gates (`ENABLE_LIVE_CAPTURE`, `BUFFER_ENABLED`, `ALLOWED_CAPTURE_INTERFACES`, `authorized=True`), and STDERR/response credential redaction.
- **`tests/integration/`**:
  - `test_tshark_analyzers_integration.py` & `test_mcp_stdio_integration.py`: End-to-end TShark dissection against synthetic fixtures in `tests/fixtures/`, live STDIO MCP client discovery (`list_tools`, `list_resources`, `list_prompts`), and temporal-window slicing over local capture files using real `tshark` / `mergecap` binaries.

### Coverage Configuration

`[tool.coverage.run]` measures branch coverage across `src/mcp_wireshark_enterprise` (omitting `__main__.py`). CI enforces `--cov-fail-under=80` (80% minimum overall coverage).

---

## 4. Linting, Formatting & Static Type Checking

Run the exact same checks enforced by CI:

```bash
# Ruff lint check
ruff check src tests

# Ruff formatting check
ruff format --check src tests

# Strict Mypy type checking (strict = true in pyproject.toml)
mypy src
```

---

## 5. Static Security & Dependency Hygiene Checks

Run local security checks matching `.github/workflows/security.yml`:

```bash
# Bandit SAST scan
bandit -r src -c pyproject.toml

# Dependency vulnerability audit
pip-audit
```

---

## 6. GitHub Actions Workflows

The repository defines two GitHub Actions workflows with least-privilege permissions (`permissions: contents: read`):

### `.github/workflows/ci.yml`
- **Triggers**: `push` and `pull_request` to `main`, plus `workflow_dispatch`.
- **Matrix**: Python `3.11` and `3.12` on `ubuntu-latest`.
- **Steps**:
  1. Installs `tshark` non-interactively via `apt-get` (`--no-install-recommends`) so integration tests execute against a real TShark binary.
  2. Installs `pip install -e ".[dev]"`.
  3. Runs `ruff check src tests`.
  4. Runs `ruff format --check src tests`.
  5. Runs `mypy src`.
  6. Runs `pytest --cov=mcp_wireshark_enterprise --cov-report=term-missing --cov-report=xml --cov-fail-under=80` and uploads `coverage.xml` on Python 3.12.

### `.github/workflows/security.yml`
- **Triggers**: `push` and `pull_request` to `main`, weekly schedule (`0 6 * * 1`, Monday 06:00 UTC), and `workflow_dispatch`.
- **Jobs**:
  1. **`sast-and-dependencies`**: Runs `bandit -r src -c pyproject.toml` and `pip-audit`.
  2. **`secret-scan`**: Runs `gitleaks/gitleaks-action@v2` with full git history (`fetch-depth: 0`).
  3. **`config-hygiene`**: Verifies `.env.example` keeps `ENABLE_LIVE_CAPTURE=false` and `ALLOWED_CAPTURE_INTERFACES` empty, ensures no `.env`, `.env.local`, `.pem`, `.key`, `.p12`, or `.pfx` files are tracked, and scans tracked text files for common secret patterns (private keys, AWS keys, GitHub PATs, Slack tokens).

> **Important Disclaimer:** Passing CI and automated security workflows provides baseline continuous verification only. **It does not constitute a formal security audit, penetration test, or compliance certification.**
