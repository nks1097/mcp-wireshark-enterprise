# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security findings privately to the repository maintainers with:
- A clear description of the vulnerability and affected component
- Steps to reproduce or a minimal proof-of-concept
- Potential impact assessment (e.g., path traversal, filter/argument injection, unauthorized live capture, secret leakage)

We aim to acknowledge vulnerability reports within 48 hours and provide an initial remediation assessment within 5 business days.

---

## Threat Model & Security Architecture

`mcp-wireshark-enterprise` wraps `tshark` / `dumpcap` / `capinfos` behind an MCP STDIO server for defensive packet forensics and threat hunting. Because packet captures and LLM-driven tool inputs are **untrusted inputs**, the server enforces defense-in-depth controls across filesystem access, filter parsing, subprocess execution, live capture authorization, and logging.

### Key Threats Mitigated

1. **Path Traversal & Symlink Escape**
   - All PCAP/PCAPNG inputs are validated by `validate_pcap_input_path` against `PCAP_ALLOWED_DIRECTORIES` (plus `OUTPUT_ALLOWED_DIRECTORY` only when explicitly permitted for live-capture artifacts).
   - Null bytes, control characters, empty strings, and `..` traversal segments are rejected prior to path resolution.
   - Symlinks on target files and parent paths are inspected with `Path.is_symlink()`; symlinks outside or escaping allowed directories are rejected.
   - Input files must exist, be regular files, be non-empty, remain within `MAX_PCAP_FILE_SIZE_MB`, and begin with a valid PCAP (`0xa1b2c3d4`, `0xd4c3b2a1`, `0xa1b23c4d`, `0x4d3cb2a1`) or PCAPNG (`0x0a0d0d0a`) magic header.
   - Exported reports and capture outputs are restricted strictly to `OUTPUT_ALLOWED_DIRECTORY` via `validate_output_path`, with filename sanitization, extension allowlisting (`.json`, `.md`, `.pcapng`, `.pcap`), Windows reserved device name blocking, and `overwrite=False` by default.
   - Circular buffer storage is isolated to `BUFFER_DIRECTORY` and validated by `validate_buffer_directory` (`security/path_validation.py`), which rejects null bytes, control characters, `..` traversal, non-directory targets, leaf symlinks, and escaping symlink ancestors.

2. **Read-Only Guarantee on Input Captures**
   - `AccessController` enforces a strict read-only policy on input captures (`assert_read_only_operation`, `authorize_pcap_read`).
   - Original PCAP/PCAPNG files are never modified, truncated, or overwritten. Temporal window analysis operates on shared read-only snapshot copies inside an ephemeral `tempfile.TemporaryDirectory` rather than mutating ring-buffer segments.

3. **Live Capture & Continuous Monitoring Controls (`ENABLE_LIVE_CAPTURE=false` by Default)**
   - Both bounded live packet capture and continuous background monitoring are **disabled by default** (`ENABLE_LIVE_CAPTURE=false`, `ALLOWED_CAPTURE_INTERFACES=[]`).
   - Starting either mode requires **all** of the following via `AccessController.require_live_capture_authorized`:
     - `ENABLE_LIVE_CAPTURE=true` in configuration (`CaptureDisabledError` otherwise)
     - `authorized=True` (`explicit_authorization=True`) passed explicitly by the caller (`AccessControlError` otherwise)
     - Non-empty `ALLOWED_CAPTURE_INTERFACES` allowlist containing the requested interface (or explicit wildcard `*` / `all` when the operator intentionally authorizes all host interfaces; `AccessControlError` otherwise)
   - Continuous monitoring additionally requires `BUFFER_ENABLED=true` (`CaptureDisabledError` otherwise), supports single or multi-interface capture (`-i ...` per packet adapter, excluding non-packet readers such as `etwdump` on wildcard expansion), enforces a single active monitoring session at a time, validates optional BPF `capture_filter` expressions via `validate_capture_filter`, and binds `dumpcap` (preferred) / `tshark` to bounded ring-buffer parameters (`BUFFER_ROTATION_SECONDS`, `BUFFER_RETENTION_MINUTES`, `BUFFER_MAX_SIZE_MB`, `BUFFER_MAX_FILES`, and `CONTINUOUS_MONITORING_MAX_RESTARTS`). Optional `AUTO_START_CONTINUOUS_MONITORING=true` starts background ring capture at server startup only when all live-capture and allowlist gates are satisfied.
   - **In-Use & Active-Segment Protection**: `CircularBufferManager` maintains a refcounted `RLock`-guarded pin table (`acquire_files` / `release_files` / `pin_files`). Watchdog retention and disk-capacity cleanup (`enforce_limits`) never deletes the active capture file or any pinned segment undergoing temporal slicing/analysis.
   - Bounded single-shot live captures enforce `MAX_CAPTURE_DURATION_SECONDS` (default 60s), `MAX_CAPTURE_FILE_SIZE_MB` (default 50 MB), `MAX_CAPTURE_PACKETS` (default 10,000), and `MAX_CONCURRENT_CAPTURES` (default 1).

4. **Filter & Input Validation**
   - Wireshark display filters (`-Y`) and libpcap BPF capture filters (`-f`) are validated separately by `validate_display_filter` (max 1024 chars) and `validate_capture_filter` (max 512 chars).
   - Both reject empty/whitespace filters, control characters/newlines/null bytes, leading `-` (flag injection), shell metacharacters (`;`, `&&`, `||`, `` ` ``, `$(`, `${`, `>`, `<`, unquoted `|`), and unbalanced quotes, parentheses, or brackets.
   - Capture filters additionally reject Wireshark-only display filter syntax (such as `==`, `~=`, `contains`, `matches`, and protocol-dot field names like `http.request`).
   - Strict validators in `security/validation.py` enforce canonical formatting for IPv4/IPv6 addresses, domains/hostnames, MAC addresses, IOCs, packet frame numbers, pagination bounds, UUIDs, interface IDs, and TShark `-e` field names (`[a-z0-9_.-]+`, no leading `-`).

5. **Subprocess & Argument Injection Hardening**
   - Every external invocation uses `subprocess.run` / `subprocess.Popen` with `shell=False` and explicit argument arrays.
   - `validate_tshark_args` blocks high-risk TShark flags that can load Lua scripts, plugins, or arbitrary preferences (`-X`, `-o`, `-C`, `--lua-script`, `--pref`, `--config-profile`, `--temp-dir`, `--log-file`, `--export-objects`) and ensures value flags (`-Y`, `-f`, `-e`, `-i`, `-r`, `-w`, `-z`) cannot accept flag-like operands.
   - `validate_executable_path` verifies that configured binary paths contain no traversal/control characters and resolve to regular executable files.
   - Subprocesses run in isolated process groups (`CREATE_NEW_PROCESS_GROUP` on Windows; `start_new_session=True` on POSIX) with strict timeouts (`TSHARK_TIMEOUT_SECONDS`), bounded stdout/stderr buffering (`MAX_STDOUT_BYTES`), and full process-tree termination on timeout or shutdown.

6. **Privacy, STDERR-Only Logging & Sensitive Data Redaction**
   - MCP STDIO transport requires `STDOUT` to carry only JSON-RPC protocol messages; all logs and audit events are written strictly to `STDERR`.
   - `AuditLogger` emits structured JSON audit events (`live_capture_start`, `live_capture_stop`, `continuous_monitoring_start`, `continuous_monitoring_stop`, `continuous_monitoring_recovery`, `access_denied`, `validation_failed`, `export_created`, `analysis_executed`, `temporal_analysis_executed`) through `mcp_wireshark_enterprise.audit`.
   - Sensitive credentials and tokens (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `Bearer` tokens, `Basic` auth blobs, and `password`/`secret`/`token`/`api_key` key-value pairs) are automatically redacted via `redact_sensitive_data` and `redact_dict`, and raw packet payload fields are stripped from audit records.

---

## Explicit Security & Analytical Limitations

- **No Automatic TLS Decryption**: The server does not decrypt TLS/SSL traffic, does not extract or brute-force session keys, and does not accept arbitrary TLS keylog overrides (`-o` preference overrides are blocked).
- **No External Telemetry or Network Egress**: `mcp-wireshark-enterprise` performs purely local analysis on provided PCAP/PCAPNG files and emits no external telemetry, analytics, or threat-intel API calls.
- **Heuristic Detections**: Port scan, DNS anomaly, C2 beaconing, data exfiltration, DoS burst, and lateral movement detections are heuristic indicators grounded in packet/flow metadata. They may produce false positives on benign traffic (e.g., health checks, backups, CDNs) and require analyst verification.
- **OS Capture Privileges & No Auto-Elevation**: When live capture or continuous monitoring is intentionally enabled, `dumpcap`/`tshark` relies strictly on existing host OS permissions (Npcap on Windows; `dumpcap` capabilities or `wireshark` group membership on Linux; `ChmodBPF`/`access_bpf` on macOS). `mcp-wireshark-enterprise` **never auto-elevates privileges**, never invokes UAC or `sudo`, and never alters OS driver/group permissions. On Windows 10/11, non-Administrator capture requires Npcap installed without *"Restrict Npcap driver's access to Administrators only"*; never run the MCP server itself as `root` or Administrator unless strictly required and isolated.
