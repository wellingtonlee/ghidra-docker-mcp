# Changelog

## [0.3.0] - 2026-07-29

Migrates to MCP Python SDK v2 and protocol revision `2026-07-28`.

### Changed

- **BREAKING: requires `mcp>=2.0`.** SDK v2 removed `mcp.server.fastmcp.FastMCP` with no
  compatibility shim, so v1 is no longer supported. The previous `mcp>=1.9` range was
  unbounded and would have resolved to v2 and broken at import.
- **BREAKING: `create_server()` no longer accepts `host`/`port`.** SDK v2 moved transport
  options off the server constructor; they are now passed to `server.run()`. Callers using
  the CLI are unaffected.
- **BREAKING: `sse`/`http` extras are now empty.** `mcp>=2.0` bundles uvicorn, starlette and
  sse-starlette, so `pip install -e ".[sse]"` is no longer needed (the extra is kept as a
  no-op alias so existing instructions keep working).
- Async tests now use anyio's pytest plugin instead of pytest-asyncio, which runs async
  fixture setup and teardown in different tasks and is incompatible with the SDK's
  in-memory client.

### Added

- **Streamable HTTP transport** — `--transport streamable-http`, the spec's replacement for
  HTTP+SSE. `--transport sse` still works but now prints a deprecation warning, matching the
  specification's reclassification of HTTP+SSE as Deprecated.
- **`--json-response`** — return single JSON responses instead of streaming.
- **Tool annotations and titles on all 40 tools** — `readOnlyHint`, `destructiveHint`,
  `idempotentHint` and `openWorldHint` let clients distinguish the 19 read-only full-mode
  tools from the mutating ones, and flag `execute`/`execute_script` as arbitrary-code
  escape hatches.
- **Parameter descriptions in tool schemas** — every parameter now carries a description via
  `Annotated[..., Field(...)]`. Previously the Google-style `Args:` docstrings never reached
  the JSON schema, so clients saw undocumented parameters.
- **Progress reporting for `import_binary`** — Ghidra auto-analysis can run for minutes, and
  the request was previously completely silent. The tool is now `async` with an injected
  `Context` and reports start and completion phases. Note this is a start/end signal, not
  progress *during* analysis: the bridge call is a single blocking operation, so finer
  granularity needs a Ghidra `TaskMonitor` bridged back to the event loop.
- **Server lifespan** — `bridge.close()` is now called on shutdown; previously it never ran.
- **Bind guard** — HTTP transports refuse a non-loopback `--host` unless `--allow-remote` is
  passed, and warn when it is. This server has no authentication unless `GHIDRA_MCP_TOKEN` is
  set, and `execute_script` runs arbitrary Python in the JVM. Note a non-loopback bind also
  forfeits the SDK's automatic Host/Origin validation, which it enables only for loopback
  hosts.
- **Optional bearer-token authentication for HTTP transports** — set `GHIDRA_MCP_TOKEN` and
  every HTTP request must present `Authorization: Bearer <token>`. Read from the environment
  rather than a CLI flag, because arguments are visible host-wide via `ps`; compared with
  `secrets.compare_digest` so timing cannot reveal a correct prefix. Unset behaves exactly as
  before (unauthenticated); set-but-empty refuses to start rather than authenticating
  everyone. Ignored by stdio. `--allow-remote` is still required for a non-loopback bind.
- **`threading.RLock` serializing all `GhidraBridge` access** — the SDK runs sync tool
  handlers on worker threads, so calls could previously enter the bridge concurrently despite
  its shared `_programs`/`_decompilers`/`_emulators` dicts, non-idempotent lazy JVM startup,
  and Ghidra `Program` objects that cannot be modified concurrently. A long
  `import_binary` now blocks other calls for its duration, which is the correct trade:
  Ghidra cannot analyse concurrently, so the alternative was corruption rather than speed.
- **`--allowed-host` / `--allowed-origin`** (both repeatable) restore DNS-rebinding
  protection for binds the SDK does not cover. The SDK auto-enables Host/Origin validation
  only for the literals `127.0.0.1`, `localhost` and `::1`, so `0.0.0.0` — and also
  `127.0.0.2`, which the bind guard treats as loopback — silently ran without it. Verified on
  a `0.0.0.0` bind: allowed Host `200`, forged Host `421`, cross-origin `403`, where all three
  were previously `200`. Purely additive; without the flags nothing changes, and the server
  warns on stderr when a bind has no protection. The Docker HTTP profile now passes
  `--allowed-host 127.0.0.1:8080 --allowed-host localhost:8080`.
- **`--log-level`** (default WARNING) with logging configured to **stderr** — `logger` calls
  previously fell back to Python's `lastResort` handler and INFO/DEBUG was discarded. stdout
  is left untouched because it carries the stdio JSON-RPC stream.
- **Opt-in Docker HTTP profile** — `docker compose --profile http up ghidra-mcp-http`,
  published to `127.0.0.1:8080` only. A container must bind `0.0.0.0` internally for a
  published port to reach it, so this necessarily passes `--allow-remote`; the loopback
  publish is what bounds the exposure. Default compose service is unchanged (stdio, no ports).
- **Code mode now dispatches through the registered tools instead of reaching into the
  bridge.** `TOOL_REGISTRY` is generated from the full-mode tools rather than hand-maintained
  (`tool_registry.py` 248 → 104 lines), which removes a source of drift, and all four
  `_dispatch` special cases (`upload_binary`, `delete_binary`, `emulate_session_destroy`, the
  `filter` → `filter_name` rename) are gone because the tool closures already handle them.
  `execute` is now `async` and threads its `Context` down, so code-mode `upload_binary` and
  `import_binary` report progress too. Descriptions and per-parameter docs now come from the
  real schemas, so `search` returns strictly more than the hand-written dict could express.
  Security note: the catalog-membership gate that stops `execute` reaching arbitrary bridge
  attributes is now structural — there is no `getattr(bridge, method)` left to guard, since
  dispatch resolves only against the tool manager. Verified `close`, `get_program`,
  `_ensure_started`, `execute_script`, `search_api`, `get_class_info` and `__init__` are all
  refused.
- **Three prompts** (`triage_binary`, `explain_function`, `find_network_indicators`) — the
  server previously registered zero. Each encodes a tool ordering that works in practice:
  cheap whole-binary signals first, decompilation last and only where those signals point. A
  test asserts every tool a prompt names actually exists, which already caught one prompt
  pointing at `get_binary_info` — that is a resource, not a tool.
- **MCP-layer test coverage** — `tests/test_mcp_layer.py` drives a real in-memory MCP client
  to assert tool counts, schemas, parameter descriptions, annotations, `call_tool` round
  trips and resource reads. Nothing previously tested the protocol layer, so schema
  regressions were invisible.

### Fixed

- **Whole-server deadlock via `execute_script`.** The new bridge lock was held across `exec()`
  of user code, so a script that called a bridge method from a thread and joined it hung
  permanently — the child waited on a lock its parent held, the parent waited on the join, and
  nothing on that path has a timeout. It also hung `close()`, so shutdown needed SIGKILL.
  Reproduced with a plain `ThreadPoolExecutor`. `execute_script` is now exempt from the lock;
  the individual bridge calls a script makes are still guarded, and the whole-script atomicity
  given up was always illusory since script mode hands user code the raw `Program` object.
- **SECURITY: arbitrary file write via `upload_binary`.** The client-supplied `filename` was
  joined directly onto the temp directory, so `filename="/absolute/path"` or `"../../etc/x"`
  wrote client-controlled bytes outside the temp directory with the server's privileges
  (`pathlib` join with an absolute path discards the prefix entirely). Only the basename is
  used now, and names with no usable basename are rejected. Affected both the full-mode tool
  and the code-mode `execute` dispatch path.
- **SECURITY: the Docker HTTP profile silently ignored `GHIDRA_MCP_TOKEN`.** The
  `ghidra-mcp-http` compose service did not pass the variable through, so a user who exported
  a token and ran the documented command got an unauthenticated server with no warning — the
  container's environment simply lacked it. Now inherited from the host (declared bare, so it
  stays absent rather than empty when unset, which would otherwise trip the fail-closed check).
- **SECURITY: `--host ""` bypassed the non-loopback bind guard.** An empty host is a wildcard
  bind (all interfaces), but was treated as loopback, so it served the unauthenticated server
  to the network without requiring `--allow-remote`. `""`, `::` and `0` are all refused now.
- **`upload_binary` reports progress** — it runs the same multi-minute auto-analysis as
  `import_binary` and was previously silent. Not available via code mode's `execute`, which
  is a sync tool with no `Context` to report against.
- **CI Docker build** — `docker/setup-buildx-action` pulled `moby/buildkit` anonymously from
  Docker Hub on a shared runner IP and failed with `toomanyrequests`. The buildkit and base
  images are now pulled through `mirror.gcr.io`, with an opt-in Docker Hub login when
  `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets are configured. The `type=gha` layer cache
  is preserved.
- **Dockerfile base image is overridable** via `--build-arg BASE_IMAGE=...` (default
  unchanged).
- `version` in `pyproject.toml` was stale at `0.1.0` while the changelog was at `0.2.5`.

### Added (repo)

- `.github/dependabot.yml` — weekly `github-actions` and `pip` updates, so an unbounded
  dependency range cannot silently break CI again.

## [0.2.5] - 2026-03-27

### Added

- **SSE transport** — new `--transport sse` flag to run the server as an HTTP endpoint instead of stdio. Configurable via `--host` (default: `localhost`) and `--port` (default: `8080`). Install SSE dependencies with `pip install -e ".[sse]"`.
- **Startup validation** — server now validates Java 21+, `GHIDRA_INSTALL_DIR`, and PyGhidra availability before starting, with clear error messages for each.
- **Installer scripts** — one-command setup via `./scripts/install.sh` (Linux/macOS) or `.\scripts\install.ps1` (Windows). Checks prerequisites, creates venv, installs, and validates.

## [0.2.4] - 2026-03-27

### Added

- **Windows support** — local installation now works on Windows. Fixed hardcoded Unix default paths, platform-aware decompiler error hints, cross-platform test fixtures, and Windows CI testing. README updated with Windows-specific instructions for installation, activation, and client configuration.

## [0.2.3] - 2026-03-26

### Added

- **Script Mode** (`--mode script`) — direct Ghidra Java API access via 3 new tools: `search_api` (search classes/methods by keyword via live Java reflection), `get_class_info` (full class reflection), `execute_script` (run Python code with Ghidra API access). Also registers binary management tools. Scoped to ~60 key classes across 12 packages.
- **Ghidra Server connectivity** — 6 new tools for collaborative reverse engineering: `connect_server`, `disconnect_server`, `list_repositories`, `list_server_files`, `open_from_server`, `checkin_file`. Programs opened from the server work with all existing analysis tools.
- `rename_variable` tool: rename parameters and local variables within a function.
- `rename_label` tool: rename symbols/labels at addresses in the program's symbol table.
- Client configuration examples for Claude Code, OpenCode, and Continue.dev in README.
- Consolidated all MCP client configs into a dedicated "Client Configuration" section.

### Fixed

- Claude Code config examples now use `.mcp.json` (project-level) instead of `.claude/settings.json`.
- Local config examples use full venv path (`/path/to/venv/bin/ghidra-mcp`) instead of bare `ghidra-mcp`.
- Installation instructions now include virtual environment setup.
- `import_binary` threw `java.lang.IllegalArgumentException: absolute path required` when `--project-dir` was relative (the default `./ghidra-projects`). Now resolves to absolute path via `Path.resolve()`.
- **BLOCKING**: `emulate_function` and `emulate_step` crashed with `int() argument must be a string, not 'java.math.BigInteger'`. `EmulatorHelper.readRegister()` returns `java.math.BigInteger` via JPype; added `_read_register_int()` helper that converts via `str()`.
- **BLOCKING**: `emulate_step` memory reads crashed on negative Java byte values. Used `bytes(v & 0xFF for v in data)` pattern consistent with rest of codebase.
- `emulate_step` could silently create an uninitialized emulator session without prior `emulate_function` call. Session guard now properly checks for existing session instead of auto-creating.
- `emulate_function` threw "Cannot convert value to Java byte" when writing byte values > 127 to memory. `_java_byte_array` now converts unsigned bytes (0-255) to Java's signed range (-128 to 127) centrally, protecting all callers.
- Any tool threw `'NoneType' object has no attribute 'importProgram'` if Ghidra project initialization failed after JVM started. `_started` was set before project creation, preventing recovery on subsequent calls. Extracted `_init_project()` so `_ensure_started()` retries project init if `_project` is None.

## [0.2.2] - 2026-03-17

### Fixed

- `import_binary` crashed on arm64 Linux with `Failed to import 'ghidra.util.Platform'`. The `Platform` Java enum's static initializer fails when Ghidra has no matching enum value for the host architecture. Since the import is only used for startup logging, it is now wrapped in `try/except` with a warning that includes `arch`, `JAVA_HOME`, and `GHIDRA_INSTALL_DIR`.
- **BLOCKING**: Decompiler not found on Apple Silicon (arm64). `JAVA_HOME` was hardcoded to `java-21-openjdk-amd64` in the Dockerfile, breaking JVM init on arm64 and preventing Ghidra's `Application` framework from registering modules. Now uses an architecture-neutral symlink.
- Dockerfile build-time verification: fails fast if the decompiler binary is missing for the target architecture instead of silently continuing.
- Dockerfile now builds the decompiler from source on arm64 when pre-built binary is absent (Ghidra releases don't include `linux_arm_64` binaries).
- `entrypoint.sh`: auto-detects `JAVA_HOME` at runtime if the configured path doesn't exist.
- `ghidra_bridge.py`: logs `Platform` and `JAVA_HOME` at startup; decompiler-not-found errors now include platform, expected path, and available `os/` directories.

## [0.2.1] - 2026-03-17

### Fixed

- **BLOCKING**: `get_sections` and `get_entropy` failed with "Class must be array type" because `block.getSize()` returns a JPype-wrapped Java `long`. `_java_byte_array` now casts non-sequence args to Python `int`.
- **BLOCKING**: `get_sections`, `get_entropy`, `search_bytes`, `get_memory_bytes` crashed with `No module named 'jarray'`. PyGhidra 3.0 uses JPype (CPython), not Jython — replaced all `jarray` usage with `jpype.JArray(jpype.JByte)`.
- **BLOCKING**: `decompile_function` silently failed (empty error message). `DecompileOptions` were never set on `DecompInterface`, and `openProgram()` return value was unchecked. Now sets options and verifies program opened successfully.
- **BLOCKING**: `decompile_function` raised "Decompiler failed to open program" even on success. JPype returns `None` for Java `synchronized boolean` methods; `not None` evaluated `True`, triggering a false error. Now treats `None` as success and only fails on explicit `False`. Also loads program-specific decompiler settings via `grabFromProgram()` and includes `getLastMessage()` diagnostics on real failures.
- **BLOCKING**: `decompile_function` failed with "Could not find decompiler executable" because `HeadlessPyGhidraLauncher` was created without an explicit `install_dir`, relying on auto-detection that fails when PyGhidra is installed from PyPI. Now passes `GHIDRA_INSTALL_DIR` env var to the launcher. Dockerfile also `chmod +x`es the native decompiler binaries after extraction.
- Improved decompilation error messages to include function name and binary name.
- `import_binary` no longer fails when decompiler init fails — decompiler is now best-effort during import and retried lazily on first `decompile_function` call.

## [0.2.0] - 2026-03-17

### Added

- **`get_memory_bytes`** — Read raw bytes from an address with hex/ascii output and section identification.
- **`search_instructions`** — Regex search over disassembly mnemonics and operands.
- **`get_function_summary`** — Rich function metadata (parameters, callees, callers, referenced strings, cyclomatic complexity) without decompilation.
- **`get_basic_blocks`** — Control-flow graph basic blocks with instructions and successor/predecessor edges.
- **`get_call_graph`** — Function call graph with BFS depth control, supporting callees/callers/both directions.
- Tests for all 5 new tools plus binary-not-found edge cases.

## [0.1.3] - 2026-03-17

### Fixed

- **BLOCKING**: `setAnalyzedFlag(program, True)` removed in Ghidra 12.x. Replaced with `markProgramAnalyzed(program)`.

## [0.1.2] - 2026-03-17

### Fixed

- **BLOCKING**: `createProject` call missing required 3rd `boolean` parameter (overwrite flag), causing `No matching overloads found` error on import.

## [0.1.1] - 2026-03-17

### Fixed

- **BLOCKING**: `import_binary` failed because `GhidraProject` was imported from `ghidra` (wrong) instead of `ghidra.base.project`.
- **BLOCKING**: `start()` used wrong PyGhidra API (`pyghidra.start(vm_args=...)` doesn't accept `vm_args`). Now uses `HeadlessPyGhidraLauncher` directly.
- `get_entropy()` / `get_sections()`: Python `bytearray` not writable by Java `getBytes()` — entropy was always 0. Now uses `jarray.zeros()`.
- `search_bytes()`: Java signed byte overflow for values > 127. Now converts unsigned to signed before `jarray` creation.
- `list_imports()`: `getExternalLocation()` doesn't exist on Symbol — library was always `None`. Now uses `getParentNamespace().getName()`.
- `list_strings()`: `StringDataType` missed unicode/pascal strings. Now uses `AbstractStringDataType`.
- Removed dead code: unused `ghidra_pattern` variable, `MemoryBytePatternSearcher` import, `SymbolType` import, top-level `pyghidra`/`hashlib` imports.

## [0.1.0] - 2026-03-16

### Added

- Initial release of Ghidra MCP Server.
- **14 MCP tools**: import/upload/list/delete binaries, list/decompile/rename functions, list/search strings, list imports/exports, get cross-references, search bytes, get entropy, detect suspicious APIs, get sections.
- **5 MCP resources**: binaries list, binary info, functions, strings, imports.
- **GhidraBridge**: PyGhidra-based JVM lifecycle management with cached decompilers and multi-binary project support.
- **Malware analysis**: Shannon entropy per section with packing detection, suspicious API categorization (8 categories), section anomaly detection (W+X, unusual names, high entropy).
- **Docker support**: Ubuntu 24.04 slim base, JDK 21, Ghidra 12.0.4, stdio transport.
- **docker-compose.yml**: stdio transport, volume mounts, 4GB memory limit.
- **Test suite**: Unit tests with mocked GhidraBridge (no Ghidra/JVM required).
