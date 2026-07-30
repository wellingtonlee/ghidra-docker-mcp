# Ghidra MCP Server

## Build & Test

```bash
# Install (requires Python 3.11+)
pip install -e ".[dev]"

# Run tests (mocked, no Ghidra needed)
pytest tests/ -v

# Docker build
docker compose build

# Docker run (stdio transport)
docker compose run --rm -i ghidra-mcp
```

## Architecture

- `src/ghidra_mcp/server.py` — MCPServer (MCP SDK v2), all 32 tools + 5 resources + 3 prompts registered here
- `src/ghidra_mcp/tool_registry.py` — code-mode catalog, **generated** from the full-mode tools
  via `build_registry()`, not hand-maintained. Don't reintroduce a static dict; two anti-drift
  test classes assert the catalog matches what a real client is advertised
- `src/ghidra_mcp/api_registry.py` — Static Ghidra API class registry + runtime Java reflection for script mode
- `src/ghidra_mcp/ghidra_bridge.py` — Core logic: PyGhidra JVM lifecycle, Ghidra project/program management, all analysis methods
- `src/ghidra_mcp/__main__.py` — CLI entry point with `--transport`, `--host`, `--port` flags
- `tests/conftest.py` — MockGhidraBridge for unit testing without Ghidra
- Tools accept `binary_name` to select which imported binary to operate on
- All list tools support offset/limit pagination

## Key Patterns

- **GhidraBridge is serialized by a `threading.RLock`.** The `@_synchronize_public_methods`
  class decorator wraps every public method, so new public methods are guarded automatically
  — don't hand-roll locking. It must stay an `RLock` (public methods call other public
  methods). A `threading` lock, not `anyio.Lock`: the SDK runs sync handlers on OS worker
  threads. Consequence: a long `import_binary` blocks every other tool call, which is
  accepted because Ghidra cannot analyse concurrently
- Creating a bridge via `object.__new__(GhidraBridge)` in tests skips `__init__`, so you must
  set `_lock` yourself or every public call raises `AttributeError` (see `tests/test_concurrency.py`)
- GhidraBridge lazy-starts JVM on first use (`_ensure_started`)
- Decompilers are cached per program in `_decompilers` dict; emulator sessions in `_emulators`,
  keyed `"binary:func"` — an explicit handle derived from ordinary tool arguments, which is
  what protocol revision 2026-07-28 prescribes now that MCP sessions are gone
- Functions resolved by name first, then hex address fallback
- Ghidra Java imports are deferred (inside methods) since JVM must be running first
- `create_server()` takes only `project_dir`/`project_name`/`mode`; transport options
  (`host`/`port`/`json_response`) go to `server.run()` — SDK v2 moved them off the constructor
- CLI supports `--transport streamable-http`; `sse` still works but is deprecated by the spec.
  No extra install needed — `mcp>=2.0` bundles uvicorn/starlette
- Tool params need `Annotated[..., Field(description=...)]` to get schema descriptions;
  Google-style `Args:` docstrings are NOT parsed into the JSON schema
- Tool annotations use the shared `_READ_ONLY`/`_MUTATING`/`_DESTRUCTIVE`/`_REMOTE*`/
  `_ARBITRARY_CODE` constants in `server.py`
- `import_binary` is `async def` with `ctx: Context` so it can report progress during
  Ghidra auto-analysis; the blocking bridge call is offloaded via `anyio.to_thread.run_sync`
- Async tests use **anyio's** pytest plugin (`pytestmark = pytest.mark.anyio` +
  the `anyio_backend` fixture), not pytest-asyncio — pytest-asyncio runs async fixture
  setup/teardown in different tasks, which breaks the SDK's in-memory `Client`
- MCP-layer tests (`tests/test_mcp_layer.py`) drive a real in-memory `Client`; the other
  test modules deliberately bypass MCP and call `MockGhidraBridge` directly. Pass
  `cache=None` to `Client` — v2 caches list results by default, which hides changes
- Client-supplied filenames are basename-only via `_write_upload` — joining an
  attacker-controlled name onto a temp dir was an arbitrary file write (`pathlib` join with an
  absolute path discards the prefix). Don't reintroduce a direct `tmp_dir / filename`.
  `_cleanup_upload` suppresses its two removals **separately** and catches `ValueError` as
  well as `OSError`: `unlink` on a null-byte name raises `ValueError`, and sharing one `try`
  meant a failed unlink skipped the `rmdir` — that was the actual leak
- Client regexes go through `_compile_search_pattern`, which refuses catastrophic shapes by
  walking `re._parser`'s tree. A deadline cannot help: `re` yields the GIL but only signal
  handlers interrupt a match, and CPython runs those on the main thread while tool handlers
  run on worker threads. When loosening the guard, remember quadratic cost is superlinear in
  ONE string — `_MAX_TOTAL_SCAN_BYTES` does not bound it, which is why `_MAX_SUBJECT_LENGTH`
  and `_SCAN_DEADLINE_SECONDS` exist
- Output shapes in `schemas.py` are **total** TypedDicts, never `total=False`: partial shapes
  make the SDK emit explicit nulls that the client validator rejects with a `RuntimeError`
  which tears down the session, where a total shape gives an ordinary `is_error`. A key the
  bridge returns but the shape omits is dropped from `structured_content` while surviving the
  text block — so a *stale* shape narrows output silently, unlike a wrong one
- Logs go to **stderr** only (`--log-level`, default WARNING). stdout carries the stdio
  JSON-RPC stream. Do NOT migrate to `ctx.info()`: the spec deprecated MCP logging
- Prompts must only reference tools that exist; `test_prompts_only_reference_registered_tools`
  enforces it (`get_binary_info` is a *resource*, not a tool)
- Code mode's `_dispatch` is `async` and routes through `catalog._tool_manager.call_tool(...)`,
  NOT `getattr(bridge, method)`. That gives ctx injection, async/sync handling and schema
  validation for free, and means a non-tool name cannot reach a bridge attribute at all. The
  catalog is a throwaway `MCPServer` per bridge (`_catalog_for`, cached in a
  `WeakKeyDictionary`) deliberately built with **no lifespan**, so it can never close the
  bridge the real server owns
- Tools taking `ctx` use `ctx: Context | None = None`: a manufactured `Context` raises
  "not available outside of a request", so dispatch paths without a live request pass None and
  skip progress reporting. The SDK still keeps `ctx` out of the JSON schema — a test asserts it
- Docker: default compose service is stdio with no ports; HTTP is the opt-in `http` profile
  (`docker compose --profile http up ghidra-mcp-http`), published to `127.0.0.1` only. A
  container must bind `0.0.0.0` internally, so it necessarily passes `--allow-remote`


<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:6cd5cc61 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/SYNC_CONCEPTS.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->
