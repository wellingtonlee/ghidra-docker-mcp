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

- `src/ghidra_mcp/server.py` — FastMCP server, all 32 tools + 5 resources registered here
- `src/ghidra_mcp/tool_registry.py` — Tool metadata registry for code mode (search/execute)
- `src/ghidra_mcp/api_registry.py` — Static Ghidra API class registry + runtime Java reflection for script mode
- `src/ghidra_mcp/ghidra_bridge.py` — Core logic: PyGhidra JVM lifecycle, Ghidra project/program management, all analysis methods
- `src/ghidra_mcp/__main__.py` — CLI entry point with `--transport`, `--host`, `--port` flags
- `tests/conftest.py` — MockGhidraBridge for unit testing without Ghidra
- Tools accept `binary_name` to select which imported binary to operate on
- All list tools support offset/limit pagination

## Key Patterns

- GhidraBridge lazy-starts JVM on first use (`_ensure_started`)
- Decompilers are cached per program in `_decompilers` dict
- Functions resolved by name first, then hex address fallback
- Ghidra Java imports are deferred (inside methods) since JVM must be running first
- `create_server()` accepts `host`/`port` kwargs, passed through to `FastMCP()`
- CLI supports `--transport sse` for HTTP transport (requires `pip install -e ".[sse]"`)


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
