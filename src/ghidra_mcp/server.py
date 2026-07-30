"""MCP server — registers all tools and resources."""

from __future__ import annotations

import base64
import functools
import importlib.metadata
import logging
import secrets
import tempfile
from collections.abc import AsyncIterator, Callable, MutableMapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated, Any, cast
from weakref import WeakKeyDictionary

import anyio
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl, Field

from ghidra_mcp.ghidra_bridge import _MAX_SEARCH_RESULTS, GhidraBridge

# Imported at runtime, NOT under TYPE_CHECKING: this module uses
# `from __future__ import annotations`, so the SDK resolves each tool's return
# annotation with get_type_hints() against these module globals when it builds
# the output schema. A name that is only visible to a type checker fails there.
# For the same reason these shapes must stay at module level — a TypedDict
# defined inside a _register_* closure is not resolvable from here.
from ghidra_mcp.schemas import (
    BinaryInfo,
    DecompiledFunction,
    EntropyReport,
    FunctionList,
    FunctionSummary,
    SectionInfo,
    SuspiciousApiReport,
)

logger = logging.getLogger(__name__)

try:
    # Single-sourced from pyproject so the advertised serverInfo can't drift.
    SERVER_VERSION = importlib.metadata.version("ghidra-mcp")
except importlib.metadata.PackageNotFoundError:  # pragma: no cover - source checkout
    SERVER_VERSION = "0.0.0+unknown"

# ── Reusable tool annotations ────────────────────────────────────
# Shared instances; ToolAnnotations is a frozen-by-convention pydantic model.

# Pure lookups: same inputs, same answer, no writes.
_READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)
# Writes to the Ghidra program database.
_MUTATING = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
# Removes data.
_DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)
# Talks to a remote Ghidra server.
_REMOTE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
# Reads a remote Ghidra server: no local writes, but results depend on an external system.
_REMOTE_READ = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)
# Drops the server connection and evicts every server-opened program.
_REMOTE_DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, open_world_hint=True
)
# Arbitrary code / dynamic dispatch escape hatches.
_ARBITRARY_CODE = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True
)

# ── Response-size ceiling ────────────────────────────────────────
# `list_functions`, `list_strings` and `search_instructions` iterate the whole
# program regardless of the limit they are given and use it only to decide what
# to collect. So an enormous limit is a response-size and memory problem rather
# than a stall: the result is a list of dicts that all has to be built, held and
# serialised into one tool result.
#
# Declared in the schema (ge/le, which pydantic emits as minimum/maximum) rather
# than clamped, for two reasons: the model sees the bound in `tools/list` and so
# does not ask for 10^9 in the first place, and an out-of-range request fails
# with a validation error naming the field instead of silently returning
# something other than what was asked for.
#
# The bound belongs here, at the tool boundary, and NOT in the bridge: internal
# callers pass `limit=999999` to mean "everything" — `search_strings` and all
# four `ghidra://` resources — and clamping the bridge method would silently
# truncate every one of them.
#
# Same value as the bridge's `_MAX_SEARCH_RESULTS`, deliberately as a separate
# constant: that one bounds a loop (`search_bytes` calls findBytes once per
# match), this one bounds a response.
_MAX_RESPONSE_ITEMS = 10_000

# ── Reusable parameter annotations ───────────────────────────────
# `Args:` docstring blocks do not reach the JSON schema — descriptions must be
# declared with Field() or clients see bare, undocumented parameters.

BinaryName = Annotated[str, Field(description="Name of the binary.")]
NameOrAddr = Annotated[
    str, Field(description='Function name or hex address (e.g., "main" or "0x00401000").')
]
SessionRef = Annotated[
    str, Field(description="Function name or hex address identifying the emulator session.")
]
# ge=0: a negative offset is meaningless and the bridge silently ignores it
# (`if idx < offset` never fires), returning the first page instead of failing.
# No upper bound — a large offset skips past the end and allocates nothing.
Offset = Annotated[
    int, Field(description="Number of results to skip (for pagination).", ge=0)
]
# Bounded for both tools that use this alias, list_functions and list_strings,
# which is the whole intended blast radius. ge=1 because a limit of 0 or less
# collects nothing while still walking the entire program.
Limit = Annotated[
    int,
    Field(
        description=f"Maximum number of results to return (1-{_MAX_RESPONSE_ITEMS}).",
        ge=1,
        le=_MAX_RESPONSE_ITEMS,
    ),
]
Analyze = Annotated[
    bool, Field(description="Whether to run Ghidra auto-analysis after import.")
]


# ── Bearer-token authentication ──────────────────────────────────
# Optional and off by default. It matters for the HTTP transports only: anything
# that can reach the port can call `execute_script`/`execute`, which are
# arbitrary code execution inside the Ghidra JVM. stdio needs no auth — it is a
# pipe from the local parent process, with no network attacker to authenticate.

# The SDK's AuthSettings models an OAuth 2.1 resource server, so `issuer_url` is
# mandatory even though a pre-shared token has no issuer. Nothing dereferences
# it: the SDK reads it only when building the OAuth metadata routes, and those
# are registered only if `resource_server_url` is set (deliberately None below)
# or an `auth_server_provider` is passed (never). A reserved .invalid name
# (RFC 2606) can never resolve, so a placeholder cannot become a live endpoint.
_STATIC_TOKEN_ISSUER = "https://ghidra-mcp.invalid"


class StaticTokenVerifier:
    """Accepts exactly one pre-shared bearer token.

    Implements the SDK's `TokenVerifier` protocol (mcp.server.auth.provider) —
    a lone `verify_token` — which is the whole interface
    `MCPServer(token_verifier=...)` requires. No OAuth server is involved.
    """

    def __init__(self, token: str) -> None:
        if not token.strip():
            # Fail closed. An empty token would compare equal to an empty
            # Authorization value, i.e. authenticate everyone.
            raise ValueError("Auth token must not be empty or whitespace-only")
        # Compared as bytes so a non-ASCII token presented by a client cannot
        # raise TypeError out of compare_digest (which would surface as a 500
        # and, worse, distinguish that request from a plain rejection).
        self._token = token.encode()

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return an AccessToken for the configured token, None for anything else."""
        # compare_digest, never ==: `==` on str/bytes short-circuits at the
        # first differing byte, so response timing reveals how much of the
        # token a guess got right, making it searchable prefix by prefix.
        if not secrets.compare_digest(token.encode(), self._token):
            return None
        # scopes=[] pairs with AuthSettings.required_scopes=None: the SDK's
        # RequireAuthMiddleware then checks authentication only, no scopes.
        return AccessToken(token=token, client_id="ghidra-mcp-static-token", scopes=[])


def _make_lifespan(
    bridge: GhidraBridge,
) -> Callable[[MCPServer[None]], AbstractAsyncContextManager[None]]:
    """Build a lifespan that releases the Ghidra JVM/project on shutdown."""

    @asynccontextmanager
    async def lifespan(server: MCPServer[None]) -> AsyncIterator[None]:
        try:
            yield
        finally:
            try:
                await anyio.to_thread.run_sync(bridge.close)
            except Exception:  # pragma: no cover - best-effort shutdown
                logger.exception("Error closing Ghidra bridge")

    return lifespan


def create_server(
    project_dir: str = "./ghidra-projects",
    project_name: str = "mcp_project",
    mode: str = "full",
    auth_token: str | None = None,
) -> MCPServer[None]:
    """Create and configure the Ghidra MCP server.

    Transport options (host/port/json_response) are passed to `server.run()`,
    not here.

    Args:
        project_dir: Directory for Ghidra projects.
        project_name: Ghidra project name.
        mode: "full" registers all 32 tools + 5 resources;
              "code" registers only search + execute (saves tokens);
              "script" registers API introspection and code execution.
        auth_token: Pre-shared bearer token every HTTP request must present.
            None (the default) serves unauthenticated, as before. Ignored by
            the stdio transport, which has no HTTP layer to guard. Raises
            ValueError if given but blank, rather than serving open.
    """
    bridge = GhidraBridge(project_dir, project_name)

    # Left empty when no token is configured so the MCPServer construction is
    # exactly what it was before auth existed.
    auth_kwargs: dict[str, Any] = {}
    if auth_token is not None:
        # These two must be supplied together: MCPServer.__init__ raises
        # ValueError for a verifier without settings and for settings without a
        # verifier.
        auth_kwargs = {
            "auth": AuthSettings(
                # AnyHttpUrl, not str: pydantic coerces either way, but the
                # declared type is the URL model.
                issuer_url=AnyHttpUrl(_STATIC_TOKEN_ISSUER),
                # None keeps the OAuth protected-resource-metadata routes
                # unregistered: there is no OAuth deployment to advertise.
                resource_server_url=None,
            ),
            "token_verifier": StaticTokenVerifier(auth_token),
        }

    mcp = MCPServer(
        "ghidra-mcp",
        title="Ghidra Binary Analysis",
        instructions="Ghidra binary analysis server for reverse engineering and malware analysis",
        version=SERVER_VERSION,
        lifespan=_make_lifespan(bridge),
        **auth_kwargs,
    )

    if mode == "code":
        _register_code_mode_tools(mcp, bridge)
    elif mode == "script":
        _register_script_mode_tools(mcp, bridge)
    else:
        _register_full_mode_tools(mcp, bridge)

    return mcp


def _write_upload(filename: str, data_base64: str) -> tuple[Path, Path]:
    """Materialise an uploaded binary in a private temp dir.

    Only the basename of `filename` is used: a client-supplied value such as
    "../../etc/cron.d/x" must not escape the temp directory, since this writes
    attacker-controlled bytes to whatever path it resolves to.
    """
    safe_name = Path(filename).name
    if not safe_name or safe_name in (".", ".."):
        raise ValueError(f"Invalid filename: {filename!r}")
    # Decoded before mkdtemp so invalid base64 fails with no directory to clean
    # up. Keep it in this order.
    data = base64.b64decode(data_base64)
    tmp_dir = Path(tempfile.mkdtemp(prefix="ghidra_upload_"))
    tmp_path = tmp_dir / safe_name
    try:
        tmp_path.write_bytes(data)
    except BaseException:
        # The write can fail on a name the OS rejects (an embedded null byte) or
        # a full disk, and the directory already exists by then. Without this a
        # client could replay one rejected upload to accumulate temp dirs.
        # Re-raised, never swallowed: the caller must still see the tool error.
        _cleanup_upload(tmp_dir, tmp_path)
        raise
    return tmp_dir, tmp_path


def _cleanup_upload(tmp_dir: Path, tmp_path: Path) -> None:
    """Remove an upload's file and its private directory, best effort.

    The two removals are suppressed separately, because failing to remove the
    file must not stop the directory from going: a filename the OS rejects
    (an embedded null byte raises ValueError, not OSError) makes `unlink`
    raise before `rmdir` is ever reached, which is precisely how a failed
    upload used to leak its directory. On Windows the JVM may still hold the
    file, in which case the rmdir fails and the temp dir is left to the OS.
    """
    with suppress(OSError, ValueError):
        tmp_path.unlink(missing_ok=True)
    with suppress(OSError, ValueError):
        tmp_dir.rmdir()


async def _import_with_progress(
    bridge: GhidraBridge, file_path: str, analyze: bool, ctx: Context | None
) -> BinaryInfo:
    """Import a binary off-thread, reporting progress around auto-analysis.

    Auto-analysis can run for minutes, so the phases are reported explicitly
    rather than leaving the client with a silent request.

    `ctx` is None when there is no request to report against — `Context`
    raises outside one. Progress is advisory, so it is skipped rather than
    failing the import.
    """
    total = 2 if analyze else 1

    async def report(progress: float, message: str) -> None:
        if ctx is not None:
            await ctx.report_progress(progress=progress, total=total, message=message)

    await report(0, f"Importing {Path(file_path).name}")
    result = await anyio.to_thread.run_sync(
        functools.partial(bridge.import_binary, file_path, analyze=analyze)
    )
    if analyze:
        await report(1, "Auto-analysis complete")
    await report(total, "Import complete")
    # The bridge is annotated `dict[str, Any]`; import_binary returns exactly
    # get_binary_info's dict, which is what BinaryInfo describes.
    return cast("BinaryInfo", result)


# ── Code mode (search + execute) ─────────────────────────────────


# Code mode exposes only `search`/`execute`, but `execute` has to run the same
# functions full mode exposes. Registering the full-mode tools on a throwaway
# server is what makes them reachable: it is never run, served, or given a
# lifespan, so it cannot close the bridge the real server owns. Keyed weakly so
# a discarded bridge takes its catalog with it.
_CATALOGS: MutableMapping[GhidraBridge, MCPServer[None]] = WeakKeyDictionary()


def _catalog_for(bridge: GhidraBridge) -> MCPServer[None]:
    """Get (building once per bridge) the full-mode tool catalog for a bridge."""
    catalog = _CATALOGS.get(bridge)
    if catalog is None:
        catalog = MCPServer("ghidra-mcp-catalog", version=SERVER_VERSION)
        _register_full_mode_tools(catalog, bridge)
        _CATALOGS[bridge] = catalog
    return catalog


async def _dispatch(
    bridge: GhidraBridge,
    method: str,
    params: dict[str, Any],
    ctx: Context | None = None,
) -> Any:
    """Run a code-mode `execute` call through the real full-mode tool function.

    Going through the registered tool instead of `getattr(bridge, method)` is
    what removes the special cases this function used to carry. The tool
    closures already do the base64/temp-file handling for `upload_binary`, build
    the `{"status": ...}` envelopes for `delete_binary` and
    `emulate_session_destroy` (whose bridge method is named
    `destroy_emulator_session`), and rename `filter` to the bridge's
    `filter_name`. Reaching past them meant reimplementing all of that here,
    and it is why the two descriptions of each tool could disagree.

    Dispatching at the tool boundary also means `params` is validated against
    the tool's schema, exactly as a full-mode call would be, and that async
    tools are awaited rather than returning a coroutine.
    """
    catalog = _catalog_for(bridge)
    manager = catalog._tool_manager
    if manager.get_tool(method) is None:
        raise ValueError(
            f"Unknown method '{method}'. Use the search tool to find available methods. "
            f"Available: {[tool.name for tool in manager.list_tools()]}"
        )

    try:
        # convert_result=False (the default): return the tool's Python value, not
        # a CallToolResult. `execute`'s own tool boundary does the conversion.
        # A None `ctx` is injected as-is into the tool's context parameter, which
        # is why the two tools that take one accept `Context | None`.
        return await manager.call_tool(method, params, ctx)  # type: ignore[arg-type]
    except ToolError as exc:
        # Tool.run funnels every exception from the body into ToolError. Code
        # mode propagated the original, and `execute`'s own boundary re-wraps it
        # anyway, so unwrap to keep the error the client sees unchanged instead
        # of double-wrapping the message.
        if exc.__cause__ is not None:
            raise exc.__cause__ from None
        raise


def _register_code_mode_tools(mcp: MCPServer[None], bridge: GhidraBridge) -> None:
    """Register the two code-mode tools: search and execute."""
    from ghidra_mcp.tool_registry import build_registry

    # Derived from the same tools `execute` dispatches to, so `search` cannot
    # advertise a signature that `execute` would then reject.
    registry = build_registry(_catalog_for(bridge)._tool_manager.list_tools())

    @mcp.tool(title="Search Tool Catalog", annotations=_READ_ONLY)
    def search(
        query: Annotated[
            str | None,
            Field(
                description="Substring to filter tool names and descriptions. "
                "Returns all tools if omitted."
            ),
        ] = None,
    ) -> list[dict[str, Any]]:
        """Search the Ghidra tool catalog. Returns tool names, descriptions, and parameter signatures.

        Use this to discover available analysis methods before calling execute.
        """
        results = []
        for name, info in registry.items():
            if query and query.lower() not in name.lower() and query.lower() not in info["description"].lower():
                continue
            results.append({
                "tool": name,
                "description": info["description"],
                "parameters": info["parameters"],
            })
        return results

    @mcp.tool(title="Execute Tool", annotations=_ARBITRARY_CODE)
    async def execute(
        method: Annotated[
            str,
            Field(
                description='Tool name from the catalog (e.g., "list_functions", '
                '"decompile_function").'
            ),
        ],
        ctx: Context,
        params: Annotated[
            dict[str, Any] | None,
            Field(
                description="Keyword arguments for the tool as a dictionary. "
                "Omit for tools with no required params."
            ),
        ] = None,
    ) -> Any:
        """Execute a Ghidra analysis tool by name with the given parameters.

        Use 'search' to discover available tools and their parameter signatures.
        """
        # async, and `ctx` is passed down, so the dispatched tool can be async
        # too: `import_binary`/`upload_binary` report progress during Ghidra
        # auto-analysis, which a sync dispatcher had no Context to do.
        return await _dispatch(bridge, method, params or {}, ctx)


# ── Script mode (API introspection + code execution) ─────────────


def _register_script_mode_tools(mcp: MCPServer[None], bridge: GhidraBridge) -> None:
    """Register script mode tools: API search, class info, code execution, plus binary management."""

    @mcp.tool(title="Search Ghidra API", annotations=_READ_ONLY)
    def search_api(
        query: Annotated[
            str, Field(description="Keyword to search class names and method names (case-insensitive).")
        ],
        package: Annotated[
            str | None,
            Field(
                description='Package prefix to narrow the search '
                '(e.g. "ghidra.program.model.listing").'
            ),
        ] = None,
    ) -> list[dict[str, Any]]:
        """Search Ghidra Java API classes and methods by name or keyword.

        Returns matching classes with method signatures via live Java reflection.
        Scoped to ~60 key classes across 12 packages covering program analysis,
        decompilation, symbols, memory, data types, P-code, and emulation.
        """
        return bridge.search_api(query, package=package)

    @mcp.tool(title="Get Java Class Info", annotations=_READ_ONLY)
    def get_class_info(
        class_name: Annotated[
            str,
            Field(
                description='Java class name (e.g. "ghidra.program.model.listing.Function" '
                'or "Function").'
            ),
        ],
    ) -> dict[str, Any]:
        """Get detailed information about a Ghidra Java class via live reflection.

        Returns all public methods with parameter types, return type, and modifiers.
        Accepts fully-qualified names or short names from the registry.
        """
        return bridge.get_class_info(class_name)

    @mcp.tool(title="Execute Ghidra Script", annotations=_ARBITRARY_CODE)
    def execute_script(
        code: Annotated[
            str, Field(description="Python code to execute. Use 'return' for results.")
        ],
        binary_name: Annotated[
            str | None,
            Field(description="Binary to bind as 'program'/'currentProgram'."),
        ] = None,
    ) -> Any:
        """Execute a Python code snippet with full Ghidra Java API access.

        The code runs with these variables pre-defined in scope:
        - bridge: the GhidraBridge instance (use bridge.get_program, bridge.list_binaries, etc.)
        - program / currentProgram: the Program object (if binary_name provided)
        - monitor: a ConsoleTaskMonitor for long-running operations

        All ghidra.* packages are importable (e.g. 'from ghidra.program.model.listing import Function').
        Use 'return' to send results back. Java objects are automatically serialized.
        """
        return bridge.execute_script(code, binary_name=binary_name)

    @mcp.tool(title="Import Binary", annotations=_MUTATING)
    async def import_binary(
        file_path: Annotated[str, Field(description="Path to the binary file to import.")],
        ctx: Context,
        analyze: Analyze = True,
    ) -> BinaryInfo:
        """Import a binary file into the Ghidra project for analysis."""
        return await _import_with_progress(bridge, file_path, analyze, ctx)

    @mcp.tool(title="List Binaries", annotations=_READ_ONLY)
    def list_binaries() -> list[str]:
        """List all binaries currently imported in the Ghidra project."""
        return bridge.list_binaries()

    @mcp.tool(title="Delete Binary", annotations=_DESTRUCTIVE)
    def delete_binary(
        binary_name: Annotated[str, Field(description="Name of the binary to remove.")],
    ) -> dict[str, str]:
        """Remove a binary from the Ghidra project."""
        bridge.delete_binary(binary_name)
        return {"status": "deleted", "binary_name": binary_name}


# ── Full mode (all tools + resources) ────────────────────────────


def _register_full_mode_tools(mcp: MCPServer[None], bridge: GhidraBridge) -> None:
    """Register all 32 tools and 5 resources for full mode."""

    # ── Project tools ──────────────────────────────────────────────

    # `ctx` is typed optional on these two because code mode's `execute`
    # dispatches to them directly and may have no request to report against.
    # The SDK still recognises the parameter and keeps it out of the JSON schema.
    @mcp.tool(title="Import Binary", annotations=_MUTATING)
    async def import_binary(
        file_path: Annotated[str, Field(description="Path to the binary file to import.")],
        ctx: Context | None = None,
        analyze: Analyze = True,
    ) -> BinaryInfo:
        """Import a binary file into the Ghidra project for analysis."""
        return await _import_with_progress(bridge, file_path, analyze, ctx)

    @mcp.tool(title="Upload Binary", annotations=_MUTATING)
    async def upload_binary(
        filename: Annotated[str, Field(description="Name for the binary file.")],
        data_base64: Annotated[str, Field(description="Base64-encoded binary content.")],
        ctx: Context | None = None,
        analyze: Analyze = True,
    ) -> BinaryInfo:
        """Upload a binary via base64-encoded data."""
        tmp_dir, tmp_path = _write_upload(filename, data_base64)
        try:
            return await _import_with_progress(bridge, str(tmp_path), analyze, ctx)
        finally:
            _cleanup_upload(tmp_dir, tmp_path)

    @mcp.tool(title="List Binaries", annotations=_READ_ONLY)
    def list_binaries() -> list[str]:
        """List all binaries currently imported in the Ghidra project."""
        return bridge.list_binaries()

    @mcp.tool(title="Delete Binary", annotations=_DESTRUCTIVE)
    def delete_binary(
        binary_name: Annotated[str, Field(description="Name of the binary to remove.")],
    ) -> dict[str, str]:
        """Remove a binary from the Ghidra project."""
        bridge.delete_binary(binary_name)
        return {"status": "deleted", "binary_name": binary_name}

    # ── Function tools ─────────────────────────────────────────────

    @mcp.tool(title="List Functions", annotations=_READ_ONLY)
    def list_functions(
        binary_name: BinaryName,
        offset: Offset = 0,
        limit: Limit = 100,
        filter: Annotated[
            str | None, Field(description="Substring to filter function names.")
        ] = None,
    ) -> FunctionList:
        """List functions in a binary with pagination and optional name filter."""
        # The bridge is annotated `dict[str, Any]`, hence the cast here and on
        # the other typed returns. It is not a blind assertion: the SDK
        # validates the dict against the declared shape on every call, so a
        # bridge that stops matching surfaces as a tool error, which
        # tests/test_schemas.py pins.
        return cast(
            "FunctionList",
            bridge.list_functions(binary_name, offset=offset, limit=limit, filter_name=filter),
        )

    @mcp.tool(title="Decompile Function", annotations=_READ_ONLY)
    def decompile_function(binary_name: BinaryName, name_or_addr: NameOrAddr) -> DecompiledFunction:
        """Decompile a function to C pseudocode."""
        return cast("DecompiledFunction", bridge.decompile_function(binary_name, name_or_addr))

    @mcp.tool(title="Rename Function", annotations=_MUTATING)
    def rename_function(
        binary_name: BinaryName,
        old_name: Annotated[str, Field(description="Current function name or hex address.")],
        new_name: Annotated[str, Field(description="New name for the function.")],
    ) -> dict[str, Any]:
        """Rename a function in the binary."""
        return bridge.rename_function(binary_name, old_name, new_name)

    @mcp.tool(title="Rename Variable", annotations=_MUTATING)
    def rename_variable(
        binary_name: BinaryName,
        function_name: Annotated[
            str, Field(description="Function name or hex address containing the variable.")
        ],
        old_name: Annotated[str, Field(description="Current variable name.")],
        new_name: Annotated[str, Field(description="New name for the variable.")],
    ) -> dict[str, Any]:
        """Rename a variable (parameter or local) within a function."""
        return bridge.rename_variable(binary_name, function_name, old_name, new_name)

    @mcp.tool(title="Rename Label", annotations=_MUTATING)
    def rename_label(
        binary_name: BinaryName,
        old_name: Annotated[str, Field(description="Current label name or hex address.")],
        new_name: Annotated[str, Field(description="New name for the label.")],
    ) -> dict[str, Any]:
        """Rename a symbol/label in the program."""
        return bridge.rename_label(binary_name, old_name, new_name)

    # ── String tools ───────────────────────────────────────────────

    @mcp.tool(title="List Strings", annotations=_READ_ONLY)
    def list_strings(
        binary_name: BinaryName,
        min_length: Annotated[
            int, Field(description="Minimum string length to include.")
        ] = 4,
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict[str, Any]:
        """List defined strings in a binary with pagination."""
        return bridge.list_strings(binary_name, min_length=min_length, offset=offset, limit=limit)

    @mcp.tool(title="Search Strings", annotations=_READ_ONLY)
    def search_strings(
        binary_name: BinaryName,
        pattern: Annotated[str, Field(description="Search pattern (substring or regex).")],
        regex: Annotated[
            bool, Field(description="If True, treat pattern as a regular expression.")
        ] = False,
    ) -> list[dict[str, Any]]:
        """Search for strings matching a pattern."""
        return bridge.search_strings(binary_name, pattern, regex=regex)

    # ── Import/Export tools ────────────────────────────────────────

    @mcp.tool(title="List Imports", annotations=_READ_ONLY)
    def list_imports(
        binary_name: BinaryName,
        filter: Annotated[
            str | None, Field(description="Substring to filter import names.")
        ] = None,
    ) -> list[dict[str, Any]]:
        """List imported symbols/functions."""
        return bridge.list_imports(binary_name, filter_name=filter)

    @mcp.tool(title="List Exports", annotations=_READ_ONLY)
    def list_exports(
        binary_name: BinaryName,
        filter: Annotated[
            str | None, Field(description="Substring to filter export names.")
        ] = None,
    ) -> list[dict[str, Any]]:
        """List exported symbols/functions."""
        return bridge.list_exports(binary_name, filter_name=filter)

    # ── Cross-reference tools ──────────────────────────────────────

    @mcp.tool(title="Get Cross-References", annotations=_READ_ONLY)
    def get_xrefs(
        binary_name: BinaryName,
        address: Annotated[str, Field(description='Hex address (e.g., "0x00401000").')],
        direction: Annotated[
            str, Field(description='"to", "from", or "both".')
        ] = "both",
    ) -> dict[str, Any]:
        """Get cross-references to/from an address."""
        return bridge.get_xrefs(binary_name, address, direction=direction)

    # ── Search tools ───────────────────────────────────────────────

    @mcp.tool(title="Search Bytes", annotations=_READ_ONLY)
    def search_bytes(
        binary_name: BinaryName,
        hex_pattern: Annotated[
            str,
            Field(description="Hex byte pattern, use '??' for wildcards (e.g., \"4D5A??00\")."),
        ],
        max_results: Annotated[
            int,
            # Interpolated from the bridge's constant so the advertised ceiling
            # cannot drift from the enforced one. Stated in prose rather than as
            # `le=`: the bridge clamps and logs rather than rejecting, matching
            # `get_memory_bytes` (max: 4096) and `get_call_graph` (max: 10).
            Field(
                description="Maximum number of matches to return "
                f"(clamped to {_MAX_SEARCH_RESULTS})."
            ),
        ] = 50,
    ) -> list[dict[str, Any]]:
        """Search for a byte pattern in binary memory."""
        return bridge.search_bytes(binary_name, hex_pattern, max_results=max_results)

    # ── Malware analysis tools ─────────────────────────────────────

    @mcp.tool(title="Get Entropy", annotations=_READ_ONLY)
    def get_entropy(binary_name: BinaryName) -> EntropyReport:
        """Calculate per-section Shannon entropy for packing detection.

        High entropy (>7.0) suggests packed or encrypted content.
        """
        return cast("EntropyReport", bridge.get_entropy(binary_name))

    @mcp.tool(title="Detect Suspicious APIs", annotations=_READ_ONLY)
    def detect_suspicious_apis(binary_name: BinaryName) -> SuspiciousApiReport:
        """Detect suspicious API imports categorized by behavior.

        Categories: process_injection, persistence, crypto, network,
        anti_debug, dynamic_loading, process_manipulation, file_system.
        """
        return cast("SuspiciousApiReport", bridge.detect_suspicious_apis(binary_name))

    @mcp.tool(title="Get Sections", annotations=_READ_ONLY)
    def get_sections(binary_name: BinaryName) -> list[SectionInfo]:
        """Get binary sections with permissions, entropy, and anomaly flags.

        Flags anomalies like W+X permissions, unusual section names,
        and high entropy (potential packing).
        """
        return cast("list[SectionInfo]", bridge.get_sections(binary_name))

    # ── Advanced analysis tools ────────────────────────────────────

    @mcp.tool(title="Get Memory Bytes", annotations=_READ_ONLY)
    def get_memory_bytes(
        binary_name: BinaryName,
        address: Annotated[
            str, Field(description='Hex address to read from (e.g., "0x00401000").')
        ],
        size: Annotated[int, Field(description="Number of bytes to read (max: 4096).")] = 256,
    ) -> dict[str, Any]:
        """Read raw bytes from an address in binary memory."""
        return bridge.get_memory_bytes(binary_name, address, size=size)

    @mcp.tool(title="Search Instructions", annotations=_READ_ONLY)
    def search_instructions(
        binary_name: BinaryName,
        mnemonic_pattern: Annotated[
            str,
            Field(description='Regex pattern to match instruction mnemonics (e.g., "xor|sub").'),
        ],
        operand_pattern: Annotated[
            str | None, Field(description="Regex to match operand text.")
        ] = None,
        # Same ceiling as the list_* limits and for the same reason: this loop
        # walks every instruction in the program either way, and `total` still
        # reports the full count, so max_results only sizes the response.
        max_results: Annotated[
            int,
            Field(
                description=f"Maximum matches to return (1-{_MAX_RESPONSE_ITEMS}).",
                ge=1,
                le=_MAX_RESPONSE_ITEMS,
            ),
        ] = 100,
    ) -> dict[str, Any]:
        """Search disassembly for instructions matching a regex pattern."""
        return bridge.search_instructions(
            binary_name, mnemonic_pattern, operand_pattern=operand_pattern, max_results=max_results
        )

    @mcp.tool(title="Get Function Summary", annotations=_READ_ONLY)
    def get_function_summary(
        binary_name: BinaryName, name_or_addr: NameOrAddr
    ) -> FunctionSummary:
        """Get rich function metadata without decompilation: parameters, callees, callers, strings, complexity."""
        return cast("FunctionSummary", bridge.get_function_summary(binary_name, name_or_addr))

    @mcp.tool(title="Get Basic Blocks", annotations=_READ_ONLY)
    def get_basic_blocks(binary_name: BinaryName, name_or_addr: NameOrAddr) -> dict[str, Any]:
        """Get control-flow graph basic blocks for a function.

        Returns blocks with instructions, successor/predecessor edges for CFG reconstruction.
        """
        return bridge.get_basic_blocks(binary_name, name_or_addr)

    @mcp.tool(title="Get Call Graph", annotations=_READ_ONLY)
    def get_call_graph(
        binary_name: BinaryName,
        name_or_addr: Annotated[
            str, Field(description="Root function name or hex address.")
        ],
        depth: Annotated[int, Field(description="How many levels to traverse (max: 10).")] = 2,
        direction: Annotated[
            str, Field(description='"callees", "callers", or "both".')
        ] = "callees",
    ) -> dict[str, Any]:
        """Get function call graph with BFS depth control."""
        return bridge.get_call_graph(
            binary_name, name_or_addr, depth=depth, direction=direction
        )

    # ── Emulation tools ────────────────────────────────────────────

    @mcp.tool(title="Emulate Function", annotations=_MUTATING)
    def emulate_function(
        binary_name: BinaryName,
        name_or_addr: NameOrAddr,
        args: Annotated[
            list[int] | None,
            Field(description="Integer arguments to pass (placed per calling convention)."),
        ] = None,
        max_steps: Annotated[
            int, Field(description="Maximum emulation steps before stopping.")
        ] = 10000,
    ) -> dict[str, Any]:
        """Emulate a function with optional arguments and return the result.

        Sets up the emulator using the function's calling convention, places
        arguments in the correct registers/stack locations, runs until return
        or max_steps, and extracts the return value.

        Only self-contained functions emulate correctly — external/imported
        calls (printf, malloc, etc.) will cause emulation to stop or fail.
        """
        return bridge.emulate_function(
            binary_name, name_or_addr, args=args, max_steps=max_steps
        )

    @mcp.tool(title="Emulate Step", annotations=_MUTATING)
    def emulate_step(
        binary_name: BinaryName,
        name_or_addr: SessionRef,
        count: Annotated[int, Field(description="Number of steps to execute.")] = 1,
        read_registers: Annotated[
            list[str] | None,
            Field(description='Register names to read after stepping (e.g., ["RAX", "RBX"]).'),
        ] = None,
        read_memory: Annotated[
            list[dict[str, Any]] | None,
            Field(description='Memory regions to read: [{"address": "0x...", "size": 16}].'),
        ] = None,
    ) -> dict[str, Any]:
        """Single-step an emulator session, reading registers and memory.

        Requires a session created by a prior emulate_function call.
        """
        return bridge.emulate_step(
            binary_name, name_or_addr, count=count,
            read_registers=read_registers, read_memory=read_memory,
        )

    @mcp.tool(title="Destroy Emulator Session", annotations=_DESTRUCTIVE)
    def emulate_session_destroy(
        binary_name: BinaryName, name_or_addr: SessionRef
    ) -> dict[str, str]:
        """Destroy an emulator session and free its resources."""
        bridge.destroy_emulator_session(binary_name, name_or_addr)
        return {"status": "destroyed", "binary_name": binary_name, "function": name_or_addr}

    # ── Server tools ──────────────────────────────────────────────

    @mcp.tool(title="Connect to Ghidra Server", annotations=_REMOTE)
    def connect_server(
        host: Annotated[str, Field(description="Ghidra server hostname or IP address.")],
        port: Annotated[int, Field(description="Ghidra server port.")] = 13100,
        username: Annotated[str, Field(description="Username for authentication.")] = "ghidra",
        password: Annotated[
            str | None,
            Field(description="Password (omit for anonymous/passwordless servers)."),
        ] = None,
    ) -> dict[str, Any]:
        """Connect to a Ghidra server for collaborative reverse engineering."""
        return bridge.connect_server(host, port=port, username=username, password=password)

    @mcp.tool(title="Disconnect from Ghidra Server", annotations=_REMOTE_DESTRUCTIVE)
    def disconnect_server() -> dict[str, Any]:
        """Disconnect from the Ghidra server and release all server-opened programs."""
        return bridge.disconnect_server()

    @mcp.tool(title="List Repositories", annotations=_REMOTE_READ)
    def list_repositories() -> list[dict[str, Any]]:
        """List available repositories on the connected Ghidra server."""
        return bridge.list_repositories()

    @mcp.tool(title="List Server Files", annotations=_REMOTE_READ)
    def list_server_files(
        repository_name: Annotated[str, Field(description="Name of the repository.")],
        folder_path: Annotated[
            str, Field(description='Folder path within the repository (root is "/").')
        ] = "/",
    ) -> dict[str, Any]:
        """List files and subfolders in a Ghidra server repository."""
        return bridge.list_server_files(repository_name, folder_path=folder_path)

    @mcp.tool(title="Open from Ghidra Server", annotations=_REMOTE)
    def open_from_server(
        repository_name: Annotated[str, Field(description="Name of the repository.")],
        file_path: Annotated[
            str,
            Field(
                description='Path to the file within the repository '
                '(e.g., "/malware/sample.exe").'
            ),
        ],
        checkout: Annotated[
            bool, Field(description="If True, exclusively check out the file for editing.")
        ] = True,
    ) -> dict[str, Any]:
        """Open a program from the Ghidra server for analysis.

        Once opened, all analysis tools work on it (decompile, list_functions, etc.).
        """
        return bridge.open_from_server(repository_name, file_path, checkout=checkout)

    @mcp.tool(title="Check In File", annotations=_REMOTE)
    def checkin_file(
        binary_name: Annotated[
            str, Field(description="Name of the binary (as shown in list_binaries).")
        ],
        comment: Annotated[
            str, Field(description="Check-in comment describing the changes.")
        ] = "Changes from MCP analysis",
    ) -> dict[str, Any]:
        """Check in changes to a server-opened program.

        Saves all modifications (renames, annotations, etc.) back to the Ghidra server.
        """
        return bridge.checkin_file(binary_name, comment=comment)

    # ── Resources ──────────────────────────────────────────────────

    @mcp.resource("ghidra://binaries", title="Imported Binaries")
    def resource_binaries() -> list[str]:
        """List all binaries in the Ghidra project."""
        return bridge.list_binaries()

    @mcp.resource("ghidra://binary/{name}/info", title="Binary Info")
    def resource_binary_info(name: str) -> dict[str, Any]:
        """Get binary metadata: architecture, format, hashes, entry point."""
        return bridge.get_binary_info(name)

    @mcp.resource("ghidra://binary/{name}/functions", title="Binary Functions")
    def resource_binary_functions(name: str) -> dict[str, Any]:
        """Get full function list for a binary."""
        return bridge.list_functions(name, offset=0, limit=999999)

    @mcp.resource("ghidra://binary/{name}/strings", title="Binary Strings")
    def resource_binary_strings(name: str) -> dict[str, Any]:
        """Get all defined strings in a binary."""
        return bridge.list_strings(name, min_length=1, offset=0, limit=999999)

    @mcp.resource("ghidra://binary/{name}/imports", title="Binary Imports")
    def resource_binary_imports(name: str) -> list[dict[str, Any]]:
        """Get all imported symbols for a binary."""
        return bridge.list_imports(name)

    # ── Prompts ────────────────────────────────────────────────────
    # Each encodes a tool ordering that works well in practice: cheap,
    # whole-binary signals first, decompilation (the expensive step) last and
    # only where the earlier signals point.

    @mcp.prompt(title="Triage a Binary")
    def triage_binary(binary_name: str) -> str:
        """Run a structured first-pass malware triage of an imported binary."""
        return (
            f"Perform a first-pass triage of the binary '{binary_name}'.\n\n"
            "Work in this order, and stop early if you find something decisive:\n"
            f"1. Read the resource ghidra://binary/{binary_name}/info — architecture, "
            "format, hashes, entry point.\n"
            "2. `get_entropy` and `get_sections` — look for packing (entropy > 7.0), "
            "W+X sections, and unusual section names. If it looks packed, say so and note "
            "that static analysis below may be of limited value.\n"
            "3. `detect_suspicious_apis` — group findings by behaviour category.\n"
            "4. `list_strings` with a filter, or `search_strings` — look for URLs, IPs, "
            "registry paths, file paths, and command lines.\n"
            "5. `get_function_summary` on the entry point, then `decompile_function` on the "
            "few most suspicious functions the earlier steps pointed at.\n\n"
            "Then report: what the binary appears to be, the specific evidence for that "
            "conclusion, an assessment of whether it is likely malicious, and what you could "
            "not determine statically. Distinguish observation from inference, and do not "
            "assert capabilities you did not actually see evidence for."
        )

    @mcp.prompt(title="Explain a Function")
    def explain_function(binary_name: str, name_or_addr: str) -> str:
        """Explain what a single function does, with its call context."""
        return (
            f"Explain what the function '{name_or_addr}' in '{binary_name}' does.\n\n"
            "1. `get_function_summary` first — parameters, callers, callees, referenced "
            "strings, complexity.\n"
            "2. `decompile_function` for the C pseudocode.\n"
            "3. Use `get_basic_blocks` if the control flow is hard to follow, and "
            "`get_call_graph` to see how it fits into the wider program.\n\n"
            "Then give: a one-sentence summary, a description of the parameters and return "
            "value in terms of what they mean rather than their types, the notable behaviour, "
            "and anything that looks security-relevant. Where the decompiler output is "
            "ambiguous or clearly wrong, say so rather than inventing a clean explanation. "
            "Suggest better names for the function and its variables if the current ones are "
            "compiler-generated, and use `rename_function`/`rename_variable` if asked to "
            "apply them."
        )

    @mcp.prompt(title="Find Network Indicators")
    def find_network_indicators(binary_name: str) -> str:
        """Hunt for C2 and other network-related indicators of compromise."""
        return (
            f"Find network-related indicators in '{binary_name}'.\n\n"
            "1. `detect_suspicious_apis` and `list_imports` — identify the networking API "
            "surface (sockets, WinInet/WinHTTP, DNS, TLS).\n"
            "2. `search_strings` for URLs, bare hostnames, IPv4/IPv6 literals, user-agent "
            "strings, and URI paths. Try several patterns; one pass will miss things.\n"
            "3. `get_xrefs` on the networking imports to find the functions that call them, "
            "then `decompile_function` on those to see how the endpoints are built — "
            "addresses are often assembled at runtime rather than stored as plain strings.\n\n"
            "Report each candidate indicator with the address or function it came from, so "
            "every one can be verified. Mark clearly which are confirmed network endpoints "
            "versus strings that merely look like them, and note if it appears the binary "
            "decrypts or otherwise derives its endpoints at runtime."
        )
