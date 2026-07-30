"""Tests for code mode (search + execute tools)."""

from __future__ import annotations

import base64
import inspect
from pathlib import Path

import pytest
from pydantic import ValidationError

from ghidra_mcp.tool_registry import TOOL_REGISTRY, build_registry


class TestToolRegistry:
    """Verify the registry structure is correct."""

    def test_registry_has_all_tools(self):
        assert len(TOOL_REGISTRY) == 32

    def test_each_entry_has_required_keys(self):
        for name, info in TOOL_REGISTRY.items():
            assert "description" in info, f"{name} missing description"
            assert "parameters" in info, f"{name} missing parameters"
            assert isinstance(info["parameters"], list)

    def test_each_parameter_has_required_keys(self):
        for name, info in TOOL_REGISTRY.items():
            for param in info["parameters"]:
                assert "name" in param, f"{name}: param missing name"
                assert "type" in param, f"{name}: param missing type"
                assert "required" in param, f"{name}: param missing required"
                if not param["required"]:
                    assert "default" in param, f"{name}.{param['name']}: optional param missing default"

    def test_registry_tool_names_are_strings(self):
        for name in TOOL_REGISTRY:
            assert isinstance(name, str)
            assert len(name) > 0


class TestRegistryCannotDrift:
    """The catalog and the registered tools must describe the same 32 tools.

    These are the tests the hand-maintained registry lacked: it could disagree
    with the `@mcp.tool()` closures in any of these ways and nothing failed.
    """

    pytestmark = pytest.mark.anyio

    def _registered(self, server):
        return {t.name: t for t in server._tool_manager.list_tools()}

    def test_registry_names_match_registered_tools(self, mcp_server):
        server, _ = mcp_server
        assert set(TOOL_REGISTRY) == set(self._registered(server))

    def test_registry_descriptions_match_tool_docstrings(self, mcp_server):
        server, _ = mcp_server
        for name, tool in self._registered(server).items():
            assert TOOL_REGISTRY[name]["description"] == inspect.cleandoc(tool.description or "")

    def test_registry_parameters_match_tool_schemas(self, mcp_server):
        """Names, order, requiredness and defaults all come from the schema."""
        server, _ = mcp_server
        for name, tool in self._registered(server).items():
            schema = tool.parameters or {}
            props = schema.get("properties") or {}
            required = set(schema.get("required", ()))
            params = TOOL_REGISTRY[name]["parameters"]
            assert [p["name"] for p in params] == list(props), name
            for param in params:
                assert param["required"] == (param["name"] in required), f"{name}.{param['name']}"
                if not param["required"]:
                    assert param["default"] == props[param["name"]].get("default")

    def test_ctx_is_never_advertised_as_a_parameter(self, mcp_server):
        """`ctx` is injected, so it must not leak into the catalog either."""
        server, _ = mcp_server
        for name, info in TOOL_REGISTRY.items():
            assert "ctx" not in {p["name"] for p in info["parameters"]}, name

    async def test_every_registry_entry_is_dispatchable(self, mcp_server_code_mode):
        """A catalog name with no tool behind it is exactly the old failure mode."""
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _catalog_for

        catalog = _catalog_for(bridge)
        for name in TOOL_REGISTRY:
            assert catalog._tool_manager.get_tool(name) is not None, name

    def test_code_mode_catalog_matches_module_registry(self, mcp_server_code_mode):
        """The registry code mode actually serves is the same one tests assert on."""
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _catalog_for

        live = build_registry(_catalog_for(bridge)._tool_manager.list_tools())
        assert live == TOOL_REGISTRY

    def test_parameters_carry_schema_descriptions(self, mcp_server):
        """Per-parameter descriptions are the point of deriving from the schema."""
        server, _ = mcp_server
        described = [
            p["description"]
            for info in TOOL_REGISTRY.values()
            for p in info["parameters"]
            if "description" in p
        ]
        # Every parameter of every tool carries one; assert broadly rather than
        # pinning the exact count, which changes whenever a tool gains a param.
        total = sum(len(info["parameters"]) for info in TOOL_REGISTRY.values())
        assert len(described) == total
        assert all(d.strip() for d in described)


class TestExecuteReachesOnlyTheCatalog:
    """`execute` must not become a way to call arbitrary bridge attributes.

    The catalog membership gate is load-bearing, not decorative. It is also no
    longer the only defence: dispatch goes through the tool manager, which can
    only resolve names it registered, so there is no `getattr(bridge, method)`
    for a non-tool name to reach even if the gate were removed.
    """

    pytestmark = pytest.mark.anyio

    # Script-mode-only tools, private helpers, and public bridge methods that
    # were never exposed as full-mode tools.
    _FORBIDDEN = [
        "execute_script",
        "search_api",
        "get_class_info",
        "close",
        "get_program",
        "get_binary_info",
        "_ensure_started",
        "__init__",
    ]

    @pytest.mark.parametrize("method", _FORBIDDEN)
    async def test_non_catalog_method_is_refused(self, mcp_server_code_mode, method):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch

        with pytest.raises(ValueError, match="Unknown method"):
            await _dispatch(bridge, method, {})

    @pytest.mark.parametrize("method", _FORBIDDEN)
    def test_non_catalog_method_is_absent_from_catalog(self, method):
        assert method not in TOOL_REGISTRY

    async def test_gate_precedes_dispatch_even_for_real_bridge_attributes(
        self, mcp_server_code_mode
    ):
        """`close` exists on the bridge but is not a tool, so it must not run."""
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _catalog_for, _dispatch

        assert hasattr(bridge, "close"), "precondition: the attribute really exists"
        closed = []
        bridge.close = lambda: closed.append(True)

        with pytest.raises(ValueError, match="Unknown method"):
            await _dispatch(bridge, "close", {})
        assert closed == [], "a non-tool bridge attribute was invoked"
        # The tool manager cannot resolve it either, gate or no gate.
        assert _catalog_for(bridge)._tool_manager.get_tool("close") is None

    def test_script_mode_tools_never_entered_the_catalog(self, mcp_server_script_mode):
        """Deriving the catalog must not pick up script mode's arbitrary-code tools."""
        server, _ = mcp_server_script_mode
        script_only = {"execute_script", "search_api", "get_class_info"}
        assert script_only <= {t.name for t in server._tool_manager.list_tools()}
        assert script_only.isdisjoint(TOOL_REGISTRY)


class TestSearch:
    def test_search_no_query_returns_all(self, mcp_server_code_mode):
        from ghidra_mcp.tool_registry import TOOL_REGISTRY

        server, bridge = mcp_server_code_mode
        # Simulate search with no filter
        results = []
        for name, info in TOOL_REGISTRY.items():
            results.append({"tool": name, "description": info["description"], "parameters": info["parameters"]})
        assert len(results) == 32

    def test_search_with_query_filters(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        query = "emulate"
        results = []
        for name, info in TOOL_REGISTRY.items():
            if query.lower() in name.lower() or query.lower() in info["description"].lower():
                results.append({"tool": name})
        assert len(results) == 3
        tool_names = {r["tool"] for r in results}
        assert tool_names == {"emulate_function", "emulate_step", "emulate_session_destroy"}

    def test_search_no_match_returns_empty(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        query = "zzz_nonexistent_zzz"
        results = [
            name for name, info in TOOL_REGISTRY.items()
            if query.lower() in name.lower() or query.lower() in info["description"].lower()
        ]
        assert results == []

    def test_search_matches_description(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        query = "Shannon"
        results = [
            name for name, info in TOOL_REGISTRY.items()
            if query.lower() in name.lower() or query.lower() in info["description"].lower()
        ]
        assert "get_entropy" in results


class TestDispatch:
    """Test the _dispatch function directly.

    `_dispatch` is async because it runs the registered tool functions, two of
    which (`import_binary`, `upload_binary`) are async so they can report
    progress during Ghidra auto-analysis.
    """

    pytestmark = pytest.mark.anyio

    async def test_dispatch_list_binaries(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "list_binaries", {})
        assert "test.elf" in result

    async def test_dispatch_list_functions(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "list_functions", {"binary_name": "test.elf", "limit": 10})
        assert "functions" in result
        assert result["limit"] == 10

    async def test_dispatch_decompile_function(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "decompile_function", {"binary_name": "test.elf", "name_or_addr": "main"})
        assert "decompiled_c" in result

    async def test_dispatch_filter_param_renamed(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "list_functions", {"binary_name": "test.elf", "filter": "main"})
        assert result["total"] == 1

    async def test_dispatch_list_imports_filter_renamed(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "list_imports", {"binary_name": "test.elf", "filter": "printf"})
        assert len(result) == 1

    async def test_dispatch_list_exports_filter_renamed(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "list_exports", {"binary_name": "test.elf", "filter": "main"})
        assert len(result) == 1

    async def test_dispatch_delete_binary_wraps_response(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "delete_binary", {"binary_name": "test.elf"})
        assert result == {"status": "deleted", "binary_name": "test.elf"}

    async def test_dispatch_emulate_session_destroy_wraps_response(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        bridge.emulate_function("test.elf", "main")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "emulate_session_destroy", {"binary_name": "test.elf", "name_or_addr": "main"})
        assert result["status"] == "destroyed"
        assert result["function"] == "main"

    async def test_dispatch_upload_binary(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        data = base64.b64encode(b"\x7fELF").decode()
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "upload_binary", {"filename": "test.elf", "data_base64": data})
        assert result["name"] == "test.elf"

    async def test_dispatch_unknown_method_raises(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        with pytest.raises(ValueError, match="Unknown method"):
            await _dispatch(bridge, "nonexistent_tool", {})

    async def test_dispatch_unknown_method_lists_available(self, mcp_server_code_mode):
        """The error has to name the alternatives, not just reject the input."""
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        with pytest.raises(ValueError, match="decompile_function"):
            await _dispatch(bridge, "nonexistent_tool", {})

    async def test_dispatch_missing_required_param(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        # ValidationError, not TypeError: dispatching through the tool boundary
        # validates params against the tool's schema before the body runs, so a
        # missing argument is now caught the same way full mode catches it.
        with pytest.raises(ValidationError):
            await _dispatch(bridge, "decompile_function", {})

    async def test_dispatch_bridge_exception_propagates(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        with pytest.raises(KeyError):
            await _dispatch(bridge, "list_functions", {"binary_name": "nonexistent.elf"})

    async def test_dispatch_emulate_function(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "emulate_function", {
            "binary_name": "test.elf", "name_or_addr": "main", "args": [1, 2],
        })
        assert result["return_value"] == 3

    async def test_dispatch_get_entropy(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "get_entropy", {"binary_name": "test.elf"})
        assert "overall_entropy" in result

    async def test_dispatch_search_bytes(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "search_bytes", {"binary_name": "test.elf", "hex_pattern": "4D5A"})
        assert isinstance(result, list)

    async def test_dispatch_rename_variable(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "rename_variable", {
            "binary_name": "test.elf",
            "function_name": "main",
            "old_name": "local_var",
            "new_name": "buffer_size",
        })
        assert result["old_name"] == "local_var"
        assert result["new_name"] == "buffer_size"
        assert result["function"] == "main"

    async def test_dispatch_rename_label(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        bridge.import_binary("/tmp/test.elf")
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "rename_label", {
            "binary_name": "test.elf",
            "old_name": "LAB_00101000",
            "new_name": "loop_start",
        })
        assert result["old_name"] == "LAB_00101000"
        assert result["new_name"] == "loop_start"

    async def test_dispatch_connect_server(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        result = await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        assert result["status"] == "connected"

    async def test_dispatch_disconnect_server(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        result = await _dispatch(bridge, "disconnect_server", {})
        assert result["status"] == "disconnected"

    async def test_dispatch_list_repositories(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        result = await _dispatch(bridge, "list_repositories", {})
        assert isinstance(result, list)

    async def test_dispatch_list_server_files(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        result = await _dispatch(bridge, "list_server_files", {"repository_name": "test-repo"})
        assert result["repository"] == "test-repo"

    async def test_dispatch_open_from_server(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        result = await _dispatch(bridge, "open_from_server", {
            "repository_name": "test-repo", "file_path": "/malware.exe",
        })
        assert result["name"] == "malware.exe"

    async def test_dispatch_checkin_file(self, mcp_server_code_mode):
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        await _dispatch(bridge, "connect_server", {"host": "ghidra.example.com"})
        await _dispatch(bridge, "open_from_server", {
            "repository_name": "test-repo", "file_path": "/malware.exe",
        })
        result = await _dispatch(bridge, "checkin_file", {"binary_name": "malware.exe"})
        assert result["status"] == "checked_in"

    async def test_dispatch_upload_rejects_traversal_filename(self, mcp_server_code_mode):
        """The arbitrary-file-write fix must still hold on the dispatch path."""
        server, bridge = mcp_server_code_mode
        from ghidra_mcp.server import _dispatch
        data = base64.b64encode(b"\x7fELF").decode()
        result = await _dispatch(
            bridge, "upload_binary", {"filename": "../../etc/cron.d/x", "data_base64": data}
        )
        # Basename only — the traversal components are discarded, not honoured.
        assert result["name"] == "x"
        assert not Path("/etc/cron.d/x").exists()


class TestFullModeUnchanged:
    """Ensure default full mode is unaffected by the refactor."""

    def test_full_mode_list_functions(self, mcp_server):
        server, bridge = mcp_server
        bridge.import_binary("/tmp/test.elf")
        result = bridge.list_functions("test.elf")
        assert result["total"] == 3

    def test_full_mode_decompile(self, mcp_server):
        server, bridge = mcp_server
        bridge.import_binary("/tmp/test.elf")
        result = bridge.decompile_function("test.elf", "main")
        assert "decompiled_c" in result

    def test_full_mode_emulate(self, mcp_server):
        server, bridge = mcp_server
        bridge.import_binary("/tmp/test.elf")
        result = bridge.emulate_function("test.elf", "main", args=[1, 2])
        assert result["return_value"] == 3
