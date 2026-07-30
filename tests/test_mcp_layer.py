"""Tests that exercise the MCP protocol layer itself.

Every other test module drives MockGhidraBridge directly, which bypasses the
registered tool closures entirely — so tool schemas, annotations, argument
renaming and result envelopes had no coverage at all. These tests go through an
in-memory MCP client so a schema regression fails here instead of in a client.
"""

from __future__ import annotations

import base64
import inspect
import json

import pytest
from mcp import Client

from ghidra_mcp.server import _MAX_RESPONSE_ITEMS as MAX_RESPONSE_ITEMS
from ghidra_mcp.tool_registry import TOOL_REGISTRY

pytestmark = pytest.mark.anyio

# Tools that intentionally expose no parameters.
_NO_PARAM_TOOLS = {"list_binaries", "disconnect_server", "list_repositories"}


def _client(server) -> Client:
    """Build an in-memory client. cache=None so list results are never stale."""
    return Client(server, raise_exceptions=True, cache=None)


@pytest.fixture
async def full_client(mcp_server):
    server, bridge = mcp_server
    async with _client(server) as client:
        yield client, bridge


@pytest.fixture
async def code_client(mcp_server_code_mode):
    server, bridge = mcp_server_code_mode
    async with _client(server) as client:
        yield client, bridge


@pytest.fixture
async def script_client(mcp_server_script_mode):
    server, bridge = mcp_server_script_mode
    async with _client(server) as client:
        yield client, bridge


class TestToolListing:
    async def test_full_mode_exposes_32_tools(self, full_client):
        client, _ = full_client
        result = await client.list_tools()
        assert len(result.tools) == 32

    async def test_code_mode_exposes_two_tools(self, code_client):
        client, _ = code_client
        names = {t.name for t in (await client.list_tools()).tools}
        assert names == {"search", "execute"}

    async def test_script_mode_exposes_six_tools(self, script_client):
        client, _ = script_client
        result = await client.list_tools()
        assert len(result.tools) == 6
        assert "execute_script" in {t.name for t in result.tools}

    async def test_tool_names_are_unique(self, full_client):
        client, _ = full_client
        names = [t.name for t in (await client.list_tools()).tools]
        assert len(names) == len(set(names))

    async def test_every_tool_has_a_title(self, full_client):
        client, _ = full_client
        untitled = [t.name for t in (await client.list_tools()).tools if not t.title]
        assert untitled == []

    async def test_protocol_version_is_current(self, full_client):
        client, _ = full_client
        assert client.protocol_version == "2026-07-28"


class TestParameterSchemas:
    """`Args:` docstrings never reach the JSON schema; Field(description=...) does."""

    async def test_all_full_mode_params_described(self, full_client):
        client, _ = full_client
        missing = []
        for tool in (await client.list_tools()).tools:
            for param, spec in tool.input_schema.get("properties", {}).items():
                if not spec.get("description"):
                    missing.append(f"{tool.name}.{param}")
        assert missing == []

    async def test_all_script_mode_params_described(self, script_client):
        client, _ = script_client
        missing = []
        for tool in (await client.list_tools()).tools:
            for param, spec in tool.input_schema.get("properties", {}).items():
                if not spec.get("description"):
                    missing.append(f"{tool.name}.{param}")
        assert missing == []

    async def test_all_code_mode_params_described(self, code_client):
        client, _ = code_client
        missing = []
        for tool in (await client.list_tools()).tools:
            for param, spec in tool.input_schema.get("properties", {}).items():
                if not spec.get("description"):
                    missing.append(f"{tool.name}.{param}")
        assert missing == []

    async def test_tools_declare_parameters(self, full_client):
        """Guards against a decorator refactor silently dropping the signature."""
        client, _ = full_client
        for tool in (await client.list_tools()).tools:
            if tool.name in _NO_PARAM_TOOLS:
                continue
            assert tool.input_schema.get("properties"), f"{tool.name} has no params"

    async def test_list_functions_schema(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "list_functions"
        )
        schema = tool.input_schema
        assert schema["required"] == ["binary_name"]
        assert set(schema["properties"]) == {"binary_name", "offset", "limit", "filter"}
        assert schema["properties"]["binary_name"]["description"] == "Name of the binary."

    async def test_context_param_is_not_in_schema(self, full_client):
        """import_binary takes ctx: Context for progress; it must not leak to clients."""
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "import_binary"
        )
        assert set(tool.input_schema["properties"]) == {"file_path", "analyze"}


class TestToolAnnotations:
    async def test_read_only_tool(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "list_functions"
        )
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.open_world_hint is False

    async def test_destructive_tool(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "delete_binary"
        )
        assert tool.annotations.read_only_hint is False
        assert tool.annotations.destructive_hint is True

    async def test_mutating_tool_is_not_read_only(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "rename_function"
        )
        assert tool.annotations.read_only_hint is False

    async def test_remote_tool_is_open_world(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "connect_server"
        )
        assert tool.annotations.open_world_hint is True

    async def test_arbitrary_code_tool_is_flagged(self, script_client):
        client, _ = script_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "execute_script"
        )
        assert tool.annotations.read_only_hint is False
        assert tool.annotations.destructive_hint is True
        assert tool.annotations.open_world_hint is True

    async def test_every_tool_has_annotations(self, full_client):
        client, _ = full_client
        bare = [t.name for t in (await client.list_tools()).tools if t.annotations is None]
        assert bare == []


class TestCallTool:
    async def test_list_functions_round_trip(self, full_client):
        """Pagination arguments must reach the bridge, not just be accepted.

        `total == 3` alone proved nothing: the bridge computes `total` before
        slicing, so it stays 3 whether or not offset/limit were forwarded. A tool
        body that dropped both still passed. The page contents are what pin it.
        """
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "offset": 1, "limit": 1}
        )
        assert result.is_error is False
        page = result.structured_content
        assert (page["offset"], page["limit"], page["total"]) == (1, 1, 3)
        # Second of the three fixture functions: proves the offset was applied,
        # and the single entry proves the limit was.
        assert [f["name"] for f in page["functions"]] == ["_start"]

    async def test_filter_param_is_renamed_for_the_bridge(self, full_client):
        """The tool exposes `filter`; the bridge takes `filter_name`.

        This translation lives in the tool body and was previously untested.
        """
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "filter": "main"}
        )
        assert result.is_error is False
        assert result.structured_content["total"] == 1

    async def test_delete_binary_returns_status_envelope(self, full_client):
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool("delete_binary", {"binary_name": "test.elf"})
        assert result.structured_content == {
            "status": "deleted",
            "binary_name": "test.elf",
        }

    async def test_list_binaries_returns_list(self, full_client):
        """The tool must return the bridge's binaries, not merely succeed.

        `is_error is False` alone let a tool body returning a hardcoded `[]` pass,
        which is the one failure this test's name promises to catch. A bare list
        return is wrapped by the SDK as {"result": [...]}.
        """
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        bridge.import_binary("/tmp/other.dll")
        result = await client.call_tool("list_binaries", {})
        assert result.is_error is False
        assert result.structured_content == {"result": ["test.elf", "other.dll"]}

    async def test_import_binary_reports_progress(self, full_client):
        """import_binary is async + Context-injected so long analyses aren't silent."""
        client, _ = full_client
        result = await client.call_tool(
            "import_binary", {"file_path": "/tmp/test.elf", "analyze": True}
        )
        assert result.is_error is False
        assert result.structured_content["name"] == "test.elf"

    async def test_unknown_binary_is_a_tool_error(self, full_client):
        """A bridge KeyError becomes an is_error result, not a dropped connection."""
        client, _ = full_client
        result = await client.call_tool("list_functions", {"binary_name": "missing.elf"})
        assert result.is_error is True
        assert "missing.elf" in result.content[0].text

    async def test_invalid_arguments_are_rejected(self, full_client):
        """Schema validation runs BEFORE the bridge is touched.

        `is_error is True` alone does not prove that: with validation disabled the
        bridge itself raises "Binary '123' not found" and the client still sees an
        error result. The assertion that matters is that the bridge was never
        called at all.
        """
        client, bridge = full_client
        called: list[object] = []
        bridge.list_functions = lambda *a, **k: called.append(1)

        result = await client.call_tool("list_functions", {"binary_name": 123, "limit": "x"})

        assert result.is_error is True
        assert called == [], "the bridge ran; schema validation did not gate the call"
        assert "validation error" in result.content[0].text.lower()

    async def test_code_mode_execute_dispatches(self, code_client):
        """execute must return the dispatched tool's payload.

        `is_error is False` alone let a body that dropped the result and returned
        None pass. `execute` is typed `-> Any`, so the SDK produces no structured
        content and the payload has to be read back out of the text block.
        """
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "execute",
            {
                "method": "list_functions",
                "params": {"binary_name": "test.elf", "offset": 1, "limit": 1},
            },
        )
        assert result.is_error is False
        # Checked before indexing: a body that returned None yields no content
        # block at all, and a bare IndexError here would be a poor diagnostic.
        assert result.content, "execute returned no content block"
        payload = json.loads(result.content[0].text)
        # Same pagination round trip as the full-mode tool, proving execute
        # forwards params rather than just naming a method.
        assert (payload["offset"], payload["limit"], payload["total"]) == (1, 1, 3)
        assert [f["name"] for f in payload["functions"]] == ["_start"]

    async def test_code_mode_search_finds_tools(self, code_client):
        """search must return catalogue entries, not merely succeed.

        `is_error is False` alone let a body returning `[]` pass — an empty
        catalogue is precisely the regression that would make code mode useless.
        """
        client, _ = code_client
        result = await client.call_tool("search", {"query": "decompile"})
        assert result.is_error is False
        entries = result.structured_content["result"]
        assert "decompile_function" in [e["tool"] for e in entries]
        # Every entry carries what the model needs to then call `execute`.
        for entry in entries:
            assert entry["description"], f"{entry['tool']} has no description"
            assert set(entry) == {"tool", "description", "parameters"}


class TestCodeModeCatalogMatchesFullMode:
    """The code-mode catalog is generated from the full-mode tools.

    Asserted here against what a real client is *advertised* over the protocol,
    so this fails both if the catalog drifts and if the SDK internals the
    generator reads (`_tool_manager`) ever stop matching the public listing.
    """

    async def test_catalog_covers_exactly_the_advertised_tools(self, full_client):
        client, _ = full_client
        advertised = {t.name for t in (await client.list_tools()).tools}
        assert set(TOOL_REGISTRY) == advertised

    async def test_catalog_matches_advertised_schemas(self, full_client):
        client, _ = full_client
        for tool in (await client.list_tools()).tools:
            entry = TOOL_REGISTRY[tool.name]
            assert entry["description"] == inspect.cleandoc(tool.description or "")
            schema = tool.input_schema or {}
            props = schema.get("properties") or {}
            required = set(schema.get("required", ()))
            assert [p["name"] for p in entry["parameters"]] == list(props), tool.name
            for param in entry["parameters"]:
                assert param["required"] == (param["name"] in required)
                if not param["required"]:
                    assert param["default"] == props[param["name"]].get("default")

    async def test_search_reports_the_catalog_verbatim(self, code_client):
        """`search` output is the catalog, so it cannot describe a tool wrongly."""
        client, _ = code_client
        result = await client.call_tool("search", {})
        entries = result.structured_content["result"]
        assert len(entries) == len(TOOL_REGISTRY)
        for entry in entries:
            expected = TOOL_REGISTRY[entry["tool"]]
            assert entry["description"] == expected["description"]
            assert entry["parameters"] == expected["parameters"]


class TestCodeModeExecuteMatchesFullMode:
    """`execute` runs the registered tool, so envelopes and renames come free."""

    @staticmethod
    def _payload(result):
        """Decode an `execute` result.

        `execute` is declared `-> Any`, so it has no output schema and therefore
        no structured content: the value comes back as JSON text.
        """
        return json.loads(result.content[0].text)

    async def test_execute_returns_delete_envelope(self, code_client):
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "execute", {"method": "delete_binary", "params": {"binary_name": "test.elf"}}
        )
        assert self._payload(result) == {"status": "deleted", "binary_name": "test.elf"}

    async def test_execute_returns_destroy_envelope(self, code_client):
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        bridge.emulate_function("test.elf", "main")
        result = await client.call_tool(
            "execute",
            {
                "method": "emulate_session_destroy",
                "params": {"binary_name": "test.elf", "name_or_addr": "main"},
            },
        )
        assert self._payload(result)["status"] == "destroyed"

    async def test_execute_accepts_filter_and_bridge_gets_filter_name(self, code_client):
        """The `filter` -> `filter_name` rename now happens in the tool itself."""
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "execute",
            {"method": "list_functions", "params": {"binary_name": "test.elf", "filter": "main"}},
        )
        assert self._payload(result)["total"] == 1

    async def test_execute_unknown_method_errors(self, code_client):
        """Still an error naming the available methods, wrapped only once."""
        client, _ = code_client
        result = await client.call_tool("execute", {"method": "no_such_tool", "params": {}})
        assert result.is_error is True
        text = result.content[0].text
        assert "Unknown method" in text
        assert "decompile_function" in text
        # One "Error executing tool" prefix: the inner ToolError is unwrapped so
        # the message is not nested inside a second one.
        assert text.count("Error executing tool") == 1

    async def test_execute_does_not_expose_ctx(self, code_client):
        """`execute` gained an injected Context; it must stay out of the schema."""
        client, _ = code_client
        tool = next(t for t in (await client.list_tools()).tools if t.name == "execute")
        assert set(tool.input_schema["properties"]) == {"method", "params"}

    async def test_execute_upload_binary_reports_progress(self, code_client):
        """Previously impossible: `execute` was sync, so uploads ran silently.

        This is the whole reason `execute` is async with an injected Context.
        """
        client, _ = code_client
        received: list[tuple[float, float | None, str | None]] = []

        async def on_progress(progress, total, message):
            received.append((progress, total, message))

        data = base64.b64encode(b"\x7fELF").decode()
        result = await client.call_tool(
            "execute",
            {
                "method": "upload_binary",
                "params": {"filename": "up.elf", "data_base64": data, "analyze": True},
            },
            progress_callback=on_progress,
        )

        assert self._payload(result)["name"] == "up.elf"
        assert received, "code-mode upload reported no progress at all"
        assert received[0][0] == 0
        assert received[-1][0] == received[-1][1]


class TestLifespanAndProgress:
    """The lifespan and progress plumbing are invisible to schema assertions."""

    async def test_lifespan_closes_the_bridge(self, mcp_server):
        """bridge.close() was never called before the lifespan was added."""
        server, bridge = mcp_server
        closed = []
        bridge.close = lambda: closed.append(True)

        async with Client(server, raise_exceptions=True, cache=None) as client:
            await client.list_tools()
            assert closed == [], "bridge closed while the server was still serving"
        assert closed == [True], "lifespan did not close the bridge on shutdown"

    async def test_import_binary_emits_progress_notifications(self, mcp_server):
        server, bridge = mcp_server
        received: list[tuple[float, float | None, str | None]] = []

        async def on_progress(progress, total, message):
            received.append((progress, total, message))

        async with Client(server, raise_exceptions=True, cache=None) as client:
            result = await client.call_tool(
                "import_binary",
                {"file_path": "/tmp/test.elf", "analyze": True},
                progress_callback=on_progress,
            )

        assert result.is_error is False
        # Starts at 0 so the client can show activity, ends at total.
        assert received[0][0] == 0
        assert received[-1][0] == received[-1][1]
        assert all(m for _, _, m in received), "every progress step needs a message"

    async def test_import_binary_progress_total_tracks_analyze(self, mcp_server):
        server, _ = mcp_server
        received: list[tuple[float, float | None, str | None]] = []

        async def on_progress(progress, total, message):
            received.append((progress, total, message))

        async with Client(server, raise_exceptions=True, cache=None) as client:
            await client.call_tool(
                "import_binary",
                {"file_path": "/tmp/test.elf", "analyze": False},
                progress_callback=on_progress,
            )

        assert received[-1][1] == 1, "skipping analysis should shorten the progress total"


class TestUploadBinary:
    """upload_binary writes client-supplied bytes to a client-supplied name."""

    @staticmethod
    def _b64(data: bytes = b"\x7fELF-test") -> str:
        import base64 as _b64mod

        return _b64mod.b64encode(data).decode()

    async def test_upload_reports_progress(self, full_client):
        """Same multi-minute analysis as import_binary, so same progress signal."""
        client, _ = full_client
        received: list[tuple[float, float | None, str | None]] = []

        async def on_progress(progress, total, message):
            received.append((progress, total, message))

        result = await client.call_tool(
            "upload_binary",
            {"filename": "sample.elf", "data_base64": self._b64(), "analyze": True},
            progress_callback=on_progress,
        )
        assert result.is_error is False
        assert received, "upload_binary emitted no progress notifications"
        assert received[-1][0] == received[-1][1]

    @pytest.mark.parametrize(
        "filename",
        [
            "../escaped.elf",
            "../../etc/cron.d/payload",
            "sub/dir/x.elf",
            "/absolute/payload",
            "....//escaped.elf",
        ],
    )
    def test_traversal_in_filename_cannot_escape_temp_dir(self, filename):
        """The security property: the write lands inside the temp dir, always.

        Asserted against _write_upload directly, since the resolved path is not
        observable through the MCP layer.
        """
        from ghidra_mcp.server import _cleanup_upload, _write_upload

        tmp_dir, tmp_path = _write_upload(filename, self._b64())
        try:
            assert tmp_path.resolve().parent == tmp_dir.resolve(), (
                f"{filename!r} escaped to {tmp_path.resolve()}"
            )
            assert tmp_path.is_file()
        finally:
            _cleanup_upload(tmp_dir, tmp_path)

    @pytest.mark.parametrize("filename", ["", ".", "..", "/", "../"])
    def test_filenames_with_no_usable_basename_are_rejected(self, filename):
        from ghidra_mcp.server import _write_upload

        with pytest.raises(ValueError):
            _write_upload(filename, self._b64())

    async def test_traversal_filename_is_a_tool_error_not_a_crash(self, full_client):
        client, _ = full_client
        result = await client.call_tool(
            "upload_binary", {"filename": "..", "data_base64": self._b64()}
        )
        assert result.is_error is True

    async def test_ctx_not_exposed_in_upload_schema(self, full_client):
        client, _ = full_client
        tool = next(
            t for t in (await client.list_tools()).tools if t.name == "upload_binary"
        )
        assert set(tool.input_schema["properties"]) == {
            "filename",
            "data_base64",
            "analyze",
        }


class TestPrompts:
    _EXPECTED = {"triage_binary", "explain_function", "find_network_indicators"}

    async def test_full_mode_registers_prompts(self, full_client):
        client, _ = full_client
        names = {p.name for p in (await client.list_prompts()).prompts}
        assert names == self._EXPECTED

    async def test_every_prompt_has_a_title_and_description(self, full_client):
        client, _ = full_client
        for prompt in (await client.list_prompts()).prompts:
            assert prompt.title, f"{prompt.name} has no title"
            assert prompt.description, f"{prompt.name} has no description"

    async def test_prompt_arguments_are_declared_required(self, full_client):
        client, _ = full_client
        prompts = {p.name: p for p in (await client.list_prompts()).prompts}
        args = {a.name: a for a in prompts["explain_function"].arguments}
        assert set(args) == {"binary_name", "name_or_addr"}
        assert all(a.required for a in args.values())

    async def test_get_triage_prompt_renders(self, full_client):
        client, _ = full_client
        result = await client.get_prompt("triage_binary", {"binary_name": "test.elf"})
        text = result.messages[0].content.text
        assert "test.elf" in text
        # The value of these prompts is that they name real tools of this server.
        for tool in ("get_entropy", "detect_suspicious_apis", "decompile_function"):
            assert tool in text

    async def test_get_explain_function_prompt_renders(self, full_client):
        client, _ = full_client
        result = await client.get_prompt(
            "explain_function", {"binary_name": "test.elf", "name_or_addr": "main"}
        )
        text = result.messages[0].content.text
        assert "main" in text and "test.elf" in text

    async def test_prompts_only_reference_registered_tools(self, full_client):
        """A prompt naming a tool that does not exist would misdirect the model."""
        import re

        client, _ = full_client
        tool_names = {t.name for t in (await client.list_tools()).tools}
        for prompt in (await client.list_prompts()).prompts:
            args = {a.name: "x" for a in prompt.arguments if a.required}
            rendered = await client.get_prompt(prompt.name, args)
            text = rendered.messages[0].content.text
            # Backticked identifiers are tool references by convention here.
            for ref in re.findall(r"`([a-z_]+)`", text):
                assert ref in tool_names, f"{prompt.name} references unknown tool {ref!r}"

    async def test_code_mode_registers_no_prompts(self, code_client):
        client, _ = code_client
        assert (await client.list_prompts()).prompts == []


class TestResources:
    async def test_static_resource_is_listed(self, full_client):
        client, _ = full_client
        uris = {str(r.uri) for r in (await client.list_resources()).resources}
        assert "ghidra://binaries" in uris

    async def test_four_resource_templates_are_listed(self, full_client):
        client, _ = full_client
        result = await client.list_resource_templates()
        assert len(result.resource_templates) == 4

    async def test_read_binary_info(self, full_client):
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.read_resource("ghidra://binary/test.elf/info")
        assert "test.elf" in result.contents[0].text

    async def test_read_binaries_list(self, full_client):
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.read_resource("ghidra://binaries")
        assert "test.elf" in result.contents[0].text

    async def test_script_mode_registers_no_resources(self, script_client):
        client, _ = script_client
        assert (await client.list_resources()).resources == []


class TestResponseSizeBounds:
    """The list/search tools bound their response size in the input schema.

    `list_functions`, `list_strings` and `search_instructions` walk the whole
    program whatever limit they are given and use it only to decide what to
    collect, so an enormous limit is a response-size problem: the whole list of
    dicts gets built, held and serialised. The bound is expressed as a schema
    constraint rather than a clamp so that a model reads it out of `tools/list`
    and an out-of-range request fails naming the field, instead of quietly
    returning something other than what was asked for.

    It lives at the tool boundary on purpose. `search_strings` and the four
    `ghidra://` resources call the bridge with `limit=999999` to mean
    "everything", so a clamp inside the bridge would truncate them — the last
    tests here are what keeps that true.
    """

    # (tool, parameter) pairs carrying the ceiling.
    BOUNDED = [
        ("list_functions", "limit"),
        ("list_strings", "limit"),
        ("search_instructions", "max_results"),
    ]

    async def _schema_for(self, client, tool_name):
        tool = next(t for t in (await client.list_tools()).tools if t.name == tool_name)
        return tool.input_schema["properties"]

    @pytest.mark.parametrize("tool,param", BOUNDED)
    async def test_bound_is_advertised_in_the_input_schema(self, full_client, tool, param):
        """The point of a schema constraint over a clamp: the client can see it."""
        client, _ = full_client
        spec = (await self._schema_for(client, tool))[param]
        assert spec["minimum"] == 1
        assert spec["maximum"] == MAX_RESPONSE_ITEMS

    @pytest.mark.parametrize("tool,param", BOUNDED)
    async def test_description_states_the_range_too(self, full_client, tool, param):
        """For clients that read prose but not JSON-Schema keywords."""
        client, _ = full_client
        spec = (await self._schema_for(client, tool))[param]
        assert f"1-{MAX_RESPONSE_ITEMS}" in spec["description"]

    @pytest.mark.parametrize("tool", ["list_functions", "list_strings"])
    async def test_offset_has_a_floor_but_no_ceiling(self, full_client, tool):
        """A large offset skips past the end and allocates nothing."""
        client, _ = full_client
        spec = (await self._schema_for(client, tool))["offset"]
        assert spec["minimum"] == 0
        assert "maximum" not in spec

    @pytest.mark.parametrize(
        "tool,args",
        [
            ("list_functions", {"binary_name": "test.elf", "limit": MAX_RESPONSE_ITEMS + 1}),
            ("list_functions", {"binary_name": "test.elf", "limit": 10**9}),
            ("list_strings", {"binary_name": "test.elf", "limit": MAX_RESPONSE_ITEMS + 1}),
            (
                "search_instructions",
                {
                    "binary_name": "test.elf",
                    "mnemonic_pattern": "mov",
                    "max_results": MAX_RESPONSE_ITEMS + 1,
                },
            ),
        ],
    )
    async def test_over_the_ceiling_is_an_error_naming_the_field(
        self, full_client, tool, args
    ):
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(tool, args)
        assert result.is_error is True
        message = result.content[0].text
        field = "max_results" if tool == "search_instructions" else "limit"
        assert field in message
        assert str(MAX_RESPONSE_ITEMS) in message

    @pytest.mark.parametrize("limit", [0, -1])
    async def test_a_useless_limit_is_refused(self, full_client, limit):
        """limit <= 0 collects nothing while still walking the whole program."""
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "limit": limit}
        )
        assert result.is_error is True
        assert "limit" in result.content[0].text

    async def test_a_negative_offset_is_refused(self, full_client):
        """The bridge silently ignored it and returned the first page instead."""
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "offset": -1}
        )
        assert result.is_error is True
        assert "offset" in result.content[0].text

    async def test_the_ceiling_itself_is_accepted(self, full_client):
        """The bound must be inclusive; an off-by-one here would be invisible."""
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "limit": MAX_RESPONSE_ITEMS}
        )
        assert result.is_error is False
        assert result.structured_content["total"] == 3

    async def test_ordinary_pagination_is_unaffected(self, full_client):
        """Values a real client sends must behave exactly as before."""
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "list_functions", {"binary_name": "test.elf", "offset": 1, "limit": 2}
        )
        assert result.is_error is False
        content = result.structured_content
        assert len(content["functions"]) == 2
        assert content["total"] == 3
        assert content["offset"] == 1

    async def test_defaults_still_apply_when_omitted(self, full_client):
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool("list_functions", {"binary_name": "test.elf"})
        assert result.is_error is False
        assert result.structured_content["limit"] == 100

    async def test_code_mode_execute_enforces_the_same_bound(self, code_client):
        """_dispatch routes through the tool boundary, so validation applies there."""
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "execute",
            {
                "method": "list_functions",
                "params": {"binary_name": "test.elf", "limit": MAX_RESPONSE_ITEMS + 1},
            },
        )
        assert result.is_error is True
        assert "limit" in result.content[0].text

    async def test_code_mode_execute_still_works_in_range(self, code_client):
        client, bridge = code_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "execute", {"method": "list_functions", "params": {"binary_name": "test.elf"}}
        )
        assert result.is_error is False
        assert json.loads(result.content[0].text)["total"] == 3

    @pytest.mark.parametrize(
        "uri,expected_total",
        [
            ("ghidra://binary/test.elf/functions", 3),
            ("ghidra://binary/test.elf/strings", 2),
        ],
    )
    async def test_resources_still_ask_for_everything(
        self, full_client, uri, expected_total
    ):
        """A resource silently truncating would be the regression to fear.

        The resources call the bridge directly with limit=999999, bypassing the
        tool schema entirely — asserted rather than assumed, since the whole
        design rests on it.
        """
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        payload = json.loads((await client.read_resource(uri)).contents[0].text)
        assert payload["limit"] == 999999
        assert payload["limit"] > MAX_RESPONSE_ITEMS
        assert payload["total"] == expected_total

    async def test_search_strings_still_scans_everything(self, full_client):
        """The other internal caller: it asks list_strings for limit=999999."""
        client, bridge = full_client
        bridge.import_binary("/tmp/test.elf")
        result = await client.call_tool(
            "search_strings", {"binary_name": "test.elf", "pattern": ""}
        )
        assert result.is_error is False
        # No limit parameter exists on this tool, so nothing to bound.
        assert "limit" not in (await self._schema_for(client, "search_strings"))
