"""Tests that the declared output shapes actually reach a client.

The point of `src/ghidra_mcp/schemas.py` is what a model sees in `tools/list`:
before it, every tool advertised `{"type": "object", "additionalProperties":
true}`, which says nothing about the response. These tests assert the schema
carries real property names, that the property set is exactly the TypedDict
(rather than a hand-copied list that can drift), that `call_tool` still returns
matching `structured_content`, and that the tools left untyped are unchanged.

The in-memory client validates `structured_content` against the advertised
`output_schema` on every `call_tool`, so each round-trip test below is also a
schema-versus-payload check.
"""

from __future__ import annotations

import json
import typing

import pytest
from mcp import Client

from ghidra_mcp import schemas

pytestmark = pytest.mark.anyio

BINARY = "test.elf"

# Tool name -> the TypedDict its return annotation declares.
TYPED_TOOLS = {
    "import_binary": schemas.BinaryInfo,
    "upload_binary": schemas.BinaryInfo,
    "list_functions": schemas.FunctionList,
    "decompile_function": schemas.DecompiledFunction,
    "get_function_summary": schemas.FunctionSummary,
    "get_entropy": schemas.EntropyReport,
    "detect_suspicious_apis": schemas.SuspiciousApiReport,
}

# Deliberately left as dict[str, Any] — see the report in the bead. Used to
# prove typing some tools did not disturb the others.
UNTYPED_TOOLS = [
    "get_basic_blocks",
    "get_call_graph",
    "get_memory_bytes",
    "search_instructions",
    "get_xrefs",
    "emulate_function",
    "rename_function",
]


def _keys(typed_dict: type) -> set[str]:
    """The declared keys of a TypedDict, resolved through the annotations."""
    return set(typing.get_type_hints(typed_dict))


@pytest.fixture
async def client(mcp_server):
    server, bridge = mcp_server
    async with Client(server, raise_exceptions=True, cache=None) as session:
        await session.call_tool("import_binary", {"file_path": f"/samples/{BINARY}"})
        yield session, bridge


async def _schema(client: Client, name: str) -> dict:
    tool = next(t for t in (await client.list_tools()).tools if t.name == name)
    return tool.output_schema


class TestSchemaReachesClient:
    @pytest.mark.parametrize("name", sorted(TYPED_TOOLS))
    async def test_output_schema_has_properties(self, client, name):
        """The whole point: a client can see the field names without calling."""
        session, _ = client
        schema = await _schema(session, name)
        assert schema is not None
        assert schema.get("properties"), f"{name} advertises no properties"
        # The old, uninformative shape.
        assert schema.get("additionalProperties") is not True

    @pytest.mark.parametrize("name,shape", sorted(TYPED_TOOLS.items()))
    async def test_properties_match_the_typeddict(self, client, name, shape):
        """Compared against the TypedDict itself, so the two cannot drift apart."""
        session, _ = client
        schema = await _schema(session, name)
        assert set(schema["properties"]) == _keys(shape)

    @pytest.mark.parametrize("name,shape", sorted(TYPED_TOOLS.items()))
    async def test_every_key_is_required(self, client, name, shape):
        """Totality is deliberate: see the module docstring in schemas.py.

        Under total=False the SDK emits an explicit null for any key the bridge
        omits, and a validating client rejects the whole response.
        """
        session, _ = client
        schema = await _schema(session, name)
        assert set(schema["required"]) == _keys(shape)

    async def test_nested_shapes_are_declared_not_flattened(self, client):
        """A model needs the row shape, not just "array"."""
        session, _ = client
        schema = await _schema(session, "list_functions")
        assert schema["properties"]["functions"]["items"]["$ref"] == "#/$defs/FunctionEntry"
        assert set(schema["$defs"]["FunctionEntry"]["properties"]) == _keys(schemas.FunctionEntry)

    async def test_function_summary_declares_all_three_nested_shapes(self, client):
        session, _ = client
        schema = await _schema(session, "get_function_summary")
        assert set(schema["$defs"]) == {"ParameterInfo", "FunctionRef", "StringRef"}
        assert set(schema["$defs"]["StringRef"]["properties"]) == _keys(schemas.StringRef)

    async def test_nullable_field_is_declared_nullable(self, client):
        """md5/sha256/file_path are absent for some programs, so null is legal."""
        session, _ = client
        schema = await _schema(session, "import_binary")
        assert schema["properties"]["md5"]["anyOf"] == [{"type": "string"}, {"type": "null"}]
        assert "md5" in schema["required"]

    async def test_open_ended_mapping_stays_open(self, client):
        """detect_suspicious_apis.categories is keyed by category name."""
        session, _ = client
        schema = await _schema(session, "detect_suspicious_apis")
        categories = schema["properties"]["categories"]
        assert categories["type"] == "object"
        items = categories["additionalProperties"]
        assert items["items"]["$ref"] == "#/$defs/ImportEntry"
        assert set(schema["$defs"]["ImportEntry"]["properties"]) == _keys(schemas.ImportEntry)

    async def test_list_return_is_wrapped_with_typed_items(self, client):
        """A top-level list has to be wrapped in an object; the items are typed."""
        session, _ = client
        schema = await _schema(session, "get_sections")
        assert set(schema["properties"]) == {"result"}
        assert schema["properties"]["result"]["items"]["$ref"] == "#/$defs/SectionInfo"
        assert set(schema["$defs"]["SectionInfo"]["properties"]) == _keys(schemas.SectionInfo)

    async def test_script_mode_import_is_typed_too(self, mcp_server_script_mode):
        """Script mode registers its own import_binary closure."""
        server, _ = mcp_server_script_mode
        async with Client(server, raise_exceptions=True, cache=None) as session:
            schema = await _schema(session, "import_binary")
        assert set(schema["properties"]) == _keys(schemas.BinaryInfo)


class TestStructuredContentStillCorrect:
    async def test_list_functions(self, client):
        session, _ = client
        result = await session.call_tool("list_functions", {"binary_name": BINARY})
        assert result.is_error is False
        content = result.structured_content
        assert set(content) == _keys(schemas.FunctionList)
        assert content["total"] == 3
        assert content["functions"][0]["name"] == "main"
        assert content["functions"][0]["is_thunk"] is False

    async def test_decompile_function(self, client):
        session, _ = client
        result = await session.call_tool(
            "decompile_function", {"binary_name": BINARY, "name_or_addr": "main"}
        )
        assert result.is_error is False
        assert "Hello, World!" in result.structured_content["decompiled_c"]

    async def test_get_function_summary(self, client):
        session, _ = client
        result = await session.call_tool(
            "get_function_summary", {"binary_name": BINARY, "name_or_addr": "main"}
        )
        assert result.is_error is False
        content = result.structured_content
        assert content["cyclomatic_complexity"] == 4
        assert [p["name"] for p in content["parameters"]] == ["argc", "argv"]
        assert content["referenced_strings"][0]["value"] == "Hello, World!"

    async def test_get_entropy(self, client):
        session, _ = client
        result = await session.call_tool("get_entropy", {"binary_name": BINARY})
        assert result.is_error is False
        content = result.structured_content
        assert content["overall_entropy"] == 5.8432
        assert content["packed_likely"] is False
        assert [s["name"] for s in content["sections"]] == [".text", ".data"]

    async def test_get_sections(self, client):
        session, _ = client
        result = await session.call_tool("get_sections", {"binary_name": BINARY})
        assert result.is_error is False
        sections = result.structured_content["result"]
        assert [s["permissions"] for s in sections] == ["r-x", "rw-"]
        assert sections[0]["anomalies"] == []

    async def test_detect_suspicious_apis(self, client):
        session, _ = client
        result = await session.call_tool("detect_suspicious_apis", {"binary_name": BINARY})
        assert result.is_error is False
        assert result.structured_content["categories"] == {}

    async def test_import_binary_returns_binary_info(self, client):
        session, _ = client
        result = await session.call_tool("import_binary", {"file_path": "/samples/other.elf"})
        assert result.is_error is False
        assert set(result.structured_content) == _keys(schemas.BinaryInfo)
        assert result.structured_content["architecture"] == "x86"

    async def test_code_mode_execute_still_returns_the_full_dict(
        self, mcp_server_code_mode
    ):
        """Code mode reaches the same typed closures through _dispatch.

        `execute` is annotated `-> Any`, so it advertises no output schema and
        carries no structured_content — the payload is the JSON text block, as
        it was before these shapes existed. What matters here is that routing a
        now-typed tool through _dispatch still returns every key.
        """
        server, _ = mcp_server_code_mode
        async with Client(server, raise_exceptions=True, cache=None) as session:
            assert await _schema(session, "execute") is None
            await session.call_tool(
                "execute",
                {"method": "import_binary", "params": {"file_path": f"/samples/{BINARY}"}},
            )
            result = await session.call_tool(
                "execute", {"method": "list_functions", "params": {"binary_name": BINARY}}
            )
        assert result.is_error is False
        payload = json.loads(result.content[0].text)
        assert set(payload) == _keys(schemas.FunctionList)
        assert payload["total"] == 3


class TestDriftIsCaught:
    """The schemas are load-bearing, not decorative."""

    async def test_a_missing_key_becomes_a_tool_error(self, client):
        """If the bridge stops returning a declared key, the call must fail loudly.

        This is the cost of totality and the reason it is worth it: a silently
        truncated response would be worse than a visible error.
        """
        session, bridge = client
        original = bridge.get_entropy
        bridge.get_entropy = lambda binary_name: {
            k: v for k, v in original(binary_name).items() if k != "packed_likely"
        }
        result = await session.call_tool("get_entropy", {"binary_name": BINARY})
        assert result.is_error is True
        assert "packed_likely" in result.content[0].text

    async def test_a_wrong_type_becomes_a_tool_error(self, client):
        session, bridge = client
        original = bridge.get_entropy
        bridge.get_entropy = lambda binary_name: {
            **original(binary_name), "overall_entropy": "not-a-float"
        }
        result = await session.call_tool("get_entropy", {"binary_name": BINARY})
        assert result.is_error is True


class TestUntypedToolsUnchanged:
    @pytest.mark.parametrize("name", UNTYPED_TOOLS)
    async def test_still_permissive_object(self, client, name):
        """Nothing was typed by accident, and nothing regressed."""
        session, _ = client
        schema = await _schema(session, name)
        assert schema == {
            "additionalProperties": True,
            "title": f"{name}DictOutput",
            "type": "object",
        }

    async def test_untyped_tool_still_returns_structured_content(self, client):
        session, _ = client
        result = await session.call_tool(
            "get_basic_blocks", {"binary_name": BINARY, "name_or_addr": "main"}
        )
        assert result.is_error is False
        assert result.structured_content["total_blocks"] == 3
