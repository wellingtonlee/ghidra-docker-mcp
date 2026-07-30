"""Typed output shapes for the highest-traffic tool returns.

Why these exist: a tool annotated `-> dict[str, Any]` still gets an
`output_schema` and `structured_content` from the SDK, but the schema is a bare
`{"type": "object", "additionalProperties": true}` — it tells a model nothing
about what comes back, so the model has to guess field names or call the tool to
find out. Declaring the shape puts the field names and types in the tool listing
itself.

`TypedDict` rather than `BaseModel`: the bridge already returns plain dicts, so
there is nothing to construct and no runtime cost beyond the validation the SDK
was doing anyway.

**These are total (every key required), which is deliberate — do not add
`total=False`.** Under `total=False` pydantic gives every key `default: null`,
and the SDK then emits an explicit `null` for any key the bridge omitted; a
client that validates `structured_content` against the schema rejects that with
`RuntimeError: Invalid structured content` (`null` is not of type `array`),
killing the session rather than failing one call. Total shapes instead surface a
mismatch as an ordinary `is_error` result, which the suite can see. Every shape
below corresponds to a bridge method that builds its dict as a single literal
with all keys present, so "required" is the truth.

A value that can legitimately be absent is modelled as `X | None` (a required
key holding null), not as an optional key.

Two consequences worth knowing before extending this module:

- A key the bridge returns but a shape here omits is **dropped from
  `structured_content`** (it survives in the JSON text block, so the model still
  sees it). Keep these in step with `ghidra_bridge.py`.
- A shape that disagrees with the bridge turns the tool into an `is_error`
  result rather than corrupting data, so a wrong shape fails loudly in tests.

Shapes are only declared for tools whose returns are stable and frequently read.
Everything else stays `dict[str, Any]` on purpose.
"""

from __future__ import annotations

from typing import TypedDict


class BinaryInfo(TypedDict):
    """Metadata for one imported binary.

    Returned by `import_binary`, `upload_binary` and the
    `ghidra://binary/{name}/info` resource — all three are `get_binary_info`.
    """

    name: str
    architecture: str
    address_size: int
    endian: str
    format: str
    base_address: str
    entry_points: list[str]
    # None when Ghidra has no hash or path recorded for the program.
    md5: str | None
    sha256: str | None
    file_path: str | None
    num_functions: int
    memory_size: int


class FunctionEntry(TypedDict):
    """One row of `list_functions`."""

    name: str
    address: str
    size: int
    is_thunk: bool
    calling_convention: str
    parameter_count: int


class FunctionList(TypedDict):
    """A page of functions. `total` counts matches, not the page."""

    functions: list[FunctionEntry]
    total: int
    offset: int
    limit: int


class DecompiledFunction(TypedDict):
    """C pseudocode for one function."""

    name: str
    address: str
    decompiled_c: str
    signature: str


class ParameterInfo(TypedDict):
    """One parameter of a function, with its storage location."""

    name: str
    type: str
    storage: str


class FunctionRef(TypedDict):
    """A function referenced by name and entry point (callers and callees)."""

    name: str
    address: str


class StringRef(TypedDict):
    """A string constant referenced from inside a function."""

    address: str
    value: str


class FunctionSummary(TypedDict):
    """Rich metadata for one function, without decompiling it."""

    name: str
    address: str
    size: int
    calling_convention: str
    signature: str
    parameters: list[ParameterInfo]
    return_type: str
    local_variable_count: int
    stack_frame_size: int
    is_thunk: bool
    called_functions: list[FunctionRef]
    calling_functions: list[FunctionRef]
    referenced_strings: list[StringRef]
    instruction_count: int
    cyclomatic_complexity: int


class EntropySection(TypedDict):
    """Per-section entropy. Only initialized, non-empty blocks appear."""

    name: str
    address: str
    size: int
    entropy: float


class EntropyReport(TypedDict):
    """Whole-binary entropy. `packed_likely` is the > 7.0 heuristic."""

    binary_name: str
    overall_entropy: float
    packed_likely: bool
    sections: list[EntropySection]


class SectionInfo(TypedDict):
    """One memory block, with permissions and anomaly flags.

    `permissions` is an `rwx` triad with `-` for absent bits (e.g. "r-x").
    `anomalies` holds human-readable strings and is empty when nothing is odd.
    """

    name: str
    address: str
    size: int
    permissions: str
    entropy: float
    initialized: bool
    anomalies: list[str]


class ImportEntry(TypedDict):
    """One imported symbol. `library` is None when Ghidra has no namespace."""

    name: str
    address: str
    library: str | None
    type: str


class SuspiciousApiReport(TypedDict):
    """Suspicious imports grouped by behaviour category.

    `categories` is keyed by category name (process_injection, persistence,
    crypto, network, anti_debug, dynamic_loading, process_manipulation,
    file_system) and only contains the categories that actually matched.
    """

    binary_name: str
    total_suspicious: int
    categories: dict[str, list[ImportEntry]]
