"""Tests that a client-supplied regex cannot hang the server (ReDoS).

`search_strings(regex=True)` and `search_instructions` take a pattern from the
client and run it against text from a binary the same client can upload, so it
controls both sides of the match. Python's `re` backtracks, and an in-flight
match cannot be interrupted from another thread, so pathological patterns are
refused before they reach the engine.

These tests avoid asserting wall-clock durations wherever possible — a loaded CI
box makes timing flaky. The guarantee is asserted structurally instead: the
pattern is *rejected*, so no match ever runs. The single timing assertion
(test_refusal_is_immediate) distinguishes microseconds from minutes with a 2s
budget, so it has roughly a 100,000x margin.
"""

from __future__ import annotations

import sys
import threading
import time
import types
from re import _constants as re_constants
from re import _parser as re_parser
from unittest.mock import MagicMock

import pytest

import ghidra_mcp.ghidra_bridge as bridge_module
from ghidra_mcp.ghidra_bridge import (
    _MAX_CALL_GRAPH_DEPTH,
    _MAX_EMULATE_STEP_READS,
    _MAX_EMULATION_STEPS,
    _MAX_MEMORY_READ_BYTES,
    _MAX_PATTERN_LENGTH,
    _MAX_SEARCH_RESULTS,
    _MAX_SUBJECT_LENGTH,
    _MAX_TOTAL_SCAN_BYTES,
    _REGEX_ANALYZER_AVAILABLE,
    GhidraBridge,
    _backtracking_risk,
    _clamped,
    _compile_search_pattern,
)

# Patterns a malware analyst genuinely writes. Every one must keep working — a
# guard that breaks these is worse than the bug it fixes.
LEGITIMATE = [
    r"https?://",
    r"[A-Za-z0-9+/]{20,}=",
    r"\\x[0-9a-f]{2}",
    r"[\w.-]+@[\w.-]+\.\w+",
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}",
    r"^SELECT .* FROM",
    r"a+b+c+",
    r"\d+\s+\w+",
    r"(?:GET|POST) /\S*",
    r"User-Agent: .*",
    r"\d{1,3}(\.\d{1,3}){3}",
    r"(?:abc)+(?:def)+",
    r"HKEY_[A-Z_]+\\.*",
    r"[0-9a-f]{32}",
    r"(?i)cmd\.exe /c .*",
    r"\bhttp://\S+\b",
    r"CreateRemoteThread",
    r"\.(dll|exe|sys)$",
    # Anchored repeats: the group holds an unbounded quantifier, but every
    # iteration must also consume a separator the quantifier cannot match, which
    # pins the split and keeps cost polynomial. These are core RE idioms and were
    # false-positived by the first version of the guard.
    r"([A-Z]:\\)?(\w+\\)*\w+\.exe",   # Windows path
    r"(\w+\.)*\w+",                   # dotted name
    r"(?:\w+\\)*x",                   # same, non-capturing
    r"(a+b)*",                        # minimal anchored form
    r"([0-9a-f]{2})+",                # hex byte pairs (inner is bounded)
]

# Each of these makes `re` backtrack super-linearly. The first is the reported
# bug: measured 0.07s at 20 characters, 19s at 28, over 2 minutes at 32.
CATASTROPHIC = [
    r"(a+)+$",           # nested quantifier — the reported bug
    r"(a*)*b",
    r"([a-z]+)*$",
    r"(?:a+)+$",
    r"(\s*)*$",
    r"(a+){2,}",
    r"(x+x+)+y",
    r"(a|aa)+$",         # ambiguous alternation under a quantifier
    r"(a|a?)+$",
    r".*.*=.*",          # adjacent overlapping quantifiers (polynomial)
    r"a*a*a*a*b",        # 14.5s at only 256 characters
    r"a*b?a*b?a*c",      # ambiguity separated by optional nodes
    r"\w+\w+\w+$",
    r".*\d*x",
    r"[a-z]+[a-c]+!",
    # The contrast cases for the anchored-repeat allowance above: no separator, or
    # a separator the inner quantifier can also match, so the split stays
    # ambiguous. Loosening rule 1 must not reach these.
    r"(\w+)*$",
    r"(\w+\w)*$",
    r"((a+))+",                       # doubly wrapped, still unanchored
    r"(a+a)+$",                       # separator the inner quantifier also matches
]


class _StringSource:
    """Minimal stand-in for the bridge state `search_strings` reads.

    `search_strings` only needs `list_strings`, so binding the real unbound
    method to this keeps the test free of JVM-backed state while still
    exercising the real implementation rather than the conftest mock's.
    """

    def __init__(self, values: list[str] | None = None) -> None:
        self._values = ["harmless"] if values is None else values
        # search_strings is wrapped by the bridge lock, so the wrapper needs one.
        self._lock = threading.RLock()

    def list_strings(self, binary_name: str, **kwargs: object) -> dict[str, object]:
        return {
            "strings": [
                {"address": f"0x{i:08x}", "value": v, "length": len(v)}
                for i, v in enumerate(self._values)
            ],
            "total": len(self._values),
        }


class TestPatternClassification:
    """The analyzer's verdicts, asserted directly on the parse tree."""

    @pytest.mark.parametrize("pattern", LEGITIMATE)
    def test_legitimate_patterns_are_allowed(self, pattern: str) -> None:
        assert _backtracking_risk(re_parser.parse(pattern)) is None, (
            f"{pattern!r} is a realistic triage pattern and must not be refused"
        )

    @pytest.mark.parametrize("pattern", CATASTROPHIC)
    def test_catastrophic_patterns_are_refused(self, pattern: str) -> None:
        assert _backtracking_risk(re_parser.parse(pattern)) is not None, (
            f"{pattern!r} can backtrack catastrophically and must be refused"
        )

    def test_no_legitimate_pattern_is_accidentally_in_both_lists(self) -> None:
        assert not set(LEGITIMATE) & set(CATASTROPHIC)


class TestAnchoredRepeats:
    """The one exemption to the nesting rule, and the line it draws.

    `(X+sep)*` is safe when `sep` is something `X` cannot match, because every
    iteration must consume `sep` and the split points stop being negotiable. That
    is the difference between a Windows path pattern and `(\\w+)*$`, and getting
    it wrong in either direction matters: too strict guts path matching, too loose
    lets the reported bug back in.
    """

    @pytest.mark.parametrize(
        ("allowed", "refused", "difference"),
        [
            (r"(a+b)+", r"(a+a)+", "b is disjoint from a; the second separator is not"),
            (r"(\w+\\)*", r"(\w+\w)*", "a backslash is not a word character"),
            (r"(\w+\.)*", r"(\w+.)*", "an escaped dot is a literal; a bare dot matches anything"),
        ],
    )
    def test_only_a_disjoint_separator_earns_the_exemption(
        self, allowed: str, refused: str, difference: str
    ) -> None:
        assert _backtracking_risk(re_parser.parse(allowed)) is None, difference
        assert _backtracking_risk(re_parser.parse(refused)) is not None, difference

    def test_a_repeat_with_no_separator_is_still_refused(self) -> None:
        """The whole shape of the reported bug: nothing to pin the boundaries."""
        for pattern in (r"(a+)+", r"(\w+)*", r"([a-z]+)*"):
            assert _backtracking_risk(re_parser.parse(pattern)) is not None, pattern

    def test_windows_path_pattern_actually_matches(self) -> None:
        """Allowing the pattern is only useful if it still finds paths."""
        source = _StringSource([
            r"C:\Windows\System32\evil.exe",
            r"payload.exe",
            "not a path at all",
            r"D:\tmp\a\b\c\dropper.exe",
        ])
        results = GhidraBridge.search_strings(
            source, "x", r"([A-Z]:\\)?(\w+\\)*\w+\.exe", regex=True
        )
        assert [r["value"] for r in results] == [
            r"C:\Windows\System32\evil.exe",
            r"payload.exe",
            r"D:\tmp\a\b\c\dropper.exe",
        ]

    def test_dotted_name_pattern_actually_matches(self) -> None:
        source = _StringSource(["kernel32.dll.old", "com.example.Class", "plain"])
        results = GhidraBridge.search_strings(source, "x", r"(\w+\.)*\w+", regex=True)
        assert len(results) == 3  # every string contains a dotted-or-plain name

    def test_deeper_nesting_stays_refused(self) -> None:
        """A disclosed conservative limit: only the body's top level is scanned.

        `((a+)b)+` is safe by the same argument as `(a+b)+`, but the separator sits
        behind a group so the scan does not pair them up. Refusing is the
        fail-closed direction and this shape does not occur in practice; it is
        recorded here so the behaviour is deliberate rather than a surprise.
        """
        assert _backtracking_risk(re_parser.parse(r"((a+)b)+")) is not None


class TestAlternations:
    """Rule 2 refuses *quantified* alternations only."""

    @pytest.mark.parametrize(
        "pattern",
        [r"(?:GET|POST) /\S*", r"\.(dll|exe|sys)$", r"(cmd|powershell)\.exe", r"a|b|c"],
    )
    def test_unquantified_alternations_are_unaffected(self, pattern: str) -> None:
        assert _backtracking_risk(re_parser.parse(pattern)) is None

    @pytest.mark.parametrize("pattern", [r"(a|aa)+$", r"(abc|def)+"])
    def test_quantified_alternations_are_refused(self, pattern: str) -> None:
        """`(a|aa)+` is genuinely exponential; `(abc|def)+` is a knowing overreach.

        Telling them apart needs first-set overlap analysis across branches, and
        repeating an alternation has no real use in a substring search, so both
        are refused and the error message says how to rewrite.
        """
        assert _backtracking_risk(re_parser.parse(pattern)) is not None


class TestCompileGuard:
    """_compile_search_pattern: what a caller gets back, and what it is told."""

    def test_returns_a_usable_case_insensitive_pattern(self) -> None:
        compiled = _compile_search_pattern(r"https?://", "pattern")
        assert compiled.search("HTTP://EVIL.EXAMPLE"), "case-insensitivity was dropped"
        assert compiled.search("nothing here") is None

    def test_reported_bug_is_refused(self) -> None:
        with pytest.raises(ValueError) as exc:
            _compile_search_pattern(r"(a+)+$", "pattern")
        message = str(exc.value)
        # A caller has to be able to act on this, so it names the parameter, the
        # reason, a rewrite, and the escape hatch.
        assert "pattern" in message
        assert "unbounded quantifier" in message
        assert "regex=False" in message
        assert "(a+)+$" in message

    def test_refusal_names_the_offending_parameter(self) -> None:
        with pytest.raises(ValueError, match="operand_pattern"):
            _compile_search_pattern(r"(a+)+$", "operand_pattern")

    def test_overlong_pattern_is_refused_and_states_the_limit(self) -> None:
        with pytest.raises(ValueError, match=str(_MAX_PATTERN_LENGTH)):
            _compile_search_pattern("a" * (_MAX_PATTERN_LENGTH + 1), "pattern")

    def test_pattern_at_the_length_limit_is_allowed(self) -> None:
        assert _compile_search_pattern("a" * _MAX_PATTERN_LENGTH, "pattern") is not None

    def test_invalid_regex_becomes_a_value_error(self) -> None:
        """Not re.error: the tool layer turns ValueError into a clean is_error."""
        with pytest.raises(ValueError, match="not a valid regular expression"):
            _compile_search_pattern(r"(unclosed", "pattern")

    def test_deeply_nested_pattern_is_refused_not_a_recursion_error(self) -> None:
        """The parser recurses per nesting level; that must not leak out raw."""
        with pytest.raises(ValueError, match="nested too deeply"):
            _compile_search_pattern("(" * 499 + "a" + ")" * 499, "pattern")

    @pytest.mark.parametrize(
        "pattern",
        [
            r"[\x00-\U0010ffff]+",          # full Unicode range
            r"[\x00-\U0010ffff]+x[\x00-\U0010ffff]+",
            "[a-z]" * 199,                  # many classes, at the length cap
            "(a)" * 300,                    # many groups
            "(" * 300 + "a" + ")" * 300,    # deep but analysable nesting
        ],
    )
    def test_the_check_itself_stays_cheap(self, pattern: str) -> None:
        """A guard that is slow to *decide* just moves the DoS into the guard.

        Expanding `[\\x00-\\U0010ffff]` into a real character set cost 0.3s per
        occurrence before ranges were intersected with the probe alphabet, so a
        handful of them in one pattern was its own denial of service.
        """
        started = time.perf_counter()
        try:
            _compile_search_pattern(pattern, "pattern")
        except ValueError:
            pass  # refusing is fine; taking a long time to decide is not
        assert time.perf_counter() - started < 1.0

    def test_refusal_is_immediate(self) -> None:
        """The whole point: no matching time is ever spent.

        `(a+)+$` runs for minutes if it reaches the engine, so this 2s budget is
        checking "never ran" rather than "ran quickly".
        """
        started = time.perf_counter()
        with pytest.raises(ValueError):
            _compile_search_pattern(r"(a+)+$", "pattern")
        assert time.perf_counter() - started < 2.0


class TestSearchStrings:
    """The guard is reached through the bridge method, not only in isolation."""

    def test_hostile_pattern_is_refused(self) -> None:
        """A bridge that skipped the check would hang this test, not fail it."""
        with pytest.raises(ValueError, match="unbounded quantifier"):
            GhidraBridge.search_strings(_StringSource(), "x", r"(a+)+$", regex=True)

    def test_hostile_pattern_against_its_worst_case_input(self) -> None:
        """The exact shape from the audit: hostile pattern, hostile subject.

        A 40-character run of 'a' is far past the ~4x-per-character curve, so
        reaching the engine here means never returning.
        """
        source = _StringSource(["a" * 40])
        with pytest.raises(ValueError):
            GhidraBridge.search_strings(source, "x", r"(a+)+$", regex=True)

    def test_legitimate_pattern_still_matches(self) -> None:
        source = _StringSource(["http://evil.example/c2", "hello", "https://x.test"])
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert [r["value"] for r in results] == [
            "http://evil.example/c2",
            "https://x.test",
        ]

    def test_matching_is_case_insensitive_as_before(self) -> None:
        source = _StringSource(["HTTP://EVIL.EXAMPLE"])
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert len(results) == 1

    def test_substring_mode_is_untouched(self) -> None:
        """regex=False must not go near the analyzer — the pattern is literal text."""
        source = _StringSource(["(a+)+$ literally", "nope"])
        results = GhidraBridge.search_strings(source, "x", r"(a+)+$", regex=False)
        assert [r["value"] for r in results] == ["(a+)+$ literally"]

    def test_total_scan_is_bounded(self, caplog) -> None:
        """Pathological input volume stops the scan instead of grinding on."""
        source = _StringSource(["a" * (_MAX_TOTAL_SCAN_BYTES + 1), "http://late.example"])
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        # The first string alone exceeds the budget, so the scan stops there.
        assert results == []
        assert "incomplete" in caplog.text

    def test_one_very_long_string_is_capped(self, caplog) -> None:
        """The bound the anchored-repeat exemption made necessary.

        An allowed pattern can be quadratic in a single string's length, and
        nothing can interrupt `re` mid-match, so the aggregate byte cap cannot
        contain it: a 1 MB string extrapolates to ~2.7 hours. Only a cap on the
        subject handed to the engine does.
        """
        source = _StringSource(["a" * (_MAX_SUBJECT_LENGTH * 4)])
        started = time.perf_counter()
        GhidraBridge.search_strings(
            source, "x", r"([A-Z]:\\)?(\w+\\)*\w+\.exe", regex=True
        )
        # Quadratic cost means 4x the cap would be ~16x the work; the cap keeps
        # this well under a second even on a slow box.
        assert time.perf_counter() - started < 5.0
        assert "first" in caplog.text and "characters" in caplog.text

    def test_a_match_beyond_the_cap_is_reported_as_unexamined(self, caplog) -> None:
        """Truncation loses matches, so it must not do so silently."""
        source = _StringSource(["b" * (_MAX_SUBJECT_LENGTH + 10) + "http://late.example"])
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert results == []
        assert "was not found" in caplog.text

    def test_strings_at_the_cap_are_scanned_whole(self, caplog) -> None:
        source = _StringSource(["b" * (_MAX_SUBJECT_LENGTH - 20) + "http://x.test"])
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert len(results) == 1
        assert "was not found" not in caplog.text

    def test_aggregate_scan_is_deadlined(self, caplog, monkeypatch) -> None:
        """Many long strings must not add up, even when each one is capped."""
        monkeypatch.setattr(bridge_module, "_SCAN_DEADLINE_SECONDS", 0.0)
        source = _StringSource(["http://a.test"] * 100)
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert results == []  # deadline already passed, so nothing is scanned
        assert "limit" in caplog.text and "incomplete" in caplog.text

    def test_deadline_does_not_fire_on_a_normal_scan(self, caplog) -> None:
        source = _StringSource(["http://a.test"] * 500)
        assert len(GhidraBridge.search_strings(source, "x", r"https?://", regex=True)) == 500
        assert "incomplete" not in caplog.text

    def test_budget_does_not_fire_on_normal_input(self, caplog) -> None:
        source = _StringSource(["http://a.test"] * 50)
        results = GhidraBridge.search_strings(source, "x", r"https?://", regex=True)
        assert len(results) == 50
        assert "incomplete" not in caplog.text


class TestSearchInstructions:
    """Both of its patterns are client-supplied, so both are guarded."""

    def test_mnemonic_pattern_is_guarded(self) -> None:
        bridge = MagicMock()
        with pytest.raises(ValueError, match="mnemonic_pattern"):
            GhidraBridge.search_instructions(bridge, "x", r"(a+)+$")

    def test_operand_pattern_is_guarded(self) -> None:
        """Operand text carries symbol names, which the binary controls."""
        bridge = MagicMock()
        with pytest.raises(ValueError, match="operand_pattern"):
            GhidraBridge.search_instructions(bridge, "x", r"xor", operand_pattern=r"(a+)+$")

    def test_legitimate_patterns_reach_the_listing(self) -> None:
        bridge = MagicMock()
        bridge.get_program.return_value.getListing.return_value.getInstructions.return_value = []
        result = GhidraBridge.search_instructions(bridge, "x", r"xor|sub", operand_pattern=r"\w+")
        assert result["matches"] == []
        assert result["pattern"] == "xor|sub"


class TestAnalyzerAvailability:
    """The check leans on private `re` internals; pin them so a move is loud."""

    def test_analyzer_loaded(self) -> None:
        """If this fails on a new Python, regex search fails closed — fix the import."""
        assert _REGEX_ANALYZER_AVAILABLE, (
            "re._parser/_constants moved, so _compile_search_pattern now refuses "
            "every regex search. Update the import in ghidra_bridge.py."
        )

    def test_private_re_names_still_exist(self) -> None:
        for name in (
            "MAX_REPEAT", "MIN_REPEAT", "MAXREPEAT", "SUBPATTERN", "BRANCH",
            "LITERAL", "NOT_LITERAL", "ANY", "IN", "NEGATE", "RANGE",
            "CATEGORY", "AT", "ASSERT", "ASSERT_NOT",
        ):
            assert hasattr(re_constants, name), f"re._constants.{name} is gone"
        assert callable(re_parser.parse)

    def test_parse_tree_shape_is_what_the_walker_expects(self) -> None:
        """Pins the tuple layout the helpers index into."""
        op, av = re_parser.parse(r"a+")[0]
        assert op is re_constants.MAX_REPEAT
        assert av[0] == 1
        assert av[1] is re_constants.MAXREPEAT
        assert list(av[2])[0][0] is re_constants.LITERAL

    def test_refusing_all_regex_beats_running_unguarded(self) -> None:
        """Document the fail-closed choice, and prove the message says why."""
        import ghidra_mcp.ghidra_bridge as bridge_mod

        original = bridge_mod._REGEX_ANALYZER_AVAILABLE
        bridge_mod._REGEX_ANALYZER_AVAILABLE = False
        try:
            with pytest.raises(ValueError, match="regex=False"):
                _compile_search_pattern(r"https?://", "pattern")
        finally:
            bridge_mod._REGEX_ANALYZER_AVAILABLE = original


@pytest.fixture
def stub_ghidra_task_module(monkeypatch):
    """Satisfy `from ghidra.util.task import ConsoleTaskMonitor` without a JVM.

    Installed via monkeypatch so the fake packages are removed afterwards and
    cannot make `import ghidra` succeed for any other test module.
    """
    for name in ("ghidra", "ghidra.util", "ghidra.util.task"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setattr(
        sys.modules["ghidra.util.task"], "ConsoleTaskMonitor", MagicMock, raising=False
    )


class TestSearchBytesClamp:
    """search_bytes' max_results IS its loop's continuation condition.

    findBytes runs once per match, so unlike search_instructions (which walks the
    whole program regardless and only gates what it collects) this parameter
    decides how long the loop holds the bridge lock. A one-byte pattern over a
    large zero-filled region is the worst case.
    """

    @staticmethod
    def _searching_bridge(match_count: int) -> tuple[MagicMock, MagicMock]:
        """A bridge whose memory yields `match_count` matches, then no more.

        findBytes returning a fresh address every call is what an endlessly
        repeating pattern looks like, so the only thing that can stop the loop is
        the clamp.
        """
        bridge = MagicMock()
        memory = MagicMock()
        remaining = iter(range(match_count))

        def find_bytes(*_args: object) -> MagicMock | None:
            if next(remaining, None) is None:
                return None
            return MagicMock()

        memory.findBytes.side_effect = find_bytes
        bridge.get_program.return_value.getMemory.return_value = memory
        return bridge, memory

    def test_absurd_max_results_is_clamped_at_the_loop(
        self, stub_ghidra_task_module, monkeypatch
    ) -> None:
        """Asserts on findBytes calls, not on the returned list.

        A clamp applied only to the returned slice would leave the loop running
        for as long as the client asked and still pass a length assertion, so the
        call count is the assertion that matters.
        """
        monkeypatch.setattr(bridge_module, "_MAX_SEARCH_RESULTS", 5)
        bridge, memory = self._searching_bridge(match_count=10_000)
        results = GhidraBridge.search_bytes(bridge, "x", "00", max_results=10**9)
        assert len(results) == 5
        # One findBytes before the loop plus one per iteration.
        assert memory.findBytes.call_count == 6, "the clamp did not reach the loop"

    def test_truncation_is_logged_with_the_ceiling(
        self, stub_ghidra_task_module, monkeypatch, caplog
    ) -> None:
        monkeypatch.setattr(bridge_module, "_MAX_SEARCH_RESULTS", 5)
        bridge, _ = self._searching_bridge(match_count=10_000)
        GhidraBridge.search_bytes(bridge, "x", "4D5A", max_results=10**9)
        assert "4D5A" in caplog.text, "the log must name the pattern"
        assert "5" in caplog.text and "ceiling" in caplog.text
        assert "1000000000" in caplog.text, "the log must name what was requested"

    def test_a_callers_own_smaller_limit_is_not_a_warning(
        self, stub_ghidra_task_module, caplog
    ) -> None:
        """Truncating at the caller's own max_results is doing as asked.

        Warning there would fire on every default-argument call, which is noise.
        """
        bridge, _ = self._searching_bridge(match_count=100)
        results = GhidraBridge.search_bytes(bridge, "x", "00", max_results=10)
        assert len(results) == 10
        assert caplog.text == ""

    def test_no_warning_when_the_ceiling_did_not_bite(
        self, stub_ghidra_task_module, monkeypatch, caplog
    ) -> None:
        """Asking for more than the ceiling is harmless if the matches run out."""
        monkeypatch.setattr(bridge_module, "_MAX_SEARCH_RESULTS", 5)
        bridge, _ = self._searching_bridge(match_count=3)
        assert len(GhidraBridge.search_bytes(bridge, "x", "00", max_results=10**9)) == 3
        assert caplog.text == ""

    def test_a_legitimate_search_is_untouched(self, stub_ghidra_task_module, caplog) -> None:
        bridge, memory = self._searching_bridge(match_count=42)
        results = GhidraBridge.search_bytes(bridge, "x", "4D5A", max_results=50)
        assert len(results) == 42, "every real match must still be returned"
        assert caplog.text == ""

    def test_ceiling_is_generous(self) -> None:
        """200x the default of 50: a response this long is unusable to a model."""
        assert _MAX_SEARCH_RESULTS >= 10_000

    def test_ceiling_is_not_shared_with_collection_limits(self) -> None:
        """list_strings is called internally with limit=999999 and must stay that way.

        Those limits gate collection rather than a loop, so clamping them would
        change results without bounding anything; this pins that they were left
        alone deliberately rather than overlooked.
        """
        import inspect

        for method in (GhidraBridge.list_strings, GhidraBridge.list_functions,
                       GhidraBridge.search_instructions):
            source = inspect.getsource(method.__wrapped__)
            assert "_MAX_SEARCH_RESULTS" not in source


class TestEmulationStepClamp:
    """Both emulator entry points bound a loop with a client-supplied count.

    Each runs while holding the bridge lock, so an unclamped value stalls every
    other tool call for its duration — the same amplification that turned the
    search_strings ReDoS from one slow request into a wedged server.
    """

    def test_ceiling_is_generous(self) -> None:
        """Well above any real emulation, so no legitimate call is truncated."""
        assert _MAX_EMULATION_STEPS >= 1_000_000

    @staticmethod
    def _emulating_bridge() -> MagicMock:
        """A bridge whose emulator reports an immediate breakpoint.

        That exits the step loop on the first iteration, so the returned
        `max_steps` reflects the clamp rather than how long the loop ran.
        """
        bridge = MagicMock()
        emu = MagicMock()
        emu.getEmulateExecutionState.return_value.toString.return_value = "BREAKPOINT"
        bridge._get_or_create_emulator.return_value = (emu, MagicMock(), "x:main")
        bridge._read_register_int.return_value = 0
        return bridge

    def test_absurd_max_steps_is_clamped(self, stub_ghidra_task_module) -> None:
        result = GhidraBridge.emulate_function(
            self._emulating_bridge(), "x", "main", max_steps=10**15
        )
        assert result["max_steps"] == _MAX_EMULATION_STEPS

    def test_reasonable_max_steps_is_left_alone(self, stub_ghidra_task_module) -> None:
        result = GhidraBridge.emulate_function(
            self._emulating_bridge(), "x", "main", max_steps=5000
        )
        assert result["max_steps"] == 5000

    @staticmethod
    def _stepping_bridge() -> tuple[MagicMock, MagicMock]:
        """A bridge with a live session whose emulator never hits a breakpoint.

        Nothing stops the loop early, so `steps_executed` and the number of
        `emu.step` calls show exactly how many iterations the count allowed.
        """
        bridge = MagicMock()
        emu = MagicMock()
        emu.getEmulateExecutionState.return_value.toString.return_value = "RUNNING"
        emu.readMemory.return_value = [0x41, 0x42]
        bridge._emulators.get.return_value = emu
        bridge._read_register_int.return_value = 0
        return bridge, emu

    def test_absurd_count_is_clamped(self, stub_ghidra_task_module, monkeypatch) -> None:
        """The ceiling is lowered here only so the loop is observable.

        At the real 10,000,000 the clamp is correct but far too slow to assert on;
        test_ceiling_is_generous covers the production value.
        """
        monkeypatch.setattr(bridge_module, "_MAX_EMULATION_STEPS", 5)
        bridge, emu = self._stepping_bridge()
        result = GhidraBridge.emulate_step(bridge, "x", "main", count=10**15)
        assert result["steps_executed"] == 5
        assert emu.step.call_count == 5, "the clamp did not reach the loop"

    def test_reasonable_count_is_left_alone(self, stub_ghidra_task_module) -> None:
        bridge, emu = self._stepping_bridge()
        result = GhidraBridge.emulate_step(bridge, "x", "main", count=3)
        assert result["steps_executed"] == 3
        assert emu.step.call_count == 3

    def test_default_count_still_steps_once(self, stub_ghidra_task_module) -> None:
        bridge, emu = self._stepping_bridge()
        assert GhidraBridge.emulate_step(bridge, "x", "main")["steps_executed"] == 1
        assert emu.step.call_count == 1

    def test_read_memory_size_is_clamped(self, stub_ghidra_task_module) -> None:
        """The other unclamped bound in this method: a per-region read size.

        get_memory_bytes clamps its size; this path reached emu.readMemory
        unclamped, so one request could size an arbitrary JVM read plus a Python
        bytes() over everything it returned.
        """
        bridge, emu = self._stepping_bridge()
        GhidraBridge.emulate_step(
            bridge, "x", "main", read_memory=[{"address": "0x1000", "size": 10**9}]
        )
        assert emu.readMemory.call_args[0][1] == _MAX_MEMORY_READ_BYTES

    def test_reasonable_read_memory_size_is_left_alone(self, stub_ghidra_task_module) -> None:
        bridge, emu = self._stepping_bridge()
        GhidraBridge.emulate_step(
            bridge, "x", "main", read_memory=[{"address": "0x1000", "size": 32}]
        )
        assert emu.readMemory.call_args[0][1] == 32

    def test_too_many_memory_regions_are_capped(self, stub_ghidra_task_module, caplog) -> None:
        """The last unbounded multiplier: each region is capped, the count was not."""
        bridge, emu = self._stepping_bridge()
        regions = [{"address": "0x1000", "size": 16}] * (_MAX_EMULATE_STEP_READS + 50)
        result = GhidraBridge.emulate_step(bridge, "x", "main", read_memory=regions)
        assert len(result["memory"]) == _MAX_EMULATE_STEP_READS
        assert emu.readMemory.call_count == _MAX_EMULATE_STEP_READS
        assert "memory regions" in caplog.text

    def test_too_many_registers_are_capped(self, stub_ghidra_task_module, caplog) -> None:
        bridge, _ = self._stepping_bridge()
        names = [f"R{i}" for i in range(_MAX_EMULATE_STEP_READS + 50)]
        result = GhidraBridge.emulate_step(bridge, "x", "main", read_registers=names)
        assert len(result["registers"]) == _MAX_EMULATE_STEP_READS
        assert "registers" in caplog.text

    def test_realistic_read_lists_are_untouched(self, stub_ghidra_task_module, caplog) -> None:
        """No real architecture has anything like this many registers."""
        bridge, emu = self._stepping_bridge()
        result = GhidraBridge.emulate_step(
            bridge, "x", "main",
            read_registers=["RAX", "RBX", "RCX"],
            read_memory=[{"address": "0x1000", "size": 16}] * 8,
        )
        assert len(result["registers"]) == 3
        assert len(result["memory"]) == 8
        assert caplog.text == ""

    def test_read_ceiling_is_generous(self) -> None:
        assert _MAX_EMULATE_STEP_READS >= 100

    def test_memory_read_ceiling_matches_get_memory_bytes(self) -> None:
        """One constant for both paths, so they cannot drift apart.

        Asserts the constant is referenced rather than the exact call syntax: an
        earlier version pinned `min(size, _MAX_MEMORY_READ_BYTES)` and broke the
        moment the clamp moved behind a helper, which is a test failing for a
        reason that has nothing to do with what it is guarding.
        """
        import inspect

        source = inspect.getsource(GhidraBridge.get_memory_bytes.__wrapped__)
        assert "_MAX_MEMORY_READ_BYTES" in source
        assert _MAX_MEMORY_READ_BYTES == 4096, "the documented get_memory_bytes limit"


class TestClampsAreNotSilent:
    """Every bound in this file reports when it bites; the min() clamps did not.

    A clamp that quietly returns 4096 bytes when 100,000 were asked for makes the
    caller reason about data it never received. The rule these tests pin is
    two-sided, and the negative half matters just as much: a warning that fires on
    every ordinary call is noise, and noise trains people to ignore the log.
    """

    def test_helper_is_silent_in_range(self, caplog) -> None:
        assert _clamped(50, 100, "size", "somewhere") == 50
        assert caplog.text == ""

    def test_helper_is_silent_exactly_at_the_ceiling(self, caplog) -> None:
        assert _clamped(100, 100, "size", "somewhere") == 100
        assert caplog.text == ""

    def test_helper_names_parameter_requested_and_ceiling(self, caplog) -> None:
        assert _clamped(100_000, 4096, "size", "get_memory_bytes") == 4096
        assert "get_memory_bytes" in caplog.text
        assert "size" in caplog.text
        assert "100000" in caplog.text, "the requested value must be named"
        assert "4096" in caplog.text, "the ceiling must be named"

    @staticmethod
    def _memory_bridge() -> MagicMock:
        bridge = MagicMock()
        bridge._java_byte_array.return_value = [0x41]
        return bridge

    def test_get_memory_bytes_warns_when_clamped(self, caplog) -> None:
        result = GhidraBridge.get_memory_bytes(
            self._memory_bridge(), "x", "0x1000", size=100_000
        )
        assert result["size"] == _MAX_MEMORY_READ_BYTES, "the returned value is unchanged"
        assert "get_memory_bytes clamped size from 100000" in caplog.text

    def test_get_memory_bytes_is_silent_for_a_normal_read(self, caplog) -> None:
        GhidraBridge.get_memory_bytes(self._memory_bridge(), "x", "0x1000", size=256)
        assert caplog.text == ""

    @staticmethod
    def _call_graph_bridge() -> MagicMock:
        bridge = MagicMock()
        func = MagicMock()
        func.getCalledFunctions.return_value = []
        func.getCallingFunctions.return_value = []
        bridge._resolve_function.return_value = func
        return bridge

    def test_get_call_graph_warns_when_clamped(self, stub_ghidra_task_module, caplog) -> None:
        GhidraBridge.get_call_graph(self._call_graph_bridge(), "x", "main", depth=999)
        assert "get_call_graph clamped depth from 999" in caplog.text
        assert str(_MAX_CALL_GRAPH_DEPTH) in caplog.text

    def test_get_call_graph_is_silent_at_a_normal_depth(
        self, stub_ghidra_task_module, caplog
    ) -> None:
        GhidraBridge.get_call_graph(self._call_graph_bridge(), "x", "main", depth=3)
        assert caplog.text == ""

    def test_emulate_function_warns_when_clamped(self, stub_ghidra_task_module, caplog) -> None:
        bridge = TestEmulationStepClamp._emulating_bridge()
        GhidraBridge.emulate_function(bridge, "x", "main", max_steps=10**15)
        assert "emulate_function clamped max_steps from 1000000000000000" in caplog.text
        assert str(_MAX_EMULATION_STEPS) in caplog.text

    def test_emulate_function_is_silent_for_a_normal_run(
        self, stub_ghidra_task_module, caplog
    ) -> None:
        bridge = TestEmulationStepClamp._emulating_bridge()
        GhidraBridge.emulate_function(bridge, "x", "main", max_steps=5000)
        assert caplog.text == ""

    def test_emulate_step_count_warns_when_clamped(
        self, stub_ghidra_task_module, monkeypatch, caplog
    ) -> None:
        """The clamp I added in k53 was itself silent — the fourth of five."""
        monkeypatch.setattr(bridge_module, "_MAX_EMULATION_STEPS", 5)
        bridge, _ = TestEmulationStepClamp._stepping_bridge()
        GhidraBridge.emulate_step(bridge, "x", "main", count=10**15)
        assert "emulate_step clamped count from 1000000000000000" in caplog.text

    def test_emulate_step_count_is_silent_for_a_normal_step(
        self, stub_ghidra_task_module, caplog
    ) -> None:
        bridge, _ = TestEmulationStepClamp._stepping_bridge()
        GhidraBridge.emulate_step(bridge, "x", "main", count=10)
        assert caplog.text == ""

    def test_oversized_region_reads_warn_once_not_per_region(
        self, stub_ghidra_task_module, caplog
    ) -> None:
        """The fifth: a per-region clamp inside a loop, aggregated to one line."""
        bridge, _ = TestEmulationStepClamp._stepping_bridge()
        GhidraBridge.emulate_step(
            bridge, "x", "main",
            read_memory=[{"address": "0x1000", "size": 10**9}] * 5,
        )
        assert caplog.text.count("clamped the read size") == 1, "one line, not five"
        assert "5 region(s)" in caplog.text

    def test_normal_region_reads_are_silent(self, stub_ghidra_task_module, caplog) -> None:
        bridge, _ = TestEmulationStepClamp._stepping_bridge()
        GhidraBridge.emulate_step(
            bridge, "x", "main",
            read_memory=[{"address": "0x1000", "size": 64}] * 3,
        )
        assert caplog.text == ""

    def test_no_clamp_in_the_bridge_is_silent_any_more(self) -> None:
        """Catches a future clamp added without a warning.

        Every `min(...)` narrowing a client-supplied value should go through
        `_clamped` (or log for itself, as the two loop-shaped ones do). A bare
        `min()` on a parameter is how all five of these started out.
        """
        import inspect

        source = inspect.getsource(bridge_module)
        bare = [
            line.strip()
            for line in source.splitlines()
            if "= min(" in line and "_clamped" not in line
        ]
        # Asserted exactly, not as `<= 1`: a threshold would let the next silent
        # clamp in as the second. search_bytes logs for itself because its warning
        # needs to know whether more matches exist, which a generic helper cannot.
        assert bare == ["max_results = min(max_results, _MAX_SEARCH_RESULTS)"], (
            f"a clamp that may not log: {bare}. Route it through _clamped(), or "
            f"log for itself and add it to this list."
        )
