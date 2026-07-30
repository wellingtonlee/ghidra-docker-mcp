"""GhidraBridge — manages PyGhidra JVM lifecycle, Ghidra project, and program handles."""

from __future__ import annotations

import functools
import importlib
import inspect
import logging
import math
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Suspicious API categories for malware analysis
SUSPICIOUS_API_CATEGORIES: dict[str, list[str]] = {
    "process_injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
        "NtQueueApcThread", "SetThreadContext", "NtMapViewOfSection",
        "NtUnmapViewOfSection", "VirtualAlloc", "VirtualProtect",
        "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
    ],
    "persistence": [
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA",
        "RegCreateKeyExW", "CreateServiceA", "CreateServiceW",
        "StartServiceA", "StartServiceW", "SetWindowsHookExA",
        "SetWindowsHookExW", "SHSetValueA", "SHSetValueW",
    ],
    "crypto": [
        "CryptEncrypt", "CryptDecrypt", "CryptCreateHash",
        "CryptHashData", "CryptDeriveKey", "CryptGenKey",
        "CryptAcquireContextA", "CryptAcquireContextW",
        "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
    ],
    "network": [
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA",
        "InternetOpenUrlW", "InternetConnectA", "InternetConnectW",
        "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA",
        "HttpSendRequestW", "URLDownloadToFileA", "URLDownloadToFileW",
        "WSAStartup", "socket", "connect", "send", "recv",
        "getaddrinfo", "gethostbyname",
    ],
    "anti_debug": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "OutputDebugStringA",
        "OutputDebugStringW", "GetTickCount", "QueryPerformanceCounter",
        "NtSetInformationThread",
    ],
    "dynamic_loading": [
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
        "LoadLibraryExW", "GetProcAddress", "LdrLoadDll",
        "LdrGetProcedureAddress",
    ],
    "process_manipulation": [
        "OpenProcess", "TerminateProcess", "CreateProcessA",
        "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "WinExec",
        "CreateProcessInternalW",
    ],
    "file_system": [
        "DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW",
        "CopyFileA", "CopyFileW", "CreateFileA", "CreateFileW",
        "WriteFile", "ReadFile", "SetFileAttributesA",
        "SetFileAttributesW",
    ],
}


def _serialize_result(obj: Any, depth: int = 0, max_depth: int = 3) -> Any:
    """Convert Java objects and complex Python objects to JSON-serializable types."""
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, (list, tuple)):
        return [_serialize_result(item, depth + 1, max_depth) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _serialize_result(v, depth + 1, max_depth) for k, v in obj.items()}

    # Java objects via JPype
    try:
        import jpype
        if jpype.isJVMStarted():
            obj_str = str(obj)
            # Java String
            if isinstance(obj, jpype.JString):
                return str(obj)
            # Java Number (BigInteger, Long, Integer, etc.)
            try:
                if hasattr(obj, "longValue"):
                    return int(str(obj))
            except Exception:
                pass
            # Java Boolean
            try:
                if hasattr(obj, "booleanValue"):
                    return bool(obj.booleanValue())
            except Exception:
                pass
            # Java arrays and iterables
            if depth < max_depth:
                try:
                    if hasattr(obj, "__len__") and hasattr(obj, "__getitem__"):
                        return [_serialize_result(obj[i], depth + 1, max_depth) for i in range(len(obj))]
                except Exception:
                    pass
                try:
                    if hasattr(obj, "iterator"):
                        return [_serialize_result(item, depth + 1, max_depth) for item in obj]
                except Exception:
                    pass
            # Default: structured representation
            try:
                class_name = str(obj.getClass().getName())
                return {"_java_class": class_name, "_str": obj_str}
            except Exception:
                return obj_str
    except ImportError:
        pass

    return str(obj)


# ── Bounding client-supplied regexes (ReDoS) ─────────────────────
# `search_strings(regex=True)` and `search_instructions` compile a pattern from
# the client and run it against text from a binary the same client can supply via
# `upload_binary`, so it controls both the pattern and the subject. Python's `re`
# backtracks, so `(a+)+$` against a run of 'a' costs ~4x per extra character:
# measured 0.07s at 20 characters, 19s at 28, and >2 minutes at 32.
#
# No deadline can bound a single match, which is why pathological patterns are
# rejected up front instead of being timed out. (A deadline *between* matches is
# still useful for the aggregate; see _SCAN_DEADLINE_SECONDS below.)
# Verified empirically: a catastrophic match holds the GIL so tightly
# that a competing thread retains ~2% of its throughput, and the only thing that
# interrupts an in-flight `re` match is a signal handler — which CPython runs on
# the main thread only. A SIGALRM deadline aborts the match in 1.0s on the main
# thread and does nothing at all on a worker thread, and MCP runs every sync tool
# handler on a worker thread. There is no API to cancel someone else's match.
# (Running the match in a child process would give a real deadline, but this
# process hosts a JVM, and forking with a live JVM is its own hazard.)
_MAX_PATTERN_LENGTH = 1000
# Belt-and-braces bound on a whole call, in case a pattern gets past the checks
# below. Generous: a large binary yields a few MB of strings in total, so this
# should never trigger in practice.
_MAX_TOTAL_SCAN_BYTES = 64 * 1024 * 1024

# The anchored-repeat exemption (see _repeat_is_anchored) admits patterns whose
# cost is QUADRATIC in one string's length, so the byte cap above cannot bound
# them on its own — measured 25.9s at 51,200 characters, which extrapolates to
# ~2.7 hours for a single 1 MB defined string. These two close that:
#
# _MAX_SUBJECT_LENGTH bounds one match, which is the part nothing can interrupt
# once it starts (~0.7s worst case at this length). _SCAN_DEADLINE_SECONDS bounds
# the aggregate, checked between strings, so a pile of long strings cannot add up.
# Both are generous: real Ghidra strings are far shorter than 8 KB, and a normal
# whole-binary scan finishes in well under a second.
_MAX_SUBJECT_LENGTH = 8192
_SCAN_DEADLINE_SECONDS = 10.0

# Ceilings for the other client-supplied bounds, in the same spirit. Every one of
# these sizes a loop or an allocation inside a call that holds the bridge lock, so
# an unclamped value stalls every other tool call rather than just its own.
# Shared by emulate_function's max_steps and emulate_step's count.
_MAX_EMULATION_STEPS = 10_000_000
# Shared by get_memory_bytes' size and emulate_step's read_memory[].size.
_MAX_MEMORY_READ_BYTES = 4096
# Ceiling for search_bytes' max_results — 200x its default of 50. That loop calls
# findBytes once per match, so max_results is what bounds it: a one-byte pattern
# over a large zero-filled region otherwise scans for as long as the client asks.
#
# Deliberately NOT shared with search_instructions' max_results or the list_*
# limits. Those iterate the whole program regardless and use the limit only to
# decide what to collect, so capping them would change results without bounding
# any loop — and internal callers (search_strings, the resources) pass 999999 on
# purpose.
_MAX_SEARCH_RESULTS = 10_000
# Ceiling on how many registers or memory regions one emulate_step call may ask
# for. Each is bounded on its own, but the list length multiplies them.
_MAX_EMULATE_STEP_READS = 1000
# Ceiling for get_call_graph's depth. Named rather than inline so the warning can
# state the limit without repeating the number.
_MAX_CALL_GRAPH_DEPTH = 10

# The structural check below walks CPython's own parse tree rather than scanning
# the pattern text, so it cannot be fooled by escaping or nesting. `re._parser`
# is private (it was `sre_parse` before 3.11) — test_redos.py pins the handful of
# names used here so a Python upgrade that moves them fails in CI rather than
# silently disabling the check. If it ever does move, regex mode refuses to run
# rather than running unguarded; substring search is unaffected.
try:
    from re import _constants as _re_constants  # type: ignore[attr-defined]
    from re import _parser as _re_parser  # type: ignore[attr-defined]

    _REPEAT_OPS = {_re_constants.MAX_REPEAT, _re_constants.MIN_REPEAT}
    if hasattr(_re_constants, "POSSESSIVE_REPEAT"):
        _REPEAT_OPS.add(_re_constants.POSSESSIVE_REPEAT)
    _ZERO_WIDTH_OPS = {_re_constants.AT, _re_constants.ASSERT, _re_constants.ASSERT_NOT}
    _REGEX_ANALYZER_AVAILABLE = True
except Exception:  # pragma: no cover - only on a Python that moved re internals
    _REGEX_ANALYZER_AVAILABLE = False

# Characters used to decide whether two quantifiers can match the same input.
# ASCII plus a couple of representatives: an overlap that exists only outside
# this set is not detected, which is an accepted limit.
_PROBE_CHARS = frozenset(chr(c) for c in range(32, 127)) | {"\t", "\n", "\x00", "\xe9"}

# Distinct from None, which _first_chars uses for "could match anything".
_UNSET = object()


def _quantified_body(op: Any, av: Any) -> Any:
    """The subpattern a repeat or group applies to, or None for other nodes."""
    if op in _REPEAT_OPS:
        return av[2]
    if op is _re_constants.SUBPATTERN:
        return av[3]
    if hasattr(_re_constants, "ATOMIC_GROUP") and op is _re_constants.ATOMIC_GROUP:
        return av
    return None


def _child_subpatterns(op: Any, av: Any) -> list[Any]:
    """Every subpattern nested directly inside this node."""
    if op is _re_constants.BRANCH:
        return list(av[1])
    if op in (_re_constants.ASSERT, _re_constants.ASSERT_NOT):
        return [av[1]]
    body = _quantified_body(op, av)
    return [body] if body is not None else []


def _is_unbounded(op: Any, av: Any) -> bool:
    """Whether this node is a quantifier with no upper limit (`*`, `+`, `{n,}`)."""
    return op in _REPEAT_OPS and av[1] is _re_constants.MAXREPEAT


def _has_unbounded(subpattern: Any) -> bool:
    return any(
        _is_unbounded(op, av) or any(_has_unbounded(c) for c in _child_subpatterns(op, av))
        for op, av in subpattern
    )


def _has_branch(subpattern: Any) -> bool:
    return any(
        op is _re_constants.BRANCH or any(_has_branch(c) for c in _child_subpatterns(op, av))
        for op, av in subpattern
    )


def _category_matches(name: str, char: str) -> bool | None:
    """Whether a \\d-style category matches `char`; None if the category is unknown."""
    is_word = char.isalnum() or char == "_"
    return {
        "CATEGORY_DIGIT": char.isdigit(),
        "CATEGORY_NOT_DIGIT": not char.isdigit(),
        "CATEGORY_SPACE": char.isspace(),
        "CATEGORY_NOT_SPACE": not char.isspace(),
        "CATEGORY_WORD": is_word,
        "CATEGORY_NOT_WORD": not is_word,
    }.get(name)


def _first_chars(subpattern: Any) -> set[str] | None:
    """Characters `subpattern` can start with, or None if undetermined.

    None means "assume anything": callers treat it as overlapping, so an
    unanalysable construct is refused rather than waved through.
    """
    for op, av in subpattern:
        if op in _ZERO_WIDTH_OPS:
            continue  # consumes nothing; the next node decides the first character
        if op is _re_constants.LITERAL:
            return {chr(av)}
        if op is _re_constants.NOT_LITERAL:
            return set(_PROBE_CHARS) - {chr(av)}
        if op is _re_constants.ANY:
            return set(_PROBE_CHARS)
        if op is _re_constants.IN:
            return _charset_members(av)
        if op is _re_constants.BRANCH:
            members: set[str] = set()
            for branch in av[1]:
                branch_first = _first_chars(branch)
                if branch_first is None:
                    return None
                members |= branch_first
            return members
        body = _quantified_body(op, av)
        if body is None:
            return None
        body_first = _first_chars(body)
        if body_first is None:
            return None
        if op in _REPEAT_OPS and av[0] == 0:
            continue  # optional, so a later node can also supply the first character
        return body_first
    return set()


def _charset_members(items: Any) -> set[str] | None:
    """Expand a character class into the probe characters it matches.

    Ranges are intersected with _PROBE_CHARS rather than materialised: the
    result is only ever compared against other probe sets, and expanding
    ``[\\x00-\\U0010ffff]`` literally would build a million-element set (0.3s
    each), handing the caller a way to make this check itself the slow part.
    """
    members: set[str] = set()
    negated = False
    for op, av in items:
        if op is _re_constants.NEGATE:
            negated = True
        elif op is _re_constants.LITERAL:
            members.add(chr(av))
        elif op is _re_constants.RANGE:
            members |= {c for c in _PROBE_CHARS if av[0] <= ord(c) <= av[1]}
        elif op is _re_constants.CATEGORY:
            matched = [c for c in _PROBE_CHARS if _category_matches(av.name, c)]
            if not matched and _category_matches(av.name, "a") is None:
                return None  # unknown category
            members |= set(matched)
        else:
            return None
    return (set(_PROBE_CHARS) - members) if negated else members


def _is_nullable(op: Any, av: Any) -> bool:
    """Whether this node can match without consuming a character."""
    if op in _ZERO_WIDTH_OPS:
        return True
    if op in _REPEAT_OPS:
        return av[0] == 0
    body = _quantified_body(op, av)
    return body is not None and all(_is_nullable(o, a) for o, a in body)


def _repeat_is_anchored(body: Any) -> bool:
    """Whether repeating `body` is safe despite it holding an unbounded quantifier.

    `(a+)+` blows up because inner and outer can split one run of characters many
    ways. If every iteration must ALSO consume something the inner quantifier
    cannot match — the `\\` in `(\\w+\\\\)*`, a plain Windows path idiom — the
    iterations are pinned to those separators, the split stops being ambiguous,
    and cost becomes polynomial instead of exponential. Measured:
    `([A-Z]:\\\\)?(\\w+\\\\)*\\w+\\.exe` grows ~16x per 4x of input (quadratic),
    where `(\\w+)*$` grows ~16x per FOUR characters.

    Conservative on both counts: only top-level nodes of the body are considered,
    and a domain that cannot be determined means "not anchored", so the caller
    still refuses.
    """
    # A capturing group wraps the repeated sequence in a single SUBPATTERN node
    # (`(\\w+\\\\)*`), while `(?:...)` does not. Without unwrapping, a scan of the
    # body's top level sees only the group and misses the separator inside it.
    nodes = list(body)
    while len(nodes) == 1 and nodes[0][0] is _re_constants.SUBPATTERN:
        nodes = list(nodes[0][1][3])

    inner: set[str] = set()
    for op, av in nodes:
        if _is_unbounded(op, av):
            domain = _first_chars(av[2])
            if domain is None:
                return False
            inner |= domain
    if not inner:
        return False
    for op, av in nodes:
        if _is_unbounded(op, av) or _is_nullable(op, av):
            continue
        domain = _first_chars([(op, av)])
        if domain is not None and not (domain & inner):
            return True
    return False


def _backtracking_risk(subpattern: Any) -> str | None:
    """Describe why `subpattern` can backtrack catastrophically, or None if safe.

    Three shapes are refused, all of which need one quantifier to be able to give
    characters back to another:

    1. a quantifier wrapping a group that itself repeats — ``(a+)+`` — unless the
       group is anchored by a separator, which keeps ``(\\w+\\\\)*`` usable; see
       _repeat_is_anchored
    2. an unbounded quantifier over an alternation — ``(a|aa)+``
    3. two unbounded quantifiers that can match the same character, with nothing
       that must consume input between them — ``.*.*=``, ``a*b?a*c``

    What it does not catch: ambiguity built from backreferences (``(?=(a+))\\1+``),
    and overlaps that exist only outside _PROBE_CHARS. Both are far-fetched next
    to the shapes above, and the scan bounds still cap the call.

    Where it is stricter than necessary: rule 2 refuses harmless quantified
    alternations like ``(abc|def)+``, and rule 1's exemption only looks at the top
    level of the group body, so ``((a+)b)+`` stays refused even though ``(a+b)+``
    is allowed. Both err towards refusing, and the error message names a rewrite.
    """
    # Domain of the most recent unbounded quantifier that could still hand
    # characters to a later one. _UNSET while no such quantifier is in scope.
    pending: Any = _UNSET
    for op, av in subpattern:
        if _is_unbounded(op, av):
            body = av[2]
            anchored = _repeat_is_anchored(body)
            if _has_unbounded(body) and not anchored:
                return "a quantifier applied to a group that itself contains an unbounded quantifier"
            if _has_branch(body):
                return "an unbounded quantifier applied to a group containing an alternation"
            domain = _first_chars(body)
            if pending is not _UNSET and (
                pending is None or domain is None or (pending & domain)
            ):
                return "two unbounded quantifiers that can match the same character"
            # An anchored repeat consumes its separator on every iteration, so it
            # cannot hand characters to a later quantifier either: chain restarts.
            pending = _UNSET if anchored else domain
            continue

        for child in _child_subpatterns(op, av):
            nested = _backtracking_risk(child)
            if nested:
                return nested
        if not _is_nullable(op, av):
            # This node must consume input, so it separates the quantifiers
            # around it and the ambiguity chain restarts.
            pending = _UNSET
    return None


def _compile_search_pattern(pattern: str, param: str) -> Any:
    """Compile a client-supplied regex, refusing ones that can hang the server.

    Raises ValueError with an explanation a caller can act on, since the tool
    surfaces it as the error text for the failed call.
    """
    import re

    if not _REGEX_ANALYZER_AVAILABLE:  # pragma: no cover - see the import above
        raise ValueError(
            "Regex search is unavailable on this Python build because the "
            f"pattern-safety check could not be loaded. Retry {param!r} as a "
            "literal substring search (regex=False)."
        )
    if len(pattern) > _MAX_PATTERN_LENGTH:
        raise ValueError(
            f"{param} is {len(pattern)} characters, over the "
            f"{_MAX_PATTERN_LENGTH}-character limit."
        )
    # Both the parser and the walk below recurse per nesting level, so a pattern
    # like "("*500 exhausts the stack. Reported as a refusal rather than allowed
    # to surface as an unexpected RecursionError.
    try:
        parsed = _re_parser.parse(pattern)
        risk = _backtracking_risk(parsed)
    except re.error as exc:
        raise ValueError(f"{param} is not a valid regular expression: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"{param} is nested too deeply to analyze.") from exc

    if risk is not None:
        raise ValueError(
            f"{param} was refused because it contains {risk}. On an input crafted "
            "to defeat it, such a pattern can run for hours before failing, and it "
            "would block every other request for that whole time. Collapse the "
            "overlapping quantifiers — '(\\w+)+' becomes '\\w+', '.*.*' becomes "
            f"'.*' — or search for a literal substring (regex=False). "
            f"Pattern: {pattern!r}"
        )
    return re.compile(pattern, re.IGNORECASE)


def _clamped(value: int, ceiling: int, param: str, where: str) -> int:
    """Clamp `value` to `ceiling`, logging only when that changes the request.

    Every bound in this file is meant to be non-silent — the regex subject
    truncation, the scan deadline and search_bytes' ceiling all say when they
    bite. The `min()` clamps used to be the exception, returning less than was
    asked for without a word.

    Deliberately silent when the value is already in range: a warning on every
    call is noise, and noise trains people to ignore the log.
    """
    if value <= ceiling:
        return value
    logger.warning(
        "%s clamped %s from %d to its %d ceiling", where, param, value, ceiling
    )
    return ceiling


def _synchronized(method: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a bridge method so it runs while holding ``self._lock``."""

    @functools.wraps(method)
    def wrapper(self: GhidraBridge, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


# Deliberately NOT serialized. `execute_script` execs arbitrary user code with
# `bridge` in scope, so holding the lock across it deadlocks the whole server the
# moment that code calls a bridge method from a thread and joins it — the child
# blocks on a lock its parent holds, the parent blocks on the join, and there is
# no timeout anywhere on the path. It also hangs `close()`, so shutdown needs
# SIGKILL. Reproduced with a plain ThreadPoolExecutor, which is exactly what an
# LLM writes when asked to parallelise analysis.
#
# The individual bridge calls a script makes are still guarded, since those are
# public methods. What is given up is whole-script atomicity, which script mode
# never really had: it hands user code the raw Program object and lets it mutate
# Ghidra state directly, with no lock involvement at all.
_UNSYNCHRONIZED = frozenset({"execute_script"})


def _synchronize_public_methods(cls: type) -> type:
    """Class decorator: guard every public method with the instance lock.

    Applied to the class rather than to each method so that methods added
    later are serialized automatically and none can be forgotten.
    Private helpers are left unwrapped — they are only ever reached from a
    public method that already holds the lock. See _UNSYNCHRONIZED for the
    one deliberate exception.
    """
    for name, attr in list(vars(cls).items()):
        if name.startswith("_") or name in _UNSYNCHRONIZED:
            continue
        if inspect.isfunction(attr):
            setattr(cls, name, _synchronized(attr))
    return cls


@_synchronize_public_methods
class GhidraBridge:
    """Manages Ghidra project, programs, and decompiler instances via PyGhidra."""

    def __init__(self, project_dir: str, project_name: str) -> None:
        # Serializes ALL access to this bridge. The MCP SDK runs synchronous
        # tool handlers on worker threads (and server.py additionally offloads
        # some calls with anyio.to_thread.run_sync), so several tool calls can
        # enter the bridge at once. Nothing underneath is thread-safe: the
        # _programs/_decompilers/_emulators caches are plain dicts, lazy JVM and
        # project startup (_ensure_started) must not run twice, Ghidra Program
        # objects cannot be modified concurrently, and the project itself is a
        # single-writer resource.
        #
        # Every public method is wrapped by @_synchronize_public_methods, so
        # exactly one bridge call runs at a time. The lock must be an RLock:
        # public methods routinely call other public methods (import_binary ->
        # get_binary_info -> get_program, close -> disconnect_server, and
        # execute_script hands `bridge` to user code), which a plain Lock would
        # self-deadlock on.
        #
        # Tradeoff: a long call blocks every other tool call for its full
        # duration, and that duration is UNBOUNDED. `self._project.analyze()`
        # gets no timeout, and GHIDRA_ANALYSIS_TIMEOUT_SECONDS does not apply to
        # it — despite the name it is only the per-function decompiler timeout
        # (see decompile_function). Accepted anyway: Ghidra cannot analyze
        # concurrently, so the alternative is corruption rather than parallelism.
        # `execute_script` is exempt; see _UNSYNCHRONIZED above.
        self._lock = threading.RLock()

        self.project_dir = Path(project_dir).resolve()
        self.project_name = project_name
        self._project: Any = None
        self._programs: dict[str, Any] = {}
        self._decompilers: dict[str, Any] = {}
        self._emulators: dict[str, Any] = {}  # key: "binary:func" -> EmulatorHelper
        self._flat_api: Any = None
        self._started = False

        # Server connectivity state
        self._server: Any = None
        self._server_host: str | None = None
        self._server_port: int | None = None
        self._server_repos: dict[str, Any] = {}
        self._server_files: dict[str, Any] = {}  # binary_name -> DomainFile
        self._server_project: Any = None

        self._analysis_timeout = int(
            os.environ.get("GHIDRA_ANALYSIS_TIMEOUT_SECONDS", "300")
        )
        max_heap = os.environ.get("GHIDRA_MAX_HEAP", "2g")
        self._vm_args = [f"-Xmx{max_heap}"]

    # ------------------------------------------------------------------
    # Pre-flight environment validation
    # ------------------------------------------------------------------

    def _validate_environment(self) -> None:
        """Check Java 21+, GHIDRA_INSTALL_DIR, and PyGhidra before JVM launch.

        Fatal failures print to stderr and call ``sys.exit(1)``.
        Non-fatal issues are logged as warnings.
        """
        import re as _re

        # 1. Java 21+ ---------------------------------------------------
        java_home = os.environ.get("JAVA_HOME")
        java_bin = (
            str(Path(java_home) / "bin" / "java") if java_home else "java"
        )
        try:
            result = subprocess.run(
                [java_bin, "-version"],
                capture_output=True,
                text=True,
                timeout=15,
                # check=False (the default, stated explicitly): the version is
                # parsed out of stderr below and an unparseable result is
                # reported there, so a non-zero exit needs no exception.
                check=False,
            )
            version_output = result.stderr
            match = _re.search(r'"(\d+)(?:\.[\d.]*)*"', version_output)
            if not match:
                print(
                    f"ERROR: Could not parse Java version from: {version_output.strip()}",
                    file=sys.stderr,
                )
                sys.exit(1)
            major = int(match.group(1))
            if major < 21:
                print(
                    f"ERROR: Java 21+ required, but found Java {major} "
                    f"({java_bin}).",
                    file=sys.stderr,
                )
                sys.exit(1)
            logger.info("Java %d detected (%s)", major, java_bin)
        except FileNotFoundError:
            print(
                "ERROR: Java not found. Install JDK 21+ and ensure 'java' is "
                "on PATH (or set JAVA_HOME).",
                file=sys.stderr,
            )
            sys.exit(1)

        # 2. GHIDRA_INSTALL_DIR -----------------------------------------
        install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
        if not install_dir:
            print(
                "ERROR: GHIDRA_INSTALL_DIR environment variable is not set.",
                file=sys.stderr,
            )
            sys.exit(1)
        ghidra_path = Path(install_dir)
        if not ghidra_path.is_dir():
            print(
                f"ERROR: GHIDRA_INSTALL_DIR does not exist or is not a "
                f"directory: {install_dir}",
                file=sys.stderr,
            )
            sys.exit(1)
        # Check for marker file (ghidraRun / ghidraRun.bat)
        marker = ghidra_path / (
            "ghidraRun.bat" if sys.platform == "win32" else "ghidraRun"
        )
        if not marker.exists():
            print(
                f"ERROR: GHIDRA_INSTALL_DIR ({install_dir}) does not contain "
                f"'{marker.name}'. Set GHIDRA_INSTALL_DIR to your Ghidra "
                f"installation (e.g., /path/to/ghidra_12.0.4_PUBLIC)",
                file=sys.stderr,
            )
            sys.exit(1)

        # 3. PyGhidra ---------------------------------------------------
        try:
            importlib.import_module("pyghidra")
        except ImportError:
            print(
                "ERROR: PyGhidra is not installed. "
                "Install it with: pip install pyghidra>=3.0.2",
                file=sys.stderr,
            )
            sys.exit(1)

        # 4. Decompiler binary (non-fatal) -------------------------------
        try:
            platform_map = {
                "linux": "linux_x86_64",
                "darwin": "mac_x86_64",
                "win32": "win_x86_64",
            }
            platform_dir = platform_map.get(sys.platform)
            if platform_dir:
                decomp_name = (
                    "decompile.exe" if sys.platform == "win32" else "decompile"
                )
                decomp_path = (
                    ghidra_path
                    / "Ghidra"
                    / "Features"
                    / "Decompiler"
                    / "os"
                    / platform_dir
                    / decomp_name
                )
                if not decomp_path.exists():
                    logger.warning(
                        "Decompiler binary not found at %s. "
                        "Decompilation may not work.",
                        decomp_path,
                    )
        except Exception:
            pass  # Non-fatal; don't block startup

    def start(self) -> None:
        """Start PyGhidra JVM and open/create the Ghidra project."""
        if self._started:
            return

        self._validate_environment()
        logger.info("Starting PyGhidra JVM...")
        from pyghidra.launcher import HeadlessPyGhidraLauncher

        install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
        launcher = HeadlessPyGhidraLauncher(install_dir=install_dir)
        launcher.add_vmargs(*self._vm_args)
        launcher.start()
        self._started = True

        try:
            from ghidra.util import Platform
            logger.info("Platform: %s, JAVA_HOME: %s", Platform.CURRENT_PLATFORM, os.environ.get("JAVA_HOME", "<not set>"))
        except Exception:
            import platform as _platform
            logger.warning(
                "Could not import ghidra.util.Platform (arch=%s). "
                "JAVA_HOME: %s, GHIDRA_INSTALL_DIR: %s",
                _platform.machine(),
                os.environ.get("JAVA_HOME", "<not set>"),
                os.environ.get("GHIDRA_INSTALL_DIR", "<not set>"),
            )

        self._init_project()

    def _init_project(self) -> None:
        """Initialize or re-initialize the Ghidra project."""
        self.project_dir.mkdir(parents=True, exist_ok=True)

        from ghidra.base.project import GhidraProject

        project_path = self.project_dir / self.project_name
        gpr_file = project_path.with_suffix(".gpr")

        if gpr_file.exists():
            logger.info("Opening existing project: %s", self.project_name)
            self._project = GhidraProject.openProject(
                str(self.project_dir), self.project_name
            )
        else:
            logger.info("Creating new project: %s", self.project_name)
            self._project = GhidraProject.createProject(
                str(self.project_dir), self.project_name, True
            )

        logger.info("Ghidra project ready: %s", self.project_name)

    def _ensure_started(self) -> None:
        if not self._started:
            self.start()
        if self._project is None:
            self._init_project()

    def import_binary(self, file_path: str, analyze: bool = True) -> dict[str, Any]:
        """Import a binary into the Ghidra project and optionally analyze it."""
        self._ensure_started()
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Binary not found: {file_path}")

        binary_name = path.name

        from java.io import File

        program = self._project.importProgram(File(str(path)))
        if program is None:
            raise RuntimeError(f"Failed to import binary: {file_path}")

        if analyze:
            from ghidra.program.util import GhidraProgramUtilities

            self._project.analyze(program)
            GhidraProgramUtilities.markProgramAnalyzed(program)

        self._programs[binary_name] = program
        try:
            self._init_decompiler(binary_name, program)
        except Exception:
            logger.warning("Decompiler init failed for '%s'; will retry on first decompile call", binary_name)

        return self.get_binary_info(binary_name)

    def _init_decompiler(self, binary_name: str, program: Any) -> None:
        """Initialize a cached decompiler for a program."""
        from ghidra.app.decompiler import DecompileOptions, DecompInterface

        decomp = DecompInterface()
        options = DecompileOptions()
        options.grabFromProgram(program)
        decomp.setOptions(options)
        result = decomp.openProgram(program)
        # JPype may return None for Java boolean on success; only explicit False is failure
        if result is not None and not bool(result):
            msg = decomp.getLastMessage() or "unknown reason"
            hint = ""
            if "Could not find decompiler executable" in msg:
                ghidra_dir = os.environ.get("GHIDRA_INSTALL_DIR", "<not set>")
                try:
                    from ghidra.util import Platform as GhidraPlatform
                    platform_dir = GhidraPlatform.CURRENT_PLATFORM.getDirectoryName()
                    decomp_bin = "decompile.exe" if platform_dir.startswith("win_") else "decompile"
                    expected = Path(ghidra_dir) / "Ghidra" / "Features" / "Decompiler" / "os" / platform_dir / decomp_bin
                    decomp_os_dir = Path(ghidra_dir) / "Ghidra" / "Features" / "Decompiler" / "os"
                    available = list(decomp_os_dir.iterdir()) if decomp_os_dir.is_dir() else []
                    hint = (
                        f"\n  GHIDRA_INSTALL_DIR={ghidra_dir}"
                        f"\n  JAVA_HOME={os.environ.get('JAVA_HOME', '<not set>')}"
                        f"\n  Platform: {platform_dir}"
                        f"\n  Expected: {expected} (exists={expected.exists()})"
                        f"\n  Available os/ dirs: {[d.name for d in available]}"
                    )
                except Exception:
                    hint = (
                        f"\n  GHIDRA_INSTALL_DIR={ghidra_dir}"
                        f"\n  JAVA_HOME={os.environ.get('JAVA_HOME', '<not set>')}"
                        f"\n  Verify the native decompiler binary exists at:"
                        f"\n    <GHIDRA_INSTALL_DIR>/Ghidra/Features/Decompiler/os/<platform>/decompile{'.exe' if sys.platform == 'win32' else ''}"
                    )
            raise RuntimeError(
                f"Decompiler failed to open program '{binary_name}': {msg}{hint}"
            )
        self._decompilers[binary_name] = decomp

    def get_program(self, binary_name: str) -> Any:
        """Get an open program by name, raising if not found."""
        program = self._programs.get(binary_name)
        if program is None:
            available = list(self._programs.keys())
            raise KeyError(
                f"Binary '{binary_name}' not found. "
                f"Available binaries: {available}. Use list_binaries to see all."
            )
        return program

    def get_decompiler(self, binary_name: str) -> Any:
        """Get the cached decompiler for a program."""
        decomp = self._decompilers.get(binary_name)
        if decomp is None:
            program = self.get_program(binary_name)
            self._init_decompiler(binary_name, program)
            decomp = self._decompilers[binary_name]
        return decomp

    def list_binaries(self) -> list[str]:
        """List all imported binary names."""
        self._ensure_started()
        return list(self._programs.keys())

    def delete_binary(self, binary_name: str) -> None:
        """Remove a binary from the project and close its handles."""
        program = self.get_program(binary_name)

        decomp = self._decompilers.pop(binary_name, None)
        if decomp is not None:
            decomp.dispose()

        keys_to_remove = [k for k in self._emulators if k.startswith(f"{binary_name}:")]
        for key in keys_to_remove:
            emu = self._emulators.pop(key)
            try:
                emu.dispose()
            except Exception:
                logger.warning("Failed to dispose emulator session %s", key)

        # Undo server checkout if this binary came from a server
        domain_file = self._server_files.pop(binary_name, None)
        if domain_file is not None:
            try:
                if domain_file.isCheckedOut():
                    from ghidra.util.task import ConsoleTaskMonitor
                    domain_file.undoCheckout(False, ConsoleTaskMonitor())
            except Exception:
                logger.warning("Failed to undo checkout for '%s'", binary_name)

        self._project.close(program)
        del self._programs[binary_name]

    def get_binary_info(self, binary_name: str) -> dict[str, Any]:
        """Get metadata about an imported binary."""
        program = self.get_program(binary_name)
        lang = program.getLanguage()
        memory = program.getMemory()

        file_path = None
        exe_path = program.getExecutablePath()
        if exe_path:
            file_path = exe_path

        md5 = program.getExecutableMD5()
        sha256 = program.getExecutableSHA256()

        return {
            "name": binary_name,
            "architecture": str(lang.getProcessor()),
            "address_size": lang.getLanguageDescription().getSize(),
            "endian": str(lang.getLanguageDescription().getEndian()),
            "format": str(program.getExecutableFormat()),
            "base_address": str(program.getImageBase()),
            "entry_points": [
                str(ep) for ep in program.getSymbolTable().getExternalEntryPointIterator()
            ],
            "md5": md5 if md5 else None,
            "sha256": sha256 if sha256 else None,
            "file_path": file_path,
            "num_functions": program.getFunctionManager().getFunctionCount(),
            "memory_size": memory.getSize(),
        }

    def list_functions(
        self,
        binary_name: str,
        offset: int = 0,
        limit: int = 100,
        filter_name: str | None = None,
    ) -> dict[str, Any]:
        """List functions in a binary with pagination and optional name filter."""
        program = self.get_program(binary_name)
        fm = program.getFunctionManager()

        functions: list[dict[str, Any]] = []
        total = 0
        idx = 0

        for func in fm.getFunctions(True):
            name = func.getName()
            if filter_name and filter_name.lower() not in name.lower():
                continue

            total += 1
            if idx < offset:
                idx += 1
                continue
            if len(functions) >= limit:
                idx += 1
                continue

            functions.append({
                "name": name,
                "address": str(func.getEntryPoint()),
                "size": func.getBody().getNumAddresses(),
                "is_thunk": func.isThunk(),
                "calling_convention": str(func.getCallingConventionName()),
                "parameter_count": func.getParameterCount(),
            })
            idx += 1

        return {"functions": functions, "total": total, "offset": offset, "limit": limit}

    def decompile_function(
        self, binary_name: str, name_or_addr: str
    ) -> dict[str, Any]:
        """Decompile a function by name or address."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(
                f"Function '{name_or_addr}' not found in '{binary_name}'. "
                f"Try using list_functions to find available functions."
            )

        decomp = self.get_decompiler(binary_name)
        from ghidra.util.task import ConsoleTaskMonitor

        result = decomp.decompileFunction(func, self._analysis_timeout, ConsoleTaskMonitor())

        if result is None or not result.decompileCompleted():
            error_msg = result.getErrorMessage() if result else "Unknown error"
            raise RuntimeError(
                f"Decompilation failed for '{name_or_addr}' in '{binary_name}': {error_msg}"
            )

        decomp_func = result.getDecompiledFunction()
        c_code = decomp_func.getC() if decomp_func else ""

        return {
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "decompiled_c": c_code,
            "signature": str(func.getSignature()),
        }

    def rename_function(
        self, binary_name: str, old_name: str, new_name: str
    ) -> dict[str, Any]:
        """Rename a function."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, old_name)
        if func is None:
            raise KeyError(f"Function '{old_name}' not found in '{binary_name}'.")

        from ghidra.program.model.symbol import SourceType

        tx_id = program.startTransaction("Rename function")
        try:
            func.setName(new_name, SourceType.USER_DEFINED)
            program.endTransaction(tx_id, True)
        except Exception:
            program.endTransaction(tx_id, False)
            raise

        return {
            "old_name": old_name,
            "new_name": new_name,
            "address": str(func.getEntryPoint()),
        }

    def rename_variable(
        self, binary_name: str, function_name: str, old_name: str, new_name: str
    ) -> dict[str, Any]:
        """Rename a variable (parameter or local) within a function."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, function_name)
        if func is None:
            raise KeyError(f"Function '{function_name}' not found in '{binary_name}'.")

        target_var = None
        for var in func.getAllVariables():
            if var.getName() == old_name:
                target_var = var
                break

        if target_var is None:
            raise KeyError(
                f"Variable '{old_name}' not found in function '{function_name}' of '{binary_name}'."
            )

        from ghidra.program.model.symbol import SourceType

        variable_type = "parameter" if target_var.isParameter() else "local"
        storage = str(target_var.getVariableStorage())

        tx_id = program.startTransaction("Rename variable")
        try:
            target_var.setName(new_name, SourceType.USER_DEFINED)
            program.endTransaction(tx_id, True)
        except Exception:
            program.endTransaction(tx_id, False)
            raise

        return {
            "function": func.getName(),
            "old_name": old_name,
            "new_name": new_name,
            "variable_type": variable_type,
            "storage": storage,
        }

    def rename_label(
        self, binary_name: str, old_name: str, new_name: str
    ) -> dict[str, Any]:
        """Rename a symbol/label in the program's symbol table."""
        program = self.get_program(binary_name)
        sym_table = program.getSymbolTable()

        symbol = None
        symbols = sym_table.getGlobalSymbols(old_name)
        if symbols and len(symbols) > 0:
            symbol = symbols[0]

        if symbol is None:
            try:
                addr_str = old_name.removeprefix("0x")
                addr_factory = program.getAddressFactory()
                addr = addr_factory.getDefaultAddressSpace().getAddress(int(addr_str, 16))
                symbol = sym_table.getPrimarySymbol(addr)
            except (ValueError, Exception):
                pass

        if symbol is None:
            raise KeyError(f"Symbol/label '{old_name}' not found in '{binary_name}'.")

        from ghidra.program.model.symbol import SourceType

        old_sym_name = symbol.getName()
        address = str(symbol.getAddress())
        symbol_type = str(symbol.getSymbolType())

        tx_id = program.startTransaction("Rename label")
        try:
            symbol.setName(new_name, SourceType.USER_DEFINED)
            program.endTransaction(tx_id, True)
        except Exception:
            program.endTransaction(tx_id, False)
            raise

        return {
            "old_name": old_sym_name,
            "new_name": new_name,
            "address": address,
            "symbol_type": symbol_type,
        }

    def _resolve_function(self, program: Any, name_or_addr: str) -> Any:
        """Resolve a function by name or hex address."""
        fm = program.getFunctionManager()

        # Try by name first
        for func in fm.getFunctions(True):
            if func.getName() == name_or_addr:
                return func

        # Try as hex address
        try:
            addr_str = name_or_addr.removeprefix("0x")
            addr_factory = program.getAddressFactory()
            addr = addr_factory.getDefaultAddressSpace().getAddress(int(addr_str, 16))
            func = fm.getFunctionAt(addr)
            if func is not None:
                return func
        except (ValueError, Exception):
            pass

        return None

    def list_strings(
        self,
        binary_name: str,
        min_length: int = 4,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """List defined strings in a binary."""
        program = self.get_program(binary_name)
        from ghidra.program.model.data import AbstractStringDataType

        listing = program.getListing()
        strings: list[dict[str, Any]] = []
        total = 0
        idx = 0

        for data in listing.getDefinedData(True):
            if not isinstance(data.getDataType(), AbstractStringDataType) and \
               "string" not in str(data.getDataType()).lower():
                continue

            value = data.getValue()
            if value is None:
                continue
            s = str(value)
            if len(s) < min_length:
                continue

            total += 1
            if idx < offset:
                idx += 1
                continue
            if len(strings) >= limit:
                idx += 1
                continue

            strings.append({
                "address": str(data.getAddress()),
                "value": s,
                "length": len(s),
            })
            idx += 1

        return {"strings": strings, "total": total, "offset": offset, "limit": limit}

    def search_strings(
        self, binary_name: str, pattern: str, regex: bool = False
    ) -> list[dict[str, Any]]:
        """Search strings matching a pattern (substring or regex).

        A regex pattern is checked before use and refused if it can backtrack
        catastrophically; see _compile_search_pattern. What survives that check can
        still be quadratic in one string's length, so the scan is additionally
        bounded per string and overall — see _MAX_SUBJECT_LENGTH.
        """
        all_strings = self.list_strings(binary_name, min_length=1, offset=0, limit=999999)
        results = []

        if regex:
            compiled = _compile_search_pattern(pattern, "pattern")
            scanned = 0
            shortened = 0
            deadline = time.monotonic() + _SCAN_DEADLINE_SECONDS
            for s in all_strings["strings"]:
                value = s["value"]
                if scanned + len(value) > _MAX_TOTAL_SCAN_BYTES:
                    logger.warning(
                        "search_strings stopped after %d characters (limit %d); "
                        "results for '%s' are incomplete",
                        scanned, _MAX_TOTAL_SCAN_BYTES, binary_name,
                    )
                    break
                # Checked between strings, not during a match: nothing can
                # interrupt `re` once it is running, which is why the per-string
                # cap below is what bounds a single match.
                if time.monotonic() > deadline:
                    logger.warning(
                        "search_strings for '%s' hit the %.0fs limit; results are "
                        "incomplete. Narrow the pattern to scan the rest.",
                        binary_name, _SCAN_DEADLINE_SECONDS,
                    )
                    break
                if len(value) > _MAX_SUBJECT_LENGTH:
                    value = value[:_MAX_SUBJECT_LENGTH]
                    shortened += 1
                scanned += len(value)
                if compiled.search(value):
                    results.append(s)
            if shortened:
                logger.warning(
                    "search_strings only examined the first %d characters of %d "
                    "string(s) in '%s'; a match past that point was not found",
                    _MAX_SUBJECT_LENGTH, shortened, binary_name,
                )
        else:
            pattern_lower = pattern.lower()
            for s in all_strings["strings"]:
                if pattern_lower in s["value"].lower():
                    results.append(s)

        return results

    def list_imports(
        self, binary_name: str, filter_name: str | None = None
    ) -> list[dict[str, Any]]:
        """List imported symbols."""
        program = self.get_program(binary_name)
        sym_table = program.getSymbolTable()
        imports = []
        for sym in sym_table.getExternalSymbols():
            name = sym.getName()
            if filter_name and filter_name.lower() not in name.lower():
                continue

            library = None
            parent_ns = sym.getParentNamespace()
            if parent_ns is not None:
                library = parent_ns.getName()

            imports.append({
                "name": name,
                "address": str(sym.getAddress()),
                "library": library,
                "type": str(sym.getSymbolType()),
            })

        return imports

    def list_exports(
        self, binary_name: str, filter_name: str | None = None
    ) -> list[dict[str, Any]]:
        """List exported symbols."""
        program = self.get_program(binary_name)
        sym_table = program.getSymbolTable()

        exports = []
        for addr in sym_table.getExternalEntryPointIterator():
            sym = sym_table.getPrimarySymbol(addr)
            if sym is None:
                continue
            name = sym.getName()
            if filter_name and filter_name.lower() not in name.lower():
                continue

            exports.append({
                "name": name,
                "address": str(addr),
                "type": str(sym.getSymbolType()),
            })

        return exports

    def get_xrefs(
        self, binary_name: str, address: str, direction: str = "both"
    ) -> dict[str, Any]:
        """Get cross-references to/from an address."""
        program = self.get_program(binary_name)
        ref_mgr = program.getReferenceManager()

        addr_str = address.removeprefix("0x")
        addr_factory = program.getAddressFactory()
        addr = addr_factory.getDefaultAddressSpace().getAddress(int(addr_str, 16))

        result: dict[str, Any] = {"address": address, "direction": direction}

        if direction in ("to", "both"):
            refs_to = []
            for ref in ref_mgr.getReferencesTo(addr):
                refs_to.append({
                    "from_address": str(ref.getFromAddress()),
                    "type": str(ref.getReferenceType()),
                    "is_call": ref.getReferenceType().isCall(),
                })
            result["references_to"] = refs_to

        if direction in ("from", "both"):
            refs_from = []
            for ref in ref_mgr.getReferencesFrom(addr):
                refs_from.append({
                    "to_address": str(ref.getToAddress()),
                    "type": str(ref.getReferenceType()),
                    "is_call": ref.getReferenceType().isCall(),
                })
            result["references_from"] = refs_from

        return result

    def search_bytes(
        self, binary_name: str, hex_pattern: str, max_results: int = 50
    ) -> list[dict[str, Any]]:
        """Search for a byte pattern (hex string, '??' for wildcards).

        At most _MAX_SEARCH_RESULTS matches are returned; a truncated search says
        so in the log rather than changing the response shape.
        """
        # Unlike search_instructions, this loop's continuation condition IS
        # max_results — findBytes runs once per match — so an unclamped value is
        # an unbounded loop holding the bridge lock.
        requested = max_results
        max_results = min(max_results, _MAX_SEARCH_RESULTS)
        program = self.get_program(binary_name)
        memory = program.getMemory()

        from ghidra.util.task import ConsoleTaskMonitor

        start_addr = memory.getMinAddress()
        results: list[dict[str, Any]] = []

        # Use simple iteration approach with findBytes
        addr = start_addr
        search_bytes_arr = []
        mask_arr = []

        # Parse hex pattern into bytes and mask
        clean = hex_pattern.replace(" ", "")
        i = 0
        while i < len(clean):
            pair = clean[i:i+2]
            if pair == "??" or pair == "..":
                search_bytes_arr.append(0)
                mask_arr.append(0)
            else:
                search_bytes_arr.append(int(pair, 16))
                mask_arr.append(0xFF)
            i += 2

        search_bytes_j = self._java_byte_array(
            [v - 256 if v > 127 else v for v in search_bytes_arr]
        )
        mask_bytes_j = self._java_byte_array(
            [v - 256 if v > 127 else v for v in mask_arr]
        )

        monitor = ConsoleTaskMonitor()
        addr = memory.findBytes(
            start_addr, search_bytes_j, mask_bytes_j, True, monitor
        )

        while addr is not None and len(results) < max_results:
            # Find which function contains this address
            func = program.getFunctionManager().getFunctionContaining(addr)
            results.append({
                "address": str(addr),
                "function": func.getName() if func else None,
            })
            # Search from next address
            next_addr = addr.add(1)
            addr = memory.findBytes(
                next_addr, search_bytes_j, mask_bytes_j, True, monitor
            )

        # `addr` still holds the next match when the loop stopped on the limit, so
        # this fires only when the ceiling actually cut real results short — not
        # when a caller's own smaller max_results did what it was asked to do.
        if addr is not None and len(results) >= max_results and requested > max_results:
            logger.warning(
                "search_bytes for pattern '%s' in '%s' stopped at the %d-match "
                "ceiling (%d requested) and more matches exist; narrow the pattern "
                "to see the rest",
                hex_pattern, binary_name, max_results, requested,
            )

        return results

    def get_entropy(self, binary_name: str) -> dict[str, Any]:
        """Calculate per-section Shannon entropy for packing detection."""
        program = self.get_program(binary_name)
        memory = program.getMemory()

        sections = []
        overall_bytes = bytearray()

        for block in memory.getBlocks():
            if not block.isInitialized():
                continue

            size = block.getSize()
            if size == 0:
                continue

            # Read block bytes — must use Java byte array for getBytes()
            data = self._java_byte_array(size)
            try:
                block.getBytes(block.getStart(), data)
            except Exception:  # noqa: S112 - see below
                # Deliberately silent and deliberately not logged: a block that
                # cannot be read contributes no bytes to the entropy, and
                # binaries can have many such blocks, so logging one line each
                # would bury the rest of the output. Same reasoning as the
                # project-wide S110 ignore in pyproject.toml.
                continue

            py_data = bytes(v & 0xFF for v in data)
            entropy = self._shannon_entropy(py_data)
            overall_bytes.extend(py_data)

            sections.append({
                "name": block.getName(),
                "address": str(block.getStart()),
                "size": size,
                "entropy": round(entropy, 4),
            })

        overall_entropy = self._shannon_entropy(overall_bytes) if overall_bytes else 0.0

        # Heuristic: overall entropy > 7.0 suggests packing
        packed_likely = overall_entropy > 7.0

        return {
            "binary_name": binary_name,
            "overall_entropy": round(overall_entropy, 4),
            "packed_likely": packed_likely,
            "sections": sections,
        }

    @staticmethod
    def _java_byte_array(size_or_values: int | list[int]) -> Any:
        """Create a Java byte[] via JPype. Pass int for zeros, list for values.

        Automatically converts unsigned bytes (0-255) to Java signed range (-128 to 127).
        """
        import jpype
        if not isinstance(size_or_values, (list, tuple)):
            size_or_values = int(size_or_values)
            return jpype.JArray(jpype.JByte)(size_or_values)
        signed = [(v - 256) if v > 127 else v for v in size_or_values]
        return jpype.JArray(jpype.JByte)(signed)

    @staticmethod
    def _read_register_int(emu: Any, reg: Any) -> int:
        """Read a register value as Python int. Handles Java BigInteger from JPype."""
        val = emu.readRegister(reg)
        return int(str(val))

    @staticmethod
    def _shannon_entropy(data: bytes | bytearray) -> float:
        """Calculate Shannon entropy of a byte sequence."""
        if not data:
            return 0.0

        freq = [0] * 256
        for b in data:
            freq[b] += 1

        length = len(data)
        entropy = 0.0
        for count in freq:
            if count == 0:
                continue
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    def detect_suspicious_apis(self, binary_name: str) -> dict[str, Any]:
        """Detect suspicious API imports categorized by behavior."""
        imports = self.list_imports(binary_name)
        import_names = {imp["name"] for imp in imports}

        findings: dict[str, list[dict[str, Any]]] = {}
        total_suspicious = 0

        for category, apis in SUSPICIOUS_API_CATEGORIES.items():
            matches = []
            for api in apis:
                if api in import_names:
                    # Find the import details
                    for imp in imports:
                        if imp["name"] == api:
                            matches.append(imp)
                            break
            if matches:
                findings[category] = matches
                total_suspicious += len(matches)

        return {
            "binary_name": binary_name,
            "total_suspicious": total_suspicious,
            "categories": findings,
        }

    def get_sections(self, binary_name: str) -> list[dict[str, Any]]:
        """Get sections with permissions, entropy, and anomaly flags."""
        program = self.get_program(binary_name)
        memory = program.getMemory()

        known_section_names = {
            ".text", ".data", ".bss", ".rdata", ".rodata", ".rsrc",
            ".reloc", ".idata", ".edata", ".tls", ".pdata", ".debug",
            ".got", ".plt", ".init", ".fini", ".ctors", ".dtors",
            ".dynamic", ".dynsym", ".dynstr", ".gnu.hash",
        }

        sections = []
        for block in memory.getBlocks():
            name = block.getName()
            size = block.getSize()

            # Calculate entropy for initialized blocks
            entropy = 0.0
            if block.isInitialized() and size > 0:
                data = self._java_byte_array(size)
                try:
                    block.getBytes(block.getStart(), data)
                    entropy = self._shannon_entropy(bytes(v & 0xFF for v in data))
                except Exception:
                    pass

            r = block.isRead()
            w = block.isWrite()
            x = block.isExecute()

            anomalies = []
            if w and x:
                anomalies.append("W+X (writable and executable)")
            if name not in known_section_names and not name.startswith("."):
                anomalies.append(f"unusual section name: {name}")
            if entropy > 7.0 and size > 512:
                anomalies.append("high entropy (possibly packed/encrypted)")
            if x and entropy < 1.0 and size > 512:
                anomalies.append("very low entropy for executable section")

            sections.append({
                "name": name,
                "address": str(block.getStart()),
                "size": size,
                "permissions": f"{'r' if r else '-'}{'w' if w else '-'}{'x' if x else '-'}",
                "entropy": round(entropy, 4),
                "initialized": block.isInitialized(),
                "anomalies": anomalies,
            })

        return sections

    # ── Advanced analysis methods ─────────────────────────────────

    def get_memory_bytes(
        self, binary_name: str, address: str, size: int = 256
    ) -> dict[str, Any]:
        """Read raw bytes from an address."""
        size = _clamped(size, _MAX_MEMORY_READ_BYTES, "size", "get_memory_bytes")
        program = self.get_program(binary_name)
        memory = program.getMemory()

        addr_str = address.removeprefix("0x")
        addr_factory = program.getAddressFactory()
        addr = addr_factory.getDefaultAddressSpace().getAddress(int(addr_str, 16))

        buf = self._java_byte_array(size)
        truncated = False
        try:
            memory.getBytes(addr, buf)
        except Exception:
            # Partial read — find how many bytes we can actually get
            truncated = True
            for i in range(size):
                try:
                    memory.getByte(addr.add(i))
                except Exception:
                    buf = self._java_byte_array(i)
                    if i > 0:
                        memory.getBytes(addr, buf)
                    size = i
                    break

        py_bytes = bytes(v & 0xFF for v in buf)
        hex_str = py_bytes.hex()
        ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in py_bytes)

        # Find containing section
        block = memory.getBlock(addr)
        containing_section = block.getName() if block else None

        result: dict[str, Any] = {
            "address": address,
            "size": size,
            "hex": hex_str,
            "ascii": ascii_str,
            "containing_section": containing_section,
        }
        if truncated:
            result["truncated"] = True
        return result

    def search_instructions(
        self,
        binary_name: str,
        mnemonic_pattern: str,
        operand_pattern: str | None = None,
        max_results: int = 100,
    ) -> dict[str, Any]:
        """Search instructions by mnemonic regex, optionally matching operands.

        Both patterns are checked before use and refused if they can backtrack
        catastrophically; see _compile_search_pattern. Mnemonics are short, but
        operand text carries symbol names, which the binary controls and which
        can be long enough for a hostile pattern to blow up on.
        """
        program = self.get_program(binary_name)
        listing = program.getListing()
        fm = program.getFunctionManager()

        mnemonic_re = _compile_search_pattern(mnemonic_pattern, "mnemonic_pattern")
        operand_re = (
            _compile_search_pattern(operand_pattern, "operand_pattern")
            if operand_pattern
            else None
        )

        matches: list[dict[str, Any]] = []
        total = 0

        for instr in listing.getInstructions(True):
            mnemonic = instr.getMnemonicString()
            if not mnemonic_re.search(mnemonic):
                continue

            if operand_re:
                full_text = str(instr)
                # Operand text is everything after the mnemonic
                operand_text = full_text[len(mnemonic):].strip()
                if not operand_re.search(operand_text):
                    continue

            total += 1
            if len(matches) < max_results:
                addr = instr.getAddress()
                func = fm.getFunctionContaining(addr)
                full_text = str(instr)
                operand_text = full_text[len(mnemonic):].strip()
                matches.append({
                    "address": str(addr),
                    "mnemonic": mnemonic,
                    "operands": operand_text,
                    "full_text": full_text,
                    "function": func.getName() if func else None,
                })

        return {
            "pattern": mnemonic_pattern,
            "operand_pattern": operand_pattern,
            "matches": matches,
            "total": total,
        }

    def get_function_summary(
        self, binary_name: str, name_or_addr: str
    ) -> dict[str, Any]:
        """Get rich function metadata without decompilation."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(
                f"Function '{name_or_addr}' not found in '{binary_name}'. "
                f"Try using list_functions to find available functions."
            )

        from ghidra.util.task import ConsoleTaskMonitor

        monitor = ConsoleTaskMonitor()

        # Basic metadata
        params = []
        for p in func.getParameters():
            params.append({
                "name": p.getName(),
                "type": str(p.getDataType()),
                "storage": str(p.getVariableStorage()),
            })

        # Callees and callers
        called = [
            {"name": f.getName(), "address": str(f.getEntryPoint())}
            for f in func.getCalledFunctions(monitor)
        ]
        callers = [
            {"name": f.getName(), "address": str(f.getEntryPoint())}
            for f in func.getCallingFunctions(monitor)
        ]

        # Referenced strings
        listing = program.getListing()
        ref_mgr = program.getReferenceManager()
        referenced_strings = []
        body = func.getBody()

        for addr_range in body:
            addr = addr_range.getMinAddress()
            while addr is not None and addr.compareTo(addr_range.getMaxAddress()) <= 0:
                for ref in ref_mgr.getReferencesFrom(addr):
                    to_addr = ref.getToAddress()
                    data = listing.getDefinedDataAt(to_addr)
                    if data is not None and "string" in str(data.getDataType()).lower():
                        val = data.getValue()
                        if val is not None:
                            referenced_strings.append({
                                "address": str(to_addr),
                                "value": str(val),
                            })
                addr = addr.next()

        # Instruction count and cyclomatic complexity
        instruction_count = 0
        conditional_branches = 0
        for instr in listing.getInstructions(body, True):
            instruction_count += 1
            if instr.getFlowType().isConditional():
                conditional_branches += 1
        cyclomatic_complexity = conditional_branches + 1

        return {
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "size": func.getBody().getNumAddresses(),
            "calling_convention": str(func.getCallingConventionName()),
            "signature": str(func.getSignature()),
            "parameters": params,
            "return_type": str(func.getReturnType()),
            "local_variable_count": len(func.getAllVariables()) - len(func.getParameters()),
            "stack_frame_size": func.getStackFrame().getFrameSize(),
            "is_thunk": func.isThunk(),
            "called_functions": called,
            "calling_functions": callers,
            "referenced_strings": referenced_strings,
            "instruction_count": instruction_count,
            "cyclomatic_complexity": cyclomatic_complexity,
        }

    def get_basic_blocks(
        self, binary_name: str, name_or_addr: str
    ) -> dict[str, Any]:
        """Get control-flow graph basic blocks for a function."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(
                f"Function '{name_or_addr}' not found in '{binary_name}'. "
                f"Try using list_functions to find available functions."
            )

        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import ConsoleTaskMonitor

        monitor = ConsoleTaskMonitor()
        block_model = BasicBlockModel(program)
        listing = program.getListing()
        func_body = func.getBody()

        blocks = []
        block_iter = block_model.getCodeBlocksContaining(func_body, monitor)

        while block_iter.hasNext():
            block = block_iter.next()
            start = block.getMinAddress()
            end = block.getMaxAddress()

            # Instructions (capped at 50)
            instructions: list[dict[str, Any]] = []
            for instr in listing.getInstructions(block, True):
                if len(instructions) >= 50:
                    break
                instructions.append({
                    "address": str(instr.getAddress()),
                    "text": str(instr),
                })

            # Successors
            successors = []
            dest_iter = block.getDestinations(monitor)
            while dest_iter.hasNext():
                dest = dest_iter.next()
                dest_addr = dest.getDestinationAddress()
                if func_body.contains(dest_addr):
                    successors.append(str(dest_addr))

            # Predecessors
            predecessors = []
            src_iter = block.getSources(monitor)
            while src_iter.hasNext():
                src = src_iter.next()
                src_addr = src.getSourceAddress()
                if func_body.contains(src_addr):
                    predecessors.append(str(src_addr))

            blocks.append({
                "start": str(start),
                "end": str(end),
                "size": block.getNumAddresses(),
                "instruction_count": len(instructions),
                "instructions": instructions,
                "successors": successors,
                "predecessors": predecessors,
            })

        return {
            "function": func.getName(),
            "address": str(func.getEntryPoint()),
            "total_blocks": len(blocks),
            "blocks": blocks,
        }

    def get_call_graph(
        self,
        binary_name: str,
        name_or_addr: str,
        depth: int = 2,
        direction: str = "callees",
    ) -> dict[str, Any]:
        """Get function call graph with BFS depth control."""
        depth = _clamped(depth, _MAX_CALL_GRAPH_DEPTH, "depth", "get_call_graph")
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(
                f"Function '{name_or_addr}' not found in '{binary_name}'. "
                f"Try using list_functions to find available functions."
            )

        from collections import deque

        from ghidra.util.task import ConsoleTaskMonitor

        monitor = ConsoleTaskMonitor()
        max_nodes = 500

        nodes: dict[str, int] = {}  # name -> depth
        edges: list[dict[str, str]] = []
        visited: set[str] = set()

        root_name = func.getName()
        root_addr = str(func.getEntryPoint())
        nodes[root_name] = 0
        visited.add(root_name)

        queue: deque[tuple[Any, int]] = deque([(func, 0)])

        while queue and len(nodes) < max_nodes:
            current_func, current_depth = queue.popleft()
            if current_depth >= depth:
                continue

            neighbors = []
            if direction in ("callees", "both"):
                for callee in current_func.getCalledFunctions(monitor):
                    neighbors.append((current_func.getName(), callee.getName(), callee))
            if direction in ("callers", "both"):
                for caller in current_func.getCallingFunctions(monitor):
                    neighbors.append((caller.getName(), current_func.getName(), caller))

            for from_name, to_name, neighbor_func in neighbors:
                edge = {"from": from_name, "to": to_name}
                if edge not in edges:
                    edges.append(edge)

                neighbor_name = neighbor_func.getName()
                if neighbor_name not in visited and len(nodes) < max_nodes:
                    visited.add(neighbor_name)
                    nodes[neighbor_name] = current_depth + 1
                    queue.append((neighbor_func, current_depth + 1))

        node_list: list[dict[str, Any]] = [
            {"name": name, "address": None, "depth": d}
            for name, d in nodes.items()
        ]
        # Fill in addresses from program
        for node in node_list:
            resolved = self._resolve_function(program, node["name"])
            if resolved:
                node["address"] = str(resolved.getEntryPoint())

        return {
            "root": root_name,
            "root_address": root_addr,
            "direction": direction,
            "depth": depth,
            "nodes": node_list,
            "edges": edges,
            "total_nodes": len(node_list),
            "total_edges": len(edges),
        }

    # ── Emulation ──────────────────────────────────────────────────

    def _get_or_create_emulator(
        self, binary_name: str, name_or_addr: str
    ) -> tuple[Any, Any, str]:
        """Get or create an EmulatorHelper for a function, returning (emu, func, session_key)."""
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(f"Function '{name_or_addr}' not found in '{binary_name}'.")

        session_key = f"{binary_name}:{func.getName()}"
        emu = self._emulators.get(session_key)
        if emu is None:
            from ghidra.app.emulator import EmulatorHelper

            emu = EmulatorHelper(program)
            self._emulators[session_key] = emu
        return emu, func, session_key

    def emulate_function(
        self,
        binary_name: str,
        name_or_addr: str,
        args: list[int] | None = None,
        max_steps: int = 10000,
    ) -> dict[str, Any]:
        """Emulate a function with optional integer arguments.

        Sets up the emulator using calling convention metadata, runs until
        the function returns (sentinel breakpoint) or max_steps is reached,
        then extracts the return value.
        """
        # Clamped like get_memory_bytes' size and get_call_graph's depth: the
        # step loop runs while holding the bridge lock, so an unclamped
        # max_steps lets one call stall every other request for as long as it
        # likes. The ceiling is far above any realistic emulation.
        max_steps = _clamped(
            max_steps, _MAX_EMULATION_STEPS, "max_steps", "emulate_function"
        )
        self._ensure_started()
        from ghidra.util.task import ConsoleTaskMonitor

        emu, func, session_key = self._get_or_create_emulator(binary_name, name_or_addr)
        monitor = ConsoleTaskMonitor()
        program = self.get_program(binary_name)
        entry = func.getEntryPoint()
        addr_factory = program.getAddressFactory()
        default_space = addr_factory.getDefaultAddressSpace()

        # Set up stack pointer
        sp_reg = program.getCompilerSpec().getStackPointer()
        stack_addr = 0x7FFF0000
        emu.writeRegister(sp_reg, stack_addr)

        # Place arguments using calling convention metadata.
        #
        # zip() stops at the shorter sequence, so a count mismatch silently drops
        # arguments (or leaves parameters holding whatever the emulator had). We
        # do NOT reject a mismatch: Ghidra's detected parameter count is often
        # wrong on stripped binaries, and refusing would block legitimate
        # emulation. Instead the result reports what was actually placed, so the
        # caller cannot mistake a partial setup for a faithful one.
        args_placed = 0
        arg_warning: str | None = None
        if args:
            params = func.getParameters()
            if len(args) != len(params):
                arg_warning = (
                    f"{len(args)} argument(s) supplied but Ghidra detected {len(params)} "
                    f"parameter(s) for {func.getName()}; only {min(len(args), len(params))} "
                    "placed. Any unplaced parameter keeps whatever value the emulator "
                    "already had, so treat the result with suspicion."
                )
                logger.warning("emulate_function: %s", arg_warning)
            # strict=False is the default; stated explicitly because the
            # truncation above is intended and reported, not an oversight.
            for param, val in zip(params, args, strict=False):
                storage = param.getVariableStorage()
                if storage.isRegisterStorage():
                    emu.writeRegister(storage.getRegister(), val)
                    args_placed += 1
                elif storage.isStackStorage():
                    offset = storage.getStackOffset()
                    addr = default_space.getAddress(stack_addr + offset)
                    data = val.to_bytes(8, byteorder="little", signed=(val < 0))
                    emu.writeMemory(addr, self._java_byte_array(list(data)))
                    args_placed += 1

        # Set sentinel return address and breakpoint
        sentinel = 0xDEADBEEF
        sentinel_addr = default_space.getAddress(sentinel)
        emu.setBreakpoint(sentinel_addr)

        # Architecture-specific return address setup
        processor = program.getLanguage().getProcessor().toString().lower()
        if "arm" in processor or "aarch" in processor:
            # ARM: set link register
            emu.writeRegister("lr", sentinel)
        else:
            # x86/default: push sentinel onto stack
            stack_addr -= 8
            emu.writeRegister(sp_reg, stack_addr)
            ret_addr = default_space.getAddress(stack_addr)
            data = sentinel.to_bytes(8, byteorder="little")
            emu.writeMemory(ret_addr, self._java_byte_array(list(data)))

        # Set PC to function entry and execute
        emu.writeRegister(emu.getPCRegister(), entry.getOffset())
        steps = 0
        hit_breakpoint = False
        while steps < max_steps:
            state = emu.getEmulateExecutionState()
            if state is not None and state.toString() == "BREAKPOINT":
                hit_breakpoint = True
                break
            emu.step(monitor)
            steps += 1

        # Extract return value
        return_value = None
        try:
            ret_storage = func.getReturn().getVariableStorage()
            if ret_storage.isRegisterStorage():
                return_value = self._read_register_int(emu, ret_storage.getRegister())
        except Exception:
            logger.debug("Could not extract return value for %s", func.getName())

        pc_val = self._read_register_int(emu, emu.getPCRegister())
        sp_val = self._read_register_int(emu, sp_reg)

        return {
            "session_key": session_key,
            "function": func.getName(),
            "entry_address": str(entry),
            "args_provided": args or [],
            # What the caller sent vs what reached the emulator; see above.
            "args_placed": args_placed,
            "arg_warning": arg_warning,
            "return_value": return_value,
            "steps_executed": steps,
            "max_steps": max_steps,
            "hit_breakpoint": hit_breakpoint,
            "timed_out": steps >= max_steps,
            "final_pc": hex(pc_val),
            "final_sp": hex(sp_val),
        }

    def emulate_step(
        self,
        binary_name: str,
        name_or_addr: str,
        count: int = 1,
        read_registers: list[str] | None = None,
        read_memory: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Single-step an existing emulator session, reading registers and memory."""
        # Same ceiling as emulate_function, and for the same reason: this is the
        # other client-supplied bound on a loop that calls into the JVM while
        # holding the bridge lock, so an unclamped count stalls every other tool
        # call for its duration. One constant rather than two — both loops step
        # the same emulator, so a separate limit for single-stepping would be a
        # knob with no distinct meaning.
        count = _clamped(count, _MAX_EMULATION_STEPS, "count", "emulate_step")
        # The per-item costs are bounded (a register read is trivial, a region read
        # is capped at _MAX_MEMORY_READ_BYTES) but the list lengths multiply them,
        # so a small request could otherwise ask for ~100k regions of 4 KB each.
        # Both ceilings are far above any real architecture or inspection.
        if read_registers and len(read_registers) > _MAX_EMULATE_STEP_READS:
            logger.warning(
                "emulate_step read only the first %d of %d requested registers",
                _MAX_EMULATE_STEP_READS, len(read_registers),
            )
            read_registers = read_registers[:_MAX_EMULATE_STEP_READS]
        if read_memory and len(read_memory) > _MAX_EMULATE_STEP_READS:
            logger.warning(
                "emulate_step read only the first %d of %d requested memory regions",
                _MAX_EMULATE_STEP_READS, len(read_memory),
            )
            read_memory = read_memory[:_MAX_EMULATE_STEP_READS]
        self._ensure_started()
        from ghidra.util.task import ConsoleTaskMonitor

        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(f"Function '{name_or_addr}' not found in '{binary_name}'.")
        session_key = f"{binary_name}:{func.getName()}"
        emu = self._emulators.get(session_key)
        if emu is None:
            raise KeyError(f"No emulator session for '{session_key}'. Call emulate_function first.")
        monitor = ConsoleTaskMonitor()

        steps_done = 0
        hit_breakpoint = False
        for _ in range(count):
            state = emu.getEmulateExecutionState()
            if state is not None and state.toString() == "BREAKPOINT":
                hit_breakpoint = True
                break
            emu.step(monitor)
            steps_done += 1

        pc_val = self._read_register_int(emu, emu.getPCRegister())

        # Read requested registers
        registers = {}
        if read_registers:
            for reg_name in read_registers:
                registers[reg_name] = hex(self._read_register_int(emu, reg_name))

        # Read requested memory regions
        memory_reads = []
        if read_memory:
            program = self.get_program(binary_name)
            default_space = program.getAddressFactory().getDefaultAddressSpace()
            oversized = 0
            for req in read_memory:
                addr = default_space.getAddress(int(req["address"].removeprefix("0x"), 16))
                # Clamped to the same ceiling get_memory_bytes uses: this size is
                # client-supplied too, and it sizes a JVM read plus a Python
                # bytes() over every element returned. Counted and reported once
                # after the loop rather than per region, which would spam the log
                # for a request that oversized many of them.
                size = req.get("size", 16)
                if size > _MAX_MEMORY_READ_BYTES:
                    oversized += 1
                    size = _MAX_MEMORY_READ_BYTES
                data = emu.readMemory(addr, size)
                memory_reads.append({
                    "address": req["address"],
                    "hex": bytes(v & 0xFF for v in data).hex(),
                })
            if oversized:
                logger.warning(
                    "emulate_step clamped the read size of %d region(s) to its %d "
                    "ceiling", oversized, _MAX_MEMORY_READ_BYTES,
                )

        return {
            "session_key": session_key,
            "steps_executed": steps_done,
            "hit_breakpoint": hit_breakpoint,
            "current_pc": hex(pc_val),
            "registers": registers,
            "memory": memory_reads,
        }

    def destroy_emulator_session(self, binary_name: str, name_or_addr: str) -> None:
        """Destroy an emulator session and free its resources."""
        self._ensure_started()
        program = self.get_program(binary_name)
        func = self._resolve_function(program, name_or_addr)
        if func is None:
            raise KeyError(f"Function '{name_or_addr}' not found in '{binary_name}'.")
        session_key = f"{binary_name}:{func.getName()}"
        emu = self._emulators.pop(session_key, None)
        if emu is not None:
            emu.dispose()

    # ── Script mode (API introspection + code execution) ────────

    def search_api(self, query: str, package: str | None = None) -> list[dict[str, Any]]:
        """Search Ghidra Java API classes and methods by keyword."""
        self._ensure_started()
        from ghidra_mcp.api_registry import search_api as _search_api
        return _search_api(query, package=package)

    def get_class_info(self, class_name: str) -> dict[str, Any]:
        """Get detailed reflection info for a Ghidra Java class."""
        self._ensure_started()
        from ghidra_mcp.api_registry import get_class_info as _get_class_info
        return _get_class_info(class_name)

    def execute_script(self, code: str, binary_name: str | None = None) -> Any:
        """Execute a Python code snippet with Ghidra API access."""
        self._ensure_started()
        import textwrap
        import traceback

        context: dict[str, Any] = {"bridge": self}

        if binary_name:
            program = self.get_program(binary_name)
            context["program"] = program
            context["currentProgram"] = program

        from ghidra.util.task import ConsoleTaskMonitor
        context["monitor"] = ConsoleTaskMonitor()

        wrapped = "def __script__():\n" + textwrap.indent(code, "    ") + "\n__result__ = __script__()"

        try:
            exec(wrapped, context)  # noqa: S102
        except Exception:
            return {"error": traceback.format_exc()}

        return _serialize_result(context.get("__result__"))

    # ── Server connectivity ─────────────────────────────────────

    def _ensure_server_connected(self) -> None:
        if self._server is None:
            raise RuntimeError(
                "Not connected to a Ghidra server. Use connect_server first."
            )

    def _get_or_open_repo(self, repository_name: str) -> Any:
        if repository_name in self._server_repos:
            return self._server_repos[repository_name]
        repo = self._server.getRepository(repository_name)
        repo.connect()
        self._server_repos[repository_name] = repo
        return repo

    def connect_server(
        self, host: str, port: int = 13100, username: str = "ghidra", password: str | None = None
    ) -> dict[str, Any]:
        """Connect to a Ghidra server."""
        self._ensure_started()

        # Disconnect existing connection if any
        if self._server is not None:
            try:
                self.disconnect_server()
            except Exception:
                logger.warning("Failed to disconnect existing server connection")

        from ghidra.framework.client import ClientUtil

        if password is not None:
            from ghidra.framework.client import PasswordClientAuthenticator
            auth = PasswordClientAuthenticator(username, password)
            ClientUtil.setClientAuthenticator(auth)
        else:
            from ghidra.framework.client import HeadlessClientAuthenticator
            HeadlessClientAuthenticator.installHeadlessClientAuthenticator(
                username, None, False
            )

        server = ClientUtil.getRepositoryServer(host, port)
        connected = server.connect()
        if not connected:
            error = server.getLastConnectError()
            raise ConnectionError(
                f"Failed to connect to Ghidra server at {host}:{port}: {error or 'unknown error'}"
            )

        self._server = server
        self._server_host = host
        self._server_port = port

        repo_names = list(server.getRepositoryNames())

        return {
            "status": "connected",
            "host": host,
            "port": port,
            "username": username,
            "repositories": repo_names,
        }

    def disconnect_server(self) -> dict[str, Any]:
        """Disconnect from the Ghidra server and release all server-opened programs."""
        self._ensure_server_connected()

        host = self._server_host
        port = self._server_port

        # Release checked-out files and remove server programs
        for name in list(self._server_files.keys()):
            domain_file = self._server_files[name]
            try:
                if domain_file.isCheckedOut():
                    from ghidra.util.task import ConsoleTaskMonitor
                    domain_file.undoCheckout(False, ConsoleTaskMonitor())
            except Exception:
                logger.warning("Failed to undo checkout for '%s' during disconnect", name)

            # Clean up decompiler and emulators for this binary
            decomp = self._decompilers.pop(name, None)
            if decomp is not None:
                try:
                    decomp.dispose()
                except Exception:
                    pass
            keys_to_remove = [k for k in self._emulators if k.startswith(f"{name}:")]
            for key in keys_to_remove:
                emu = self._emulators.pop(key)
                try:
                    emu.dispose()
                except Exception:
                    pass
            self._programs.pop(name, None)

        self._server_files.clear()
        self._server_repos.clear()

        if self._server_project is not None:
            try:
                self._server_project.close()
            except Exception:
                logger.warning("Failed to close server project")
            self._server_project = None

        self._server.disconnect()
        self._server = None
        self._server_host = None
        self._server_port = None

        return {"status": "disconnected", "host": host, "port": port}

    def list_repositories(self) -> list[dict[str, Any]]:
        """List available repositories on the connected Ghidra server."""
        self._ensure_server_connected()
        repo_names = list(self._server.getRepositoryNames())
        return [{"name": name} for name in repo_names]

    def list_server_files(
        self, repository_name: str, folder_path: str = "/"
    ) -> dict[str, Any]:
        """List files and subfolders in a Ghidra server repository."""
        self._ensure_server_connected()

        try:
            repo = self._get_or_open_repo(repository_name)
        except Exception:
            raise KeyError(f"Repository '{repository_name}' not found or access denied.")

        subfolders = list(repo.getSubfolderList(folder_path))
        items = list(repo.getItemList(folder_path))
        files = []
        for item in items:
            files.append({
                "name": item.getName(),
                "path": f"{folder_path.rstrip('/')}/{item.getName()}",
                "content_type": str(item.getContentType()),
                "version": item.getVersion(),
            })

        return {
            "repository": repository_name,
            "folder": folder_path,
            "subfolders": subfolders,
            "files": files,
        }

    def open_from_server(
        self, repository_name: str, file_path: str, checkout: bool = True
    ) -> dict[str, Any]:
        """Open a program from the Ghidra server for analysis."""
        self._ensure_started()
        self._ensure_server_connected()

        from ghidra.util.task import ConsoleTaskMonitor
        monitor = ConsoleTaskMonitor()

        # Create/open a shared local project linked to this repo
        if self._server_project is None:
            from ghidra.framework.model import ProjectLocator
            from ghidra.framework.project import DefaultProjectManager

            cache_dir = self.project_dir / "_server_cache"
            cache_dir.mkdir(parents=True, exist_ok=True)

            locator = ProjectLocator(str(cache_dir), f"server_{repository_name}")
            pm = DefaultProjectManager.getInstance()
            repo = self._get_or_open_repo(repository_name)
            self._server_project = pm.createProject(locator, repo, False)

        project_data = self._server_project.getProjectData()
        domain_file = project_data.getFile(file_path)
        if domain_file is None:
            raise KeyError(
                f"File '{file_path}' not found in repository '{repository_name}'."
            )

        binary_name = domain_file.getName()

        # Check for name collision with local binaries
        if binary_name in self._programs and binary_name not in self._server_files:
            raise ValueError(
                f"A locally imported binary named '{binary_name}' already exists. "
                f"Delete it first before opening from server."
            )

        checked_out = False
        if checkout:
            if not domain_file.isCheckedOut():
                domain_file.checkout(True, monitor)
            checked_out = domain_file.isCheckedOut()

        # Open the program
        if checked_out:
            program = domain_file.getDomainObject(self, True, False, monitor)
        else:
            program = domain_file.getReadOnlyDomainObject(self, -1, False, monitor)

        self._programs[binary_name] = program
        self._server_files[binary_name] = domain_file

        # Initialize decompiler
        try:
            self._init_decompiler(binary_name, program)
        except Exception:
            logger.warning("Decompiler init failed for server file '%s'", binary_name)

        info = self.get_binary_info(binary_name)
        return {
            "source": "server",
            "repository": repository_name,
            "path": file_path,
            "checked_out": checked_out,
            **info,
        }

    def checkin_file(
        self, binary_name: str, comment: str = "Changes from MCP analysis"
    ) -> dict[str, Any]:
        """Check in changes to a server-opened program."""
        self._ensure_server_connected()

        domain_file = self._server_files.get(binary_name)
        if domain_file is None:
            raise KeyError(
                f"Binary '{binary_name}' was not opened from server. "
                f"Use open_from_server first."
            )

        if not domain_file.isCheckedOut():
            raise RuntimeError(
                f"Binary '{binary_name}' is not checked out. "
                f"Open it with checkout=True to enable checkin."
            )

        from ghidra.util.task import ConsoleTaskMonitor
        monitor = ConsoleTaskMonitor()

        # Save current program state
        program = self._programs.get(binary_name)
        if program is not None:
            program.save(comment, monitor)

        # Check in to server
        domain_file.checkin(None, comment, False, monitor)

        return {
            "status": "checked_in",
            "binary_name": binary_name,
            "comment": comment,
        }

    def close(self) -> None:
        """Close all programs, decompilers, emulators, server connection, and the project."""
        for name, decomp in self._decompilers.items():
            try:
                decomp.dispose()
            except Exception:
                logger.warning("Failed to dispose decompiler for %s", name)

        self._decompilers.clear()

        for key, emu in self._emulators.items():
            try:
                emu.dispose()
            except Exception:
                logger.warning("Failed to dispose emulator session %s", key)

        self._emulators.clear()

        # Disconnect server if connected
        if self._server is not None:
            try:
                self.disconnect_server()
            except Exception:
                logger.warning("Failed to disconnect from server during close")

        if self._project is not None:
            try:
                self._project.close()
            except Exception:
                logger.warning("Failed to close project")

        self._programs.clear()
        self._project = None
