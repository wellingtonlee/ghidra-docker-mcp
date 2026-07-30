"""Tests that GhidraBridge serializes concurrent access with a re-entrant lock.

The MCP SDK runs synchronous tool handlers on worker threads, so two tool calls
can enter the bridge at the same time. These tests drive a real GhidraBridge
instance (built without starting the JVM, the pattern from test_validation.py)
from several threads at once.
"""

from __future__ import annotations

import inspect
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ghidra_mcp.ghidra_bridge import GhidraBridge

# Every threaded test joins with this timeout so a lost lock or a
# non-re-entrant lock fails fast instead of hanging CI.
JOIN_TIMEOUT = 10.0


def _make_bridge() -> GhidraBridge:
    """Build a real GhidraBridge without starting the JVM.

    Deliberately uses the REAL constructor rather than `object.__new__` plus
    hand-set attributes, so `_lock` is the production lock object. An earlier
    version of this helper created its own `threading.RLock()`, which made 18 of
    the 19 tests in this file blind to the lock *type*: switching production to a
    plain `threading.Lock` left them all green, even though re-entrancy is the
    whole reason the bridge does not self-deadlock. Only
    `test_init_creates_a_reentrant_lock` caught it.

    `__init__` touches no filesystem and starts no JVM — the project directory is
    only resolved, and creation happens lazily in `_init_project`.
    """
    bridge = GhidraBridge(str(Path("/tmp/ghidra_mcp_test_project")), "test")
    # Fake only the JVM-dependent state; everything else stays as __init__ built it.
    bridge._project = MagicMock()
    bridge._started = True
    return bridge


def _mock_program() -> MagicMock:
    """A MagicMock Program with the iterables that bridge methods walk."""
    program = MagicMock()
    program.getFunctionManager.return_value.getFunctions.return_value = []
    program.getFunctionManager.return_value.getFunctionCount.return_value = 0
    program.getSymbolTable.return_value.getExternalEntryPointIterator.return_value = []
    return program


def _run_threads(count: int, target) -> list[BaseException]:
    """Run target() in `count` threads, join them, return raised exceptions."""
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def runner() -> None:
        try:
            target()
        except BaseException as exc:  # noqa: BLE001 - reported, not swallowed
            with errors_lock:
                errors.append(exc)

    threads = [threading.Thread(target=runner) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_TIMEOUT)
    alive = [t for t in threads if t.is_alive()]
    assert not alive, f"{len(alive)} thread(s) still running after {JOIN_TIMEOUT}s (deadlock?)"
    return errors


class _NullLock:
    """A lock that does not lock — used to prove the race tests aren't vacuous."""

    def __enter__(self) -> _NullLock:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class _OverlapProbe:
    """Records the maximum number of threads inside the bridge at one time."""

    def __init__(self, delay: float = 0.01) -> None:
        self._lock = threading.Lock()
        self._delay = delay
        self.active = 0
        self.max_active = 0

    def hook(self, return_value: object = None):
        """Build a side_effect that counts overlap and then returns a value."""

        def _hook(*_args: object, **_kwargs: object) -> object:
            with self._lock:
                self.active += 1
                self.max_active = max(self.max_active, self.active)
            time.sleep(self._delay)
            with self._lock:
                self.active -= 1
            return return_value

        return _hook


class TestLockWiring:
    """The lock exists, is re-entrant, and covers every public method."""

    def test_init_creates_a_reentrant_lock(self, tmp_path: Path) -> None:
        bridge = GhidraBridge(str(tmp_path), "wiring")
        # RLock is required: public methods call other public methods.
        assert bridge._lock.acquire(blocking=False)
        assert bridge._lock.acquire(blocking=False), "lock is not re-entrant"
        bridge._lock.release()
        bridge._lock.release()

    def test_every_public_method_is_guarded_except_the_documented_exemption(self) -> None:
        unguarded = {
            name
            for name, attr in vars(GhidraBridge).items()
            if not name.startswith("_")
            and inspect.isfunction(attr)
            and not hasattr(attr, "__wrapped__")
        }
        # Asserted as an exact set, not a subset: an accidentally unwrapped
        # method must still fail here, and so must silently exempting another one.
        assert unguarded == {"execute_script"}, (
            f"unexpected unguarded public bridge methods: {unguarded ^ {'execute_script'}}"
        )

    def test_close_holds_the_lock_while_tearing_down(self) -> None:
        """close() must hold the lock for the whole teardown.

        It disposes the decompilers and emulators that other calls are actively
        using, so a concurrent call landing mid-teardown would touch freed Ghidra
        objects. `close()` hanging was also one symptom of the execute_script
        deadlock, which is why this is asserted on `close` specifically.

        The previous assertion here was `hasattr(GhidraBridge.close,
        "__wrapped__")`. That only proved *something* had wrapped it with
        functools.wraps: wrapping close in a non-locking `@functools.wraps`
        decorator left it green, so it never tested the lock at all.
        """
        bridge = _make_bridge()
        held: list[bool] = []

        def spy() -> None:
            # A different thread must not be able to take the lock right now.
            acquired = bridge._lock.acquire(blocking=False)
            if acquired:
                bridge._lock.release()
            held.append(not acquired)

        # close() calls dispose() on every cached decompiler — hook that to probe
        # the lock from another thread from inside the call.
        decompiler = MagicMock()
        decompiler.dispose.side_effect = lambda: _run_threads(1, spy)
        bridge._decompilers["a.exe"] = decompiler

        # Via _run_threads so JOIN_TIMEOUT applies rather than hanging the suite.
        assert _run_threads(1, bridge.close) == []
        assert decompiler.dispose.called, "close() did not reach the decompiler probe"
        assert held == [True], "close() ran without holding the lock"

    def test_wrapping_preserves_names_and_signatures(self) -> None:
        assert GhidraBridge.list_functions.__name__ == "list_functions"
        assert GhidraBridge.list_functions.__doc__ is not None
        params = inspect.signature(GhidraBridge.list_functions).parameters
        assert list(params) == ["self", "binary_name", "offset", "limit", "filter_name"]

    def test_public_call_actually_holds_the_lock(self) -> None:
        bridge = _make_bridge()
        held: list[bool] = []

        def spy() -> None:
            # Another thread must not be able to take the lock right now.
            acquired = bridge._lock.acquire(blocking=False)
            if acquired:
                bridge._lock.release()
            held.append(not acquired)

        def probe() -> None:
            spy_thread = threading.Thread(target=spy)
            spy_thread.start()
            spy_thread.join(JOIN_TIMEOUT)

        bridge._ensure_started = probe
        # Via _run_threads so JOIN_TIMEOUT applies: called on the main thread, a
        # non-reentrant lock would hang the suite instead of failing it.
        assert _run_threads(1, bridge.list_binaries) == []
        assert held == [True], "list_binaries ran without holding the lock"


class TestReentrancy:
    """Public methods that call other public methods must not self-deadlock."""

    def test_public_method_calling_public_method(self) -> None:
        bridge = _make_bridge()
        bridge._programs["a.exe"] = _mock_program()

        # delete_binary -> get_program, both guarded: a plain Lock would hang here.
        errors = _run_threads(1, lambda: bridge.delete_binary("a.exe"))
        assert errors == []
        assert bridge._programs == {}

    def test_nested_public_calls_from_many_threads(self) -> None:
        bridge = _make_bridge()
        program = _mock_program()
        bridge._programs["a.exe"] = program

        # get_binary_info -> get_program, called concurrently.
        errors = _run_threads(6, lambda: bridge.get_binary_info("a.exe"))
        assert errors == []

    def test_manual_reacquire_inside_a_guarded_call(self) -> None:
        bridge = _make_bridge()
        depth: list[int] = []

        def reenter() -> None:
            with bridge._lock:
                with bridge._lock:
                    depth.append(2)

        bridge._ensure_started = reenter
        # Via _run_threads so JOIN_TIMEOUT applies; see above.
        assert _run_threads(1, bridge.list_binaries) == []
        assert depth == [2]


class TestSerialization:
    """Concurrent calls run one at a time and cannot corrupt shared state."""

    def test_calls_do_not_overlap(self) -> None:
        bridge = _make_bridge()
        probe = _OverlapProbe()
        program = _mock_program()
        program.getLanguage.side_effect = probe.hook(MagicMock())
        program.getFunctionManager.side_effect = probe.hook(
            program.getFunctionManager.return_value
        )
        bridge._programs["a.exe"] = program

        def mixed_calls() -> None:
            bridge.get_binary_info("a.exe")
            bridge.list_functions("a.exe")

        errors = _run_threads(6, mixed_calls)
        assert errors == []
        assert probe.max_active == 1, (
            f"up to {probe.max_active} threads were inside the bridge at once"
        )

    def test_check_then_act_runs_once(self) -> None:
        """get_decompiler reads a cache, then populates it — a classic race."""
        bridge = _make_bridge()
        bridge._programs["a.exe"] = _mock_program()
        inits: list[str] = []

        def slow_init(binary_name: str, program: object) -> None:
            inits.append(binary_name)
            time.sleep(0.05)
            bridge._decompilers[binary_name] = MagicMock()

        bridge._init_decompiler = slow_init

        errors = _run_threads(8, lambda: bridge.get_decompiler("a.exe"))
        assert errors == []
        assert inits == ["a.exe"], f"decompiler initialized {len(inits)} times"
        assert len(bridge._decompilers) == 1

    def test_lazy_start_happens_once(self) -> None:
        bridge = _make_bridge()
        bridge._started = False
        bridge._project = None
        starts: list[int] = []

        def slow_start() -> None:
            starts.append(1)
            time.sleep(0.05)
            bridge._started = True
            bridge._project = MagicMock()

        bridge.start = slow_start  # instance attribute; _ensure_started calls self.start

        errors = _run_threads(8, bridge.list_binaries)
        assert errors == []
        assert len(starts) == 1, f"JVM/project start ran {len(starts)} times"

    def test_concurrent_mutation_keeps_state_consistent(self) -> None:
        bridge = _make_bridge()
        names = [f"bin{i}" for i in range(12)]
        for name in names:
            bridge._programs[name] = _mock_program()
            bridge._decompilers[name] = MagicMock()
            bridge._emulators[f"{name}:main"] = MagicMock()

        pending = list(names)
        pending_lock = threading.Lock()

        def delete_next() -> None:
            while True:
                with pending_lock:
                    if not pending:
                        return
                    name = pending.pop()
                bridge.delete_binary(name)

        errors = _run_threads(4, delete_next)
        assert errors == []
        assert bridge._programs == {}
        assert bridge._decompilers == {}
        assert bridge._emulators == {}
        assert bridge._project.close.call_count == len(names)


class TestExecuteScriptDoesNotDeadlock:
    """Regression: holding the lock across exec() of user code wedged the server.

    A script that calls a bridge method from a thread and joins it used to
    deadlock permanently — the child blocked on a lock its parent held, the
    parent blocked on the join, and nothing on that path has a timeout. It also
    hung `close()`, so shutdown required SIGKILL.
    """

    @staticmethod
    def _bridge_with_jvm_stub() -> GhidraBridge:
        import types

        # execute_script imports ConsoleTaskMonitor from the JVM; stub just that.
        task = types.ModuleType("ghidra.util.task")
        task.ConsoleTaskMonitor = MagicMock
        util = types.ModuleType("ghidra.util")
        util.task = task
        ghidra = types.ModuleType("ghidra")
        ghidra.util = util
        sys.modules.setdefault("ghidra", ghidra)
        sys.modules.setdefault("ghidra.util", util)
        sys.modules.setdefault("ghidra.util.task", task)
        return _make_bridge()

    _THREADED_SCRIPT = """
import concurrent.futures
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    futures = [ex.submit(bridge.list_binaries) for _ in range(4)]
    return [f.result() for f in futures]
"""

    def test_execute_script_is_not_lock_wrapped(self) -> None:
        assert not hasattr(GhidraBridge.execute_script, "__wrapped__")

    def test_script_calling_bridge_from_threads_completes(self) -> None:
        bridge = self._bridge_with_jvm_stub()
        result: list[object] = []
        errors = _run_threads(
            1, lambda: result.append(bridge.execute_script(self._THREADED_SCRIPT))
        )
        assert errors == []
        # _run_threads already fails on a hung thread; assert real work happened.
        assert result and not (isinstance(result[0], dict) and "error" in result[0]), result[0]

    def test_bridge_stays_usable_during_a_threaded_script(self) -> None:
        """The whole point: other tool calls must not be wedged."""
        bridge = self._bridge_with_jvm_stub()
        script = threading.Thread(
            target=lambda: bridge.execute_script(self._THREADED_SCRIPT), daemon=True
        )
        script.start()
        script.join(JOIN_TIMEOUT)
        assert not script.is_alive(), "execute_script deadlocked"
        acquired = bridge._lock.acquire(timeout=JOIN_TIMEOUT)
        assert acquired, "bridge lock still held after the script finished"
        bridge._lock.release()

    def test_shutdown_completes_after_a_threaded_script(self) -> None:
        bridge = self._bridge_with_jvm_stub()
        bridge.execute_script(self._THREADED_SCRIPT)
        closer = threading.Thread(target=bridge.close, daemon=True)
        closer.start()
        closer.join(JOIN_TIMEOUT)
        assert not closer.is_alive(), "bridge.close() hung; shutdown would need SIGKILL"

    def test_bridge_calls_inside_a_script_are_still_individually_guarded(self) -> None:
        """Exempting execute_script must not unguard the calls it makes."""
        bridge = self._bridge_with_jvm_stub()
        probe = _OverlapProbe()
        program = _mock_program()
        program.getLanguage.side_effect = probe.hook(MagicMock())
        bridge._programs["a.exe"] = program
        script = """
import concurrent.futures
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
    futures = [ex.submit(bridge.get_binary_info, "a.exe") for _ in range(6)]
    return [f.result() for f in futures]
"""
        errors = _run_threads(1, lambda: bridge.execute_script(script))
        assert errors == []
        assert probe.max_active == 1, (
            f"{probe.max_active} threads were inside the bridge at once"
        )


class TestRaceIsReal:
    """Guards against the serialization tests passing for the wrong reason."""

    def test_check_then_act_races_without_a_lock(self) -> None:
        bridge = _make_bridge()
        bridge._lock = _NullLock()
        bridge._programs["a.exe"] = _mock_program()
        inits: list[str] = []
        # All four threads must be inside _init_decompiler simultaneously. With a
        # real lock this barrier times out, which is exactly what the guarded
        # tests above assert cannot happen.
        barrier = threading.Barrier(4, timeout=5)

        def slow_init(binary_name: str, program: object) -> None:
            inits.append(binary_name)
            barrier.wait()
            bridge._decompilers[binary_name] = MagicMock()

        bridge._init_decompiler = slow_init

        errors = _run_threads(4, lambda: bridge.get_decompiler("a.exe"))
        assert errors == [], "threads could not overlap; the race test is vacuous"
        assert len(inits) == 4


def test_bridge_lock_is_a_threading_primitive() -> None:
    """anyio.Lock would be wrong here: handlers run on OS worker threads."""
    bridge = _make_bridge()
    result: list[str] = []
    with bridge._lock:
        thread = threading.Thread(
            target=lambda: result.append(
                "blocked" if not bridge._lock.acquire(timeout=0.1) else "acquired"
            )
        )
        thread.start()
        thread.join(JOIN_TIMEOUT)
    assert result == ["blocked"], "the lock does not block other OS threads"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-v"])
