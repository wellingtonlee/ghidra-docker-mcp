"""Tests that a failed upload does not leave its temp directory behind.

`_write_upload` creates a private temp dir with `mkdtemp` and then writes the
decoded bytes into it. Anything that makes the write fail — a filename the OS
rejects, a full disk — used to leak the directory, and a client can repeat a
rejected upload to pile up inodes. These tests pin the cleanup, and that the
error still reaches the caller.

The traversal and basename properties are covered in tests/test_mcp_layer.py;
what is asserted here is only that rejecting a name leaks nothing.
"""

from __future__ import annotations

import base64
import glob
import tempfile
from contextlib import contextmanager
from pathlib import Path

import pytest
from mcp import Client

from ghidra_mcp.server import _cleanup_upload, _write_upload

# A filename the OS cannot open: pathlib accepts it, the write syscall rejects
# it with ValueError, which is what made the leak reproducible.
NUL_FILENAME = "\x00x"
PAYLOAD = b"MZ\x90\x00binary"


def _b64() -> str:
    return base64.b64encode(PAYLOAD).decode()


def _upload_dirs() -> set[str]:
    """Every ghidra_upload_* temp dir that currently exists."""
    return set(glob.glob(str(Path(tempfile.gettempdir()) / "ghidra_upload_*")))


@contextmanager
def assert_no_leak():
    """Assert the block leaves no new ghidra_upload_* directory behind.

    Compares the set of matching directories rather than counting them: the
    suite creates and removes real uploads in other tests, so a bare count can
    drift in either direction while this block runs. The check is deliberately
    after the yield, not in a finally, so an unexpected exception from the body
    surfaces instead of being masked by a leak assertion.
    """
    before = _upload_dirs()
    yield
    leaked = sorted(_upload_dirs() - before)
    assert not leaked, f"leaked {len(leaked)} temp dir(s): {leaked}"


class TestFailedWriteCleansUp:
    def test_unwritable_filename_leaves_no_temp_dir(self):
        with assert_no_leak(), pytest.raises(ValueError):
            _write_upload(NUL_FILENAME, _b64())

    def test_error_still_reaches_the_caller(self):
        """Cleanup must not swallow the failure — the tool call has to fail."""
        with pytest.raises(ValueError, match="embedded null byte"):
            _write_upload(NUL_FILENAME, _b64())

    def test_repeated_failures_do_not_accumulate(self):
        """The actual attack: one rejected name, replayed for inode pressure."""
        with assert_no_leak():
            for _ in range(25):
                with pytest.raises(ValueError):
                    _write_upload(NUL_FILENAME, _b64())

    def test_oserror_during_write_leaves_no_temp_dir(self, monkeypatch):
        """Not specific to null bytes: any write failure must clean up.

        A full disk (ENOSPC) or a name too long for the filesystem raises
        OSError rather than ValueError, and must be handled by the same guard.
        """

        def boom(self, data):
            """Stands in for Path.write_bytes; the arguments are irrelevant."""
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(Path, "write_bytes", boom)
        with assert_no_leak(), pytest.raises(OSError, match="No space left"):
            _write_upload("sample.elf", _b64())

    def test_rejected_basename_creates_no_temp_dir(self):
        """A name with no usable basename is refused before any dir is made."""
        for filename in ("", ".", "..", "/"):
            with assert_no_leak(), pytest.raises(ValueError):
                _write_upload(filename, _b64())

    def test_bad_base64_creates_no_temp_dir(self):
        """The decode happens before mkdtemp, so it cannot leak. Keep it that way."""
        with assert_no_leak(), pytest.raises(Exception):  # noqa: B017 - binascii.Error
            _write_upload("sample.elf", "a")


class TestSuccessfulUpload:
    def test_write_then_cleanup_leaves_nothing(self):
        with assert_no_leak():
            tmp_dir, tmp_path = _write_upload("sample.elf", _b64())
            assert tmp_path.read_bytes() == PAYLOAD
            _cleanup_upload(tmp_dir, tmp_path)

    def test_cleanup_is_what_removes_it(self):
        """Proves the test above is not vacuous: without cleanup, the dir remains."""
        before = _upload_dirs()
        tmp_dir, tmp_path = _write_upload("sample.elf", _b64())
        try:
            assert sorted(_upload_dirs() - before) == [str(tmp_dir)]
        finally:
            _cleanup_upload(tmp_dir, tmp_path)
        assert not _upload_dirs() - before


@pytest.mark.anyio
class TestToolPaths:
    """Both routes to the helper: the full-mode tool and code mode's execute."""

    async def test_full_mode_upload_failure_leaks_nothing(self, mcp_server):
        server, _ = mcp_server
        async with Client(server, raise_exceptions=True, cache=None) as client:
            with assert_no_leak():
                result = await client.call_tool(
                    "upload_binary", {"filename": NUL_FILENAME, "data_base64": _b64()}
                )
            assert result.is_error is True

    async def test_code_mode_upload_failure_leaks_nothing(self, mcp_server_code_mode):
        server, _ = mcp_server_code_mode
        async with Client(server, raise_exceptions=True, cache=None) as client:
            with assert_no_leak():
                result = await client.call_tool(
                    "execute",
                    {
                        "method": "upload_binary",
                        "params": {"filename": NUL_FILENAME, "data_base64": _b64()},
                    },
                )
            assert result.is_error is True

    async def test_successful_upload_leaks_nothing(self, mcp_server):
        server, _ = mcp_server
        async with Client(server, raise_exceptions=True, cache=None) as client:
            with assert_no_leak():
                result = await client.call_tool(
                    "upload_binary", {"filename": "sample.elf", "data_base64": _b64()}
                )
            assert result.is_error is False
