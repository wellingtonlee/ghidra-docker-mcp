"""Tests for the optional bearer-token authentication on the HTTP transports.

The point of these tests is the security properties, not the plumbing: a wrong
token, a missing header and a malformed header must all be refused, the token
must never be comparable in non-constant time, the guard must not be reachable
around, and a server with no token configured must behave exactly as it did
before auth existed.

The enforcement tests drive a real uvicorn server over a real socket rather than
mocking, because what is being tested is the ASGI middleware stack the SDK wires
up — an in-process assertion about `settings.auth` proves nothing about what a
request actually gets. uvicorn and httpx2 need no extra dependency: mcp>=2.0
bundles both.
"""

from __future__ import annotations

import secrets
import socket
import threading
import time
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import httpx2
import pytest
import uvicorn

from ghidra_mcp.__main__ import main
from ghidra_mcp.server import StaticTokenVerifier, create_server

TOKEN = "s3cret-token-value"
ENV_VAR = "GHIDRA_MCP_TOKEN"

# Headers a 2026-07-28 client must send on a streamable-http POST.
_MCP_HEADERS = {
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": "tools/list",
    "Mcp-Name": "list",
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
_LIST_TOOLS = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/list",
    "params": {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    },
}


def _build_server(auth_token: str | None):
    """Create a server with the Ghidra bridge stubbed out (no JVM involved)."""
    with patch("ghidra_mcp.server.GhidraBridge", return_value=MagicMock()):
        return create_server(project_dir="/tmp/test_projects", project_name="test",
                             auth_token=auth_token)


def _free_port() -> int:
    """An unused loopback port. The kernel hands out a high ephemeral one."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextmanager
def _serving(auth_token: str | None):
    """Serve streamable-http on loopback for the duration of the block.

    The server always gets torn down: uvicorn runs in a thread that is asked to
    exit and joined in the finally, so a failing assertion cannot leave a
    listening socket (or a live code-execution endpoint) behind.
    """
    port = _free_port()
    app = _build_server(auth_token).streamable_http_app(json_response=True, host="127.0.0.1")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "uvicorn did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=15)


async def _post(base_url: str, headers: dict[str, str] | None = None) -> httpx2.Response:
    async with httpx2.AsyncClient(base_url=base_url) as client:
        return await client.post("/mcp", json=_LIST_TOOLS, headers={**_MCP_HEADERS, **(headers or {})})


def _run_cli(argv: list[str]) -> tuple[MagicMock, MagicMock]:
    """Invoke main() with argv, returning (create_server mock, server mock)."""
    with patch("ghidra_mcp.__main__.create_server") as mock_create_server:
        mock_server = MagicMock()
        mock_create_server.return_value = mock_server
        with patch("sys.argv", ["ghidra-mcp", *argv]):
            main()
        return mock_create_server, mock_server


class TestStaticTokenVerifier:
    """The token comparison itself: what it accepts, and how it compares."""

    pytestmark = pytest.mark.anyio

    async def test_correct_token_is_accepted(self):
        token = await StaticTokenVerifier(TOKEN).verify_token(TOKEN)
        assert token is not None
        assert token.token == TOKEN

    async def test_wrong_token_is_rejected(self):
        assert await StaticTokenVerifier(TOKEN).verify_token("not-the-token") is None

    @pytest.mark.parametrize(
        "presented",
        [
            "",
            "   ",
            TOKEN[:-1],            # correct prefix, truncated
            TOKEN + "x",           # correct prefix, extended
            TOKEN.upper(),         # case must matter
            f" {TOKEN}",           # no trimming of what the client sent
            f"{TOKEN} ",
        ],
    )
    async def test_near_misses_are_rejected(self, presented):
        assert await StaticTokenVerifier(TOKEN).verify_token(presented) is None

    async def test_non_ascii_presented_token_is_rejected_not_raised(self):
        """compare_digest raises TypeError on non-ASCII str, so bytes are compared.

        A raise here would become a 500 rather than a 401, distinguishing that
        request from an ordinary rejection.
        """
        assert await StaticTokenVerifier(TOKEN).verify_token("tökén-π") is None

    async def test_non_ascii_configured_token_matches_in_process_only(self):
        """The verifier compares non-ASCII correctly, but HTTP cannot deliver it.

        This asserts the comparison, NOT end-to-end support: header values are
        not UTF-8, so a client's UTF-8 bytes are decoded latin-1 and never match
        (`'pässwörd-π'` arrives as `'pÃ¤sswÃ¶rd-Ï\\x80'`). A non-ASCII token
        therefore yields a server nobody can authenticate against — fail-closed,
        but useless. Tokens must be ASCII; see test_non_ascii_token_cannot_be_
        delivered_over_http below and the README.
        """
        verifier = StaticTokenVerifier("pässwörd-π")
        assert await verifier.verify_token("pässwörd-π") is not None
        assert await verifier.verify_token("passwo-p") is None

    async def test_non_ascii_token_cannot_be_delivered_over_http(self):
        """Pins the real-world consequence so the test above can't mislead."""
        token = "pässwörd-π"
        # What a client puts on the wire vs what the header decoder yields.
        assert token.encode("utf-8").decode("latin-1") != token
        with pytest.raises(UnicodeEncodeError):
            token.encode("ascii")

    async def test_comparison_is_constant_time(self):
        """`==` on the token would leak its prefix through response timing."""
        with patch(
            "ghidra_mcp.server.secrets.compare_digest", wraps=secrets.compare_digest
        ) as spy:
            await StaticTokenVerifier(TOKEN).verify_token("guess")
        spy.assert_called_once()

    async def test_no_scopes_are_required(self):
        """scopes=[] with required_scopes=None means authentication only, no 403 path."""
        token = await StaticTokenVerifier(TOKEN).verify_token(TOKEN)
        assert token.scopes == []

    @pytest.mark.parametrize("blank", ["", " ", "\t", "\n", "  \t\n "])
    async def test_blank_configured_token_is_refused(self, blank):
        """Fail closed: an empty token would authenticate an empty header."""
        with pytest.raises(ValueError):
            StaticTokenVerifier(blank)


class TestServerWiring:
    """create_server must reach the SDK's official auth hook, and only when asked."""

    def test_token_configures_sdk_auth(self):
        server = _build_server(TOKEN)
        assert server.settings.auth is not None
        assert isinstance(server._token_verifier, StaticTokenVerifier)

    def test_no_token_means_no_auth_at_all(self):
        """Backwards compatibility: unconfigured must be indistinguishable from before."""
        server = _build_server(None)
        assert server.settings.auth is None
        assert server._token_verifier is None

    def test_blank_token_raises_rather_than_serving_open(self):
        with pytest.raises(ValueError):
            _build_server("   ")

    def test_no_scopes_required(self):
        assert _build_server(TOKEN).settings.auth.required_scopes is None

    def test_placeholder_issuer_is_never_advertised(self):
        """The issuer URL only exists to satisfy AuthSettings; no route may expose it.

        OAuth metadata routes appear only with a resource_server_url, which is
        deliberately None — otherwise the server would advertise an
        authorization server that does not exist.
        """
        server = _build_server(TOKEN)
        assert server.settings.auth.resource_server_url is None
        paths = {getattr(route, "path", None) for route in
                 server.streamable_http_app(host="127.0.0.1").routes}
        assert paths == {"/mcp"}

    def test_sse_transport_is_guarded_too(self):
        """The deprecated transport must not be an unauthenticated side door."""
        from mcp.server.auth.middleware.bearer_auth import RequireAuthMiddleware

        routes = _build_server(TOKEN).sse_app(host="127.0.0.1").routes
        guarded = [
            r for r in routes
            if isinstance(getattr(r, "endpoint", None) or getattr(r, "app", None),
                          RequireAuthMiddleware)
        ]
        assert len(guarded) == 2  # the SSE stream and the message POST endpoint


@pytest.mark.anyio
class TestHTTPEnforcement:
    """End-to-end over a real socket: what does an actual request get?"""

    async def test_correct_token_is_accepted(self):
        with _serving(TOKEN) as url:
            response = await _post(url, {"Authorization": f"Bearer {TOKEN}"})
        assert response.status_code == 200
        assert "tools" in response.json()["result"]

    async def test_wrong_token_is_rejected(self):
        with _serving(TOKEN) as url:
            response = await _post(url, {"Authorization": "Bearer wrong-token"})
        assert response.status_code == 401

    async def test_missing_authorization_header_is_rejected(self):
        with _serving(TOKEN) as url:
            response = await _post(url)
        assert response.status_code == 401
        assert "www-authenticate" in response.headers

    @pytest.mark.parametrize(
        "header",
        [
            "",                          # present but empty
            "Bearer",                    # scheme with no token
            TOKEN,                       # right token, no scheme
            f"Basic {TOKEN}",            # wrong scheme
            f"Token {TOKEN}",
            f"Bearer  {TOKEN}",          # extra space is part of the token
        ],
    )
    async def test_malformed_authorization_headers_are_rejected(self, header):
        with _serving(TOKEN) as url:
            response = await _post(url, {"Authorization": header})
        assert response.status_code == 401

    async def test_rejection_does_not_leak_the_token(self):
        with _serving(TOKEN) as url:
            response = await _post(url, {"Authorization": "Bearer wrong-token"})
        assert TOKEN not in response.text
        assert TOKEN not in str(response.headers)

    async def test_scheme_matching_is_case_insensitive(self):
        """RFC 7235 makes the scheme case-insensitive; clients do send `bearer`."""
        with _serving(TOKEN) as url:
            response = await _post(url, {"authorization": f"bearer {TOKEN}"})
        assert response.status_code == 200

    async def test_unconfigured_server_stays_unauthenticated(self):
        """Backwards compatibility, proved over the wire: no token, no gate."""
        with _serving(None) as url:
            response = await _post(url)
        assert response.status_code == 200
        assert "tools" in response.json()["result"]


class TestCLI:
    """The token comes from the environment, and only for HTTP transports."""

    def test_token_is_passed_to_create_server(self, monkeypatch):
        monkeypatch.setenv(ENV_VAR, TOKEN)
        create_server, _ = _run_cli(["--transport", "streamable-http"])
        assert create_server.call_args.kwargs["auth_token"] == TOKEN

    def test_unset_token_is_not_passed_at_all(self, monkeypatch):
        """No token must mean the same create_server call as before auth existed."""
        monkeypatch.delenv(ENV_VAR, raising=False)
        create_server, _ = _run_cli(["--transport", "streamable-http"])
        create_server.assert_called_once_with(
            project_dir="./ghidra-projects",
            project_name="mcp_project",
            mode="full",
        )

    @pytest.mark.parametrize("blank", ["", " ", "\t", "\n  "])
    def test_blank_token_exits_rather_than_serving_open(self, blank, monkeypatch, capsys):
        monkeypatch.setenv(ENV_VAR, blank)
        with pytest.raises(SystemExit):
            _run_cli(["--transport", "streamable-http"])
        assert ENV_VAR in capsys.readouterr().err

    def test_blank_token_never_reaches_create_server(self, monkeypatch):
        monkeypatch.setenv(ENV_VAR, "   ")
        with patch("ghidra_mcp.__main__.create_server") as create_server:
            with patch("sys.argv", ["ghidra-mcp", "--transport", "streamable-http"]):
                with pytest.raises(SystemExit):
                    main()
        create_server.assert_not_called()

    @pytest.mark.parametrize("flag", ["--token", "--auth-token", "--bearer-token"])
    def test_token_has_no_command_line_flag(self, flag, monkeypatch):
        """argv is world-readable via ps, so the secret must not be passable there."""
        monkeypatch.delenv(ENV_VAR, raising=False)
        with pytest.raises(SystemExit):
            _run_cli(["--transport", "streamable-http", flag, TOKEN])

    def test_token_does_not_lift_the_remote_bind_guard(self, monkeypatch):
        """Auth is an extra layer, not a replacement: --allow-remote stays required."""
        monkeypatch.setenv(ENV_VAR, TOKEN)
        with pytest.raises(SystemExit):
            _run_cli(["--transport", "streamable-http", "--host", "0.0.0.0"])

    def test_remote_warning_mentions_the_token_when_configured(self, monkeypatch, capsys):
        monkeypatch.setenv(ENV_VAR, TOKEN)
        _run_cli(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        stderr = capsys.readouterr().err
        assert ENV_VAR in stderr
        assert "unauthenticated" not in stderr.lower()

    def test_remote_warning_still_says_unauthenticated_without_a_token(
        self, monkeypatch, capsys
    ):
        monkeypatch.delenv(ENV_VAR, raising=False)
        _run_cli(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        assert "unauthenticated" in capsys.readouterr().err.lower()

    def test_warning_does_not_print_the_token(self, monkeypatch, capsys):
        monkeypatch.setenv(ENV_VAR, TOKEN)
        _run_cli(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        assert TOKEN not in capsys.readouterr().err

    def test_sse_transport_gets_the_token(self, monkeypatch):
        monkeypatch.setenv(ENV_VAR, TOKEN)
        create_server, _ = _run_cli(["--transport", "sse"])
        assert create_server.call_args.kwargs["auth_token"] == TOKEN


class TestStdioUnaffected:
    """stdio is a pipe from the local parent process; there is nothing to authenticate."""

    def test_stdio_ignores_a_configured_token(self, monkeypatch):
        monkeypatch.setenv(ENV_VAR, TOKEN)
        create_server, server = _run_cli([])
        create_server.assert_called_once_with(
            project_dir="./ghidra-projects",
            project_name="mcp_project",
            mode="full",
        )
        server.run.assert_called_once_with(transport="stdio")

    def test_stdio_does_not_exit_on_a_blank_token(self, monkeypatch):
        """A blank variable in the environment must not break unrelated stdio runs."""
        monkeypatch.setenv(ENV_VAR, "")
        _, server = _run_cli([])
        server.run.assert_called_once_with(transport="stdio")
