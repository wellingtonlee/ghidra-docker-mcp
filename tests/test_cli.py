"""Tests for CLI flags (transport, port, host, bind guard)."""

from __future__ import annotations

import logging
import sys
from unittest.mock import MagicMock, patch

import pytest

from ghidra_mcp.__main__ import (
    _is_loopback,
    _sdk_autoenables_dns_rebinding_protection,
    main,
)


@pytest.fixture(autouse=True)
def _no_ambient_auth_token(monkeypatch):
    """Keep these tests hermetic against GHIDRA_MCP_TOKEN.

    A token in the ambient environment changes the HTTP startup path (and a
    blank one is a deliberate hard error). None of these tests are about auth;
    tests/test_auth.py sets the variable explicitly.
    """
    monkeypatch.delenv("GHIDRA_MCP_TOKEN", raising=False)


def _run(argv: list[str]) -> tuple[MagicMock, MagicMock]:
    """Invoke main() with argv, returning (create_server mock, server mock)."""
    with patch("ghidra_mcp.__main__.create_server") as mock_create_server:
        mock_server = MagicMock()
        mock_create_server.return_value = mock_server
        with patch("sys.argv", ["ghidra-mcp", *argv]):
            main()
        return mock_create_server, mock_server


def _run_capturing_basic_config(argv: list[str]) -> MagicMock:
    """Invoke main() with argv, returning the patched logging.basicConfig mock."""
    with patch("logging.basicConfig") as mock_basic_config:
        _run(argv)
        return mock_basic_config


class TestCLITransportFlags:
    """Verify --transport, --port, --host are parsed and forwarded correctly.

    Under mcp>=2.0 transport options go to server.run(), not create_server().
    """

    def test_default_transport_is_stdio(self):
        _, server = _run([])
        server.run.assert_called_once_with(transport="stdio")

    def test_transport_streamable_http(self):
        _, server = _run(["--transport", "streamable-http"])
        server.run.assert_called_once_with(
            transport="streamable-http",
            host="localhost",
            port=8080,
            json_response=False,
        )

    def test_transport_sse_still_supported(self):
        _, server = _run(["--transport", "sse"])
        server.run.assert_called_once_with(transport="sse", host="localhost", port=8080)

    def test_transport_sse_warns_deprecated(self, capsys):
        _run(["--transport", "sse"])
        assert "deprecated" in capsys.readouterr().err.lower()

    def test_json_response_flag(self):
        _, server = _run(["--transport", "streamable-http", "--json-response"])
        _, kwargs = server.run.call_args
        assert kwargs["json_response"] is True

    def test_port_and_host_go_to_run(self):
        _, server = _run(["--transport", "streamable-http", "--port", "3000"])
        _, kwargs = server.run.call_args
        assert kwargs["port"] == 3000
        assert kwargs["host"] == "localhost"

    def test_create_server_no_longer_takes_host_or_port(self):
        create_server, _ = _run(["--port", "3000", "--host", "127.0.0.1"])
        create_server.assert_called_once_with(
            project_dir="./ghidra-projects",
            project_name="mcp_project",
            mode="full",
        )

    def test_default_port_is_8080(self):
        _, server = _run(["--transport", "streamable-http"])
        _, kwargs = server.run.call_args
        assert kwargs["port"] == 8080

    def test_mode_code_still_works(self):
        create_server, _ = _run(["--mode", "code"])
        create_server.assert_called_once_with(
            project_dir="./ghidra-projects",
            project_name="mcp_project",
            mode="code",
        )


class TestRemoteBindGuard:
    """A non-loopback bind exposes unauthenticated arbitrary code execution."""

    def test_non_loopback_bind_refused_without_allow_remote(self, capsys):
        with pytest.raises(SystemExit) as exc:
            _run(["--transport", "streamable-http", "--host", "0.0.0.0"])
        assert exc.value.code == 2
        # "refusing to bind" is unique to the guard. Do NOT assert on
        # "--allow-remote": argparse prints the usage line on ANY error and the
        # usage contains [--allow-remote], so that passes even for a typo'd flag.
        assert "refusing to bind" in capsys.readouterr().err

    def test_non_loopback_bind_error_mentions_allow_remote(self, capsys):
        with pytest.raises(SystemExit):
            _run(["--transport", "streamable-http", "--host", "0.0.0.0"])
        assert "--allow-remote" in capsys.readouterr().err

    def test_non_loopback_bind_allowed_with_flag(self):
        _, server = _run(
            ["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"]
        )
        _, kwargs = server.run.call_args
        assert kwargs["host"] == "0.0.0.0"

    def test_non_loopback_bind_warns_when_allowed(self, capsys):
        # The warning softens when a bearer token is configured; the autouse
        # fixture above guarantees this asserts the no-token wording.
        _run(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        assert "unauthenticated" in capsys.readouterr().err.lower()

    @pytest.mark.parametrize("host", ["", "0.0.0.0", "::", "0", "10.0.0.5", "example.com"])
    def test_wildcard_and_remote_hosts_are_refused(self, host, capsys):
        """An empty host is a wildcard bind, not loopback — it must not slip through.

        The stderr check is what makes this discriminating: argparse exits 2 for
        ANY CLI error, so a bare `raises(SystemExit)` also passes when the test
        itself has a typo in a flag name.
        """
        with pytest.raises(SystemExit) as exc:
            _run(["--transport", "streamable-http", "--host", host])
        assert exc.value.code == 2
        assert "refusing to bind" in capsys.readouterr().err

    @pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", "127.0.0.2"])
    def test_loopback_hosts_need_no_flag(self, host):
        _, server = _run(["--transport", "streamable-http", "--host", host])
        _, kwargs = server.run.call_args
        assert kwargs["host"] == host

    def test_stdio_ignores_host_guard(self):
        """stdio does not bind a socket, so --host is irrelevant there."""
        _, server = _run(["--host", "0.0.0.0"])
        server.run.assert_called_once_with(transport="stdio")


class TestHostOriginValidation:
    """--allowed-host / --allowed-origin turn on the SDK's DNS-rebinding check.

    The SDK enables it automatically for a loopback bind only, so a non-loopback
    bind (every container) otherwise validates neither header. These flags are
    additive: absent, the run() call must be byte-for-byte what it was before
    they existed, because inferring an allow-list from --host would 421 anyone
    behind a reverse proxy.
    """

    def test_absent_flags_pass_no_transport_security(self):
        _, server = _run(["--transport", "streamable-http"])
        _, kwargs = server.run.call_args
        assert "transport_security" not in kwargs

    def test_absent_flags_leave_sse_call_unchanged(self):
        _, server = _run(["--transport", "sse"])
        server.run.assert_called_once_with(transport="sse", host="localhost", port=8080)

    def test_allowed_host_enables_protection(self):
        _, server = _run(
            ["--transport", "streamable-http", "--allowed-host", "ghidra.internal:8080"]
        )
        _, kwargs = server.run.call_args
        settings = kwargs["transport_security"]
        assert settings.enable_dns_rebinding_protection is True
        assert settings.allowed_hosts == ["ghidra.internal:8080"]

    def test_allowed_origins_default_empty_not_wildcard(self):
        """An absent Origin passes anyway; an empty list rejects every present one."""
        _, server = _run(
            ["--transport", "streamable-http", "--allowed-host", "ghidra.internal:8080"]
        )
        _, kwargs = server.run.call_args
        assert kwargs["transport_security"].allowed_origins == []

    def test_repeated_flags_accumulate(self):
        _, server = _run([
            "--transport", "streamable-http",
            "--allowed-host", "a.internal:8080",
            "--allowed-host", "b.internal:8080",
            "--allowed-origin", "https://a.internal",
            "--allowed-origin", "https://b.internal",
        ])
        _, kwargs = server.run.call_args
        settings = kwargs["transport_security"]
        assert settings.allowed_hosts == ["a.internal:8080", "b.internal:8080"]
        assert settings.allowed_origins == ["https://a.internal", "https://b.internal"]

    def test_port_wildcard_pattern_is_passed_through(self):
        """The SDK matches a trailing ':*' as any port; we must not mangle it."""
        _, server = _run(
            ["--transport", "streamable-http", "--allowed-host", "ghidra.internal:*"]
        )
        _, kwargs = server.run.call_args
        assert kwargs["transport_security"].allowed_hosts == ["ghidra.internal:*"]

    def test_works_with_sse_transport(self):
        _, server = _run(
            ["--transport", "sse", "--allowed-host", "ghidra.internal:8080"]
        )
        _, kwargs = server.run.call_args
        assert kwargs["transport_security"].allowed_hosts == ["ghidra.internal:8080"]
        assert "json_response" not in kwargs, "run_sse_async does not accept it"

    def test_survives_the_non_loopback_bind_path(self):
        """The real target: a 0.0.0.0 bind, which the SDK leaves unprotected."""
        _, server = _run([
            "--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote",
            "--allowed-host", "127.0.0.1:8080",
        ])
        _, kwargs = server.run.call_args
        assert kwargs["host"] == "0.0.0.0"
        assert kwargs["transport_security"].allowed_hosts == ["127.0.0.1:8080"]

    def test_stdio_never_receives_transport_security(self):
        """stdio has no HTTP layer, and run(transport='stdio') takes no kwargs."""
        _, server = _run(["--allowed-host", "ghidra.internal:8080"])
        server.run.assert_called_once_with(transport="stdio")

    def test_allowed_origin_without_allowed_host_is_refused(self, capsys):
        """allowed_hosts=[] with protection on would 421 every single request."""
        with pytest.raises(SystemExit) as exc:
            _run([
                "--transport", "streamable-http",
                "--allowed-origin", "https://a.internal",
            ])
        assert exc.value.code == 2
        assert "requires --allowed-host" in capsys.readouterr().err

    def test_allowed_origin_without_host_error_names_the_fix(self, capsys):
        with pytest.raises(SystemExit):
            _run([
                "--transport", "streamable-http",
                "--allowed-origin", "https://a.internal",
            ])
        assert "--allowed-host" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "argv",
        [
            ["--allowed-host", ""],
            ["--allowed-host", "   "],
            ["--allowed-host", "ok.internal:8080", "--allowed-origin", ""],
        ],
    )
    def test_blank_values_are_refused(self, argv, capsys):
        """A blank entry permits nothing, so it is a broken allow-list."""
        with pytest.raises(SystemExit) as exc:
            _run(["--transport", "streamable-http", *argv])
        assert exc.value.code == 2
        # "was given an empty value" is unique to this check; the flag name alone
        # would also match argparse's usage line and pass for a typo'd flag.
        # The offending flag is whichever one precedes the blank value, not argv[0]
        # — one case supplies a valid --allowed-host before a blank --allowed-origin.
        blank_at = next(i for i, value in enumerate(argv) if not value.strip())
        offending_flag = argv[blank_at - 1]
        assert f"{offending_flag} was given an empty value" in capsys.readouterr().err

    def test_non_loopback_bind_warns_that_validation_is_off(self, capsys):
        _run(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        err = capsys.readouterr().err
        assert "Host and Origin" in err
        assert "--allowed-host" in err

    def test_warning_names_both_holes_without_conflating_them(self, capsys):
        """The auth warning and this one are separate problems; a token closes
        only the first, so both must appear."""
        _run(["--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote"])
        err = capsys.readouterr().err
        assert "unauthenticated" in err.lower()
        assert "Host and Origin" in err

    def test_no_warning_once_allowed_host_is_given(self, capsys):
        _run([
            "--transport", "streamable-http", "--host", "0.0.0.0", "--allow-remote",
            "--allowed-host", "ghidra.internal:8080",
        ])
        assert "Host and Origin" not in capsys.readouterr().err

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
    def test_sdk_protected_literals_are_not_warned_about(self, host, capsys):
        """The SDK already protects exactly these three; warning is noise."""
        _run(["--transport", "streamable-http", "--host", host])
        assert "Host and Origin" not in capsys.readouterr().err

    @pytest.mark.parametrize("host", ["127.0.0.2", "127.1.2.3"])
    def test_loopback_but_not_sdk_protected_still_warns(self, host, capsys):
        """The quietest case, and the reason this warning is not keyed on
        _is_loopback: 127/8 beyond 127.0.0.1 passes the bind guard with no
        --allow-remote and no auth warning, yet the SDK validates nothing.
        """
        _run(["--transport", "streamable-http", "--host", host])
        err = capsys.readouterr().err
        assert "Host and Origin" in err
        assert "--allowed-host" in err

    @pytest.mark.parametrize("host", ["127.0.0.2", "127.1.2.3"])
    def test_the_two_loopback_notions_stay_distinct(self, host, capsys):
        """127.0.0.2 is loopback for reachability but not for SDK protection:
        exactly one of the two warnings must fire."""
        _run(["--transport", "streamable-http", "--host", host])
        err = capsys.readouterr().err
        assert "unauthenticated" not in err.lower(), "not network-reachable"
        assert "Host and Origin" in err, "but not SDK-protected either"

    def test_allowed_host_fixes_and_silences_127_0_0_2(self, capsys):
        _, server = _run([
            "--transport", "streamable-http", "--host", "127.0.0.2",
            "--allowed-host", "127.0.0.2:8080",
        ])
        _, kwargs = server.run.call_args
        assert kwargs["transport_security"].allowed_hosts == ["127.0.0.2:8080"]
        assert "Host and Origin" not in capsys.readouterr().err

    def test_stdio_is_not_warned_about(self, capsys):
        _run([])
        assert "Host and Origin" not in capsys.readouterr().err


class TestSdkProtectionPredicate:
    """"Is this loopback?" and "does the SDK protect this?" are different.

    The SDK auto-enables Host/Origin validation for three exact literals; the
    bind guard treats all of 127/8 as loopback. Keeping one predicate for both
    is what left `--host 127.0.0.2` silently unvalidated, so the divergence is
    pinned here rather than left to be rediscovered.
    """

    @pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
    def test_sdk_protects_these(self, host):
        assert _sdk_autoenables_dns_rebinding_protection(host) is True

    @pytest.mark.parametrize(
        "host",
        ["127.0.0.2", "127.1.2.3", "0.0.0.0", "", "::", "example.com", "LOCALHOST"],
    )
    def test_sdk_protects_nothing_else(self, host):
        """Including 'LOCALHOST': the SDK's check is case-sensitive, so ours is."""
        assert _sdk_autoenables_dns_rebinding_protection(host) is False

    def test_the_predicates_diverge_on_127_0_0_2(self):
        """The whole point: reachable-only-locally, yet unprotected."""
        assert _is_loopback("127.0.0.2") is True
        assert _sdk_autoenables_dns_rebinding_protection("127.0.0.2") is False


class TestLogLevelFlag:
    """--log-level must configure stderr logging without touching stdout.

    Nothing else in the package calls logging.basicConfig, so without this the
    logger.* calls fall through to logging's lastResort handler and only
    WARNING+ is emitted.
    """

    def test_default_level_is_warning(self):
        """The default must stay quiet: this is primarily a stdio server."""
        basic_config = _run_capturing_basic_config([])
        _, kwargs = basic_config.call_args
        assert kwargs["level"] == logging.WARNING

    @pytest.mark.parametrize(
        "name,level",
        [
            ("DEBUG", logging.DEBUG),
            ("INFO", logging.INFO),
            ("WARNING", logging.WARNING),
            ("ERROR", logging.ERROR),
            ("CRITICAL", logging.CRITICAL),
        ],
    )
    def test_log_level_flag_takes_effect(self, name, level):
        basic_config = _run_capturing_basic_config(["--log-level", name])
        _, kwargs = basic_config.call_args
        assert kwargs["level"] == level

    def test_logs_go_to_stderr_not_stdout(self):
        """stdout carries the JSON-RPC stream on stdio; a stray byte breaks it."""
        basic_config = _run_capturing_basic_config(["--log-level", "DEBUG"])
        _, kwargs = basic_config.call_args
        assert kwargs["stream"] is sys.stderr
        assert kwargs["stream"] is not sys.stdout

    def test_invalid_log_level_rejected(self, capsys):
        with pytest.raises(SystemExit) as exc:
            _run(["--log-level", "TRACE"])
        assert exc.value.code == 2
        # "invalid choice" is argparse's enum rejection; a typo'd flag yields
        # "unrecognized arguments" instead, so this discriminates.
        err = capsys.readouterr().err
        assert "invalid choice" in err and "TRACE" in err

    def test_logging_configured_before_server_is_created(self):
        """Startup logging inside create_server would otherwise be discarded."""
        calls = []
        with patch("logging.basicConfig", side_effect=lambda **kw: calls.append("logging")):
            with patch(
                "ghidra_mcp.__main__.create_server",
                side_effect=lambda **kw: calls.append("create_server") or MagicMock(),
            ):
                with patch("sys.argv", ["ghidra-mcp"]):
                    main()
        assert calls == ["logging", "create_server"]

    def test_root_logger_really_reaches_stderr(self):
        """End-to-end: basicConfig is a no-op if the root logger already has
        handlers (pytest installs some), so clear them first to prove the real
        call configures a stderr handler at the requested level."""
        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_level = root.level
        root.handlers = []
        try:
            _run(["--log-level", "DEBUG"])
            assert root.level == logging.DEBUG
            streams = [
                h.stream for h in root.handlers if isinstance(h, logging.StreamHandler)
            ]
            assert streams, "no StreamHandler installed on the root logger"
            assert all(s is sys.stderr for s in streams)
        finally:
            root.handlers = saved_handlers
            root.setLevel(saved_level)
