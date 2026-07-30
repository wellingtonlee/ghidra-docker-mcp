"""CLI entry point for ghidra-mcp server."""

import argparse
import ipaddress
import logging
import os
import sys
from typing import Any

from mcp.server.transport_security import TransportSecuritySettings

from ghidra_mcp.server import create_server

# Binding beyond loopback exposes execute_script (arbitrary code execution in
# the JVM process) and import_binary (reads any host path), so it requires an
# explicit opt-in — with or without a token.
_LOOPBACK_ALIASES = {"localhost"}

# The bearer token is read from the environment and deliberately has no CLI
# flag: argv is readable by every local user (`ps -ef`, /proc/<pid>/cmdline), so
# a secret passed as a flag is broadcast to the whole host. An environment
# variable is not secret from root or from this process's children, but it is
# not published to unrelated users.
_TOKEN_ENV_VAR = "GHIDRA_MCP_TOKEN"


# The SDK auto-enables Host/Origin validation for these three exact literals
# only (mcp.server.lowlevel.server.streamable_http_app). That is a *narrower*
# set than `_is_loopback` accepts, which takes all of 127/8: `--host 127.0.0.2`
# is unreachable from the network yet gets no validation. Two genuinely
# different questions — "can the network reach this?" and "does the SDK protect
# this?" — so they stay two predicates. Collapsing them is what hid the gap.
_SDK_AUTO_PROTECTED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _sdk_autoenables_dns_rebinding_protection(host: str) -> bool:
    """Whether the SDK turns on Host/Origin validation for this bind by itself.

    Mirrors the SDK's exact-literal membership test, deliberately including its
    case sensitivity: anything else it leaves unvalidated, and so must we report.
    """
    return host in _SDK_AUTO_PROTECTED_HOSTS


def _is_loopback(host: str) -> bool:
    """Whether binding `host` keeps the server unreachable from the network.

    Anything not provably loopback is treated as remote. Note an empty host is
    a wildcard bind (all interfaces), not loopback.
    """
    if not host:
        return False
    if host in _LOOPBACK_ALIASES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        # Not an IP literal — a hostname we can't verify without resolving it.
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Ghidra MCP Server")
    parser.add_argument(
        "--project-dir",
        default="./ghidra-projects",
        help="Directory for Ghidra projects (default: ./ghidra-projects)",
    )
    parser.add_argument(
        "--project-name",
        default="mcp_project",
        help="Ghidra project name (default: mcp_project)",
    )
    parser.add_argument(
        "--mode",
        choices=["full", "code", "script"],
        default="full",
        help="Server mode: 'full' registers all tools, 'code' registers search+execute, "
             "'script' registers API introspection and code execution (default: full)",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="Transport protocol: 'stdio' for local use, 'streamable-http' for HTTP. "
             "'sse' is deprecated by the MCP specification (default: stdio)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Port for HTTP transports (default: 8080)",
    )
    parser.add_argument(
        "--host",
        default="localhost",
        help="Host for HTTP transports (default: localhost)",
    )
    parser.add_argument(
        "--json-response",
        action="store_true",
        help="Return single JSON responses instead of streaming (streamable-http only)",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit binding a non-loopback host. This server exposes arbitrary code "
             f"execution — only use on a trusted network, and set {_TOKEN_ENV_VAR} to "
             "require a bearer token on every HTTP request.",
    )
    parser.add_argument(
        "--allowed-host",
        dest="allowed_hosts",
        action="append",
        metavar="HOST",
        help="Host header value to accept, repeatable. Supplying this (or "
             "--allowed-origin) turns on DNS-rebinding protection, which the MCP SDK "
             "otherwise enables only for a loopback bind. Match is exact, including "
             "any port, but a trailing ':*' wildcards the port (e.g. "
             "'ghidra.internal:*'). Requests whose Host header matches nothing get 421.",
    )
    parser.add_argument(
        "--allowed-origin",
        dest="allowed_origins",
        action="append",
        metavar="ORIGIN",
        help="Origin header value to accept, repeatable; requires --allowed-host. "
             "Only browser clients send Origin — a request without one is always "
             "accepted, so leaving this unset means every cross-origin browser "
             "request is rejected with 403, which is what a non-browser deployment "
             "wants.",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="WARNING",
        help="Logging verbosity, written to stderr (default: WARNING)",
    )
    args = parser.parse_args()

    # Logs go to stderr, never stdout: on the stdio transport stdout carries the
    # JSON-RPC stream and a stray byte there corrupts the session. MCP revision
    # 2026-07-28 deprecated the MCP Logging feature (SEP-2577) and directs
    # servers to log to stderr, so do not migrate this to ctx.info().
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.transport == "sse":
        print(
            "WARNING: the SSE transport is deprecated by the MCP specification. "
            "Use --transport streamable-http instead.",
            file=sys.stderr,
        )

    # A token does not lift this guard: it is a second layer, not a substitute.
    # Reaching the network still has to be a deliberate choice.
    if args.transport != "stdio" and not _is_loopback(args.host) and not args.allow_remote:
        parser.error(
            f"refusing to bind non-loopback host '{args.host}' without --allow-remote.\n"
            "This server exposes arbitrary code execution (execute_script) plus host "
            "filesystem reads (import_binary).\n"
            f"Re-run with --allow-remote only on a trusted network, and set {_TOKEN_ENV_VAR} "
            "to require a bearer token."
        )

    # Host/Origin validation is opt-in and additive. The SDK auto-enables it for
    # a loopback bind only (mcp.server.lowlevel.server.streamable_http_app), so
    # a non-loopback bind — which every containerised deployment needs — has
    # none. Deliberately not inferred from --host: a server behind a reverse
    # proxy legitimately receives a Host header that is neither the bind address
    # nor loopback, so guessing would 421 a working deployment.
    transport_security: TransportSecuritySettings | None = None
    if args.transport != "stdio" and (args.allowed_hosts or args.allowed_origins):
        if not args.allowed_hosts:
            # allowed_hosts=[] with protection on rejects *every* request with a
            # 421, so --allowed-origin alone is never what anyone means.
            parser.error(
                "--allowed-origin requires --allowed-host. Enabling Host/Origin "
                "validation with no allowed host rejects every request with 421."
            )
        blank = [
            flag
            for flag, values in (
                ("--allowed-host", args.allowed_hosts),
                ("--allowed-origin", args.allowed_origins),
            )
            for value in values or ()
            if not value.strip()
        ]
        if blank:
            # A blank entry matches no real header, so it silently contributes
            # nothing to a list whose whole purpose is to permit something.
            parser.error(f"{blank[0]} was given an empty value.")
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=args.allowed_hosts,
            # An absent Origin passes regardless; an empty list means any
            # request that does carry one is rejected.
            allowed_origins=args.allowed_origins or [],
        )

    # stdio carries no HTTP layer to authenticate, so the token is ignored there
    # — including its validation, so setting the variable can never affect a
    # stdio run.
    auth_token = os.environ.get(_TOKEN_ENV_VAR) if args.transport != "stdio" else None
    if auth_token is not None and not auth_token.strip():
        # Fail closed: an empty token is a broken deployment, not a request to
        # serve openly. Silently dropping to unauthenticated is how a "secured"
        # server ends up exposed.
        parser.error(
            f"{_TOKEN_ENV_VAR} is set but empty. An empty token would authenticate every "
            "request.\nSet it to a secret value, or unset it entirely to serve "
            "unauthenticated on purpose."
        )

    # auth_token is passed only when configured, so an unauthenticated server is
    # built exactly as it was before this option existed.
    create_kwargs: dict[str, Any] = {
        "project_dir": args.project_dir,
        "project_name": args.project_name,
        "mode": args.mode,
    }
    if auth_token is not None:
        create_kwargs["auth_token"] = auth_token
    server = create_server(**create_kwargs)

    if args.transport == "stdio":
        server.run(transport="stdio")
        return

    if not _is_loopback(args.host):
        if auth_token is not None:
            print(
                f"WARNING: serving MCP on {args.host}:{args.port}, authenticated by the "
                f"{_TOKEN_ENV_VAR} bearer token. That token is all that stands between "
                "the network and arbitrary code execution: keep it secret, and put a "
                "TLS-terminating proxy in front of this port so it is not sent in clear "
                "text.",
                file=sys.stderr,
            )
        else:
            print(
                f"WARNING: serving unauthenticated MCP on {args.host}:{args.port}. "
                "Anyone who can reach this port can execute arbitrary code. "
                f"Set {_TOKEN_ENV_VAR} to require a bearer token.",
                file=sys.stderr,
            )

    # Deliberately keyed on what the SDK does, not on whether the network can
    # reach us — and so deliberately outside the block above. `--host 127.0.0.2`
    # is loopback for reachability (no --allow-remote needed, no auth warning)
    # yet is not one of the SDK's three literals, so it is the quietest case of
    # all: unvalidated with nothing else on screen to suggest it. A bearer token
    # does not close this hole either, which is why it is a separate warning.
    if transport_security is None and not _sdk_autoenables_dns_rebinding_protection(args.host):
        print(
            f"WARNING: Host and Origin headers are not validated on {args.host}:{args.port}. "
            "The MCP SDK enables that check by itself only for --host 127.0.0.1, localhost "
            "or ::1, so this bind has no DNS-rebinding protection. Pass --allowed-host "
            "(repeatable) with the Host values your clients legitimately send.",
            file=sys.stderr,
        )

    # transport_security is passed only when configured, so a deployment that
    # does not use these flags calls run() exactly as it did before they existed.
    run_kwargs: dict[str, Any] = {"host": args.host, "port": args.port}
    if transport_security is not None:
        run_kwargs["transport_security"] = transport_security

    if args.transport == "sse":
        # No json_response: run_sse_async does not accept it.
        server.run(transport="sse", **run_kwargs)
    else:
        server.run(
            transport="streamable-http",
            json_response=args.json_response,
            **run_kwargs,
        )


if __name__ == "__main__":
    main()
