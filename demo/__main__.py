"""Starts the demo web server: ``python -m demo``."""

from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import sys
import tempfile

import uvicorn

from demo.server import (
    LOOPBACK_HOSTS,
    AppConfig,
    create_app,
    llm_from_environment,
)


DEFAULT_PORT = 8263


def main(argv: list[str] | None = None) -> int:
    """Parses the command line and serves until interrupted."""
    parser = argparse.ArgumentParser(
        prog="python -m demo",
        description="A data-analyst chatbot that runs model-written code in "
        "the sandbox through its MCP server.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(tempfile.gettempdir()) / "sandbox-demo-workspace",
        help="directory for the working copy of the sample files",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="restore the sample files before starting",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="extra host name the server answers to; repeatable",
    )
    parser.add_argument(
        "--token",
        help="access token a browser must present; generated when the "
        "server listens on a non-loopback address",
    )
    parser.add_argument(
        "--no-token",
        action="store_true",
        help="serve a non-loopback address without a token (use only when "
        "the port is not reachable by others, as in the provided container)",
    )
    arguments = parser.parse_args(argv)
    if sys.platform == "win32":
        print("The sandbox needs a POSIX system; use the container.")
        return 2

    loopback = arguments.host in ("127.0.0.1", "localhost", "::1")
    token = arguments.token or ""
    if not loopback and not token and not arguments.no_token:
        token = secrets.token_urlsafe(16)
    config = AppConfig(
        workspace=arguments.workspace,
        allowed_hosts=(*LOOPBACK_HOSTS, *arguments.allowed_host),
        token=token,
        llm=llm_from_environment(),
    )
    app = create_app(config)
    if arguments.reset:
        app.state.workspace.reset()
    address = f"http://localhost:{arguments.port}/"
    if token:
        address += f"?token={token}"
    print(f"Sandbox demo: {address}", flush=True)
    uvicorn.run(
        app,
        host=arguments.host,
        port=arguments.port,
        log_level="warning",
        access_log=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
