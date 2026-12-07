"""The `emberpool` command.

    sudo emberpool setup [--dir DIR] [--force] [--rebuild-templates]
        Put Firecracker, the guest kernel and the guest image into DIR
        (default /var/lib/emberpool) and write DIR/config.json, which
        SandboxPool reads when no settings or EMBERPOOL_* variables are given.
        Every download is checked against a pinned SHA256. Idempotent.
        --rebuild-templates deletes the saved templates in DIR/templates, so
        the next pool builds fresh ones.

    sudo emberpool check [--dir DIR] [--prefix PREFIX]
        Check that this host can run a pool. One line per problem; exit code
        0 only when ready.

    sudo emberpool teardown [--dir DIR] [--prefix PREFIX]
        Remove what a crashed pool with PREFIX left behind (from its ledger),
        then remove what setup created in DIR, saved templates included.
        Lists anything left.

    sudo emberpool build-rootfs OUTPUT [--debug-console]
        Build only the guest image, at OUTPUT (for development).

    sudo emberpool serve --policy FILE [--host 127.0.0.1] [--port 8080]
                         [--token-file FILE]
        Serve the HTTP API for one pool built from the policy file, in one
        process. Needs the `server` extra and a bearer token, from
        EMBERPOOL_API_TOKEN or a root-owned mode 0600 token file; refuses to
        start without one. See docs/26-http.md.
    sudo emberpool mcp --policy FILE [--transport stdio|http] [--host H] [--port N]
                       [--token-file FILE]
        Serve MCP tools that run code in sandboxes, with one pool configured
        by the policy file. Needs the mcp extra (pip install 'emberpool[mcp]').
        The HTTP transport binds 127.0.0.1 by default and refuses to start
        without a bearer token ($EMBERPOOL_MCP_TOKEN or --token-file).

Exit codes: 0 success, 1 failure or not ready, 2 usage error.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from emberpool import _settings
from emberpool import _setup
from emberpool import mcp as _mcp

__all__ = ["main"]

# What the `server` extra installs (directly or through fastapi).
_SERVER_DEPS = frozenset({"fastapi", "starlette", "uvicorn", "pydantic"})


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="emberpool", description="Set up, check and tear down an emberpool host."
    )
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def dir_arg(p: argparse.ArgumentParser, default: str | None) -> None:
        p.add_argument(
            "--dir", type=Path, default=default,
            help=f"setup folder (default {_settings.DEFAULT_DIR})",
        )

    p = sub.add_parser("setup", help="install binaries, kernel and guest image (root)")
    dir_arg(p, str(_settings.DEFAULT_DIR))
    p.add_argument("--force", action="store_true", help="download and rebuild everything")
    p.add_argument(
        "--rebuild-templates", action="store_true",
        help="delete the saved templates so the next pool builds fresh ones",
    )
    p.add_argument(
        "--kernel", metavar="URL_OR_FILE",
        help="take the guest kernel from this https mirror or absolute file path instead of "
        "the pinned URL; it must still match the pinned SHA256",
    )

    p = sub.add_parser("check", help="check this host can run a pool")
    dir_arg(p, None)
    p.add_argument("--prefix", help="pool prefix to check the firewall for")

    p = sub.add_parser("teardown", help="recover and remove the setup folder (root)")
    dir_arg(p, str(_settings.DEFAULT_DIR))
    p.add_argument("--prefix", help="pool prefix to recover (default $EMBERPOOL_PREFIX or ep)")

    p = sub.add_parser("build-rootfs", help="build only the guest image (root)")
    p.add_argument("output", type=Path)
    p.add_argument("--debug-console", action="store_true", help="passwordless root on ttyS0")

    p = sub.add_parser("serve", help="serve the HTTP API for one pool (root; needs emberpool[server])")
    p.add_argument("--policy", type=Path, required=True, help="policy file (TOML)")
    p.add_argument("--host", default="127.0.0.1", help="address to bind (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080, help="port to bind (default 8080)")
    p.add_argument(
        "--token-file", type=Path,
        help="file holding the bearer token (root-owned, mode 0600); default $EMBERPOOL_API_TOKEN",
    )
    p.add_argument("--workers", type=int, default=1, help="must be 1: one pool per process")
    p = sub.add_parser("mcp", help="serve MCP tools that run code in sandboxes (root; needs emberpool[mcp])")
    p.add_argument("--policy", type=Path, required=True, help="policy file: network, pool, limits")
    p.add_argument("--transport", choices=_mcp.TRANSPORTS, default="stdio", help="default stdio")
    p.add_argument("--host", default=_mcp.DEFAULT_HOST, help=f"HTTP only (default {_mcp.DEFAULT_HOST})")
    p.add_argument("--port", type=int, default=_mcp.DEFAULT_PORT, help=f"HTTP only (default {_mcp.DEFAULT_PORT})")
    p.add_argument(
        "--token-file", type=Path,
        help=f"HTTP only: file holding the bearer token (root-owned, mode 0600); default ${_mcp.TOKEN_ENV}",
    )
    return ap


def _serve(args: argparse.Namespace) -> int:
    def fail(code: int, message: str) -> int:
        print(f"emberpool serve: {message}", file=sys.stderr)
        return code

    if args.workers != 1:
        return fail(2, "exactly one worker is supported: one pool per process")
    web = os.environ.get("WEB_CONCURRENCY")
    if web is not None and web.strip() != "1":
        return fail(2, "WEB_CONCURRENCY must be unset or 1: one pool per process")
    if not 1 <= args.port <= 65535:
        return fail(2, "--port must be in 1..65535")
    try:
        from emberpool.server import app as server
    except ModuleNotFoundError as e:
        if (e.name or "").partition(".")[0] not in _SERVER_DEPS:
            raise
        return fail(1, "the HTTP server needs the server extra: pip install 'emberpool[server]'")
    from emberpool.policy import Policy

    try:
        token = server.load_token(os.environ, args.token_file)
        policy = Policy.load(args.policy)
    except ValueError as e:
        return fail(1, str(e))
    # The token stays in this process only: no child process inherits it.
    os.environ.pop(server.TOKEN_ENV, None)
    try:
        return server.serve(policy, token, host=args.host, port=args.port)
    except ValueError as e:
        return fail(1, str(e))


def _abs(path: Path) -> Path:
    return Path(os.path.abspath(path))


async def _build_rootfs(output: Path, debug_console: bool) -> None:
    if not sys.platform.startswith("linux"):
        raise _setup.SetupError(f"building the guest image needs Linux; this host runs {sys.platform}")
    if os.geteuid() != 0:
        raise _setup.SetupError("run as root (for example: sudo emberpool build-rootfs ...)")
    _setup._require_tools(_setup.BUILD_TOOLS)
    out = _abs(output)
    if not out.parent.is_dir():
        raise _setup.SetupError(f"no such folder: {out.parent}")
    work = Path(tempfile.mkdtemp(prefix="ep-rootfs.", dir=out.parent))
    try:
        await _setup.build_rootfs(out, work=work, debug_console=debug_console)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    # Owned by the user who ran sudo, as the old build script did.
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if uid.isdigit() and gid.isdigit():
        os.chown(out, int(uid), int(gid))


def _serve_mcp(args: argparse.Namespace) -> int:
    """`emberpool mcp`. Every message goes to stderr: on stdio, stdout is the
    protocol stream."""

    def fail(message: str) -> int:
        print(f"emberpool mcp: {message}", file=sys.stderr)
        return 1

    try:
        from emberpool.mcp import server
    except ModuleNotFoundError as e:
        if e.name is None or not (e.name == "mcp" or e.name.startswith(("mcp.", "mcp_types", "uvicorn"))):
            raise
        return fail("needs the mcp extra: pip install 'emberpool[mcp]'")
    from emberpool._types import IsolationError
    from emberpool.policy import Policy

    if args.transport != "http" and args.token_file is not None:
        return fail("--token-file applies only to --transport http")
    try:
        policy = Policy.load(_abs(args.policy))
        token = server.read_token(os.environ, args.token_file) if args.transport == "http" else None
        asyncio.run(
            server.serve(policy, transport=args.transport, host=args.host, port=args.port, token=token)
        )
    except (ValueError, server.ServeError) as e:
        return fail(str(e))
    except IsolationError as e:
        return fail(f"cannot start the pool: {e}")
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 0
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "serve":
        try:
            return _serve(args)
        except KeyboardInterrupt:
            return 130
    if args.command == "mcp":
        return _serve_mcp(args)
    try:
        if args.command == "setup":
            asyncio.run(
                _setup.setup(
                    _setup.Layout(_abs(args.dir)), force=args.force, kernel_source=args.kernel,
                    rebuild_templates=args.rebuild_templates,
                )
            )
            print("setup done; next: sudo emberpool check")
            return 0
        if args.command == "check":
            env = dict(os.environ)
            if args.dir is not None:
                env[_settings.CONFIG_ENV] = str(_abs(args.dir) / _settings.CONFIG_NAME)
            if args.prefix:
                env["EMBERPOOL_PREFIX"] = args.prefix
            report = asyncio.run(_setup.check(env))
            for line in report.failures:
                print(line)
            for line in report.warnings:
                print(f"warning: {line}")
            if report.ok:
                print("host OK")
                return 0
            print(f"not ready: {len(report.failures)} problem(s)")
            return 1
        if args.command == "teardown":
            prefix = args.prefix or os.environ.get("EMBERPOOL_PREFIX") or "ep"
            left = asyncio.run(_setup.teardown(_setup.Layout(_abs(args.dir)), prefix))
            for line in left:
                print(f"not removed: {line}")
            if left:
                print("teardown incomplete; remove the items above by their exact names")
                return 1
            print("teardown done")
            return 0
        if args.command == "build-rootfs":
            asyncio.run(_build_rootfs(args.output, args.debug_console))
            return 0
    except _setup.SetupError as e:
        print(f"emberpool {args.command}: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    raise AssertionError(args.command)  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
