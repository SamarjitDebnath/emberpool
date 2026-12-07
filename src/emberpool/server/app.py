"""The HTTP adapter: one SandboxPool behind a small authenticated JSON API.

It adds no isolation of its own. Every request goes through
emberpool.service.Executor, so the HTTP server enforces exactly what the
other adapters enforce.

    POST /execute   bearer token required. Body: an ExecRequest object, at
                    most `max_request_bytes` (counted while it is read, before
                    it is decoded). 200 with ExecResponse.to_dict(); 400 with
                    the service's fixed message on a rejected request; 401 on
                    a missing or wrong token; 503 with Retry-After when no VM
                    became free in time; 500 when the host could not run it.
    GET  /health    without an Authorization header: only {"status": "ok"}
                    (200) or {"status": "unavailable"} (503). With a valid
                    bearer token: the same status plus the executor's full
                    readiness report under "report". A wrong token is 401.

The pool is created in the app's lifespan and closed when the app shuts
down. uvicorn serves the app with exactly one worker: a pool belongs to one
process, and its network resources are host-wide.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import re
import stat
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from emberpool._settings import Settings
from emberpool._types import IsolationError
from emberpool.policy import Policy
from emberpool.pool import SandboxPool
from emberpool.service import Busy, ExecRequest, Executor, RequestError, ServiceLimits

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "TOKEN_ENV",
    "create_app",
    "load_token",
    "serve",
    "server_config",
]

DEFAULT_HOST: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8080
TOKEN_ENV: Final = "EMBERPOOL_API_TOKEN"

# A token is 32 to 1024 printable ASCII characters, no spaces.
_TOKEN_RE: Final = re.compile(r"[\x21-\x7e]{32,1024}")
_MAX_TOKEN_FILE: Final = 4096
# Owner a token file must have. Tests running without root replace it.
_TOKEN_OWNER: int = 0
# Longest wait for a request body to arrive.
_BODY_TIMEOUT: Final = 60.0
# Seconds a client is told to wait after a 503.
_RETRY_AFTER: Final = "1"
# Most connections uvicorn serves at once; more get 503 from uvicorn.
_MAX_CONNECTIONS: Final = 128
# Grace for in-flight requests at shutdown, beyond the longest timeout.
_SHUTDOWN_GRACE: Final = 30

log = logging.getLogger("emberpool.server")


# --------------------------------------------------------------------------
# Token
# --------------------------------------------------------------------------


def _check_token(token: object) -> str:
    if not isinstance(token, str) or _TOKEN_RE.fullmatch(token) is None:
        # Never repeat the token, not even part of it.
        raise ValueError("the API token must be 32 to 1024 printable ASCII characters without spaces")
    return token


def _read_token_file(path: Path) -> str:
    where = f"token file {str(path)!r}"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise ValueError(f"cannot open {where}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{where} is not a regular file")
        if st.st_uid != _TOKEN_OWNER or st.st_mode & 0o077:
            raise ValueError(f"{where} must be owned by root with mode 0600")
        if st.st_size > _MAX_TOKEN_FILE:
            raise ValueError(f"{where} is larger than {_MAX_TOKEN_FILE} bytes")
        data = os.read(fd, _MAX_TOKEN_FILE + 1)
    finally:
        os.close(fd)
    if len(data) > _MAX_TOKEN_FILE:
        raise ValueError(f"{where} is larger than {_MAX_TOKEN_FILE} bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(f"{where}: the API token must be printable ASCII") from None
    return text.strip()


def load_token(env: Mapping[str, str], token_file: str | os.PathLike[str] | None) -> str:
    """The bearer token from `token_file` (a regular file owned by root,
    mode 0600, not a symlink) or from EMBERPOOL_API_TOKEN in `env`. Raises
    ValueError when there is none, when both are given, or when it is not
    32 to 1024 printable ASCII characters. Messages never contain the token."""
    from_env = env.get(TOKEN_ENV)
    if token_file is not None and from_env is not None:
        raise ValueError(f"give the API token either in {TOKEN_ENV} or with --token-file, not both")
    if token_file is not None:
        return _check_token(_read_token_file(Path(token_file)))
    if from_env is None or from_env == "":
        raise ValueError(f"no API token: set {TOKEN_ENV} or pass --token-file")
    return _check_token(from_env)


# --------------------------------------------------------------------------
# App
# --------------------------------------------------------------------------


def _error(status: int, error: str, message: str, **extra: Any) -> JSONResponse:
    body: dict[str, Any] = {"error": error, "message": message}
    body.update(extra)
    return JSONResponse(body, status_code=status)


def _unauthorized() -> JSONResponse:
    resp = _error(401, "unauthorized", "a valid bearer token is required")
    resp.headers["WWW-Authenticate"] = "Bearer"
    return resp


def _unavailable() -> JSONResponse:
    resp = _error(503, "unavailable", "the sandbox pool is not ready")
    resp.headers["Retry-After"] = _RETRY_AFTER
    return resp


def _bearer(request: Request) -> bytes | None:
    """The token from the Authorization header, or None when the header is
    absent. A header that is present but not a bearer token gives b""."""
    header = request.headers.get("authorization")
    if header is None:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value:
        return b""
    # Starlette decodes headers as latin-1, so this gives back the raw bytes.
    return value.encode("latin-1", "replace")


async def _read_body(request: Request, limit: int) -> bytes:
    """The body, refused as soon as it is larger than `limit`: from the
    Content-Length header when there is one, else while it streams in."""
    length = request.headers.get("content-length")
    if length is not None and (not length.isdigit() or int(length) > limit):
        raise RequestError("request", "is larger than the server allows")
    chunks: list[bytes] = []
    size = 0
    async with asyncio.timeout(_BODY_TIMEOUT):
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise RequestError("request", "is larger than the server allows")
            chunks.append(chunk)
    return b"".join(chunks)


def create_app(
    policy: Policy,
    token: str,
    *,
    settings: Settings | None = None,
    max_request_bytes: int | None = None,
    _pool_factory: Callable[[], SandboxPool] | None = None,
) -> FastAPI:
    """An ASGI app serving one pool built from `policy` (with `settings` as
    the base settings). The pool starts in the app's lifespan and is closed
    at shutdown; if it cannot start, startup fails. `token` is the bearer
    token every request but an anonymous health check must carry.
    `_pool_factory` is for tests: it returns an unstarted pool."""
    if not isinstance(policy, Policy):
        raise TypeError("policy must be an emberpool.Policy")
    expected = _check_token(token).encode("ascii")
    limit_kwargs: dict[str, Any] = dict(policy.service_limits())
    if max_request_bytes is not None:
        limit_kwargs["max_request_bytes"] = max_request_bytes
    limits = ServiceLimits(**limit_kwargs)
    if settings is not None and not isinstance(settings, Settings):
        raise TypeError("settings must be an emberpool.Settings or None")

    def make_pool() -> SandboxPool:
        if _pool_factory is not None:
            return _pool_factory()
        return SandboxPool(settings=policy.settings(settings), **policy.pool_kwargs())

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        pool = make_pool()
        async with pool:
            app.state.executor = Executor(pool, limits)
            try:
                yield
            finally:
                app.state.executor = None

    app = FastAPI(
        title="emberpool",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.executor = None
    app.state.limits = limits

    def authorized(request: Request) -> bool:
        given = _bearer(request)
        return given is not None and hmac.compare_digest(given, expected)

    @app.post("/execute")
    async def execute(request: Request) -> JSONResponse:
        if not authorized(request):
            return _unauthorized()
        executor: Executor | None = request.app.state.executor
        if executor is None:
            return _unavailable()
        try:
            try:
                body = await _read_body(request, executor.limits.max_request_bytes)
            except TimeoutError:
                return _error(408, "request_timeout", "the request body did not arrive in time")
            # Decoding up to max_request_bytes of JSON is CPU work: off the loop.
            parsed = await asyncio.to_thread(ExecRequest.from_json, body, executor.limits)
            response = await executor.execute(parsed)
        except RequestError as e:
            return _error(400, "bad_request", str(e), field=e.field)
        except Busy as e:
            resp = _error(503, "busy", str(e))
            resp.headers["Retry-After"] = _RETRY_AFTER
            return resp
        except (IsolationError, RuntimeError):
            log.exception("execute failed on the host")
            return _error(500, "server_error", "the server could not run the request")
        return JSONResponse(response.to_dict())

    @app.get("/health")
    async def health(request: Request) -> JSONResponse:
        given = _bearer(request)
        if given is not None and not hmac.compare_digest(given, expected):
            return _unauthorized()
        executor: Executor | None = request.app.state.executor
        report = await executor.ready() if executor is not None else None
        ok = report is not None and report["ready"] is True
        body: dict[str, Any] = {"status": "ok" if ok else "unavailable"}
        if given is not None and report is not None:
            body["report"] = report
        return JSONResponse(body, status_code=200 if ok else 503)

    return app


# --------------------------------------------------------------------------
# Serving
# --------------------------------------------------------------------------


def _check_workers(workers: object, env: Mapping[str, str]) -> None:
    if isinstance(workers, bool) or workers != 1:
        raise ValueError("emberpool serve runs exactly one worker: one pool per process")
    web = env.get("WEB_CONCURRENCY")
    if web is not None and web.strip() != "1":
        raise ValueError("WEB_CONCURRENCY must be unset or 1: emberpool serve runs one worker")


def server_config(app: FastAPI, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> uvicorn.Config:
    """The uvicorn configuration `serve` uses: one worker, lifespan required,
    no proxy headers, no server header."""
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port must be in 0..65535")
    limits = getattr(app.state, "limits", None)
    longest = limits.max_timeout if isinstance(limits, ServiceLimits) else ServiceLimits().max_timeout
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        workers=1,
        loop="asyncio",
        http="h11",
        lifespan="on",
        proxy_headers=False,
        server_header=False,
        limit_concurrency=_MAX_CONNECTIONS,
        timeout_graceful_shutdown=int(longest) + _SHUTDOWN_GRACE,
        log_level="info",
    )


def serve(
    policy: Policy,
    token: str,
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    workers: int = 1,
    settings: Settings | None = None,
) -> int:
    """Run the HTTP server in this process until it is stopped (SIGINT or
    SIGTERM). Returns 0 after a clean stop, 1 if it could not start (the
    pool failed to start, or the port could not be bound). Raises ValueError
    for more than one worker."""
    _check_workers(workers, os.environ)
    app = create_app(policy, token, settings=settings)
    server = uvicorn.Server(server_config(app, host, port))
    try:
        server.run()
    except SystemExit:
        return 1
    return 0 if server.started else 1
