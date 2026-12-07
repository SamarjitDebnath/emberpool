"""The HTTP adapter (emberpool.server) on the in-memory fakes. No real VMs.

Needs the `server` extra (fastapi, uvicorn); the tests that use it skip
without it. The import-isolation and CLI refusal tests run either way.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from emberpool import cli
from emberpool._types import ExecResult, FilePolicy, IsolationError
from emberpool.policy import Policy
from emberpool.pool import SandboxPool
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy
from tests.test_e2e_vm import engine_config  # noqa: F401  (fixture for the vm test)

TOKEN = "t" * 40
OTHER = "u" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}
POLICY = Policy.parse("schema = 1\n[pool]\nsize = 1\n")
MARKER = "zq-marker-91"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@pytest.fixture
def srv():
    pytest.importorskip("fastapi")
    pytest.importorskip("uvicorn")
    from emberpool.server import app as srv

    return srv


class Parts:
    def __init__(self, tmp: Path, prefix: str) -> None:
        self.eng = FakeEngine()
        self.net = FakeNetPolicy(prefix=prefix)
        self.ex = FakeExecClient()
        self.tmp = tmp
        self.files: FilePolicy | None = None
        self.pools: list[SandboxPool] = []

    def pool(self) -> SandboxPool:
        p = SandboxPool(
            1, files=self.files, _engine=self.eng, _netpolicy=self.net, _exec=self.ex, _workdir=self.tmp
        )
        self.pools.append(p)
        return p

    def clean(self) -> None:
        assert self.eng.leaks() == []
        assert self.net.leaks() == []
        assert all(not p.is_open for p in self.pools)


@pytest.fixture
def parts(tmp_path: Path, test_prefix: str) -> Parts:
    return Parts(tmp_path, test_prefix)


@pytest.fixture
def make_client(srv, parts):
    from fastapi.testclient import TestClient

    opened = []

    def make(**kw):
        app = srv.create_app(POLICY, TOKEN, _pool_factory=parts.pool, **kw)
        c = TestClient(app, raise_server_exceptions=False)
        c.__enter__()
        opened.append(c)
        return c

    yield make
    for c in opened:
        c.__exit__(None, None, None)
    parts.clean()


@pytest.fixture
def client(make_client):
    return make_client()


# -- import isolation ------------------------------------------------------------


def test_import_emberpool_does_not_import_fastapi():
    code = (
        "import sys, emberpool, emberpool.cli, emberpool.service\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
        "{'fastapi', 'starlette', 'uvicorn', 'pydantic', 'emberpool.server'} "
        "or m.startswith('emberpool.server'))\n"
        "assert not bad, bad\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


# -- auth --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": f"Bearer {OTHER}"},
        {"Authorization": f"Bearer {TOKEN[:-1]}"},
        {"Authorization": f"Bearer {TOKEN}x"},
        {"Authorization": f"Basic {TOKEN}"},
        {"Authorization": TOKEN},
        {"Authorization": "Bearer "},
        {"Authorization": f"Bearer {TOKEN[:-1]}\xe9".encode("latin-1")},
    ],
)
def test_execute_needs_the_right_token(client, parts, headers):
    r = client.post("/execute", json={"code": "print(1)"}, headers=headers)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.json() == {"error": "unauthorized", "message": "a valid bearer token is required"}
    assert TOKEN not in r.text
    assert parts.ex.calls == []


def test_execute_with_the_right_token(client, parts):
    r = client.post("/execute", json={"code": "print(1)"}, headers={"authorization": f"bearer {TOKEN}"})
    assert r.status_code == 200
    body = r.json()
    assert body["guest"]["stdout"] == "ran: print(1)\n"
    assert body["host"]["error"] is None
    assert [c[1] for c in parts.ex.calls] == ["print(1)"]


def test_bad_token_is_checked_before_the_body_is_read(client, parts):
    r = client.post("/execute", content=b"x" * (20 * 1024 * 1024), headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
    assert parts.ex.calls == []


# -- body size ---------------------------------------------------------------------


def test_body_size_is_checked_before_parsing(make_client, parts):
    c = make_client(max_request_bytes=1024)
    # Not JSON, but larger than the limit: the size is what is reported.
    r = c.post("/execute", content=b"{" * 2000, headers=AUTH)
    assert r.status_code == 400
    assert r.json() == {
        "error": "bad_request",
        "message": "request: is larger than the server allows",
        "field": "request",
    }
    assert parts.ex.calls == []


def test_body_size_is_checked_while_streaming(make_client, parts):
    c = make_client(max_request_bytes=1024)

    def chunks():
        for _ in range(10):
            yield b"{" * 200

    r = c.post("/execute", content=chunks(), headers=AUTH)  # chunked, no Content-Length
    assert r.status_code == 400
    assert r.json()["message"] == "request: is larger than the server allows"
    assert parts.ex.calls == []


def test_body_at_the_limit_is_accepted(make_client, parts):
    c = make_client(max_request_bytes=1024)
    body = json.dumps({"code": "#" * 1000}).encode()
    body += b" " * (1024 - len(body))
    assert len(body) == 1024
    r = c.post("/execute", content=body, headers=AUTH)
    assert r.status_code == 200


def test_lying_content_length_is_refused(make_client, parts):
    c = make_client(max_request_bytes=1024)
    r = c.post("/execute", content=b"{}", headers={**AUTH, "Content-Length": "999999"})
    assert r.status_code == 400
    assert parts.ex.calls == []


# -- every 400 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, field",
    [
        (b"", "request"),
        (b"not json " + MARKER.encode(), "request"),
        (b'"' + MARKER.encode() + b"\xff\xfe\"", "request"),
        (b'{"code": NaN}', "request"),
        (b'{"code": "a", "code": "' + MARKER.encode() + b'"}', "request"),
        (b"[1, 2]", "request"),
        (b"[" * 100_000 + b"]" * 100_000, "request"),
        (json.dumps({"code": "a", MARKER: 1}).encode(), "request"),
        (json.dumps({"timeout": 1}).encode(), "code"),
        (json.dumps({"code": 5}).encode(), "code"),
        (json.dumps({"code": "a" * (1024 * 1024 + 1)}).encode(), "code"),
        (json.dumps({"code": "a", "timeout": True}).encode(), "timeout"),
        (json.dumps({"code": "a", "timeout": 0}).encode(), "timeout"),
        (json.dumps({"code": "a", "timeout": 301}).encode(), "timeout"),
        (json.dumps({"code": "a", "timeout": MARKER}).encode(), "timeout"),
        (json.dumps({"code": "a", "files": [MARKER]}).encode(), "files"),
        (json.dumps({"code": "a", "files": {"../" + MARKER: b64(b"x")}}).encode(), "files"),
        (json.dumps({"code": "a", "files": {"a.txt": MARKER + "!"}}).encode(), "files"),
        (json.dumps({"code": "a", "files": {"a.txt": "eA="}}).encode(), "files"),
        (json.dumps({"code": "a", "outputs": MARKER}).encode(), "outputs"),
        (json.dumps({"code": "a", "outputs": ["/etc/" + MARKER]}).encode(), "outputs"),
        (json.dumps({"code": "a", "outputs": ["a", "a"]}).encode(), "outputs"),
        # Well formed, but this server has no file transfer (executor check).
        (json.dumps({"code": "a", "files": {"a.txt": b64(b"x")}}).encode(), "files"),
        (json.dumps({"code": "a", "outputs": ["a.txt"]}).encode(), "outputs"),
    ],
)
def test_bad_requests_get_400_with_a_fixed_message(client, parts, body, field):
    r = client.post("/execute", content=body, headers={**AUTH, "Content-Type": "application/json"})
    assert r.status_code == 400, r.text
    got = r.json()
    assert set(got) == {"error", "message", "field"}
    assert got["error"] == "bad_request"
    assert got["field"] == field
    assert got["message"].startswith(f"{field}: ")
    assert MARKER not in r.text
    assert parts.ex.calls == []


def test_file_limits_from_the_pool_policy(make_client, parts):
    parts.files = FilePolicy(inbound=True, outbound=True, max_files=1)
    c = make_client()
    two = {"a.txt": b64(b"1"), "b.txt": b64(b"2")}
    r = c.post("/execute", json={"code": "a", "files": two}, headers=AUTH)
    assert (r.status_code, r.json()["field"]) == (400, "files")
    r = c.post("/execute", json={"code": "a", "files": {"a.txt": b64(b"1")}}, headers=AUTH)
    assert r.status_code == 200
    assert r.json()["host"]["files_in"][0]["path"] == "a.txt"
    assert parts.ex.files[-1] == {"a.txt": b"1"}


def test_policy_service_limits_are_used(srv, parts):
    from fastapi.testclient import TestClient

    policy = Policy.parse("schema = 1\n[pool]\nsize = 1\n[service]\nmax_timeout = 5\nmax_code_bytes = 10\n")
    app = srv.create_app(policy, TOKEN, _pool_factory=parts.pool)
    with TestClient(app) as c:
        assert c.post("/execute", json={"code": "a" * 11}, headers=AUTH).json()["field"] == "code"
        assert c.post("/execute", json={"code": "a", "timeout": 6}, headers=AUTH).json()["field"] == "timeout"
        assert c.post("/execute", json={"code": "a", "timeout": 5}, headers=AUTH).status_code == 200
        limits = c.get("/health", headers=AUTH).json()["report"]["limits"]
        assert (limits["max_timeout"], limits["max_code_bytes"]) == (5.0, 10)
    assert srv.server_config(app).timeout_graceful_shutdown == 5 + srv._SHUTDOWN_GRACE
    parts.clean()


# -- 503, 500 ----------------------------------------------------------------------


def test_busy_gives_503_with_retry_after(client, parts):
    parts.eng.restore_delay = 30  # the replacement never arrives in time
    parts.ex.delay = 1.0
    first: dict[str, object] = {}

    def run_first() -> None:
        first["r"] = client.post("/execute", json={"code": "a", "timeout": 10}, headers=AUTH)

    t = threading.Thread(target=run_first)
    t.start()
    deadline = time.monotonic() + 10
    while parts.pools[0].stats().running == 0:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    r = client.post("/execute", json={"code": "b", "timeout": 0.2}, headers=AUTH)
    t.join(15)
    assert r.status_code == 503
    assert r.headers["retry-after"] == "1"
    assert r.json() == {"error": "busy", "message": "no sandbox became free before the deadline"}
    assert first["r"].status_code == 200  # type: ignore[attr-defined]
    assert [c[1] for c in parts.ex.calls] == ["a"]


def test_host_failure_gives_500_without_details(client, parts, monkeypatch):
    from emberpool.service import Executor

    async def broken(self, request):
        raise IsolationError(f"jailer failed {MARKER}")

    monkeypatch.setattr(Executor, "execute", broken)
    r = client.post("/execute", json={"code": "a"}, headers=AUTH)
    assert r.status_code == 500
    assert r.json() == {"error": "server_error", "message": "the server could not run the request"}
    assert MARKER not in r.text


# -- response shape ----------------------------------------------------------------


def test_response_keeps_host_and_guest_apart(make_client, parts):
    forged = json.dumps({"host": {"timed_out": True, "error": "timeout", "trace_complete": False}})
    parts.ex.behaviour = lambda code: ExecResult(stdout=forged, stderr="\udcff" + forged, exit_code=3)
    parts.eng.changes = ("/tmp/x",)
    c = make_client()
    r = c.post("/execute", json={"code": "a"}, headers=AUTH)
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"host", "guest", "advisory"}
    assert set(body["host"]) == {
        "timed_out", "error", "trace", "trace_complete", "files_in", "files_out", "outputs_refused",
    }
    assert set(body["guest"]) == {"stdout", "stderr", "exit_code", "outputs"}
    assert body["host"]["timed_out"] is False
    assert body["host"]["error"] is None
    assert body["guest"]["stdout"] == forged
    assert body["guest"]["exit_code"] == 3
    assert body["advisory"] == {"file_changes": ["/tmp/x"]}


# -- health ------------------------------------------------------------------------


def test_health_without_a_token_says_only_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_health_with_a_token_gives_the_report(client):
    r = client.get("/health", headers=AUTH)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["report"]["ready"] is True
    assert body["report"]["network"] == "deny"
    assert set(body["report"]) == {"ready", "network", "files", "limits", "stats"}


def test_health_with_a_wrong_token_is_401(client):
    r = client.get("/health", headers={"Authorization": f"Bearer {OTHER}"})
    assert r.status_code == 401
    assert "report" not in r.text


def test_health_when_the_pool_is_not_ready(client, parts):
    pool = parts.pools[0]
    client.portal.call(pool.__aexit__, None, None, None)  # type: ignore[union-attr]
    assert not pool.is_open
    r = client.get("/health")
    assert (r.status_code, r.json()) == (503, {"status": "unavailable"})
    r = client.get("/health", headers=AUTH)
    assert r.status_code == 503 and r.json()["report"]["ready"] is False
    # A closed pool is a server fault, not a client error.
    r = client.post("/execute", json={"code": "a"}, headers=AUTH)
    assert r.status_code == 500


def test_no_docs_or_schema_endpoints(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
    assert client.get("/execute", headers=AUTH).status_code == 405


# -- lifespan ----------------------------------------------------------------------


def test_pool_lives_in_the_lifespan(srv, parts):
    from fastapi.testclient import TestClient

    app = srv.create_app(POLICY, TOKEN, _pool_factory=parts.pool)
    assert parts.pools == []  # nothing starts before the app does
    with TestClient(app) as c:
        assert parts.pools[0].is_open
        assert c.post("/execute", json={"code": "a"}, headers=AUTH).status_code == 200
    assert not parts.pools[0].is_open
    assert app.state.executor is None
    parts.clean()


def test_startup_fails_closed_when_the_pool_cannot_start(srv, parts):
    from fastapi.testclient import TestClient

    parts.eng.fail_build = True
    app = srv.create_app(POLICY, TOKEN, _pool_factory=parts.pool)
    with pytest.raises(IsolationError):
        with TestClient(app):
            pass  # pragma: no cover
    assert app.state.executor is None
    parts.clean()


def test_create_app_checks_its_arguments(srv):
    with pytest.raises(ValueError) as info:
        srv.create_app(POLICY, "short")
    assert "short" not in str(info.value)
    with pytest.raises(ValueError):
        srv.create_app(POLICY, "t" * 39 + " ")
    with pytest.raises(TypeError):
        srv.create_app("schema = 1", TOKEN)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        srv.create_app(POLICY, TOKEN, settings="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        srv.create_app(POLICY, TOKEN, max_request_bytes=0)


# -- serving -----------------------------------------------------------------------


def test_server_config_is_one_worker_on_loopback(srv, parts):
    app = srv.create_app(POLICY, TOKEN, _pool_factory=parts.pool)
    cfg = srv.server_config(app)
    assert (cfg.host, cfg.port, cfg.workers, cfg.lifespan) == ("127.0.0.1", 8080, 1, "on")
    assert cfg.proxy_headers is False and cfg.server_header is False
    with pytest.raises(ValueError):
        srv.server_config(app, port=70000)


def test_serve_refuses_more_than_one_worker(srv, monkeypatch):
    for workers in (0, 2, True):
        with pytest.raises(ValueError, match="one worker"):
            srv.serve(POLICY, TOKEN, workers=workers)
    monkeypatch.setenv("WEB_CONCURRENCY", "4")
    with pytest.raises(ValueError, match="WEB_CONCURRENCY"):
        srv.serve(POLICY, TOKEN)


def test_serve_returns_1_when_startup_fails(srv, monkeypatch):
    import uvicorn

    def run(self):
        raise SystemExit(3)

    monkeypatch.setattr(uvicorn.Server, "run", run)
    assert srv.serve(POLICY, TOKEN) == 1


# -- token loading -----------------------------------------------------------------


def write_token(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text)
    os.chmod(path, mode)
    return path


@pytest.fixture
def own_files(srv, monkeypatch):
    """Token files the test writes are owned by this (non-root) user."""
    monkeypatch.setattr(srv, "_TOKEN_OWNER", os.geteuid())
    return srv


def test_token_from_env(srv):
    assert srv.load_token({"EMBERPOOL_API_TOKEN": TOKEN}, None) == TOKEN


def test_token_from_file(own_files, tmp_path):
    f = write_token(tmp_path / "tok", TOKEN + "\n")
    assert own_files.load_token({}, f) == TOKEN


@pytest.mark.parametrize(
    "env, why",
    [
        ({}, "no API token"),
        ({"EMBERPOOL_API_TOKEN": ""}, "no API token"),
        ({"EMBERPOOL_API_TOKEN": "x" * 31}, "32 to 1024"),
        ({"EMBERPOOL_API_TOKEN": "x" * 1025}, "32 to 1024"),
        ({"EMBERPOOL_API_TOKEN": "x" * 20 + " " + "x" * 20}, "32 to 1024"),
        ({"EMBERPOOL_API_TOKEN": "é" * 40}, "32 to 1024"),
    ],
)
def test_bad_env_tokens_are_refused(srv, env, why):
    with pytest.raises(ValueError, match=why) as info:
        srv.load_token(env, None)
    value = env.get("EMBERPOOL_API_TOKEN")
    if value:
        assert value not in str(info.value)


def test_bad_token_files_are_refused(own_files, tmp_path):
    srv = own_files
    with pytest.raises(ValueError, match="0600"):
        srv.load_token({}, write_token(tmp_path / "a", TOKEN, 0o640))
    with pytest.raises(ValueError, match="0600"):
        srv.load_token({}, write_token(tmp_path / "b", TOKEN, 0o604))
    link = tmp_path / "link"
    link.symlink_to(write_token(tmp_path / "c", TOKEN))
    with pytest.raises(ValueError, match="cannot open"):
        srv.load_token({}, link)
    with pytest.raises(ValueError, match="cannot open"):
        srv.load_token({}, tmp_path / "missing")
    with pytest.raises(ValueError, match="not a regular file"):
        srv.load_token({}, tmp_path)
    with pytest.raises(ValueError, match="larger"):
        srv.load_token({}, write_token(tmp_path / "d", "x" * 5000))
    with pytest.raises(ValueError, match="32 to 1024"):
        srv.load_token({}, write_token(tmp_path / "e", "short"))
    with pytest.raises(ValueError, match="not both"):
        srv.load_token({"EMBERPOOL_API_TOKEN": TOKEN}, write_token(tmp_path / "f", TOKEN))


def test_token_file_must_be_owned_by_root(srv, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("running as root: every file written here is root-owned")
    with pytest.raises(ValueError, match="owned by root"):
        srv.load_token({}, write_token(tmp_path / "tok", TOKEN))


# -- the serve subcommand ----------------------------------------------------------


@pytest.fixture
def policy_file(tmp_path: Path) -> Path:
    p = tmp_path / "policy.toml"
    p.write_text("schema = 1\n[pool]\nsize = 1\n")
    os.chmod(p, 0o600)
    return p


def test_cli_serve_refuses_without_a_token(srv, policy_file, monkeypatch, capsys):
    monkeypatch.delenv("EMBERPOOL_API_TOKEN", raising=False)
    monkeypatch.setattr(srv, "serve", lambda *a, **k: pytest.fail("served without a token"))
    assert cli.main(["serve", "--policy", str(policy_file)]) == 1
    assert "no API token" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["--workers", "2"], ["--workers", "0"], ["--port", "0"], ["--port", "70000"]])
def test_cli_serve_refuses_bad_arguments(policy_file, monkeypatch, capsys, argv):
    monkeypatch.setenv("EMBERPOOL_API_TOKEN", TOKEN)
    assert cli.main(["serve", "--policy", str(policy_file), *argv]) == 2
    err = capsys.readouterr().err
    assert err.startswith("emberpool serve: ")
    assert TOKEN not in err


def test_cli_serve_refuses_web_concurrency(policy_file, monkeypatch, capsys):
    monkeypatch.setenv("EMBERPOOL_API_TOKEN", TOKEN)
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    assert cli.main(["serve", "--policy", str(policy_file)]) == 2
    assert "one pool per process" in capsys.readouterr().err


def test_cli_serve_refuses_a_bad_policy(srv, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("EMBERPOOL_API_TOKEN", TOKEN)
    p = tmp_path / "policy.toml"
    p.write_text("schema = 1\n[pool]\nsize = 1\nbogus = 2\n")
    os.chmod(p, 0o600)
    monkeypatch.setattr(srv, "serve", lambda *a, **k: pytest.fail("served a bad policy"))
    assert cli.main(["serve", "--policy", str(p)]) == 1
    assert "bogus" in capsys.readouterr().err


def test_cli_serve_starts_with_defaults_and_hides_the_token(srv, policy_file, monkeypatch):
    monkeypatch.setenv("EMBERPOOL_API_TOKEN", TOKEN)
    seen: dict[str, object] = {}

    def fake_serve(policy, token, *, host, port):
        seen.update(policy=policy, token=token, host=host, port=port)
        seen["env"] = os.environ.get("EMBERPOOL_API_TOKEN")
        return 0

    monkeypatch.setattr(srv, "serve", fake_serve)
    assert cli.main(["serve", "--policy", str(policy_file)]) == 0
    assert seen["token"] == TOKEN
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 8080)
    assert isinstance(seen["policy"], Policy) and seen["policy"].size == 1
    assert seen["env"] is None  # no child process inherits the token


def test_cli_serve_with_a_token_file(own_files, policy_file, tmp_path, monkeypatch):
    monkeypatch.delenv("EMBERPOOL_API_TOKEN", raising=False)
    f = write_token(tmp_path / "tok", TOKEN + "\n")
    seen: dict[str, object] = {}
    monkeypatch.setattr(own_files, "serve", lambda policy, token, **kw: seen.update(token=token, **kw) or 0)
    argv = ["serve", "--policy", str(policy_file), "--token-file", str(f), "--host", "::1", "--port", "9000"]
    assert cli.main(argv) == 0
    assert seen == {"token": TOKEN, "host": "::1", "port": 9000}


def test_cli_serve_without_the_extra(policy_file, monkeypatch, capsys):
    monkeypatch.setenv("EMBERPOOL_API_TOKEN", TOKEN)
    for name in list(sys.modules):
        if name == "emberpool.server" or name.startswith("emberpool.server."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "fastapi", None)  # import fastapi -> ModuleNotFoundError
    monkeypatch.delattr("emberpool.server", raising=False)
    assert cli.main(["serve", "--policy", str(policy_file)]) == 1
    assert "emberpool[server]" in capsys.readouterr().err


# -- a real pool (root and KVM) ----------------------------------------------------


@pytest.mark.vm
def test_serve_a_real_pool_on_loopback(srv, engine_config, test_prefix):  # noqa: F811
    """One POST /execute against a real pool, served by uvicorn on 127.0.0.1
    inside a private namespace that plays the host, then a clean shutdown."""
    import httpx
    import uvicorn

    from emberpool import Settings
    from tests.test_sync_vm import our_netns, private_host

    jail = engine_config.jailer
    settings = Settings(
        template_dir=jail.chroot_base.parent / "templates",
        firecracker=jail.firecracker_bin,
        jailer=jail.jailer_bin,
        kernel=engine_config.kernel_path,
        rootfs=engine_config.rootfs_path,
        jail_base=jail.chroot_base,
        jail_uid=jail.uid,
        jail_gid=jail.gid,
        prefix=test_prefix,
    )
    assert our_netns(test_prefix) == set()
    with private_host(test_prefix) as host:
        app = srv.create_app(POLICY, TOKEN, settings=settings)
        server = uvicorn.Server(srv.server_config(app, "127.0.0.1", 0))
        # Created from this thread, so it runs in the private namespace.
        t = threading.Thread(target=server.run, name=f"{test_prefix}-uvicorn")
        t.start()
        try:
            deadline = time.monotonic() + 180
            while not server.started:
                assert t.is_alive() and time.monotonic() < deadline, "server did not start"
                time.sleep(0.1)
            port = server.servers[0].sockets[0].getsockname()[1]
            base = f"http://127.0.0.1:{port}"
            assert httpx.get(f"{base}/health", timeout=10).json() == {"status": "ok"}
            assert httpx.post(f"{base}/execute", json={"code": "1"}, timeout=10).status_code == 401
            r = httpx.post(
                f"{base}/execute", json={"code": "print(1)", "timeout": 120}, headers=AUTH, timeout=150
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert (body["guest"]["stdout"], body["guest"]["exit_code"]) == ("1\n", 0)
            assert body["host"]["error"] is None and body["host"]["trace_complete"] is True
        finally:
            server.should_exit = True
            t.join(120)
        assert not t.is_alive()
        assert app.state.executor is None
        assert our_netns(test_prefix) == {host}
    assert our_netns(test_prefix) == set()
