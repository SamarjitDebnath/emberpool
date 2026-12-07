"""One policy, five ways in: SandboxPool, SyncSandboxPool, the service layer,
the MCP server (stdio, in a subprocess) and the HTTP server (uvicorn on
loopback) all run the same code under the same policy file, and give the same
host-recorded result. Each trace is then exported as hash-chained JSON lines
and verified. Root, KVM and real egress to pypi.org.

The policy allowlists pypi.org and turns file transfer on both ways. The code
reads an input file, writes an output, resolves an allowed and a denied name,
and connects to an allowed and a denied address, so every part of the host's
record is exercised: DNS answers and NXDOMAIN, allowed and dropped verdicts,
and file records both ways.

Runs in the root namespace, since the MCP server is a separate process built
from the policy file alone. It skips when another firewall would drop the
pool's forwarded traffic (the pool refuses to start there) or when the host
cannot resolve pypi.org. Needs the `mcp` and `server` extras. Everything it
creates carries the test prefix and is removed; the test checks that nothing
is left.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from emberpool import Policy, SandboxPool, Settings, SyncSandboxPool, export_jsonl, verify_jsonl
from emberpool._types import Result, Trace
from emberpool._wiring import table_name
from emberpool.service import ExecRequest, ExecResponse, Executor, ServiceLimits
from tests.test_e2e_vm import _vmm_pids, engine_config, our_tables, skip_unless_forward_open  # noqa: F401
from tests.test_sync_vm import our_netns

pytestmark = pytest.mark.vm

TOKEN = "i" * 24 + "0123456789abcdef"  # 40 printable characters
KEY = b"k" * 32
DENIED_IP = "192.0.2.1"  # TEST-NET-1: never an answer for pypi.org

POLICY = """\
schema = 1

[network]
allow = ["pypi.org"]

[pool]
size = 1

[files]
inbound = true
outbound = true

[service]
max_timeout = 120
"""

DATA = b"1 2 3 4 5\n"
FILES = {"data/numbers.txt": DATA}
OUTPUTS = ["sum.txt", "absent.txt"]

CODE = f"""
import pathlib
import socket

total = sum(int(n) for n in pathlib.Path("in/data/numbers.txt").read_bytes().split())
pathlib.Path("out/sum.txt").write_text(f"{{total}}\\n")

def resolve(name):
    try:
        return socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror:
        return None

def connect(ip):
    s = socket.socket()
    s.settimeout(5)
    try:
        s.connect((ip, 443))
        return "ok"
    except OSError:
        return "fail"
    finally:
        s.close()

ip = resolve("pypi.org")
print(total, ip is not None, resolve("example.com") is None, connect(ip), connect({DENIED_IP!r}))
"""
STDOUT = "15 True True ok fail\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# -- what every interface must agree on --------------------------------------------


def trace_shape(trace: dict[str, Any]) -> frozenset[tuple[Any, ...]]:
    """The trace without times, VM ids and the CDN's current addresses: which
    names were answered or refused, and which verdicts went to which kind of
    destination. A set, since retransmitted SYNs may log more than once."""
    answers = {ip for e in trace["events"] if e["type"] == "dns" for ip in e["answers"]}
    shape: set[tuple[Any, ...]] = set()
    for e in trace["events"]:
        if e["type"] == "dns":
            shape.add(("dns", e["name"], e["rcode"]))
        else:
            dst = "answer" if e["dst_ip"] in answers else e["dst_ip"]
            shape.add(("conn", e["name"], dst, e["dst_port"], e["protocol"], e["verdict"]))
    return frozenset(shape)


EXPECTED_TRACE = frozenset({
    ("dns", "pypi.org", "NOERROR"),
    ("dns", "example.com", "NXDOMAIN"),
    ("conn", "pypi.org", "answer", 443, "tcp", "allowed"),
    ("conn", None, DENIED_IP, 443, "tcp", "dropped"),
})

EXPECTED_HOST = {
    "timed_out": False,
    "error": None,
    "trace_complete": True,
    "files_in": [{"path": "data/numbers.txt", "size": len(DATA), "sha256": _sha(DATA)}],
    "files_out": [{"path": "sum.txt", "size": 3, "sha256": _sha(b"15\n")}],
    "outputs_refused": {"absent.txt": "missing"},
}
EXPECTED_GUEST = {"stdout": STDOUT, "stderr": "", "exit_code": 0, "outputs": {"sum.txt": b64(b"15\n")}}


def check(via: str, d: dict[str, Any]) -> frozenset[tuple[Any, ...]]:
    """Assert one interface's result dict; return its trace shape."""
    host = {k: v for k, v in d["host"].items() if k != "trace"}
    assert host == EXPECTED_HOST, (via, d)
    assert d["guest"] == EXPECTED_GUEST, (via, d)
    assert "/tmp/ep-run/out/sum.txt" in d["advisory"]["file_changes"], (via, d)
    trace = d["host"]["trace"]
    assert trace["complete"] is True
    times = [e["time"] for e in trace["events"]]
    assert times == sorted(times), via
    assert len({e["vm_id"] for e in trace["events"]}) == 1, via
    shape = trace_shape(trace)
    assert shape == EXPECTED_TRACE, (via, trace)

    # The exported trace verifies, and an edit or a wrong key does not.
    exported = export_jsonl(Trace.from_json(json.dumps(trace)), run_id=f"int-{via}", key=KEY)
    v = verify_jsonl(exported, run_id=f"int-{via}", key=KEY)
    assert (v.ok, v.count, v.complete, v.reason) == (True, len(trace["events"]), True, "ok"), v
    assert not verify_jsonl(exported, run_id=f"int-{via}", key=b"x" * 32).ok
    tampered = exported.replace('"verdict":"dropped"', '"verdict":"allowed"', 1)
    assert tampered != exported
    assert not verify_jsonl(tampered, run_id=f"int-{via}", key=KEY).ok
    return shape


def as_dict(r: Result) -> dict[str, Any]:
    return ExecResponse(r).to_dict()


# -- the five interfaces ---------------------------------------------------------


async def via_library(policy: Policy, settings: Settings) -> dict[str, dict[str, Any]]:
    """SandboxPool.run, then the service layer's Executor on the same pool."""
    limits = ServiceLimits(**policy.service_limits())
    async with SandboxPool(settings=policy.settings(settings), **policy.pool_kwargs()) as pool:
        r = await pool.run(CODE, 120, files=FILES, outputs=OUTPUTS)
        request = ExecRequest.parse(
            {"code": CODE, "timeout": 120, "files": {p: b64(d) for p, d in FILES.items()}, "outputs": OUTPUTS},
            limits,
        )
        service = await Executor(pool, limits).execute(request)
        engine = pool._engine
    assert engine.tracked() == []  # type: ignore[attr-defined]
    return {"pool": as_dict(r), "service": service.to_dict()}


def via_sync(policy: Policy, settings: Settings) -> dict[str, Any]:
    with SyncSandboxPool(settings=policy.settings(settings), **policy.pool_kwargs()) as p:
        r = p.run(CODE, 120, files=FILES, outputs=OUTPUTS)
        engine = p._pool._engine
    assert engine.tracked() == []  # type: ignore[attr-defined]
    assert [t for t in threading.enumerate() if t.name == "emberpool-sync"] == []
    return as_dict(r)


def via_http(policy: Policy, settings: Settings, prefix: str) -> dict[str, Any]:
    import httpx
    import uvicorn

    from emberpool.server import app as srv

    app = srv.create_app(policy, TOKEN, settings=settings)
    server = uvicorn.Server(srv.server_config(app, "127.0.0.1", 0))
    t = threading.Thread(target=server.run, name=f"{prefix}-uvicorn")
    t.start()
    try:
        deadline = time.monotonic() + 300
        while not server.started:
            assert t.is_alive() and time.monotonic() < deadline, "server did not start"
            time.sleep(0.1)
        port = server.servers[0].sockets[0].getsockname()[1]
        body = {"code": CODE, "timeout": 120, "files": {p: b64(d) for p, d in FILES.items()}, "outputs": OUTPUTS}
        r = httpx.post(
            f"http://127.0.0.1:{port}/execute",
            json=body,
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=150,
        )
        assert r.status_code == 200, r.text
        return r.json()
    finally:
        server.should_exit = True
        t.join(180)
        assert not t.is_alive()
        assert app.state.executor is None


async def via_mcp(policy_file: Path, settings: Settings, errlog: Path) -> dict[str, Any]:
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters, stdio_client

    env = {
        "EMBERPOOL_FIRECRACKER": str(settings.firecracker),
        "EMBERPOOL_JAILER": str(settings.jailer),
        "EMBERPOOL_KERNEL": str(settings.kernel),
        "EMBERPOOL_ROOTFS": str(settings.rootfs),
        "EMBERPOOL_JAIL_BASE": str(settings.jail_base),
        "EMBERPOOL_JAIL_UID": str(settings.jail_uid),
        "EMBERPOOL_JAIL_GID": str(settings.jail_gid),
        "EMBERPOOL_PREFIX": str(settings.prefix),
        "EMBERPOOL_TEMPLATE_DIR": str(settings.template_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "emberpool.cli", "mcp", "--policy", str(policy_file)],
        env=env,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    args = {"code": CODE, "timeout": 120, "files": {p: b64(d) for p, d in FILES.items()}, "outputs": OUTPUTS}
    try:
        with errlog.open("w") as err:
            async with Client(stdio_client(params, errlog=err), read_timeout_seconds=300) as client:
                res = await client.call_tool("execute_python", args)
                assert res.is_error is False, res.content[0].text
                d = res.structured_content
                assert json.loads(res.content[0].text) == d
    except BaseException as e:
        raise AssertionError(f"server stderr:\n{errlog.read_text()}") from e
    assert "Traceback" not in errlog.read_text(), errlog.read_text()
    return d


# -- the test ----------------------------------------------------------------------


def _host_resolves(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM))
    except OSError:
        return False


def test_one_policy_five_interfaces(engine_config, test_prefix, tmp_path):  # noqa: F811
    pytest.importorskip("mcp", reason="needs the mcp extra (emberpool[mcp])")
    pytest.importorskip("fastapi", reason="needs the server extra (emberpool[server])")
    pytest.importorskip("uvicorn", reason="needs the server extra (emberpool[server])")
    asyncio.run(skip_unless_forward_open(test_prefix, table_name(test_prefix)))
    if not _host_resolves("pypi.org"):
        pytest.skip("real egress unavailable: the host cannot resolve pypi.org")

    jail = engine_config.jailer
    settings = Settings(
        # Saved templates next to the jails: built by the first pool, loaded
        # by the rest, removed with the jails.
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
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(POLICY)
    policy_file.chmod(0o600)
    policy = Policy.load(policy_file)
    assert str(policy.network) == "allow:pypi.org" and policy.files is not None

    assert our_netns(test_prefix) == set()
    results = asyncio.run(via_library(policy, settings))
    results["sync"] = via_sync(policy, settings)
    results["http"] = via_http(policy, settings, test_prefix)
    results["mcp"] = asyncio.run(via_mcp(policy_file, settings, tmp_path / "mcp.err"))

    shapes = {via: check(via, d) for via, d in results.items()}
    assert set(shapes) == {"pool", "service", "sync", "http", "mcp"}
    assert len(set(shapes.values())) == 1, shapes
    # Five runs, five VMs.
    vms = [{e["vm_id"] for e in d["host"]["trace"]["events"]} for d in results.values()]
    assert len(set().union(*vms)) == 5

    # Nothing left behind.
    assert our_netns(test_prefix) == set()
    assert asyncio.run(our_tables(test_prefix)) == []
    jail_dir = jail.chroot_base / jail.exec_name
    assert not jail_dir.is_dir() or list(jail_dir.iterdir()) == []
    assert _vmm_pids(set().union(*vms)) == []
    assert list(Path("/tmp").glob(f"fc-{test_prefix}-*.sock")) == []
