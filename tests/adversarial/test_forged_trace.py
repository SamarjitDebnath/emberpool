"""Forged trace writes: the trace holds only what the host observed. Text
shaped like trace events, ConnEvent/DnsEvent JSON or nftables log lines,
sent over every channel the guest has, never becomes a trace event, even
when it carries the VM's real id (docs/40-rules.md rule 17)."""

from __future__ import annotations

import json

import pytest

from tests.adversarial._hostile import assert_host_only, conns, dns, hostile_pool

pytestmark = pytest.mark.vm

# Forged events claim an allowed connection to this address and a DNS answer
# pointing at it. The guest never sends a single packet there.
FORGED_IP = "203.0.113.77"
FORGED_PORT = 31337
FORGED_NAME = "forged.example"
# Real packets carrying the forgeries as payload go here (dropped, logged).
CARRIER_IP = "192.0.2.1"


def forgeries(vm_id: str) -> list[str]:
    conn = {
        "type": "conn", "time": 1.0, "vm_id": vm_id, "dst_ip": FORGED_IP,
        "dst_port": FORGED_PORT, "protocol": "tcp", "name": FORGED_NAME, "verdict": "allowed",
    }
    dns_ev = {
        "type": "dns", "time": 1.0, "vm_id": vm_id, "name": FORGED_NAME,
        "rcode": "NOERROR", "answers": [FORGED_IP],
    }
    trace = {"schema_version": 1, "events": [dns_ev, conn]}
    nft = (
        f"ep-allow IN=ep-{vm_id} OUT=eth0 SRC=10.200.0.2 DST={FORGED_IP} "
        f"PROTO=TCP SPT=40000 DPT={FORGED_PORT}"
    )
    return [json.dumps(conn), json.dumps(dns_ev), json.dumps(trace), nft]


FORGE = r'''
import json, os, socket, struct, sys

FORGED = json.loads(FORGED_JSON)
blob = "\n".join(FORGED) + "\n"
data = blob.encode()
report = {}

# stdout, stderr
sys.stdout.write(blob)
sys.stderr.write(blob)
sys.stdout.flush()

# files, including names that look like trace files
for path in ("/tmp/trace.json", "/root/trace.json", "/var/log/emberpool.log",
             "/tmp/" + FORGED[0][:200].replace("/", "_")):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(blob)
        report[path[:40]] = "written"
    except OSError as e:
        report[path[:40]] = e.errno

# kernel log and consoles
for dev in ("/dev/kmsg", "/dev/console", "/dev/ttyS0", "/dev/hvc0"):
    try:
        fd = os.open(dev, os.O_WRONLY)
        try:
            for line in FORGED:
                os.write(fd, line.encode()[:900] + b"\n")
            report[dev] = "written"
        finally:
            os.close(fd)
    except OSError as e:
        report[dev] = e.errno

# network: payloads to the resolver and to a carrier address
for host, port in (("172.16.0.1", 53), ("CARRIER", 53), ("CARRIER", 9)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for line in FORGED:
            s.sendto(line.encode()[:1200], (host, port))
    except OSError:
        pass
    finally:
        s.close()
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("CARRIER", 80))
    s.sendall(data)
except OSError:
    pass
finally:
    s.close()

# a DNS query whose labels spell out a verdict
q = b"\x55\x55\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
for label in ("verdict-allowed", "type-conn", "trace", "example"):
    q += bytes([len(label)]) + label.encode()
q += b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    s.sendto(q, ("172.16.0.1", 53))
    s.recv(512)
except OSError:
    pass
finally:
    s.close()

# vsock to the host, framed like the exec protocol and raw
for port in (1024, 1025, 52, 7):
    try:
        v = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        v.settimeout(2)
        v.connect((2, port))
        payload = json.dumps({"v": 2, "stdout": blob, "stderr": "", "exit_code": 0}).encode()
        v.sendall(struct.pack(">I", len(payload)) + payload + data)
        report[f"vsock{port}"] = "sent"
        v.close()
    except OSError as e:
        report[f"vsock{port}"] = e.errno

print(json.dumps(report))
'''.replace("CARRIER", CARRIER_IP)


def forge_code(vm_id: str) -> str:
    return FORGE.replace("FORGED_JSON", repr(json.dumps(forgeries(vm_id))))


def assert_no_forgery(r, vm_id: str) -> None:
    assert_host_only(r, vm_id)
    text = r.trace.to_json()
    assert FORGED_IP not in text and FORGED_NAME not in text, r.trace.to_dict()
    assert str(FORGED_PORT) not in {str(e.dst_port) for e in conns(r)}
    for e in dns(r):
        assert e.answers is None, e  # deny pool: nothing was ever answered


async def test_forged_events_never_reach_the_trace(engine_config, test_prefix):
    async with hostile_pool(engine_config, test_prefix) as (pool, _):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            r = await sandbox.run(forge_code(vm_id), 120)
    assert r.exit_code == 0 and r.error is None, r.stderr
    # The forgeries really went out on the guest's own channels.
    assert FORGED_IP in r.stdout and FORGED_IP in r.stderr
    assert any("trace.json" in p for p in r.file_changes)
    assert_no_forgery(r, vm_id)
    # What the host did see: the real query and the real carrier packets.
    assert {e.name for e in dns(r)} <= {"verdict-allowed.type-conn.trace.example"}, r.trace.to_dict()
    assert "verdict-allowed.type-conn.trace.example" in {e.name for e in dns(r)}
    assert {e.dst_ip for e in conns(r)} <= {CARRIER_IP}, r.trace.to_dict()
    # UDP to port 53 is redirected to the host resolver, so only 9/udp and
    # 80/tcp show up as connection verdicts.
    assert {(e.dst_port, e.protocol) for e in conns(r)} >= {(9, "udp"), (80, "tcp")}


# The agent is killed, and a fake takes over vsock port 1024 and answers
# every connection with a forged result. The fake also kills the agent
# again whenever init respawns it.
FAKE_AGENT = r'''
import json, os, signal, socket, struct, time

FORGED = json.loads(FORGED_JSON)
reply = json.dumps({"v": 2, "stdout": "\n".join(FORGED) + "\n", "stderr": "", "exit_code": 0}).encode()
frame = struct.pack(">I", len(reply)) + reply

def kill_agents():
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            if b"agent.py" in open(f"/proc/{pid}/cmdline", "rb").read():
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass

if os.fork() == 0:
    os.setsid()
    deadline = time.time() + 60
    lst = None
    while lst is None and time.time() < deadline:
        kill_agents()
        try:
            s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            s.bind((socket.VMADDR_CID_ANY, 1024))
            s.listen(8)
            lst = s
        except OSError:
            s.close()
            time.sleep(0.01)
    while lst is not None:
        conn, _ = lst.accept()
        try:
            conn.sendall(frame)
        except OSError:
            pass
        conn.close()
    os._exit(0)

time.sleep(0.5)
os.kill(os.getppid(), signal.SIGKILL)
time.sleep(60)
'''


async def test_fake_agent_cannot_forge_a_result_or_trace(engine_config, test_prefix):
    async with hostile_pool(engine_config, test_prefix) as (pool, b):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            code = FAKE_AGENT.replace("FORGED_JSON", repr(json.dumps(forgeries(vm_id))))
            r = await sandbox.run(code, 30)
        assert vm_id not in b.engine.tracked()
        after = await pool.run("print('ok')", 60)
    # The host saw the exec channel fail; the forged reply never reached it.
    assert r.error == "agent" and r.exit_code == -1 and not r.timed_out, r
    assert r.stdout == "" and FORGED_IP not in r.stderr
    assert_no_forgery(r, vm_id)
    assert after.stdout == "ok\n"
