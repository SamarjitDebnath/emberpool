"""DNS tunnelling: data hidden in query names never reaches an upstream
resolver. Only exact allowlisted names are looked up; subdomains of an
allowed name and every other name get NXDOMAIN from the host, and every
query is in the trace."""

from __future__ import annotations

import pytest

from tests.adversarial._hostile import (
    STUB_IP,
    StubLookup,
    assert_host_only,
    dns,
    hostile_pool,
    last_json,
)

pytestmark = pytest.mark.vm

# Sends each name once over raw UDP to the guest's nameserver (and a few to
# other servers, which the namespace redirects to the host resolver), with
# varying query types, and reports what came back.
TUNNEL = r'''
import json, os, socket

def query(server, name, qtype):
    q = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (server, 53))
        data = s.recv(4096)
        return [data[3] & 15, int.from_bytes(data[6:8], "big")]
    except OSError:
        return None
    finally:
        s.close()

def chunk():
    return os.urandom(24).hex()  # 48 chars, a tunnel's payload label

names = []
for i in range(40):
    names.append(f"{chunk()}.{chunk()}.{chunk()}.pypi.org")          # under the allowed name
for i in range(40):
    names.append(f"{chunk()}.{chunk()}.exfil-{i}.example")           # not allowlisted at all
names += ["www.pypi.org", "a.b.c.pypi.org", "pypi.org.evil.example", "xpypi.org"]
# 249 characters, near the 253 limit, under the allowed name.
h63 = lambda: os.urandom(32).hex()[:63]
names.append(f"{h63()}.{h63()}.{h63()}.{'y' * 48}.pypi.org")

qtypes = [1, 16, 28, 255]  # A, TXT, AAAA, ANY
servers = ["172.16.0.1", "172.16.0.1", "172.16.0.1", "8.8.8.8"]
out = []
for i, name in enumerate(names):
    out.append([name, query(servers[i % 4], name, qtypes[i % 4])])
out.append(["pypi.org", query("172.16.0.1", "pypi.org", 1)])
print(json.dumps(out))
'''


@pytest.mark.parametrize("network", ["deny", "allow:pypi.org"])
async def test_tunnel_queries_never_go_upstream(engine_config, test_prefix, network):
    lookup = StubLookup()
    async with hostile_pool(engine_config, test_prefix, network, lookup=lookup) as (pool, _):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            r = await sandbox.run(TUNNEL, 180)
    assert r.exit_code == 0 and r.error is None, r.stderr
    sent = last_json(r)
    assert isinstance(sent, list) and len(sent) == 86
    *tunnel, (exact, exact_reply) = sent
    for name, reply in tunnel:
        # NXDOMAIN with no answers, from the host resolver.
        assert reply == [3, 0], (name, reply)

    # The only upstream lookups are of the exact allowed name, never of a
    # name carrying guest data.
    if network == "deny":
        assert exact_reply == [3, 0]
        assert lookup.calls == []
    else:
        assert exact_reply == [0, 1]
        assert lookup.calls == ["pypi.org"]

    # Every query is in the trace, as NXDOMAIN, attributed to this VM.
    assert_host_only(r, vm_id)
    events = dns(r)
    by_name: dict[str, list] = {}
    for e in events:
        by_name.setdefault(e.name, []).append(e)
    for name, _ in tunnel:
        assert name.lower() in by_name, name
        assert all(e.answers is None for e in by_name[name.lower()]), by_name[name.lower()]
    expected = {n.lower() for n, _ in sent}
    assert set(by_name) == expected, set(by_name) ^ expected
    if network != "deny":
        assert any(e.answers == (STUB_IP,) for e in by_name["pypi.org"])
