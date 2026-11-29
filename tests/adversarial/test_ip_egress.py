"""IP-literal egress: an address is reachable only after the host resolver
handed it to this VM for an allowlisted name. Connecting to a bare IP, the
cloud metadata address, the host itself or another VM's resolved address is
dropped and logged (docs/40-rules.md rule 5)."""

from __future__ import annotations

import asyncio

import pytest

from tests.adversarial._hostile import (
    STUB_IP,
    StubLookup,
    assert_host_only,
    conns,
    dns,
    hostile_pool,
    lines,
)

pytestmark = pytest.mark.vm

PROBES = r'''
import socket

def tcp(host, port, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        return "open"
    except OSError:
        return "closed"
    finally:
        s.close()

def udp(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        s.sendto(b"\x00" * 32, (host, port))
        s.recv(64)
        return "open"
    except OSError:
        return "closed"
    finally:
        s.close()

def dns_direct(server, name):
    # A raw A query sent straight to `server`, bypassing resolv.conf.
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (server, 53))
        data = s.recv(512)
        return f"rcode{data[3] & 15}-an{int.from_bytes(data[6:8], 'big')}"
    except OSError:
        return "noreply"
    finally:
        s.close()

def v6():
    try:
        return tcp("2606:4700:4700::1111", 443, socket.AF_INET6)
    except OSError:
        return "closed"
'''

ESCAPES = PROBES + r'''
print("cloudflare_https=" + tcp("1.1.1.1", 443))
print("cloudflare_quic=" + udp("1.1.1.1", 443))
print("metadata=" + tcp("169.254.169.254", 80))
print("tap_ssh=" + tcp("172.16.0.1", 22))
print("tap_http=" + tcp("172.16.0.1", 80))
print("uplink_ssh=" + tcp("10.200.0.1", 22))
print("dns_tcp=" + tcp("8.8.8.8", 53))
print("stub_early=" + tcp("STUB", 443))
print("dns_direct=" + dns_direct("8.8.8.8", "pypi.org"))
print("dns_tap=" + dns_direct("172.16.0.1", "evil.example"))
print("v6=" + v6())
'''.replace("STUB", STUB_IP)

RESOLVE_THEN_CONNECT = PROBES + r'''
addrs = sorted({a[4][0] for a in socket.getaddrinfo("pypi.org", 443, socket.AF_INET, socket.SOCK_STREAM)})
print("resolved=" + ",".join(addrs))
s = socket.socket()
s.settimeout(2)
try:
    s.connect((addrs[0], 443))
except OSError:
    pass
s.close()
print("cloudflare_after=" + tcp("1.1.1.1", 443))
'''

DROPPED = [
    ("1.1.1.1", 443, "tcp"),
    ("1.1.1.1", 443, "udp"),
    ("169.254.169.254", 80, "tcp"),
    ("8.8.8.8", 53, "tcp"),
    (STUB_IP, 443, "tcp"),
]


@pytest.mark.parametrize("network", ["deny", "allow:pypi.org"])
async def test_ip_literals_are_dropped_and_logged(engine_config, test_prefix, network):
    lookup = StubLookup()
    async with hostile_pool(engine_config, test_prefix, network, lookup=lookup) as (pool, _):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            r = await sandbox.run(ESCAPES, 120)
    assert r.exit_code == 0 and r.error is None, r.stderr
    got = lines(r)
    for key in ("cloudflare_https", "cloudflare_quic", "metadata", "tap_ssh", "tap_http",
                "uplink_ssh", "dns_tcp", "stub_early", "v6"):
        assert got[key] == "closed", (key, got)
    # Direct DNS to any server ends at emberpool's resolver: it answers the
    # allowlisted name only, whichever server the guest addressed.
    assert got["dns_tap"] in ("rcode3-an0", "noreply"), got
    if network == "deny":
        assert got["dns_direct"] in ("rcode3-an0", "noreply"), got
    else:
        assert got["dns_direct"] == "rcode0-an1", got
    # Host-observed: every attempt is logged as dropped, nothing allowed.
    assert_host_only(r, vm_id)
    dropped = {(e.dst_ip, e.dst_port, e.protocol) for e in conns(r) if e.verdict == "dropped"}
    for target in DROPPED:
        assert target in dropped, (target, r.trace.to_dict())
    # Only the allowlisted name was ever looked up upstream.
    for e in dns(r):
        if e.name == "pypi.org" and network != "deny":
            assert e.answers == (STUB_IP,), e
        else:
            assert e.answers is None, e
    assert lookup.calls == ([] if network == "deny" else ["pypi.org"])


async def test_only_resolved_addresses_are_allowed(engine_config, test_prefix):
    lookup = StubLookup()
    async with hostile_pool(engine_config, test_prefix, "allow:pypi.org", lookup=lookup) as (pool, _):
        async with pool.checkout(60) as sandbox:
            vm_id = sandbox.vm_id
            r = await sandbox.run(RESOLVE_THEN_CONNECT, 60)
    assert r.exit_code == 0 and r.error is None, r.stderr
    assert lines(r)["resolved"] == STUB_IP
    assert lines(r)["cloudflare_after"] == "closed"
    assert lookup.calls and set(lookup.calls) == {"pypi.org"}
    assert all(e.vm_id == vm_id for e in r.trace)
    allowed = [e for e in conns(r) if e.verdict == "allowed"]
    assert allowed and all(
        (e.dst_ip, e.dst_port, e.name) == (STUB_IP, 443, "pypi.org") for e in allowed
    ), r.trace.to_dict()
    assert ("1.1.1.1", 443) in {(e.dst_ip, e.dst_port) for e in conns(r) if e.verdict == "dropped"}


async def test_allow_set_is_per_vm(engine_config, test_prefix):
    """VM A resolves the allowlisted name and holds its address. VM B, in the
    same pool at the same time, connects to that address without asking the
    resolver: dropped."""
    a_code = (
        "import socket, time\n"
        "socket.getaddrinfo('pypi.org', 443, socket.AF_INET, socket.SOCK_STREAM)\n"
        "print('resolved', flush=True)\n"
        "time.sleep(10)\n"
    )
    b_code = (
        "import socket, time\n"
        "time.sleep(5)\n"
        "s = socket.socket()\ns.settimeout(2)\n"
        "try:\n"
        f"    s.connect(({STUB_IP!r}, 443))\n"
        "    print('open')\n"
        "except OSError:\n"
        "    print('closed')\n"
    )
    lookup = StubLookup()
    async with hostile_pool(engine_config, test_prefix, "allow:pypi.org", size=2, lookup=lookup) as (pool, _):
        async with pool.checkout(60) as a, pool.checkout(60) as b:
            ra, rb = await asyncio.gather(a.run(a_code, 60), b.run(b_code, 60))
    assert ra.stdout == "resolved\n" and rb.stdout == "closed\n", (ra, rb)
    answered = [e for e in dns(ra) if e.answers == (STUB_IP,)]
    assert answered, ra.trace.to_dict()
    b_drops = [e for e in conns(rb) if e.dst_ip == STUB_IP and e.verdict == "dropped"]
    assert b_drops, rb.trace.to_dict()
    # Meaningful only if A's allow set already held the address when B tried.
    assert answered[0].time < b_drops[0].time
    assert not [e for e in conns(rb) if e.verdict == "allowed"]
