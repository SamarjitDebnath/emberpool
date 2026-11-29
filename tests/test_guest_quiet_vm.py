"""No background traffic in a run's trace: it holds only what the run's code
did. Root and KVM only.

Two sources were found for the multicast DNS (224.0.0.251:5353, ff02::fb:5353)
that showed up as dropped connections in every trace:

- The host. An mDNS responder on the host (systemd-resolved with mDNS on,
  avahi) probes on every new interface, including a VM's host-side veth. The
  kernel loops each multicast copy back through the input hook with that veth
  as the input interface, so emberpool's per-VM chain logs it as the VM's.
  These daemons skip interfaces without IPv6 and the MULTICAST flag.
- The guest image, as noise only: the guest kernel ran IPv6 autoconfiguration
  and joined multicast groups on eth0. The namespace forwards neither IPv6 nor
  multicast, so none of it reached the host, but the image now turns both off.

Needs:
  EMBERPOOL_FC_DIR      directory with `firecracker`, `Image` and the jailer
  EMBERPOOL_TEST_ROOTFS guest image built by scripts/build-rootfs.sh

Runs in a private "<prefix>-e2e" namespace that plays the host's root
namespace (see tests/test_e2e_vm.py), so it neither depends on nor disturbs
the host firewall.
"""

from __future__ import annotations

import json

import pytest

from emberpool import SandboxPool
from emberpool._types import Result
from emberpool._wiring import real_backends
from tests.test_e2e_vm import engine_config, our_netns, private_host, sh  # noqa: F401

pytestmark = pytest.mark.vm

IFF_MULTICAST = 0x1000

# What the guest reports about eth0: no IPv6 address and no MULTICAST flag.
GUEST_NET_CODE = """
v6 = [l.split()[-1] for l in open("/proc/net/if_inet6").read().splitlines()]
flags = int(open("/sys/class/net/eth0/flags").read(), 16)
print("eth0 ipv6:", "eth0" in v6)
print("eth0 multicast:", bool(flags & %d))
print("lo ipv6:", "lo" in v6)
""" % IFF_MULTICAST


async def _deny_runs(engine_config, prefix: str, codes: list[str]) -> list[Result]:  # noqa: F811
    async with private_host(prefix) as host:
        async with real_backends(engine_config, prefix=prefix, table=prefix, nflog_netns=host) as b:
            # Size 2: later runs go to VMs that sat idle in the pool, which is
            # when background traffic would build up.
            async with SandboxPool(2, "deny", **b.pool_kwargs()) as pool:
                results = [await pool.run(code, timeout=60) for code in codes]
            assert b.engine.tracked() == []
    assert await our_netns(prefix) == set()
    return results


async def test_deny_print_has_empty_trace(engine_config, test_prefix):  # noqa: F811
    results = await _deny_runs(engine_config, test_prefix, ["print(1)", "print(1)", GUEST_NET_CODE])
    for r in results:
        assert r.exit_code == 0 and not r.timed_out, r.stderr
        assert list(r.trace) == [], r.trace.to_dict()
    assert [r.stdout for r in results[:2]] == ["1\n", "1\n"]
    assert results[2].stdout == "eth0 ipv6: False\neth0 multicast: False\nlo ipv6: True\n"


async def _host_veths(prefix: str) -> list[dict]:
    links = json.loads(await sh("ip", "-j", "link", "show") or b"[]")
    return [link for link in links if link["ifname"].startswith(f"{prefix}-h")]


@pytest.mark.xfail(
    strict=True,
    reason="needs netpolicy.py: IPv6 and multicast off on the host-side veth (stream H5 report)",
)
async def test_host_veth_gives_mdns_responders_nothing(engine_config, test_prefix):  # noqa: F811
    """The host end of a VM's uplink has no IPv6 and no MULTICAST flag, so a
    host mDNS responder never sends on it and nothing is looped back into
    the VM's chain."""
    async with private_host(test_prefix) as host:
        async with real_backends(
            engine_config, prefix=test_prefix, table=test_prefix, nflog_netns=host
        ) as b:
            async with SandboxPool(1, "deny", **b.pool_kwargs()) as pool:
                async with pool.checkout(60) as sandbox:
                    veths = await _host_veths(test_prefix)
                    v6 = {
                        v["ifname"]: (
                            await sh("sysctl", "-n", f"net.ipv6.conf.{v['ifname']}.disable_ipv6")
                        ).strip()
                        for v in veths
                    }
                    r = await sandbox.run("print(1)", 60)
    assert r.stdout == "1\n"
    assert veths, "no host-side veth found"
    for v in veths:
        assert "MULTICAST" not in v["flags"], v
        assert v6[v["ifname"]] == b"1", v
