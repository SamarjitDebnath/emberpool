"""A short tour: two sandboxed runs and the network trace the host recorded.

The pool allows one domain, pypi.org. The first run fetches it. The second
tries example.com, then a raw IP address that skips DNS. Both are blocked, and
the host records each attempt. The trace comes from the host's DNS resolver
and nftables; nothing in it is reported by the sandboxed code.

Run as root on a host prepared with `sudo emberpool setup` (or with the
EMBERPOOL_* settings in the environment):

    sudo uv run --no-sync python examples/demo.py

This is the program recorded in docs/assets/demo.gif.
"""

import asyncio
import json
import sys

from emberpool import SandboxPool

ALLOW = "pypi.org"

FETCH_PYPI = """
import urllib.request
r = urllib.request.urlopen("https://pypi.org/simple/", timeout=10)
print("pypi.org:", r.status, r.reason)
"""

TRY_BLOCKED = """
import socket, urllib.request
try:
    urllib.request.urlopen("https://example.com/", timeout=5)
    print("example.com: reached")
except OSError as e:
    print("example.com: failed,", getattr(e, "reason", e))
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3)
    print("1.1.1.1:443: reached")
except OSError as e:
    print("1.1.1.1:443: failed,", e)
"""

COLOR = sys.stdout.isatty()


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def trace_lines(trace_json: str) -> list[str]:
    """One line per host-recorded event; identical neighbours (SYN retries) are counted."""
    counted: list[list] = []  # [line, count]
    for e in json.loads(trace_json)["events"]:
        if e["type"] == "dns":
            answers = e["answers"]
            if e["rcode"] == "NXDOMAIN":
                answer = paint("NXDOMAIN", "1;31")
            elif answers:
                answer = ", ".join(answers[:2]) + (" ..." if len(answers) > 2 else "")
            else:
                answer = "no address"
            line = f"dns   {e['name']:<13} -> {answer}"
        else:
            verdict = paint("allowed", "32") if e["verdict"] == "allowed" else paint("dropped", "1;31")
            dst = f"{e['dst_ip']}:{e['dst_port']}/{e['protocol']}"
            line = f"conn  {dst:<23} {e['name'] or '(no name)':<11} {verdict}"
        if counted and counted[-1][0] == line:
            counted[-1][1] += 1
        else:
            counted.append([line, 1])
    return [line if n == 1 else f"{line}  x{n}" for line, n in counted]


async def show(pool: SandboxPool, title: str, code: str) -> None:
    print(paint(f"▶ {title}", "1"))
    result = await pool.run(code, timeout=60)
    guest, host = paint("guest │", "33"), paint("host  │", "36")
    for line in result.stdout.splitlines()[:4]:
        safe = "".join(c if c.isprintable() else "?" for c in line[:72])  # guest text: no escapes
        print(f"  {guest} {safe}")
    if result.error:
        print(f"  {host} error: {result.error}")
    for line in trace_lines(result.trace.to_json()):
        print(f"  {host} {line}")
    print()


async def main() -> None:
    print(paint(f'SandboxPool(size=1, network="allow:{ALLOW}"): starting ...', "2"), flush=True)
    async with SandboxPool(size=1, network=f"allow:{ALLOW}") as pool:
        print(paint("pool ready: each run gets a fresh microVM, destroyed after one run", "2"))
        print(f"  {paint('guest │', '33')} stdout, reported by the sandboxed code")
        print(f"  {paint('host  │', '36')} network trace, recorded by the host (resolver + nftables)")
        print()
        await show(pool, "run 1: fetch https://pypi.org/simple/", FETCH_PYPI)
        await show(pool, "run 2: try example.com, then 1.1.1.1:443 directly", TRY_BLOCKED)
    print(paint("Guest output can be forged by the code; the host trace cannot.", "2"))


if __name__ == "__main__":
    asyncio.run(main())
