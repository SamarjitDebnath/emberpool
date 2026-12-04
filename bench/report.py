"""Turn a results file from bench.run into one markdown table.

    uv run python -m bench.report bench/results/<file>.json [--format readme]

The default format is for reading. A run on a virtualized host (or one whose
virtualization is unknown) gets NESTED_LABEL as its first line, because its
timings are not benchmarks (rule 22). `--format readme` is the form that may
go into the README; it is refused for such runs.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bench.memory import host_figure
from bench.stats import BELOW_NOISE, footprint, per_item, rate, summarize

# Written by bench.run. /2 added idle memory per size ("memory"); /3 samples
# MemAvailable several times per reading, applies the noise rule and compares
# the after-runs reading with a baseline taken after shutdown; /4 makes the
# noise max(jitter, drift) and records both. /1 and /2 files still load and
# render (/1 with n/a for the memory columns). /3 and /4 files carry the raw
# readings, so both are rendered with the current noise rule.
SCHEMA = "emberpool-bench/4"
READABLE_SCHEMAS = ("emberpool-bench/1", "emberpool-bench/2", "emberpool-bench/3", SCHEMA)
LEGACY_HOST_NOTE = (
    "This file predates emberpool-bench/3: host memory used per VM comes from single "
    "MemAvailable readings with no noise estimate, against the before-pool baseline."
)
NESTED_LABEL = "Development VM, nested virtualization: not a benchmark"
UNKNOWN_NOTE = "Virtualization could not be ruled out on this host, so it is treated as nested."
FORCED_NOTE = "The full scenario was forced on a virtualized host."


class NotABenchmark(Exception):
    """The results come from a host that is, or may be, virtualized."""


def is_benchmark(results: dict[str, Any]) -> bool:
    """Only a run on a host known not to be virtualized is a benchmark."""
    return results.get("host", {}).get("virtualized") is False


def load(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or data.get("schema") not in READABLE_SCHEMAS:
        raise ValueError(f"{path}: not an emberpool bench results file ({', '.join(READABLE_SCHEMAS)})")
    return data


def _ms(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 1000:.1f}"


def _s(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def _restore_samples(size: dict[str, Any]) -> list[float]:
    """Restores while the pool served one run at a time; all restores if none."""
    by_phase = size.get("restore_s", {})
    steady = by_phase.get("latency", [])
    if steady:
        return list(steady)
    return [x for samples in by_phase.values() for x in samples]


def _gib(n: int | None) -> str:
    return "n/a" if n is None else f"{n / 2**30:.1f} GiB"


def _mib(n: float | None) -> str:
    return "n/a" if n is None else f"{n / 2**20:.1f}"


# The two idle measurements per size, in table order.
IDLE_POINTS = (("idle_startup", "after startup"), ("idle_after_runs", "after the timed runs"))


def _int_list(value: Any) -> list[int]:
    """Byte counts from a results file; anything else is dropped."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, int) and not isinstance(v, bool)]


def idle_memory(size: dict[str, Any], point: str) -> dict[str, Any]:
    """PSS footprint (n, p50, max, sum) and the host memory used per VM, as
    table cells, for one idle measurement of one size. Empty values for files
    without memory.

    From schema /3 the host figure is recomputed from the raw MemAvailable
    readings with the current noise rule (memory.host_figure). A /2 file has one
    reading each and no noise estimate: its figure is shown as it was, and
    `legacy` is set so the report says so.
    """
    mem = size.get("memory")
    mem = mem if isinstance(mem, dict) else {}
    snap = mem.get(point)
    snap = snap if isinstance(snap, dict) else {}
    listed = snap.get("listed")
    vms = listed if isinstance(listed, int) and not isinstance(listed, bool) else None
    host_cell, noise_cell, legacy = "n/a", "n/a", False
    if "mem_available_before_bytes" in mem:  # schema /2
        before, after = mem.get("mem_available_before_bytes"), snap.get("mem_available_bytes")
        legacy = True
        host_cell = _mib(
            per_item(
                before if isinstance(before, int) else None,
                after if isinstance(after, int) else None,
                vms or 0,
            )
        )
    else:
        figure = host_figure(mem, point)
        if figure is not None:
            per_vm = figure["per_vm_bytes"]
            host_cell = BELOW_NOISE if per_vm == BELOW_NOISE else _mib(per_vm)
            # The source says which estimate set the noise, or that drift is unknown.
            noise_cell = f"±{_mib(figure['noise_per_vm_bytes'])} ({figure['noise_source']})"
    return {
        "listed": vms,
        "pss": footprint(_int_list(snap.get("pss_bytes"))) or {},
        "host": host_cell,
        "noise": noise_cell,
        "legacy": legacy,
    }


def host_line(host: dict[str, Any]) -> str:
    ep = host.get("emberpool", {})
    commit = (ep.get("commit") or "unknown")[:12] + (" (dirty)" if ep.get("dirty") else "")
    virt = host.get("detect_virt") or "unknown"
    return (
        f"Host: {host.get('cpu_model') or 'unknown CPU'}, {host.get('cpu_count')} CPUs, "
        f"{_gib(host.get('memory_bytes'))}, {host.get('arch')}, kernel {host.get('host_kernel')}, "
        f"virtualization {virt}. {host.get('firecracker_version') or 'Firecracker unknown'}, "
        f"guest kernel {host.get('guest_kernel') or 'unknown'}, emberpool {commit}, "
        f"Python {host.get('python')}."
    )


def table(results: dict[str, Any]) -> list[str]:
    rows = [
        "| Pool size | Pool startup (s) | Warm run p50 (ms) | p99 | min | max "
        "| Restore p50 (ms) | p99 | Throughput (runs/s) | Failed runs "
        "| Idle memory per VM (PSS) p50 (MiB) | Host memory used per VM (MiB) |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for size in results.get("sizes", []):
        lat = summarize(size.get("latency_s", [])) or {}
        res = summarize(_restore_samples(size)) or {}
        tp = size.get("throughput", {})
        runs_per_s = rate(tp.get("completed", 0), tp.get("elapsed_s", 0.0))
        failed = size.get("latency_failures", 0) + tp.get("failures", 0)
        idle = idle_memory(size, "idle_startup")
        rows.append(
            f"| {size['size']} | {_s(size.get('pool_startup_s'))} "
            f"| {_ms(lat.get('p50'))} | {_ms(lat.get('p99'))} | {_ms(lat.get('min'))} "
            f"| {_ms(lat.get('max'))} | {_ms(res.get('p50'))} | {_ms(res.get('p99'))} "
            f"| {'n/a' if runs_per_s is None else f'{runs_per_s:.1f}'} | {failed} "
            f"| {_mib(idle['pss'].get('p50'))} | {idle['host']} |"
        )
    return rows


def memory_table(results: dict[str, Any]) -> list[str]:
    """Both idle measurements per size, or nothing for files without memory."""
    sizes = [s for s in results.get("sizes", []) if isinstance(s.get("memory"), dict)]
    if not sizes:
        return []
    rows = [
        "| Pool size | Idle | VMs measured | Idle memory per VM (PSS) p50 (MiB) | max | sum "
        "| Host memory used per VM (MiB) | Noise per VM (MiB) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for size in sizes:
        for point, label in IDLE_POINTS:
            idle = idle_memory(size, point)
            pss = idle["pss"]
            listed = "n/a" if idle["listed"] is None else idle["listed"]
            rows.append(
                f"| {size['size']} | {label} | {pss.get('n', 0)} of {listed} "
                f"| {_mib(pss.get('p50'))} | {_mib(pss.get('max'))} | {_mib(pss.get('sum'))} "
                f"| {idle['host']} | {idle['noise']} |"
            )
    return rows


def _legacy_host(results: dict[str, Any]) -> bool:
    return any(
        idle_memory(size, point)["legacy"] for size in results.get("sizes", []) for point, _ in IDLE_POINTS
    )


def footer(results: dict[str, Any]) -> list[str]:
    cold = summarize(results.get("cold_boot_s", []))
    sizes = results.get("sizes", [])
    runs = sizes[0].get("runs") if sizes else None
    lines = []
    if cold:
        lines.append(
            f"Cold boot (template build: kernel boot to agent ready, plus snapshot), "
            f"{cold['n']} samples: p50 {_s(cold['p50'])} s, max {_s(cold['max'])} s."
        )
    lines.append(
        f"Scenario `{results.get('scenario')}`, {runs} timed runs per size, "
        f"network `{results.get('config', {}).get('network')}`. "
        "Method: docs/bench/method.md."
    )
    return lines


def render(results: dict[str, Any], fmt: str = "markdown") -> str:
    """The results as markdown. fmt "readme" raises NotABenchmark unless the
    host is known not to be virtualized."""
    if fmt not in ("markdown", "readme"):
        raise ValueError(f"unknown format: {fmt}")
    host = results.get("host", {})
    benchmark = is_benchmark(results)
    if fmt == "readme" and not benchmark:
        raise NotABenchmark(
            f"refusing the README format: this run is not a benchmark ({NESTED_LABEL.lower()}; "
            f"virtualization: {host.get('detect_virt') or 'unknown'})"
        )
    lines: list[str] = []
    if not benchmark:
        lines.append(NESTED_LABEL)
        lines.append("")
        if host.get("virtualized") is None:
            lines += [UNKNOWN_NOTE, ""]
        if results.get("forced"):
            lines += [FORCED_NOTE, ""]
    lines.append(host_line(host))
    lines.append("")
    lines += table(results)
    lines.append("")
    mem = memory_table(results)
    if mem:
        lines += mem
        lines.append("")
        lines.append(
            "Idle memory: PSS of each Firecracker process (smaps_rollup), the headline figure. "
            "Host memory used per VM: the drop in host MemAvailable (median of several samples) "
            "from a baseline without the pool, divided by the VMs running; the baseline is taken "
            "just before the pool starts for the startup row and just after it closes for the "
            "after-runs row. The noise is the larger of the samples' jitter and the drift between "
            "the two no-pool baselines; a drop within it is shown as below noise. The main table "
            "shows the measurement after startup."
        )
        if _legacy_host(results):
            lines += ["", LEGACY_HOST_NOTE]
        lines.append("")
    lines += footer(results)
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.report", description=__doc__.split("\n")[0])
    ap.add_argument("results", type=Path, help="results file written by bench.run")
    ap.add_argument("--format", choices=("markdown", "readme"), default="markdown")
    args = ap.parse_args(argv)
    try:
        text = render(load(args.results), args.format)
    except NotABenchmark as e:
        print(f"bench.report: {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"bench.report: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
