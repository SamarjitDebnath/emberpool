"""Unit tests for the benchmark harness's stats, host facts and report.

No root, no VMs. The VM-dependent harness itself lives in bench/run.py.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from bench import hostinfo, memory, report, stats
from bench.report import NESTED_LABEL, SCHEMA, NotABenchmark, render

MIB = 2**20


def _reading(median: int, low: int, high: int) -> dict[str, Any]:
    """A MemAvailable reading as bench.run writes it, in MiB for the test."""
    samples = [low * MIB, median * MIB, high * MIB]
    return {"samples_bytes": samples, **(stats.reading(samples) or {})}

# --------------------------------------------------------------------------
# stats
# --------------------------------------------------------------------------


def test_percentile_nearest_rank() -> None:
    samples = list(range(1, 101))  # 1..100
    assert stats.percentile(samples, 50) == 50
    assert stats.percentile(samples, 99) == 99
    assert stats.percentile(samples, 100) == 100
    assert stats.percentile([5.0], 50) == 5.0


def test_percentile_is_a_sample_and_order_free() -> None:
    samples = [0.3, 0.1, 0.2, 0.4]
    assert stats.percentile(samples, 50) == 0.2
    assert stats.percentile(samples, 99) == 0.4  # fewer than 100 samples: p99 is the max


@pytest.mark.parametrize("p", [0, -1, 100.5])
def test_percentile_rejects_bad_p(p: float) -> None:
    with pytest.raises(ValueError):
        stats.percentile([1.0], p)


def test_percentile_rejects_empty() -> None:
    with pytest.raises(ValueError):
        stats.percentile([], 50)


def test_summarize() -> None:
    s = stats.summarize([2.0, 1.0, 3.0])
    assert s == {"n": 3, "min": 1.0, "p50": 2.0, "p99": 3.0, "max": 3.0, "mean": 2.0}
    assert stats.summarize([]) is None


def test_rate() -> None:
    assert stats.rate(10, 2.0) == 5.0
    assert stats.rate(0, 1.0) == 0.0
    assert stats.rate(5, 0.0) is None
    with pytest.raises(ValueError):
        stats.rate(-1, 1.0)


# --------------------------------------------------------------------------
# hostinfo parsers
# --------------------------------------------------------------------------

X86_CPUINFO = """processor\t: 0
model name\t: AMD EPYC 7R13 Processor
flags\t\t: fpu vme de pse hypervisor lahf_lm
"""

ARM_CPUINFO = """processor\t: 0
BogoMIPS\t: 48.00
Features\t: fp asimd evtstrm aes
CPU implementer\t: 0x41
CPU part\t: 0xd40
"""


def test_parse_cpuinfo_x86_with_hypervisor() -> None:
    assert hostinfo.parse_cpuinfo(X86_CPUINFO) == {
        "model": "AMD EPYC 7R13 Processor",
        "hypervisor_flag": True,
    }


def test_parse_cpuinfo_arm() -> None:
    assert hostinfo.parse_cpuinfo(ARM_CPUINFO) == {
        "model": "implementer 0x41 part 0xd40",
        "hypervisor_flag": False,
    }


def test_parse_lscpu() -> None:
    assert hostinfo.parse_lscpu("Vendor ID:  ARM\nModel name:  Neoverse-V1\n") == "ARM Neoverse-V1"
    assert hostinfo.parse_lscpu("Vendor ID:  Apple\nModel name:  -\n") == "Apple"
    assert hostinfo.parse_lscpu("Architecture: aarch64\n") is None


def test_parse_meminfo() -> None:
    assert hostinfo.parse_meminfo("MemTotal:        8113496 kB\nMemFree: 1 kB\n") == 8113496 * 1024
    assert hostinfo.parse_meminfo("") is None


def test_parse_detect_virt() -> None:
    assert hostinfo.parse_detect_virt("none\n") == "none"
    assert hostinfo.parse_detect_virt("apple\n") == "apple"
    assert hostinfo.parse_detect_virt("") is None
    assert hostinfo.parse_detect_virt(None) is None


@pytest.mark.parametrize(
    ("detect", "flag", "expected"),
    [
        ("none", False, False),
        ("kvm", False, True),
        ("none", True, True),  # either signal is enough
        (None, False, None),  # no systemd-detect-virt: unknown, never "metal"
        (None, True, True),
    ],
)
def test_is_virtualized(detect: str | None, flag: bool, expected: bool | None) -> None:
    assert hostinfo.is_virtualized(detect, flag) is expected


def test_kernel_version() -> None:
    blob = b"\x00junk Linux version 6.1.188+ (builder@host) #1 SMP\x00more"
    assert hostinfo.kernel_version(blob) == "6.1.188+"
    assert hostinfo.kernel_version(b"no banner here") is None


def test_host_label_is_file_safe() -> None:
    assert hostinfo.host_label("lima-emberpool") == "lima-emberpool"
    assert hostinfo.host_label("a/b c") == "a-b-c"
    assert hostinfo.host_label("///") == "host"


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------


def _results(virtualized: bool | None, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema": SCHEMA,
        "scenario": "smoke",
        "forced": False,
        "host": {
            "cpu_model": "Test CPU",
            "cpu_count": 4,
            "memory_bytes": 8 * 2**30,
            "arch": "aarch64",
            "host_kernel": "6.8.0",
            "firecracker_version": "Firecracker v1.18.0",
            "guest_kernel": "6.1.188+",
            "emberpool": {"commit": "0123456789abcdef", "dirty": False},
            "python": "3.12.0",
            "detect_virt": {True: "kvm", False: "none", None: None}[virtualized],
            "hypervisor_flag": False,
            "virtualized": virtualized,
        },
        "config": {"network": "deny"},
        "sizes": [
            {
                "size": 4,
                "runs": 3,
                "pool_startup_s": 2.5,
                "latency_s": [0.010, 0.020, 0.030],
                "latency_failures": 0,
                "restore_s": {"startup": [0.5], "latency": [0.004, 0.006], "throughput": [0.009]},
                "throughput": {"concurrency": 4, "requested": 10, "completed": 9, "failures": 1, "elapsed_s": 3.0},
                # Spreads of 2 MiB per reading: 4 MiB of jitter. The two no-pool baselines
                # differ by 1 MiB of drift, so jitter sets the noise: 1.0 MiB per VM.
                "memory": {
                    "mem_available_before": _reading(1000, 999, 1001),
                    "idle_startup": {
                        "listed": 4,
                        "measured": 4,
                        "pss_bytes": [40 * MIB, 10 * MIB, 30 * MIB, 20 * MIB],
                        "mem_available": _reading(900, 899, 901),  # 100 MiB drop: 25.0 per VM
                    },
                    "idle_after_runs": {
                        "listed": 4,
                        "measured": 3,
                        "pss_bytes": [12 * MIB, 22 * MIB, 32 * MIB],
                        "mem_available": _reading(1000, 999, 1001),  # 1 MiB drop: below noise
                    },
                    "mem_available_after_shutdown": _reading(1001, 1000, 1002),
                },
            }
        ],
        "cold_boot_s": [1.0, 2.0],
    }
    data.update(extra)
    return data


@pytest.mark.parametrize("virtualized", [True, None])
def test_virtualized_run_is_labelled_on_the_first_line(virtualized: bool | None) -> None:
    text = render(_results(virtualized))
    assert text.splitlines()[0] == NESTED_LABEL
    assert NESTED_LABEL == "Development VM, nested virtualization: not a benchmark"
    if virtualized is None:
        assert report.UNKNOWN_NOTE in text


@pytest.mark.parametrize("virtualized", [True, None])
def test_readme_format_refused_for_virtualized_runs(virtualized: bool | None) -> None:
    with pytest.raises(NotABenchmark):
        render(_results(virtualized), "readme")


def test_metal_run_has_no_label_and_allows_readme() -> None:
    results = _results(False)
    for fmt in ("markdown", "readme"):
        text = render(results, fmt)
        assert NESTED_LABEL not in text
        assert text.startswith("Host: Test CPU, 4 CPUs, 8.0 GiB")


def test_missing_host_is_not_a_benchmark() -> None:
    results = _results(False)
    del results["host"]
    assert render(results).splitlines()[0] == NESTED_LABEL
    with pytest.raises(NotABenchmark):
        render(results, "readme")


def test_table_values() -> None:
    text = render(_results(False))
    row = next(line for line in text.splitlines() if line.startswith("| 4 |"))
    cells = [c.strip() for c in row.strip("|").split("|")]
    # size, startup, run p50, p99, min, max, restore p50, p99, runs/s, failed, PSS p50, host per VM
    assert cells == ["4", "2.50", "20.0", "30.0", "10.0", "30.0", "4.0", "6.0", "3.0", "1", "20.0", "25.0"]
    assert "Cold boot" in text and "2 samples" in text
    assert "0123456789ab" in text


def test_restore_falls_back_to_all_phases() -> None:
    results = _results(False)
    results["sizes"][0]["restore_s"] = {"startup": [0.5], "throughput": [0.1]}
    row = next(line for line in render(results).splitlines() if line.startswith("| 4 |"))
    assert "| 100.0 | 500.0 |" in row


def test_empty_samples_render_na() -> None:
    results = _results(False)
    size = results["sizes"][0]
    size["latency_s"], size["restore_s"], size["throughput"] = [], {}, {}
    size["memory"] = {"mem_available_before_bytes": None, "idle_startup": {"listed": 0, "pss_bytes": []}}
    results["cold_boot_s"] = []
    row = next(line for line in render(results).splitlines() if line.startswith("| 4 |"))
    assert row.count("n/a") == 9


def test_forced_note() -> None:
    assert report.FORCED_NOTE in render(_results(True, forced=True))


def test_unknown_format() -> None:
    with pytest.raises(ValueError):
        render(_results(False), "html")


def test_main_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    nested = tmp_path / "nested.json"
    nested.write_text(json.dumps(_results(True)))
    metal = tmp_path / "metal.json"
    metal.write_text(json.dumps(_results(False)))
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"schema": "something-else"}))

    assert report.main([str(nested)]) == 0
    assert capsys.readouterr().out.startswith(NESTED_LABEL)
    assert report.main([str(nested), "--format", "readme"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "not a benchmark" in out.err
    assert report.main([str(metal), "--format", "readme"]) == 0
    assert report.main([str(other)]) == 1
    assert report.main([str(tmp_path / "missing.json")]) == 1


# --------------------------------------------------------------------------
# run: engine timing (D1) and result checks, without VMs
# --------------------------------------------------------------------------


async def test_instrument_times_engine_calls_through_subclasses(monkeypatch: pytest.MonkeyPatch) -> None:
    from bench import run
    from emberpool._firecracker import FirecrackerEngine

    async def fake_restore(self: Any, template: Any, vm_id: str, netns: str) -> str:
        await asyncio.sleep(0)
        if vm_id == "bad":
            raise RuntimeError("boom")
        return f"vm:{vm_id}"

    async def fake_build(self: Any, workdir: Path, netns: str) -> str:
        return "tmpl"

    monkeypatch.setattr(FirecrackerEngine, "restore", fake_restore)
    monkeypatch.setattr(FirecrackerEngine, "build_template", fake_build)

    class Sub(FirecrackerEngine):  # like the pool's recorded engine: calls super()
        def __init__(self) -> None:
            pass

        async def restore(self, template: Any, vm_id: str, netns: str) -> Any:
            return await super().restore(template, vm_id, netns)

    rec = run.Recorder(phase="latency")
    with run.instrument(rec):
        engine = Sub()
        assert await engine.restore(None, "a", "ns") == "vm:a"
        assert await engine.build_template(Path("/w"), "ns") == "tmpl"
        with pytest.raises(RuntimeError):
            await engine.restore(None, "bad", "ns")
        await rec.wait_restores(1, timeout=1.0)
    assert FirecrackerEngine.restore is fake_restore  # restored on exit
    assert FirecrackerEngine.build_template is fake_build
    assert rec.restores_ok == 1 and rec.restore_failures == 1
    assert len(rec.restore_s["latency"]) == 1 and len(rec.build_s) == 1


async def test_wait_restores_times_out() -> None:
    from bench import run

    with pytest.raises(TimeoutError):
        await run.Recorder().wait_restores(1, timeout=0.01)


def test_failure_reasons() -> None:
    from bench import run
    from emberpool import Result
    from emberpool._types import Trace

    def result(stdout: str = "1\n", exit_code: int = 0, error: str | None = None) -> Result:
        return Result(stdout, "", exit_code, error == "timeout", Trace(events=()), (), error)

    assert run._failure(result()) is None
    assert run._failure(result(error="timeout", exit_code=-1)) == "error:timeout"
    assert run._failure(result(exit_code=1)) == "exit_code"
    assert run._failure(result(stdout="2\n")) == "stdout"


def test_full_scenario_is_metal_only() -> None:
    from bench import run

    assert run.SCENARIOS["full"].metal_only
    assert run.SCENARIOS["full"].sizes == (4, 16, 64)
    assert run.SCENARIOS["full"].runs == 1000
    assert run.SCENARIOS["full"].cold_boots >= 10
    assert not run.SCENARIOS["smoke"].metal_only
    assert run.SCENARIOS["smoke"].sizes == (4,)


def test_parse_args_defaults() -> None:
    from bench import run

    args = run.parse_args([])
    assert args.scenario == "smoke" and not args.force and args.network == "deny"
    assert run.parse_args(["--scenario", "full", "--force"]).force
    with pytest.raises(SystemExit):
        run.parse_args(["--scenario", "huge"])


# --------------------------------------------------------------------------
# memory: /proc parsers, bounded reads, pid checks (no root, fake /proc)
# --------------------------------------------------------------------------

ROLLUP = """00400000-ffffd0a1f000 ---p 00000000 00:00 0                          [rollup]
Rss:              123456 kB
Pss:               45678 kB
Pss_Dirty:          1000 kB
Pss_Anon:           2000 kB
Pss_File:          43678 kB
Pss_Shmem:             0 kB
Shared_Clean:     100000 kB
Private_Dirty:      1000 kB
"""

MEMINFO = """MemTotal:        8113496 kB
MemFree:         1234567 kB
MemAvailable:    5000000 kB
Buffers:           12345 kB
"""


def test_parse_smaps_rollup() -> None:
    assert memory.parse_smaps_rollup(ROLLUP) == {
        "rss": 123456 * 1024,
        "pss": 45678 * 1024,
        "pss_anon": 2000 * 1024,
        "pss_file": 43678 * 1024,
    }
    # Pss_Dirty, Pss_Shmem and the rest are not mistaken for Pss.
    assert memory.parse_smaps_rollup("Rss: 4 kB\nPss: 2 kB\n") == {"rss": 4096, "pss": 2048}


@pytest.mark.parametrize(
    "text",
    [
        "",  # empty
        "Rss: 4 kB\nPss_Anon: 2 kB\n",  # no Pss line
        "Rss: 4 kB\nPss:   2",  # truncated mid-line
        "Rss: 4 kB\nPss:",  # truncated after the key
        "Pss: 2 kB\nPss: 3 kB\n",  # repeated
        "Pss: -2 kB\n",  # not a count
        "Pss: 2 MB\n",  # wrong unit
    ],
)
def test_parse_smaps_rollup_rejects(text: str) -> None:
    assert memory.parse_smaps_rollup(text) is None


def test_parse_mem_available() -> None:
    assert memory.parse_mem_available(MEMINFO) == 5000000 * 1024
    assert memory.parse_mem_available("MemTotal: 1 kB\nMemFree: 1 kB\n") is None  # missing
    assert memory.parse_mem_available("MemTotal: 1 kB\nMemAvailable:  50") is None  # truncated
    assert memory.parse_mem_available("MemAvailable: 1 kB\nMemAvailable: 2 kB\n") is None


def test_read_bounded(tmp_path: Path) -> None:
    f = tmp_path / "f"
    f.write_bytes(b"x" * 10)
    assert memory.read_bounded(f, 10) == b"x" * 10
    assert memory.read_bounded(f, 9) is None  # oversized: refused, not cut short
    assert memory.read_bounded(tmp_path / "gone", 10) is None
    assert memory.read_bounded(tmp_path, 10) is None  # a directory: unreadable


def test_mem_available_oversized(tmp_path: Path) -> None:
    (tmp_path / "meminfo").write_text(MEMINFO)
    assert memory.mem_available(tmp_path) == 5000000 * 1024
    (tmp_path / "meminfo").write_text(MEMINFO + "X" * memory.MAX_MEMINFO)
    assert memory.mem_available(tmp_path) is None
    assert memory.mem_available(tmp_path / "nothing") is None


def _cmdline(vm_id: str, prog: str = "/usr/bin/firecracker") -> bytes:
    return b"\x00".join([prog.encode(), b"--id", vm_id.encode(), b"--start-time-us", b"1", b""])


def test_is_vm_process() -> None:
    assert memory.is_vm_process(_cmdline("ep-a1"), "ep-a1")
    assert not memory.is_vm_process(_cmdline("ep-a1"), "ep-a2")  # another VM
    assert not memory.is_vm_process(_cmdline("ep-a1", "/bin/sleep"), "ep-a1")  # pid reused
    assert not memory.is_vm_process(b"firecracker\x00ep-a1\x00--id\x00", "ep-a1")  # --id last
    assert not memory.is_vm_process(b"", "ep-a1")


def _fake_proc(root: Path, pid: int, vm_id: str, rollup: str | bytes = ROLLUP) -> None:
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(_cmdline(vm_id))
    (d / "smaps_rollup").write_bytes(rollup if isinstance(rollup, bytes) else rollup.encode())


def test_snapshot(tmp_path: Path) -> None:
    _fake_proc(tmp_path, 100, "ep-a")
    _fake_proc(tmp_path, 101, "ep-b", "Rss: 8 kB\nPss: 4 kB\n")
    _fake_proc(tmp_path, 102, "ep-other")  # pid 102 now belongs to another VM
    _fake_proc(tmp_path, 103, "ep-d", b"Pss: 1 kB\n" + b"X" * memory.MAX_SMAPS_ROLLUP)  # oversized
    _fake_proc(tmp_path, 104, "ep-e", "Rss: 8 kB\n")  # no Pss
    (tmp_path / "meminfo").write_text(MEMINFO)
    vms = {"ep-a": 100, "ep-b": 101, "ep-c": 102, "ep-d": 103, "ep-e": 104, "ep-gone": 999}
    snap = memory.snapshot(vms, tmp_path)
    assert snap == {
        "listed": 6,
        "measured": 2,
        "pss_bytes": [45678 * 1024, 4096],
        "rss_bytes": [123456 * 1024, 8192],
        "pss_anon_bytes": [2000 * 1024],
        "pss_file_bytes": [43678 * 1024],
    }


def test_vm_rollup_process_exits_between_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The process is gone (or its pid reused) after smaps_rollup was read."""
    _fake_proc(tmp_path, 100, "ep-a")
    real = memory.read_bounded
    calls: list[str] = []

    def reading(path: Path, cap: int) -> bytes | None:
        calls.append(path.name)
        if path.name == "cmdline" and calls.count("cmdline") == 2:
            return None  # exited
        return real(path, cap)

    monkeypatch.setattr(memory, "read_bounded", reading)
    assert memory.vm_rollup(100, "ep-a", tmp_path) is None
    assert calls == ["cmdline", "smaps_rollup", "cmdline"]


def test_snapshot_without_vms(tmp_path: Path) -> None:
    snap = memory.snapshot({}, tmp_path)
    assert snap["listed"] == 0 and snap["measured"] == 0 and snap["pss_bytes"] == []


async def test_sample_mem_available(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    values = iter([5, 9, None, 7, 6])  # one unreadable sample is skipped
    monkeypatch.setattr(memory, "mem_available", lambda proc: next(values))
    slept: list[float] = []

    async def sleep(s: float) -> None:
        slept.append(s)

    got = await memory.sample_mem_available(5, 0.2, tmp_path, sleep)
    assert got == {"samples_bytes": [5, 9, 7, 6], "n": 4, "median": 6, "min": 5, "max": 9}
    assert slept == [0.2] * 4  # bounded: count - 1 waits


async def test_sample_mem_available_none_readable(tmp_path: Path) -> None:
    async def sleep(s: float) -> None:
        pass

    assert await memory.sample_mem_available(3, 0.0, tmp_path, sleep) == {"samples_bytes": []}


@pytest.mark.parametrize(("count", "interval"), [(0, 0.2), (51, 0.2), (5, -1.0), (5, 6.0)])
async def test_sample_mem_available_bounds(tmp_path: Path, count: int, interval: float) -> None:
    with pytest.raises(ValueError):
        await memory.sample_mem_available(count, interval, tmp_path)


async def test_sample_mem_available_reads_meminfo(tmp_path: Path) -> None:
    (tmp_path / "meminfo").write_text(MEMINFO)
    got = await memory.sample_mem_available(2, 0.0, tmp_path)
    assert got["median"] == got["min"] == got["max"] == 5000000 * 1024 and got["n"] == 2


def test_add_host_figures_json_shape() -> None:
    mem = _results(True)["sizes"][0]["memory"]
    memory.add_host_figures(mem)
    common = {"vms": 4, "jitter_bytes": 4 * MIB, "drift_bytes": 1 * MIB, "noise_bytes": 4 * MIB}
    assert mem["idle_startup"]["host"] == {
        "baseline": "mem_available_before",
        **common,
        "delta_bytes": 100 * MIB,
        "noise_source": "jitter",
        "per_vm_bytes": 25 * MIB,
        "noise_per_vm_bytes": 1 * MIB,
    }
    assert mem["idle_after_runs"]["host"] == {
        "baseline": "mem_available_after_shutdown",
        **common,
        "delta_bytes": 1 * MIB,
        "noise_source": "jitter",
        "per_vm_bytes": "below noise",
        "noise_per_vm_bytes": 1 * MIB,
    }
    json.dumps(mem)  # stays plain JSON


def test_add_host_figures_drift_dominates() -> None:
    """The host wandered 60 MiB between the two no-pool baselines: a 50 MiB
    drop that jitter alone would call real is below noise."""
    mem = _results(True)["sizes"][0]["memory"]
    mem["mem_available_after_shutdown"] = _reading(1060, 1059, 1061)
    mem["idle_after_runs"]["mem_available"] = _reading(1010, 1009, 1011)
    memory.add_host_figures(mem)
    after = mem["idle_after_runs"]["host"]
    assert after["delta_bytes"] == 50 * MIB and after["jitter_bytes"] == 4 * MIB
    assert after["drift_bytes"] == 60 * MIB and after["noise_bytes"] == 60 * MIB
    assert after["noise_source"] == "drift" and after["per_vm_bytes"] == "below noise"
    start = mem["idle_startup"]["host"]  # the same drift applies to both figures
    assert start["noise_source"] == "drift" and start["per_vm_bytes"] == 25 * MIB  # 100 > 60
    assert start["noise_per_vm_bytes"] == 15 * MIB


def test_add_host_figures_drift_unknown() -> None:
    """No after-shutdown baseline (the pool did not close normally): no drift
    estimate, the startup figure falls back to jitter and says so."""
    mem = _results(True)["sizes"][0]["memory"]
    del mem["mem_available_after_shutdown"]
    memory.add_host_figures(mem)
    start = mem["idle_startup"]["host"]
    assert start["drift_bytes"] is None and start["noise_source"] == "jitter (drift unknown)"
    assert start["noise_bytes"] == start["jitter_bytes"] == 4 * MIB and start["per_vm_bytes"] == 25 * MIB
    assert mem["idle_after_runs"]["host"] is None  # its baseline is the missing one


def test_add_host_figures_missing_baseline() -> None:
    mem = _results(True)["sizes"][0]["memory"]
    del mem["mem_available_after_shutdown"]  # e.g. the pool did not close normally
    mem["idle_startup"]["mem_available"] = {"samples_bytes": []}  # nothing readable
    memory.add_host_figures(mem)
    assert mem["idle_startup"]["host"] is None and mem["idle_after_runs"]["host"] is None


def test_drift() -> None:
    assert stats.drift(_r(1000, 4), _r(1060, 2)) == 60
    assert stats.drift(_r(1060), _r(1000)) == 60  # absolute
    assert stats.drift(None, _r(1)) is None
    assert stats.drift(_r(1), {"samples_bytes": []}) is None


@pytest.mark.parametrize(
    ("drift", "delta_idle", "source", "noise", "expected"),
    [
        # baseline _r(1000, 4) and idle spread 6: jitter is 10.
        (40, 900, "drift", 40, 25.0),  # drift dominates, change above it
        (40, 970, "drift", 40, "below noise"),  # drift dominates, change of 30 within it
        (40, 960, "drift", 40, "below noise"),  # exactly at the drift threshold
        (40, 959, "drift", 40, 41 / 4),  # just above it
        (40, 1040, "drift", 40, "below noise"),  # negative, exactly at the threshold
        (40, 1041, "drift", 40, -41 / 4),  # negative, just above: shown as is
        (3, 990, "jitter", 10, "below noise"),  # jitter dominates, exactly at it
        (3, 989, "jitter", 10, 11 / 4),  # jitter dominates, just above
        (10, 990, "jitter", 10, "below noise"),  # a tie goes to jitter; same noise
        (None, 989, "jitter (drift unknown)", 10, 11 / 4),
        (None, 990, "jitter (drift unknown)", 10, "below noise"),
    ],
)
def test_host_used_per_vm_jitter_and_drift(
    drift: int | None, delta_idle: int, source: str, noise: int, expected: Any
) -> None:
    got = stats.host_used_per_vm(_r(1000, 4), _r(delta_idle, 6), 4, drift)
    assert got is not None
    assert got["jitter_bytes"] == 10 and got["drift_bytes"] == drift
    assert got["noise_source"] == source and got["noise_bytes"] == noise
    assert got["noise_per_vm_bytes"] == noise / 4
    assert got["delta_bytes"] == 1000 - delta_idle
    assert got["per_vm_bytes"] == expected


@pytest.mark.parametrize("drift", [-1, 1.5, "x"])
def test_host_used_per_vm_rejects_bad_drift(drift: Any) -> None:
    with pytest.raises(ValueError):
        stats.host_used_per_vm(_r(1000), _r(900), 4, drift)


def test_noise_cell_names_drift() -> None:
    results = _results(True)
    mem = results["sizes"][0]["memory"]
    mem["mem_available_after_shutdown"] = _reading(1060, 1059, 1061)
    rows = [line for line in render(results).splitlines() if line.startswith("| 4 | after")]
    assert rows[0].endswith("| 25.0 | ±15.0 (drift) |")
    assert rows[1].endswith("| below noise | ±15.0 (drift) |")


def _v3_results(virtualized: bool | None) -> dict[str, Any]:
    """A results file as schema /3 wrote it: `host` without jitter or drift."""
    data = _results(virtualized, schema="emberpool-bench/3")
    for point in ("idle_startup", "idle_after_runs"):
        data["sizes"][0]["memory"][point]["host"] = {"per_vm_bytes": 1.0, "noise_bytes": 0}
    return data


def test_v3_results_file_loads_and_uses_the_current_rule(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    v3 = tmp_path / "v3.json"
    v3.write_text(json.dumps(_v3_results(True)))
    assert report.load(v3)["schema"] == "emberpool-bench/3"
    assert report.main([str(v3)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(NESTED_LABEL)
    rows = [line for line in out.splitlines() if line.startswith("| 4 | after")]
    # Recomputed from the raw readings, not taken from the stored figure.
    assert rows[0].endswith("| 25.0 | ±1.0 (jitter) |")
    assert report.LEGACY_HOST_NOTE not in out


# --------------------------------------------------------------------------
# stats and report: memory
# --------------------------------------------------------------------------


def test_footprint() -> None:
    assert stats.footprint([30, 10, 20, 40]) == {"n": 4, "p50": 20, "max": 40, "sum": 100}
    assert stats.footprint([7]) == {"n": 1, "p50": 7, "max": 7, "sum": 7}
    assert stats.footprint([]) is None


def test_per_item() -> None:
    assert stats.per_item(1000, 900, 4) == 25.0
    assert stats.per_item(900, 1000, 4) == -25.0  # noise can make it negative; shown as is
    assert stats.per_item(None, 900, 4) is None
    assert stats.per_item(1000, None, 4) is None
    assert stats.per_item(1000, 900, 0) is None


def test_reading() -> None:
    assert stats.reading([7, 3, 5, 9, 4]) == {"n": 5, "median": 5, "min": 3, "max": 9}
    assert stats.reading([4, 2]) == {"n": 2, "median": 2, "min": 2, "max": 4}  # nearest rank: a sample
    assert stats.reading([1]) == {"n": 1, "median": 1, "min": 1, "max": 1}
    assert stats.reading([]) is None


def _r(median: int, spread: int = 0) -> dict[str, int]:
    return {"n": 3, "median": median, "min": median, "max": median + spread}


@pytest.mark.parametrize(
    ("baseline", "idle", "expected"),
    [
        (_r(1000, 4), _r(900, 6), 25.0),  # drop of 100, noise 10: a number
        (_r(900, 4), _r(1000, 6), -25.0),  # rise of 100, noise 10: negative, shown as is
        (_r(1000, 4), _r(990, 6), "below noise"),  # |delta| == noise: below noise
        (_r(990, 4), _r(1000, 6), "below noise"),  # negative, at the threshold
        (_r(1000, 4), _r(989, 6), 11 / 4),  # just above the threshold
        (_r(989, 4), _r(1000, 6), -11 / 4),  # negative, just above
        (_r(1000, 4), _r(997, 6), "below noise"),  # well inside the noise
        (_r(1000), _r(1000), "below noise"),  # no spread, no change
    ],
)
def test_host_used_per_vm_noise_rule(baseline: dict[str, int], idle: dict[str, int], expected: Any) -> None:
    got = stats.host_used_per_vm(baseline, idle, 4)
    assert got is not None
    assert got["per_vm_bytes"] == expected
    assert got["delta_bytes"] == baseline["median"] - idle["median"]  # never clamped or hidden
    assert got["noise_bytes"] == 10 or (baseline["max"] == baseline["min"] and got["noise_bytes"] == 0)


@pytest.mark.parametrize(
    ("baseline", "idle", "vms"),
    [
        (None, _r(1), 4),
        (_r(1), {"samples_bytes": []}, 4),  # nothing was readable
        (_r(1), {"median": 1, "min": 2, "max": 3}, 4),  # median outside its spread
        (_r(1), {"median": True, "min": 0, "max": 1}, 4),
        (_r(1), _r(1), 0),
    ],
)
def test_host_used_per_vm_rejects(baseline: Any, idle: Any, vms: int) -> None:
    assert stats.host_used_per_vm(baseline, idle, vms) is None


def test_memory_table() -> None:
    text = render(_results(True))
    lines = text.splitlines()
    assert lines[0] == NESTED_LABEL  # the label rules are unchanged
    header = next(line for line in lines if line.startswith("| Pool size | Pool startup"))
    assert "Idle memory per VM (PSS)" in header and "Host memory used per VM" in header
    rows = [line for line in lines if line.startswith("| 4 | after")]
    cells = [[c.strip() for c in r.strip("|").split("|")] for r in rows]
    # size, when, measured, PSS p50, max, sum, host per VM, noise per VM
    assert cells == [
        ["4", "after startup", "4 of 4", "20.0", "40.0", "100.0", "25.0", "±1.0 (jitter)"],
        ["4", "after the timed runs", "3 of 4", "22.0", "32.0", "66.0", "below noise", "±1.0 (jitter)"],
    ]
    assert report.LEGACY_HOST_NOTE not in text


def test_below_noise_in_main_table() -> None:
    results = _results(True)
    results["sizes"][0]["memory"]["idle_startup"]["mem_available"] = _reading(999, 998, 1000)
    row = next(line for line in render(results).splitlines() if line.startswith("| 4 |"))
    assert row.endswith("| 20.0 | below noise |")


def test_memory_tolerates_bad_values() -> None:
    results = _results(True)
    results["sizes"][0]["memory"] = {
        "mem_available_before": "lots",
        "idle_startup": {"listed": "4", "pss_bytes": [1.5, True, "x", MIB]},
        "idle_after_runs": [],
    }
    rows = [line for line in render(results).splitlines() if line.startswith("| 4 | after")]
    assert rows[0].split("|")[3].strip() == "1 of n/a"
    assert "| 1.0 | 1.0 | 1.0 | n/a | n/a |" in rows[0]
    assert rows[1].count("n/a") == 6


def _v2_results(virtualized: bool | None) -> dict[str, Any]:
    """A results file as schema /2 wrote it: single MemAvailable readings."""
    data = _results(virtualized, schema="emberpool-bench/2")
    data["sizes"][0]["memory"] = {
        "mem_available_before_bytes": 1000 * MIB,
        "idle_startup": {"listed": 4, "measured": 4, "pss_bytes": [20 * MIB] * 4, "mem_available_bytes": 900 * MIB},
        "idle_after_runs": {"listed": 4, "measured": 4, "pss_bytes": [21 * MIB] * 4, "mem_available_bytes": 1010 * MIB},
    }
    return data


def test_v2_results_file_still_renders(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    v2 = tmp_path / "v2.json"
    v2.write_text(json.dumps(_v2_results(True)))
    assert report.load(v2)["schema"] == "emberpool-bench/2"
    assert report.main([str(v2)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(NESTED_LABEL)
    rows = [[c.strip() for c in r.strip("|").split("|")] for r in out.splitlines() if r.startswith("| 4 | after")]
    # As /2 showed them, the negative one included, with no noise estimate and a note saying so.
    assert [r[6:] for r in rows] == [["25.0", "n/a"], ["-2.5", "n/a"]]
    assert report.LEGACY_HOST_NOTE in out
    assert report.main([str(v2), "--format", "readme"]) == 2


def _old_results(virtualized: bool | None) -> dict[str, Any]:
    """A results file as schema /1 wrote it: no memory."""
    data = _results(virtualized, schema="emberpool-bench/1")
    for size in data["sizes"]:
        del size["memory"]
    return data


def test_old_results_file_still_renders(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = tmp_path / "old.json"
    old.write_text(json.dumps(_old_results(True)))
    assert report.load(old)["schema"] == "emberpool-bench/1"
    assert report.main([str(old)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(NESTED_LABEL)
    row = next(line for line in out.splitlines() if line.startswith("| 4 |"))
    assert row.endswith("| 1 | n/a | n/a |")
    assert "| 4 | after" not in out and "Idle memory:" not in out
    assert report.main([str(old), "--format", "readme"]) == 2  # still not a benchmark
    assert report.render(_old_results(False), "readme")  # a metal /1 file still renders


def test_schema_is_bumped() -> None:
    assert SCHEMA == "emberpool-bench/4"
    assert set(report.READABLE_SCHEMAS) == {f"emberpool-bench/{n}" for n in (1, 2, 3, 4)}


# --------------------------------------------------------------------------
# run: tracking running VMs for the memory measurements
# --------------------------------------------------------------------------


async def test_instrument_tracks_running_vms(monkeypatch: pytest.MonkeyPatch) -> None:
    from bench import run
    from emberpool._firecracker import FirecrackerEngine
    from emberpool._types import VMHandle

    def handle(vm_id: str, pid: int) -> VMHandle:
        return VMHandle(vm_id, pid, Path("/nonexistent/v.sock"), Path("/nonexistent/s.ext4"), "ep-test")

    async def fake_restore(self: Any, template: Any, vm_id: str, netns: str) -> VMHandle:
        return handle(vm_id, 1000 + len(vm_id))

    killed: list[str] = []

    async def fake_kill(self: Any, vm: VMHandle) -> None:
        killed.append(vm.vm_id)
        raise RuntimeError("kill failed")  # still no longer counted as running

    async def fake_cleanup(self: Any, vm: VMHandle) -> None:
        killed.append(f"cleanup:{vm.vm_id}")

    monkeypatch.setattr(FirecrackerEngine, "restore", fake_restore)
    monkeypatch.setattr(FirecrackerEngine, "kill", fake_kill)
    monkeypatch.setattr(FirecrackerEngine, "cleanup", fake_cleanup)

    class Sub(FirecrackerEngine):
        def __init__(self) -> None:
            pass

        async def kill(self, vm: VMHandle) -> None:  # like the pool's engine: calls super()
            await super().kill(vm)

    rec = run.Recorder(phase="startup")
    with run.instrument(rec):
        e = Sub()
        a = await e.restore(None, "a", "ep-test")
        await e.restore(None, "bb", "ep-test")
        await e.restore(None, "ccc", "ep-test")
        assert rec.live == {"a": 1001, "bb": 1002, "ccc": 1003}
        with pytest.raises(RuntimeError):
            await e.kill(a)
        await e.cleanup(handle("bb", 1002))
        assert rec.live == {"ccc": 1003}
    assert killed == ["a", "cleanup:bb"]
    assert FirecrackerEngine.kill is fake_kill and FirecrackerEngine.cleanup is fake_cleanup
    rec.track("not a handle")
    assert rec.live == {"ccc": 1003}


async def test_idle_memory_reads_tracked_pids(monkeypatch: pytest.MonkeyPatch) -> None:
    from bench import run

    seen: list[dict[str, int]] = []

    def fake_snapshot(vms: dict[str, int]) -> dict[str, Any]:
        seen.append(vms)
        return {"listed": len(vms)}

    async def fake_sample() -> dict[str, Any]:
        return {"samples_bytes": [1], "n": 1, "median": 1, "min": 1, "max": 1}

    monkeypatch.setattr(run, "IDLE_SETTLE_S", 0.0)
    monkeypatch.setattr(run.memory, "snapshot", fake_snapshot)
    monkeypatch.setattr(run.memory, "sample_mem_available", fake_sample)
    rec = run.Recorder()
    rec.live = {"a": 1}
    assert await run.idle_memory(rec) == {"listed": 1, "mem_available": await fake_sample()}
    rec.live["b"] = 2
    assert seen == [{"a": 1}]  # a copy, taken at measurement time
