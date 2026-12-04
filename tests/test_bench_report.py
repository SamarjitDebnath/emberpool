"""Unit tests for the benchmark harness's stats, host facts and report.

No root, no VMs. The VM-dependent harness itself lives in bench/run.py.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from bench import hostinfo, report, stats
from bench.report import NESTED_LABEL, SCHEMA, NotABenchmark, render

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
    # size, startup, run p50, p99, min, max, restore p50, p99, runs/s, failed
    assert cells == ["4", "2.50", "20.0", "30.0", "10.0", "30.0", "4.0", "6.0", "3.0", "1"]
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
    results["cold_boot_s"] = []
    row = next(line for line in render(results).splitlines() if line.startswith("| 4 |"))
    assert row.count("n/a") == 7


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
