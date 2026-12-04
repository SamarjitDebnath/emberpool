# Benchmark method

How `bench/` measures emberpool, what each number means and what it leaves out.

Related: [scope](../00-scope.md) · [API](../20-api.md) · [rules](../40-rules.md)

## Running it

On a Linux host with KVM, after `make setup` or with the files in `FC_DIR`:

```
make bench-smoke                 # pool size 4, 50 runs: checks the harness works
make bench SCENARIO=full         # sizes 4, 16 and 64, 1,000 runs each: bare metal only
```

Both run as root, under the host lock `VM_LOCK` (default `/tmp/ep-vm.lock`), so two VM-booting jobs on one host never overlap. The leftover check runs inside the same lock afterwards. Each run writes `bench/results/<timestamp>-<host>.json` (git-ignored) and the matching markdown table next to it as `.md`. To render a results file again:

```
uv run python -m bench.report bench/results/<file>.json
uv run python -m bench.report bench/results/<file>.json --format readme
```

| Scenario | Pool sizes | Timed runs per size | Warm-up runs | Extra cold boots | Where |
|---|---|---|---|---|---|
| `smoke` | 4 | 50, then 50 for throughput | 2 | 2 | anywhere, including the dev VM |
| `full` | 4, 16, 64 | 1,000, then 1,000 for throughput | 10 | 10 | bare metal only |

`full` refuses to start on a host that is or may be virtualized. `BENCH_ARGS=--force` overrides that; the results are still labelled as not a benchmark.

## Nested results are not benchmarks

Timings from a virtualized host, such as the Lima development VM on Apple Silicon, are inflated by nesting (rule 22). The harness records whether the host is virtualized, and `bench/report.py` enforces the rule in code:

- The host counts as bare metal only when `systemd-detect-virt` prints `none` and `/proc/cpuinfo` has no `hypervisor` flag. If `systemd-detect-virt` is missing, virtualization is unknown and treated as virtualized.
- For any other host, the table's first line is `Development VM, nested virtualization: not a benchmark`.
- `--format readme`, the only form meant for the README, exits with status 2 and writes nothing for such a run.

A smoke run in the dev VM is a harness check. Its numbers say the harness works, not how fast emberpool is.

## What is measured

Everything is measured from outside the library, through the public API, with no timing hook in `src/` (decision D1 of the launch plan). The engine's methods are timed by replacing `FirecrackerEngine.restore` and `FirecrackerEngine.build_template` on the class with timing wrappers in the harness process, before any pool exists, and putting them back afterwards. The pool's engine subclasses `FirecrackerEngine` and calls these through `super()`, so the wrappers see every call. If a pool start records no template build or too few restores, the harness stops instead of reporting numbers without them.

All durations use `time.perf_counter()` in the harness process. Percentiles use the nearest-rank method: p50 and p99 are always one of the samples, and with fewer than 100 samples p99 is the maximum.

The code run is `print(1)` with the pool's default network policy, `deny`. A run counts only if the host recorded no error, the exit code is 0 and the output is `1`. Anything else is a failed run, counted by reason and left out of the latency samples. Guest output is compared, never stored.

For each pool size, in order:

### Pool startup

Wall time of `SandboxPool.__aenter__`: starting the host network policy, resolver and log reader, building the template (cold boot plus snapshot), restoring and checking the VMGenID probe VM, and restoring `size` VMs at once. One sample per size.

Leaves out: Python import time and settings checks in `SandboxPool()`. Teardown time (`__aexit__`) is recorded in the results file as `pool_shutdown_s` but not in the table.

### Warm run latency

Wall time of `await pool.run("print(1)")`, from the call to the returned `Result`, one run at a time. Before each run the harness waits until the replacement for every earlier run has finished restoring, so an idle VM is ready and no earlier restore is still competing for the CPU. A few untimed warm-up runs come first. Reported as p50, p99, min and max.

Each sample includes: taking an idle VM, starting its replacement restore in the background, connecting over vsock, starting a fresh `python3` in the guest, running the code, returning the frame, and destroying the VM (kill, network namespace teardown, trace collection, scratch drive listing), since `run` returns only after teardown.

Leaves out: the replacement restore that each run starts, which runs alongside the timed run but is waited for only between runs. Time spent waiting for an idle VM, since one is always ready. Code that does real work, imports modules or uses the network.

### Restore time

Duration of `FirecrackerEngine.restore`: creating the jail, linking the template files, copying the template's scratch drive, starting the jailer and Firecracker, waiting for its API socket, checking its cgroup, and loading the snapshot with `resume_vm`. Samples are grouped by the phase in which the restore finished: `startup`, `warmup`, `latency`, `throughput` and `shutdown`. The table reports p50 and p99 of the `latency` phase, the replacement restores that ran while only one run was in flight. All phases are kept in the results file.

Leaves out: per-VM network setup (namespace, veth, tap, nftables set) and trace registration, which the pool does before calling `restore`; the ledger bookkeeping in the pool's engine subclass; and the time for the guest agent to answer its first request, which falls in the run.

### Throughput

Runs per second with as many concurrent callers as the pool size, each calling `pool.run` in a loop until the fixed run count is used up. The rate is completed runs divided by the wall time from the first call to the last return.

Leaves out: a longer steady state. With a fixed pool size, throughput is bounded by how fast replacements restore; a caller that finds the pool empty waits, and that wait is included.

### Cold boot

Duration of `FirecrackerEngine.build_template`: copying the root filesystem, starting a jailed Firecracker, booting the guest kernel until the agent reports ready, pausing and writing a full snapshot. Samples come from each size's pool start plus extra starts of a size-1 pool (2 for `smoke`, 10 for `full`). Reported as p50 and max for comparison with the restore path.

Leaves out: the VMGenID probe and the network setup of a pool start.

## Recorded with every result

The results file holds the raw samples, not only summaries, and this host description:

- CPU model and count, memory, architecture and host kernel.
- Firecracker version, guest kernel version (read from the kernel image), and the file names, sizes and SHA-256 of the kernel and root filesystem. No local paths.
- emberpool version and git commit, and whether the checkout had uncommitted changes.
- Python version.
- `systemd-detect-virt` output, the `hypervisor` CPU flag and the resulting `virtualized` value.
- The scenario, pool settings (vCPUs, memory), run timeout and network policy.

## What the numbers do not tell you

- Behaviour under memory pressure, with many pools on one host, or with pool sizes other than those measured.
- The cost of network policy with allowlisted names, DNS lookups or real egress.
- Runs that print a lot of output, run long or start many processes.
- Variance between hosts of the same type: one run is one sample of one machine.
- x86_64: the harness runs there, but emberpool is verified on aarch64 only.
