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

### Idle memory

What an idle VM costs the host. Measured twice per pool size, each time with the pool idle and `size` VMs waiting: right after pool startup, before any run, and again after the throughput phase, once every run's replacement has been restored. The harness waits one second before each measurement so the last restored VM reaches the idle queue.

- **Idle memory per VM (PSS).** The headline figure. The `Pss` line of `/proc/<pid>/smaps_rollup` for each Firecracker process of the pool, reported as p50 and max per VM and as a sum over the pool. The results file also keeps `Rss`, `Pss_Anon` and `Pss_File` per VM.
- **Host memory used per VM.** The drop in host `MemAvailable` (from `/proc/meminfo`) between a baseline without the pool and the idle measurement, divided by the number of running VMs. A cross-check on PSS, not a replacement for it.

#### Sampling MemAvailable and the noise rule

Every `MemAvailable` reading, baselines included, is 5 samples taken 0.2 s apart (at most 0.8 s per reading). The reading is their median (nearest rank, so always one of the samples), and its spread, max minus min, is recorded as the noise estimate. The results file keeps the raw samples.

The baselines are:

- **After startup:** a reading taken just before the pool starts.
- **After the timed runs:** a reading taken just after the pool has closed, one second after its shutdown returns. Shutdown happens at that point anyway, so nothing extra is torn down for it. A reading from before the pool started would be stale by then: the harness itself, the resolver and the host's page cache have all moved in the meantime. Comparing with the host a moment later, minus the pool, measures what the pool held at the end and nothing else. If the pool does not close normally there is no baseline and no host figure for that moment; PSS is still reported.

The noise is the larger of two estimates:

- **Jitter:** the two readings' spreads (max - min) added together. It is how much `MemAvailable` moves within a fraction of a second.
- **Drift:** `|before-pool median - after-shutdown median|` for that pool size. Both baselines are taken with no pool running, so their difference is how far host-wide `MemAvailable` wandered over the whole measurement window, which for a size spans the warm-up, latency and throughput phases.

On a busy host, drift and not jitter is the real noise. Over a fraction of a second `MemAvailable` barely moves, so the spread of 5 samples is small. Over the minutes between two readings, though, the page cache grows and shrinks, the harness and the host resolver allocate and free memory, and other processes come and go, so the figure can wander much further. That is larger than the per-VM difference being measured, and jitter alone would pass it off as a result. The same drift is applied to both host figures: the startup figure's baseline is minutes older than the after-shutdown one, so it is subject to the same wander.

If either baseline is missing (for example, the pool did not close normally) there is no drift estimate. The noise falls back to jitter and the results file records the drift as unknown (`drift_bytes: null`, `noise_source: "jitter (drift unknown)"`).

When the change is within the noise (`|baseline - idle| <= noise`, the same test as per VM after dividing both by the VM count), the per-VM figure is reported as `below noise` in the table and in the results file (`per_vm_bytes`), not as a number. Otherwise the number is shown, negative or not. The raw `delta_bytes`, `jitter_bytes`, `drift_bytes` and `noise_bytes` are always kept next to it, together with `noise_source` (`jitter`, `drift` or `jitter (drift unknown)`), and nothing is clamped to zero. The memory table shows the noise per VM next to each figure and says which estimate set it.

Before schema `emberpool-bench/3`, each figure came from single readings and the after-runs figure was compared with the before-pool baseline. A drop of a few MiB per VM is smaller than how far `MemAvailable` moves on its own over the minutes of a run, so that figure could come out negative even though the VMs still held memory. Old files are rendered as they were, with a note that they have no noise estimate.

The pids come from host facts only: the harness wraps `FirecrackerEngine.restore`, `kill` and `cleanup` as it does for timing (D1), takes the pid from the `VMHandle` each restore returns, and drops it when the VM is killed or cleaned up. Before and after reading `smaps_rollup`, it checks that `/proc/<pid>/cmdline` is still a Firecracker started with `--id <vm_id>`, so a reused pid is never counted. Nothing comes from the guest. Every read is capped in size; a file that is larger than the cap, missing its line, or truncated gives no sample, and a process that exits between listing and reading is counted as gone (the memory table shows `measured of listed`).

#### What PSS and MemAvailable measure

RSS counts every page a process has mapped, so pages shared between processes are counted once in each. PSS (proportional set size) divides each shared page among the processes that map it: a page mapped by four VMs adds a quarter of its size to each. The PSS values of all processes on a host add up to the memory they actually use.

`MemAvailable` is the kernel's estimate of how much memory could be given to new work without swapping, counting free memory plus page cache and other memory it can reclaim. Its drop while the pool is idle is a host-wide view of what the pool holds, including memory that belongs to no Firecracker process.

#### Why PSS is smaller than the guest size

Each guest has 512 MiB, but a restore does not copy the snapshot's memory. Firecracker maps the template's memory file privately (copy-on-write), so every clone starts out reading the same pages of that file through the host page cache. A clone gets its own copy of a page only when its guest writes to it. Pages the guest never touches after restore are not mapped at all. An idle clone's PSS is therefore its own written pages (`Pss_Anon`) plus its share of the file pages it has read (`Pss_File`), plus Firecracker's own memory, and is expected to be far below the guest size. The more clones share the file, the smaller each one's share.

#### What these numbers leave out

- **Page cache.** The snapshot memory file's pages in the page cache belong to no process. PSS counts only a mapping process's share of them, and `MemAvailable` counts clean page cache as available. Under memory pressure the kernel can drop those pages and the clones then read them from disk again, which costs time, not memory; this harness does not measure that.
- **Memory a guest touches during a run.** Both measurements are of idle VMs. A run writes to guest memory (a fresh `python3`, the code's own data), each written page becomes the clone's own, and the VM is destroyed right after. The peak of a VM in use is not measured.
- **KSM.** If kernel same-page merging is enabled on the host, it can merge identical private pages between clones over time, which lowers both numbers. The harness neither enables nor reports it.
- **Noise in `MemAvailable`.** It is host-wide: anything else that allocates or frees memory during the run, including the harness itself, the host resolver and other processes, moves it. Sampling and the noise rule (jitter or drift, whichever is larger) keep most of that noise from being reported as a result. Drift is measured only between the two baselines; a burst that comes and goes between them is not caught. PSS per process is the more precise of the two.
- The jailer, network namespaces, nftables state and kernel memory per VM, beyond what shows in `MemAvailable`.

## Recorded with every result

The results file holds the raw samples, not only summaries, and this host description:

- CPU model and count, memory, architecture and host kernel.
- Firecracker version, guest kernel version (read from the kernel image), and the file names, sizes and SHA-256 of the kernel and root filesystem. No local paths.
- emberpool version and git commit, and whether the checkout had uncommitted changes.
- Python version.
- `systemd-detect-virt` output, the `hypervisor` CPU flag and the resulting `virtualized` value.
- The scenario, pool settings (vCPUs, memory), run timeout and network policy.

The results file's `schema` is `emberpool-bench/4`. `/2` added idle memory (a `memory` object per size); `/3` made each `MemAvailable` reading a set of samples, added the after-shutdown baseline and the host figure with its noise (`host` on each idle measurement); `/4` made the noise the larger of jitter and drift and records both and which one set it. `bench.report` still reads `/1` files (with `n/a` in the memory columns), `/2` files (as they were, with a note), and `/3` files, which keep the raw readings and are rendered with the current noise rule.

## What the numbers do not tell you

- Behaviour under memory pressure, with many pools on one host, or with pool sizes other than those measured. Idle memory per VM in particular depends on how many clones share the snapshot's pages.
- The cost of network policy with allowlisted names, DNS lookups or real egress.
- Runs that print a lot of output, run long or start many processes.
- Variance between hosts of the same type: one run is one sample of one machine.
- x86_64: the harness runs there, but emberpool is verified on aarch64 only.
