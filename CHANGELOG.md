# Changelog

All notable changes to emberpool are listed here, newest first.

## Versioning

emberpool follows [semantic versioning](https://semver.org/), with the usual rule for 0.x releases: while the version is 0.x, a **minor** bump (0.1 to 0.2) may break the API, and a **patch** release (0.1.0 to 0.1.1) will not. Pre-releases such as `0.1.0a1` carry no stability promise; pip installs them only with `--pre`.

## 0.1.2 (2026-12-04)

WSL2 support, untested on a real Windows machine so far. No API changes.

### Added

- Under WSL, `emberpool check` names WSL-specific causes and their fixes: WSL1, nested virtualization off (no `/dev/kvm`), cgroup v2 not unified or missing controllers, kernel options missing from `/proc/config.gz`, and setup files on a Windows drive. Without `/dev/kvm` on WSL2, the platform check names `nestedVirtualization=true` in `.wslconfig`.
- CI: a manual-only `wsl-tests.yml` workflow runs the full test suite on a self-hosted runner inside WSL2 (setup in `docs/ci-wsl-runner.md`), and a workflow-lint job runs a pinned actionlint on every push and pull request.

### Fixed

- The README's demo GIF and links used relative paths, which PyPI cannot resolve; the GIF showed as a broken image on the PyPI page.

## 0.1.1 (2026-12-04)

The project moves from pre-alpha to alpha (`Development Status :: 3 - Alpha`): v0.1's features work end to end and the full test suite passes on aarch64 and x86_64, both under nested virtualization. It has not run on bare metal. No API changes.

### Added

- x86_64 is verified: the full test suite, VM tests included, passes as root on a GitHub-hosted x86_64 runner (nested KVM), run by the manual `vm-tests.yml` workflow. `emberpool setup` no longer calls the x86_64 guest kernel unverified.

### Documentation

- Setup steps for Windows 11 through WSL2 with nested virtualization. Untested.

### Fixed

- A setup test looked for the aarch64 name of the bound VMGenID device and failed on x86_64, where the device comes from ACPI.

## 0.1.0 (2026-12-04)

The first release without a pre-release tag, so `pip install emberpool` now installs it without `--pre`. The project is still pre-alpha: it runs end to end on an aarch64 development host under nested virtualization and has not been run on bare metal. Patch releases in 0.1.x will not break the API.

### Fixed

- On Windows, `SandboxPool()` crashed with `ModuleNotFoundError: fcntl` before reaching the platform check. It now raises `IsolationError` saying emberpool needs Linux with KVM, as on macOS.

### Added

- CI runs the unit tests on x86_64 as well as aarch64, and checks on macOS and Windows that the wheel installs and fails with the "needs Linux" message.
- A benchmark harness in the repository (`make bench`), not part of the package. It records the host's specs with every result and labels results from a virtualized host "not a benchmark".
- `examples/demo.py`, the script behind the demo recording.

### Documentation

- The README and API doc install from PyPI. The README notes that a web server must run a single worker, since each forked worker would start its own pool.

## 0.1.0a1 (2026-11-30)

The first pre-release. It runs end to end on an aarch64 development host under nested virtualization; it has not been run on bare metal.

### Sandboxes

- `SandboxPool` and `Sandbox`: an asyncio warm pool of Firecracker microVMs. A template VM is booted once and snapshotted when the guest agent is ready; sandboxes are restored from the snapshot, used for one run, and destroyed.
- Firecracker always runs under the jailer: chroot, uid/gid drop, seccomp and per-VMM cgroups.
- Each sandbox gets a fresh scratch drive as the overlay upper layer over one shared read-only root filesystem.
- `Settings` for file paths, `vcpus` and `memory_mib`, with `EMBERPOOL_*` environment variables for any field left unset. VMM cgroup limits follow the guest shape.
- The guest kernel must have VMGenID bound so restored clones reseed their random number generator; the pool refuses to start otherwise.
- A guest agent (standard library only) on vsock, with a strict length-prefixed JSON protocol. Each run starts a fresh `python3` process.
- The host enforces the run's timeout by killing the VM.

### Network policy and trace

- Default-deny egress. Each sandbox has its own network namespace with identical inside addressing.
- A host DNS resolver answers only allowlisted names, gives `NXDOMAIN` to everything else without an upstream lookup, and fills a per-VM nftables allow set, so IP literals and unlisted names are dropped.
- A host-recorded trace of every DNS query and connection verdict, with a versioned schema, returned in `Result.trace`. Guest output never enters it.
- The pool refuses to start when another firewall, such as Docker's, would silently drop sandbox traffic.
- The guest's IPv6 and multicast are off, so a deny run's trace has no background events.

### Results and errors

- `Result` with `stdout`, `stderr`, `exit_code`, `timed_out`, `trace`, an advisory `file_changes` list read from the scratch drive without mounting it, and a host-recorded `error` field.
- `IsolationError` is exported; every isolation step fails closed.
- `Trace.complete` marks a trace the host knows may be missing events, instead of failing the run; the pool drains each VM's DNS queries before collecting its trace.

### Operations

- A crash-recovery ledger: a pool records every host resource it creates, and the next start with the same prefix removes what a killed pool left behind, by exact name.
- An `emberpool` command: `setup` downloads and verifies Firecracker, the guest kernel and Alpine against pinned SHA256s, builds the guest image without Docker and writes a config file; `check` reports what is missing; `teardown` removes what setup created.
- A clear error on hosts without Linux or `/dev/kvm`, and a pointer to `sudo emberpool setup` when the host is not set up.
- Default limits: a 30 s `run()` timeout, a 1 GiB scratch drive, and at most 256 processes for user code inside the guest.
- `make` targets for setup, checks, tests, a one-shot runner and a leftover check.
- Package metadata for PyPI, a CI matrix for Python 3.12 to 3.15, and a tag-triggered release workflow using Trusted Publishing.
- Documentation: scope and trust model, setup with a production checklist, API reference, decisions and engineering rules.
