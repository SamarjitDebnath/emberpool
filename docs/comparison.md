# How emberpool compares

Related: [scope](00-scope.md) · [threat model](decisions/0001-threat-model.md)

This compares emberpool with three other sandboxes for AI agent code, on the points emberpool is built around: egress policy, a host-side record of network activity, how you run it, and self-hosting. Facts about the other projects come only from their own pages, read on 2026-11-30 (sources below). "Not documented" means the page did not say; it does not mean the feature is missing. Corrections are welcome.

| | emberpool | microsandbox | CubeSandbox | E2B |
|---|---|---|---|---|
| Isolation | Firecracker microVM, run under its jailer | microVM (VMM not named; libkrun is credited) | microVM on RustVMM and KVM | Firecracker microVM |
| Egress by default | Denied | Not documented | Not documented | Allowed |
| Allowlist by | Domain name, resolved by emberpool's own resolver | Host name, plus ports | Domain, path and method (L7 proxy) | Domain name (ports 80 and 443 only), IP address or CIDR |
| Where egress is enforced | Host: nftables, per-VM allow set filled by the host resolver | Not documented | Host side: eBPF kernel policy plus an L7 egress proxy | Host side: per-sandbox nftables plus an SNI/Host-inspecting proxy |
| Record of DNS queries and connection attempts returned to the caller | Yes: every DNS query and every allowed or dropped connection, per run, in `Result.trace` | Not documented | Proxy "access auditing" is listed; DNS queries and blocked attempts not documented | Not documented |
| How you run it | A Python library inside your own process | An embeddable library that spawns VMs as child processes; also a CLI and MCP server | A self-hosted multi-component service (API, scheduler, proxy, node agent) | A hosted cloud service; also self-hostable |
| Self-hosting | Only self-hosted | Runs locally | Single node or cluster: Terraform, Kubernetes (preview), bare metal | Docker Compose on one Linux host with KVM; Terraform for GCP, AWS and Azure; Kubernetes |
| Host platforms | Linux with KVM; verified on aarch64 and x86_64 (nested virtualization only); Windows 11 through WSL2 untested | macOS on Apple Silicon, Linux with KVM, Windows with WHP | x86_64 Linux with KVM; ARM64 support also stated | Linux with KVM (self-hosted) |
| License | MIT | Apache 2.0 | Apache 2.0 | Apache 2.0 (runtime) |

## Where emberpool differs

- **Deny by default.** Code has no network until the caller names the domains it may reach.
- **A host-recorded audit trail returned with every result.** Each run's DNS queries and connection verdicts, allowed and dropped, come back in `Result.trace`, recorded on the host where the sandboxed code cannot alter them. None of the other three documents returning such a record to the caller.
- **A library, not a service.** There is no server to run; the pool lives in the caller's process.

## Where the others go further

- **Platforms.** microsandbox runs on macOS and Windows; CubeSandbox and E2B run on x86_64. emberpool runs on Linux only, verified on aarch64 and x86_64 under nested virtualization; on Windows it needs WSL2, which is untested.
- **Scale and operations.** CubeSandbox and E2B scale to clusters and offer managed or one-command deployments; emberpool is one pool on one host.
- **Maturity.** emberpool is pre-alpha; E2B runs as a hosted service.
- **Richer egress rules.** CubeSandbox filters by path and method, and E2B can inject headers and secrets through its proxy.

## Sources

- microsandbox README, v0.6.17: <https://raw.githubusercontent.com/superradcompany/microsandbox/v0.6.17/README.md>
- CubeSandbox repository: <https://github.com/TencentCloud/CubeSandbox>
- E2B internet access docs: <https://docs.e2b.dev/network/internet-access>
- E2B self-hostable runtime: <https://github.com/e2b-dev/infra>
