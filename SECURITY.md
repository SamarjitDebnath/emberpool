# Security policy

emberpool runs untrusted code, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, pull request or discussion for a suspected vulnerability.

Please include:

- the emberpool version or commit, the Firecracker version, the guest kernel, and the host architecture and distribution;
- what the sandboxed code can do that it should not, and the code or steps that show it;
- whether you tested on bare metal or under nested virtualization.

emberpool is maintained by one person, so responses are best effort. You will get an acknowledgement, and a fix or an explanation, through the private report. Please allow time for a fix and a release before you disclose publicly; we will agree on a date together and credit you unless you prefer otherwise.

## Supported versions

emberpool is pre-alpha. Only the latest release gets security fixes; there are no backports.

| Version | Supported |
|---|---|
| 0.1.0a1 (latest pre-release) | Yes |
| Anything older, or an unreleased commit | No |

## Scope

The [trust model](docs/00-scope.md#trust-model) lists what emberpool guarantees. A way for code inside a sandbox to break any of these is in scope:

- reaching the host kernel or host processes, or escaping the jailer's confinement;
- network egress that the caller did not allowlist, including by IP literal or DNS tunnelling;
- a DNS query or connection attempt that is missing from, or misreported in, the host trace;
- outliving the run's timeout, or exceeding the documented resource limits in a way that harms the host or other sandboxes;
- seeing data from another run or from the host (environment, files, credentials);
- host-side bugs where guest data reaches a path, a command, an nftables rule or a log format, or where the host mounts or unsafely parses the scratch drive;
- resources that emberpool leaves behind after teardown in a way an attacker can exploit.

Out of scope, because they are documented limitations rather than broken guarantees:

- forged `stdout`, `stderr` or `exit_code`: these come from the guest and are a convenience only;
- an incomplete file-change list: it is advisory and shows end state only;
- timing and microarchitectural side channels between VMs on the same host;
- running emberpool other than as documented, for example with Firecracker outside the jailer or with a different guest kernel;
- vulnerabilities in Firecracker, KVM or the Linux kernel themselves: please report those to their projects. If emberpool's configuration makes one reachable, that is in scope.
