# Security policy

emberpool runs untrusted code, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, pull request or discussion for a suspected vulnerability.

Please include:

- the emberpool version or commit, the Firecracker version, the guest kernel, and the host architecture and distribution (and, on Windows, the WSL version);
- the pool's configuration that matters for the report: network policy, `FilePolicy`, elastic or fixed size, and whether saved templates are in use;
- what the sandboxed code can do that it should not, and the code or steps that show it;
- whether you tested on bare metal or under nested virtualization.

emberpool is maintained by one person, so responses are best effort. You will get an acknowledgement, and a fix or an explanation, through the private report. Please allow time for a fix and a release before you disclose publicly; we will agree on a date together and credit you unless you prefer otherwise.

## Supported versions

emberpool is alpha. Only the latest release gets security fixes; there are no backports. In 0.x a minor release (0.2 to 0.3) may change the API, so a fix may require upgrading across one.

| Version | Supported |
|---|---|
| 0.2.x (latest) | Yes |
| 0.1.x and pre-releases | No: upgrade to 0.2 |
| An unreleased commit | No |

Upgrading from 0.1 needs a rebuilt guest image, because the host and guest protocol changed to version 2. `sudo emberpool setup` rebuilds it.

## Scope

The [trust model](docs/00-scope.md#trust-model) lists what emberpool guarantees. A way for code inside a sandbox to break any of these is in scope:

- reaching the host kernel or host processes, or escaping the jailer's confinement;
- network egress that the caller did not allowlist, including by IP literal or DNS tunnelling;
- a DNS query or connection attempt that is missing from, or misreported in, the host trace;
- outliving the run's timeout, or exceeding the documented resource limits in a way that harms the host or other sandboxes;
- seeing data from another run or from the host (environment, files, credentials);
- host-side bugs where guest data reaches a path, a command, an nftables rule or a log format, or where the host mounts or unsafely parses the scratch drive;
- resources that emberpool leaves behind after teardown in a way an attacker can exploit;
- **file transfer:** moving any file in or out without a `FilePolicy` that allows that direction; an input written outside the run's `in/` folder or as anything but a read-only regular file; the host reading an output the caller did not name, following a symlink, reading a device, FIFO or hard-linked file, mounting the scratch drive, or exceeding the policy's size, count or time limits; any way for the guest to push a file to the host;
- **saved templates:** the pool restoring a saved template that does not match its manifest, this host or these settings, or whose files changed; a store entry that makes the host follow a symlink, write outside the store, or delete something that is not its own;
- **the pool itself:** a way for guest code to change the pool's sizing, shrinking or statistics (they must depend on host facts only), or to get a VM reused for a second run.

Out of scope, because they are documented limitations rather than broken guarantees:

- forged `stdout`, `stderr` or `exit_code`: these come from the guest and are a convenience only;
- the content of output files: the host reads exactly the files the caller asked for, but what the code wrote in them is untrusted data, like `stdout`;
- the guest's wall clock: it is set from the host before each run as a convenience, and code in the sandbox can change it; trace times are recorded on the host;
- no KASLR in the guest kernel: the supported kernel is built without it, so every sandbox has the same kernel layout (see the [threat model](docs/decisions/0001-threat-model.md)). A guest-kernel exploit is in scope only if it reaches the host or another sandbox;
- an incomplete file-change list: it is advisory and shows end state only;
- timing and microarchitectural side channels between VMs on the same host;
- running emberpool other than as documented, for example with Firecracker outside the jailer, with a different guest kernel, or with `template_dir` on a filesystem the store does not trust;
- results from nested virtualization alone (a Linux VM on a Mac, WSL2, a cloud VM with nested KVM) where the weakness is in the outer hypervisor rather than in emberpool;
- vulnerabilities in Firecracker, KVM or the Linux kernel themselves: please report those to their projects. If emberpool's configuration makes one reachable, that is in scope.
