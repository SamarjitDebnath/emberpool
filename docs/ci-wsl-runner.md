# WSL2 test runner

How to run the full test suite, vm tests included, on a Windows 11 PC through a GitHub Actions self-hosted runner inside WSL2. The workflow is `.github/workflows/wsl-tests.yml`.

Related: [setup](10-setup.md) · [rules](40-rules.md)

WSL2 is a Hyper-V VM, so Firecracker runs under nested virtualization there. Timings from this runner are never benchmarks.

## What the workflow does

It starts only when you start it by hand (`workflow_dispatch`); never on push, pull request or schedule, and only in the main repository, not in forks. It runs on a runner with the labels `self-hosted`, `Linux`, `X64` and `wsl`, with read-only repository permissions and no stored git credentials. One run at a time; a second one waits.

1. Prints host facts: kernel, `/proc/version`, `/dev/kvm`, the cgroup filesystem and controllers.
2. Creates a private venv in the runner's temp folder (never `.venv` in the checkout).
3. `emberpool setup` into a folder for this run only, `/var/lib/ep-wsl-ci-<run id>-<attempt>`, then `emberpool check`. It never touches `/var/lib/emberpool`.
4. Runs the full suite as root with the test prefix `ep-wsl`.
5. Always, even after a failure: `make leftovers`, `emberpool teardown` of the run's folder and prefix, and removal of the venv.

It installs no packages and never changes the firewall.

## 1. Prerequisites

1. Follow [Running on Windows (WSL2, untested)](10-setup.md#running-on-windows-wsl2-untested) up to and including step 5: `/dev/kvm` exists and `/sys/fs/cgroup` is `cgroup2fs`.
2. Inside Ubuntu, install the host tools and what the runner needs:

   ```
   sudo apt install nftables iproute2 e2fsprogs make git curl
   ```

3. If Docker Engine runs inside the same Ubuntu distribution, `emberpool check` fails and names the two `DOCKER-USER` rules to add for the prefix `ep-wsl`. Add them yourself if you accept them; the workflow will not. Docker Desktop runs in its own distribution and does not need this.

## 2. A user for the runner

Run the runner as its own Linux user inside Ubuntu, not as your everyday user. The example name is `ghrunner`.

```
sudo adduser --disabled-password --gecos "" ghrunner
```

The workflow needs passwordless `sudo` for two things: `env` (which runs `uv` as root for setup, check, the tests and teardown) and `nft list tables` (for `make leftovers`). Create the entry with `sudo visudo -f /etc/sudoers.d/ghrunner-emberpool`:

```
ghrunner ALL=(root) NOPASSWD: /usr/bin/env, /usr/sbin/nft list tables
```

**This is root.** `env` runs any program, so the entry gives `ghrunner` passwordless root in this distribution. The narrow list only keeps other commands out by accident; it is not a security boundary. Root in WSL can also read and write your Windows drives under `/mnt/c` as your Windows user. What actually protects the PC is that jobs run only when you start them, only from this repository, and only while the runner is running. For more separation, use a WSL distribution kept only for the runner, and set `[automount] enabled=false` in its `/etc/wsl.conf`. Remove the sudoers file when you stop using the runner.

## 3. Install the runner inside WSL

Use the **Linux x64** runner, installed inside Ubuntu, not the Windows runner.

1. On GitHub: repository → Settings → Actions → Runners → **New self-hosted runner** → Linux, x64.
2. In Ubuntu, as `ghrunner` (`sudo -iu ghrunner`), run the download and `./config.sh` commands GitHub shows, in the runner user's home folder (on WSL's own filesystem, not under `/mnt/c`).
3. When `config.sh` asks for additional labels, enter `wsl`. Or pass `--labels wsl` to `config.sh`.
4. Do **not** install it as a service (`svc.sh`). Start it only while testing:

   ```
   cd ~/actions-runner && ./run.sh
   ```

   Stop it with Ctrl+C when the run is done.

## 4. Repository settings

Once, in the repository's Settings → Actions → General:

- Fork pull request workflows from outside collaborators: **Require approval for all external contributors**.
- Workflow permissions: **Read repository contents and packages permissions**.

## 5. Run it

With the runner started:

```
gh workflow run wsl-tests.yml --ref main
gh run watch
```

`--ref` may name another branch of this repository; the job then runs that branch's code as root on your PC, so only use branches you have read. The workflow must be on the default branch before it can be started.

## 6. Read the results

```
gh run view --log-failed      # only the failing steps
gh run view --log             # everything
```

A good run has:

- **emberpool setup and check**: `host OK`.
- **Full test suite as root**: no failures, and the vm tests listed as `PASSED`, not `SKIPPED` (`-rs` prints each skip reason).
- **Leftovers**: nothing listed above `leftover check done`.
- **emberpool teardown**: `teardown done`.

If teardown lists something it could not remove, remove it by its exact name (rule 10 in [rules](40-rules.md)). With the runner stopped, nothing else runs on the PC.

## Security rules

- The runner executes this repository's code as root on your PC. Treat starting a run like running the code yourself.
- Manual start only. Never add `push`, `pull_request`, `pull_request_target` or `schedule` to `wsl-tests.yml`.
- The job runs only in the main repository (`if: github.repository == ...`), never in a fork.
- Fork pull request workflows need your approval (section 4).
- Read-only `GITHUB_TOKEN`, and the checkout keeps no credentials.
- Run the runner only while testing; no service, no always-on runner.
- The workflow never edits firewall rules; you decide what to add.
