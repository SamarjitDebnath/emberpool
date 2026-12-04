"""WSL awareness in `emberpool check` and the platform guard, with fake /proc,
/dev and /sys trees. No root, no VMs, no real WSL needed."""

from __future__ import annotations

import gzip
import sys
from pathlib import Path

import pytest

from emberpool import _settings, _setup, _wsl, cli
from emberpool._settings import platform_problem as real_platform_problem  # unpatched
from tests.test_cli import ARCH, CheckHost, do_setup

WSL2_RELEASE = "5.15.167.4-microsoft-standard-WSL2\n"
WSL2_VERSION = (
    "Linux version 5.15.167.4-microsoft-standard-WSL2 (root@f9c826d3017f) "
    "(gcc (GCC) 11.2.0, GNU ld (GNU Binutils) 2.37) #1 SMP Tue Nov 5 00:21:55 UTC 2024\n"
)
WSL1_RELEASE = "4.4.0-19041-Microsoft\n"
WSL1_VERSION = "Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com) (gcc version 5.4.0 (GCC) ) #3996-Microsoft\n"
LINUX_RELEASE = "6.8.0-49-generic\n"
LINUX_VERSION = "Linux version 6.8.0-49-generic (buildd@lcy02-amd64-028) (gcc 13.2.0) #49-Ubuntu SMP\n"

FULL_CONFIG = "".join(f"{name}=y\n" for name in _wsl.KERNEL_OPTIONS)
ROOT_MOUNT = "22 1 8:48 / / rw,relatime shared:1 - ext4 /dev/sdd rw,discard\n"
DRIVE_MOUNT = (
    "80 22 0:62 / /mnt/c rw,noatime shared:40 - 9p C:\\134 "
    "rw,dirsync,aname=drvfs;path=C:\\;uid=1000;gid=1000,mmap,access=client,msize=65536,trans=fd\n"
)


def make_tree(
    root: Path,
    *,
    release: str = WSL2_RELEASE,
    version: str = WSL2_VERSION,
    kvm: bool = True,
    config: str | None = FULL_CONFIG,
    mountinfo: str | None = ROOT_MOUNT + DRIVE_MOUNT,
    controllers: str | None = "cpuset cpu io memory hugetlb pids rdma misc\n",
) -> Path:
    (root / "proc" / "sys" / "kernel").mkdir(parents=True)
    (root / "proc" / "self").mkdir()
    (root / "dev").mkdir()
    (root / "proc" / "sys" / "kernel" / "osrelease").write_text(release)
    (root / "proc" / "version").write_text(version)
    if kvm:
        (root / "dev" / "kvm").write_bytes(b"")  # existence is what is checked
    if config is not None:
        (root / "proc" / "config.gz").write_bytes(gzip.compress(config.encode()))
    if mountinfo is not None:
        (root / "proc" / "self" / "mountinfo").write_text(mountinfo)
    cg = root / "sys" / "fs" / "cgroup"
    cg.mkdir(parents=True)
    if controllers is not None:
        (cg / "cgroup.controllers").write_text(controllers)
    return root


def cg(root: Path) -> Path:
    return root / "sys" / "fs" / "cgroup"


# -- detection -----------------------------------------------------------------------


def test_detects_wsl2(tmp_path):
    root = make_tree(tmp_path)
    assert _wsl.wsl_version(root) == 2 and _wsl.is_wsl(root)


def test_detects_wsl1(tmp_path):
    root = make_tree(tmp_path, release=WSL1_RELEASE, version=WSL1_VERSION)
    assert _wsl.wsl_version(root) == 1 and _wsl.is_wsl(root)


def test_plain_linux_is_not_wsl(tmp_path):
    root = make_tree(tmp_path, release=LINUX_RELEASE, version=LINUX_VERSION)
    assert _wsl.wsl_version(root) == 0 and not _wsl.is_wsl(root)
    assert _wsl.diagnose(root=root, cgroup_root=cg(root)) == _wsl.Diagnosis()
    assert _wsl.kvm_problem(root) is None


def test_no_proc_is_not_wsl(tmp_path):
    assert not _wsl.is_wsl(tmp_path)  # macOS, or /proc unreadable


def test_custom_wsl2_kernel_counts_as_wsl2(tmp_path):
    root = make_tree(tmp_path, release="6.6.36-custom-microsoft\n", version="Linux version 6.6.36-custom-microsoft\n")
    assert _wsl.wsl_version(root) == 2


def test_detection_from_version_alone(tmp_path):
    root = make_tree(tmp_path, release="")
    (root / "proc" / "sys" / "kernel" / "osrelease").unlink()
    assert _wsl.wsl_version(root) == 2


def test_oversized_proc_file_is_ignored(tmp_path):
    root = make_tree(tmp_path, release=LINUX_RELEASE, version="x" * (_wsl._SMALL_MAX + 1) + "microsoft")
    assert _wsl.wsl_version(root) == 0


# -- diagnostics ---------------------------------------------------------------------


def test_healthy_wsl2_has_no_problems(tmp_path):
    root = make_tree(tmp_path)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root), paths={"jail_base": Path("/var/lib/emberpool/jail")})
    assert d.failures == [] and d.warnings == []


def test_wsl1_says_convert(tmp_path):
    root = make_tree(tmp_path, release=WSL1_RELEASE, version=WSL1_VERSION, kvm=False)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert len(d.failures) == 1
    assert "WSL1" in d.failures[0] and "wsl --set-version" in d.failures[0]


def test_missing_kvm_names_wslconfig(tmp_path):
    root = make_tree(tmp_path, kvm=False)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert len(d.failures) == 1
    line = d.failures[0]
    assert "needs KVM" in line and "nestedVirtualization=true" in line and "[wsl2]" in line
    assert ".wslconfig" in line and "wsl --shutdown" in line and "Windows 11" in line


def test_not_cgroup2(tmp_path):
    root = make_tree(tmp_path, controllers=None)  # cgroup v1 or hybrid: no cgroup.controllers
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert len(d.failures) == 1
    line = d.failures[0]
    assert "not a unified cgroup v2" in line and "kernelCommandLine=cgroup_no_v1=all" in line
    assert "systemd=true" in line and "/etc/wsl.conf" in line and "wsl --shutdown" in line


def test_missing_controllers(tmp_path):
    root = make_tree(tmp_path, controllers="cpuset cpu io\n")
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert len(d.failures) == 1
    assert "lacks memory, pids" in d.failures[0] and "cgroup_no_v1=all" in d.failures[0]


def test_config_gz_absent_is_a_warning(tmp_path):
    root = make_tree(tmp_path, config=None)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert d.failures == []
    assert len(d.warnings) == 1 and "/proc/config.gz" in d.warnings[0]


def test_config_gz_corrupt_or_huge_is_a_warning(tmp_path):
    root = make_tree(tmp_path, config=None)
    gz = root / "proc" / "config.gz"
    gz.write_bytes(b"not gzip")
    assert _wsl.kernel_config(root) is None
    gz.write_bytes(gzip.compress(b"#" * (_wsl._CONFIG_MAX + 10)))  # small file, large when unpacked
    assert _wsl.kernel_config(root) is None
    assert len(_wsl.diagnose(root=root, cgroup_root=cg(root)).warnings) == 1


def test_config_gz_missing_options(tmp_path):
    config = FULL_CONFIG.replace("CONFIG_NETFILTER_NETLINK_LOG=y\n", "# CONFIG_NETFILTER_NETLINK_LOG is not set\n")
    config = config.replace("CONFIG_VETH=y\n", "CONFIG_VETH=m\n")  # a module is fine
    config = config.replace("CONFIG_NFT_MASQ=y\n", "")
    root = make_tree(tmp_path, config=config)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root))
    assert len(d.failures) == 1
    line = d.failures[0]
    assert "CONFIG_NETFILTER_NETLINK_LOG (nflog" in line and "CONFIG_NFT_MASQ" in line
    assert "CONFIG_VETH" not in line
    assert "kernel=C:\\\\path\\\\to\\\\bzImage" in line and ".wslconfig" in line


def test_kernel_config_parses_values(tmp_path):
    root = make_tree(tmp_path, config="# comment\nCONFIG_A=y\nCONFIG_B=m\nCONFIG_C=\"x\"\n# CONFIG_D is not set\n")
    assert _wsl.kernel_config(root) == {"CONFIG_A": "y", "CONFIG_B": "m", "CONFIG_C": '"x"'}


def test_drive_mount_detected(tmp_path):
    root = make_tree(tmp_path)
    paths = {
        "setup folder": Path("/mnt/c/Users/me/emberpool"),
        "jail_base": Path("/mnt/c/Users/me/emberpool/jail"),
        "rootfs": Path("/var/lib/emberpool/rootfs.ext4"),
    }
    d = _wsl.diagnose(root=root, cgroup_root=cg(root), paths=paths)
    assert len(d.failures) == 1
    line = d.failures[0]
    assert "Windows drive (9p at /mnt/c)" in line
    assert "setup folder /mnt/c/Users/me/emberpool" in line and "jail_base" in line
    assert "rootfs" not in line.split(":")[1] and "--dir /var/lib/emberpool" in line


def test_drive_mount_types_and_escapes():
    rows = [
        _wsl.Mount("/", "ext4", "/dev/sdd"),
        _wsl.Mount("/mnt/d", "drvfs", "D:\\"),
        _wsl.Mount("/mnt/wsl/data", "virtiofs", "share"),
        _wsl.Mount("/mnt/c/linux", "ext4", "/dev/sde"),  # a Linux fs mounted under /mnt/c
    ]
    assert _wsl.windows_mount(Path("/mnt/d/x"), rows) == "drvfs at /mnt/d"
    assert _wsl.windows_mount(Path("/mnt/wsl/data/x"), rows) == "virtiofs at /mnt/wsl/data"
    assert _wsl.windows_mount(Path("/mnt/c/linux/jail"), rows) is None
    assert _wsl.windows_mount(Path("/mnt/dd/x"), rows) is None
    assert _wsl.windows_mount(Path("/srv/jailer"), rows) is None
    # No mount table: the /mnt/<letter> path alone decides.
    assert _wsl.windows_mount(Path("/mnt/e/ep"), None) == "under /mnt/e"
    assert _wsl.windows_mount(Path("/srv/jailer"), None) is None


def test_mountinfo_parsing(tmp_path):
    info = (
        ROOT_MOUNT
        + "90 22 0:70 / /mnt/my\\040drive rw - 9p E:\\134 rw\n"
        + "91 22 0:71 / /opt rw shared:3 master:1 - tmpfs tmpfs rw\n"
        + "garbage line\n"
    )
    root = make_tree(tmp_path, mountinfo=info)
    table = _wsl.mounts(root)
    assert table is not None
    assert [m.point for m in table] == ["/", "/mnt/my drive", "/opt"]
    assert table[1].fstype == "9p" and table[2].fstype == "tmpfs"
    assert _wsl.windows_mount(Path("/mnt/my drive/ep"), table) == "9p at /mnt/my drive"


def test_no_mountinfo_falls_back_to_path(tmp_path):
    root = make_tree(tmp_path, mountinfo=None)
    d = _wsl.diagnose(root=root, cgroup_root=cg(root), paths={"jail_base": Path("/mnt/c/jail")})
    assert len(d.failures) == 1 and "under /mnt/c" in d.failures[0]


def test_everything_wrong_one_line_each(tmp_path):
    root = make_tree(tmp_path, kvm=False, controllers=None, config="CONFIG_NET_NS=y\n")
    d = _wsl.diagnose(root=root, cgroup_root=cg(root), paths={"jail_base": Path("/mnt/c/j")})
    assert len(d.failures) == 4
    assert all("\n" not in line for line in d.failures)


# -- platform guard ------------------------------------------------------------------


def test_platform_problem_on_wsl_without_kvm(monkeypatch, tmp_path):
    root = make_tree(tmp_path / "host", kvm=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", tmp_path / "no-kvm")
    monkeypatch.setattr(_wsl, "ROOT", root)
    problem = real_platform_problem()
    assert problem is not None and "nestedVirtualization=true" in problem and ".wslconfig" in problem
    assert problem.startswith("emberpool needs KVM")


def test_platform_problem_on_wsl1(monkeypatch, tmp_path):
    root = make_tree(tmp_path / "host", release=WSL1_RELEASE, version=WSL1_VERSION, kvm=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", tmp_path / "no-kvm")
    monkeypatch.setattr(_wsl, "ROOT", root)
    problem = real_platform_problem()
    assert problem is not None and "WSL1" in problem


def test_platform_problem_unchanged_off_wsl(monkeypatch, tmp_path):
    root = make_tree(tmp_path / "host", release=LINUX_RELEASE, version=LINUX_VERSION, kvm=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", tmp_path / "no-kvm")
    monkeypatch.setattr(_wsl, "ROOT", root)
    assert real_platform_problem() == (
        f"emberpool needs KVM: {tmp_path / 'no-kvm'} does not exist on this host. Use bare metal, "
        "or a VM or instance type with (nested) virtualization enabled."
    )
    monkeypatch.setattr(sys, "platform", "darwin")
    problem = real_platform_problem()
    assert problem is not None and "needs Linux" in problem


# -- emberpool check -----------------------------------------------------------------


@pytest.fixture
def host(monkeypatch, tmp_path):
    for var in [*_settings._ENV.values(), _settings.CONFIG_ENV]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(_setup.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    return tmp_path


async def run_check(env, root, cgroup_root, **kw):
    return await _setup.check(env, runner=CheckHost(), arch=ARCH, cgroup_root=cgroup_root, root=True,
                              wsl_root=root, **kw)


async def test_check_unchanged_off_wsl(host):
    layout = _setup.Layout(host / "ep")
    await do_setup(layout)
    env = {_settings.CONFIG_ENV: str(layout.config)}
    for name, tree in {
        "linux": {"release": LINUX_RELEASE, "version": LINUX_VERSION, "controllers": "cpu memory\n"},
        "noproc": None,
    }.items():
        root = host / name
        if tree is None:
            root.mkdir()
            cgroup_root = host / "cg-none"
        else:
            make_tree(root, **tree)  # type: ignore[arg-type]
            cgroup_root = cg(root)
        before = await _setup._check_host(env, runner=CheckHost(), arch=ARCH, cgroup_root=cgroup_root, root=True)
        after = await run_check(env, root, cgroup_root)
        assert (after.failures, after.warnings) == (before.failures, before.warnings)
        assert not any("WSL" in line for line in after.failures + after.warnings)


async def test_check_healthy_wsl2(host):
    layout = _setup.Layout(host / "ep")
    await do_setup(layout)
    root = make_tree(host / "wsl")
    rep = await run_check({_settings.CONFIG_ENV: str(layout.config)}, root, cg(root))
    assert rep.ok, rep.failures
    assert not any("WSL" in w for w in rep.warnings)


async def test_check_adds_wsl_problems(host):
    layout = _setup.Layout(host / "ep")
    await do_setup(layout)
    info = ROOT_MOUNT + f"95 22 0:80 / {layout.dir} rw - 9p C:\\134 rw,aname=drvfs\n"
    root = make_tree(host / "wsl", config=None, mountinfo=info, controllers="cpu io\n")
    rep = await run_check({_settings.CONFIG_ENV: str(layout.config)}, root, cg(root))
    text = "\n".join(rep.failures)
    assert "lacks controllers: memory, pids" in text  # the generic line stays
    assert "WSL: cgroup v2" in text and "cgroup_no_v1=all" in text
    assert f"Windows drive (9p at {layout.dir})" in text
    assert f"setup folder {layout.dir}" in text and "jail_base" in text and "rootfs" in text
    assert any("/proc/config.gz" in w for w in rep.warnings)
    assert not rep.ok


async def test_check_wsl_without_kvm_reports_once(host, monkeypatch):
    root = make_tree(host / "wsl", kvm=False, controllers=None)
    monkeypatch.setattr(_wsl, "ROOT", root)
    monkeypatch.setattr(_settings, "platform_problem", real_platform_problem)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", host / "no-kvm")
    rep = await run_check({}, root, cg(root))
    assert sum("nestedVirtualization=true" in f for f in rep.failures) == 1
    assert rep.failures[0].startswith("emberpool needs KVM")
    assert any("not a unified cgroup v2" in f for f in rep.failures)  # all fixes at once


def test_cli_check_prints_wsl_lines(host, monkeypatch, capsys):
    root = make_tree(host / "wsl", kvm=False)
    monkeypatch.setattr(_wsl, "ROOT", root)
    monkeypatch.setattr(_settings, "platform_problem", real_platform_problem)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(_settings, "_KVM", host / "no-kvm")
    assert cli.main(["check", "--dir", str(host / "nothing")]) == 1
    out = capsys.readouterr().out
    assert "nestedVirtualization=true" in out and "not ready" in out
    assert out.count("nestedVirtualization=true") == 1
