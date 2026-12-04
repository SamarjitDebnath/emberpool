"""Builds the real backends for SandboxPool: FirecrackerEngine, HostNetPolicy,
VsockExecClient and TraceWriter, configured to agree with each other.

    async with real_backends(engine_config, prefix="ep") as b:
        async with SandboxPool(4, "deny", **b.pool_kwargs()) as pool:
            ...

What has to agree, and where it is set here:

- nflog group, log prefixes and snaplen: defined once in trace.py, which
  reads the log; HostNetPolicy imports them for the rules it writes.
- tap0 owner: the jailer drops to (uid, gid) before Firecracker opens tap0,
  so HostNetPolicy makes tap0 owned by the jail identity.
- Template workdir and jailer chroot base must share a filesystem (clones get
  hard links), so the workdir is made inside the chroot base.
- The engine's VMGenID check needs an exec client: the same VsockExecClient.
- Saved templates (settings_store): the store hard-links the template's
  files, so template_dir must be on the jail base's filesystem, as the
  workdir is; the store checks this and refuses to save otherwise, and the
  pool then serves its template unsaved.

Shutdown order is the reverse of start: the pool (inside) destroys its VMs,
then the tracer stops reading, then the network policy removes its table and
namespaces, then the workdir goes.

Crash recovery (_ledger.py): before anything is started, the ledger for the
prefix is locked in the jail base, and whatever a dead pool left behind is
removed by exact name. While the pool runs, the engine and network policy
record each resource in the ledger: before it is created where its name is
known in advance (table, VM namespace and veth, VM jail and cgroup, template
jail and cgroup, workdir), and right after otherwise. The remaining windows,
in which a crash leaves something unrecorded:

- a template namespace, between `ip netns add` and the end of its setup
  (its name is chosen inside HostNetPolicy);
- a VMM pid, between spawn and the end of restore. Recovery still finds that
  process by its recorded vm id and jail, so only a pid lookup is skipped.

A clean shutdown removes the ledger. If anything is still recorded at exit,
it is removed the same way before the ledger goes; what cannot be removed
stays recorded for the next start.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import secrets
import shutil
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from emberpool import trace as _tr
from emberpool._firecracker import FirecrackerConfig, FirecrackerEngine
from emberpool._jailer import CGROUP_ROOT, JailerConfig, JailLayout, vmm_cgroups
from emberpool._ledger import Entry, Ledger, is_vmm, recover
from emberpool._names import validate_vm_id
from emberpool._resolver import Lookup
from emberpool._settings import Settings
from emberpool._tstore import FileTemplateStore
from emberpool._types import IsolationError, NetHandle, NetworkPolicy, Template, VMHandle
from emberpool.engine import ExecClient
from emberpool.exec_client import VsockExecClient
from emberpool.netpolicy import DEFAULT_TABLE, HostNetPolicy
from emberpool.trace import NflogReader, TraceWriter

log = logging.getLogger(__name__)

__all__ = [
    "Backends",
    "engine_config",
    "real_backends",
    "settings_backends",
    "settings_store",
    "table_name",
]


@dataclass(frozen=True, slots=True)
class Backends:
    engine: FirecrackerEngine
    netpolicy: HostNetPolicy
    exec_client: VsockExecClient
    tracer: TraceWriter
    workdir: Path

    def pool_kwargs(self) -> dict[str, Any]:
        """The internal SandboxPool keyword arguments for these backends."""
        return {
            "_engine": self.engine,
            "_netpolicy": self.netpolicy,
            "_exec": self.exec_client,
            "_tracer": self.tracer,
            "_workdir": self.workdir,
        }


def engine_config(settings: Settings) -> FirecrackerConfig:
    """The engine configuration for resolved settings. Raises ValueError."""
    if settings.firecracker is None or settings.jailer is None or settings.kernel is None:
        raise ValueError("settings are not resolved")
    if settings.rootfs is None or settings.jail_base is None or settings.prefix is None:
        raise ValueError("settings are not resolved")
    if settings.jail_uid is None or settings.jail_gid is None:
        raise ValueError("settings are not resolved")
    if settings.vcpus is None or settings.memory_mib is None:
        raise ValueError("settings are not resolved")
    return FirecrackerConfig(
        jailer=JailerConfig(
            jailer_bin=settings.jailer,
            firecracker_bin=settings.firecracker,
            chroot_base=settings.jail_base,
            uid=settings.jail_uid,
            gid=settings.jail_gid,
            parent_cgroup=settings.prefix,
            cgroups=vmm_cgroups(settings.vcpus, settings.memory_mib),
        ),
        kernel_path=settings.kernel,
        rootfs_path=settings.rootfs,
        vcpu_count=settings.vcpus,
        mem_size_mib=settings.memory_mib,
    )


def table_name(prefix: str) -> str:
    """The host nftables table for a prefix: "emberpool" for the default."""
    return DEFAULT_TABLE if prefix == "ep" else prefix


def settings_backends(settings: Settings) -> AbstractAsyncContextManager[Backends]:
    """real_backends() for resolved settings."""
    cfg = engine_config(settings)
    assert settings.prefix is not None
    return real_backends(cfg, prefix=settings.prefix, table=table_name(settings.prefix))


def settings_store(settings: Settings) -> FileTemplateStore:
    """The template store for resolved settings: saved templates in
    settings.template_dir. Does no I/O until first used; the pool closes it
    when it exits."""
    if settings.template_dir is None:
        raise ValueError("settings are not resolved")
    return FileTemplateStore(settings.template_dir, settings)


# -- ledger recording ---------------------------------------------------------------


@dataclass(frozen=True)
class _RecordedJailerConfig(JailerConfig):
    """JailerConfig that reports each vm id before its jail is laid out. The
    engine lays out a jail before creating it, so this records the template
    VM's jail, whose id the engine picks itself."""

    on_layout: Callable[[str], None] | None = field(default=None, compare=False, repr=False)

    def layout(self, vm_id: str) -> JailLayout:
        if self.on_layout is not None:
            self.on_layout(validate_vm_id(vm_id))
        return super().layout(vm_id)


class _RecordedEngine(FirecrackerEngine):
    """FirecrackerEngine that records jails, cgroups and VMM pids in the ledger."""

    def __init__(self, config: FirecrackerConfig, exec_client: ExecClient | None, ledger: Ledger) -> None:
        self._ledger = ledger
        jail = config.jailer
        recorded = _RecordedJailerConfig(
            **{f.name: getattr(jail, f.name) for f in fields(JailerConfig)},
            on_layout=self._record_jail,
        )
        super().__init__(replace(config, jailer=recorded), exec_client)

    def _jail_entries(self, vm_id: str) -> list[Entry]:
        jail = self.config.jailer
        entries = [Entry.jail(vm_id, jail.exec_name)]
        if jail.cgroups:  # the jailer makes a cgroup only when limits are set
            entries.append(Entry.cgroup(jail.parent_cgroup, vm_id))
        return entries

    def _record_jail(self, vm_id: str) -> None:
        for entry in self._jail_entries(vm_id):
            self._ledger.add(entry)

    def _release_gone(self, vm_id: str, pid: int | None = None) -> None:
        """Release the records of `vm_id` whose resource the host no longer has."""
        jail = self.config.jailer
        parent = jail.parent_cgroup if jail.cgroups else None
        if pid is not None and not is_vmm(pid, vm_id, jail.chroot_base, cgroup_parent=parent):
            self._ledger.release(Entry.vmm(pid, vm_id))
        if vm_id in self.tracked():
            return  # still the engine's: its jail and cgroup stay
        for entry in self._jail_entries(vm_id):
            if entry.kind == "jail":
                path = jail.layout(vm_id).id_dir
            else:
                path = CGROUP_ROOT / jail.parent_cgroup / vm_id
            if not os.path.lexists(path):
                self._ledger.release(entry)

    async def build_template(self, workdir: Path, netns: str) -> Template:
        before = {e.get("vm_id") for e in self._ledger.live if e.kind == "jail"}
        try:
            return await super().build_template(workdir, netns)
        finally:
            for entry in self._ledger.live:
                if entry.kind == "jail" and entry.get("vm_id") not in before:
                    self._release_gone(entry.get("vm_id"))

    async def restore(self, template: Template, vm_id: str, netns: str) -> VMHandle:
        self._record_jail(validate_vm_id(vm_id))
        try:
            handle = await super().restore(template, vm_id, netns)
        except BaseException:
            self._release_gone(vm_id)
            raise
        try:
            self._ledger.add(Entry.vmm(handle.pid, vm_id))
        except BaseException as e:
            await asyncio.shield(super().cleanup(handle))
            self._release_gone(vm_id)
            raise IsolationError(f"could not record VM {vm_id} in the ledger: {e}") from e
        return handle

    async def kill(self, vm: VMHandle) -> None:
        await super().kill(vm)
        self._release_gone(vm.vm_id, vm.pid)

    async def cleanup(self, vm: VMHandle) -> None:
        await super().cleanup(vm)
        self._release_gone(vm.vm_id, vm.pid)


class _RecordedNetPolicy(HostNetPolicy):
    """HostNetPolicy that records its table, namespaces and veths in the ledger."""

    def __init__(self, *, ledger: Ledger, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ledger = ledger

    async def start(self) -> None:
        entry = Entry.table(self.table)
        added = self._ledger.add(entry)
        try:
            await super().start()
        except BaseException:
            # start() removes what it made; a table that already existed was
            # not ours and must never be recovered.
            if added:
                self._ledger.release(entry)
            raise

    async def close(self) -> None:
        await super().close()  # raises if anything could not be removed
        for entry in self._ledger.live:
            if entry.kind in ("table", "netns", "link"):
                self._ledger.release(entry)

    async def setup(self, vm_id: str, index: int, policy: NetworkPolicy) -> NetHandle:
        names = self._names(vm_id, index)
        await self.start()
        self._ledger.add(Entry.netns(names.netns))
        self._ledger.add(Entry.link(names.veth_host))
        return await super().setup(vm_id, index, policy)

    async def teardown(self, handle: NetHandle) -> None:
        await super().teardown(handle)
        self._ledger.release(Entry.netns(handle.netns))
        self._ledger.release(Entry.link(handle.veth_host))

    def template_netns(self) -> AbstractAsyncContextManager[str]:
        return self._recorded_template_netns()

    @asynccontextmanager
    async def _recorded_template_netns(self) -> AsyncIterator[str]:
        entry: Entry | None = None
        async with super().template_netns() as ns:
            entry = Entry.netns(ns)
            self._ledger.add(entry)
            yield ns
        # Reached only when the namespace was removed without an error.
        self._ledger.release(entry)


async def _make_workdir(ledger: Ledger, base: Path, prefix: str) -> Path:
    """Record, then create, a fresh template workdir in `base`. A name that
    already exists is never adopted."""
    for _ in range(8):
        name = f"{prefix}-pool-{secrets.token_hex(6)}"
        entry = Entry.workdir(name)
        ledger.add(entry)
        try:
            await asyncio.to_thread(os.mkdir, base / name, 0o700)
        except FileExistsError:
            ledger.release(entry)
            continue
        except BaseException:
            if not os.path.lexists(base / name):
                ledger.release(entry)
            raise
        return base / name
    raise IsolationError(f"could not make a unique workdir in {base}")


async def _sweep(ledger: Ledger, what: str) -> None:
    """Remove every live ledger record from the host, keep what fails."""
    report = await recover(ledger.live, base=ledger.base)
    if ledger.closed:  # the caller was cancelled and moved on; the next start recovers
        return
    ledger.reset(report.failed_entries)
    if report.removed or report.failed or report.rejected or ledger.rejected:
        log.warning("%s for prefix %r: %s", what, ledger.prefix, report.summary())
    for line in ledger.rejected:
        log.warning("ledger %s: rejected %s", ledger.path, line)
    ledger.rejected = []
    if report.failed:
        raise IsolationError(f"{what} incomplete for prefix {ledger.prefix!r}: {report.summary()}")


@asynccontextmanager
async def real_backends(
    engine_config: FirecrackerConfig,
    *,
    prefix: str = "ep",
    table: str = DEFAULT_TABLE,
    lookup: Lookup | None = None,
    nflog_netns: str | None = None,
) -> AsyncIterator[Backends]:
    """Recover what a dead pool with this prefix left behind, start the network
    policy and the trace reader, make a template workdir, and yield the
    backends. Any start failure releases what was started and raises
    (IsolationError for isolation steps, LedgerBusy if another live pool uses
    this prefix).

    prefix:      start of every namespace and interface name.
    table:       the host nftables table name.
    lookup:      upstream DNS lookup for the resolver (default: the host's).
    nflog_netns: namespace the nftables table lives in, when that is not the
                 caller's root namespace (tests running in a private host
                 namespace). The log reader binds there.
    """
    jail = engine_config.jailer
    await asyncio.to_thread(jail.chroot_base.mkdir, 0o755, True, True)
    ledger = await asyncio.to_thread(Ledger.acquire, jail.chroot_base, prefix)
    try:
        if ledger.stale or ledger.rejected:
            await _sweep(ledger, "crash recovery")
        exec_client = VsockExecClient()
        engine = _RecordedEngine(engine_config, exec_client, ledger)
        netpolicy = _RecordedNetPolicy(
            ledger=ledger,
            prefix=prefix,
            table=table,
            nflog_group=_tr.NFLOG_GROUP,
            lookup=lookup,
            tap_owner=(jail.uid, jail.gid),
        )
        async with netpolicy:
            tracer = TraceWriter(netpolicy.events(), NflogReader(_tr.NFLOG_GROUP, netns=nflog_netns))
            async with tracer:
                workdir = await _make_workdir(ledger, jail.chroot_base, prefix)
                try:
                    yield Backends(engine, netpolicy, exec_client, tracer, workdir)
                finally:
                    await asyncio.shield(asyncio.to_thread(shutil.rmtree, workdir, True))
                    if not os.path.lexists(workdir):
                        ledger.release(Entry.workdir(workdir.name))
    finally:
        try:
            if ledger.live:
                with contextlib.suppress(IsolationError):  # logged; kept for the next start
                    await asyncio.shield(_sweep(ledger, "shutdown sweep"))
        finally:
            ledger.close()
