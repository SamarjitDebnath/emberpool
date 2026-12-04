"""Saved templates: the store contract.

A pool restores its VMs from templates (snapshots). Without a store, every
template is built fresh on every pool start and never outlives the pool. A
TemplateStore keeps templates on disk between pool starts, one per slot
(0 .. templates-1), so a pool can start from a saved snapshot.

A saved snapshot can go stale (Firecracker, jailer, guest kernel, rootfs, host
CPU or guest shape changed) or be tampered with. The store owns that problem:
load() returns a template only when every recorded fact matches this host and
these settings and every file's hash matches; otherwise it discards the slot
and returns None, and the caller builds a fresh template. A template that
failed a check is never returned (docs/40-rules.md rule 3).

This module is the contract between the pool (which calls it) and the store
implementation. Its names and signatures are frozen for the wave that builds
them; NullStore is the default when no store is configured.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from emberpool._types import Template

__all__ = ["MANIFEST_SCHEMA", "TemplateManifest", "TemplateStore", "NullStore"]

MANIFEST_SCHEMA = 1


@dataclass(frozen=True)
class TemplateManifest:
    """What a saved template was built from. Recorded at save, compared at load.

    files maps each snapshot file's name (as the store names it) to its
    sha256 hex digest."""

    schema: int
    emberpool_version: str
    protocol_version: int
    firecracker_sha256: str
    jailer_sha256: str
    kernel_sha256: str
    rootfs_sha256: str
    cpu_model: str
    cpu_flags_sha256: str
    host_kernel: str
    vcpus: int
    memory_mib: int
    created: float
    files: dict[str, str] = field(default_factory=dict)


class TemplateStore(Protocol):
    """Templates kept on disk between pool starts, one per slot."""

    async def load(self, slot: int) -> Template | None:
        """The saved template for `slot` if it exists and passes every check
        against this host and these settings, else None. A slot that exists
        but fails a check is discarded (and the reason logged) before None is
        returned. Never raises for a missing, stale or damaged slot."""
        ...

    async def save(self, slot: int, template: Template) -> Template:
        """Store `template` (a freshly built, probed template) in `slot`,
        replacing what was there, and return the stored template: its paths
        point into the store. Atomic: a slot is either the old template or the
        new one, never a mix. Raises on failure; the caller keeps using the
        unsaved `template`."""
        ...

    async def discard(self, slot: int) -> None:
        """Remove `slot` if it exists. Idempotent."""
        ...


class NullStore:
    """The store used when none is configured: nothing is saved or loaded."""

    async def load(self, slot: int) -> Template | None:
        return None

    async def save(self, slot: int, template: Template) -> Template:
        return template

    async def discard(self, slot: int) -> None:
        return None
