"""The template-store contract and its no-op default."""

from __future__ import annotations

from pathlib import Path

from emberpool._tstore import MANIFEST_SCHEMA, NullStore, TemplateManifest, TemplateStore
from emberpool._types import PoolStats, Template


def _template(tmp_path: Path) -> Template:
    return Template(tmp_path / "state", tmp_path / "mem", tmp_path / "rootfs.ext4")


async def test_null_store_saves_and_loads_nothing(tmp_path: Path) -> None:
    store: TemplateStore = NullStore()
    t = _template(tmp_path)
    assert await store.load(0) is None
    assert await store.save(0, t) is t
    await store.discard(0)
    await store.discard(0)
    assert await store.load(0) is None


def test_manifest_is_frozen_with_schema() -> None:
    m = TemplateManifest(
        MANIFEST_SCHEMA, "0.2.0", 2, "a" * 64, "b" * 64, "c" * 64, "d" * 64,
        "cpu", "e" * 64, "6.8.0", 1, 512, 0.0, {"mem": "f" * 64},
    )
    assert m.schema == 1 and m.files == {"mem": "f" * 64}
    try:
        m.vcpus = 2  # type: ignore[misc]
    except AttributeError:
        pass
    else:
        raise AssertionError("TemplateManifest must be frozen")


def test_pool_stats_template_fields_default() -> None:
    s = PoolStats(0, 0, 0, 0, None, 0, 0, 0, 0)
    assert s.templates == 1 and s.template_rebuilds_total == 0
