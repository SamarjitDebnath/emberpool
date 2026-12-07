"""Policy files: strict parsing, file checks, and the values they produce. No
real VMs."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import emberpool
from emberpool import FilePolicy, Policy, SandboxPool, Settings
from emberpool._types import NetworkPolicy
from emberpool.policy import MAX_POLICY_BYTES
from tests.fakes import FakeEngine, FakeExecClient, FakeNetPolicy

EXAMPLE = Path(__file__).resolve().parent.parent / "docs" / "examples" / "policy.toml"

FIXED = "schema = 1\n[pool]\nsize = 2\n"


def parse(text: str) -> Policy:
    return Policy.parse(text)


def rejects(text: str, *needles: str) -> str:
    with pytest.raises(ValueError) as info:
        Policy.parse(text)
    msg = str(info.value)
    for needle in needles:
        assert needle in msg, msg
    return msg


# -- minimal and full ------------------------------------------------------------


def test_exported():
    assert emberpool.Policy is Policy


def test_minimal_fixed_pool_defaults():
    p = parse(FIXED)
    assert p.network == NetworkPolicy()
    assert p.size == 2
    assert dict(p.elastic) == {}
    assert p.files is None
    assert p.vcpus is None and p.memory_mib is None
    assert p.pool_kwargs() == {"network": "deny", "size": 2, "files": None, "template_max_age": None}
    assert p.service_limits() == {"default_timeout": 30.0, "max_timeout": 300.0, "max_code_bytes": 1024 * 1024}


def _example_copy(tmp_path: Path) -> Path:
    # Policy.load checks the file's owner. The checkout may belong to another
    # user than the one running the tests (for example a CI runner's checkout
    # tested as root), so load a private copy.
    dst = tmp_path / "policy.toml"
    dst.write_bytes(EXAMPLE.read_bytes())
    dst.chmod(0o644)
    return dst


def test_example_round_trip(tmp_path):
    p = Policy.load(_example_copy(tmp_path))
    assert p.network.allow == ("pypi.org", "files.pythonhosted.org")
    assert p.size is None
    kw = p.pool_kwargs()
    assert kw == {
        "network": "allow:pypi.org,files.pythonhosted.org",
        "max_size": 8,
        "min_size": 1,
        "low_water": 1,
        "refill_concurrency": 2,
        "idle_ttl": 300.0,
        "files": FilePolicy(inbound=True, outbound=False, max_in_bytes=1048576, max_out_bytes=1048576, max_files=16),
        "template_max_age": 86400.0,
    }
    s = p.settings()
    assert (s.vcpus, s.memory_mib) == (1, 512)
    assert p.service_limits() == {"default_timeout": 30.0, "max_timeout": 300.0, "max_code_bytes": 262144}
    # Text and file give the same policy.
    assert Policy.parse(EXAMPLE.read_text()) == p
    # The network string parses back to the same allowlist.
    assert NetworkPolicy.parse(kw["network"]) == p.network


def test_domains_lowercased_and_deduplicated_like_network_policy():
    p = parse('schema = 1\n[network]\nallow = ["PyPI.org.", "pypi.org", "Example.COM"]\n[pool]\nsize = 1\n')
    assert p.network == NetworkPolicy.parse("allow:PyPI.org.,pypi.org,Example.COM")
    assert p.network.allow == ("pypi.org", "example.com")


@pytest.mark.parametrize("allow", ["[]", None])
def test_empty_or_absent_allow_is_deny(allow):
    net = "[network]\n" + (f"allow = {allow}\n" if allow else "")
    p = parse(f"schema = 1\n{net}[pool]\nsize = 1\n")
    assert p.network.is_deny
    assert p.pool_kwargs()["network"] == "deny"


def test_elastic_only_given_keys_passed():
    p = parse("schema = 1\n[pool]\nmax_size = 4\n")
    assert p.pool_kwargs() == {"network": "deny", "max_size": 4, "files": None, "template_max_age": None}


def test_dotted_keys_and_inline_tables_accepted():
    p = parse('schema = 1\npool = { size = 3 }\nlimits.vcpus = 2\n')
    assert p.size == 3 and p.vcpus == 2


def test_files_defaults_fill_absent_keys():
    p = parse(FIXED + "[files]\noutbound = true\n")
    assert p.files == FilePolicy(outbound=True)


def test_float_seconds_accepted():
    p = parse("schema = 1\n[pool]\nmax_size = 2\nidle_ttl = 1.5\n[service]\ndefault_timeout = 2.5\n")
    assert p.elastic["idle_ttl"] == 1.5
    assert p.default_timeout == 2.5


# -- settings --------------------------------------------------------------------


def test_settings_overrides_base_and_keeps_the_rest():
    base = Settings(prefix="ep-x", vcpus=4, memory_mib=1024)
    p = parse(FIXED + "[limits]\nmemory_mib = 256\n")
    s = p.settings(base)
    assert s.prefix == "ep-x" and s.vcpus == 4 and s.memory_mib == 256
    assert base.memory_mib == 1024  # unchanged
    assert parse(FIXED).settings(base) == base
    assert parse(FIXED).settings() == Settings()


def test_settings_base_type_checked():
    with pytest.raises(TypeError):
        parse(FIXED).settings({"vcpus": 1})  # type: ignore[arg-type]


# -- the kwargs build a pool -------------------------------------------------------


async def test_kwargs_build_fixed_pool(tmp_path, test_prefix):
    p = parse('schema = 1\n[network]\nallow = ["pypi.org"]\n[pool]\nsize = 2\n[files]\ninbound = true\n')
    eng, net, ex = FakeEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient()
    async with SandboxPool(**p.pool_kwargs(), _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp_path) as pool:
        assert pool.size == 2
        assert pool._policy == p.network
        assert pool._file_policy == p.files
        r = await pool.run("print(1)", files={"a.txt": b"x"})
        assert r.exit_code == 0
    assert eng.leaks() == [] and net.leaks() == []


async def test_kwargs_build_elastic_pool(tmp_path, test_prefix):
    p = Policy.load(_example_copy(tmp_path))
    eng, net, ex = FakeEngine(), FakeNetPolicy(prefix=test_prefix), FakeExecClient()
    async with SandboxPool(**p.pool_kwargs(), _engine=eng, _netpolicy=net, _exec=ex, _workdir=tmp_path) as pool:
        assert pool.size is None
        assert pool.stats().max_size == 8
    assert eng.leaks() == [] and net.leaks() == []


# -- rejections ------------------------------------------------------------------


def test_neither_size_nor_max_size_rejected():
    msg = rejects("schema = 1\n[pool]\nmin_size = 1\n", "pool", "size", "max_size", "neither")
    assert "line 2" in msg


def test_missing_pool_rejected():
    rejects("schema = 1\n", "pool", "missing")


def test_size_with_elastic_rejected():
    rejects("schema = 1\n[pool]\nsize = 2\nidle_ttl = 10\n", "line 4", "pool.idle_ttl", "size")


@pytest.mark.parametrize(
    "text, needles",
    [
        # schema
        ("[pool]\nsize = 1\n", ("schema", "missing")),
        ("schema = 2\n[pool]\nsize = 1\n", ("line 1", "schema", "unsupported")),
        ("schema = true\n[pool]\nsize = 1\n", ("line 1", "schema")),
        ('schema = "1"\n[pool]\nsize = 1\n', ("line 1", "schema")),
        # unknown tables and keys
        ("schema = 1\n[pool]\nsize = 1\n[extra]\nx = 1\n", ("line 4", "extra", "unknown")),
        ("schema = 1\nextra = 1\n[pool]\nsize = 1\n", ("line 2", "extra", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\nsizes = 2\n", ("line 4", "pool.sizes", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\n[limits]\ncpus = 2\n", ("line 5", "limits.cpus", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nin = true\n", ("line 5", "files.in", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\n[service]\ntimeout = 3\n", ("line 5", "service.timeout", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\n[network]\ndeny = true\n", ("line 5", "network.deny", "unknown")),
        ("schema = 1\n[pool]\nsize = 1\n[pool.sub]\nx = 1\n", ("pool.sub", "unknown")),
        # a table that is not a table
        ("schema = 1\npool = 3\n", ("line 2", "pool", "must be a table")),
        ("schema = 1\nnetwork = []\n[pool]\nsize = 1\n", ("line 2", "network", "must be a table")),
        # network
        ('schema = 1\n[network]\nallow = "pypi.org"\n[pool]\nsize = 1\n', ("line 3", "network.allow", "list")),
        ("schema = 1\n[network]\nallow = [1]\n[pool]\nsize = 1\n", ("line 3", "network.allow", "strings")),
        ('schema = 1\n[network]\nallow = ["*.pypi.org"]\n[pool]\nsize = 1\n', ("line 3", "network.allow")),
        ('schema = 1\n[network]\nallow = ["10.0.0.1"]\n[pool]\nsize = 1\n', ("line 3", "network.allow")),
        ('schema = 1\n[network]\nallow = ["pypi"]\n[pool]\nsize = 1\n', ("line 3", "network.allow")),
        ('schema = 1\n[network]\nallow = ["bücher.de"]\n[pool]\nsize = 1\n', ("line 3", "network.allow")),
        ('schema = 1\n[network]\nallow = ["a.com,b.com"]\n[pool]\nsize = 1\n', ("network.allow", "invalid")),
        ('schema = 1\n[network]\nallow = [" a.com"]\n[pool]\nsize = 1\n', ("network.allow", "invalid")),
        ('schema = 1\n[network]\nallow = [""]\n[pool]\nsize = 1\n', ("network.allow", "invalid")),
        # pool: types (bool is not an int) and ranges
        ("schema = 1\n[pool]\nsize = true\n", ("line 3", "pool.size", "integer", "bool")),
        ("schema = 1\n[pool]\nsize = 2.0\n", ("line 3", "pool.size", "integer")),
        ('schema = 1\n[pool]\nsize = "2"\n', ("line 3", "pool.size", "integer")),
        ("schema = 1\n[pool]\nsize = 0\n", ("line 3", "pool.size", "1..128")),
        ("schema = 1\n[pool]\nsize = 129\n", ("line 3", "pool.size")),
        ("schema = 1\n[pool]\nmax_size = 0\n", ("line 3", "pool.max_size")),
        ("schema = 1\n[pool]\nmax_size = false\n", ("line 3", "pool.max_size", "bool")),
        ("schema = 1\n[pool]\nmax_size = 2\nmin_size = 3\n", ("line 4", "pool.min_size", "0..2")),
        ("schema = 1\n[pool]\nmax_size = 4\nmin_size = 2\nlow_water = 1\n", ("line 5", "pool.low_water", "2..4")),
        ("schema = 1\n[pool]\nmax_size = 4\nlow_water = 5\n", ("line 4", "pool.low_water")),
        ("schema = 1\n[pool]\nmax_size = 4\nrefill_concurrency = 0\n", ("line 4", "pool.refill_concurrency")),
        ("schema = 1\n[pool]\nmax_size = 4\nrefill_concurrency = 17\n", ("line 4", "pool.refill_concurrency")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = 0\n", ("line 4", "pool.idle_ttl")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = -1\n", ("line 4", "pool.idle_ttl")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = inf\n", ("line 4", "pool.idle_ttl")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = nan\n", ("line 4", "pool.idle_ttl")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = true\n", ("line 4", "pool.idle_ttl", "bool")),
        ("schema = 1\n[pool]\nmax_size = 4\nidle_ttl = 9999999999\n", ("line 4", "pool.idle_ttl")),
        ("schema = 1\n[pool]\nsize = 1\ntemplate_max_age = 0\n", ("line 4", "pool.template_max_age")),
        ("schema = 1\n[pool]\nsize = 1\ntemplate_max_age = 1e12\n", ("line 4", "pool.template_max_age")),
        ('schema = 1\n[pool]\nsize = 1\ntemplate_max_age = "1d"\n', ("line 4", "pool.template_max_age")),
        # limits
        ("schema = 1\n[pool]\nsize = 1\n[limits]\nvcpus = 0\n", ("line 5", "limits.vcpus", "1..32")),
        ("schema = 1\n[pool]\nsize = 1\n[limits]\nvcpus = 33\n", ("line 5", "limits.vcpus")),
        ("schema = 1\n[pool]\nsize = 1\n[limits]\nvcpus = true\n", ("line 5", "limits.vcpus", "bool")),
        ("schema = 1\n[pool]\nsize = 1\n[limits]\nmemory_mib = 64\n", ("line 5", "limits.memory_mib", "128..65536")),
        ("schema = 1\n[pool]\nsize = 1\n[limits]\nmemory_mib = 512.0\n", ("line 5", "limits.memory_mib")),
        # files
        ("schema = 1\n[pool]\nsize = 1\n[files]\ninbound = 1\n", ("line 5", "files.inbound", "true or false")),
        ('schema = 1\n[pool]\nsize = 1\n[files]\noutbound = "yes"\n', ("line 5", "files.outbound")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_files = true\n", ("line 5", "files.max_files", "bool")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_files = 0\n", ("line 5", "files.max_files")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_files = 257\n", ("line 5", "files.max_files")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_in_bytes = 8388609\n", ("line 5", "files.max_in_bytes")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_out_bytes = 67108865\n", ("line 5", "files.max_out_bytes")),
        ("schema = 1\n[pool]\nsize = 1\n[files]\nmax_out_bytes = 1.0\n", ("line 5", "files.max_out_bytes")),
        # service
        ("schema = 1\n[pool]\nsize = 1\n[service]\ndefault_timeout = 0\n", ("line 5", "service.default_timeout")),
        ("schema = 1\n[pool]\nsize = 1\n[service]\ndefault_timeout = 301\n", ("line 5", "service.default_timeout")),
        (
            "schema = 1\n[pool]\nsize = 1\n[service]\nmax_timeout = 10\ndefault_timeout = 20\n",
            ("line 6", "service.default_timeout"),
        ),
        ("schema = 1\n[pool]\nsize = 1\n[service]\nmax_timeout = 86401\n", ("line 5", "service.max_timeout")),
        ("schema = 1\n[pool]\nsize = 1\n[service]\nmax_timeout = false\n", ("line 5", "service.max_timeout")),
        ("schema = 1\n[pool]\nsize = 1\n[service]\nmax_code_bytes = 0\n", ("line 5", "service.max_code_bytes")),
        (
            "schema = 1\n[pool]\nsize = 1\n[service]\nmax_code_bytes = 1048577\n",
            ("line 5", "service.max_code_bytes"),
        ),
        ("schema = 1\n[pool]\nsize = 1\n[service]\nmax_code_bytes = true\n", ("line 5", "service.max_code_bytes")),
    ],
)
def test_rejections(text, needles):
    rejects(text, *needles)


def test_service_default_clamped_to_small_max():
    p = parse(FIXED + "[service]\nmax_timeout = 10\n")
    assert p.service_limits()["default_timeout"] == 10.0


@pytest.mark.parametrize(
    "text",
    [
        "schema = 1\n[pool]\nsize = 1\nsize = 2\n",  # duplicate key
        "schema = 1\n[pool\nsize = 1\n",
        "schema = 1\n[pool]\nsize = \n",
        "not toml at all",
    ],
)
def test_invalid_toml_rejected(text):
    with pytest.raises(ValueError, match="not valid TOML"):
        Policy.parse(text)


def test_text_type_checked():
    with pytest.raises(TypeError):
        Policy.parse(b"schema = 1")  # type: ignore[arg-type]


def test_oversized_text_rejected():
    with pytest.raises(ValueError, match="larger than"):
        Policy.parse(FIXED + "#" * MAX_POLICY_BYTES)


# -- file checks -------------------------------------------------------------------


def write(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text)
    os.chmod(path, mode)
    return path


def test_load_reads_private_file(tmp_path):
    p = Policy.load(write(tmp_path / "p.toml", FIXED))
    assert p.size == 2
    assert Policy.load(str(tmp_path / "p.toml")) == p


def test_load_error_names_the_file(tmp_path):
    f = write(tmp_path / "p.toml", "schema = 1\n[pool]\nsize = 0\n")
    with pytest.raises(ValueError, match=r"p\.toml.*line 3: pool\.size"):
        Policy.load(f)


def test_load_rejects_symlink(tmp_path):
    real = write(tmp_path / "real.toml", FIXED)
    link = tmp_path / "link.toml"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="cannot open"):
        Policy.load(link)


@pytest.mark.parametrize("mode", [0o602, 0o620, 0o666])
def test_load_rejects_writable_by_others(tmp_path, mode):
    f = write(tmp_path / "p.toml", FIXED, mode)
    with pytest.raises(ValueError, match="writable only by its owner"):
        Policy.load(f)


def test_load_accepts_world_readable(tmp_path):
    assert Policy.load(write(tmp_path / "p.toml", FIXED, 0o644)).size == 2


def test_load_rejects_oversized_file(tmp_path):
    f = write(tmp_path / "p.toml", FIXED + "#" * MAX_POLICY_BYTES)
    with pytest.raises(ValueError, match="larger than"):
        Policy.load(f)


def test_load_rejects_directory(tmp_path):
    with pytest.raises(ValueError):
        Policy.load(tmp_path)


def test_load_rejects_fifo(tmp_path):
    fifo = tmp_path / "p.toml"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ValueError, match="not a regular file"):
        Policy.load(fifo)


def test_load_rejects_missing_file(tmp_path):
    with pytest.raises(ValueError, match="cannot open"):
        Policy.load(tmp_path / "nope.toml")


def test_load_rejects_bad_utf8(tmp_path):
    f = tmp_path / "p.toml"
    f.write_bytes(b"schema = 1\n# \xff\n[pool]\nsize = 1\n")
    os.chmod(f, 0o600)
    with pytest.raises(ValueError, match="UTF-8"):
        Policy.load(f)


@pytest.mark.skipif(os.geteuid() == 0, reason="root owns or may chown anything; checked as a normal user")
def test_load_rejects_foreign_owner(tmp_path, monkeypatch):
    f = write(tmp_path / "p.toml", FIXED)
    real_geteuid = os.geteuid
    monkeypatch.setattr(os, "geteuid", lambda: real_geteuid() + 1)
    with pytest.raises(ValueError, match="owned by root"):
        Policy.load(f)
