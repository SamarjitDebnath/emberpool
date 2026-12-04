"""FirecrackerEngine.read_outputs against canned debugfs output: no root, no
VM, no real drive. A tiny in-memory filesystem answers `ls -l`, `stat` and
`cat` the way debugfs 1.47 prints them."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest

from emberpool import _firecracker as fc
from emberpool._firecracker import FirecrackerEngine, InodeStat, parse_stat
from emberpool._names import CommandResult, CommandTimeout
from emberpool._types import EmberpoolError, FilePolicy
from tests.test_engine_unit import _register, fcfg, handle

POLICY = FilePolicy(outbound=True, max_out_bytes=100, max_files=16)

STAT_REGULAR = """Inode: 16   Type: regular    Mode:  0664   Flags: 0x80000
Generation: 0    Version: 0x00000000:00000000
User:   501   Group:  1000   Project:     0   Size: 5
File ACL: 0
Links: 1   Blockcount: 8
Fragment:  Address: 0    Number: 0    Size: 0
 ctime: 0x6b129d58:00000000 -- Fri Dec  4 16:30:40 2026
EXTENTS:
(0):2069
"""

TYPES = {0o040000: "directory", 0o100000: "regular", 0o120000: "symlink", 0o010000: "FIFO",
         0o020000: "character special", 0o060000: "block special", 0o140000: "socket"}  # fmt: skip


@dataclass
class Node:
    mode: int
    data: bytes = b""
    links: int = 1
    size: int | None = None  # i_size, if it should differ from len(data)
    children: list[tuple[str, int]] = field(default_factory=list)


class FakeFs:
    """Inode table plus the debugfs commands read_outputs uses."""

    def __init__(self) -> None:
        self.nodes: dict[int, Node] = {2: Node(0o040755)}
        self.next = 12
        self.commands: list[str] = []

    def add(self, parent: int, name: str, node: Node) -> int:
        ino = self.next
        self.next += 1
        self.nodes[ino] = node
        self.nodes[parent].children.append((name, ino))
        return ino

    def mkdirs(self, path: str) -> int:
        ino = 2
        for part in path.split("/"):
            found = [i for n, i in self.nodes[ino].children if n == part]
            ino = found[0] if found else self.add(ino, part, Node(0o040755))
        return ino

    def ls(self, ino: int) -> str:
        out = [f"debugfs: ls -l <{ino}>"]
        node = self.nodes.get(ino)
        if node is None:
            return out[0] + "\n"
        for name, child in [(".", ino), ("..", 2), *node.children]:
            c = self.nodes[child]
            size = c.size if c.size is not None else len(c.data) if not c.children else 4096
            out.append(f"{child:>7}  {c.mode:>6o} (1)      0      0  {size:>6}  4-Dec-2026 16:30 {name}")
        return "\n".join(out) + "\n"

    def stat(self, ino: int) -> str:
        node = self.nodes[ino]
        size = node.size if node.size is not None else len(node.data)
        kind = TYPES[node.mode & 0o170000]
        return (
            STAT_REGULAR.replace("Inode: 16", f"Inode: {ino}")
            .replace("Type: regular", f"Type: {kind}")
            .replace("Size: 5\n", f"Size: {size}\n")
            .replace("Links: 1", f"Links: {node.links}")
        )

    async def run_command(self, argv, *, timeout, stdin=None, check=True, max_output=1 << 20, env=None):
        argv = list(argv)
        assert argv[0] == "setpriv" and "--no-new-privs" in argv  # always as the jail user
        tool = argv[argv.index("--") + 1]
        if tool == "e2fsck":
            return CommandResult(tuple(argv), 0, b"", b"")
        assert tool == "debugfs" and "-c" in argv
        if "-f" in argv:
            script = stdin.decode()
            self.commands.append(script.strip())
            inos = [int(line[len("ls -l <") : -1]) for line in script.splitlines()]
            out = "".join(self.ls(i) for i in inos).encode()
        else:
            request = argv[argv.index("-R") + 1]
            self.commands.append(request)
            verb, arg = request.split(" ")
            ino = int(arg[1:-1])
            node = self.nodes[ino]
            if verb == "stat":
                out = self.stat(ino).encode()
            else:
                assert verb == "cat"
                out = node.data
        truncated = len(out) > max_output
        return CommandResult(tuple(argv), 0, out[:max_output], b"", truncated)


@pytest.fixture
def fs(monkeypatch) -> FakeFs:
    f = FakeFs()
    monkeypatch.setattr(fc, "run_command", f.run_command)
    return f


def _engine(killed: bool = True) -> FirecrackerEngine:
    engine = FirecrackerEngine(fcfg())
    _register(engine, killed=killed)
    return engine


def _out(fs: FakeFs) -> int:
    return fs.mkdirs("upper/tmp/ep-run/out")


async def test_reads_only_requested_regular_files(fs: FakeFs) -> None:
    out = _out(fs)
    fs.add(out, "a.txt", Node(0o100644, b"hello"))
    secret = fs.add(out, "secret", Node(0o100600, b"not asked for"))
    sub = fs.add(out, "d", Node(0o040755))
    fs.add(sub, "b.bin", Node(0o100644, b"\x00\xff"))
    outputs, refused = await _engine().read_outputs(handle(), ["a.txt", "d/b.bin"], POLICY)
    assert outputs == {"a.txt": b"hello", "d/b.bin": b"\x00\xff"}
    assert refused == {}
    assert f"cat <{secret}>" not in fs.commands and f"stat <{secret}>" not in fs.commands


async def test_refusals(fs: FakeFs) -> None:
    out = _out(fs)
    fs.add(out, "sym", Node(0o120777, b"/etc/shadow"))
    fs.add(out, "fifo", Node(0o010644))
    fs.add(out, "chr", Node(0o020644))
    fs.add(out, "blk", Node(0o060644))
    fs.add(out, "sock", Node(0o140644))
    fs.add(out, "dir", Node(0o040755))
    fs.add(out, "hard", Node(0o100644, b"x", links=2))
    fs.add(out, "sparse", Node(0o100644, size=1 << 40))
    fs.add(out, "big", Node(0o100644, b"x" * 101))
    fs.add(out, "symdir", Node(0o120777, b"/etc"))
    names = ["sym", "fifo", "chr", "blk", "sock", "dir", "hard", "sparse", "big", "nope", "symdir/shadow", "nodir/x"]
    outputs, refused = await _engine().read_outputs(handle(), names, POLICY)
    assert outputs == {}
    assert refused == {
        "sym": "not a regular file",
        "fifo": "not a regular file",
        "chr": "not a regular file",
        "blk": "not a regular file",
        "sock": "not a regular file",
        "dir": "not a regular file",
        "hard": "not a regular file",
        "sparse": "too large",
        "big": "too large",
        "nope": "missing",
        "symdir/shadow": "missing",
        "nodir/x": "missing",
    }
    assert not any(c.startswith("cat") for c in fs.commands)  # nothing was read


async def test_total_budget_in_request_order(fs: FakeFs) -> None:
    out = _out(fs)
    for name in ("a", "b", "c"):
        fs.add(out, name, Node(0o100644, name.encode() * 40))
    outputs, refused = await _engine().read_outputs(handle(), ["a", "b", "c"], POLICY)
    assert outputs == {"a": b"a" * 40, "b": b"b" * 40}
    assert refused == {"c": "too large"}


async def test_at_the_per_file_cap(fs: FakeFs) -> None:
    fs.add(_out(fs), "x", Node(0o100644, b"x" * 100))
    outputs, _ = await _engine().read_outputs(handle(), ["x"], POLICY)
    assert outputs == {"x": b"x" * 100}


async def test_content_shorter_or_longer_than_size_is_refused(fs: FakeFs) -> None:
    out = _out(fs)
    fs.add(out, "short", Node(0o100644, b"abc", size=10))
    fs.add(out, "long", Node(0o100644, b"abcdef", size=3))
    outputs, refused = await _engine().read_outputs(handle(), ["short", "long"], POLICY)
    assert outputs == {}
    assert refused == {"short": "missing", "long": "missing"}


async def test_out_dir_replaced_by_a_symlink(fs: FakeFs) -> None:
    run = fs.mkdirs("upper/tmp/ep-run")
    fs.add(run, "out", Node(0o120777, b"/etc"))
    outputs, refused = await _engine().read_outputs(handle(), ["shadow"], POLICY)
    assert (outputs, refused) == ({}, {"shadow": "missing"})
    assert not any(c.startswith(("cat", "stat")) for c in fs.commands)


async def test_duplicate_names_are_refused(fs: FakeFs) -> None:
    out = _out(fs)
    fs.add(out, "x", Node(0o100644, b"one"))
    fs.add(out, "x", Node(0o100644, b"two"))
    outputs, refused = await _engine().read_outputs(handle(), ["x"], POLICY)
    assert (outputs, refused) == ({}, {"x": "missing"})


async def test_upper_layer_missing(fs: FakeFs) -> None:
    outputs, refused = await _engine().read_outputs(handle(), ["a", "b"], POLICY)
    assert refused == {"a": "missing", "b": "missing"}


async def test_lister_is_lazy_and_bounded_to_the_path(fs: FakeFs) -> None:
    out = _out(fs)
    other = fs.add(out, "other", Node(0o040755))
    for i in range(50):
        fs.add(other, f"f{i}", Node(0o100644, b"x"))
    fs.add(out, "a", Node(0o100644, b"1"))
    await _engine().read_outputs(handle(), ["a"], POLICY)
    assert f"ls -l <{other}>" not in fs.commands


async def test_preconditions(fs: FakeFs) -> None:
    with pytest.raises(EmberpoolError, match="unknown"):
        await FirecrackerEngine(fcfg()).read_outputs(handle(), ["a"], POLICY)
    with pytest.raises(EmberpoolError, match="before kill"):
        await _engine(killed=False).read_outputs(handle(), ["a"], POLICY)
    with pytest.raises(ValueError):
        await _engine().read_outputs(handle(), ["../a"], POLICY)
    with pytest.raises(ValueError, match="outbound"):
        await _engine().read_outputs(handle(), ["a"], FilePolicy(inbound=True))
    with pytest.raises(TypeError):
        await _engine().read_outputs(handle(), ["a"], None)  # type: ignore[arg-type]
    assert await _engine().read_outputs(handle(), [], POLICY) == ({}, {})
    assert fs.commands == []


async def test_time_cap_marks_the_rest_missing(fs: FakeFs, monkeypatch) -> None:
    out = _out(fs)
    fs.add(out, "a", Node(0o100644, b"1"))
    fs.add(out, "b", Node(0o100644, b"2"))
    real = fs.run_command

    async def slow_cat(argv, **kw):
        if "-R" in argv and argv[argv.index("-R") + 1].startswith("cat"):
            raise CommandTimeout(tuple(argv), kw["timeout"])
        return await real(argv, **kw)

    monkeypatch.setattr(fc, "run_command", slow_cat)
    outputs, refused = await _engine().read_outputs(handle(), ["a", "b"], POLICY)
    assert (outputs, refused) == ({}, {"a": "missing", "b": "missing"})


async def test_overall_timeout(fs: FakeFs, monkeypatch) -> None:
    _out(fs)
    engine = FirecrackerEngine(fcfg(changes_timeout=0.05))
    _register(engine, killed=True)

    async def hang(argv, **kw):
        await asyncio.sleep(10)

    monkeypatch.setattr(fc, "run_command", hang)
    outputs, refused = await asyncio.wait_for(engine.read_outputs(handle(), ["a"], POLICY), 5)
    assert (outputs, refused) == ({}, {"a": "missing"})


# -- parse_stat ---------------------------------------------------------------


def test_parse_stat() -> None:
    assert parse_stat(STAT_REGULAR, 16) == InodeStat(16, "regular", 1, 5)
    special = STAT_REGULAR.replace("Type: regular   ", "Type: character special")
    assert parse_stat(special, 16) == InodeStat(16, "character special", 1, 5)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "<16>: File not found by ext2_lookup \n",
        STAT_REGULAR.replace("Inode: 16", "Inode: 17"),  # another inode
        STAT_REGULAR.replace("Links: 1", "Links: x"),
        STAT_REGULAR.replace("Size: 5\n", "Size: -5\n"),
        "junk\n" + STAT_REGULAR,  # header not first
        # Size and link lines pushed past the fixed head (as guest-controlled
        # extended attributes could only appear later).
        STAT_REGULAR.split("\n")[0] + "\n" + "x\n" * 8 + "\n".join(STAT_REGULAR.split("\n")[1:]),
    ],
)
def test_parse_stat_rejects(text: str) -> None:
    assert parse_stat(text, 16) is None


def test_parse_stat_ignores_later_lines() -> None:
    text = STAT_REGULAR + "Links: 1   Blockcount: 0\nUser: 0 Group: 0 Size: 999\n"
    assert parse_stat(text, 16) == InodeStat(16, "regular", 1, 5)
