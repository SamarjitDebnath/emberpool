#!/usr/bin/env python3
"""emberpool guest agent. Runs inside the microVM; standard library only.

Listens on AF_VSOCK port 1024 and serves one connection at a time:

    read one request frame -> set the guest clock to the host's time
    -> run the code in a python3 subprocess -> write one response frame -> close

Every clone resumes with the wall clock of the template's snapshot, which may
be hours old. Each request carries the host's time (host_time_ns), and the
agent sets CLOCK_REALTIME to it before starting the code. This is a
convenience for the code (TLS checks, timestamps), not a control: if setting
the clock fails, the agent logs it on its own stderr and runs the code anyway.

The wire format lives in _protocol.py next to this file, an exact copy of
emberpool/_protocol.py (a host test checks the copy is identical).

This agent is a convenience, not a control. Code it runs can kill it or make
it lie; the host enforces the wall-clock limit by killing the VM. The agent
still keeps its own limits so an honest run returns a well-formed reply:

- the subprocess is killed (whole process group) at the requested timeout;
- stdout and stderr are each capped at MAX_OUTPUT_BYTES of UTF-8;
- the subprocess gets a fixed environment and its own working directory;
- the subprocess and everything it starts are held to MAX_PROCS processes.

The process limit has two parts, both applied in the child before exec. The
child joins a pids cgroup (PIDS_CGROUP, pids.max = MAX_PROCS) that main()
sets up at start, mounting cgroup2 if needed: this is what binds code running
as root, because the kernel never enforces RLIMIT_NPROC for uid 0. The child
also gets RLIMIT_NPROC = MAX_PROCS, which binds if code ever runs as another
user. The agent itself stays in the root cgroup with its own limits. If the
limit cannot be applied, the code is not run. Code running as root can leave
the cgroup again; like everything here, the limit only keeps honest runs
well-behaved, and the host's timeout is the real bound.

The listening socket survives snapshot restore. Restore resets the vsock
device, which can surface as errors from accept(); those are logged and the
loop carries on. If accepting keeps failing, the socket is re-created.

Files. In the VM the agent runs code in a fixed working directory,
proto.GUEST_WORKDIR, which it empties before the run and leaves in place
after it (each VM serves one run and is then destroyed). Input files from the
request are written under <workdir>/in/ before the code starts: paths are
checked again here (proto.check_files), every file is created with O_EXCL and
O_NOFOLLOW relative to an O_NOFOLLOW directory handle, as a regular file with
mode 0444; if any of that fails the code is not run. <workdir>/out/ is
created empty. The agent never sends files back: after the VM is killed the
host reads only the output paths it asked for from the scratch drive. Without
a fixed working directory (unit tests), each run gets a fresh temporary one
that is removed afterwards.

Readiness: the agent is ready once a vsock connection to port 1024 is
accepted. The host probes this with emberpool.exec_client.wait_ready, which
connects and closes without sending a frame. The agent also prints
"emberpool-agent: ready" on its stdout (the serial console) for debugging.
"""

from __future__ import annotations

import functools
import os
import resource
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _protocol as proto  # noqa: E402  (vendored copy, see module docstring)

PORT = 1024
PYTHON = "/usr/bin/python3"
# Bounds the wait for a request after accept, and for the reply to be sent.
IO_TIMEOUT = 30.0
# After the child exits (or is killed), how long to keep draining pipes that a
# leftover grandchild may hold open.
DRAIN_GRACE = 1.0
KILL_WAIT = 5.0
# Longest wait for the guest to write its page cache to disk before replying.
SYNC_TIMEOUT = 5.0
ACCEPT_BACKOFF = 0.05
MAX_ACCEPT_ERRORS = 50
TRUNCATED_MARK = "\n[emberpool: output truncated]\n"
CHILD_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "LANG": "C.UTF-8",
}

# At most this many processes (and threads) for the user's code, counted
# across everything it starts. The agent is not limited.
MAX_PROCS = 256
CGROUP_ROOT = "/sys/fs/cgroup"
PIDS_CGROUP = "ep-run"
MOUNT_TIMEOUT = 10.0

# Called as run(code, timeout), or run(code, timeout, files) when the request
# carries input files.
RunFn = Callable[..., "tuple[str, str, int]"]


def log(msg: str) -> None:
    try:
        print(f"emberpool-agent: {msg}", file=sys.stderr, flush=True)
    except Exception:
        pass


# --------------------------------------------------------------------------
# Running code
# --------------------------------------------------------------------------


def clip_output(data: bytes, truncated: bool = False, limit: int = proto.MAX_OUTPUT_BYTES) -> str:
    """Decode captured bytes and keep the result within `limit` bytes of UTF-8.

    Invalid UTF-8 becomes U+FFFD, which can grow the text, so the limit is
    checked after decoding."""
    text = data.decode("utf-8", "replace")
    encoded = text.encode("utf-8")
    if not truncated and len(encoded) <= limit:
        return text
    mark = TRUNCATED_MARK.encode("utf-8")
    keep = max(limit - len(mark), 0)
    return encoded[:keep].decode("utf-8", "ignore") + TRUNCATED_MARK


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def _collect(
    proc: subprocess.Popen[bytes], timeout: float, cap: int
) -> tuple[bytes, bool, bytes, bool, bool]:
    """Read stdout and stderr until EOF, the timeout or the drain grace ends.
    Returns (out, out_truncated, err, err_truncated, timed_out)."""
    assert proc.stdout is not None and proc.stderr is not None
    streams = {proc.stdout.fileno(): 0, proc.stderr.fileno(): 1}
    bufs = [bytearray(), bytearray()]
    over = [False, False]
    timed_out = False
    deadline = time.monotonic() + timeout
    stop_at: float | None = None
    with selectors.DefaultSelector() as sel:
        for fd in streams:
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ)
        while sel.get_map():
            now = time.monotonic()
            if stop_at is None:
                if proc.poll() is not None:
                    stop_at = now + DRAIN_GRACE
                elif now >= deadline:
                    timed_out = True
                    _kill_group(proc)
                    stop_at = now + DRAIN_GRACE
            if stop_at is not None and now >= stop_at:
                break
            limit_at = stop_at if stop_at is not None else deadline
            for key, _ in sel.select(min(max(limit_at - now, 0.0), 0.1)):
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                i = streams[key.fd]
                room = cap - len(bufs[i])
                if room > 0:
                    bufs[i] += chunk[:room]
                if len(chunk) > room:
                    over[i] = True  # keep draining so the child never blocks
    return bytes(bufs[0]), over[0], bytes(bufs[1]), over[1], timed_out


def setup_pids_cgroup(
    root: str = CGROUP_ROOT, name: str = PIDS_CGROUP, limit: int = MAX_PROCS
) -> str:
    """Create the cgroup that user code runs in, with pids.max = `limit`, and
    return its path. Mounts cgroup2 at `root` first if it is not mounted.
    Safe to call again (the agent may be respawned). Raises OSError."""
    if not os.path.exists(os.path.join(root, "cgroup.controllers")):
        try:
            done = subprocess.run(
                ["mount", "-t", "cgroup2", "-o", "nosuid,nodev,noexec", "cgroup2", root],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=MOUNT_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise OSError(f"mounting cgroup2 on {root} timed out") from e
        if done.returncode != 0:
            detail = done.stderr[:200].decode("utf-8", "replace").strip()
            raise OSError(f"cannot mount cgroup2 on {root}: {detail}")
    with open(os.path.join(root, "cgroup.controllers"), encoding="ascii") as f:
        if "pids" not in f.read().split():
            raise OSError("the kernel has no pids cgroup controller")
    with open(os.path.join(root, "cgroup.subtree_control"), "w", encoding="ascii") as f:
        f.write("+pids")
    path = os.path.join(root, name)
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "pids.max"), "w", encoding="ascii") as f:
        f.write(str(limit))
    return path


def _nproc_limit(max_procs: int) -> int:
    """RLIMIT_NPROC value for the child: `max_procs`, or lower if the agent's
    own hard limit is lower (an unprivileged process cannot raise it)."""
    _, hard = resource.getrlimit(resource.RLIMIT_NPROC)
    return max_procs if hard == resource.RLIM_INFINITY else min(max_procs, hard)


def _limit_child(procs_file: str | None, nproc: int) -> None:
    """Runs in the child between fork and exec: join the pids cgroup, then
    lower RLIMIT_NPROC. Any error aborts the exec."""
    if procs_file is not None:
        fd = os.open(procs_file, os.O_WRONLY)
        try:
            os.write(fd, b"0")  # "0" moves the writing process
        finally:
            os.close(fd)
    resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_subdir(parent_fd: int, name: str) -> int:
    """Create (if needed) and open directory `name` below `parent_fd`, never
    following a symlink. Raises OSError if `name` is anything but a folder."""
    try:
        os.mkdir(name, 0o755, dir_fd=parent_fd)
    except FileExistsError:
        pass
    return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)


def write_inputs(in_dir: str, files: "tuple[tuple[str, bytes], ...]") -> None:
    """Write input files below `in_dir` (created if missing; must not be a
    symlink). Paths are validated again (proto.check_files). Each file is a
    new regular file (O_EXCL, O_NOFOLLOW), mode 0444. Raises OSError or
    proto.ProtocolError; the caller then does not run the code."""
    checked = proto.check_files(files)
    parent, base = os.path.split(os.path.abspath(in_dir))
    pfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        root = _open_subdir(pfd, base)
    finally:
        os.close(pfd)
    try:
        for path, data in checked:
            *dirs, name = path.split("/")
            fds = [root]
            try:
                for d in dirs:
                    fds.append(_open_subdir(fds[-1], d))
                fd = os.open(name, _FILE_FLAGS, 0o444, dir_fd=fds[-1])
                try:
                    view = memoryview(data)
                    while view:
                        n = os.write(fd, view)
                        view = view[n:]
                    os.fchmod(fd, 0o444)
                finally:
                    os.close(fd)
            finally:
                for f in fds[1:]:
                    os.close(f)
    finally:
        os.close(root)


def prepare_workdir(path: str) -> None:
    """Make `path` a new, empty folder with an empty OUT_DIR inside. Whatever
    was there before (a folder, a file, a symlink) is removed first, the
    symlink itself and never its target."""
    if os.path.lexists(path):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    os.mkdir(path, 0o755)
    os.mkdir(os.path.join(path, proto.OUT_DIR), 0o755)


def run_code(
    code: str,
    timeout: float,
    files: "tuple[tuple[str, bytes], ...]" = (),
    python: str = PYTHON,
    *,
    max_procs: int = MAX_PROCS,
    pids_cgroup: str | None = None,
    workdir: str | None = None,
) -> tuple[str, str, int]:
    """Run `code` as a script in a fresh python3 process, in its own session,
    limited to `max_procs` processes (see the module docstring; `pids_cgroup`
    is the cgroup from setup_pids_cgroup, or None to rely on RLIMIT_NPROC
    alone). `files` are written under <workdir>/in/ first.

    With `workdir` set, the run uses that folder (emptied first, with an
    empty out/ folder) and leaves it in place so the host can read the
    outputs on the drive; otherwise it uses a new temporary folder and
    removes it.
    Returns (stdout, stderr, exit_code); a negative exit code is the signal
    that ended the process."""
    procs_file = None if pids_cgroup is None else os.path.join(pids_cgroup, "cgroup.procs")
    limit_child = functools.partial(_limit_child, procs_file, _nproc_limit(max_procs))
    keep = workdir is not None
    try:
        if workdir is None:
            workdir = tempfile.mkdtemp(prefix="ep-run-")
        else:
            prepare_workdir(workdir)
    except OSError as e:
        return "", f"emberpool agent: cannot prepare the working directory: {e.strerror}\n", 127
    try:
        if files:
            try:
                write_inputs(os.path.join(workdir, proto.IN_DIR), files)
            except (OSError, proto.ProtocolError) as e:
                log(f"cannot write input files: {e}")
                return "", "emberpool agent: cannot write input files, code not run\n", 127
        script = os.path.join(workdir, "main.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(code)
        try:
            proc = subprocess.Popen(
                [python, script],
                cwd=workdir,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(CHILD_ENV),
                start_new_session=True,
                preexec_fn=limit_child,
            )
        except subprocess.SubprocessError:  # _limit_child failed in the child
            return "", "emberpool agent: cannot apply the process limit, code not run\n", 127
        except OSError as e:
            return "", f"emberpool agent: cannot start {python}: {e.strerror}\n", 127
        try:
            cap = proto.MAX_OUTPUT_BYTES
            out, out_over, err, err_over, timed_out = _collect(proc, timeout, cap)
        finally:
            _kill_group(proc)  # also reaps leftover background processes
            try:
                proc.wait(KILL_WAIT)
            except subprocess.TimeoutExpired:
                pass
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()
        note = f"\nemberpool agent: timed out after {timeout:g}s, killed\n" if timed_out else ""
        stderr = clip_output(err, err_over, cap - len(note.encode("utf-8"))) + note
        code_ = proc.returncode if proc.returncode is not None else -signal.SIGKILL
        return clip_output(out, out_over), stderr, code_
    finally:
        if not keep:
            shutil.rmtree(workdir, ignore_errors=True)


def flush_disk(timeout: float = SYNC_TIMEOUT) -> bool:
    """Write the guest's dirty page cache to the scratch drive, waiting at most
    `timeout` seconds. The host kills the VM right after the reply, so without
    this, files written by the run never reach the drive and the host's
    advisory change list misses them. Returns False if the flush did not
    finish in time (the reply is sent anyway)."""
    done = threading.Event()

    def _sync() -> None:
        try:
            os.sync()
        finally:
            done.set()

    threading.Thread(target=_sync, name="sync", daemon=True).start()
    return done.wait(timeout)


# --------------------------------------------------------------------------
# Serving
# --------------------------------------------------------------------------


def set_clock(host_time_ns: int) -> bool:
    """Set the guest wall clock to the host's time. Returns False, after
    logging to the agent's own stderr, if the clock cannot be set."""
    try:
        time.clock_settime_ns(time.CLOCK_REALTIME, host_time_ns)
    except (OSError, ValueError, OverflowError) as e:
        log(f"cannot set the clock: {e}")
        return False
    return True


def handle_connection(conn: socket.socket, run: RunFn = run_code) -> bool:
    """Serve one request on an accepted connection. Returns True if a reply was
    sent. Bad or missing requests close the connection without a reply."""
    conn.settimeout(IO_TIMEOUT)
    try:
        payload = proto.recv_frame(conn, proto.MAX_REQUEST_FRAME)
    except proto.ProtocolError as e:
        if "got 0 of 4" not in str(e):  # a readiness probe closes without a frame
            log(f"bad request frame: {e}")
        return False
    except OSError as e:
        log(f"read failed: {e}")
        return False
    try:
        req = proto.decode_request(payload)
    except proto.ProtocolError as e:
        log(f"bad request: {e}")
        return False
    set_clock(req.host_time_ns)
    if req.files:
        stdout, stderr, exit_code = run(req.code, req.timeout, req.files)
    else:
        stdout, stderr, exit_code = run(req.code, req.timeout)
    if not flush_disk():
        log("disk flush did not finish in time")
    try:
        reply = proto.encode_response(stdout, stderr, exit_code)
    except proto.ProtocolError as e:  # only if `run` broke its own limits
        log(f"cannot encode reply: {e}")
        reply = proto.encode_response("", f"emberpool agent: {e}\n", 1)
    try:
        conn.sendall(reply)
    except OSError as e:
        log(f"write failed: {e}")
        return False
    return True


def serve(
    listener: socket.socket,
    run: RunFn = run_code,
    stop: Callable[[], bool] = lambda: False,
) -> None:
    """Accept connections one at a time until `stop()` is true. Accept errors
    (for example after a snapshot restore resets the vsock device) are logged
    and retried. Raises OSError after MAX_ACCEPT_ERRORS errors in a row so the
    caller can re-create the listener."""
    errors = 0
    while not stop():
        try:
            conn, _ = listener.accept()
        except OSError as e:
            errors += 1
            log(f"accept failed ({errors}): {e}")
            if errors >= MAX_ACCEPT_ERRORS:
                raise
            time.sleep(ACCEPT_BACKOFF)
            continue
        errors = 0
        try:
            with conn:
                handle_connection(conn, run)
        except Exception as e:  # never let one connection kill the agent
            log(f"connection failed: {type(e).__name__}: {e}")


def make_listener(port: int = PORT) -> socket.socket:
    sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        sock.bind((socket.VMADDR_CID_ANY, port))
        sock.listen(8)
    except BaseException:
        sock.close()
        raise
    return sock


def refuse_run(code: str, timeout: float, files: object = ()) -> tuple[str, str, int]:
    """Used when the process limit could not be set up: no code runs."""
    return "", "emberpool agent: process limit unavailable, code not run\n", 127


def make_runner() -> RunFn:
    """run_code bound to the pids cgroup, or refuse_run if it cannot be set up."""
    try:
        cgroup = setup_pids_cgroup()
    except OSError as e:
        log(f"process limit unavailable, refusing to run code: {e}")
        return refuse_run
    return functools.partial(run_code, pids_cgroup=cgroup)


def main() -> None:
    run = make_runner()
    if run is not refuse_run:
        # In the VM every run uses the fixed working directory the host reads
        # outputs from.
        run = functools.partial(run, workdir=proto.GUEST_WORKDIR)
    while True:
        try:
            listener = make_listener()
        except OSError as e:
            log(f"cannot listen on vsock port {PORT}: {e}")
            time.sleep(0.5)
            continue
        log("ready")
        try:
            serve(listener, run)
        except OSError as e:
            log(f"re-creating listener after: {e}")
        finally:
            listener.close()


if __name__ == "__main__":
    main()
