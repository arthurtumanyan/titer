# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""free_port(): a port on 127.0.0.1 for a listener that a test names in a configuration before the program binds it.

The pick and the bind are two steps. A port taken with bind(("127.0.0.1", 0)) and closed again comes from the
system's ephemeral range, the range every outgoing connection and every other bind to port 0 also draws from, so under
parallel load another process could take it between the pick and the bind. The ports given here are therefore drawn
from outside that range (Linux net.ipv4.ip_local_port_range; FreeBSD net.inet.ip.portrange.first/last; OpenBSD
net.inet.ip.portfirst/portlast), where the system never hands a port out by itself, and each pick is held by an
exclusive lock on a file of its own in $TMPDIR/titer-test-ports-UID until the process that picked it ends, so that two
test processes of the user never pick the same port. The directory must be a real directory (no symbolic link) owned by
the user with mode 0700, else free_port() raises an error; a lock file is opened without following a symbolic link. A
pick is free when it is taken: a bind of the asked kind (TCP or UDP) succeeds. Without a usable range outside the
ephemeral one (fewer than 1000 ports from 10000 up; FreeBSD's ephemeral range is 10000 to 65535 by default) the pick
falls back to the system's port 0, as before. TITER_TEST_PORTS=LOW-HIGH names the pool itself (the lock files and the
bind check as above)."""
import errno
import fcntl
import os
import stat
import random
import socket
import subprocess
import sys
import tempfile

LOCKDIR = os.path.join(tempfile.gettempdir(), f"titer-test-ports-{os.getuid()}")
LOW, HIGH = 10000, 65535
_held = {}                                      # port -> the descriptor of its lock file, kept for the life of the process
_pool = None


def _ephemeral():
    """(first, last) of the range the system draws ports from by itself, or None when unknown"""
    try:
        if sys.platform.startswith("linux"):
            a, b = open("/proc/sys/net/ipv4/ip_local_port_range").read().split()
            return int(a), int(b)
        names = (("net.inet.ip.portrange.first", "net.inet.ip.portrange.last") if sys.platform.startswith("freebsd")
                 else ("net.inet.ip.portfirst", "net.inet.ip.portlast") if sys.platform.startswith("openbsd") else None)
        if names:
            v = [int(subprocess.run(["sysctl", "-n", n], capture_output=True, text=True, check=True).stdout) for n in names]
            return min(v), max(v)
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    return None


def _ports():
    global _pool
    if _pool is None:
        given = os.environ.get("TITER_TEST_PORTS", "")
        if given:
            lo, hi = (int(x) for x in given.split("-", 1))
            _pool = list(range(max(lo, 1024), min(hi, 65535) + 1))
            return _pool
        eph = _ephemeral()
        _pool = [] if eph is None else [p for p in range(LOW, HIGH + 1) if not eph[0] <= p <= eph[1]]
        if len(_pool) < 1000:
            _pool = []
    return _pool


def _lockdir():
    """LOCKDIR made if missing; an error unless it is a real directory of this user with mode 0700"""
    try:
        os.mkdir(LOCKDIR, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(LOCKDIR)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise RuntimeError(f"ports: {LOCKDIR} is not a directory of uid {os.getuid()} with mode 0700 "
                           f"(mode {oct(st.st_mode)}, uid {st.st_uid}): refused")


def _bindable(port, kind):
    s = socket.socket(socket.AF_INET, kind)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _system_port(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_port(kind=socket.SOCK_STREAM):
    """a port of 127.0.0.1 free for a bind of kind (socket.SOCK_STREAM or socket.SOCK_DGRAM), reserved for this process"""
    pool = _ports()
    if pool:
        _lockdir()
    for _ in range(400 if pool else 0):
        p = random.choice(pool)
        if p in _held:
            continue
        # O_NOFOLLOW: a symbolic link planted in place of a lock file is refused (ELOOP; FreeBSD answers EMLINK, which
        # is given as ELOOP too), never followed
        path = os.path.join(LOCKDIR, str(p))
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as e:
            if e.errno == errno.EMLINK:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path) from None
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)                        # held by another test process
            continue
        if _bindable(p, kind):
            _held[p] = fd
            return p
        os.close(fd)
    return _system_port(kind)
