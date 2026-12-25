#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""tests/integ/ports.py, the free_port() of the integration suites: each case runs in a process of its own with TMPDIR
in a directory of this run. Ports distinct, outside the ephemeral range and locked against another process; the lock
directory per user, made with mode 0700; a lock directory with another mode, of another user (simulated: os.getuid
answers another uid) or a symbolic link refused with an error; a symbolic link planted in place of a lock file not
followed (its target neither made nor written).

usage: tests/test_ports.py [DIR]     (DIR: the directory of the ports.py under test, by default tests/integ)"""
import errno
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "integ"))
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("ok   " + name)
    else:
        failed += 1
        print("FAIL " + name + (f": {str(detail)[:600]}" if detail != "" else ""))


# a system whose ephemeral range leaves no pool from 10000 up (FreeBSD: 10000 to 65535) gets one by TITER_TEST_PORTS,
# so that the lock files are tested there too
sys.path.insert(0, DIR)
import ports as _ports_here  # noqa: E402
POOL_ENV = {} if _ports_here._ports() else {"TITER_TEST_PORTS": "40000-41999"}
del sys.path[0]


def run(tmp, code):
    """(exit status, stdout, stderr) of code run with ports importable and TMPDIR=tmp"""
    r = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {DIR!r})\n" + code],
                       env=dict(os.environ, TMPDIR=tmp, **POOL_ENV), capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


base = tempfile.mkdtemp(prefix="tports-")
try:
    uid = os.getuid()
    lockdir = lambda tmp: os.path.join(tmp, f"titer-test-ports-{uid}")

    # the ordinary case
    tmp = tempfile.mkdtemp(dir=base)
    rc, out, err = run(tmp, "import ports, subprocess, sys\n"
                            "a = [ports.free_port() for _ in range(30)]\n"
                            "import os; eph = ports._ephemeral(); named = os.environ.get('TITER_TEST_PORTS')\n"
                            "print(len(set(a)) == 30, all(40000 <= p <= 41999 for p in a) if named else\n"
                            "      eph is None or all(not eph[0] <= p <= eph[1] for p in a))\n"
                            "code = 'import sys; sys.path.insert(0, %r); import ports; s = set(%r); ports._pool = sorted(s); "
                            "print(ports.free_port() in s)' % (sys.path[0], a)\n"
                            "print(subprocess.run([sys.executable, '-c', code], capture_output=True, text=True).stdout.strip())")
    check("30 picks distinct and " + ("from the named pool" if POOL_ENV else "outside the ephemeral range"), rc == 0 and out.split("\n")[0] == "True True", (rc, out, err))
    check("a port held by one process is not given to another", rc == 0 and out.split("\n")[-1] == "False", (rc, out, err))
    st = os.lstat(lockdir(tmp)) if os.path.lexists(lockdir(tmp)) else None
    check("the lock directory is the user's own, mode 0700", st is not None and st.st_uid == uid and (st.st_mode & 0o777) == 0o700, st)

    def refused(name, tmp, code="import ports; ports.free_port()"):
        rc, out, err = run(tmp, code)
        check(name, rc != 0 and "refused" in err, (rc, out, err[-300:]))

    # a lock directory another user could write: mode 0755
    tmp = tempfile.mkdtemp(dir=base)
    os.mkdir(lockdir(tmp), 0o755)
    os.chmod(lockdir(tmp), 0o755)
    refused("a lock directory with mode 0755 is refused", tmp)

    # a lock directory of another user (os.getuid answers another uid than the directory's owner)
    tmp = tempfile.mkdtemp(dir=base)
    os.mkdir(lockdir(tmp), 0o700)
    os.rename(lockdir(tmp), os.path.join(tmp, f"titer-test-ports-{uid + 1}"))
    refused("a lock directory owned by another uid is refused", tmp,
            f"import os; os.getuid = lambda: {uid + 1}\nimport ports; ports.free_port()")

    # the lock directory a symbolic link to a directory of the user's
    tmp = tempfile.mkdtemp(dir=base)
    real = os.path.join(tmp, "elsewhere")
    os.mkdir(real, 0o700)
    os.symlink(real, lockdir(tmp))
    refused("a lock directory that is a symbolic link is refused", tmp)

    # a symbolic link in place of the lock file of the only port in the pool
    tmp = tempfile.mkdtemp(dir=base)
    target = os.path.join(tmp, "victim")
    rc, out, err = run(tmp, "import ports\n"                     # the module's own directory and a port of its pool
                            "print(ports.LOCKDIR)\n"
                            "print((ports._ports() or [20000])[0])")
    ldir, port = out.split("\n") if rc == 0 else (lockdir(tmp), "20000")
    os.mkdir(ldir, 0o700)
    os.symlink(target, os.path.join(ldir, port))
    rc, out, err = run(tmp, f"import ports\nports._pool = [{port}]\nprint(ports.free_port())")
    check("a symbolic link planted as a lock file is not followed: its target is not made",
          not os.path.lexists(target), (rc, out, err[-300:]))
    # by the number of the error: its text is the C library's (glibc "Too many levels of symbolic links", musl
    # "Symbolic link loop")
    check("the pick with the planted link fails with the refusal of the link (ELOOP)",
          rc != 0 and ("ELOOP" in err or f"[Errno {errno.ELOOP}]" in err), (rc, out, err[-300:]))
finally:
    shutil.rmtree(base, ignore_errors=True)

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
