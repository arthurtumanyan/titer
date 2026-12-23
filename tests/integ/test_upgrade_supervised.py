#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Binary upgrade through titer-supervise (src/supervise/titer-supervise.c), the way of rc.d on OpenBSD and FreeBSD:
titer hands its listening sockets to the supervisor (SCM_RIGHTS over TITER_SUPERVISOR), which starts the new binary as
its own child; titer under pledge(2) or in capability mode starts no program itself. The same test runs on Linux,
where the supervisor is optional. As an ordinary user on loopback: titer-supervise is built for the test with
TITER_BIN naming a copy of the titer under test, so that the copy can be removed or replaced.

Checks: SIGUSR2 to the supervisor (passed on to titer) and titerctl upgrade start a new titer, a child of the
supervisor, that serves new connections while a connection opened before gets the rest of its data from the old
one, which exits after it; the pid file names the new process and titerctl reaches it; a chain of upgrades leaves one titer.
A new titer that fails (an error in titer.conf, a missing binary, not ready within upgrade_timeout) changes nothing:
the old one serves on, its pid file is written again, no second child stays. The supervisor starts the titer that
serves again after kill -9, also after an upgrade; SIGTERM to it while an old titer drains stops both, and it ends
after them. On OpenBSD and FreeBSD a titer not started by titer-supervise refuses SIGUSR2 with the reason and serves
on.

usage: tests/integ/test_upgrade_supervised.py [path/to/titer]     (exit 77 = skipped)
proves: F-UPGRADE-SUPERVISED
"""
import atexit, contextlib, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BSD = sys.platform.startswith(("openbsd", "freebsd"))
SRC = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
if b"upgrade" not in subprocess.run([SRC, "-V"], capture_output=True).stdout.split(b"features:")[-1]:
    print(f"SKIP: {SRC} was built without the feature upgrade")
    sys.exit(77)
CC = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if not CC:
    print("SKIP: no C compiler for the test's titer-supervise")
    sys.exit(77)

work = tempfile.mkdtemp(prefix="titer-supup-")
atexit.register(shutil.rmtree, work, ignore_errors=True)
BIN = os.path.join(work, "titer")
shutil.copy(SRC, BIN)
os.chmod(BIN, 0o755)
REAL = BIN + ".real"
shutil.copy(SRC, REAL)
CTL = os.path.join(work, "titerctl")
os.symlink(BIN, CTL)
SUP = os.path.join(work, "titer-supervise")
subprocess.run([CC, "-std=c11", "-O2", "-Wall", "-Werror", f'-DTITER_BIN="{BIN}"', "-o", SUP,
                os.path.join(ROOT, "src/supervise/titer-supervise.c")], check=True)
CONF, RULES, PID, SOCK, ERR = (os.path.join(work, n) for n in ("t.conf", "r.conf", "t.pid", "ctl.sock", "err"))

passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


# the origin: it echoes; a request "slow" gets 8 parts of 64 KiB, a quarter second apart
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(64)
ORIGIN = srv.getsockname()[1]


def serve(c):
    with c, contextlib.suppress(OSError):    # the test closes a held connection on purpose
        while True:
            d = c.recv(4096)
            if not d:
                return
            if d.startswith(b"slow"):
                for _ in range(8):
                    c.sendall(b"x" * 65536)
                    time.sleep(0.25)
                return
            c.sendall(d)


threading.Thread(target=lambda: [threading.Thread(target=serve, args=(srv.accept()[0],), daemon=True).start()
                                 for _ in iter(int, 1)], daemon=True).start()

probe = socket.socket()
probe.bind(("127.0.0.1", 0))
PORT = probe.getsockname()[1]
probe.close()


def write_conf(extra=""):
    open(RULES, "w").write(f"* -> upstream 127.0.0.1:{ORIGIN}\n")
    open(CONF, "w").write(f"listen 127.0.0.1:{PORT} reverse\nrules {RULES}\nworkers 2\npid_file {PID}\n"
                          f"admin_socket {SOCK}\nupgrade_timeout 3s\ndrain_timeout 20s\n{extra}")


def err_text():
    try:
        return open(ERR, errors="replace").read()
    except FileNotFoundError:
        return ""


def wait_log(want, since, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = re.search(want, err_text()[since:])
        if m:
            return m
        time.sleep(0.05)
    return None


def kids(pid):
    """the titers the supervisor pid keeps: its children; on FreeBSD the children of its launcher (since stage S9b the
    supervisor is in capability mode and starts titer through a child of its own name, netlab.supervised_pids)"""
    if BSD:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import netlab  # noqa: E402
        return sorted(netlab.supervised_pids(pid))
    out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    return sorted(int(x) for x in out)


def echo(data=b"hello", timeout=3.0):
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout) as c:
            c.sendall(data)
            return c.recv(100)
    except OSError as e:
        return repr(e).encode()


def ctl(*args):
    return subprocess.run([CTL, "-s", SOCK, *args], capture_output=True, text=True, timeout=10)


def pidfile():
    try:
        return int(open(PID).read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def serving():
    end = time.monotonic() + 8
    while time.monotonic() < end:
        if echo(timeout=0.5) == b"hello":
            return True
        time.sleep(0.1)
    return False


errf = open(ERR, "w")
procs = []


@atexit.register
def _stop():
    for p in procs:
        if p.poll() is None:
            p.kill()
            p.wait()


def start_sup():
    p = subprocess.Popen([SUP, "-c", CONF], stdout=errf, stderr=errf, start_new_session=True)
    procs.append(p)
    return p


write_conf()
sup = start_sup()
check("titer under titer-supervise serves", serving(), err_text()[-600:])
old = kids(sup.pid)
check("one titer, a child of the supervisor, named by the pid file", len(old) == 1 and pidfile() == old[0],
      f"{old} {pidfile()}")
old = old[0]
sandbox = {"openbsd": r'pledge\("[^"]*sendfd recvfd', "freebsd": r"capability mode \(Capsicum\)"}
for k, v in sandbox.items():
    if sys.platform.startswith(k):
        check(f"{k}: titer runs in its sandbox, which lets it pass descriptors", re.search(v, err_text()),
              err_text()[-600:])

# 1. SIGUSR2 to the supervisor, with a connection held across the upgrade
held = socket.create_connection(("127.0.0.1", PORT), 3)
held.sendall(b"slow")
first = held.recv(65536)
n = len(err_text())
sup.send_signal(signal.SIGUSR2)
m = wait_log(r"upgrade: the new titer \(pid (\d+)\) serves", n)
check("SIGUSR2 to the supervisor: a new titer serves", m is not None, err_text()[n:][-800:])
new = int(m.group(1)) if m else None
check("... started by titer-supervise, as its child", wait_log(r"titer-supervise: upgrade: titer \(pid %d\) "
      r"starts .* \(pid %d\)" % (old, new or 0), n) is not None and new in kids(sup.pid), err_text()[n:][-600:])
check("... new connections reach the new titer, the pid file names it", serving() and pidfile() == new,
      f"{pidfile()} {new}")
got = len(first)
held.settimeout(5)
while True:
    try:
        d = held.recv(65536)
    except OSError:
        break
    if not d:
        break
    got += len(d)
held.close()
check("... the connection held across it gets all its data from the old titer", got == 8 * 65536, str(got))
end = time.monotonic() + 5
while old in kids(sup.pid) and time.monotonic() < end:
    time.sleep(0.05)
check("... the old titer exits after it, the supervisor keeps the new one only", kids(sup.pid) == [new],
      f"{kids(sup.pid)}")
check("... the supervisor logs the old titer's end, a drain's (status 0)",
      wait_log(r"titer-supervise: titer \(pid %d\) before the upgrade has ended with status 0\n" % old, n) is not None,
      err_text()[n:][-400:])

# 2. titerctl upgrade, three in a row
for i in range(3):
    n = len(err_text())
    r = ctl("upgrade")
    m = wait_log(r"upgrade: the new titer \(pid (\d+)\) serves", n)
    ok = r.returncode == 0 and m is not None
    if not ok:
        break
    new = int(m.group(1))
check("titerctl upgrade, three times: each serves", ok, (r.stdout + r.stderr)[-300:] + err_text()[n:][-500:])
end = time.monotonic() + 5
while kids(sup.pid) != [new] and time.monotonic() < end:
    time.sleep(0.05)
st = ctl("stats", "0")
check("... one titer is left, the pid file names it, titerctl reaches it (the admin socket handed over)",
      kids(sup.pid) == [new] and pidfile() == new and st.returncode == 0 and st.stdout.lstrip().startswith("{"),
      f"{kids(sup.pid)} {pidfile()} {st.stdout[:200]} {st.stderr[:200]}")

# 3. failures: titer.conf refused by the new titer, a missing binary, one never ready
cur = new
for name, prep, want, undo in (
        ("an error in titer.conf", lambda: open(CONF, "a").write("no_such_directive 1\n"),
         r"upgrade: the new titer exited with status 1", lambda: write_conf()),
        ("a missing binary", lambda: os.remove(BIN),
         r"upgrade: cannot start .*: No such file or directory", lambda: shutil.copy(REAL, BIN)),
        ("a new titer not ready within upgrade_timeout",
         lambda: (open(BIN + ".tmp", "w").write("#!/bin/sh\nexec sleep 30\n"), os.chmod(BIN + ".tmp", 0o755),
                  os.replace(BIN + ".tmp", BIN)),
         r"upgrade: the new titer was not ready within 3000 ms and was stopped",
         lambda: shutil.copy(REAL, BIN))):
    prep()
    n = len(err_text())
    sup.send_signal(signal.SIGUSR2)
    m = wait_log(want, n, 10)
    time.sleep(0.5)
    check(f"{name}: logged, the old titer serves on, its pid file again, no second child",
          m is not None and serving() and pidfile() == cur and kids(sup.pid) == [cur],
          f"{kids(sup.pid)} {pidfile()} " + err_text()[n:][-600:])
    undo()
    os.chmod(BIN, 0o755)

# a pid file that is a hard link to another file of the user when a failed upgrade writes it again (under the
# sandbox on OpenBSD and FreeBSD): the other file is not written, the refusal is logged
victim = os.path.join(work, "victim")
open(victim, "w").write("not titer's\n")
os.remove(PID)
os.link(victim, PID)
open(CONF, "a").write("no_such_directive 1\n")
n = len(err_text())
sup.send_signal(signal.SIGUSR2)
m = wait_log(r"upgrade: the new titer exited with status 1", n, 10)
time.sleep(0.5)
check("a failed upgrade with the pid file a hard link to another file: that file is not written, the refusal "
      "logged, the old titer serves on",
      m is not None and open(victim).read() == "not titer's\n" and "with 2 name(s)" in err_text()[n:] and serving()
      and kids(sup.pid) == [cur], f"{open(victim).read()!r} " + err_text()[n:][-600:])
write_conf()
os.remove(PID)
os.remove(victim)

# 4. kill -9 of the titer that serves after the upgrades: started again
n = len(err_text())
os.kill(cur, signal.SIGKILL)
m = wait_log(r"titer-supervise: titer \(pid %d\) ended by signal 9; started again in 1 s" % cur, n)
time.sleep(1.2)
again = kids(sup.pid)
check("kill -9 of the titer of an upgrade: the supervisor starts it again, which serves",
      m is not None and len(again) == 1 and again[0] != cur and serving(), f"{again} " + err_text()[n:][-400:])

# 5. SIGTERM while an old titer drains: both stop, the supervisor ends after them
held = socket.create_connection(("127.0.0.1", PORT), 3)     # echoed, and open until the test closes it
held.sendall(b"held")
held.recv(4)
before = kids(sup.pid)                  # the titer that drains after the upgrade (pids are random on OpenBSD)
n = len(err_text())
sup.send_signal(signal.SIGUSR2)
check("an upgrade while a connection is held", wait_log(r"upgrade: the new titer \(pid (\d+)\) serves", n)
      is not None, err_text()[n:][-500:])
two = kids(sup.pid)
sup.send_signal(signal.SIGTERM)
time.sleep(1.5)
check("SIGTERM to the supervisor with an old titer draining: the old one drains on, the supervisor waits for it",
      sup.poll() is None and len(two) == 2 and len(before) == 1 and kids(sup.pid) == before,
      f"before={before} kids={two} now={kids(sup.pid)} " + err_text()[n:][-1500:])
held.close()
try:
    rc = sup.wait(10)
except subprocess.TimeoutExpired:
    rc = None
check("... the held connection closed: the supervisor exits 0 after both titers", rc == 0 and not kids(sup.pid),
      f"rc={rc} {kids(sup.pid)}")

# 6. OpenBSD and FreeBSD: a titer not started by titer-supervise refuses the upgrade and serves on
if BSD:
    t = subprocess.Popen([BIN, "-c", CONF], stdout=errf, stderr=errf, start_new_session=True)
    procs.append(t)
    serving()
    n = len(err_text())
    t.send_signal(signal.SIGUSR2)
    m = wait_log(r"upgrade: titer was not started by titer-supervise", n)
    check("without titer-supervise: SIGUSR2 refused with the reason, titer serves on",
          m is not None and serving() and t.poll() is None, err_text()[n:][-400:])
    t.send_signal(signal.SIGTERM)
    t.wait(10)

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
