#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Binary upgrade (titer(8) SIGUSR2, titerctl upgrade), end to end in unprivileged network
namespaces (on OpenBSD and FreeBSD in the lab of netlab.py, as root, with titer under titer-supervise, which
starts the new titer there: the handle of the test then stands for the titer, its exit status read from the
supervisor): the new process takes the listening sockets, the admin sockets, the access log and the
systemd connection, the old one drains; no connection fails while clients connect all the time.
A new process that fails, hangs or closes its pipe changes nothing. The test runs titer from a copy
of the binary, so that it can remove or replace the file; it is the subreaper of the processes the
old ones leave.

usage: tests/integ/test_upgrade.py [--without-upgrade path/to/minimal/titer] [path/to/titer]     (exit 77 = skipped)
proves: F-UPGRADE F-UPGRADE-LISTEN F-UPGRADE-FAIL F-UPGRADE-SD F-UPGRADE-USER F-DRAIN-TIMEOUT F-UPGRADE-ABSENT
proves: F-UPGRADE-IDS
"""
import atexit, ctypes, json, os, re, select, shutil, signal, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace(more_ids=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
NOUP = None                             # --without-upgrade PATH: a titer built without the feature
if "--without-upgrade" in args:
    i = args.index("--without-upgrade")
    NOUP = os.path.abspath(args[i + 1])
    del args[i:i + 2]
NOAPI = None
if netlab.LINUX:
    MORE = bool(os.environ.get("TITER_MORE_IDS"))
    UNAME, UID = "titer", 1000
else:                                           # a user of the system's own: the package's
    import pwd
    UNAME = "_titer" if netlab.OPENBSD else "titer"
    try:
        UID = pwd.getpwnam(UNAME).pw_uid
        MORE = os.getuid() == 0
    except KeyError:
        UID, MORE = None, False
work = tempfile.mkdtemp(prefix="titer-integ-", dir="/tmp")    # reachable for uid 1000
atexit.register(shutil.rmtree, work, ignore_errors=True)
os.chmod(work, 0o755)
BIN = os.path.join(work, "titer")
shutil.copy(os.path.abspath(args[0] if args else os.path.join(ROOT, "titer")), BIN)
os.chmod(BIN, 0o755)
REAL = BIN + ".real"
shutil.copy(BIN, REAL)
if netlab.LINUX:
    ctypes.CDLL(None).prctl(36, 1)              # PR_SET_CHILD_SUBREAPER: the new processes come back here
SUP = netlab.supervisor(BIN, work)              # [BIN] on Linux
SUPS = []                                       # the BSDs: the supervisors started, as Supervised
passed = failed = skipped = 0
_t_last = [time.monotonic()]
mine = set()                                    # pids of titers started by upgrades: stopped at the end


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t_last[0] = now - _t_last[0], now
    if ok:
        passed += 1
        print(f"ok   {name} [{dt:.1f}s]", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} [{dt:.1f}s] {detail}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            print(f"{os.path.relpath(__file__)}: stopped at the first failure (TITER_FAIL_FAST)")
            sys.exit(1)


def skip(name, why):
    global skipped
    skipped += 1
    print(f"skip {name}: {why}", flush=True)


def descendants(pid):
    if not netlab.LINUX:
        kids = netlab.child_pids(pid)
        return [d for k in kids for d in [k] + descendants(k)]
    out = []
    try:
        for t in os.listdir(f"/proc/{pid}/task"):
            for c in open(f"/proc/{pid}/task/{t}/children").read().split():
                out += [int(c)] + descendants(int(c))
    except OSError:
        pass
    return out


@atexit.register
def _stop_left():
    """Every process this test leaves (the lab's die with it; titers started by upgrades do not)."""
    for pid in set(mine) | set(descendants(os.getpid())):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


for sig in (signal.SIGTERM, signal.SIGHUP):     # timeout(1), a closed terminal: atexit runs as well
    signal.signal(sig, lambda *_: sys.exit(1))


if MORE and netlab.LINUX:
    for name, text in (("passwd", "root:x:0:0::/root:/bin/sh\ntiter:x:1000:1000::/:/bin/false\n"),
                       ("group", "root:x:0:\ntiter:x:1000:\n")):
        path = os.path.join(work, name)
        open(path, "w").write(text)
        os.chmod(path, 0o644)
        netlab.sh("mount", "--bind", path, f"/etc/{name}")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
lab = netlab.Lab("")
# the loads below open some 50000 connections, and the side that closes first keeps each port in
# TIME_WAIT for a minute: the clients here, titer towards the server
netlab.many_connections(lab)
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key,
                os.path.join(work, "server.log"), stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
netlab.wait_port(lab.server, "10.2.0.2", 8006)
drv = lab.start(lab.client, sys.executable, "-I", os.path.join(HERE, "driver.py"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
_buf = [b""]
_seq = [0]


def call(cmd, timeout=30):
    drv.stdin.write((json.dumps(cmd) + "\n").encode())
    drv.stdin.flush()
    end = time.monotonic() + timeout
    while b"\n" not in _buf[0]:
        r, _, _ = select.select([drv.stdout], [], [], max(end - time.monotonic(), 0))
        if not r:
            print(f"FAIL driver: no answer to {cmd['op']} within {timeout}s")
            sys.exit(1)
        d = os.read(drv.stdout.fileno(), 65536)
        if not d:
            print("FAIL driver: exited")
            sys.exit(1)
        _buf[0] += d
    line, _buf[0] = _buf[0].split(b"\n", 1)
    return json.loads(line)


def bg(cmd):
    _seq[0] += 1
    call(dict(op="bg", id=_seq[0], cmd=cmd))
    return _seq[0]


def wait(i, timeout=30):
    return call(dict(op="wait", id=i, timeout=timeout), timeout + 5)["result"]


A, T = "10.2.0.2:8006", "10.2.0.2:8004"
ERR, RULES, CONF = os.path.join(work, "titer.err"), os.path.join(work, "r.conf"), os.path.join(work, "titer.conf")
CTL, ALOG, PID = os.path.join(work, "ctl.sock"), os.path.join(work, "access.log"), os.path.join(work, "titer.pid")
NOTIFY = os.path.join(work, "notify.sock")
nsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
nsock.bind(NOTIFY)
if netlab.LINUX:                                # systemd's notification socket: Linux
    nsock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
os.chmod(NOTIFY, 0o600)                         # root's: a switched titer reaches it only if connected before
# the listening sockets of a listener: one per worker where SO_REUSEPORT spreads the connections over them (Linux,
# FreeBSD's SO_REUSEPORT_LB), one that the workers share on OpenBSD
NS, NS_WHY = (1, "the workers share it") if netlab.OPENBSD else (2, "one per worker")
LISTEN = "listen 10.1.0.1:9500 reverse name=r\nlisten 10.1.0.1:9504 reverse name=t\n"
RULE = f"listener r -> upstream {A}\nlistener t -> upstream {T}\n"


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def wait_log(want, since=0, timeout=5.0):
    """Waits until the error log has the regular expression want after offset since; the match or None."""
    end = time.monotonic() + timeout
    while True:
        m = re.search(want, err_text()[since:])
        if m or time.monotonic() > end:
            return m
        time.sleep(0.02)


def write_conf(extra="", workers=2, listen=LISTEN):
    open(RULES, "w").write(RULE + f"listener n -> upstream {A}\n")
    os.chmod(RULES, 0o644)
    open(CONF, "w").write(listen + f"admin_socket {CTL}\nadmin 127.0.0.1:9510\nadmin_users none\naccess_log {ALOG}\n"
                          f"upgrade_timeout 2s\nrules {RULES}\nhealth_check off\nworkers {workers}\n" + extra)
    os.chmod(CONF, 0o644)


class Supervised:
    """OpenBSD, FreeBSD: titer under titer-supervise (netlab.supervisor). The handle stands for the titer: its pid,
    signals sent to it (not to the supervisor); its exit status is the supervisor's for the titer that served last,
    the supervisor's log line for one that drained after an upgrade."""

    def __init__(self, sup):
        self.sup, self.seen = sup, set()
        SUPS.append(self)
        wait_until(lambda: self.kids(), 5)
        self.pid = (self.kids() or [None])[0]

    def kids(self):
        k = netlab.supervised_pids(self.sup.pid) if self.sup.poll() is None else []
        self.seen.update(k)
        return k

    def send_signal(self, sig):
        os.kill(self.pid, sig)

    def terminate(self):
        self.send_signal(signal.SIGTERM)

    def poll(self):
        return None if netlab.alive(self.pid) else bsd_status(self.pid)

    def wait(self, timeout=None):
        st = gone(self.pid, 3600 if timeout is None else timeout)
        if st is None:
            raise subprocess.TimeoutExpired("titer", timeout)
        return st


def bsd_status(pid):
    """the exit status of the titer pid of a supervisor, once it is known (negative: the signal that ended it)"""
    m = re.search(r"titer-supervise: titer \(pid %d\) (?:before the upgrade has ended|exited|ended) "
                  r"(?:with status (\d+)|by signal (\d+))" % pid, err_text())
    if m:
        return int(m.group(1)) if m.group(1) is not None else -int(m.group(2))
    for s in SUPS:
        if pid in s.seen and s.sup.poll() is not None:
            return s.sup.returncode
    return None


def launch(*argv, **kw):
    """starts titer (argv: its path and arguments) as the test's process, under titer-supervise on the BSDs"""
    if netlab.LINUX:
        return lab.start(None, *argv, **kw)
    return Supervised(lab.start(None, *SUP, *argv[1:], **kw))


def start(extra="", pre=(), env=None, workers=2):
    """Starts titer (the configuration from write_conf with extra); the process once it listens."""
    write_conf(extra, workers)
    open(ERR, "w").close()
    for f in (ALOG, PID):
        if os.path.exists(f):
            os.unlink(f)
    while select.select([nsock], [], [], 0)[0]:     # nothing left from an earlier titer
        nsock.recv(4096)
    e = dict(os.environ, **(env or {}))
    if "user " in extra:                            # LeakSanitizer cannot stop a process that switched its uid
        e["ASAN_OPTIONS"] = e.get("ASAN_OPTIONS", "") + ":detect_leaks=0"
    p = lab.start(None, *pre, BIN, "-c", CONF, stderr=open(ERR, "a"), env=e) if netlab.LINUX else \
        launch(BIN, "-c", CONF, stderr=open(ERR, "a"), env=e)
    if not wait_log(r"titer\[info\]: started \d+ worker", timeout=5):
        print(f"FAIL titer does not start: {err_text()}")
        sys.exit(1)
    return p


def wait_until(fn, timeout=3.0):
    end = time.monotonic() + timeout
    while not fn():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


def local_who(port, addr="10.1.0.1"):
    try:
        with socket.create_connection((addr, port), timeout=5) as k:
            k.sendall(b"x")
            return k.makefile().readline().strip() or None
    except OSError as e:
        return f"{type(e).__name__}: {e}"


def ctl(*cmd):
    sock = [] if cmd[0] == "-s" else ["-s", CTL]
    r = subprocess.run([os.path.join(work, "titerctl"), *sock, *cmd], capture_output=True, text=True, timeout=10)
    return r.returncode, r.stdout + r.stderr


os.symlink(REAL, os.path.join(work, "titerctl"))


def stats():
    rc, out = ctl("stats", "0")
    return json.loads(out) if rc == 0 else {}


def upgrade(since, how=None):
    """Asks for an upgrade (how); the new pid once it serves. Without one the test stops."""
    how()
    m = wait_log(r"upgrade: the new titer \(pid (\d+)\) serves", since)
    if not m:                                   # every check after it needs a new process
        check("an upgrade the checks after it need", False, err_text()[since:][-800:])
        print(f"{os.path.relpath(__file__)}: stopped, {passed}/{passed + failed} checks passed")
        sys.exit(1)
    mine.add(int(m.group(1)))
    for s in SUPS:                              # the BSDs: which supervisor keeps it
        s.kids()
    return int(m.group(1))


def gone(pid, timeout=5.0):
    """Waits until pid (a child of this process, or one it inherited; on the BSDs a titer of a supervisor) has
    exited; its exit status or None."""
    end = time.monotonic() + timeout
    if not netlab.LINUX:
        while time.monotonic() < end:
            if not netlab.alive(pid) and (st := bsd_status(pid)) is not None:
                mine.discard(pid)
                return st
            time.sleep(0.02)
        return None
    while time.monotonic() < end:
        try:
            got, st = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if got == pid:
            mine.discard(pid)
            return os.waitstatus_to_exitcode(st)
        time.sleep(0.02)
    return None


def stop_pid(pid):
    os.kill(pid, signal.SIGTERM)
    return gone(pid)


def fds(pid):
    """The kinds of descriptors pid has (socket, pipe, anon_inode:[eventpoll], a path...), counted."""
    return netlab.fd_kinds(pid)


def sockets(port):
    return netlab.listen_sockets("10.1.0.1", port)


def children(pid):
    """the processes a titer started: on the BSDs the other titers of its supervisor (a titer's own child there is
    FreeBSD's sandbox helper)"""
    if not netlab.LINUX:
        for s in SUPS:
            k = s.kids()
            if pid in k:
                return [x for x in k if x != pid]
        return []
    try:
        return [c for t in os.listdir(f"/proc/{pid}/task") for c in open(f"/proc/{pid}/task/{t}/children").read().split()]
    except OSError:
        return []


def notes(seconds):
    """(pid, text) of the notifications that arrive within seconds."""
    out, end = [], time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if select.select([nsock], [], [], left)[0]:
            msg, anc, _, _ = nsock.recvmsg(4096, socket.CMSG_SPACE(12))
            pid = next((int.from_bytes(d[:4], "little") for lv, ty, d in anc
                        if lv == socket.SOL_SOCKET and ty == socket.SCM_CREDENTIALS), None)
            out.append((pid, msg.decode()))
    return out


def note(want, timeout=5.0):
    """Waits for the notification want; (pid, the ones before it), or None if it did not come."""
    seen, end = [], time.monotonic() + timeout
    while (left := end - time.monotonic()) > 0:
        got = notes(min(left, 0.05))
        for i, (pid, m) in enumerate(got):
            if m == want:
                return pid, seen + got[:i]
        seen += got
    return None


# ---- configuration ---------------------------------------------------------------------------------
for line, want in (("upgrade_timeout 0", "upgrade_timeout: expected a duration such as 30s or 5m (at most 30d)"),
                   ("drain_timeout x", "drain_timeout: expected a duration such as 30s or 5m (at most 30d), or 0"),
                   ("drain_timeout 31d", "drain_timeout: expected a duration such as 30s or 5m (at most 30d), or 0")):
    open(CONF, "w").write(LISTEN.splitlines()[0] + f"\n{line}\n")
    r = subprocess.run([BIN, "-t", "-c", CONF], capture_output=True, text=True, timeout=10)
    check(f"titer -t refuses '{line}'", r.returncode == 1 and r.stderr == f"titer: {CONF}:2: {want}\n",
          (r.returncode, r.stderr))
open(CONF, "w").write(LISTEN.splitlines()[0] + "\nupgrade_timeout 500ms\ndrain_timeout 0\n")
r = subprocess.run([BIN, "-t", "-c", CONF], capture_output=True, text=True, timeout=10)
check("titer -t accepts upgrade_timeout 500ms and drain_timeout 0", r.returncode == 0, r.stderr)
rd, wr = os.pipe()
for env, ok in (({"TITER_FDS": "2"}, False), ({"TITER_FDS": "x"}, False), ({"TITER_FDS": "77"}, False),
                ({"TITER_FDS": f"{rd},77"}, False), ({"TITER_READY": "x"}, False), ({"TITER_READY": "1"}, False),
                ({"TITER_FDS": f"{rd}", "TITER_READY": f"{wr}"}, True), ({"TITER_FDS": ""}, True)):
    r = subprocess.run([BIN, "-t", "-c", CONF], capture_output=True, text=True, timeout=10, pass_fds=(rd, wr),
                       env=dict(os.environ, **env))
    want = (f"titer: TITER_READY={env.get('TITER_READY', '')} TITER_FDS={env.get('TITER_FDS', '')}: not descriptors "
            "from a titer before a binary upgrade\n")
    check(f"{env}: {'taken' if ok else 'refused: not open descriptors from 3 on'}",
          (r.returncode, r.stderr) == ((0, "") if ok else (1, want)), (r.returncode, r.stderr))
os.close(rd)
os.close(wr)

# ---- under load: no connection fails, the old process ends with its last connection ----------------
p = start(f"pid_file {PID}\n")
# the rule-file watcher's inotify descriptor comes from its thread, a moment after the start
# (on the BSDs its kqueue watches the directory of the rule file through a descriptor of it)
WATCH = "anon_inode:inotify" if netlab.LINUX else netlab.fd_kind_of(work)
watcher = wait_until(lambda: WATCH in fds(p.pid), 10)
check("the rule-file watcher of a fresh start is up within 10 s (the reference for the descriptors below)", watcher,
      fds(p.pid) if watcher or "rule files are reloaded on SIGHUP only" not in open(ERR).read() else
      "inotify_init1 failed in titer: fs.inotify.max_user_instances is %s, %s in use by this user when the test "
      "started" % tuple(os.environ.get("TITER_INOTIFY_AT_START", "? ?").split()))
fresh = fds(p.pid)
ino = os.stat(ALOG).st_ino
before = stats()
long = bg(dict(op="slurp", addr="10.1.0.1", port=9504))         # 60 bytes in 3 s from the old process
load = bg(dict(op="load", addr="10.1.0.1", port=9500, threads=8, seconds=2.5))
time.sleep(0.5)
new = upgrade(0, lambda: p.send_signal(signal.SIGUSR2))
check("SIGUSR2: a new titer starts and serves", new is not None, err_text()[-600:])
check("... its start is logged with the binary's path and pid",
      f"titer[info]: upgrade: starting {BIN} (pid {new})\n" in err_text(), err_text()[-600:])
check(f"... it takes the old one's sockets, {NS} per listener ({NS_WHY}), instead of opening its own",
      f"titer[info]: listen 10.1.0.1:9500: {NS} socket(s) from the previous titer\n" in err_text() and
      f"titer[info]: listen 10.1.0.1:9504: {NS} socket(s) from the previous titer\n" in err_text() and
      sockets(9500) == NS, err_text()[-600:])
# the old one's drain line follows its handover line, other lines of its handover between them in a build with more
# features or of the supervisor (the BSDs, where a line may also start with its time)
check("... the old one says it drains, and still runs while its connection lasts",
      wait_log(r"this one hands over and drains\n([^\n]*\n){0,12}?[^\n]*titer\[info\]: draining: no new connections")
      is not None and p.poll() is None,
      err_text()[-600:])
r = wait(load)
check("connections all the time (8 at once for 2.5 s) across the upgrade: none fails, all reach the server",
      r["errors"] == {} and list(r["answers"]) == [A] and r["answers"][A] > 100,
      (r, [l for l in open(ALOG) if " ok " not in l][:5]))
r = wait(long)
check("a connection open across the upgrade gets all its data from the old process", r.get("n") == 60, r)
check("... after it, the old process exits with status 0", p.wait(5) == 0, err_text()[-300:])
check("the pid file names the new process", open(PID).read() == f"{new}\n")
after = stats()
check("titerctl reaches the new process (another proxy_name, its own counters)",
      after.get("proxy_name") not in (None, before.get("proxy_name")) and
      0 < after["connections"]["accepted"] < before["connections"]["accepted"] + 30000, (before, after))
r = subprocess.run(["curl", "-s", "http://127.0.0.1:9510/stats"], capture_output=True, text=True, timeout=10)
check("... and the admin endpoint too", json.loads(r.stdout or "{}").get("proxy_name") == after.get("proxy_name"),
      r.stdout[:200])
def fresh_but_pipes(f):
    """f is fresh, but for the empty pipes its 2 workers keep for their next connections (2 * 32 * 2 at most):
    nothing handed over is a pipe; and for FreeBSD's channels to the sandbox helper, one for each thread from its
    first call (src/capsicum.c)"""
    lasting = lambda k: k not in ("pipe", "sandbox-helper")
    rest = {k: v for k, v in f.items() if lasting(k)}
    return rest == {k: v for k, v in fresh.items() if lasting(k)} and f.get("pipe", 0) <= fresh.get("pipe", 0) + 128


check("the new process has the descriptors of a fresh start, no more (nothing handed over is left open; pipes only "
      "as many as its workers keep)", wait_until(lambda: fresh_but_pipes(fds(new))), (fds(new), fresh) if netlab.LINUX
      else (fds(new), fresh, [l for l in netlab.sh("sockstat" if netlab.FREEBSD else "fstat", *(() if netlab.FREEBSD
                                                                                               else ("-p", str(new)))).stdout.splitlines() if f" {new} " in l]))
time.sleep(0.2)                                 # the lines of the connections before
n0 = len(open(ALOG).read().splitlines())
local_who(9500)
check("the new process writes a line for each connection to the same access log file",
      wait_until(lambda: len(open(ALOG).read().splitlines()) == n0 + 1) and os.stat(ALOG).st_ino == ino)

# ---- again: from the new process, with more and then fewer workers than sockets --------------------
for workers, want in ((3, "shared by 3 workers"), (1, "both for 1 worker"), (2, "one each again")):
    write_conf(f"pid_file {PID}\n", workers)
    load = bg(dict(op="load", addr="10.1.0.1", port=9500, threads=8, seconds=1.0))
    time.sleep(0.2)
    n = len(err_text())
    old, new = new, upgrade(n, lambda: os.kill(new, signal.SIGUSR2))
    r = wait(load)
    check(f"upgrade to workers {workers} ({NS} socket(s): {want if NS == 2 else 'shared by all'}) under load: none "
          f"fails, still {NS}",
          new is not None and r["errors"] == {} and list(r["answers"]) == [A] and sockets(9500) == NS and
          f"started {workers} worker(s)" in err_text()[n:], (r, err_text()[n:]))
    check(f"... the old process exits with status 0", gone(old) == 0)
    check(f"... connections are served by every worker of the new one", all(
        local_who(9500) == A for _ in range(20)) and netlab.thread_count(new) >= workers + 1)

# ---- twenty upgrades in a row under load: while a new process starts it has copies of every socket of
# the old one, so that a socket the old one closes stays in its epoll set unless taken out first. Before
# each upgrade 300 connections are opened and kept; they are closed one after another over 0.1 s from
# the signal on, so that the old process closes sockets while the new one starts (without
# EPOLL_CTL_DEL this check failed 4 of 4 runs, with the steady load alone 1 of 6)
HELD = 600
# the old process exits once its connections have ended: at most 0.04 s after the new one serves (the
# 20 ms poll step; measured with the ASan build and 8 busy CPUs); 1 s leaves room for the 12 suites of
# the stability runs at once and still names a stuck drain at once. On OpenBSD the ends of the 600
# connections take the clients, the test's server and the kernel longer under the load (0.53 s median,
# 1.27 s at most over 450 upgrades on a host of 4 CPUs, the same order without SO_SPLICE; titer's workers wait
# in kevent for most of it); 3 s there
DRAIN = 3.0 if netlab.OPENBSD else 1.0
load = bg(dict(op="load", addr="10.1.0.1", port=9500, threads=16, seconds=120.0, stop="twenty"))
time.sleep(0.2)
done, bad, drains = 0, None, []
for i in range(20):
    h = call(dict(op="hold_many", addr="10.1.0.1", port=9500, n=HELD, name="burst"))
    if h["errors"] or h["answers"] != {A: HELD}:
        bad = (f"upgrade {i + 1}: connections kept before it", h)
        break
    n = len(err_text())
    old, new = new, upgrade(n, lambda: (os.kill(new, signal.SIGUSR2),
                                        call(dict(op="close_many", name="burst", over=0.02))))
    t0 = time.monotonic()
    st = gone(old, DRAIN)
    drains.append(time.monotonic() - t0)
    if st != 0:
        held, t = fds(old), time.monotonic()        # what keeps it, and when it ends after all
        if netlab.OPENBSD:                          # its sockets, and the TCP states of the router's domain
            tcp = {}
            for l in netlab.sh("netstat", "-n", "-p", "tcp", "-T", str(netlab._BSD["router"])).stdout.splitlines():
                f = l.split()
                if len(f) == 6 and f[0].startswith("tcp") and (f[3].endswith(".9500") or f[4].endswith(".8006")):
                    k = ("client" if f[3].endswith(".9500") else "upstream", f[5])
                    tcp[k] = tcp.get(k, 0) + 1
            held = (held, tcp, [l for l in netlab.sh("fstat", "-p", str(old), check=False).stdout.splitlines() if "internet" in l])
        later = gone(old, 30)
        bad = (f"upgrade {i + 1}: the old process exit status {st} after {DRAIN} s; {later} "
               f"{time.monotonic() - t:.2f} s later", held, err_text()[n:][-600:])
        break
    done += 1
call(dict(op="stop", name="twenty"))
r = wait(load, 130)
check(f"twenty upgrades in a row while 16 clients connect all the time and {HELD} more close: none fails",
      done == 20 and r["stopped"] and r["errors"] == {} and list(r["answers"]) == [A],
      (done, bad, r, [l for l in open(ALOG) if " ok " not in l][:5], f"drains {max(drains):.2f} s at most"))

# ---- listeners added and removed by the new configuration --------------------------------------------
write_conf(f"pid_file {PID}\n", listen="listen 10.1.0.1:9500 reverse name=r\nlisten 10.1.0.1:9505 reverse name=n\n")
n = len(err_text())
old, new = new, upgrade(n, lambda: os.kill(new, signal.SIGUSR2))
check("a listener only the new configuration has is opened", new is not None and local_who(9505) == A,
      err_text()[n:])
check("... one it no longer has closes with the old process", gone(old) == 0 and sockets(9504) == 0 and
      local_who(9504).startswith("ConnectionRefusedError"), local_who(9504))
check("... the one both have goes on", local_who(9500) == A and sockets(9500) == NS)
write_conf(f"pid_file {PID}\n")

# ---- the admin socket and the access log at other paths --------------------------------------------------
CTX, ALOG2 = CTL.replace("ctl.sock", "ctx.sock"), ALOG + "2"      # the same length: a prefix match would take it
conf_ok = open(CONF).read()
open(CONF, "w").write(conf_ok.replace(CTL, CTX).replace(ALOG, ALOG2))
n = len(err_text())
old, new = new, upgrade(n, lambda: os.kill(new, signal.SIGUSR2))
gone(old)
n_log = len(open(ALOG).read().splitlines())
local_who(9500)
check("new paths for admin_socket and access_log: the new process opens them, the old ones are not taken",
      ctl("-s", CTX, "stats", "0")[0] == 0 and ctl("stats", "0")[0] != 0 and
      wait_until(lambda: os.path.exists(ALOG2) and len(open(ALOG2).read().splitlines()) == 1) and
      len(open(ALOG).read().splitlines()) == n_log, (err_text()[n:], ctl("-s", CTX, "stats", "0")))
open(CONF, "w").write(conf_ok)
old, new = new, upgrade(len(err_text()), lambda: os.kill(new, signal.SIGUSR2))
check("... and back", gone(old) == 0 and ctl("stats", "0")[0] == 0)

# ---- titerctl upgrade -------------------------------------------------------------------------------------
def held_id():
    """a connection held open without a byte (state hello): its id as titerctl conns names it, and the socket"""
    k = socket.create_connection(("10.1.0.1", 9500), timeout=5)
    port = k.getsockname()[1]
    got = []
    wait_until(lambda: got.extend(int(l.split()[0]) for l in ctl("conns")[1].splitlines()
                                  if re.match(r"\d+ r 10\.1\.0\.1:%d " % port, l)) or got, 3)
    return (got[0] if got else None), k


id0, k0 = held_id()
n = len(err_text())
rc, out = ctl("upgrade")
old, new = new, upgrade(n, lambda: None)
check("titerctl upgrade: answered at once, then the upgrade runs",
      rc == 0 and out == "upgrade started; the log has the outcome\n" and new is not None, (rc, out, err_text()[n:]))
id1, k1 = held_id()
check("connection ids go on across the upgrade: the new process's first one is above every id of the old one "
      "(by the reserved band of 2^24), they do not start at 1 again",
      id0 is not None and id1 is not None and id0 + (1 << 24) < id1 <= id0 + (1 << 24) + 50, (id0, id1))
k0.close()
k1.close()
check("... the old process exits with status 0", gone(old) == 0)


# ---- failures: the old process goes on ---------------------------------------------------------------------
def fails(name, prepare, want, restore, timeout=5.0, extra=None):
    n = len(err_text())
    prepare()
    t0 = time.monotonic()
    os.kill(new, signal.SIGUSR2)
    if extra:
        extra()
    m = wait_log(want, n, timeout)
    dt = time.monotonic() - t0
    restore()
    time.sleep(0.05)
    check(f"{name}: '{want}', and titer goes on", m is not None and local_who(9500) == A and
          open(PID).read() == f"{new}\n" and children(new) == [] and "serves" not in err_text()[n:] and
          "upgrade: pid_file" not in err_text()[n:],
          (err_text()[n:], children(new)))
    return dt, err_text()[n:]


BASH = shutil.which("bash") or "/bin/bash"     # a descriptor above 9 closed by number (sh and ksh: 0 to 9 only)


def put(text):
    os.unlink(BIN)
    open(BIN, "w").write(text)
    os.chmod(BIN, 0o755)


def back():
    os.unlink(BIN)
    shutil.copy(REAL, BIN)
    os.chmod(BIN, 0o755)


conf_ok = open(CONF).read()
_, log = fails("a new configuration with an error", lambda: open(CONF, "a").write("nonsense\n"),
               r"upgrade: the new titer exited with status 1 \(its messages are above\); this titer goes on",
               lambda: open(CONF, "w").write(conf_ok))
check("... the new process said why", f"titer: {CONF}:" in log, log)
bad = os.path.join(work, "not-a-socket")
open(bad, "w").close()
_, log = fails("a new process that wrote its pid file and then failed (an admin_socket that is a file)",
               lambda: open(CONF, "w").write(conf_ok.replace(f"admin_socket {CTL}", f"admin_socket {bad}")),
               r"exited with status 1", lambda: open(CONF, "w").write(conf_ok))
check("... it said why, and the pid file names this titer again",
      f"titer: admin_socket {bad}: exists and is not a socket\n" in log and open(PID).read() == f"{new}\n", log)
# a new process that took the admin socket over and failed after that (its threads cannot start:
# RLIMIT_NPROC below the tasks its user has already): the socket file stays the old process's
if netlab.LINUX:
    _, log = fails("a new process that failed after taking the admin socket over (no threads: ulimit -u 1)",
                   lambda: put(f'#!/bin/bash\nulimit -u 1\nexec {REAL} "$@"\n'), r"exited with status 1", back)
    check("... it said why, and titerctl still reaches the old process at its admin_socket",
          "titer: cannot start" in log and os.path.exists(CTL) and ctl("stats", "0")[0] == 0, (log, os.path.exists(CTL)))
else:
    skip("a new process that failed after taking the admin socket over (no threads: ulimit -u 1)",
         "RLIMIT_NPROC counts processes, not threads, on this system: titer's threads start")
if netlab.LINUX:
    _, log = fails("a listener that became tproxy", lambda: open(CONF, "w").write(
                   conf_ok.replace("listen 10.1.0.1:9504 reverse name=t", "listen 10.1.0.1:9504 tproxy name=t")),
                   r"exited with status 1", lambda: open(CONF, "w").write(conf_ok))
    check("... the new process said why", "titer: socket 10.1.0.1:9504 from the previous titer: the listener became "
          "tproxy or not, or IPv6-only or not; that needs a restart\n" in log, log)
else:
    # a tproxy listener is an ordinary socket here (pf divert-to sends it the connections): the new process takes it
    open(CONF, "w").write(conf_ok.replace("listen 10.1.0.1:9504 reverse name=t", "listen 10.1.0.1:9504 tproxy name=t"))
    n = len(err_text())
    old, new = new, upgrade(n, lambda: os.kill(new, signal.SIGUSR2))
    check("a listener that became tproxy: the same ordinary socket here (pf divert-to), taken over; titer serves",
          f"titer[info]: listen 10.1.0.1:9504: {NS} socket(s) from the previous titer\n" in err_text()[n:] and
          gone(old) == 0 and local_who(9500) == A, err_text()[n:][-500:])
    open(CONF, "w").write(conf_ok)
    n = len(err_text())
    old, new = new, upgrade(n, lambda: os.kill(new, signal.SIGUSR2))
    check("... and back to reverse the same way", gone(old) == 0 and local_who(9500) == A, err_text()[n:][-500:])
fails("the binary is gone", lambda: os.rename(BIN, BIN + ".away"),
      re.escape(f"upgrade: cannot start {BIN}: No such file or directory; this titer goes on"),
      lambda: os.rename(BIN + ".away", BIN))
dt, log = fails("a binary that never gets ready", lambda: put("#!/bin/sh\nexec sleep 30\n"),
                r"upgrade: the new titer was not ready within 2000 ms and was stopped; this titer goes on", back,
                extra=lambda: (time.sleep(0.2), os.kill(new, signal.SIGUSR2)))
check("... it is stopped at upgrade_timeout (2 s), not before or long after", 1.9 <= dt <= 3.5, dt)
check("... a second SIGUSR2 meanwhile is ignored",
      "titer[warn]: upgrade: a new titer is starting already; this one is ignored\n" in log, log)
dt, _ = fails("a binary that closes the pipe and runs on",
              lambda: put(f'#!{BASH}\neval "exec $TITER_READY>&-"\nexec sleep 30\n'),
              r"upgrade: the new titer closed its pipe without being ready and was stopped; this titer goes on", back)
check("... it is stopped within about a second", dt < 1.9, dt)
dt, _ = fails("a binary that is killed", lambda: put("#!/bin/sh\nkill -9 $$\n"),
              r"upgrade: the new titer was killed by signal 9; this titer goes on", back)

h = socket.create_connection(("10.1.0.1", 9500), timeout=5)
h.sendall(b"x")
h.makefile().readline()
n = len(err_text())
ctl("drain")
os.kill(new, signal.SIGUSR2)
check("SIGUSR2 while titer drains: 'upgrade: titer is draining; no upgrade', and nothing starts",
      wait_log(r"titer\[warn\]: upgrade: titer is draining; no upgrade\n", n) and children(new) == [] and
      "upgrade: starting" not in err_text()[n:], err_text()[n:])
h.close()
check("... the drain then ends as before", gone(new) == 0)
check("... and the admin_socket it took over from the titer before it is removed", not os.path.exists(CTL))

if netlab.LINUX:
    # ---- started through a link: the link's target at the time of the upgrade runs -----------------------
    link, v2 = os.path.join(work, "titer-link"), os.path.join(work, "titer.v2")
    shutil.copy(REAL, v2)
    os.symlink(BIN, link)
    write_conf()
    p = lab.start(None, link, "-c", CONF, stderr=open(ERR, "w"))
    check("titer started through a link", wait_log(r"started \d+ worker") is not None, err_text())
    os.unlink(link)
    os.symlink(v2, link)                            # a package points the link at another version
    new = upgrade(0, lambda: p.send_signal(signal.SIGUSR2))
    check("... a binary upgrade starts the file the link names now (the path titer was started by, not its file)",
          f"upgrade: starting {link} (pid {new})" in err_text() and os.readlink(f"/proc/{new}/exe") == v2 and
          p.wait(5) == 0, (err_text()[-300:], os.readlink(f"/proc/{new}/exe")))
    check("... and serves", local_who(9500) == A and stop_pid(new) == 0)

    # ---- the path titer was started by: relative, or found in PATH (then its file) ------------------------------
    write_conf()
    deep = work                                     # 4088 bytes: with "/./titer" one more than a path may have
    while len(deep) < 4088:
        deep = os.path.join(deep, "d" * min(200, 4088 - len(deep) - 1))
    os.makedirs(deep)
    os.symlink(BIN, os.path.join(deep, "titer"))
    for name, cmd, cwd, want in (("a relative path", ("./titer",), work, f"{work}/./titer"),
                                 ("a relative path that would be 4096 bytes long (its file then)", ("./titer",), deep, BIN),
                                 ("a name without a slash (its file then)", ("bash", "-c", 'exec -a titer "$0" "$@"', BIN),
                                  "/", BIN)):
        p = lab.start(None, *cmd, "-c", CONF, stderr=open(ERR, "w"), cwd=cwd)
        wait_log(r"started \d+ worker")
        new = upgrade(0, lambda: p.send_signal(signal.SIGUSR2))
        check(f"started by {name}: the upgrade starts {want}", f"upgrade: starting {want} (pid {new})" in err_text() and
              p.wait(5) == 0 and stop_pid(new) == 0, err_text()[-300:])
else:
    # ---- a new version at the path titer-supervise was built with: the file there at the time of the upgrade runs ---
    # (the new file is a script that leaves a mark and runs titer, since OpenBSD names no process's file). FreeBSD: the
    # path a link that a package points at another version. OpenBSD: unveil(2) resolves a link once, when titer-supervise
    # starts, so that a link pointed elsewhere later is not found; pkg_add(1) renames the new file over the path itself
    link, v2, mark = os.path.join(work, "titer-link"), os.path.join(work, "titer.v2"), os.path.join(work, "v2.ran")
    open(v2, "w").write(f'#!/bin/sh\necho v2 > {mark}\nexec {REAL} "$@"\n')
    os.chmod(v2, 0o755)
    if netlab.OPENBSD:
        shutil.copy2(BIN, link)
    else:
        os.symlink(BIN, link)
    write_conf()
    sdir = os.path.join(work, "sup-link")
    os.mkdir(sdir)
    p = Supervised(lab.start(None, *netlab.supervisor(link, sdir), "-c", CONF, stderr=open(ERR, "w")))
    how = "a file a package replaces" if netlab.OPENBSD else "a link"
    check(f"titer started through {how}", wait_log(r"started \d+ worker") is not None, err_text())
    if netlab.OPENBSD:
        os.rename(v2, link)                         # as pkg_add(1) installs a new version
    else:
        os.unlink(link)
        os.symlink(v2, link)                        # a package points the link at another version
    new = upgrade(0, lambda: p.send_signal(signal.SIGUSR2))
    check(f"... a binary upgrade starts the file at that path now (the path titer-supervise was built with)",
          re.search(r"titer-supervise: upgrade: titer \(pid %d\) starts %s \(pid %d\)" % (p.pid, re.escape(link), new),
                    err_text()) is not None and os.path.exists(mark) and p.wait(5) == 0, err_text()[-400:])
    check("... and serves", local_who(9500) == A and stop_pid(new) == 0)
    for name in ("a relative path", "a relative path that would be 4096 bytes long (its file then)",
                 "a name without a slash (its file then)"):
        skip(f"started by {name}: the upgrade starts that path",
             "titer-supervise starts the path it was built with, whatever path started titer")

# ---- titer stops while a new process starts --------------------------------------------------------------
p = start(f"pid_file {PID}\n")
put("#!/bin/sh\nexec sleep 30\n")
p.send_signal(signal.SIGUSR2)
m = wait_log(r"upgrade: starting \S+ \(pid (\d+)\)")
time.sleep(0.2)
p.send_signal(signal.SIGTERM)
check("SIGTERM while a new process starts: titer stops with status 0, and stops that one",
      p.wait(5) == 0 and m and f"upgrade: titer stops; the new titer (pid {m.group(1)}) was not ready yet and was "
      "stopped\n" in err_text() and not netlab.alive(int(m.group(1))), err_text()[-300:])
back()

def closed(k):
    try:
        return k.recv(10) == b""
    except ConnectionResetError:
        return True


# ---- drain_timeout ---------------------------------------------------------------------------------------
p = start(f"pid_file {PID}\ndrain_timeout 1s\n")
h = socket.create_connection(("10.1.0.1", 9500), timeout=5)
h.sendall(b"x")
h.makefile().readline()
new = upgrade(0, lambda: p.send_signal(signal.SIGUSR2))
t0 = time.monotonic()
rc = p.wait(5)
dt = time.monotonic() - t0
check("drain_timeout 1s: the old process closes a connection still open after 1 s and exits",
      new is not None and rc == 0 and 0.8 <= dt <= 2.5 and closed(h) and
      "draining: no new connections; titer exits when the open ones have ended or at the deadline\n" in err_text(),
      (dt, err_text()[-300:]))
h.close()
h = socket.create_connection(("10.1.0.1", 9500), timeout=5)
h.sendall(b"x")
h.makefile().readline()
t0 = time.monotonic()
ctl("drain")
check("... titerctl drain without a duration waits that long too", gone(new) == 0 and 0.8 <= time.monotonic() - t0 <= 2.5,
      time.monotonic() - t0)
h.close()
# without drain_timeout in titer.conf the default (30 s) bounds the old process: until revision 49 the default 0 let it
# drain as long as a connection lasted (for hours, every timer and thread of it still running)
p = start(f"pid_file {PID}\n")
n = 0                                           # start() empties the log
h = socket.create_connection(("10.1.0.1", 9500), timeout=5)
h.sendall(b"x")
h.makefile().readline()
new = upgrade(n, lambda: p.send_signal(signal.SIGUSR2))
t0 = time.monotonic()
deadline = wait_log(r"draining: no new connections; titer exits when the open ones have ended or at the deadline\n", n)
try:
    rc = p.wait(30 + 3)
except subprocess.TimeoutExpired:
    rc = None
dt = time.monotonic() - t0
check("no drain_timeout (default 30 s): the old process with a connection still open drains to the deadline, "
      "closes it and exits", new is not None and deadline is not None and rc == 0 and 28 <= dt <= 33 and closed(h) and
      re.search(r"drain: the deadline has passed; 1 connection\(s\) still open closed", err_text()[n:]) is not None,
      (dt, rc, err_text()[n:][-400:]))
h.close()
if rc is None:
    stop_pid(p.pid)
stop_pid(new)

# ---- SIGTERM during a drain (a preStop command 'titerctl drain 25s', then the kubelet's SIGTERM): the
# drain goes on to its end, the download under way is whole; a second SIGTERM stops at once ------------------
p = start()
long = bg(dict(op="slurp", addr="10.1.0.1", port=9504))         # 60 bytes in 3 s
wait_until(lambda: ctl("conns")[1].count(" t ") > 0, 3)
n = len(err_text())
rc, out = ctl("drain", "25s")
p.send_signal(signal.SIGTERM)
got = wait(long, 10)
rc2 = p.wait(10)
check("SIGTERM right after 'titerctl drain 25s': the download under way ends whole, then titer exits (status 0)",
      rc == 0 and got.get("n") == 60 and rc2 == 0 and
      wait_log(r"SIGTERM during the drain: titer exits when the open connections have ended, at the latest in "
               r"2[45]\.\d{3} s", n, 0), (out, got, rc2, err_text()[n:][-400:]))
# OpenBSD fills no sender into the siginfo of kill(2): titer says so
SENDER = r"from a process \(the system does not name it\)" if netlab.OPENBSD else \
    rf"from pid {os.getpid()} \(uid {os.getuid()}\)"
check("... the log names the SIGTERM's sender (pid, uid) once, before that line, without 'stopping'",
      re.search(rf"\]: SIGTERM {SENDER}\n(?:.*\n)*?.*\]: SIGTERM during the drain", err_text()[n:]) is not None and
      err_text()[n:].count("]: SIGTERM from ") == 1, err_text()[n:][-400:])
p = start("drain_timeout 1s\n")
long = bg(dict(op="slurp", addr="10.1.0.1", port=9504))
wait_until(lambda: ctl("conns")[1].count(" t ") > 0, 3)
ctl("drain")
t0 = time.monotonic()
p.send_signal(signal.SIGTERM)
got = wait(long, 10)
rc2 = p.wait(10)
check("... with drain_timeout 1s the drain (and the SIGTERM) ends after 1 s: the download is cut then",
      got.get("n", 0) < 60 and rc2 == 0 and 0.8 <= time.monotonic() - t0 <= 2.5, (got, time.monotonic() - t0))
p = start()
long = bg(dict(op="slurp", addr="10.1.0.1", port=9504))
wait_until(lambda: ctl("conns")[1].count(" t ") > 0, 3)
ctl("drain", "25s")
p.send_signal(signal.SIGTERM)
wait_log(r"SIGTERM during the drain", 0, 3)
t0 = time.monotonic()
p.send_signal(signal.SIGTERM)
got = wait(long, 10)
check("... a second SIGTERM stops at once", p.wait(5) == 0 and got.get("n", 0) < 60 and time.monotonic() - t0 < 1.5,
      (got, time.monotonic() - t0))
check("... its sender logged with 'stopping'", re.search(rf"\]: SIGTERM {SENDER}: stopping\n", err_text()) is not None,
      err_text()[-400:])
p = start()
long = bg(dict(op="slurp", addr="10.1.0.1", port=9504))
wait_until(lambda: ctl("conns")[1].count(" t ") > 0, 3)
p.send_signal(signal.SIGTERM)
got = wait(long, 10)
check("... SIGTERM without a drain stops at once, as before", p.wait(5) == 0 and got.get("n", 0) < 60, got)
check("... the log names its sender: 'SIGTERM from pid P (uid U): stopping', once",
      len(re.findall(rf"\]: SIGTERM {SENDER}: stopping\n", err_text())) == 1, err_text()[-300:])
p = start()
p.send_signal(signal.SIGINT)
check("... SIGINT the same: 'SIGINT from pid P (uid U): stopping', exit status 0",
      p.wait(5) == 0 and re.search(rf"\]: SIGINT {SENDER}: stopping\n", err_text()) is not None,
      err_text()[-300:])

if netlab.LINUX:
    # ---- systemd: the old process names the new one, which is its own watchdog's process ---------------------
    p = start("", ("sh", "-c", 'export WATCHDOG_PID=$$; exec "$@"', "sh"), dict(NOTIFY_SOCKET=NOTIFY, WATCHDOG_USEC="400000"))
    got = note("READY=1")
    check("systemd: READY=1 from titer", got is not None and got[0] == p.pid, got)
    new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
    got = notes(1.0)
    first = [(pid, m) for pid, m in got if m != "WATCHDOG=1"]
    check("... after SIGUSR2 the old one sends MAINPID=<new pid>, which starts the watchdog's time anew, and nothing "
          "else; the new one sends no READY=1", first == [(p.pid, f"MAINPID={new}\nWATCHDOG=1")], got)
    check("... the new one sends WATCHDOG=1 (WATCHDOG_PID is not passed on)",
          sum(1 for pid, m in got if (pid, m) == (new, "WATCHDOG=1")) >= 2, got)
    check("... the old one no more", not any(pid == p.pid and m == "WATCHDOG=1" for pid, m in got[got.index(first[0]):]),
          got)
    check("... and drains without STOPPING=1, exit status 0", p.wait(5) == 0 and notes(0.1) in ([], [(new, "WATCHDOG=1")]))
    os.kill(new, signal.SIGTERM)
    got = note("STOPPING=1")
    check("... SIGTERM to the new one: it sends STOPPING=1", got is not None and got[0] == new and gone(new) == 0, got)

    p = start("", (), dict(NOTIFY_SOCKET=NOTIFY, WATCHDOG_USEC="20000000"))
    note("READY=1")
    new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
    got = notes(2.5)
    check("WatchdogSec=20s: the new one sends its first WATCHDOG=1 within 2.5 s, not after 10 s",
          (new, "WATCHDOG=1") in got and p.wait(5) == 0 and stop_pid(new) == 0, got)

    p = start("", (), dict(NOTIFY_SOCKET=NOTIFY))
    note("READY=1")
    new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
    got = notes(0.5)
    check("systemd without a watchdog: after SIGUSR2 only MAINPID=<new pid>, from the old process",
          got == [(p.pid, f"MAINPID={new}")] and p.wait(5) == 0 and stop_pid(new) == 0, got)
else:
    skip("systemd: READY=1, MAINPID, WATCHDOG=1 and STOPPING=1 across an upgrade", "systemd's notification protocol: Linux")

# ---- a titer that switched its user -------------------------------------------------------------------------
if MORE:
    p = start(f"user {UNAME}\nlisten 10.1.0.1:443 reverse name=n\n", (),
              dict(NOTIFY_SOCKET=NOTIFY) if netlab.LINUX else None)
    if netlab.LINUX:
        note("READY=1")
    os.chmod(ALOG, 0o600)                            # root's: only the descriptor gives the user access
    new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
    if netlab.LINUX:
        st = {k: v.split() for k, _, v in (l.partition(":") for l in open(f"/proc/{new}/status")) if k in ("Uid", "CapEff")}
        check("user titer: the new process runs as the user (uid 1000), with no capabilities",
              new is not None and st["Uid"] == ["1000"] * 4 and int(st["CapEff"][0], 16) == 0, (st, err_text()[-400:]))
    else:
        st = netlab.sh("ps", "-o", "ruid=", "-o", "uid=", "-o", "svuid=", "-p", str(new), check=False).stdout.split()
        check(f"user {UNAME}: the new process runs as the user (uid {UID}: real, effective and saved)",
              new is not None and st == [str(UID)] * 3, (st, err_text()[-400:]))
    check("... it serves the port below 1024 it could not open itself", local_who(443) == A)
    local_who(9500)
    lines = lambda: sum(1 for l in open(ALOG) if " r " in l)
    check("... and writes to the access log only root may open", wait_until(lambda: lines() == 1),
          (open(ALOG).read()[-300:], err_text()[-300:]))
    o = os.stat(CTL)
    check("... titerctl works through the same admin socket (still the user's)",
          ctl("stats", "0")[0] == 0 and (o.st_uid, o.st_mode & 0o777) == (UID, 0o600), o)
    p.wait(5)
    os.kill(new, signal.SIGTERM)
    if netlab.LINUX:
        got = note("STOPPING=1")
        check("... it reaches root's notify socket through the connection handed over",
              got is not None and got[0] == new and gone(new) == 0, (got, err_text()[-300:]))
    else:
        check("... and stops with status 0", gone(new) == 0)

    # the pid file titer makes as root is its user's: the new process of an upgrade writes it again
    p = start(f"user {UNAME}\npid_file {PID}\n")
    o = os.stat(PID)
    check(f"user {UNAME}: the pid file made as root belongs to the user", (o.st_uid, o.st_gid) == (UID, 0), o)
    new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
    check("... the new process of an upgrade writes its pid there", open(PID).read() == f"{new}\n" and
          local_who(9500) == A, (open(PID).read(), err_text()[-400:]))
    p.wait(5)
    check("... and stops with status 0", stop_pid(new) == 0)
    # one root made or took (an older titer, an administrator): the new process cannot write it and stops
    p = start(f"user {UNAME}\npid_file {PID}\n")
    os.chown(PID, 0, 0)
    os.chmod(PID, 0o644)
    n = len(err_text())
    if netlab.LINUX:
        p.send_signal(signal.SIGUSR2)
        m = wait_log(r"upgrade: the new titer exited with status 1", n)
        check(f"user {UNAME}, a pid file of root's: the new process cannot write it and stops, naming the file's mode "
              "as the reason; titer goes on", m and f"titer: pid_file {PID}: no access for uid {UID} by the mode of "
              f"{PID} (owner uid 0, mode 0644)\n" in err_text() and open(PID).read() == f"{p.pid}\n" and
              local_who(9500) == A, [l for l in err_text()[n:].splitlines() if "pid_file" in l or "upgrade" in l])
        p.terminate()
        p.wait(5)
    else:
        # titer-supervise as root (rc.d's titer_user=root) starts the new titer as root, which switches as at a start
        new = upgrade(n, lambda: p.send_signal(signal.SIGUSR2))
        check(f"user {UNAME}, a pid file of root's: the new titer starts as root under titer-supervise (root's), writes "
              "it and switches; it serves", open(PID).read() == f"{new}\n" and p.wait(5) == 0 and
              local_who(9500) == A, [l for l in err_text()[n:].splitlines() if "pid_file" in l or "upgrade" in l])
        stop_pid(new)
    if netlab.LINUX:
        p = start(f"user titer\nlisten 0.0.0.0:9443 tproxy keep_client_ip\n")
        new = upgrade(len(err_text()), lambda: p.send_signal(signal.SIGUSR2))
        cap = lambda pid: {k: int(v, 16) for k, _, v in (l.partition(":") for l in open(f"/proc/{pid}/status"))
                           if k in ("CapEff", "CapAmb")}
        check("user titer with a tproxy keep_client_ip listener: the new process keeps CAP_NET_ADMIN (ambient)",
              new is not None and cap(new) == {"CapEff": 1 << 12, "CapAmb": 1 << 12}, err_text()[-400:])
        p.wait(5)
        check("... and stops with status 0", stop_pid(new) == 0)
    else:
        skip("user titer with a tproxy keep_client_ip listener: CAP_NET_ADMIN kept (ambient)", "Linux capabilities")
else:
    skip("upgrades of a titer that switched its user", "no newuidmap or /etc/subuid range for a second user"
         if netlab.LINUX else f"not run as root, or no user {UNAME} (the package makes it)")

# ---- a titer built without the upgrade feature (FEATURES=minimal) ----------------------------------
if NOUP:
    p = start(f"pid_file {PID}\n")
    n = len(err_text())
    os.unlink(BIN)
    shutil.copy(NOUP, BIN)
    os.chmod(BIN, 0o755)
    p.send_signal(signal.SIGUSR2)
    m = wait_log(r"upgrade: the new titer exited with status 1 \(its messages are above\); this titer goes on", n)
    check("an upgrade to a binary built without upgrade: it does not take over, stops, and titer goes on",
          m and "titer: a running titer asks this one to take over (binary upgrade), but this titer was built "
          "without upgrade (make FEATURES=...)\n" in err_text()[n:] and local_who(9500) == A and
          open(PID).read() == f"{p.pid}\n" and children(p.pid) == [], err_text()[n:][-500:])
    p.terminate()
    check("... and stops with status 0", p.wait(5) == 0)
    back()
    MINCONF = os.path.join(work, "min.conf")
    open(MINCONF, "w").write(f"{LISTEN}rules {RULES}\npid_file {PID}\nworkers 2\n")
    open(ERR, "w").close()
    q = lab.start(None, NOUP, "-c", MINCONF, stderr=open(ERR, "a"))
    netlab.wait_port(None, "10.1.0.1", 9500)
    q.send_signal(signal.SIGUSR2)
    m = wait_log(r"titer\[error\]: upgrade: this titer was built without upgrade \(make FEATURES=\.\.\.\); this titer "
                 r"goes on\n")
    check("SIGUSR2 to a titer built without upgrade: refused with the reason, nothing starts, it serves on",
          m and children(q.pid) == [] and local_who(9500) == A and open(PID).read() == f"{q.pid}\n",
          err_text()[-400:])
    open(MINCONF, "a").write("upgrade_timeout 5s\n")
    r = subprocess.run([NOUP, "-t", "-c", MINCONF], capture_output=True, text=True, timeout=10)
    check("... upgrade_timeout is refused by name", r.returncode == 1 and
          "'upgrade_timeout': this titer was built without upgrade (make FEATURES=...)" in r.stderr, r.stderr)
    q.terminate()
    check("... SIGTERM: exit 0, the pid file removed", q.wait(5) == 0 and not os.path.exists(PID))
else:
    skip("a titer built without the upgrade feature", "no --without-upgrade PATH given")

lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
