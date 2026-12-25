#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Resources a worker reuses between connections, end to end in an unprivileged network namespace.

Pipes: a worker keeps the empty pipes of closed connections for its next ones (on FreeBSD and OpenBSD, which relay
through buffers, its empty buffers). A connection that ends while
its pipe still holds the server's bytes (the client stopped reading, then reset) must not hand that pipe on:
every later connection on the same worker gets exactly its own server's answer, and nothing else.

Local ports: each worker connects upstream from its own share of ip_local_port_range. With one worker's share
taken entirely (sockets of the test bound to every port of it, connected to the upstream), that worker falls back
to the whole range: every connection through titer still reaches the upstream, and every upstream connection
comes from the configured range. Linux only: the share is set with IP_LOCAL_PORT_RANGE, which the BSDs do not have
(the part is skipped there, saying so).

Descriptors that run out: with titer's open-file limit lowered to one descriptor more than it holds, every
connection is accepted and then fails at socket(2) (two more: at pipe2(2)). A client may open such connections at
any rate (pipe2 on Linux only: the BSDs relay without pipes), so each failure is written once a second at most per worker, the next line counting the ones in between:
the lines written plus the counts equal the connections that failed. A count is not held until the next failure:
when the failures stop, the worker writes it within two seconds.

usage: tests/integ/test_resources.py [path/to/titer]     (exit 77 = skipped)
proves: F-RELAY-RESOURCES
"""
import atexit, os, re, resource, shutil, socket, struct, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = skipped = 0
netlab.lo_up()
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name} {detail}")


def skip(name, why):
    global skipped
    skipped += 1
    print(f"skip {name}: {why}", flush=True)


def hello(sni):
    """A minimal TLS 1.3 ClientHello naming sni."""
    s = sni.encode()
    ext = struct.pack("!HHHBH", 0, len(s) + 5, len(s) + 3, 0, len(s)) + s + bytes([0, 43, 0, 3, 2, 3, 4])
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def read_record(c):
    head = b""
    while len(head) < 5:
        d = c.recv(5 - len(head))
        if not d:
            return None
        head += d
    need, got = struct.unpack("!H", head[3:5])[0], b""
    while len(got) < need:
        d = c.recv(need - len(got))
        if not d:
            return None
        got += d
    return head + got


ports_seen = []


def serve(ls):
    """The upstream: after the hello, 'dirty' gets 20 MB it will never read, any other name its own name, then EOF."""
    def one(c, peer):
        ports_seen.append(peer[1])
        try:
            rec = read_record(c)
            if rec is None:
                return
            if b"dirty" in rec:
                c.sendall(b"D" * (20 << 20))
            else:
                c.sendall(b"ANSWER:" + rec[rec.index(b"conn"):rec.index(b".example") + 8])
        except OSError:
            pass
        finally:
            c.close()
    while True:
        try:
            c, peer = ls.accept()
        except OSError:
            return
        threading.Thread(target=one, args=(c, peer), daemon=True).start()


LPORT = [8443]


def start_titer(conf, workers, nofile=None, unpriv=False):
    d = tempfile.mkdtemp(dir=work)
    who = []
    if unpriv and os.geteuid() == 0:
        # titer as root raises its hard limit at the start: the limit binds titer started as the build's owner
        uid, gid = os.stat(TITER).st_uid, os.stat(TITER).st_gid
        for x in (work, d):
            os.chown(x, uid, gid)
        who = netlab.as_user(uid, gid)
        # another port: the BSDs keep a user from binding a port with connections of another user's in TIME_WAIT
        # (those of the titers as root before)
        LPORT[0] = 8444
    open(os.path.join(d, "rules.conf"), "w").write("* -> upstream 127.0.0.1:9000\n")
    open(os.path.join(d, "titer.conf"), "w").write(
        f"listen 127.0.0.1:{LPORT[0]} reverse\nrules rules.conf\nworkers {workers}\naccess_log access.log\n{conf}")
    # killed by the kernel when this test ends, however it ends (SIGKILL, a timeout): atexit alone left a titer
    # running after an interrupted run
    # (on the BSDs the lab's end kills what runs in its router.) nofile: the open-file limit titer starts with, soft
    # and hard (titer raises its soft limit to the hard one)
    lim = (lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))) if nofile else None
    p = subprocess.Popen((["setpriv", "--pdeathsig", "KILL"] if netlab.LINUX else []) + who + [TITER, "-c", "titer.conf"],
                         cwd=d, stderr=open(os.path.join(d, "err"), "w"), preexec_fn=lim)
    atexit.register(lambda: p.poll() is None and p.kill())       # also when the test itself fails
    for _ in range(500):                         # ready: no probe connection (it would take an upstream port)
        if "started" in open(os.path.join(d, "err")).read():
            break
        time.sleep(0.02)
    return p, d


def fetch(name, timeout=2):
    """the answer to a hello naming name, or what went wrong"""
    got = b""
    try:
        with socket.create_connection(("127.0.0.1", LPORT[0]), timeout) as c:
            c.sendall(hello(name))
            while True:
                d = c.recv(65536)
                if not d:
                    break
                got += d
    except OSError as e:
        return got + f" [{e}]".encode()
    return got


ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", 9000))
ls.listen(4096)
threading.Thread(target=serve, args=(ls,), daemon=True).start()

# ---- pipes: one worker, a connection cut with server bytes in its pipe, then clean ones ----------------
t, d = start_titer("", 1)
c = socket.create_connection(("127.0.0.1", 8443))
c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
c.sendall(hello("dirty.example"))
time.sleep(0.5)                                  # the server's bytes fill the client's socket, then titer's pipe
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()                                        # reset, with the pipe towards the client still full
time.sleep(0.3)
answers = [fetch(f"conn{i}.example") for i in range(20)]
bad = [(i, a[:40]) for i, a in enumerate(answers) if a != f"ANSWER:conn{i}.example".encode()]
check("a connection reset with server bytes in its pipe: the 20 next connections of that worker get exactly "
      "their own answer (the pipe was not reused)", not bad, bad[:3])
t.terminate()
t.wait(10)
acc = open(os.path.join(d, "access.log")).read()
dirty = [l for l in acc.splitlines() if "dirty.example" in l]
check("the cut connection is logged as reset by the client, with bytes left undelivered; the others as ok",
      len(dirty) == 1 and " client-reset " in dirty[0] and
      len([l for l in acc.splitlines() if ".example tls rule=1 ok " in l]) == 20, dirty)

# ---- local ports: two workers, a range of 2048 ports; then worker 0's share taken ---------------------------
held = []
if netlab.LINUX:
    open("/proc/sys/net/ipv4/ip_local_port_range", "w").write("20000 22047")
    t, d = start_titer("", 2)
    del ports_seen[:]
    for i in range(40):
        fetch(f"conn{i}.example")
    check("upstream connections come from the configured range, from both workers' shares",
          len(ports_seen) == 40 and all(20000 <= p <= 22047 for p in ports_seen) and
          any(p < 21024 for p in ports_seen) and any(p >= 21024 for p in ports_seen), sorted(ports_seen))
    t.terminate()
    t.wait(10)
    # a fresh range, so that nothing of the connections above holds a port of it
    open("/proc/sys/net/ipv4/ip_local_port_range", "w").write("30000 32047")
    t, d = start_titer("", 2)
    held = []
    for port in range(30000, 31024):                 # every port of worker 0's share, connected to the upstream
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.connect(("127.0.0.1", 9000))
        held.append(s)
    # the upstream accepts the held connections in its own thread: until it has seen all 1024, its late accepts
    # would be counted as titer's connections (ports of worker 0's share) and titer's own would queue behind them
    # (a fetch timed out on a loaded host). Bounded wait, then the count starts empty.
    share = set(range(30000, 31024))
    for _ in range(1500):
        if share <= set(ports_seen):
            break
        time.sleep(0.02)
    check("the upstream accepted every held connection of worker 0's share before titer's are counted",
          share <= set(ports_seen), len(share - set(ports_seen)))
    del ports_seen[:]
    answers = [fetch(f"conn{i}.example") for i in range(40)]
    bad = [(i, a[:40]) for i, a in enumerate(answers) if a != f"ANSWER:conn{i}.example".encode()]
    check("with worker 0's share taken, all 40 connections through titer still reach the upstream (that worker uses "
          "the whole range)", not bad and len(ports_seen) == 40 and all(31024 <= p <= 32047 for p in ports_seen),
          (bad[:3], sorted(ports_seen)[:5]))
    t.terminate()
    t.wait(10)
    for s in held:
        s.close()
    held = []
else:
    skip("per-worker shares of the local port range", "Linux only (IP_LOCAL_PORT_RANGE); the BSDs have no per-socket "
         "range")

# ---- descriptors run out: socket(2), then pipe2(2) fail for every connection; one line a second --------------
if netlab.LINUX:
    open("/proc/sys/net/ipv4/ip_local_port_range", "w").write("32768 60999")
else:
    skip("descriptors run out at pipe2(2)", "Linux only: the BSDs relay through buffers, no pipes")
t, d = start_titer("", 1)
for call, spare in (("socket", 1), ("pipe2", 3)) if netlab.LINUX else (("socket", 1),):
    n = netlab.open_fds(t.pid)
    if not netlab.set_nofile(t.pid, n + spare, hard):
        # OpenBSD: no way to change another process's limit: titer started again with n + spare as its limit,
        # holding the same descriptors as one started so without a limit (the same configuration, nothing connected);
        # as the build's owner: titer as root raises its hard limit at the start
        t.terminate()
        t.wait(10)
        if os.stat(TITER).st_uid == 0:          # (a build relinked by root, as make integ run as root relinks titer)
            check("the build's owner is not root: titer as root raises the limit the check sets", False,
                  f"{TITER} is owned by root")
            break
        t, d = start_titer("", 1, unpriv=True)
        if t.poll() is not None:
            check("titer started as the build's owner", False, open(os.path.join(d, "err")).read()[-600:])
            break
        n = netlab.open_fds(t.pid)
        t.terminate()
        t.wait(10)
        t, d = start_titer("", 1, n + spare, unpriv=True)
        check("titer started with its open-file limit at the descriptors it holds after its start, plus one",
              netlab.open_fds(t.pid) == n, (netlab.open_fds(t.pid), n))
    t0 = time.monotonic()
    for i in range(100):                        # a line, then only counts until a second has passed
        fetch(f"{call}{i}.example")

    def counted():
        """the lines about call's failures (both kinds), and the failures they account for"""
        err = open(os.path.join(d, "err")).read()
        first = re.findall(rf"]: {call}: Too many open files \(at most one such line a second(?:; (\d+) more since "
                           r"the last one)?\)", err)
        later = re.findall(rf"]: {call} failed (\d+) more times since the last line \(Too many open files\)", err)
        return len(first) + len(later), len(first) + sum(int(m or 0) for m in first) + sum(map(int, later))

    def settle(n):                              # the worker writes a held count within 2 s, no failure needed
        end = time.monotonic() + 3.0
        while counted()[1] < n and time.monotonic() < end:
            time.sleep(0.05)
        return counted()
    lines, total = settle(100)
    check(f"100 connections that fail at {call}(2), then none: the count held back is written by the worker "
          "within 3 s (the lines account for all 100)", total == 100,
          (lines, total, n, netlab.open_fds(t.pid), open(os.path.join(d, "err")).read()[-600:]))
    fetch(f"{call}100.example")                 # one more, after the failures had stopped
    lines, total = settle(101)
    secs = time.monotonic() - t0
    netlab.set_nofile(t.pid, hard, hard)
    nfail = len([l for l in open(os.path.join(d, "access.log")).read().splitlines()
                 if f" {call}" in l and ".example " in l and " error " in l])
    check(f"101 connections that fail at {call}(2) in {secs:.1f} s: one line a second at most, and the lines written "
          "account for every failed connection", 2 <= lines <= int(secs) + 2 and nfail == 101 and total == nfail,
          (lines, total, nfail))
t.terminate()
t.wait(10)
for s in held:
    s.close()
ls.close()
print(f"{sys.argv[0]}: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
