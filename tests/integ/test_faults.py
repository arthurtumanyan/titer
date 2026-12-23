#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Timer insertions that fail (the timer heap cannot grow: out of memory), end to end in unprivileged
network namespaces, with build/test/titer-faults (titer linked with tests/unit/faults.c). For each
kind of connection, titer is started once per call N of theap_set, with the N-th call failing,
until a connection's whole life makes fewer calls than N. Each failure must close the connection
at once (logged as `error` with a reset, or as `denied` with a close when the answer a refused client
gets was sent), the reason must be logged, titer must go on serving,
and a drain must end within its deadline (a connection left outside the timer heap would keep it
from ending). The kinds: an explicit proxy's CONNECT to a name (accept, hello, lookup, connect,
relay, idle timer re-armed after activity), the same through `bind classifier`, a rate-limited
relay, `via` a SOCKS5 proxy, a denied request (the answer and its linger) and a SOCKS5 UDP
association.

epoll_ctl calls that fail (out of memory, max_user_watches) in the dns and quic threads, the same way:
titer is started once per call N of EPOLL_CTL_ADD or EPOLL_CTL_MOD on that thread's epoll instance,
with the N-th failing. At the start the failure stops titer with the reason; later, a forwarded query
gets SERVFAIL at once and a TCP client is closed at once (not after the 2 s of a try), a quic flow is
refused with the reason; the next query or flow is served and a drain ends in time.

usage: tests/integ/test_faults.py [path/to/titer-faults]     (exit 77 = skipped)
proves: F-TIMER-FAULTS
"""
import atexit, json, os, re, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()
# the call titer names when its event queue refuses a change: epoll_ctl on Linux, kevent on FreeBSD and OpenBSD
EVQ_CALL = "epoll_ctl" if netlab.LINUX else "kevent"

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "build", "test", "titer-faults"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
_t_last = [time.monotonic()]
VAR = "TITER_TEST_FAIL_THEAP_SET"
r = subprocess.run([TITER, "-V"], capture_output=True, text=True, env=dict(os.environ, **{VAR: "1"}))
FEATURES = r.stdout.split("features:", 1)[-1].split()
EVAR = "TITER_TEST_FAIL_EPOLL_CTL"
if "faults: theap_set call 1 will fail" not in r.stderr or \
        "faults: epoll_ctl call 1 of epoll instance 2 will fail" not in \
        subprocess.run([TITER, "-V"], capture_output=True, text=True, env=dict(os.environ, **{EVAR: "2:1"})).stderr:
    print(f"FAIL {TITER} is not a fault-injection build (make build/test/titer-faults)")
    sys.exit(1)
if "httpproxy" not in FEATURES:
    print("SKIP: titer was built without httpproxy")
    sys.exit(77)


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


hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 who.test cls.test rl.test\n")
netlab.etc_file(hosts, "/etc/hosts")
nss = os.path.join(work, "nsswitch.conf")
open(nss, "w").write("hosts: files\n")
netlab.etc_file(nss, "/etc/nsswitch.conf")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
# TPROXY for UDP to port 8443 (a quic listener's flows), with the rules and routing of handbook chapter 7
_admin = open(os.path.join(ROOT, "docs", "handbook", "07-tproxy-quic.md")).read()
blocks = dict(re.findall(r"```\w+ (titer-integ-quic\S*)\n(.*?)```", _admin, re.S))
# the documented listener port (tcp/udp 299) is the test's own here: its titers listen on unprivileged ports
blocks = {k: v.replace(" to :299 ", " to :4433 ") for k, v in blocks.items()}
lab = netlab.Lab(blocks["titer-integ-quic"] + """
table inet titer_faults {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta nfproto ipv4 udp dport 8443 tproxy ip to :4433 meta mark set 1 accept
  }
}
""" if netlab.LINUX else "")
if netlab.LINUX:
    for line in blocks["titer-integ-quic-routing"].splitlines():
        if line.strip():
            netlab.sh(*line.split())
else:   # FreeBSD: pf rdr of the UDP to the quic listener, as titer system apply loads it; OpenBSD: divert-to
    netlab.redirect("c0", None, 8443, "10.1.0.1" if netlab.OPENBSD else "127.0.0.1", 4433, proto="udp")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key,
                os.path.join(work, "server.log"), stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
netlab.wait_port(lab.server, "10.2.0.2", 8006)
if "via" in FEATURES:
    lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "proxies.py"), os.path.join(work, "proxies.log"),
              stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "proxies.err"), "w"))  # peers closed early
    netlab.wait_port(lab.server, "10.2.0.2", 1080)
CSOCK = os.path.join(work, "classifier.sock")
if "classifier" in FEATURES:                     # answers every question at once: the default route
    p = lab.start(None, sys.executable, "-I", "-c", r"""
import socket, sys, threading
def h(c):
    req = b""
    while b"\r\n\r\n" not in req:
        d = c.recv(4096)
        if not d:
            return
        req += d
    try:
        c.sendall(b"none\t0.0.0.0\n")
    except OSError:                              # titer gave up on the question (a failure injected)
        pass
    c.close()
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen(16)
print("ready", flush=True)
while True:
    threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
""", CSOCK, stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"

# The client, in the client namespace: one connection of the given kind, then it waits for titer
# to close it (at most WAIT s) and prints {"got", "eof"}; it holds the connection until its stdin
# closes, so that a connection titer lost track of is still open during the drain.
CLIENT = r"""
import json, socket, struct, sys, time
kind, host = sys.argv[1], sys.argv[2]
WAIT = 3.0
got = b""
def recv_until(s, end, bound):
    global got
    t = time.monotonic() + bound
    while end not in got and time.monotonic() < t:
        s.settimeout(max(0.01, t - time.monotonic()))
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        except ConnectionResetError:
            global rst
            rst = True
            return True
        except OSError:
            return True
        if not d:
            return True
        got += d
    return False
eof, rst = None, False
t0 = time.monotonic()
try:
    if kind == "udp":
        s = socket.create_connection(("10.1.0.1", 1080), timeout=3)
        s.sendall(b"\x05\x01\x00")
        closed = recv_until(s, b"\x05\x00", 3)
        if not closed:
            got = b""
            s.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))
            closed = recv_until(s, b"\xff", 0.3)      # the 10-byte reply; then nothing until the end
    else:
        s = socket.create_connection(("10.1.0.1", 3910), timeout=3)
        if kind == "deny":
            s.sendall(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            closed = False
        else:
            s.sendall(f"CONNECT {host}:8006 HTTP/1.1\r\nHost: {host}:8006\r\n\r\n".encode())
            closed = recv_until(s, b"\r\n\r\n", 3)
            if not closed:
                s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                closed = recv_until(s, b":8006\n", 3)
            if not closed and kind == "control":
                closed = True
            elif not closed:
                time.sleep(0.3)                     # activity: the idle timer is re-armed when it fires
                s.sendall(b"x")
    if not closed:
        closed = recv_until(s, b"\x00never", WAIT)
    if closed:
        eof = round(time.monotonic() - t0, 2)
except OSError as e:
    eof = round(time.monotonic() - t0, 2)
    # a write after the peer's reset: ECONNRESET on Linux, EPIPE on FreeBSD and OpenBSD (an orderly close leaves the
    # writing side open)
    rst = rst or isinstance(e, ConnectionResetError) or (isinstance(e, BrokenPipeError) and not sys.platform.startswith("linux"))
    got += repr(e).encode()
print(json.dumps({"got": got.decode("latin-1"), "eof": eof, "rst": rst}), flush=True)
sys.stdin.read()
"""

ACCESS, ERR, CTL = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "ctl.sock")
RULES, CONF = os.path.join(work, "r.conf"), os.path.join(work, "titer.conf")
rules = "host deny.test -> deny\n"
if "classifier" in FEATURES:
    rules += "host cls.test -> bind classifier\n"
if "ratelimit" in FEATURES:
    rules += "host rl.test -> ratelimit 1mbit\n"
if "via" in FEATURES:
    rules += "host via.test -> via socks5://10.2.0.2:1080\n"
open(RULES, "w").write(rules + "* -> allow\n")
# hello_timeout longer than the client waits: a linger that kept the hello deadline would not end in time
conf = (f"listen 10.1.0.1:3910 proxy name=px\nrules {RULES}\naccess_log {ACCESS} json\nadmin_socket {CTL}\n"
        "workers 1\nhello_timeout 4s\nconnect_timeout 2s\nidle_timeout 1s\n")
if "socks" in FEATURES:
    conf += "listen 10.1.0.1:1080 socks name=sk\n"
if "classifier" in FEATURES:
    conf += f"classifier {CSOCK}\nclassifier_timeout 1s\n"
open(CONF, "w").write(conf)
titerctl = os.path.join(work, "titerctl")
os.symlink(TITER, titerctl)
ENV = {k: v for k, v in os.environ.items() if k not in (VAR, EVAR)}


def records(n, bound):
    """The first n access log records, waiting at most bound seconds for them."""
    end = time.monotonic() + bound
    while True:
        try:
            recs = [json.loads(l) for l in open(ACCESS) if l.strip()]
        except FileNotFoundError:
            recs = []
        if len(recs) >= n or time.monotonic() >= end:
            return recs
        time.sleep(0.02)


def client(kind, host):
    return lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, kind, host,
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def one(kind, host, n):
    """titer with the n-th timer insertion failing, one connection of the kind: (failed, problems)."""
    for f in (ACCESS, ERR):
        if os.path.exists(f):
            os.unlink(f)
    t = lab.start(None, TITER, "-c", CONF, stderr=open(ERR, "w"), env=dict(ENV, **{VAR: str(n)}))
    bad = []
    try:
        netlab.wait_port(None, "10.1.0.1", 3910)
        c = client(kind, host)
        res = json.loads(c.stdout.readline() or "{}")
        hit = f"faults: theap_set call {n} failed" in open(ERR).read()
        recs = records(1, 3)
        result = recs[0].get("result") if recs else None
        if res.get("eof") is None:
            bad.append("titer did not close the connection")
        if hit:
            want = ("error", "denied") if kind == "deny" else ("error",)
            if "out of memory for a connection's timer: the connection is closed" not in open(ERR).read():
                bad.append("the reason was not logged")
            if result not in want:
                bad.append(f"logged {result!r}, not {' or '.join(want)}")
            # an error resets the client's connection; a refused client's answer ends with a close
            if res.get("rst") != (result == "error"):
                bad.append(f"{result!r} ended with {'a reset' if res.get('rst') else 'a close'}")
        elif result != NORMAL[kind]:
            bad.append(f"no failure and {result!r}, not {NORMAL[kind]!r}")
        if hit:                                 # without a failure the next call would be the next connection's
            k = client("control", "who.test")
            ctl_res = json.loads(k.stdout.readline() or "{}")
            k.stdin.close()
            if "10.2.0.2:8006" not in ctl_res.get("got", ""):
                bad.append(f"the next connection got {ctl_res}")
        t0 = time.monotonic()
        rc = subprocess.run([titerctl, "-s", CTL, "drain", "200ms"], capture_output=True, text=True,
                            timeout=10, env=ENV).returncode
        try:
            ex = t.wait(3)
        except subprocess.TimeoutExpired:
            ex = None
        if rc != 0 or ex != 0:
            bad.append(f"drain 200ms: titerctl {rc}, titer {'still running after 3 s' if ex is None else 'exit %s' % ex}"
                       f" ({time.monotonic() - t0:.1f} s)")
        c.stdin.close()
        err = open(ERR).read()
        if "Sanitizer" in err or "runtime error" in err:
            bad.append("sanitizer: " + err[-1500:])
        return hit, bad
    finally:
        if t.poll() is None:
            t.kill()
            t.wait()


NORMAL = {"connect": "idle-timeout", "deny": "denied", "udp": "idle-timeout"}
KINDS = [("connect", "who.test", "CONNECT to a name: accept, hello, lookup, connect, relay, idle re-arm")]
if "classifier" in FEATURES:
    KINDS.append(("connect", "cls.test", "bind classifier"))
if "ratelimit" in FEATURES:
    KINDS.append(("connect", "rl.test", "a rate-limited relay"))
if "via" in FEATURES:
    KINDS.append(("connect", "via.test", "via a SOCKS5 proxy"))
KINDS.append(("deny", "deny.test", "a denied request: the answer and its linger"))
if "socks" in FEATURES:
    KINDS.append(("udp", "-", "a SOCKS5 UDP association"))
for kind, host, what in KINDS:
    problems, n = [], 0
    while n < 60:
        n += 1
        hit, bad = one(kind, host, n)
        if bad:
            problems.append((n, bad))
        if not hit:
            break
    check(f"{what}: each of its {n - 1} timer insertions failing closes the connection, titer serves on,"
          " a drain ends", n > 1 and not hit and not problems, problems[:3] or f"{n - 1} failures injected")

# ---- epoll_ctl failing in the dns and quic threads ---------------------------------------------------
# The dns client: a UDP query, then (tcp) two queries on one TCP connection, forwarded to the server
# over TCP, and whether titer closes the connection after both answers; each outcome with the seconds
# it took. The UDP client: one datagram of a quic listener's flow and its echo.
DNS_CLIENT = r"""
import json, socket, struct, sys, time
def q(qid, name):
    m = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for l in name.split("."):
        m += bytes([len(l)]) + l.encode()
    return m + b"\0\0\1\0\1"
def took(t0):
    return round(time.monotonic() - t0, 2)
out = []
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(1.5)
t0 = time.monotonic()
u.sendto(q(1, sys.argv[1] + ".test"), ("10.1.0.1", 53))
try:
    d = u.recv(4096)
    out.append(["rcode", d[3] & 15, took(t0)])
except OSError:
    out.append(["none", None, took(t0)])
if sys.argv[2] == "tcp":
    t0 = time.monotonic()
    try:
        s = socket.create_connection(("10.1.0.1", 53), timeout=1.5)
        for i in (2, 3):
            t0 = time.monotonic()
            m = q(i, "t%d%s.test" % (i, sys.argv[1]))
            s.sendall(struct.pack(">H", len(m)) + m)
            got = b""
            while len(got) < 2 or len(got) < 2 + struct.unpack(">H", got[:2])[0]:
                d = s.recv(4096)
                if not d:
                    break
                got += d
            if len(got) < 6:
                out.append(["closed", None, took(t0)])
                break
            out.append(["rcode", got[5] & 15, took(t0)])
        else:                                   # both answered: is the connection closed at once?
            t0 = time.monotonic()
            s.settimeout(0.5)
            try:
                out.append(["eof" if s.recv(1) == b"" else "data", None, took(t0)])
            except socket.timeout:
                out.append(["open", None, took(t0)])
    except OSError as e:
        out.append(["closed", repr(e), took(t0)])
print(json.dumps(out), flush=True)
"""
UDP_CLIENT = r"""
import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
t0 = time.monotonic()
s.sendto(sys.argv[1].encode(), (sys.argv[2], int(sys.argv[3])))
try:
    print(json.dumps([s.recv(4096).decode(), round(time.monotonic() - t0, 2)]))
except OSError:
    print(json.dumps([None, round(time.monotonic() - t0, 2)]))
"""
ECONF, ERULES = os.path.join(work, "titer-ep.conf"), os.path.join(work, "r-ep.conf")
EBASE = (f"listen 10.1.0.1:3910 proxy name=px\nrules {ERULES}\naccess_log {ACCESS} json\nadmin_socket {CTL}\n"
         "workers 1\n")
open(ERULES, "w").write("listener qs -> upstream 10.2.0.2:8443\nlistener qt proto udp -> allow\n* -> allow\n")


def outcome_ok(o):
    return o[0] == "rcode" and o[1] == 0


def ep_run(kind, n):
    """titer with the n-th epoll_ctl ADD or MOD of the dns or quic thread failing: (failed, problems)."""
    for f in (ACCESS, ERR):
        if os.path.exists(f):
            os.unlink(f)
    # workers 1: the workers' epoll instance is the first, the dns or quic thread's the second
    t = lab.start(None, TITER, "-c", ECONF, stderr=open(ERR, "w"), env=dict(ENV, **{EVAR: f"2:{n}"}))
    bad, hit_line = [], f"faults: epoll_ctl call {n} failed"
    try:
        end = time.monotonic() + 5
        while t.poll() is None and "started " not in open(ERR).read() and time.monotonic() < end:
            time.sleep(0.02)
        if t.poll() is not None:                # at the start: titer stops with the reason
            err = open(ERR).read()
            if t.returncode != 1 or f"titer: {kind}: {EVQ_CALL}: Cannot allocate memory\n" not in err:
                bad.append(f"stopped at the start: exit {t.returncode}: {err[-300:]}")
            return hit_line in err, bad
        if kind == "dns":
            netlab.wait_port(None, "10.1.0.1", 53)
            res = json.loads(lab.client.run(sys.executable, "-I", "-c", DNS_CLIENT, "n%d" % n, "tcp",
                                            timeout=20).stdout or "[]")
        else:
            res = [json.loads(lab.client.run(sys.executable, "-I", "-c", UDP_CLIENT, "own%d" % n, "10.1.0.1",
                                             "4436", timeout=20).stdout or "[null, 0]"),
                   json.loads(lab.client.run(sys.executable, "-I", "-c", UDP_CLIENT, "tp%d" % n, "10.2.0.2",
                                             "8443", timeout=20).stdout or "[null, 0]")]
        err = open(ERR).read()
        hit = hit_line in err
        if kind == "dns":
            answered = [outcome_ok(o) for o in res if o[0] not in ("open", "eof")]
            if not hit and (not all(answered) or len(res) != 4):
                bad.append(f"no failure, and {res}")
            if hit:
                if any(o[2] > 1.0 for o in res if o[0] != "open"):
                    bad.append(f"not at once (a try takes 2 s): {res}")
                if all(answered) and res[-1][0] != "eof":
                    bad.append(f"every query answered and the connection kept: {res}")
                if not re.search(r"dns: " + EVQ_CALL + r": Cannot allocate memory: (the TCP client is closed|"
                                 r"the query gets SERVFAIL)", err):
                    bad.append("the reason was not logged")
                c = json.loads(lab.client.run(sys.executable, "-I", "-c", DNS_CLIENT, "c%d" % n, "udp",
                                              timeout=20).stdout or "[]")
                if not c or not outcome_ok(c[0]):
                    bad.append(f"the next query got {c}")
        else:
            served = [bool(o[0] and o[0].startswith("echo:")) for o in res]
            if netlab.OPENBSD:
                # a diverted flow's replies need a socket bound to the server's address, made by titer-opener, which
                # never binds an address of this machine (the lab's server is an rdomain of it): refused there, as in
                # test_cmismatch.py (tests/openbsd/test_quic.sh relays QUIC through titer-opener)
                if not hit and "refused: titer-opener is not reachable" not in err:
                    bad.append(f"the diverted flow not refused for titer-opener: {res}")
                served = served[:1]
            if not hit and not all(served):
                bad.append(f"no failure, and {res}")
            if hit:
                recs = records(1, 3)
                if all(served) or "refused: cannot watch the flow's sockets: Cannot allocate memory" not in err:
                    bad.append(f"no flow refused with the reason: {res} {err[-300:]}")
                if not any(r.get("result") == "refused" for r in recs):
                    bad.append(f"the access log has no refused flow: {recs}")
                c = json.loads(lab.client.run(sys.executable, "-I", "-c", UDP_CLIENT, "next%d" % n, "10.1.0.1",
                                              "4436", timeout=20).stdout or "[null, 0]")
                if not (c[0] or "").startswith("echo:"):
                    bad.append(f"the next flow got {c}")
        t0 = time.monotonic()
        rc = subprocess.run([titerctl, "-s", CTL, "drain", "200ms"], capture_output=True, text=True,
                            timeout=10, env=ENV).returncode
        try:
            ex = t.wait(3)
        except subprocess.TimeoutExpired:
            ex = None
        if rc != 0 or ex != 0:
            bad.append(f"drain 200ms: titerctl {rc}, titer {'still running after 3 s' if ex is None else 'exit %s' % ex}"
                       f" ({time.monotonic() - t0:.1f} s)")
        err = open(ERR).read()
        if "Sanitizer" in err or "runtime error" in err:
            bad.append("sanitizer: " + err[-1500:])
        return hit, bad
    finally:
        if t.poll() is None:
            t.kill()
            t.wait()


EKINDS = []
if "dns" in FEATURES:
    lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "dnsserver.py"), "10.2.0.2",
              os.path.join(work, "dns.log"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    netlab.wait_port(lab.server, "10.2.0.2", 53)
    EKINDS.append(("dns", EBASE + "listen 10.1.0.1:53 dns name=d\ndns_upstream 10.2.0.2\n",
                   "dns: its sockets at the start, a UDP query, a TCP client and its queries forwarded over TCP"))
if "quic" in FEATURES:
    lab.start(lab.server, sys.executable, "-I", "-c",
              "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('10.2.0.2',8443))\n"
              "while True:\n d,a=s.recvfrom(65535)\n s.sendto(b'echo:'+d,a)\n")
    # OpenBSD: the listener on the address of the divert-to (netlab.redirect: only a socket bound to it is reached)
    QT = "10.1.0.1" if netlab.OPENBSD else "0.0.0.0"
    EKINDS.append(("quic", EBASE + f"listen 10.1.0.1:4436 quic name=qs\nlisten {QT}:4433 quic name=qt\n"
                   "idle_timeout 1s\n", "quic: its sockets at the start, a flow to titer's own address, one by TPROXY"))
for kind, conf, what in EKINDS:
    open(ECONF, "w").write(conf)
    problems, n = [], 0
    while n < 40:
        n += 1
        hit, bad = ep_run(kind, n)
        if bad:
            problems.append((n, bad))
        if not hit:
            break
    check(f"{what}: each of its {n - 1} epoll_ctl calls failing stops the start with the reason, or fails that "
          "query, client or flow at once with the reason; titer serves on, a drain ends",
          n > 3 and not hit and not problems, problems[:3] or f"{n - 1} failures injected")

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
