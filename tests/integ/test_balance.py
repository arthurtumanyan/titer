#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Upstream lists (rr, weighted, hash, leastconn), health checks and failover, 'via' proxies
(SOCKS5, HTTP CONNECT) and rate limits, end to end in unprivileged network namespaces.

The servers answer with their own address (tests/integ/server.py ports 8006, 8007, and a
"who am I" server on 8010/8011 that the test stops and starts), so each check is decided
by which server answered. The proxies (tests/integ/proxies.py) log what they were asked
for. Rates are measured by the client.

Three titer runs: active TCP checks; health_check off (failover and retry by real
connections only); TLS checks.

usage: tests/integ/test_balance.py [path/to/titer]     (exit 77 = skipped)
proves: F-LB-RR F-LB-WEIGHTED F-LB-HASH F-LB-LEASTCONN F-LB-FAILOVER F-LB-HEALTH F-LB-STATE
proves: F-HEALTH-TCP F-HEALTH-TLS F-HEALTH-OFF F-VIA-SOCKS5 F-VIA-HTTP F-VIA-FAIL
proves: F-RATE-ACCURACY F-RATE-SCOPE F-PROXY-ACCESSLOG F-PROXY-LOOP
"""
import atexit, errno, hashlib, json, os, re, select, shutil, signal, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
_t_last = [time.monotonic()]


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


cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test,DNS:*.socks.test,DNS:*.http.test,DNS:*.vialist.test")
lab = netlab.Lab("")
# an egress that cannot be used at connect time: an interface not there (dev, Linux); on FreeBSD and OpenBSD, where
# dev is refused and a mark to a missing routing table too, both when the rules are read, a source address the host
# does not have
# the transparent listener tp: *:9443; on OpenBSD, whose divert-to reaches only a socket bound to the address it
# names, one listener on each address the redirect names (titer.conf(5) listen)
TP_LISTEN, TP6 = (("listen *:9443 transparent name=tp\n", "tp") if not netlab.OPENBSD else
                  ("listen 10.1.0.1:9443 transparent name=tp\nlisten [fd01::1]:9443 transparent name=tp6\n", "tp6"))
# connect(2) to a network without a route: ENETUNREACH; OpenBSD answers EADDRNOTAVAIL (no source address for it)
UNREACH = os.strerror(errno.EADDRNOTAVAIL if netlab.OPENBSD else errno.ENETUNREACH)
EGRESS_BAD, EGRESS_WHY = (("dev nosuchdev0", "cannot bind to the interface") if netlab.LINUX else
                          ("bind fd09::9", "cannot bind the source address"))
# the transparent listener tp: TCP from the client to ports 443, 8000 and 8002 of any address, IPv4 and IPv6
netlab.redirect("c0", None, [443, 8000, 8002], "10.1.0.1", 9443, to6="fd01::1")
# a destination that never answers: SYNs to port 8009 are dropped by the server
netlab.drop_port(lab.server, 8009)
srvlog, pxlog = os.path.join(work, "server.log"), os.path.join(work, "proxies.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
px = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "proxies.py"), pxlog,
               stdout=subprocess.PIPE, text=True)
assert px.stdout.readline().strip() == "ready"
netlab.wait_port(lab.server, "10.2.0.2", 8006)
netlab.wait_port(lab.server, "10.2.0.3", 1080)

WHOAMI = r"""
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", port))
s.listen(64)
print("ready", flush=True)
def h(c):
    try:                            # health checks close with a reset
        c.sendall(f"10.2.0.2:{port}\n".encode())
        while c.recv(65536):
            pass
    except OSError:
        pass
    c.close()
while True:
    try:
        c, _ = s.accept()
    except ConnectionAbortedError:  # a health check reset while queued (FreeBSD, OpenBSD): the port goes on
        continue
    threading.Thread(target=h, args=(c,), daemon=True).start()
"""
dyn = {}


def dyn_start(port):
    p = lab.start(lab.server, sys.executable, "-I", "-c", WHOAMI, str(port), stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    dyn[port] = p


def dyn_stop(port):
    p = dyn.pop(port)
    p.kill()
    p.wait()


# ---- the client driver ----------------------------------------------------------
drv = lab.start(lab.client, sys.executable, "-I", os.path.join(HERE, "driver.py"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
_buf = [b""]


def call(cmd, timeout=60):
    drv.stdin.write((json.dumps(cmd) + "\n").encode())
    drv.stdin.flush()
    end = time.monotonic() + timeout
    while b"\n" not in _buf[0]:
        left = end - time.monotonic()
        r, _, _ = select.select([drv.stdout], [], [], max(left, 0))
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


def who(port, addr="10.1.0.1", **kw):
    return call(dict(op="who", addr=addr, port=port, **kw))


def whos(port, n, **kw):
    return [who(port, **kw) for _ in range(n)]


def names(rs):
    return [r.get("who") for r in rs]


# ---- titer ------------------------------------------------------------------------
ACCESS, ERR = os.path.join(work, "access.log"), os.path.join(work, "titer.err")


def start_titer(conf, rules, port):
    for f in (ACCESS, ERR):
        if os.path.exists(f):
            os.unlink(f)
    open(os.path.join(work, "rules.conf"), "w").write(rules)
    open(os.path.join(work, "titer.conf"), "w").write(
        conf + f"workers 4\nhello_timeout 250ms\nidle_timeout 10s\nrules rules.conf\naccess_log {ACCESS}\n")
    p = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "a"))
    netlab.wait_port(None, "0.0.0.0" if port != 9443 else "::", port)
    return p


def stop(p):
    """SIGTERM must end titer with status 0 at once (it takes milliseconds). A titer that does not
    stop fails here, at the first phase, instead of costing the time-out in every later phase."""
    p.terminate()
    try:
        rc = p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        rc = -999
    if rc != 0:
        check("SIGTERM: titer stops with exit status 0 within 5 s", False, f"exit {rc}")
    return rc


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def updown(addr="10.2.0.2:8010"):
    """titer's lines about the up and down state of addr (with the reason of a down): the detail of a check that
    fails because a health check took the upstream out"""
    return [ln for ln in err_text().splitlines() if f"upstream {addr} is " in ln][-6:]


def wait_err(text, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if text in err_text():
            return True
        time.sleep(0.05)
    return False


def access_lines():
    try:
        return open(ACCESS).read().splitlines()
    except FileNotFoundError:
        return []


def json_log(path):
    try:
        return [json.loads(l) for l in open(path)]
    except FileNotFoundError:
        return []


RELAY = r"""
import os, socket, sys, time
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("10.1.0.1", 9469)); l.listen(1)
print("ready", flush=True)
c, _ = l.accept()
u = socket.create_connection(("10.2.0.2", 80))
u.sendall(c.recv(4096))                         # the client's request
rate, n, t0, w0 = float(sys.argv[1]), 0, os.times(), time.monotonic()
while True:                                     # paced like titer's limit: sleep until the bytes so far are due
    d = w0 + n / rate - time.monotonic()
    if d > 0:
        time.sleep(d)
    b = u.recv(65536)
    if not b:
        break
    c.sendall(b)
    n += len(b)
t1 = os.times()
c.close()
print(t1.user - t0.user + t1.system - t0.system, flush=True)
"""


def relay_cost(n):
    """CPU seconds of a plain paced relay in Python (the router's place, R bytes a second) for a download of n
    bytes: what the kernel's work for the bytes through a process costs here; and the bytes the client got"""
    rp = lab.start(None, sys.executable, "-I", "-c", RELAY, str(R), stdout=subprocess.PIPE, text=True)
    try:
        if rp.stdout.readline().strip() != "ready":
            return {}
        r = call(dict(op="download", addr="10.1.0.1", port=9469, n=n, skip=SKIP))
        return {"n": r.get("n"), "cpu": float(rp.stdout.readline() or "nan")}
    finally:
        rp.kill()


def csw(pid):
    """voluntary context switches of titer's threads (FreeBSD procstat -r, OpenBSD ps -H: the process's own line counts
    its first thread only; 0 on Linux)"""
    if netlab.OPENBSD:
        out = netlab.sh("ps", "-H", "-o", "tid=,nvcsw=", "-p", str(pid)).stdout.split()
        return sum(int(v) for v in out[1::2])
    if not netlab.FREEBSD:
        return 0
    m = re.search(r"voluntary context switches\s+(\d+)", netlab.sh("procstat", "-r", str(pid)).stdout)
    return int(m.group(1)) if m else 0


def cpu_fine(pid):
    """CPU seconds of titer's threads now: Linux from schedstat (nanoseconds, where stat counts 10 ms ticks), FreeBSD
    from procstat -r (microseconds), OpenBSD from ps (hundredths)"""
    if netlab.FREEBSD:
        out = netlab.sh("procstat", "-r", str(pid)).stdout
        return sum(sum(float(v) * 60 ** k for k, v in enumerate(reversed(m.split(":"))))
                   for m in re.findall(r"(?:user|system) time\s+(\S+)", out))
    if not netlab.LINUX:
        return netlab.cpu_seconds(pid)
    t = 0
    for k in os.listdir(f"/proc/{pid}/task"):
        try:
            t += int(open(f"/proc/{pid}/task/{k}/schedstat").read().split()[0])
        except OSError:
            pass                                    # a thread that just ended
    return t / 1e9


A, B, A2 = "10.2.0.2:8006", "10.2.0.3:8006", "10.2.0.2:8007"
C7 = "10.2.0.3:8007"

# ===================================================================================
# 1. active TCP health checks
# ===================================================================================
dyn_start(8010)
# a connection reset while it waits in the server's queue: on the BSDs the server's accept(2) fails with ECONNABORTED
# for it (Linux drops it from the queue), as titer's health checks, which close with a reset, often are; the server
# stopped (SIGSTOP) so that the reset comes before its accept, then a connection after it is still answered
RESET_QUEUED = r"""
import socket, struct
c = socket.create_connection(("10.2.0.2", 8010), 3)
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()
"""
ASK = r"""
import socket
c = socket.create_connection(("10.2.0.2", 8010), 3)
c.settimeout(3)
print(c.recv(100).decode().strip())
"""
dyn[8010].send_signal(signal.SIGSTOP)
lab.server.run(sys.executable, "-I", "-c", RESET_QUEUED)
dyn[8010].send_signal(signal.SIGCONT)
r = lab.server.run(sys.executable, "-I", "-c", ASK, check=False, timeout=10)
check("the test's server on 8010 answers after a connection reset while queued (ECONNABORTED at accept on the BSDs)",
      dyn[8010].poll() is None and r.stdout.strip() == "10.2.0.2:8010", (dyn[8010].poll(), r.stdout, r.stderr))
t1 = start_titer(
    "listen 10.1.0.1:9450 reverse name=rr\nlisten 10.1.0.1:9451 reverse name=wt\n"
    "listen 10.1.0.1:9452 reverse name=hash proxy_protocol\nlisten 10.1.0.1:9453 reverse name=lc\n"
    "listen 10.1.0.1:9454 reverse name=fail\nlisten 10.1.0.1:9455 reverse name=hole\n"
    "listen 10.1.0.1:9456 reverse name=dyn\nlisten 10.1.0.1:9457 reverse name=alldown\n"
    "listen 10.1.0.1:9460 reverse name=rlconn\nlisten *:9461 reverse name=rlclient\n"
    "listen *:9462 reverse name=rlrule\nlisten 10.1.0.1:9463 reverse name=rlup\n"
    "listen 10.1.0.1:9470 reverse name=viafo\n" + TP_LISTEN +
    "listen 10.1.0.1:9458 reverse name=r16\nlisten 10.1.0.1:9459 reverse name=egr\n"
    "listen 10.1.0.1:9464 reverse name=v6\nlisten 10.1.0.1:9465 reverse name=unr\n"
    "listen 10.1.0.1:9466 reverse name=single\nlisten 10.1.0.1:9467 reverse name=vialc\n"
    "connect_timeout 1s\nhealth_check tcp\nhealth_interval 500ms\nhealth_timeout 300ms\n"
    "health_rise 3\nhealth_fall 2\n",
    f"listener rr -> upstream {A},{B},{A2} lb rr\n"
    f"listener wt -> upstream {A}@3,{B}@1 lb weighted\n"
    f"listener hash -> upstream {A},{B},10.2.0.2:8010 lb hash\n"
    f"listener lc -> upstream {A},{B},{A2} lb leastconn\n"
    f"listener fail -> upstream 10.2.0.2:8099,{C7} lb rr\n"
    f"listener hole -> upstream 10.2.0.2:8009,{C7} lb rr\n"
    f"listener dyn -> upstream 10.2.0.2:8010,{B} lb rr\n"
    "listener alldown -> upstream 10.2.0.2:8098,10.2.0.2:8097 lb rr\n"
    "listener rlconn -> upstream 10.2.0.2:80 ratelimit 4MB\n"
    "listener rlclient -> upstream 10.2.0.2:80 ratelimit 4MB per client\n"
    "listener rlrule -> upstream 10.2.0.2:80 ratelimit 4MB per rule\n"
    "listener rlup -> upstream 10.2.0.2:8000 ratelimit 2MB\n"
    f"listener viafo -> upstream 10.2.0.2:8095,{A} lb rr via socks5://10.2.0.3:1080\n"
    f"listener r16 -> upstream {A},{B},{A2},{C7},{A},{B},{A2},{C7},{A},{B},{A2},{C7},{A},{B},{A2},{C7} lb rr\n"
    f"listener egr -> upstream [fd02::2]:8006,[fd02::3]:8006 {EGRESS_BAD}\n"
    "listener v6 -> upstream [fd02::2]:8007,[fd02::3]:8007\n"
    f"listener unr -> upstream 10.9.9.9:2,{C7}\n"
    "listener single -> upstream 10.2.0.2:8096\n"
    f"listener vialc -> upstream {A},{B} lb leastconn via socks5://10.2.0.3:1080\n"
    "host *.vialist.test -> upstream 10.2.0.3:443 via socks5://10.2.0.3:1080\n"
    "host *.socks.test -> via socks5://10.2.0.3:1080\n"
    "host *.http.test -> via http://10.2.0.3:3910\n"
    "listener tp nohost client 10.1.0.2 -> via http://10.2.0.3:3910\n"
    f"listener {TP6} nohost client fd01::2 -> via socks5://[fd02::3]:1080\n",
    9443)

# ---- policies ----------------------------------------------------------------------
got = names(whos(9450, 6))
check("lb rr: six connections go to the three upstreams in turn", got == [A, B, A2, A, B, A2], got)

got = names(whos(9451, 8))
check("lb weighted: @3 and @1 share eight connections 6:2, never more than 3 in a row",
      got.count(A) == 6 and got.count(B) == 2 and A * 4 not in "".join(x or "-" for x in got), got)

r1 = who(9453, hold=1)
r2 = who(9453, hold=2)
r3 = who(9453, hold=3)
check("lb leastconn: three held connections land on three different upstreams",
      len({r1["who"], r2["who"], r3["who"]}) == 3 and None not in (r1["who"], r2["who"], r3["who"]),
      [r1, r2, r3])
call(dict(op="close", id=2))
time.sleep(0.3)                                   # titer sees the close and frees the connection
r4 = who(9453, hold=4)
check("lb leastconn: after one is closed, the next connection goes to the upstream it used",
      r4["who"] == r2["who"], [r2, r4])
for i in (1, 3, 4):
    call(dict(op="close", id=i))


def pp(i):
    if i % 3 == 2:
        return f"PROXY TCP6 2001:db8::{i:x} 2001:db8::ffff {5000 + i} 9452\r\n"
    return f"PROXY TCP4 198.51.100.{i} 10.1.0.1 {5000 + i} 9452\r\n"


HASHN = 30
first = [who(9452, pp=pp(i))["who"] for i in range(HASHN)]
again = [who(9452, pp=pp(i))["who"] for i in range(HASHN)]
check("lb hash: each of 30 clients (IPv4 and IPv6, from PROXY headers) keeps its upstream",
      first == again and None not in first, (list(zip(first, again)), updown()))
spread = {u: first.count(u) for u in (A, B, "10.2.0.2:8010")}
check("lb hash: the clients are spread over all three upstreams (each at least 4 of 30)",
      min(spread.values()) >= 4, spread)

got = names(whos(9458, 16))
check("lb rr with the largest list (16 upstreams): every one in turn",
      got == [A, B, A2, C7] * 4, got)
got = names(whos(9464, 4))
check("IPv6 upstreams in a list: both answer in turn", got == ["[fd02::2]:8007", "[fd02::3]:8007"] * 2, got)

got = names(whos(9456, 4))
check("rr with a server that is up: both upstreams answer", got.count("10.2.0.2:8010") == 2 and got.count(B) == 2,
      (got, updown()))

# ---- health checks ---------------------------------------------------------------------
check("health check: a refusing upstream is reported down without any traffic",
      wait_err("upstream 10.2.0.2:8099 is down: Connection refused", 5), err_text()[-800:])
check("health check: an upstream that never answers is reported down (health_timeout)",
      wait_err("upstream 10.2.0.2:8009 is down: no answer within health_timeout", 5), err_text()[-800:])
check("health check: an unreachable network is reported down (an error at connect() itself)",
      wait_err(f"upstream 10.9.9.9:2 is down: {UNREACH}", 5), err_text()[-800:])
check(f"health checks leave like the rule's connections: {EGRESS_BAD} that cannot be used -> down",
      wait_err(f"upstream [fd02::2]:8006 is down: {EGRESS_WHY}", 5) and
      f"upstream [fd02::3]:8006 is down: {EGRESS_WHY}" in err_text(), err_text()[-800:])
rs = whos(9454, 4) + whos(9455, 4) + whos(9465, 4)
check("down upstreams get no connections; the other one answers at once",
      names(rs) == [C7] * 12 and max(r["ms"] for r in rs) < 500, rs)
rs = whos(9466, 3)
check("a single upstream that refuses: the client is reset", names(rs) == [None] * 3, rs)


def downs():
    return set(re.findall(r"upstream (\S+) is down", err_text()))


EXPECTED_DOWN = {"10.2.0.2:8099", "10.2.0.2:8009", "10.9.9.9:2", "[fd02::2]:8006", "[fd02::3]:8006",
                 "10.2.0.2:8098", "10.2.0.2:8097"}
check("only those upstreams are down: single upstreams and lists with via have no up/down state, "
      "IPv6 upstreams that are up stay up", downs() <= EXPECTED_DOWN, (downs() - EXPECTED_DOWN, updown()))

dyn_stop(8010)
check("health check: a server that stops is reported down",
      wait_err("upstream 10.2.0.2:8010 is down", 5), err_text()[-800:])
rs = whos(9456, 4)
check("its turns go to the other upstream, without failed attempts", names(rs) == [B] * 4 and
      max(r["ms"] for r in rs) < 500, rs)
now = [who(9452, pp=pp(i))["who"] for i in range(HASHN)]
moved = [i for i in range(HASHN) if first[i] == "10.2.0.2:8010"]
kept = [i for i in range(HASHN) if first[i] != "10.2.0.2:8010"]
check("lb hash: clients of the down upstream move, every other client keeps its upstream",
      all(now[i] in (A, B) for i in moved) and all(now[i] == first[i] for i in kept) and moved,
      list(zip(first, now)))
dyn_start(8010)
t_start = time.monotonic()
up = wait_err("upstream 10.2.0.2:8010 is up", 5)
t_up = time.monotonic() - t_start
check(f"health check: the server is reported up again after health_rise (3) checks: {t_up:.2f} s",
      up and t_up >= 0.8, (t_up, err_text()[-800:]))
got = names(whos(9456, 4))
check("and gets its turns again", got.count("10.2.0.2:8010") == 2 and got.count(B) == 2, got)
now = [who(9452, pp=pp(i))["who"] for i in range(HASHN)]
check("lb hash: every client is back on its first upstream", now == first, list(zip(first, now)))

rs = who(9457)
check("every upstream down: tried anyway, the client is reset", rs["who"] is None and rs["ms"] < 1000, rs)
time.sleep(0.2)
check("access log: connect-failed for it",
      any(" alldown " in l and "connect-failed" in l for l in access_lines()), access_lines()[-3:])

# ---- via ----------------------------------------------------------------------------------
def curl(name, addr="10.2.0.9"):
    return lab.client.run("curl", "-sS", "--max-time", "10", "--resolve", f"{name}:443:{addr}", "--cacert", cert,
                          f"https://{name}/hello", check=False, timeout=20)


r = curl("www.socks.test")
recs = [x for x in json_log(pxlog) if x.get("host") == "www.socks.test"]
check("via socks5: the client's host name is sent (atyp 3), so an unreachable address works",
      r.stdout == "hello 10.2.0.2\n" and recs and recs[0]["atyp"] == 3 and recs[0]["port"] == 443,
      (r.stdout, r.stderr, recs))
r = curl("www.http.test")
recs = [x for x in json_log(pxlog) if x.get("host") == "www.http.test"]
check("via http: CONNECT with the client's host name and port, Host header the same",
      r.stdout == "hello 10.2.0.2\n" and recs and recs[0]["request"] == "CONNECT www.http.test:443 HTTP/1.1"
      and recs[0]["host_header"] == "www.http.test:443", (r.stdout, r.stderr, recs))
srv_recs = [x for x in json_log(srvlog) if x.get("sni") in ("www.socks.test", "www.http.test")]
check("the origin got the client's own TLS (SNI) through both proxies", len(srv_recs) == 2, srv_recs)
time.sleep(0.2)
check("access log: the destination of a via connection is the original one",
      any("www.socks.test" in l and "10.2.0.9:443" in l and " ok " in l for l in access_lines()), access_lines()[-4:])

r = who(8002, addr="10.2.0.2", send="")
recs = [x for x in json_log(pxlog) if x.get("request") == "CONNECT 10.2.0.2:8002 HTTP/1.1"]
check("via http without a host name: the address is asked for; the greeting that came with the reply "
      "reaches the client", r["who"] == "hi" and recs, (r, recs))
r = who(8002, addr="fd02::2", send="")
recs = [x for x in json_log(pxlog) if x.get("kind") == "socks5" and x.get("host") == "fd02::2"]
check("via socks5 over IPv6 (proxy [fd02::3]): IPv6 address asked for (atyp 4); greeting reaches the client",
      r["who"] == "hi" and recs and recs[0]["atyp"] == 4 and recs[0]["port"] == 8002, (r, recs))

zsha = hashlib.sha256(b"z" * 2097152).hexdigest()
r1 = call(dict(op="upload", addr="10.2.0.2", port=8000, n=2097152))
r2 = call(dict(op="upload", addr="fd02::2", port=8000, n=2097152))
check("via http and socks5: 2 MiB arrive unchanged, end of stream passed on",
      r1.get("reply") == f"2097152 {zsha}" and r2.get("reply") == f"2097152 {zsha}", (r1, r2))

r = curl("refuse.socks.test")
check("via socks5: a refused destination closes the client's connection", r.returncode != 0 and not r.stdout, r)
r = curl("refuse.http.test")
check("via http: a refused CONNECT (403) closes the client's connection", r.returncode != 0 and not r.stdout, r)
time.sleep(0.2)
check("access log: via-failed for both",
      sum(1 for l in access_lines() if "refuse." in l and "via-failed" in l) == 2, access_lines()[-4:])
check("the log names the proxy, the host and the proxy's reason",
      "proxy 10.2.0.3:1080, connection to refuse.socks.test port 443: connection refused" in err_text() and
      "proxy 10.2.0.3:3910, connection to refuse.http.test port 443: status 403" in err_text(), err_text()[-1200:])

r = who(9443, addr="10.1.0.1")                    # straight to titer's own transparent port
time.sleep(0.2)
check("via: a destination that is titer itself is refused (loop), the proxy is never asked",
      r["who"] is None and any(" loop " in l for l in access_lines()[-3:]) and
      not [x for x in json_log(pxlog) if "9443" in str(x.get("request", "")) + str(x.get("port", ""))],
      (r, access_lines()[-3:]))

r1 = who(9467, hold=11)
r2 = who(9467, hold=12)
call(dict(op="close", id=12))
time.sleep(0.3)
r3 = who(9467, hold=13)
check("lb leastconn through via: open connections are counted (after closing the second, it gets the next one)",
      r1["who"] == A and r2["who"] == B and r3["who"] == B, (r1, r2, r3))
for i in (11, 13):
    call(dict(op="close", id=i))

n_px = len(json_log(pxlog))
rs = whos(9470, 4)
recs = [x for x in json_log(pxlog)[n_px:] if x.get("kind") == "socks5"]
check("via with an upstream list: the proxy's refusal moves on to the next upstream",
      names(rs) == [A] * 4 and [(x["port"], x["result"]) for x in recs] ==
      [(8095, "refused"), (8006, "ok"), (8006, "ok"), (8095, "refused"), (8006, "ok"), (8006, "ok")], (rs, recs))

r = curl("www.vialist.test")
recs = [x for x in json_log(pxlog) if x.get("kind") == "socks5" and x.get("host") == "10.2.0.3" and x.get("port") == 443]
check("via with an upstream: the proxy is asked for the upstream's address (atyp 1), not the name",
      r.stdout == "hello 10.2.0.3\n" and recs and recs[0]["atyp"] == 1, (r.stdout, r.stderr, recs))
r = curl("longreply.socks.test")
check("via socks5: the longest reply (a 255-character bound name) is read exactly", r.stdout == "hello 10.2.0.2\n",
      (r.stdout, r.stderr))
r1, r2 = curl("slow.socks.test"), curl("slow.http.test")
check("via: replies that arrive in pieces", r1.stdout == r2.stdout == "hello 10.2.0.2\n", (r1, r2))
t0 = time.monotonic()
r1, r2 = curl("close.socks.test"), curl("close.http.test")
dt = time.monotonic() - t0
check(f"via: a proxy that closes instead of replying fails the connection at once ({dt:.2f} s for both)",
      not r1.stdout and not r2.stdout and dt < 1.5 and
      err_text().count("the proxy closed the connection") >= 2, (r1, r2, err_text()[-600:]))
r = curl("huge.http.test")
time.sleep(0.2)
check("via http: a reply head longer than 8 KiB is refused",
      not r.stdout and "connection to huge.http.test port 443: reply head too long" in err_text(), (r, err_text()[-600:]))

# ---- rate limits ---------------------------------------------------------------------------
MiB = 1 << 20
R, R_UP = 4 * MiB, 2 * MiB
BURST = R // 10                           # 0.1 s of traffic (titer.conf(5) ratelimit)


def rate_after_skip(r):
    return (r["n"] - SKIP) / (r["t_end"] - r["t_skip"]) if r.get("t_skip") and r.get("n") else 0


def mib(x):
    return f"{x / MiB:.3f} MiB/s"


def within(x, want, tol=0.05):
    return abs(x - want) <= tol * want


SKIP = MiB
csw0 = csw(t1.pid)
cpu0 = cpu_fine(t1.pid)
w0 = time.monotonic()
r = call(dict(op="download", addr="10.1.0.1", port=9460, n=8 * MiB, skip=SKIP))
used, wall = cpu_fine(t1.pid) - cpu0, time.monotonic() - w0
check(f"ratelimit 4MB: one download measures 4 MiB/s +-5% (after the first MiB): {mib(rate_after_skip(r))}",
      r.get("n") == 8 * MiB and within(rate_after_skip(r), R), (r, rate_after_skip(r)))
# measured on 24 CPUs, in 1.9 s: titer 0.014-0.041 s (plain and ASan, Linux 7.0; 0.009-0.013 s on the
# kernel before); a timer loop that polls until its due millisecond has passed 0.116-0.122 s; the
# throttled side left in the epoll set 1.9 s. 4% lies between the first two.
if netlab.LINUX:
    check(f"a throttled connection costs almost no CPU (< 4% of its time): {used:.4f} s in {wall:.1f} s",
          used < 0.04 * wall, (used, wall))
else:
    # FreeBSD (a VM of 2 CPUs): the kernel's own work for the bytes through a process costs 2.5-4% of the time
    # already (a paced relay in Python: 0.047-0.078 s system time in 2.0 s), so the bound is that relay measured
    # here, with the same pace, doubled; a timer loop that polls its millisecond wakes about 1000 times a second,
    # titer about 110 times (procstat -r voluntary context switches). OpenBSD the same: its CPU times are sampled
    # by the statistics clock (a tick charged to the thread that runs), so a fixed share of 4% (0.078 s, 8 ticks)
    # failed with 0.090 s in 1 of 10 runs on the 8-CPU VM; the relay is measured by the same clock (getrusage)
    base = relay_cost(8 * MiB)
    woke = csw(t1.pid) - csw0
    check(f"a throttled connection costs almost no CPU (at most twice a paced relay's {base.get('cpu', 0):.4f} s, "
          f"+ 0.02 s): {used:.4f} s in {wall:.1f} s",
          base.get("n") == 8 * MiB and used <= 2 * base["cpu"] + 0.02, (used, wall, base))
    check(f"a throttled connection wakes titer rarely (< 300 times a second): {woke} in {wall:.1f} s",
          woke < 300 * wall, (woke, wall))

rs = call(dict(op="par", jobs=[dict(op="download", addr="10.1.0.1", port=9460, n=6 * MiB, skip=SKIP)] * 2))["results"]
check("ratelimit per conn: two connections of one client each get 4 MiB/s +-5%: " +
      ", ".join(mib(rate_after_skip(x)) for x in rs),
      all(x.get("n") == 6 * MiB and within(rate_after_skip(x), R) for x in rs), [(x, rate_after_skip(x)) for x in rs])


def aggregate(rs, n):
    t = max(x["t_end"] for x in rs) - min(x["t0"] for x in rs)
    return (sum(x.get("n", 0) for x in rs) - BURST) / t if all(x.get("n") == n for x in rs) else 0


rs = call(dict(op="par", jobs=[dict(op="download", addr="10.1.0.1", port=9461, n=4 * MiB, skip=SKIP)] * 2))["results"]
check(f"ratelimit per client: two connections of one client share 4 MiB/s +-5%: {mib(aggregate(rs, 4 * MiB))}",
      within(aggregate(rs, 4 * MiB), R), (rs, aggregate(rs, 4 * MiB)))
rs = call(dict(op="par", jobs=[dict(op="download", addr="10.1.0.1", port=9461, n=6 * MiB, skip=SKIP),
                               dict(op="download", addr="fd01::1", port=9461, n=6 * MiB, skip=SKIP)]))["results"]
check("ratelimit per client: two clients each get 4 MiB/s +-5%: " + ", ".join(mib(rate_after_skip(x)) for x in rs),
      all(within(rate_after_skip(x), R) for x in rs), [(x, rate_after_skip(x)) for x in rs])
rs = call(dict(op="par", jobs=[dict(op="download", addr="10.1.0.1", port=9462, n=4 * MiB, skip=SKIP),
                               dict(op="download", addr="fd01::1", port=9462, n=4 * MiB, skip=SKIP)]))["results"]
check(f"ratelimit per rule: two clients share 4 MiB/s +-5%: {mib(aggregate(rs, 4 * MiB))}",
      within(aggregate(rs, 4 * MiB), R), (rs, aggregate(rs, 4 * MiB)))

N_UP = 4 * MiB
r = call(dict(op="upload", addr="10.1.0.1", port=9463, n=N_UP))
up_rate = (N_UP - R_UP // 10) / (r["t_end"] - r["t0"]) if r.get("reply") else 0
check(f"ratelimit 2MB, client to server: 2 MiB/s +-5%, data unchanged: {mib(up_rate)}",
      r.get("reply") == f"{N_UP} {hashlib.sha256(b'z' * N_UP).hexdigest()}" and within(up_rate, R_UP), (r, up_rate))

# at the end, with no traffic for a while: real successes reset the failure count, so a list that
# the checks alone would take down shows only once the traffic has stopped
check("at the end of the run, still only the expected upstreams were ever down (IPv6 lists checked too)",
      downs() <= EXPECTED_DOWN | {"10.2.0.2:8010"}, downs() - EXPECTED_DOWN - {"10.2.0.2:8010"})
check("SIGTERM: exit 0", stop(t1) == 0)
check("no errors in the log", not re.search(r"\[error\]", err_text()), err_text()[-800:])
dyn_stop(8010)

# ===================================================================================
# 2. health_check off: real connections only
# ===================================================================================
t2 = start_titer(
    "listen 10.1.0.1:9480 reverse name=pfail\nlisten 10.1.0.1:9481 reverse name=phole\n"
    "listen 10.1.0.1:9482 reverse name=prec\nlisten 10.1.0.1:9483 reverse name=punr\n"
    "listen 10.1.0.1:9484 reverse name=psingle\n"
    "connect_timeout 500ms\nhealth_check off\nhealth_interval 1500ms\nhealth_timeout 300ms\nhealth_fall 2\nhealth_rise 5\n",
    f"listener punr -> upstream 10.9.9.9:1,{C7} lb rr\n"
    "listener psingle -> upstream 10.2.0.2:8096\n"
    f"listener pfail -> upstream 10.2.0.2:8099,{C7} lb rr\n"
    f"listener phole -> upstream 10.2.0.2:8009,{C7} lb rr\n"
    f"listener prec -> upstream 10.2.0.2:8011,{C7} lb rr\n", 9480)
rs = whos(9480, 6)
fails = err_text().count("connect to 10.2.0.2:8099 failed")
check("failover: a refused upstream's connections go to the next one at once",
      names(rs) == [C7] * 6 and max(r["ms"] for r in rs) < 500, rs)
check("health_check off: after health_fall (2) failures the upstream is down and not tried again",
      fails == 2 and err_text().count("upstream 10.2.0.2:8099 is down: connect-failed") == 1, err_text()[-1000:])

rs = whos(9481, 5)
slow = [r["ms"] >= 450 for r in rs]
check("failover after connect_timeout: the client waits 0.5 s once per failed attempt, then is served",
      names(rs) == [C7] * 5 and slow == [True, False, True, False, False] and max(r["ms"] for r in rs) < 1500,
      rs)
check("the second timeout marks it down; each timeout is logged with its destination",
      "upstream 10.2.0.2:8009 is down: connect-timeout" in err_text() and
      err_text().count("connect to 10.2.0.2:8009 timed out") == 2, err_text()[-800:])
rs = whos(9483, 4)
check("failover after an error at connect() itself (network unreachable)",
      names(rs) == [C7] * 4 and max(r["ms"] for r in rs) < 500 and
      f"connect to 10.9.9.9:1 failed: {UNREACH}" in err_text(), (rs, err_text()[-600:]))
rs = whos(9484, 3)
check("a single upstream has no up/down state: never reported down, tried every time",
      names(rs) == [None] * 3 and "10.2.0.2:8096 is down" not in err_text() and
      err_text().count("connect to 10.2.0.2:8096 failed") == 3, (rs, err_text()[-600:]))

whos(9482, 3)                                      # 8011 is not running: refused twice -> down
t_down = time.monotonic()
check("prec: down after two refusals", "upstream 10.2.0.2:8011 is down" in err_text(), err_text()[-600:])
dyn_start(8011)
rs = whos(9482, 4)
check("health_check off: a down upstream is not tried before health_interval (1.5 s) has passed",
      names(rs) == [C7] * 4 and err_text().count("connect to 10.2.0.2:8011 failed") == 2, (rs, err_text()[-600:]))
time.sleep(max(0, t_down + 1.7 - time.monotonic()))
rs = [who(9482)]
while rs[-1]["who"] != "10.2.0.2:8011" and len(rs) < 3:
    rs.append(who(9482))
check("after health_interval one real connection tries it; one success brings it up at once (health_rise "
      "is for checks)", rs[-1]["who"] == "10.2.0.2:8011" and "upstream 10.2.0.2:8011 is up" in err_text(),
      (rs, err_text()[-600:]))
rs = whos(9482, 4)
check("and it gets its turns again", names(rs).count("10.2.0.2:8011") == 2 and names(rs).count(C7) == 2, rs)
check("SIGTERM: exit 0", stop(t2) == 0)
check("no errors in the log (health_check off starts no checker, and says nothing about it)",
      not re.search(r"\[error\]", err_text()), err_text()[-800:])
dyn_stop(8011)

# ===================================================================================
# 3. TLS health checks
# ===================================================================================
t3 = start_titer(
    "listen 10.1.0.1:9490 reverse name=c\n"
    "health_check tls\nhealth_interval 500ms\nhealth_timeout 300ms\nhealth_rise 1\nhealth_fall 1\n",
    "host api.origin.test listener c -> upstream 10.2.0.2:443,10.2.0.3:443 lb rr\n"
    "listener c -> upstream 10.2.0.2:443,10.2.0.2:8001,10.2.0.2:8006,10.2.0.2:8008,10.2.0.2:8012,10.2.0.2:8013,"
    "10.2.0.2:8014 lb rr\n"
    + "".join(f"host b{k}.test -> upstream " + ",".join(f"127.0.{1 + (k * 16 + i) // 200}.{(k * 16 + i) % 200 + 1}:9" for i in range(16)) + "\n"
              for k in range(17)), 9490)
t3_start = time.monotonic()
check("tls check: a server that accepts but never answers is down",
      wait_err("upstream 10.2.0.2:8001 is down: no answer within health_timeout", 5), err_text()[-800:])
check("tls check: a server that answers with something else than TLS is down",
      wait_err("upstream 10.2.0.2:8006 is down: the answer is not TLS", 5), err_text()[-800:])
check("tls check: a server that closes at once is down",
      wait_err("upstream 10.2.0.2:8008 is down: closed without a TLS answer", 5), err_text()[-800:])
check("tls check: a record type without a TLS version is not TLS",
      wait_err("upstream 10.2.0.2:8012 is down: the answer is not TLS", 5), err_text()[-800:])
check("tls check: a server that resets is down, with the reason",
      wait_err("upstream 10.2.0.2:8013 is down: Connection reset by peer", 5), err_text()[-800:])
end = time.monotonic() + 5
while time.monotonic() < end and len(re.findall(r"upstream 127\.0\.\d+\.\d+:9 is down", err_text())) < 272:
    time.sleep(0.1)
n_lo = len(set(re.findall(r"upstream (127\.0\.\d+\.\d+):9 is down", err_text())))
check(f"272 upstreams (more than one batch of 256) are all checked: {n_lo} reported down", n_lo == 272, n_lo)
time.sleep(1.0)                                    # two more rounds of checks
check("tls check: TLS servers stay up, also one that answers with an alert",
      not re.search(r"upstream 10\.2\.0\.[23]:(443|8014) is down", err_text()), err_text()[-800:])
hs = [x for x in json_log(srvlog) if x.get("port") == 443 and x.get("peer") == "10.2.0.1" and x.get("sni") == "api.origin.test"]
check("tls check: a TLS 1.3 server answers the check's ClientHello with a handshake message, not an alert "
      "(the server got as far as the HelloRetryRequest)",
      hs and all("Connection reset" in x.get("error", "") for x in hs), hs[:2])
# (without a key_share the server fails with NO_SUITABLE_KEY_SHARE and sends an alert; with it, it
# answers and then sees the check close the connection)
el = time.monotonic() - t3_start
n_chk = len([x for x in json_log(srvlog) if x.get("port") == 443 and x.get("peer") == "10.2.0.1" and
             x.get("local") == "10.2.0.3"])
check(f"checks run once per health_interval: {n_chk} checks of one upstream in {el:.1f} s",
      1 <= n_chk <= el / 0.5 + 2, (n_chk, el))
sn = [x for x in json_log(srvlog) if x.get("port") == 443 and x.get("peer") == "10.2.0.1"]
check("tls check: the ClientHello names the rule's first exact host (SNI api.origin.test)",
      sn and all(x.get("sni") == "api.origin.test" for x in sn), sn[:3])
check("SIGTERM: exit 0", stop(t3) == 0)

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
