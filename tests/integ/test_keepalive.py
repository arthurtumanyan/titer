#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""TCP keepalive (the directive keepalive), end to end in unprivileged network namespaces.

Two titers run on the router: one with `keepalive 2s 1s 2` (a peer that stops answering is gone after
about 2 s + 2 * 1 s) and one with `keepalive off`, both with idle_timeout 60s, so that only keepalive can end
a connection within the test. The client opens relayed connections through a proxy listener (CONNECT) and a
transparent listener (a redirect: nftables, pf rdr on FreeBSD, divert-to on OpenBSD), checks each with an echo,
and then a few of them vanish without a FIN or a reset: a filter of the client's namespace (netlab.drop_port) drops
every packet of their client ports, as a pulled cable does
(the client's sockets stay open; the router's interface stays up). In the same way the server's namespace
drops every packet of one server port, so an upstream vanishes. One vanished connection is in the middle of
a download, so titer's send queue towards the client is not empty: keepalive probes are not sent then, only
the relay's keepalive check (TCP_INFO every INTERVAL) ends it. A client that stops reading is
test_keepalive_window.py's.

Expected: with keepalive each vanished client ends as client-gone, the vanished upstream as upstream-gone,
within 2-12 s, counted in titer_connections_ended_total; a quiet but alive client is still relayed after
8 s; the sockets carry a keepalive timer (ss -o). With keepalive off the vanished client is still
established after the same time and nothing is logged for it. Decided by titer's access log, its metrics,
the kernel's socket table and what the client receives.

usage: tests/integ/test_keepalive.py [path/to/titer]     (exit 77 = skipped)
proves: F-KEEPALIVE
"""
import json, os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"httpproxy", "socks", "admin"} <= set(FEATURES):
    print("SKIP: titer without the features httpproxy, socks and admin")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-ka-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


def wait_for(cond, bound, step=0.1):
    """cond() until true, at most bound seconds, every step seconds; its last value"""
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() > end:
            return v
        time.sleep(step)


# the server: each connection echoes what it reads; one that starts with STREAM gets data without end
SERVER = r"""
import socket, sys, threading
def serve(c):
    try:
        d = c.recv(65536)
        while d:
            if d.startswith(b"STREAM"):
                blob = b"x" * 65536
                while True:
                    c.sendall(blob)
            c.sendall(d)
            d = c.recv(65536)
    except OSError:
        pass
    c.close()
def run(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.2.0.2", port))
    s.listen(64)
    while True:
        threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
for p in (9000, 9002, 9100):
    threading.Thread(target=run, args=(p,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""

# the client: opens the connections named on its command line (NAME=proxy:PORT:DST or NAME=direct:DST),
# prints their local ports as JSON, then answers commands on stdin: "echo NAME" (a line back: ok or why
# not), "stream NAME" (reads the download in a thread from now on)
CLIENT = r"""
import json, socket, sys, threading
conns = {}
for spec in sys.argv[1:]:
    name, how = spec.split("=", 1)
    kind, rest = how.split(":", 1)
    if kind == "proxy":
        port, dst = rest.split(":", 1)
        s = socket.create_connection(("10.1.0.1", int(port)), 5)
        s.sendall(b"CONNECT " + dst.encode() + b" HTTP/1.1\r\nHost: " + dst.encode() + b"\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            d = s.recv(1)
            if not d:
                raise SystemExit("no answer to CONNECT for " + name)
            head += d
        if b" 200 " not in head.split(b"\r\n")[0]:
            raise SystemExit("CONNECT refused for %s: %r" % (name, head))
    else:
        h, p = rest.rsplit(":", 1)
        s = socket.create_connection((h, int(p)), 5)
    s.settimeout(5)
    conns[name] = s
print(json.dumps({n: s.getsockname()[1] for n, s in conns.items()}), flush=True)
def drain(s):
    try:
        while s.recv(65536):
            pass
    except OSError:
        pass
for line in sys.stdin:
    cmd, name = line.split()
    s = conns[name]
    if cmd == "stream":
        s.sendall(b"STREAM")
        n = 0
        while n < 1 << 20:                  # the download is under way: 1 MiB read
            n += len(s.recv(65536))
        threading.Thread(target=drain, args=(s,), daemon=True).start()
        print("ok", flush=True)
        continue
    try:
        s.sendall(b"ping " + name.encode())
        got = s.recv(100)
        print("ok" if got == b"ping " + name.encode() else "got %r" % got, flush=True)
    except OSError as e:
        print("error %s" % e, flush=True)
"""

lab = netlab.Lab("")
netlab.redirect("c0", "10.2.0.2", 9100, "10.1.0.1", 8443)     # tp_gone's connection to the transparent listener
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

ACCESS_K, ACCESS_O = os.path.join(work, "k.log"), os.path.join(work, "o.log")
ERR = os.path.join(work, "titer.err")
open(os.path.join(work, "r.conf"), "w").write("* -> allow\n")
common = f"rules {work}/r.conf\nworkers 2\nidle_timeout 60s\nhello_timeout 2s\nconnect_timeout 2s\n"
open(os.path.join(work, "k.conf"), "w").write(
    "listen 10.1.0.1:3910 proxy\nlisten 10.1.0.1:3912 socks\n"
    # OpenBSD's divert-to reaches only a socket bound to the address it names
    f"listen {'10.1.0.1' if netlab.OPENBSD else '0.0.0.0'}:8443 transparent\nkeepalive 2s 1s 2\n"
    f"admin 127.0.0.1:9180\naccess_log {ACCESS_K}\n" + common)
open(os.path.join(work, "o.conf"), "w").write(
    f"listen 10.1.0.1:3911 proxy\nkeepalive off\naccess_log {ACCESS_O}\n" + common)
tk, to = (lab.start(None, TITER, "-c", os.path.join(work, n + ".conf"), stderr=open(ERR, "a")) for n in ("k", "o"))
for port in (3910, 3911, 3912, 8443, 9180):
    netlab.wait_port(None, "10.1.0.1", port)

specs = ["px_gone=proxy:3910:10.2.0.2:9000", "tp_gone=direct:10.2.0.2:9100", "stream_gone=proxy:3910:10.2.0.2:9000",
         "alive=proxy:3910:10.2.0.2:9000", "up_gone=proxy:3910:10.2.0.2:9002", "off_gone=proxy:3911:10.2.0.2:9000"]
cl = lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, *specs, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
               text=True)
line = cl.stdout.readline()
try:
    ports = json.loads(line)
except ValueError:
    print(f"FAIL the client did not connect: {line!r}")
    sys.exit(1)


def ask(cmd, name):
    cl.stdin.write(f"{cmd} {name}\n")
    cl.stdin.flush()
    return cl.stdout.readline().strip()


for n in ports:
    check(f"{n}: relayed before the peer vanishes", ask("echo", n) == "ok")
check("stream_gone: the download runs", ask("stream", "stream_gone") == "ok")


def ss(sport):
    """the router's TCP sockets of local port sport, as `ss -Htno state established` prints them. FreeBSD: from
    `netstat -anx`, a socket shown with timer:(keepalive,...) when its keep timer is below a minute: FreeBSD keeps
    that timer on every socket (net.inet.tcp.always_keepalive) at the system's two hours, a socket with titer's
    keepalive at its IDLE"""
    if netlab.LINUX:
        return netlab.sh("ss", "-Htno", "state", "established", f"( sport = :{sport} )").stdout
    out = []
    for x in (l.split() for l in netlab.sh("netstat", "-anx", "-p", "tcp").stdout.splitlines()):
        if len(x) < 19 or not x[0].startswith("tcp") or x[4] == "*.*" or x[3].rsplit(".", 1)[-1] != str(sport):
            continue
        keep = float(x[15])
        out.append("0 0 %s:%s %s:%s %s" % (*x[3].rsplit(".", 1), *x[4].rsplit(".", 1),
                                           f"timer:(keepalive,{keep}s,0)" if 0 < keep < 60 else ""))
    return "\n".join(out)


# OpenBSD shows a socket's timers only through the kernel's memory (netstat -P, kmem), and its keepalive times are
# the system's: the timers are not checked there, the ends of the vanished peers below are
TIMERS = not netlab.OPENBSD
if not TIMERS:
    print("SKIP: the keepalive timers of the sockets (OpenBSD shows no socket's timers to the lab)", flush=True)


# a socket shows its keepalive timer once its last data is acknowledged (until then the retransmission timer)
TIMERS and check("keepalive timer on the sockets of the titer with keepalive",
      wait_for(lambda: "timer:(keepalive" in ss(3910), 3), ss(3910))
# the other TCP listeners: a socks listener's and the admin endpoint's accepted sockets (a connection that sent
# nothing yet: its timer is the keepalive timer at once)
sk = lab.start(lab.client, sys.executable, "-I", "-c", "import socket, sys\ns = socket.create_connection(('10.1.0.1', 3912), 5)\n"
               "print(s.getsockname()[1], flush=True)\nsys.stdin.read()", stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
skp = sk.stdout.readline().strip()
TIMERS and check("socks listener: the accepted socket has the keepalive timer",
      wait_for(lambda: any(f"10.1.0.2:{skp} " in r and "timer:(keepalive" in r for r in ss(3912).splitlines()), 3), ss(3912))
adm = socket.create_connection(("127.0.0.1", 9180), 5)
ap = adm.getsockname()[1]
TIMERS and check("admin endpoint: the accepted socket has the keepalive timer",
      wait_for(lambda: any(f"127.0.0.1:{ap} " in r and "timer:(keepalive" in r for r in ss(9180).splitlines()), 3), ss(9180))
adm.close()
sk.kill()
TIMERS and check("no keepalive timer with keepalive off", ss(3911).strip() and "keepalive" not in ss(3911), ss(3911))

# vanish: every packet of those client ports dropped in the client's namespace, of the server port 9002 in
# the server's (no FIN, no reset, the sockets stay open)
gone = [ports["px_gone"], ports["tp_gone"], ports["stream_gone"], ports["off_gone"]]
# what was sent to the idle peers is acknowledged first: a segment still unacknowledged when the cable is pulled is data
# in flight to a vanished peer, which titer's keepalive ends as it should, and the BSDs delay acknowledgements by up to
# 200 ms (the clients' last replies would be lost with a cable pulled at once)
idle = {p for n, p in ports.items() if n != "stream_gone"} | {9002}
settled = wait_for(lambda: not [x for x in netlab.tcp_sockets() if x["state"] == "ESTAB" and x["sendq"] and
                                (x["lport"] in idle or x["fport"] in idle)], 5)
check("before the cable is pulled the data sent to the idle peers is acknowledged", settled,
      [x for x in netlab.tcp_sockets() if x["sendq"] and (x["lport"] in idle or x["fport"] in idle)])
netlab.drop_port(lab.client, gone)
netlab.drop_port(lab.server, 9002)
t0 = time.monotonic()


def line_of(log, port):
    """the access line of the client port, or None"""
    try:
        text = open(log).read()
    except OSError:
        return None
    m = re.search(rf"^.* 10\.1\.0\.2:{port} .*$", text, re.M)
    return m.group(0) if m else None


def ended(log, port):
    """the result word of the access line of the client port, or None"""
    m = re.search(r" ([a-z-]+) up=", line_of(log, port) or "")
    return m.group(1) if m else None


want = {"px_gone": "client-gone", "tp_gone": "client-gone", "stream_gone": "client-gone", "up_gone": "upstream-gone"}
# OpenBSD has no keepalive times per socket: an idle connection (no data waiting) whose peer vanished is ended by the
# system's keepalive (sysctl net.inet.tcp.keepidle, two hours by default) or idle_timeout. stream_gone, with data
# waiting, is titer's own check there too (titer.conf(5) keepalive).
IDLE = not netlab.OPENBSD
if not IDLE:
    print("SKIP: px_gone, tp_gone, up_gone: idle peers, ended by OpenBSD's system-wide keepalive times", flush=True)
    want = {"stream_gone": "client-gone"}
wait_for(lambda: all(ended(ACCESS_K, ports[n]) for n in want), 15)
dt = time.monotonic() - t0
for n, w in want.items():
    got = ended(ACCESS_K, ports[n])
    check(f"{n}: ended as {w}", got == w, f"got {got!r}")
m = re.search(r" down=(\d+) ", line_of(ACCESS_K, ports["stream_gone"]) or "")
check("stream_gone: it ended in the middle of the download (send queue not empty)", m and int(m.group(1)) >= 1 << 20,
      line_of(ACCESS_K, ports["stream_gone"]))
check("the vanished peers ended within 2-12 s (keepalive 2s 1s 2), not at idle_timeout", 2 <= dt <= 12, f"{dt:.1f} s")

# a quiet, alive client past the same time, and the vanished one under keepalive off
wait_for(lambda: False, max(0.0, 8 - (time.monotonic() - t0)))
check("alive: a quiet client is still relayed after 8 s", ask("echo", "alive") == "ok"
      and ended(ACCESS_K, ports["alive"]) is None)
IDLE and check("up_gone: the client of the vanished upstream got the close", ask("echo", "up_gone") != "ok")
off = [x for x in netlab.tcp_sockets() if x["state"] == "ESTAB" and x["lport"] == 3911 and x["fport"] == ports["off_gone"]]
check("keepalive off: the vanished client is still established after 8 s",
      off and ended(ACCESS_O, ports["off_gone"]) is None, off)

metrics = urllib.request.urlopen("http://127.0.0.1:9180/metrics", timeout=5).read().decode()


def counter(result):
    m = re.search(rf'^titer_connections_ended_total{{result="{result}"}} (\d+)$', metrics, re.M)
    return int(m.group(1)) if m else None


check(f"metrics: client-gone counted {3 if IDLE else 1} times", counter("client-gone") == (3 if IDLE else 1),
      f"{counter('client-gone')}")
IDLE and check("metrics: upstream-gone counted once", counter("upstream-gone") == 1, f"{counter('upstream-gone')}")

# a reload applies to new sockets: the titer with keepalive off reloaded with keepalive on
with open(os.path.join(work, "o.conf")) as f:
    text = f.read()
open(os.path.join(work, "o.conf"), "w").write(text.replace("keepalive off", "keepalive 30s 5s 3"))
mark = os.path.getsize(ERR)
to.send_signal(1)
check("keepalive off -> on: reloaded", wait_for(lambda: "reloaded" in open(ERR).read()[mark:], 10))
cl2 = lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, "new=proxy:3911:10.2.0.2:9000", stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, text=True)
newp = json.loads(cl2.stdout.readline() or "{}").get("new")
row = [r for r in ss(3911).splitlines() if f"10.1.0.2:{newp} " in r] if TIMERS else []
TIMERS and check("after the reload a new connection has the keepalive timer", newp and row and "timer:(keepalive" in row[0],
                 row)
print(f"test_keepalive: {passed} passed, {failed} failed")
shutil.rmtree(work, ignore_errors=True)
sys.exit(1 if failed else 0)
