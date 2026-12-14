#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""keepalive and a receiver that keeps its window closed, end to end in unprivileged network namespaces.

A titer with `keepalive 2s 1s 2` (a peer that stops answering is gone after about 2 s + 2 * 1 s) and
idle_timeout 60s relays through a proxy listener (CONNECT):

- paused_down: the client asks for 24 MiB, reads 1 MiB and then reads nothing for PAUSE seconds (15 by default,
  well beyond the keepalive's total): titer's send queue towards it is full and its window closed, but its
  kernel answers the window probes. It then reads on and must get the whole body, unchanged, with the access
  line `ok`.
- paused_up: the same towards the upstream: the client sends 24 MiB and the server reads 1 MiB, then nothing
  for PAUSE seconds, then the rest; the server must count all of it.
- gone_paused: the client reads 1 MiB, stops reading, and once titer's send queue towards it has been waiting
  for 6 s every packet of its port is dropped in its namespace (a pulled cable while its window was closed).
  It must end as client-gone, counted in titer_connections_ended_total, within the bound of titer.conf(5)
  `keepalive`: the total plus the kernel's spacing of its window probes plus two INTERVALs (30 s here).

The vanished peer with data in flight (the window open) is test_keepalive.py's stream_gone.

TITER_KA_DEFAULT=1 runs the same with the default keepalive (60s 10s 3), idle_timeout 10m, a pause of
120 s and a bound of 240 s for gone_paused (about 6 minutes).

usage: tests/integ/test_keepalive_window.py [path/to/titer]     (exit 77 = skipped)
proves: F-KEEPALIVE
"""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"httpproxy", "admin"} <= set(FEATURES):
    print("SKIP: titer without the features httpproxy and admin")
    sys.exit(77)
REAL = os.environ.get("TITER_KA_DEFAULT") == "1"
KA = "" if REAL else "keepalive 2s 1s 2\n"
IDLE = "10m" if REAL else "60s"
PAUSE = 120 if REAL else 15
GONE_BOUND = 240 if REAL else 30
SIZE = 24 << 20
work = tempfile.mkdtemp(prefix="titer-kaw-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


def wait_for(cond, bound, step=0.2):
    """cond() until true, at most bound seconds, every step seconds; its last value"""
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() > end:
            return v
        time.sleep(step)


# the server: "down n" -> n bytes of a fixed pattern, then close; "upld n pause" -> reads 1 MiB, nothing for pause
# seconds, then the rest, and answers "got N"
SERVER = r"""
import socket, threading, time
def blob(n):
    b = bytes(range(251)) * (n // 251 + 1)
    return b[:n]
def serve(c):
    try:
        head = b""
        while b"\n" not in head:
            d = c.recv(1)
            if not d:
                return
            head += d
        w = head.split()
        n = int(w[1])
        if w[0] == b"down":
            c.sendall(blob(n))
        else:
            got = 0
            while got < min(n, 1 << 20):
                got += len(c.recv(min(65536, n - got)))
            time.sleep(float(w[2]))
            while got < n:
                d = c.recv(65536)
                if not d:
                    break
                got += len(d)
            c.sendall(b"got %d\n" % got)
    except OSError:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 9000))
s.listen(16)
print("ready", flush=True)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""

# the client: one connection through the proxy listener; MODE down|up|gone, SIZE, PAUSE. Prints its port, then
# (down) after the pause what it got, (up) the server's answer, (gone) "paused" once it stopped reading
CLIENT = r"""
import hashlib, json, socket, sys, time
mode, size, pause = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
s.settimeout(30)
s.connect(("10.1.0.1", 3910))
s.sendall(b"CONNECT 10.2.0.2:9000 HTTP/1.1\r\nHost: 10.2.0.2:9000\r\n\r\n")
head = b""
while b"\r\n\r\n" not in head:
    d = s.recv(1)
    if not d:
        raise SystemExit("no answer to CONNECT")
    head += d
print(s.getsockname()[1], flush=True)
h, got, err = hashlib.sha256(), 0, ""
def read(upto):
    global got
    while got < upto:
        d = s.recv(min(65536, upto - got))
        if not d:
            break
        h.update(d)
        got += len(d)
if mode == "up":
    s.sendall(b"upld %d %g\n" % (size, pause))
    blob = (bytes(range(251)) * (size // 251 + 1))[:size]
    s.settimeout(pause + 30)
    try:
        s.sendall(blob)
        print(json.dumps({"answer": s.recv(100).decode(errors="replace").strip()}), flush=True)
    except OSError as e:
        print(json.dumps({"answer": "", "err": str(e)}), flush=True)
    sys.exit(0)
s.sendall(b"down %d\n" % size)
read(1 << 20)
if mode == "gone":
    print("paused", flush=True)
    sys.stdin.read()
    sys.exit(0)
time.sleep(pause)                 # the paused reader: the window stays closed for the whole pause
try:
    read(size)
    if s.recv(1):
        err = "more than the body"
except OSError as e:
    err = str(e)
print(json.dumps({"got": got, "sha": h.hexdigest(), "err": err}), flush=True)
"""

lab = netlab.Lab("")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

ACCESS = os.path.join(work, "a.log")
ERR = os.path.join(work, "titer.err")
open(os.path.join(work, "r.conf"), "w").write("* -> allow\n")
open(os.path.join(work, "k.conf"), "w").write(
    f"listen 10.1.0.1:3910 proxy\n{KA}admin 127.0.0.1:9180\naccess_log {ACCESS}\nrules {work}/r.conf\nworkers 2\n"
    f"idle_timeout {IDLE}\nhello_timeout 2s\nconnect_timeout 2s\n")
tk = lab.start(None, TITER, "-c", os.path.join(work, "k.conf"), stderr=open(ERR, "a"))
for port in (3910, 9180):
    netlab.wait_port(None, "10.1.0.1" if port == 3910 else "127.0.0.1", port)


def client(mode):
    p = lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, mode, str(SIZE), str(PAUSE), stdin=subprocess.PIPE,
                  stdout=subprocess.PIPE, text=True)
    port = p.stdout.readline().strip()
    return p, int(port) if port.isdigit() else None


def line_of(port):
    try:
        text = open(ACCESS).read()
    except OSError:
        return None
    m = re.search(rf"^.* 10\.1\.0\.2:{port} .*$", text, re.M)
    return m.group(0) if m else None


def ended(port):
    m = re.search(r" ([a-z-]+) up=", line_of(port) or "")
    return m.group(1) if m else None


def send_q(port):
    """titer's send queue towards the client port (ss), or 0"""
    out = netlab.sh("ss", "-Htn", "state", "established", f"( dport = :{port} )").stdout.split()
    return int(out[1]) if len(out) > 1 and out[1].isdigit() else 0


want = hashlib.sha256((bytes(range(251)) * (SIZE // 251 + 1))[:SIZE]).hexdigest()
down, dport = client("down")
up, uport = client("up")
gone, gport = client("gone")
check("the three connections are relayed", None not in (dport, uport, gport), (dport, uport, gport))
check("gone_paused: the client read 1 MiB and stopped reading", gone.stdout.readline().strip() == "paused")
# its window closed: titer's send queue towards it stays full; for 6 s (the keepalive's total is 4 s) it
# answers the window probes, then it vanishes
check("gone_paused: titer's send queue towards the client is waiting", wait_for(lambda: send_q(gport) > 0, 10),
      send_q(gport))
time.sleep(6)                     # the closed window held past the keepalive's total before the cable is pulled
check("gone_paused: still open after 6 s of a closed window (its kernel answers the window probes)",
      ended(gport) is None, line_of(gport))
drop_at = time.monotonic()
lab.client.run("nft", "-f", "-", input="table inet vanish {\n chain o { type filter hook output priority 0; "
               f"tcp sport {gport} drop; }}\n chain i {{ type filter hook input priority 0; tcp dport {gport} "
               "drop; }\n}\n")
wait_for(lambda: ended(gport), GONE_BOUND + 5)
took = time.monotonic() - drop_at
print(f"     gone_paused: access line after {took:.1f} s: {line_of(gport)}", flush=True)
check(f"gone_paused: ended as client-gone within {GONE_BOUND} s", ended(gport) == "client-gone" and took <= GONE_BOUND,
      f"{ended(gport)!r} after {took:.1f} s")
m = re.search(r" down=(\d+) ", line_of(gport) or "")
check("gone_paused: ended in the middle of the body", m and (1 << 20) <= int(m.group(1)) < SIZE, line_of(gport))

r = json.loads(down.stdout.readline() or "{}")
check(f"paused_down: the whole body after a pause of {PAUSE} s", r.get("got") == SIZE and r.get("sha") == want,
      f"got {r.get('got')} of {SIZE}, {r.get('err')!r}")
check("paused_down: access line ok", wait_for(lambda: ended(dport), 10) == "ok", line_of(dport))
r = json.loads(up.stdout.readline() or "{}")
check(f"paused_up: the server got the whole upload after its pause of {PAUSE} s", r.get("answer") == f"got {SIZE}", r)

metrics = urllib.request.urlopen("http://127.0.0.1:9180/metrics", timeout=5).read().decode()
mm = re.search(r'^titer_connections_ended_total\{result="client-gone"\} (\d+)$', metrics, re.M)
check("metrics: client-gone counted once", mm and int(mm.group(1)) == 1, mm and mm.group(0))
gone.kill()
print(f"test_keepalive_window: {passed} passed, {failed} failed")
shutil.rmtree(work, ignore_errors=True)
sys.exit(1 if failed else 0)
