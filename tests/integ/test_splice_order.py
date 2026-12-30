#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A spliced download whose upstream has ended while bytes still wait in titer's socket, end to end in a network lab.

The server sends SIZE bytes (each 8-byte word holds its own offset) and closes. Each client asks through the proxy
listener (CONNECT) and reads; when a given number of bytes is left (from 1 MiB on, a quarter MiB more for each
client) it ends its own side (shutdown SHUT_WR), which ends the splice of its upload and makes titer look at the
connection while the server's end of stream has arrived and the rest of the body still waits in the splice
(SO_SPLICE on the BSDs) of the download. The client reads on and must get every byte in its place, followed by the
end of stream, and the access line must be `ok`.

Two FreeBSD defects of the shared SO_SPLICE relay showed here: splicing the download again once the
upstream socket was no longer connected (the server closed, titer passed the client's end on) failed with ENOTCONN
and ended the connection as an error with a reset towards the client; and poll(2) reports a spliced socket
readable once its end of stream has arrived while the splice still moves the bytes before it, so a relay that took
that for the end of the splice and read the socket itself moved part of the body out of order. On Linux the
direction goes through a pipe and the test checks the same.

usage: tests/integ/test_splice_order.py [path/to/titer]     (exit 77 = skipped)
proves: F-PROXY-INTEGRITY F-PROXY-HALFCLOSE
"""
import json, os, re, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "httpproxy" not in FEATURES:
    print("SKIP: titer without the feature httpproxy")
    sys.exit(77)
SIZE = 24 << 20
CONNS = 12
work = tempfile.mkdtemp(prefix="titer-spo-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


# the server: "down n" -> n bytes, word k (8 bytes, little endian) = 8k, then close; "up PIECES" -> what arrives is
# printed at the end of stream, "urgent PIECES" -> they are sent (URGENT)
URGENT = r"""
import time
def urgent(s, pieces):                  # "one,U,two": U is sent as urgent data, an empty piece is a pause, a number
                                        # is that many bytes, "hello" a TLS ClientHello
    hello = b"\3\3" + bytes(33) + b"\0\2\x13\1\1\0"
    hello = b"\x16\3\1" + struct.pack(">HI", len(hello) + 4, 1 << 24 | len(hello)) + hello
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for piece in pieces.split(","):
        if piece:
            s.sendall(hello if piece == "hello" else b"x" * int(piece) if piece.isdigit() else piece.encode(),
                      socket.MSG_OOB if piece == "U" else 0)
        else:
            time.sleep(0.2)
"""
SERVER = "import socket, struct, threading" + URGENT + r"""
def serve(c):
    try:
        head = b""
        while b"\n" not in head:
            d = c.recv(1)
            if not d:
                return
            head += d
        if head.startswith(b"urgent "):
            urgent(c, head.decode()[7:-1])
            c.recv(1)
            return
        if head.startswith(b"burst "):          # as urgent, and the end of stream at once
            urgent(c, head.decode()[6:-1])
            return
        if head.startswith(b"count "):          # a slow reader: what arrives is counted
            time.sleep(1)
            n = 0
            while d := c.recv(65536):
                n += len(d)
            print(n, flush=True)
            return
        if head.startswith(b"up "):
            got = b""
            while d := c.recv(4096):
                got += d
            print(got.decode(), flush=True)
            return
        n = int(head.split()[1])
        chunk = 1 << 16
        for off in range(0, n, chunk):
            k = min(chunk, n - off) // 8
            c.sendall(struct.pack("<%dQ" % k, *range(off, off + 8 * k, 8)))
    except OSError:
        pass
    finally:
        c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 9000))
s.listen(64)
print("ready", flush=True)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""

# the client: CONNECT, "down SIZE", reads until LEFT bytes are left, ends its side, reads the rest; prints its port,
# then what it got: the byte count, the first offset whose word is not its own, and how the stream ended
CLIENT = r"""
import json, socket, struct, sys
size, left = int(sys.argv[1]), int(sys.argv[2])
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
s.sendall(b"down %d\n" % size)
got, bad, err, tail = 0, -1, "", b""
def read(upto):
    global got, bad, tail
    while got < upto:
        d = s.recv(min(65536, upto - got))
        if not d:
            return
        d = tail + d
        whole = len(d) // 8 * 8
        if bad < 0:
            base = got - len(tail)
            words = struct.unpack("<%dQ" % (whole // 8), d[:whole])
            for i, v in enumerate(words):
                if v != base + 8 * i:
                    bad = base + 8 * i
                    break
        got += len(d) - len(tail)
        tail = d[whole:]
try:
    read(size - left)
    s.shutdown(socket.SHUT_WR)
    read(size)
    if s.recv(1):
        err = "more than the body"
except OSError as e:
    err = str(e)
print(json.dumps({"got": got, "bad": bad, "err": err}), flush=True)
"""

lab = netlab.Lab("")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

ACCESS = os.path.join(work, "a.log")
open(os.path.join(work, "r.conf"), "w").write("* -> allow\n")
open(os.path.join(work, "s.conf"), "w").write(
    f"listen 10.1.0.1:3910 proxy\naccess_log {ACCESS}\nrules {work}/r.conf\nworkers 2\n"
    "idle_timeout 60s\nhello_timeout 2s\nconnect_timeout 2s\n")
tk = lab.start(None, TITER, "-c", os.path.join(work, "s.conf"), stderr=open(os.path.join(work, "titer.err"), "a"))
netlab.wait_port(None, "10.1.0.1", 3910)

clients = []
for i in range(CONNS):
    left = (1 << 20) + i * (1 << 18)
    p = lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, str(SIZE), str(left), stdout=subprocess.PIPE,
                  text=True)
    port = p.stdout.readline().strip()
    clients.append((p, int(port) if port.isdigit() else None))
check(f"{CONNS} connections relayed", all(port for _, port in clients), [port for _, port in clients])

whole = misplaced = 0
for p, port in clients:
    r = json.loads(p.stdout.readline() or "{}")
    if r.get("got") == SIZE and r.get("bad") == -1 and not r.get("err"):
        whole += 1
    else:
        misplaced += 1
        print(f"     port {port}: {r}", flush=True)
check(f"every body whole and in order ({whole} of {CONNS})", misplaced == 0)


def ended(port):
    try:
        m = re.search(rf"^.* 10\.1\.0\.2:{port} .* ([a-z-]+) up=", open(ACCESS).read(), re.M)
    except OSError:
        return None
    return m.group(1) if m else None


deadline = time.monotonic() + 10
while time.monotonic() < deadline and any(ended(port) is None for _, port in clients if port):
    time.sleep(0.2)
results = [ended(port) for _, port in clients if port]
check("every access line ok", results and all(e == "ok" for e in results), results)
# TCP urgent data (MSG_OOB) in a tunnel: the stream goes on after it, and titer waits instead of trying again and again.
# splice(2) stops for good at an urgent byte while epoll reports the socket readable
URGENT_CLIENT = "import socket, struct, sys" + URGENT + r"""
s = socket.create_connection(("10.1.0.1", 3910), timeout=10)
s.sendall(b"CONNECT 10.2.0.2:9000 HTTP/1.1\r\nHost: 10.2.0.2:9000\r\n\r\n")
head = b""
while b"\r\n\r\n" not in head:
    head += s.recv(1) or sys.exit("no answer to CONNECT")
way, pieces = sys.argv[1:]
if way != "tls":
    s.sendall(b"%s %s\n" % ({"up": b"up", "down": b"urgent"}.get(way, way.encode()), pieces.encode()))
if way == "count":
    time.sleep(0.2)
    urgent(s, pieces)
    sys.exit()
if way == "burst":
    time.sleep(1)
    n = 0
    while d := s.recv(65536):
        n += len(d)
    sys.exit(print(n))
if way == "tls":                        # the tunnel's own first bytes: a ClientHello, then no answer
    urgent(s, pieces)
elif way == "up":
    time.sleep(0.2)
    urgent(s, pieces)
else:
    got = b""
    s.settimeout(1)
    try:
        while d := s.recv(100):
            got += d
    except OSError:
        pass
    print(got.decode(), flush=True)
print("idle", flush=True)
sys.stdin.readline()
"""


def cpu_s():
    """CPU seconds of the test's titer"""
    try:
        return sum(map(int, open(f"/proc/{tk.pid}/stat").read().rsplit(")", 1)[1].split()[11:13])) / \
            os.sysconf("SC_CLK_TCK")
    except OSError:                             # the BSDs: ps gives minutes:seconds
        m, x = subprocess.run(["ps", "-o", "time=", "-p", str(tk.pid)], capture_output=True,
                              text=True).stdout.strip().split(":")[-2:]
        return 60 * int(m) + float(x)


# (of two urgent bytes in a row the first becomes an ordinary one, by TCP: U is not compared)
for way in ("up", "down"):
    for what, pieces in (("one", "one,U,two"), ("one after a pause", "one,,U,,two"), ("two in a row", "one,U,U,two"),
                         ("the last byte", "one,two,U")):
        p = lab.start(lab.client, sys.executable, "-I", "-c", URGENT_CLIENT, way, pieces, stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE, text=True)
        got = p.stdout.readline().strip() if way == "down" else None
        p.stdout.readline()
        a = cpu_s()
        time.sleep(1)
        used = cpu_s() - a
        p.stdin.write("end\n")
        p.stdin.close()
        if way == "up":
            got = srv.stdout.readline().strip()
        p.wait(10)
        check(f"urgent data {way}, {what}: the bytes around it arrive in order", got.replace("U", "") == "onetwo", got)
        check(f"... and titer waits (CPU time in 1 s: {used:.2f} s)", used < 0.5)
# an urgent byte behind a ClientHello the server has not answered (it waits for a line), whole and in a begun record:
# titer looks at what waits before it is relayed, and must not do so again and again
for what, pieces in (("a ClientHello", "hello,,U"), ("a ClientHello and half a record", "hello,,\x17\x03\x03,,U"),
                     ("a ClientHello, more behind it", "hello,,\x17\x03\x03,,U,,\x01")):
    p = lab.start(lab.client, sys.executable, "-I", "-c", URGENT_CLIENT, "tls", pieces, stdin=subprocess.PIPE,
                  stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    a = cpu_s()
    time.sleep(1)
    used = cpu_s() - a
    p.stdin.write("end\n")
    p.stdin.close()
    p.wait(10)
    check(f"urgent data behind {what}: titer waits (CPU time in 1 s: {used:.2f} s)", used < 0.5)
# the end of stream has arrived behind the urgent byte while titer still waits for a slow reader
for way in ("count", "burst"):
    p = lab.start(lab.client, sys.executable, "-I", "-c", URGENT_CLIENT, way, "4000000,U,2000", stdout=subprocess.PIPE,
                  text=True)
    n = (srv if way == "count" else p).stdout.readline().strip()
    p.wait(10)
    check(f"urgent data near the end of stream, a slow reader ({'up' if way == 'count' else 'down'}): every byte "
          "around it arrives", n == "4002000", n)
print(f"test_splice_order: {passed} passed, {failed} failed")
shutil.rmtree(work, ignore_errors=True)
sys.exit(1 if failed else 0)
