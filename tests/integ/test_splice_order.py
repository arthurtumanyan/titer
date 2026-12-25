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


# the server: "down n" -> n bytes, word k (8 bytes, little endian) = 8k, then close
SERVER = r"""
import socket, struct, threading
def serve(c):
    try:
        head = b""
        while b"\n" not in head:
            d = c.recv(1)
            if not d:
                return
            head += d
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
print(f"test_splice_order: {passed} passed, {failed} failed")
shutil.rmtree(work, ignore_errors=True)
sys.exit(1 if failed else 0)
