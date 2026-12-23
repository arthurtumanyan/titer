#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Header privacy ('header' and 'response' rule actions), end to end in unprivileged network
namespaces: curl and a raw client on one side, an origin of this test's own on the other. The
origin frames requests with its own parser and logs every byte it received on the connection
(also after the first request), so what reached the server is seen independently of titer.
Rules without header actions are the controls: the same requests arrive unchanged there.

Covered: the preset (anonymous), remove (names, prefixes), set (%XX), response remove, hop-by-hop
fields, Connection: close both ways, bodies by Content-Length and chunked (curl's own coding),
pipelined requests not passed on, ambiguous framing refused (400), a malformed chunked body
inside the relay, 100-continue and other 1xx heads rewritten, a response head arriving byte by
byte, a large response body intact, an invalid response head, the explicit proxy (absolute form)
with the preset, HTTP/1.0. WebSocket: the handshake rewritten (Upgrade kept, the preset applied,
the server's accept key checked by the client), frames both ways (also one of 200 KB and one the
client sent with the handshake, held until the 101), a held client costing no CPU; refused or
unrequested upgrades (an answer other than 101, 'header remove upgrade', a 101 nobody asked for).
titer's own Via (proxy_name) after the client's, none with the preset, a request naming it refused (508).

usage: tests/integ/test_headers.py [path/to/titer]     (exit 77 = skipped)
proves: F-HEADERS F-HEADERS-UPGRADE F-SELF-VIA
"""
import atexit, hashlib, json, os, re, shutil, signal, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
_t_last = [time.monotonic()]
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "headers" not in FEATURES:
    print("SKIP: titer was built without headers")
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
        print(f"FAIL {name} [{dt:.1f}s] {str(detail)[:600]}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            print(f"{os.path.relpath(__file__)}: stopped at the first failure (TITER_FAIL_FAST)")
            sys.exit(1)


# The origin, port 8080. Paths: /r answers "sha <sha256 of the body>" with fields a privacy rule
# removes (Server, X-Powered-By, Set-Cookie, Keep-Alive, Connection naming X-Hop); /continue
# sends "100 Continue" (with Server and Set-Cookie) before reading the body; /slow sends its head
# one byte at a time; /big/N answers N deterministic bytes; /garbage answers no HTTP at all.
# /held waits for titer's end of the request, signals it (file .held), sends its whole answer once
# the file .go exists, signals when titer's kernel has it all (.sent), then waits for a reset.
# /ws (with "Upgrade: websocket"; /ws-slow after 0.5 s) answers 101 with its own Server and
# Set-Cookie (it logs how many bytes after the handshake had arrived before it), sends a text frame
# "hello", then echoes every frame ("echo:" + payload) until a close
# frame, which it answers; the frames it received are logged. /ws101 answers 101 to anything.
# After answering it half-closes and reads on until the end (at most 5 s), then logs the request
# line, the fields, the body and every byte received.
ORIGIN = r"""
import base64, errno, fcntl, hashlib, json, os, socket, struct, subprocess, sys, termios, threading, time


def outq(c):
    # bytes of c sent but not acknowledged yet (or not sent): TIOCOUTQ on Linux, FIONWRITE on FreeBSD; OpenBSD
    # has no such ioctl for a socket, netstat's Send-Q of the connection says it
    if sys.platform.startswith("linux"):
        return struct.unpack("i", fcntl.ioctl(c, termios.TIOCOUTQ, b"\0" * 4))[0]
    if sys.platform.startswith("freebsd"):
        return struct.unpack("i", fcntl.ioctl(c, 0x40046677, b"\0" * 4))[0]      # FIONWRITE, sys/filio.h
    me, peer = c.getsockname(), c.getpeername()
    out = subprocess.run(["netstat", "-an", "-p", "tcp"], capture_output=True, text=True).stdout
    for l in out.splitlines():
        x = l.split()
        if len(x) >= 5 and x[3] == f"{me[0]}.{me[1]}" and x[4] == f"{peer[0]}.{peer[1]}":
            return int(x[2])
    return 0
logpath = sys.argv[1]
lock = threading.Lock()

def wait(cond, bound=5):
    end = time.monotonic() + bound
    while not cond():
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True

def pattern(n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])

class Rd:
    def __init__(self, c):
        # bytearray: appending to bytes copies the whole, which is quadratic for a large body read in small pieces
        # (8 MiB in 4 KiB reads: 2 s here, 21 s on OpenBSD, whose malloc returns large blocks to the system)
        self.c, self.buf, self.raw = c, b"", bytearray()
    def more(self):
        d = self.c.recv(65536)
        if not d:
            raise EOFError
        self.buf += d
        self.raw += d
    def until(self, sep):
        while sep not in self.buf:
            self.more()
        i = self.buf.index(sep) + len(sep)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out
    def read(self, n):
        while len(self.buf) < n:
            self.more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

def ws_read(rd):
    b0, b1 = rd.read(2)
    n = b1 & 127
    if n == 126:
        n = struct.unpack(">H", rd.read(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", rd.read(8))[0]
    mask = rd.read(4) if b1 & 128 else b"\0\0\0\0"
    data = bytes(x ^ mask[i % 4] for i, x in enumerate(rd.read(n)))
    return b0 & 15, bool(b1 & 128), data

def ws_frame(op, data):
    n = len(data)
    h = bytes([0x80 | op]) + (bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else
                              b"\x7f" + struct.pack(">Q", n))
    return h + data

def websocket(c, rd, hdr, rec, delay):
    if delay:
        time.sleep(0.5)
    try:                                        # nothing after the handshake may come before the 101
        rec["before_101"] = len(rd.buf) + len(c.recv(65536, socket.MSG_PEEK | socket.MSG_DONTWAIT))
    except BlockingIOError:
        rec["before_101"] = len(rd.buf)
    key = hdr.get("sec-websocket-key", "")
    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nServer: origin/1\r\nSet-Cookie: ws=1\r\nUpgrade: websocket\r\n"
              b"Connection: Upgrade, X-Hop\r\nX-Hop: 1\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n" +
              ws_frame(1, b"hello"))
    rec["ws"] = []
    while True:
        op, masked, data = ws_read(rd)
        rec["ws"].append([op, masked, len(data), hashlib.sha256(data).hexdigest(), data[:40].decode("latin-1")])
        if op == 8:
            c.sendall(ws_frame(8, data))
            return
        c.sendall(ws_frame(op, b"echo:" + data))

def handle(c):
    rd, rec = Rd(c), {}
    try:
        head = rd.until(b"\r\n\r\n").decode("latin-1")
        lines = head.split("\r\n")[:-2]
        rec["request"], rec["fields"] = lines[0], lines[1:]
        hdr = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:]}
        path = lines[0].split(" ")[1]
        if path == "/close":
            raise EOFError                      # closes without an answer
        if path in ("/ws", "/ws-slow") and hdr.get("upgrade", "").lower() == "websocket":
            websocket(c, rd, hdr, rec, path == "/ws-slow")
            raise EOFError
        if path == "/ws101":
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                      b"raw-after-101")
            raise EOFError
        if path == "/continue":
            c.sendall(b"HTTP/1.1 100 Continue\r\nServer: origin/1\r\nSet-Cookie: early=1\r\n\r\n")
        body = bytearray()
        if hdr.get("transfer-encoding", "").lower() == "chunked":
            while True:
                size = int(rd.until(b"\r\n").split(b";")[0].strip(), 16)
                if not size:
                    while rd.until(b"\r\n") != b"\r\n":
                        pass
                    break
                body += rd.read(size)
                rd.read(2)
        elif path == "/slowread":                # 64 KiB every 10 ms: titer's sends to it block
            n = int(hdr.get("content-length", "0"))
            while len(body) < n:
                take = min(65536, n - len(body))
                while len(rd.buf) < take:
                    rd.c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    rd.buf += (d := rd.c.recv(take - len(rd.buf)))
                    rd.raw += d
                    if not d:
                        raise EOFError
                body += rd.buf[:take]
                rd.buf = rd.buf[take:]
                time.sleep(0.01)
        else:
            body = rd.read(int(hdr.get("content-length", "0")))
        rec["body_len"], rec["body_sha"] = len(body), hashlib.sha256(body).hexdigest()
        if path == "/rst-head":                 # part of a response head, then a reset
            c.sendall(b"HTTP/1.1 200 OK\r\nServer: origin/1\r\n")
            time.sleep(0.2)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            raise EOFError
        if path == "/garbage":
            c.sendall(b"SSH-2.0-not-http\r\n\r\n")
        elif path == "/held":
            c.settimeout(5)
            try:
                while True:
                    rd.more()
            except EOFError:                    # titer passed the client's end on
                pass
            open(logpath + ".held", "w").close()
            wait(lambda: os.path.exists(logpath + ".go"))
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            if wait(lambda: not outq(c)):
                open(logpath + ".sent", "w").close()       # acknowledged: all in titer's receive queue
            # its end came first (CLOSE-WAIT), so the kernel records a reset as EPIPE
            if wait(lambda: c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in (errno.ECONNRESET, errno.EPIPE)):
                raise ConnectionResetError
            raise TimeoutError("no reset")
        else:
            out = pattern(int(path[5:])) if path.startswith("/big/") else b"sha " + rec["body_sha"].encode() + b"\n"
            pad = b"X-Pad: " + b"p" * 60000 + b"\r\n" if path.startswith("/big/") else b""   # a head of ~60 KB
            h = (b"HTTP/1.1 200 OK\r\nServer: origin/1\r\nX-Powered-By: py\r\nSet-Cookie: id=7; Path=/\r\n"
                 b"Keep-Alive: timeout=5\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nX-Keep: yes\r\n"
                 b"Content-Length: %d\r\n" % len(out) + pad + b"\r\n")
            if path == "/slow":
                for i in range(len(h)):
                    c.sendall(h[i:i + 1])
                    time.sleep(0.002)
                c.sendall(out)
            else:
                c.sendall(h + out)
        c.shutdown(socket.SHUT_WR)
        c.settimeout(5)
        while True:
            rd.more()
    except (EOFError, OSError, ValueError) as e:
        rec["end"] = type(e).__name__
    # large bodies: the length and the last bytes (enough for the checks of what came at the end)
    rec["raw"] = rd.raw.decode("latin-1") if len(rd.raw) < 100000 else \
        "(%d bytes) ... " % len(rd.raw) + rd.raw[-2000:].decode("latin-1")
    with lock, open(logpath, "a") as f:
        f.write(json.dumps(rec) + "\n")
    c.close()

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(64)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    with lock, open(logpath + ".accepts", "a") as f:
        f.write("1\n")
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 px.test\n")
netlab.etc_file(hosts, "/etc/hosts")
lab = netlab.Lab("")
olog = os.path.join(work, "origin.log")
org = lab.start(lab.server, sys.executable, "-I", "-c", ORIGIN, olog, stdout=subprocess.PIPE, text=True)
assert org.stdout.readline().strip() == "ready"

ACCESS, ERR, RULES = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "r.conf")
PROXY = "httpproxy" in FEATURES                # the explicit proxy's part needs that feature too
RATE = "ratelimit" in FEATURES                 # and the rate-limited body the ratelimit feature
open(RULES, "w").write(
    "host anon.test -> upstream 10.2.0.2:8080 header anonymous response remove Server,X-Powered-By\n"
    "host set.test -> upstream 10.2.0.2:8080 header set User-Agent=Test%20Client/1.0 header set X-Tag=a%25b "
    "header remove X-Drop-*,Accept\n"
    "host plain.test -> upstream 10.2.0.2:8080\n"
    "host noup.test -> upstream 10.2.0.2:8080 header anonymous header remove upgrade\n"
    + ("host rate.test -> upstream 10.2.0.2:8080 header anonymous ratelimit 3200kbit\n" if RATE else "")
    + ("listener px host px.test -> header anonymous\n" if PROXY else "") +
    "* -> deny\n")
open(os.path.join(work, "titer.conf"), "w").write(
    f"listen 10.1.0.1:8080 reverse name=rev\n{'listen 10.1.0.1:3910 proxy name=px' if PROXY else ''}\nrules {RULES}\n"
    f"access_log {ACCESS}\nworkers 2\nhello_timeout 2s\nconnect_timeout 1s\nidle_timeout 10s\nlog_level debug\n"
    "hello_max 64k\nproxy_name hdr-titer\n")
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "w"))
netlab.wait_port(None, "10.1.0.1", 8080)
if PROXY:
    netlab.wait_port(None, "10.1.0.1", 3910)


def curl(host, path, *a, timeout=10):
    """curl to titer's reverse listener as http://HOST:8080/PATH; (exit, response heads, body file)"""
    body = os.path.join(work, "body")
    if os.path.exists(body):
        os.unlink(body)
    r = lab.client.run("curl", "-sS", "--max-time", str(timeout), "--resolve", f"{host}:8080:10.1.0.1",
                       "-D", "-", "-o", body, *a, f"http://{host}:8080{path}", check=False, timeout=timeout + 5)
    return r.returncode, r.stdout, open(body, "rb").read() if os.path.exists(body) else b""


records_seen = [0]


def origin_next():
    """The origin's record of the next connection (each test makes one, in order)."""
    end = time.monotonic() + 8
    while time.monotonic() < end:
        recs = [json.loads(l) for l in open(olog)] if os.path.exists(olog) else []
        if len(recs) > records_seen[0]:
            records_seen[0] += 1
            return recs[records_seen[0] - 1]
        time.sleep(0.02)
    return {}


def accepts():
    """connections the origin accepted so far"""
    return len(open(olog + ".accepts").read().split()) if os.path.exists(olog + ".accepts") else 0


def names(fields):
    return [f.split(":", 1)[0].lower() for f in fields]


def field(fields, name):
    return [f.split(":", 1)[1].strip() for f in fields if f.split(":", 1)[0].lower() == name]


def access(pat):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        lines = [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []
        if lines:
            return lines
        time.sleep(0.05)
    return []


RAWC = r"""
import binascii, json, os, socket, struct, sys, time
s = socket.socket()
if len(sys.argv) > 3:                           # a small receive window: titer's sends block
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, int(sys.argv[3]))
s.settimeout(5)
s.connect(("10.1.0.1", int(sys.argv[2])))
got, err = b"", ""
try:
    for op, arg in json.loads(sys.argv[1]):
        if op == "send":
            s.sendall(binascii.unhexlify(arg))
        elif op == "sleep":
            time.sleep(arg)
        elif op == "rst":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            print(json.dumps({"got": "", "err": "rst"}))
            sys.exit(0)
        elif op == "shut":
            s.shutdown(socket.SHUT_WR)
        elif op == "waitfile":                  # until the test lets it go on (at most 10 s)
            end = time.monotonic() + 10
            while not os.path.exists(arg) and time.monotonic() < end:
                time.sleep(0.01)
    s.settimeout(5)
    while True:
        d = s.recv(65536)
        if not d:
            break
        got += d
except OSError as e:
    err = type(e).__name__
print(json.dumps({"got": got.hex(), "err": err}))
"""


def raw(*steps, port=8080, rcvbuf=None):
    st = [[op, arg.hex() if isinstance(arg, bytes) else arg] for op, arg in steps]
    r = lab.client.run(sys.executable, "-I", "-c", RAWC, json.dumps(st), str(port), *([str(rcvbuf)] if rcvbuf else []),
                       check=False, timeout=20)
    d = json.loads(r.stdout or '{"got": "", "err": "no output"}')
    return bytes.fromhex(d["got"]), d["err"]


EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def cpu():
    """titer's CPU time so far (user + system, seconds): a busy loop shows here, not in the bytes"""
    return netlab.cpu_seconds(t.pid)


def pattern(n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])
REMOVED_RESP = ("server", "x-powered-by", "set-cookie", "keep-alive", "x-hop")
SENT = ("-A", "Firefox/140", "-H", "Cookie: s=1", "-H", "Referer: http://x.example/", "-H", "X-Forwarded-For: 10.9.9.9",
        "-H", "X-Forwarded-Host: in.example", "-H", "Via: 1.1 other", "-H", "From: a@example.org", "-H",
        "Authorization: Bearer tok", "-H", "X-Drop-Me: 1", "-H", "X-Dropx: 2", "-H", "Accept: text/plain")


def head_blocks(heads):
    """the response heads curl printed, each a list of lines (status line first); the output was
    read as text, which turned CRLF into LF"""
    return [b.split("\n") for b in heads.replace("\r\n", "\n").split("\n\n") if b.strip()]


def head_fields(heads):
    """the fields of the last response head curl printed (an empty head fails the checks below,
    which also look for fields that must be there)"""
    blocks = head_blocks(heads)
    return blocks[-1][1:] if blocks else []


# ---- the preset, response remove, and the control ----------------------------------------
rc, heads, body = curl("anon.test", "/r", *SENT)
o = origin_next()
f = o.get("fields", [])
check("anonymous: the identifying fields do not reach the server",
      rc == 0 and not {"cookie", "referer", "x-forwarded-for", "x-forwarded-host", "via", "from"} & set(names(f)),
      f"rc={rc} fields={f}")
check("anonymous: User-Agent is the preset's, Authorization and other fields stay",
      field(f, "user-agent") == ["Mozilla/5.0"] and field(f, "authorization") == ["Bearer tok"] and
      field(f, "x-drop-me") == ["1"] and field(f, "host") == ["anon.test:8080"], f)
check("anonymous: the server gets Connection: close and no Keep-Alive",
      field(f, "connection") == ["close"] and "keep-alive" not in names(f), f)
rf = head_fields(heads)
check("response remove + preset: Server, X-Powered-By, Set-Cookie and hop-by-hop fields do not reach the client",
      not set(REMOVED_RESP) & set(names(rf)) and field(rf, "x-keep") == ["yes"] and field(rf, "connection") == ["close"],
      heads)
check("anonymous: the body arrives whole", body == f"sha {EMPTY_SHA}\n".encode(), body)
check("anonymous: one request on the connection, the origin read nothing after it",
      o.get("raw", "").count("HTTP/1.1\r\n") == 1 and o.get("end") == "EOFError", o)

rc, heads, body = curl("plain.test", "/r", *SENT)
o = origin_next()
f = o.get("fields", [])
check("control: without header actions every field reaches the server unchanged",
      rc == 0 and field(f, "cookie") == ["s=1"] and field(f, "user-agent") == ["Firefox/140"] and
      field(f, "x-forwarded-for") == ["10.9.9.9"] and field(f, "via") == ["1.1 other"], f)
rf = head_fields(heads)
check("control: and the response reaches the client unchanged",
      field(rf, "server") == ["origin/1"] and field(rf, "set-cookie") == ["id=7; Path=/"] and
      field(rf, "connection") == ["keep-alive, X-Hop"], heads)

# ---- set and remove ----------------------------------------------------------------------
rc, heads, body = curl("set.test", "/r", *SENT)
o = origin_next()
f = o.get("fields", [])
check("set: the values are replaced, %XX decoded",
      rc == 0 and field(f, "user-agent") == ["Test Client/1.0"] and field(f, "x-tag") == ["a%b"], f)
check("set: the set fields are sent with the rule's spelling", "User-Agent: Test Client/1.0" in f, f)
check("titer's own Via after the client's (no 'header remove via'; the preset removes both)",
      field(f, "via") == ["1.1 other", "1.1 hdr-titer"], f)
check("remove: a prefix and a name are removed, other fields stay",
      "x-drop-me" not in names(f) and "accept" not in names(f) and field(f, "x-dropx") == ["2"] and
      field(f, "cookie") == ["s=1"], f)
check("set: no response policy, the response fields stay but Connection becomes close",
      field(head_fields(heads), "server") == ["origin/1"] and field(head_fields(heads), "connection") == ["close"] and
      "keep-alive" not in names(head_fields(heads)), heads)

n_acc = accepts()
got, err = raw(("send", b"GET /r HTTP/1.1\r\nHost: set.test:8080\r\nVia: 1.0 x, 1.1 HDR-Titer\r\n\r\n"),)
time.sleep(0.2)
check("a request whose Via names this titer (a loop): 508, logged as loop, the origin never asked",
      got.startswith(b"HTTP/1.1 508 ") and access(r" set\.test http rule=2 loop ") and accepts() == n_acc, (got[:60], err))

# ---- bodies ------------------------------------------------------------------------------
upload = os.path.join(work, "upload")
data = os.urandom(3 * 1024 * 1024 + 17)
open(upload, "wb").write(data)
SHA = hashlib.sha256(data).hexdigest()
rc, heads, body = curl("anon.test", "/r", "-H", "Expect:", "--data-binary", f"@{upload}")
o = origin_next()
check("Content-Length body (3 MiB): the server gets it whole, the answer passes",
      rc == 0 and o.get("body_sha") == SHA and body == f"sha {SHA}\n".encode(), (rc, o.get("body_len")))
rc, heads, body = curl("anon.test", "/r", "-H", "Expect:", "-H", "Transfer-Encoding: chunked", "--data-binary",
                       f"@{upload}")
o = origin_next()
check("chunked body (curl's coding): the server decodes it whole",
      rc == 0 and o.get("body_sha") == SHA and field(o.get("fields", []), "transfer-encoding") == ["chunked"],
      (rc, o.get("body_len"), o.get("fields")))
check("chunked body: the origin read nothing after the last chunk", o.get("end") == "EOFError" and
      o.get("raw", "").endswith("0\r\n\r\n"), o.get("raw", "")[-40:])

rc, heads, body = curl("anon.test", "/continue", "-H", "Expect: 100-continue", "--expect100-timeout", "5",
                       "--data-binary", f"@{upload}")
o = origin_next()
blocks = head_blocks(heads)
check("100-continue: the interim head reaches the client rewritten, then the final one",
      rc == 0 and len(blocks) == 2 and blocks[0][0].startswith("HTTP/1.1 100") and
      not {"server", "set-cookie", "connection"} & set(names(blocks[0][1:])) and blocks[1][0].startswith("HTTP/1.1 200")
      and not set(REMOVED_RESP) & set(names(blocks[1][1:])) and field(blocks[1][1:], "x-keep") == ["yes"] and
      field(blocks[1][1:], "connection") == ["close"] and o.get("body_sha") == SHA, heads)

# ---- one request per connection ----------------------------------------------------------
SECOND = b"GET /second HTTP/1.1\r\nHost: anon.test\r\nCookie: leak=1\r\n\r\n"
for name, first, want_sha in (
        ("no body", b"GET /r HTTP/1.1\r\nHost: anon.test\r\nCookie: a=1\r\n\r\n", EMPTY_SHA),
        ("Content-Length", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nContent-Length: 3\r\n\r\nabc", hashlib.sha256(b"abc").hexdigest()),
        ("chunked", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
         hashlib.sha256(b"abc").hexdigest())):
    got, err = raw(("send", first + SECOND))
    o = origin_next()
    check(f"pipelined after a request with {name}: the second request does not reach the server",
          "second" not in o.get("raw", "") and "leak" not in o.get("raw", "") and o.get("body_sha") == want_sha and
          got.startswith(b"HTTP/1.1 200") and b"Set-Cookie" not in got, (o, got[:80], err))
    # the same bytes split: the second request comes later, while the answer to the first is still on its way
    # (/slow sends its head a byte every 2 ms: titer reads the second request before the connection ends)
    n_ok = len(access(r" ok up="))
    got, err = raw(("send", first.replace(b" /r ", b" /slow ", 1)), ("sleep", 0.1), ("send", SECOND))
    o = origin_next()
    check(f"pipelined later after {name}: not passed on either, the connection ends normally (ok)",
          "second" not in o.get("raw", "") and o.get("body_sha") == want_sha and got.startswith(b"HTTP/1.1 200") and
          not err and len(access(r" ok up=")) == n_ok + 1, (o, got[:80], err))
n_drop = open(ERR).read().count(f"dropping {len(SECOND)} bytes after the request: one request per connection")
got, err = raw(("send", b"GET /r HTTP/1.1\r\nHost: plain.test\r\n\r\n" + SECOND))
o = origin_next()
check("control: without header actions the pipelined request reaches the server", "GET /second" in o.get("raw", ""), o)
# the bytes sent with the head are dropped (logged); those sent later mostly find the connection closed with
# the answer, unless the answer took longer than 0.1 s: then they are dropped and logged too
check("pipelined: the debug log names the dropped bytes, three times with the head (and at most three times later)",
      3 <= n_drop <= 6, n_drop)

# ---- what is refused ---------------------------------------------------------------------
n_acc = accepts()
for name, req in (("Content-Length and Transfer-Encoding",
                   b"POST /r HTTP/1.1\r\nHost: anon.test\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc"),
                  ("two Content-Length", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"),
                  ("a coding other than chunked", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nTransfer-Encoding: gzip\r\n\r\n"),
                  ("a malformed chunk in the first bytes", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")):
    got, err = raw(("send", req))
    check(f"refused with 400: {name}", got.startswith(b"HTTP/1.1 400") and b"Connection: close" in got, got[:60])
# a request after them is the origin's next connection: none of the refused ones reached it
# (each was answered before titer would have connected, so its connection would have come first)
rc, heads, body = curl("anon.test", "/r?after-refused")
o = origin_next()
check("refused requests never reached the server", rc == 0 and o.get("request") == "GET /r?after-refused HTTP/1.1" and
      accepts() == n_acc + 1, (o.get("request"), accepts(), n_acc))
check("refused requests: access log result bad-request", len(access(r"bad-request")) >= 4, open(ACCESS).read()[-300:])
n_bad = len(access(r"bad-request"))
got, err = raw(("send", b"POST /r HTTP/1.1\r\nHost: anon.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"),
               ("sleep", 0.1), ("send", b"zz\r\n"))
o = origin_next()
check("a malformed chunk later in the body: the connection is closed, nothing after it is passed on",
      o.get("raw", "").endswith("3\r\nabc\r\n") and "zz" not in o.get("raw", "") and len(access(r"bad-request")) > n_bad,
      (o, got[:60], err))

# ---- responses ---------------------------------------------------------------------------
rc, heads, body = curl("anon.test", "/slow")
origin_next()
check("a response head arriving byte by byte is rewritten whole",
      rc == 0 and not set(REMOVED_RESP) & set(names(head_fields(heads))) and
      field(head_fields(heads), "x-keep") == ["yes"] and body == f"sha {EMPTY_SHA}\n".encode(), heads)
N = 5 * 1024 * 1024 + 3
rc, heads, body = curl("anon.test", f"/big/{N}")
origin_next()
check("a large response body (5 MiB) after the rewritten head arrives intact",
      rc == 0 and body == pattern(N) and
      "server" not in names(head_fields(heads)) and field(head_fields(heads), "x-keep") == ["yes"], (rc, len(body)))
rc, heads, body = curl("anon.test", "/garbage")
origin_next()
check("an answer that is no HTTP response: the client gets nothing of it, access log bad-response",
      rc != 0 and b"SSH" not in body and "SSH" not in heads and access(r"bad-response"), (rc, heads, body))

# ---- backpressure, rate limits, busy loops ----------------------------------------------
c0, t0 = cpu(), time.monotonic()
rc, heads, body = curl("anon.test", "/slow")
origin_next()
check("a response head arriving byte by byte costs titer no CPU while it waits (no busy loop)",
      rc == 0 and cpu() - c0 < 0.25 * (time.monotonic() - t0) + 0.05, (cpu() - c0, time.monotonic() - t0))
big = os.path.join(work, "big")
data8 = os.urandom(8 * 1024 * 1024)
open(big, "wb").write(data8)
c0, t0 = cpu(), time.monotonic()
rc, heads, body = curl("anon.test", "/slowread", "-H", "Expect:", "--data-binary", f"@{big}", timeout=20)
dt = time.monotonic() - t0
o = origin_next()
check("a body to a server that reads slowly (titer's sends block): passed on whole, no busy loop",
      rc == 0 and o.get("body_sha") == hashlib.sha256(data8).hexdigest() and cpu() - c0 < 0.25 * dt + 0.05,
      (rc, o.get("body_len"), cpu() - c0, dt))
N2 = 300000
got, err = raw(("send", f"GET /big/{N2} HTTP/1.1\r\nHost: anon.test\r\n\r\n".encode()), ("sleep", 0.3), rcvbuf=2048)
origin_next()
hb, _, rb = got.partition(b"\r\n\r\n")
# the ~60 KB head is read whole before it is rewritten; sending it to a 2 KiB window blocks (EAGAIN)
check("a client with a small receive window that reads late: the rewritten 60 KB head and the whole body arrive",
      hb.startswith(b"HTTP/1.1 200") and b"Server:" not in hb and len(hb) > 60000 and rb == pattern(N2) and not err,
      (hb[:80], len(hb), len(rb), err))
if not RATE:
    print("(titer built without ratelimit: the rate-limited body is left out)")
else:
    rate = os.urandom(600 * 1000)
    open(upload, "wb").write(rate)
    c0, t0 = cpu(), time.monotonic()
    rc, heads, body = curl("rate.test", "/r", "-H", "Expect:", "--data-binary", f"@{upload}")
    dt = time.monotonic() - t0
    o = origin_next()
    # the bytes read with the request head (up to hello_max) are not limited, nor is the burst (0.1 s)
    low = (len(rate) - 64 * 1024 - 40000) / 400000
    check(f"header with ratelimit 400 kB/s: a 600 kB body takes at least {low:.1f} s and arrives whole",
          rc == 0 and o.get("body_sha") == hashlib.sha256(rate).hexdigest() and low < dt < low + 2, (rc, dt))
    check("header with ratelimit: waiting for the limit costs no CPU", cpu() - c0 < 0.25 * dt + 0.05, (cpu() - c0, dt))
t0 = time.monotonic()
rc, heads, body = curl("anon.test", "/close")
origin_next()
check("a server that closes without answering: the client sees the end at once",
      rc == 52 and time.monotonic() - t0 < 2, (rc, time.monotonic() - t0, heads))

# ---- the explicit proxy, HTTP/1.0 --------------------------------------------------------
if not PROXY:
    print("(titer built without httpproxy: the explicit proxy's check is left out)")
else:
    r = lab.client.run("curl", "-sS", "--max-time", "10", "-x", "http://10.1.0.1:3910", "-D", "-", "-o", "/dev/null",
                       "-H", "Cookie: s=1", "-A", "Firefox/140", "http://px.test:8080/r", check=False, timeout=15)
    o = origin_next()
    f = o.get("fields", [])
    check("explicit proxy (absolute form) with the preset: origin form, fields removed",
          r.returncode == 0 and o.get("request") == "GET /r HTTP/1.1" and "cookie" not in names(f) and
          field(f, "user-agent") == ["Mozilla/5.0"] and "proxy-connection" not in names(f) and
          field(f, "connection") == ["close"] and "set-cookie" not in names(head_fields(r.stdout)) and
          "via" not in names(f) and
          field(head_fields(r.stdout), "x-keep") == ["yes"], (r.stdout, f))
rc, heads, body = curl("anon.test", "/r", "-0", "-H", "Cookie: s=1")
o = origin_next()
check("HTTP/1.0: rewritten the same way", rc == 0 and o.get("request") == "GET /r HTTP/1.0" and
      "cookie" not in names(o.get("fields", [])) and body == f"sha {EMPTY_SHA}\n".encode(), o)

# ---- WebSocket ---------------------------------------------------------------------------
# The client: the handshake (and, when asked, a text frame "early" in the same send, and with "2" a
# frame "early2" 0.2 s later, while titer waits for the answer), the 101 head
# checked against the key, then a text frame "ping", a binary frame of 200 KB and a close frame,
# each answered by the origin; it prints the head and the frames it received.
WSC = r"""
import base64, hashlib, json, os, socket, struct, sys
import time
host, path, early, early2 = sys.argv[1], sys.argv[2], sys.argv[3] != "0", sys.argv[3] == "2"
def frame(op, data):
    m, n = os.urandom(4), len(data)
    h = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else
                              b"\xff" + struct.pack(">Q", n))
    return h + m + bytes(x ^ m[i % 4] for i, x in enumerate(data))
s = socket.create_connection(("10.1.0.1", 8080), timeout=5)
buf = b""
def need(n):
    global buf
    while len(buf) < n:
        d = s.recv(65536)
        if not d:
            raise EOFError
        buf += d
    out, buf = buf[:n], buf[n:]
    return out
def read_frame():
    b0, b1 = need(2)
    n = b1 & 127
    n = struct.unpack(">H", need(2))[0] if n == 126 else struct.unpack(">Q", need(8))[0] if n == 127 else n
    return b0 & 15, bool(b1 & 128), need(n)
key = base64.b64encode(os.urandom(16)).decode()
out = {"frames": [], "err": ""}
try:
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
              f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nCookie: c=1\r\nUser-Agent: Firefox/140\r\n"
              f"\r\n".encode() + (frame(1, b"early") if early else b""))
    if early2:
        time.sleep(0.2)
        s.sendall(frame(1, b"early2"))
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d:
            raise EOFError
        buf += d
    head, buf = buf.split(b"\r\n\r\n", 1)
    out["head"] = head.decode("latin-1")
    out["accept_ok"] = ("Sec-WebSocket-Accept: " + base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()) in out["head"]
    if head.startswith(b"HTTP/1.1 101"):
        big = hashlib.sha256(b"x").digest() * 6250
        out["big_sha"] = hashlib.sha256(b"echo:" + big).hexdigest()
        want = 2 + early + early2               # hello, the echoes of early, early2 and ping
        s.sendall(frame(1, b"ping"))
        for _ in range(want):
            op, m, d = read_frame()
            out["frames"].append([op, m, d.decode("latin-1")])
        s.sendall(frame(2, big))
        op, m, d = read_frame()
        out["frames"].append([op, m, len(d), hashlib.sha256(d).hexdigest()])
        s.sendall(frame(8, b"\x03\xe8bye"))
        op, m, d = read_frame()
        out["frames"].append([op, m, d.decode("latin-1")])
    while s.recv(65536):
        pass
    out["eof"] = True
except (OSError, EOFError, ValueError) as e:
    out["err"] = type(e).__name__
out["rest"] = buf.decode("latin-1")
print(json.dumps(out))
"""


def ws(host, path, early=0):
    r = lab.client.run(sys.executable, "-I", "-c", WSC, host, path, str(early), check=False, timeout=20)
    return json.loads(r.stdout or '{"err": "no output", "frames": []}')


def head_lines(h):
    return h.get("head", "").split("\r\n")


n_ok = len(access(r" ok up="))
w = ws("anon.test", "/ws")
o = origin_next()
f = o.get("fields", [])
hl = head_lines(w)
check("WebSocket: the server gets Upgrade, Connection: upgrade and the key; the preset applies",
      field(f, "upgrade") == ["websocket"] and field(f, "connection") == ["upgrade"] and
      len(field(f, "sec-websocket-key")) == 1 and field(f, "sec-websocket-version") == ["13"] and
      "cookie" not in names(f) and field(f, "user-agent") == ["Mozilla/5.0"] and "x-hop" not in names(f), f)
check("WebSocket: the client gets the 101 with Upgrade, Connection: upgrade and the server's accept key",
      hl[0].startswith("HTTP/1.1 101") and w.get("accept_ok") and field(hl[1:], "upgrade") == ["websocket"] and
      field(hl[1:], "connection") == ["upgrade"], w)
check("WebSocket: the 101 head is rewritten (Set-Cookie, Server and the fields Connection names removed)",
      not {"set-cookie", "server", "x-hop"} & set(names(hl[1:])), hl)
fr = w.get("frames", [])
check("WebSocket: frames both ways (the server's hello, the echo of ping, close answered)",
      len(fr) == 4 and fr[0] == [1, False, "hello"] and fr[1] == [1, False, "echo:ping"] and fr[3][0] == 8 and
      [x[:2] for x in o.get("ws", [])] == [[1, True], [2, True], [8, True]] and o["ws"][0][4] == "ping", (fr, o.get("ws")))
check("WebSocket: a 200 KB frame passes unchanged both ways",
      len(fr) == 4 and fr[2][0] == 2 and fr[2][2] == 200005 and fr[2][3] == w.get("big_sha") and
      o["ws"][1][2] == 200000, (fr, o.get("ws")))
check("WebSocket: the connection ends normally (access log ok)", w.get("eof") and not w["err"] and
      len(access(r" ok up=")) >= n_ok + 1, (w, open(ACCESS).read()[-300:]))

c0, t0 = cpu(), time.monotonic()
w = ws("anon.test", "/ws-slow", early=2)
dt = time.monotonic() - t0
o = origin_next()
fr = w.get("frames", [])
check("WebSocket: frames sent with the handshake and while waiting are held until the 101, then reach the server first",
      o.get("before_101") == 0 and [x[4] for x in o.get("ws", [])][:3] == ["early", "early2", "ping"] and len(fr) == 6
      and fr[1] == [1, False, "echo:early"] and fr[2] == [1, False, "echo:early2"], (o.get("before_101"), fr, o.get("ws")))
check("WebSocket: a client waiting for a slow 101 costs titer no CPU (no busy loop)",
      dt >= 0.5 and cpu() - c0 < 0.25 * dt + 0.05, (cpu() - c0, dt))

w = ws("anon.test", "/r", early=1)
o = origin_next()
hl = head_lines(w)
check("WebSocket refused by the server (200): Connection: close, the early frame is not passed on",
      hl[0].startswith("HTTP/1.1 200") and field(hl[1:], "connection") == ["close"] and "upgrade" not in names(hl[1:]) and
      "early" not in o.get("raw", "") and o.get("end") == "EOFError" and w.get("eof"), (w, o))
el = open(ERR).read()
check("WebSocket refused: the debug log names the dropped early frame (11 bytes) as not upgraded, and only that",
      el.count("not upgraded") == 1 and "dropping 11 bytes after the request: not upgraded" in el and
      "dropping 11 bytes after the request: one request" not in el and "dropping 0 bytes" not in el,
      [l for l in el.splitlines() if "dropping" in l][-10:])
w = ws("noup.test", "/ws")
o = origin_next()
f = o.get("fields", [])
check("header remove upgrade: the server gets no Upgrade and Connection: close, the client a 200",
      "upgrade" not in names(f) and field(f, "connection") == ["close"] and head_lines(w)[0].startswith("HTTP/1.1 200"),
      (f, w))
n_bad = len(access(r"bad-response"))
got, err = raw(("send", b"GET /ws101 HTTP/1.1\r\nHost: noup.test\r\n\r\n"))
origin_next()
check("a 101 nobody asked for: the client gets nothing of it, access log bad-response",
      b"101" not in got and b"raw-after-101" not in got and len(access(r"bad-response")) > n_bad, (got, err))
got, err = raw(("send", b"GET /ws101 HTTP/1.1\r\nHost: anon.test\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"))
origin_next()
check("control: a 101 to an upgrade request reaches the client, and the bytes after it",
      got.startswith(b"HTTP/1.1 101") and got.endswith(b"\r\n\r\nraw-after-101"), got)
n_ok = len(access(r" ok up="))
got, err = raw(("send", b"GET /close HTTP/1.1\r\nHost: anon.test\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"
                        b"early-bytes"), ("sleep", 0.3), ("shut", None))
origin_next()
c0 = cpu()
time.sleep(1.0)
check("an upgrade request with bytes after it, the server closes without answering: the connection ends (ok), "
      "no busy loop", got == b"" and not err and len(access(r" ok up=")) == n_ok + 1 and cpu() - c0 < 0.1,
      (got, err, cpu() - c0, open(ACCESS).read()[-300:]))
w = ws("plain.test", "/ws")
o = origin_next()
check("control: without header actions the handshake passes unchanged",
      field(o.get("fields", []), "cookie") == ["c=1"] and "Set-Cookie: ws=1" in w.get("head", "") and
      "Connection: Upgrade, X-Hop" in w.get("head", "") and len(w.get("frames", [])) == 4, (o.get("fields"), w))

# a side that is gone in the middle of a rewritten request or response: the access log names it, the other
# side gets a reset (the origin's recv sees ConnectionResetError, not an end of stream)
n0 = len(access(r" client-reset "))
raw(("send", b"POST /p HTTP/1.1\r\nHost: anon.test\r\nContent-Length: 100000\r\n\r\n" + b"x" * 10), ("sleep", 0.3),
    ("rst", None))
o = origin_next()
check("a client that resets in the middle of a request body: client-reset, the origin gets a reset",
      len(access(r" client-reset ")) == n0 + 1 and o.get("end") == "ConnectionResetError", (o.get("end"), n0))
n0 = len(access(r" client-reset "))
raw(("send", b"GET /slow HTTP/1.1\r\nHost: anon.test\r\n\r\n"), ("shut", None), ("sleep", 0.3), ("rst", None))
o = origin_next()
check("a client that resets while the response head is still arriving: client-reset at once",
      len(access(r" client-reset ")) == n0 + 1 and o.get("end") in ("ConnectionResetError", "BrokenPipeError"),
      (o.get("end"), n0, open(ACCESS).read().splitlines()[-2:]))


def wait_for(cond, bound):
    end = time.monotonic() + bound
    while not cond():
        if time.monotonic() > end:
            return False
        time.sleep(0.01)
    return True


def close_wait():
    """titer's accepted connections in CLOSE-WAIT (a client sent its end; one that resets is gone)"""
    return [s for s in netlab.tcp_sockets() if s["state"] == "CLOSE-WAIT" and s["lport"] == 8080]


def all_stopped(pid):
    return netlab.stopped(pid)


# the same reset in the order that reaches titer's write of the head: titer is stopped while the
# origin's whole answer arrives and then the client's reset; running again, it reads the answer
# first (epoll reports in arrival order), and its write of the head to the client fails
n0 = len(access(r" client-reset "))
cl = lab.start(lab.client, sys.executable, "-I", "-c", RAWC, json.dumps(
    [["send", b"GET /held HTTP/1.1\r\nHost: anon.test\r\n\r\n".hex()], ["shut", None], ["waitfile", olog + ".rst"],
     ["rst", None]]), "8080", stdout=subprocess.PIPE, text=True)
held = wait_for(lambda: os.path.exists(olog + ".held"), 5)
cw = close_wait()
os.kill(t.pid, signal.SIGSTOP)
stopped = wait_for(lambda: all_stopped(t.pid), 5)
open(olog + ".go", "w").close()
sent = wait_for(lambda: os.path.exists(olog + ".sent"), 5)
open(olog + ".rst", "w").close()
cl.wait(15)
reset = wait_for(lambda: not close_wait(), 5)
os.kill(t.pid, signal.SIGCONT)
o = origin_next()
check("a client's reset that titer sees only when writing the response head: client-reset, the origin gets a reset",
      held and len(cw) == 1 and stopped and sent and reset and len(access(r" client-reset ")) == n0 + 1 and
      o.get("end") == "ConnectionResetError",
      (held, cw, stopped, sent, reset, o.get("end"), n0, open(ACCESS).read().splitlines()[-2:]))
n0 = len(access(r" upstream-reset "))
got, err = raw(("send", b"GET /rst-head HTTP/1.1\r\nHost: anon.test\r\n\r\n"))
origin_next()
check("an origin that resets in the middle of its response head: upstream-reset, the client gets a reset and "
      "nothing of the head", len(access(r" upstream-reset ")) == n0 + 1 and err == "ConnectionResetError" and
      got == b"", (got, err))

check("titer is still running", t.poll() is None)
check("no titer error messages", not re.search(r"error|ASAN|runtime error", open(ERR).read(), re.I), open(ERR).read()[-500:])
lab.close()
print(f"{os.path.relpath(__file__)}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
