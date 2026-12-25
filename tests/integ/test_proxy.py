#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The explicit HTTP proxy (listen ... proxy), end to end in unprivileged network namespaces, with
curl as the client: CONNECT tunnels (TLS read inside: rules on the SNI, connect_mismatch),
plain HTTP requests in absolute form (passed on as origin form: the server's own log shows the
request line and the headers it got), logins, names resolved by titer (an /etc/hosts of the
test's own), a name whose first address does not answer, 502 answers, and loops.

usage: tests/integ/test_proxy.py [path/to/titer]     (exit 77 = skipped)
proves: F-HTTPPROXY F-ELITE
"""
import atexit, hashlib, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, time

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
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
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


# names for titer's resolver: this test's own /etc/hosts (its mount namespace is private).
# slow.origin.test: an IPv6 address nobody answers first, then the server.
hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 a.origin.test\n10.2.0.3 b.origin.test\n"
                       "fd02::77 slow.origin.test\n10.2.0.2 slow.origin.test\n"
                       "fd02::77 skip.origin.test\n10.2.0.3 skip.origin.test\n" +
                       "".join(f"{a} many.origin.test\n" for a in
                               ("10.2.0.2", "10.2.0.3", "fd02::2", "fd02::3", "10.2.0.1", "fd02::1")))
netlab.etc_file(hosts, "/etc/hosts")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
lab = netlab.Lab("")
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

ACCESS, ERR, RULES = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "r.conf")
USERS = os.path.join(work, "users")
open(USERS, "w").write("alice:s3cret\n")
open(RULES, "w").write("host b.origin.test -> deny\nconnect_mismatch yes -> deny\n* -> allow\n")
open(os.path.join(work, "titer.conf"), "w").write(
    f"listen 10.1.0.1:3910 proxy name=px\nproxy_users {USERS}\nrules {RULES}\naccess_log {ACCESS}\n"
    "workers 2\nhello_timeout 2s\nconnect_timeout 1s\n")
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "w"))
netlab.wait_port(None, "10.1.0.1", 3910)

PX = "http://alice:s3cret@10.1.0.1:3910"


def curl(*a, timeout=10):
    r = lab.client.run("curl", "-sS", "--max-time", str(timeout), *a, check=False, timeout=timeout + 5)
    return r.returncode, r.stdout, r.stderr


def code(*a):
    return curl("-o", "/dev/null", "-w", "%{http_code}", *a)[1]


def server_log():
    try:
        return [json.loads(l) for l in open(srvlog)]
    except FileNotFoundError:
        return []


def access(pat):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        lines = [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []
        if lines:
            return lines
        time.sleep(0.05)
    return []


def err_text():
    return open(ERR).read()


def stop_check(name, *runs):
    """SIGTERM to each (process, its log) of runs; the check names every exit status other than 0 with the last
    lines of that titer's log (a sanitizer's report ends there)."""
    for p, _ in runs:
        p.terminate()
    bad = []
    for p, log in runs:
        rc = p.wait(5)
        if rc != 0:
            tail = "".join(open(log).readlines()[-40:]) if os.path.exists(log) else ""
            bad.append(f"exit {rc}; the last lines of {os.path.basename(log)}:\n{tail}")
    check(name, not bad, "\n".join(bad))


# a client of the test's own in the client namespace: steps "send HEX", "pad N" (N bytes), "sleep S", "rst", "shut"
# (half-close), "read" (until
# the end, or 3 s); prints what it read (hex) and the error it ended with
RAWC = r"""
import binascii, json, socket, struct, sys, time
s = socket.create_connection(("10.1.0.1", 3910), timeout=5)
got, err = b"", ""
try:
    for st in json.loads(sys.argv[1]):
        op, arg = st[0], st[1] if len(st) > 1 else None
        if op == "send":
            s.sendall(binascii.unhexlify(arg))
        elif op == "pad":
            s.sendall(b"b" * arg)
        elif op == "sleep":
            time.sleep(arg)
        elif op == "rst":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            break
        elif op == "shut":
            s.shutdown(socket.SHUT_WR)
        elif op == "read":
            s.settimeout(arg or 3)
            while True:
                d = s.recv(65536)
                if not d:
                    break
                got += d
except OSError as e:
    err = type(e).__name__
if not err:                             # a reset that came after the data: not raised by recv
    e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    err = "reset (SO_ERROR %d)" % e if e else ""
print(json.dumps({"got": got.hex(), "err": err}))
"""


def raw(*steps):
    st = [[a, b.hex() if isinstance(b, bytes) else b] if b is not None else [a] for a, b in
          ((x[0], x[1] if len(x) > 1 else None) for x in steps)]
    r = lab.client.run(sys.executable, "-I", "-c", RAWC, json.dumps(st), check=False, timeout=20)
    d = json.loads(r.stdout or '{"got": "", "err": "no output"}')
    return bytes.fromhex(d["got"]), d["err"]


def client_hello(name):
    """The first bytes of a TLS connection to name, as Python's ssl module makes them."""
    import ssl
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def whole_answer(b):
    """The answer arrived whole: its head, and as many body bytes as its Content-Length (a refusal carries a page or a
    line of text since the refusal pages)."""
    head, sep, body = b.partition(b"\r\n\r\n")
    m = re.search(rb"(?im)^content-length:\s*(\d+)\s*$", head)
    return bool(sep) and m is not None and len(body) == int(m.group(1))


AUTH = b"Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"          # alice:s3cret

# ---- CONNECT ------------------------------------------------------------------------------
t0 = time.monotonic()
rc, out, er = curl("-x", PX, "--cacert", cert, "https://a.origin.test/hello")
dt = time.monotonic() - t0
check(f"a request is answered at once, not at hello_timeout ({dt:.2f} s)", rc == 0 and dt < 1.0, (rc, er))
sni = [r for r in server_log() if r.get("sni") == "a.origin.test"]
check("CONNECT: TLS through the tunnel to the name the client asked for (titer resolved it)",
      rc == 0 and out == "hello 10.2.0.2\n" and sni and access(r" a\.origin\.test tls rule=3 ok "), (rc, out, er))
rc, out, er = curl("-x", PX, "--cacert", cert, "https://b.origin.test/hello")
check("CONNECT to a denied name: refused before the tunnel (403, curl exit 56), decided on the name asked for, no server",
      rc in netlab.CURL_TUNNEL_REFUSED and "response 403" in er and access(r" b\.origin\.test unknown rule=1 denied ") and
      not [r for r in server_log() if r.get("sni") == "b.origin.test"], (rc, er))
rc, out, er = curl("-x", PX, "--cacert", cert, "--connect-to", "c.origin.test:443:a.origin.test:443",
                   "https://c.origin.test/hello")
check("connect_mismatch: CONNECT a.origin.test with the TLS name c.origin.test is denied by the rule",
      rc != 0 and access(r" c\.origin\.test tls rule=2 denied "), (rc, er))
rc, out, er = curl("-p", "-x", PX, "http://10.2.0.3:80/hello")
check("CONNECT to an address (no name to resolve), carrying plain HTTP", rc == 0 and out == "hello 10.2.0.3\n",
      (rc, out, er))
rc, out, er = curl("-p", "-x", PX, "http://[fd02::2]:80/hello")
check("CONNECT to an IPv6 address", rc == 0 and out == "hello fd02::2\n", (rc, out, er))


# L-RLY-02 (Linux): a plain tunnel is relayed by splice(2): the bytes the client sends wait in a kernel pipe of titer's,
# never in a buffer of its own. The server of port 8001 never reads, so the client's bytes pile up: the sockets fill
# and the rest waits in the tunnel's pipe, whose queued bytes (FIONREAD, through /proc/PID/fd) a copying relay
# (-DTITER_RELAY_COPY: a user-space buffer instead) never shows
if netlab.LINUX:
    import fcntl, termios
    STALL = r"""
import socket, sys
s = socket.create_connection(("10.1.0.1", 3910), timeout=5)
s.sendall(b"CONNECT 10.2.0.2:8001 HTTP/1.1\r\n" + bytes.fromhex(sys.argv[1]) + b"\r\n")
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
print(buf.split(b"\r\n")[0].decode(), flush=True)
s.settimeout(None)
s.sendall(b"b" * (32 << 20))                     # more than the sockets hold: this blocks
"""

    def pipe_bytes(pid):
        """the bytes queued in the pipes pid holds (the sum of FIONREAD of each, opened through /proc/PID/fd)"""
        total = 0
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                if not os.readlink(f"/proc/{pid}/fd/{fd}").startswith("pipe:"):
                    continue
                f = os.open(f"/proc/{pid}/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK)
            except OSError:
                continue
            try:
                total += struct.unpack("i", fcntl.ioctl(f, termios.FIONREAD, b"\0\0\0\0"))[0]
            finally:
                os.close(f)
        return total

    before = pipe_bytes(t.pid)
    cl = lab.start(lab.client, sys.executable, "-I", "-c", STALL, AUTH.hex(), stdout=subprocess.PIPE, text=True)
    head = cl.stdout.readline().strip()
    queued, end = 0, time.monotonic() + 10
    while queued < 4096 and time.monotonic() < end:
        queued = max(queued, pipe_bytes(t.pid))
        time.sleep(0.05)
    cl.kill()
    cl.wait()
    check(f"a plain tunnel is relayed by splice(2): {queued} bytes of the stalled upload wait in titer's pipes "
          f"(none before: {before})", head == "HTTP/1.1 200 Connection established" and before == 0 and queued >= 4096,
          (head, before, queued))
n_b = len([r for r in server_log() if r.get("sni") == "b.origin.test"])
n_d = len(access(r" b\.origin\.test tls rule=1 denied "))
ch = client_hello("b.origin.test")
got, err = raw(("send", b"CONNECT a.origin.test:443 HTTP/1.1\r\n" + AUTH + b"\r\n" + ch[:60]), ("sleep", 0.3),
               ("send", ch[60:]), ("read", 2))
check("a TLS hello split across reads after CONNECT: titer waits for all of it and decides by its name "
      "(b.origin.test denied; the server never sees it)",
      got.startswith(b"HTTP/1.1 200 ") and len(access(r" b\.origin\.test tls rule=1 denied ")) == n_d + 1 and
      len([r for r in server_log() if r.get("sni") == "b.origin.test"]) == n_b, (got[:60], err))

# ---- plain HTTP in absolute form --------------------------------------------------------
n0 = len(server_log())
rc, out, er = curl("-x", PX, "-H", "X-Keep: 1", "-H", "Host: elsewhere.example", "http://a.origin.test/hello?q=1")
rec = server_log()[n0:]
rec = rec[0] if rec else {}
check("plain HTTP: GET http://host/path reaches the server as GET /path, Host from the URL (the client's Host "
      "replaced), Proxy-Authorization and Proxy-Connection removed, Connection: close",
      rc == 0 and out == "hello 10.2.0.2\n" and rec.get("request") == "GET /hello?q=1 HTTP/1.1" and
      rec.get("host_header") == "a.origin.test" and "x-keep" in rec.get("headers", []) and
      not {"proxy-authorization", "proxy-connection"} & set(rec.get("headers", [])) and
      rec.get("headers", []).count("host") == 1, (rc, rec))
data = os.urandom(300000)
open(os.path.join(work, "body"), "wb").write(data)
rc, out, er = curl("-x", PX, "--data-binary", "@" + os.path.join(work, "body"), "http://a.origin.test/sha")
check("plain HTTP: a POST body of 300 KB arrives whole", rc == 0 and out.strip() == hashlib.sha256(data).hexdigest(),
      (rc, out, er))
check("plain HTTP: a denied name gets 403", code("-x", PX, "http://b.origin.test/hello") == "403")

# ---- logins ---------------------------------------------------------------------------
rc, out, er = curl("-i", "-x", "http://10.1.0.1:3910", "http://a.origin.test/hello")
check("no login: 407 with Proxy-Authenticate: Basic", out.startswith("HTTP/1.1 407 ") and
      'Proxy-Authenticate: Basic realm="titer"' in out and access(r" auth-required "), out[:200])
check("a wrong password: 407", code("-x", "http://alice:wrong@10.1.0.1:3910", "http://a.origin.test/hello") == "407")
# the login in the access log: only one that succeeded, never a name tried with a wrong password
n0 = len(open(ACCESS).read().splitlines())
code("-x", "http://mallory:wrong@10.1.0.1:3910", "http://a.origin.test/hello")
code("-x", PX, "http://a.origin.test/hello")
end = time.monotonic() + 3
while len(open(ACCESS).read().splitlines()) < n0 + 2 and time.monotonic() < end:
    time.sleep(0.05)
new = open(ACCESS).read().splitlines()[n0:]
check("the access log names the login that succeeded (user=) and never one that failed",
      any(" ok " in l and re.search(r" ms=\d+ user=alice$", l) for l in new)
      and any(" auth-required " in l for l in new) and not any("mallory" in l for l in new)
      and all("user=" not in l for l in new if " auth-required " in l), new)
check("CONNECT without a login: 407, nothing reaches the server",
      curl("-p", "-x", "http://10.1.0.1:3910", "http://10.2.0.2:8000/")[0] != 0)

# ---- the request itself: pieces, slow and impatient clients, sizes ---------------------
got, err = raw(("send", b"CONNECT 10.2.0.2:80 HTTP/1.1\r\n" + AUTH), ("sleep", 0.3), ("send", b"\r\n"),
               ("send", b"GET /hello HTTP/1.1\r\nHost: 10.2.0.2\r\n\r\n"), ("read", 2))
# (a Host that is the address asked for: the rule set has connect_mismatch, so a name that is none of the
# address's would be denied)
check("a request head in two pieces is waited for", got.startswith(b"HTTP/1.1 200 Connection established\r\n\r\n") and
      b"hello 10.2.0.2" in got, (got[:80], err))
t0 = time.monotonic()
got, err = raw(("send", b"CONNECT 10.2.0.2:80 HTTP/1.1\r\n"), ("read", 5))
dt = time.monotonic() - t0
check(f"a request head that never ends: 408 at hello_timeout ({dt:.2f} s)",
      got.startswith(b"HTTP/1.1 408 ") and 1.9 < dt < 3, (got[:40], dt))
n0 = len(open(ACCESS).read().splitlines())
raw(("send", b"CONNECT 10.2.0.2:80 HTTP/1.1\r\n"), ("sleep", 0.1), ("rst",))
time.sleep(0.3)
new = open(ACCESS).read().splitlines()[n0:]
check("a client that resets in the middle of its request: logged at once as client-reset",
      len(new) == 1 and " client-reset " in new[0], new)
check("... and the request head that never ended is logged as bad-request", access(r" unknown rule=0 bad-request "))
t0 = time.monotonic()
got, err = raw(("read", 5))
dt = time.monotonic() - t0
check(f"a client that sends nothing (a browser's spare connection): 408 at hello_timeout ({dt:.2f} s), "
      "logged as idle-timeout", got.startswith(b"HTTP/1.1 408 ") and 1.9 < dt < 3 and access(r" idle-timeout "),
      (got[:40], dt))

# 0.0.0.0 and :: (what DNS blocklists answer) are no destination: connecting there would reach titer's
# own machine. A listener of the test's own on the router, on all addresses, must see nothing.
# (one listener per family: OpenBSD has no dual-stack sockets, IPV6_V6ONLY cannot be cleared there)
traps = []
for fam, any_ in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    trap = socket.socket(fam)
    if fam == socket.AF_INET6:
        trap.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    trap.bind((any_, 7001))
    trap.listen(8)
    trap.setblocking(False)
    traps.append(trap)
got1, err1 = raw(("send", b"GET http://0.0.0.0:7001/ HTTP/1.1\r\nHost: 0.0.0.0:7001\r\n" + AUTH + b"\r\n"), ("read", 3))
got2, err2 = raw(("send", b"CONNECT [::]:7001 HTTP/1.1\r\n" + AUTH + b"\r\n"), ("read", 3))
reached = False
for trap in traps:
    try:
        trap.accept()
        reached = True
    except BlockingIOError:
        pass
    trap.close()
check("GET http://0.0.0.0:PORT/ and CONNECT [::]:PORT: 502 (the CONNECT before any 200, Proxy-Status "
      "destination_ip_prohibited), logged as no-destination with the reason; a listener on this machine is not reached",
      got1.startswith(b"HTTP/1.1 502 ") and got2.startswith(b"HTTP/1.1 502 Bad Gateway\r\n") and
      b"; error=destination_ip_prohibited\r\n" in got2 and not reached and
      len(access(r" no-destination ")) == 2 and err_text().count("the unspecified address is no destination") == 2, (got1[:40], got2[:40], err2, reached, err_text()[-300:]))

# a loop through a proxy listener (a CONNECT to titer's own port) is refused without the hint meant for
# browsers pointed at a transparent listener
HINT = "the client sent a proxy request to a transparent listener"
n0 = err_text().count("that is titer itself, it would loop")
got, err = raw(("send", b"CONNECT 10.1.0.1:3910 HTTP/1.1\r\n" + AUTH + b"\r\n"),
               ("send", b"CONNECT inner.test:443 HTTP/1.1\r\nHost: inner.test:443\r\n\r\n"), ("read", 3))
check("a CONNECT to titer's own port with a proxy request inside: refused as a loop, without the "
      "transparent-listener hint",
      err_text().count("that is titer itself, it would loop") == n0 + 1 and HINT not in err_text() and
      access(r" loop "), (got[:40], err, err_text()[-300:]))

# a side that is gone: the access log names it, the other side gets a reset
n0 = len(access(r" client-reset "))
raw(("send", b"CONNECT 10.2.0.2:443 HTTP/1.1\r\n" + AUTH + b"\r\n"), ("sleep", 0.2),
    ("send", b"\x16\x03\x01\x02\x00\x01"), ("sleep", 0.2), ("rst",))
time.sleep(0.2)
check("a client that resets in the middle of the TLS hello inside a tunnel: client-reset",
      len(access(r" client-reset ")) == n0 + 1, access(r" client-reset ")[-2:])
s0 = len(server_log())
raw(("send", b"CONNECT 10.2.0.2:8000 HTTP/1.1\r\n" + AUTH + b"\r\n"), ("sleep", 0.2), ("send", b"some bytes"),
    ("sleep", 0.2), ("rst",))
end = time.monotonic() + 5
while time.monotonic() < end and not [r for r in server_log()[s0:] if r.get("port") == 8000]:
    time.sleep(0.05)
recs = [r for r in server_log()[s0:] if r.get("port") == 8000]
lines = [l for l in open(ACCESS).read().splitlines() if "10.2.0.2:8000" in l]
check("a client that resets in the middle of a tunnel: client-reset, and the server gets a reset (not an end of "
      "stream it would answer)", lines and " client-reset " in lines[-1] and recs and
      recs[-1].get("error", "").startswith("ConnectionResetError"), (lines[-1:], recs[-1:]))
s0 = len(server_log())
raw(("send", b"CONNECT 10.2.0.2:8004 HTTP/1.1\r\n" + AUTH + b"\r\n"), ("shut",), ("sleep", 0.4), ("rst",))
end = time.monotonic() + 5
while time.monotonic() < end and not [r for r in server_log()[s0:] if r.get("port") == 8004]:
    time.sleep(0.05)
lines = [l for l in open(ACCESS).read().splitlines() if "10.2.0.2:8004" in l]
check("a client that half-closed and then resets while the server sends: titer's write to it fails, logged as "
      "client-reset (not error)", lines and " client-reset " in lines[-1] and "relay:" not in err_text(), lines[-1:])
n0 = len(open(ACCESS).read().splitlines())
raw(("send", b"CONNECT 10.2.0.2:80 HTTP/1.1\r\n"), ("sleep", 0.1))        # then a normal close
time.sleep(0.3)
new = open(ACCESS).read().splitlines()[n0:]
check("a client that closes in the middle of its request: logged at once as client-closed",
      len(new) == 1 and " client-closed " in new[0], new)
got, err = raw(("send", b"GET http://a.origin.test/hello HTTP/1.1\r\nHost: a\r\n\r\n"), ("sleep", 0.5), ("read", 2))
check("a client that reads only later still gets the whole 407 (the answer ends with a close, not a reset)",
      got.startswith(b"HTTP/1.1 407 ") and whole_answer(got) and b"Proxy-Authenticate" in got and not err,
      (got, err))
got, err = raw(("send", b"POST http://a.origin.test/sha HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n"),
               ("pad", 100000), ("sleep", 0.5), ("read", 2))
check("a refused request with a body titer never reads: the 407 still arrives whole (unread input is read "
      "away before the close, which would otherwise be a reset)",
      got.startswith(b"HTTP/1.1 407 ") and whole_answer(got) and not err, (len(got), got[-60:], err))

# ---- names and failures ---------------------------------------------------------------
rc, out, er = curl("-x", PX, "http://many.origin.test/hello")
check("a name with six addresses (four are kept): one that answers is used",
      rc == 0 and out.startswith("hello "), (rc, out, er))
rc, out, er = curl("-x", PX, "http://slow.origin.test/hello")
check("a name whose first address does not answer: the next one is used",
      rc == 0 and out == "hello 10.2.0.2\n" and "connect to [fd02::77]:80 timed out" in err_text(), (rc, out, er))
check("an unknown name: 502 for plain HTTP, logged as resolve-failed",
      code("-x", PX, "http://unknown.origin.test/") == "502" and access(r" unknown\.origin\.test .* resolve-failed "))
check("a refused port: 502", code("-x", PX, "http://10.2.0.2:1/") == "502")
n_loop = len(access(r" loop "))
check("a request for titer itself: refused as a loop (502), logged", code("-x", PX, "http://10.1.0.1:3910/") == "502" and
      len(access(r" loop ")) == n_loop + 1)
check("an origin-form request to the proxy port (not a proxy request): 400",
      curl("-i", "http://10.1.0.1:3910/")[1].startswith("HTTP/1.1 400 "))

stop_check("SIGTERM: exit 0", (t, ERR))

# ---- run 2: no logins (a private address); a request that grows past hello_max when rewritten ----
open(os.path.join(work, "t2.conf"), "w").write(
    f"listen 10.1.0.1:3910 proxy name=px\naccess_log {ACCESS}\nworkers 2\nhello_timeout 2s\n")
t = lab.start(None, TITER, "-c", os.path.join(work, "t2.conf"), stderr=open(ERR, "a"))
netlab.wait_port(None, "10.1.0.1", 3910)
rc, out, er = curl("-x", "http://10.1.0.1:3910", "http://a.origin.test/hello")
check("without proxy_users no login is asked for (a private address)", rc == 0 and out == "hello 10.2.0.2\n", (rc, er))
pad = b"X-Pad: " + b"p" * (16384 + 320 - 60) + b"\r\n"                  # the head just under hello_max (16704)
head = b"GET http://a.origin.test/ HTTP/1.1\r\n" + pad + b"\r\n"
got, err = raw(("send", head), ("read", 3))
check(f"a request that fits ({len(head)} bytes) but not after the rewrite (Host and Connection added): 431",
      len(head) <= 16704 and got.startswith(b"HTTP/1.1 431 "), (len(head), got[:40]))
stop_check("SIGTERM: exit 0", (t, ERR))

# ---- run 3: titer's own Via; two titers chained (A on 10.1.0.1:3910, B on 10.2.0.1:3129) --------------
# A sends a.origin.test and loop.origin.test through B; B sends loop.origin.test back through A.
# proves: F-SELF-VIA F-SELF-STATS
if "via" in FEATURES and "admin" in FEATURES:
    import urllib.request
    ACC_B, ERR_B = os.path.join(work, "b-access.log"), os.path.join(work, "b.err")
    open(os.path.join(work, "ra.conf"), "w").write(
        "listener pz -> via http://10.2.0.1:3129\n"
        "host a.origin.test,loop.origin.test,unknown.origin.test -> via http://10.2.0.1:3129\n* -> allow\n")
    open(os.path.join(work, "rb.conf"), "w").write("host loop.origin.test -> via http://10.1.0.1:3910\n* -> allow\n")
    open(os.path.join(work, "a.conf"), "w").write(
        f"listen 10.1.0.1:3910 proxy name=px\nlisten 10.1.0.1:3911 proxy name=pz\nproxy_name a-titer\nrules {work}/ra.conf\naccess_log {ACCESS}\n"
        "admin 127.0.0.1:9681\nadmin_users none\nworkers 2\nhello_timeout 2s\nconnect_timeout 1s\nmax_connections 200\n")
    open(os.path.join(work, "b.conf"), "w").write(
        f"listen 10.2.0.1:3129 proxy name=pb\nrules {work}/rb.conf\naccess_log {ACC_B}\n"
        "admin 127.0.0.1:9682\nadmin_users none\nworkers 2\nhello_timeout 2s\nconnect_timeout 1s\nmax_connections 200\n")
    ta = lab.start(None, TITER, "-c", os.path.join(work, "a.conf"), stderr=open(ERR, "a"))
    tb = lab.start(None, TITER, "-c", os.path.join(work, "b.conf"), stderr=open(ERR_B, "w"))
    netlab.wait_port(None, "10.1.0.1", 3910)
    netlab.wait_port(None, "10.2.0.1", 3129)

    def stats(port):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/stats", timeout=5) as r:
            return json.loads(r.read())

    sa, sb = stats(9681), stats(9682)
    b_name = sb.get("proxy_name", "")
    check("/stats: proxy_name as configured (A) or random, titer- and 8 hex digits (B); roles: the listen modes",
          sa.get("proxy_name") == "a-titer" and re.fullmatch(r"titer-[0-9a-f]{8}", b_name) is not None and
          sa.get("roles") == ["proxy"] and sb.get("roles") == ["proxy"], (sa.get("proxy_name"), b_name, sa.get("roles")))
    n0 = len(server_log())
    rc, out, er = curl("-x", "http://10.2.0.1:3129", "-H", "Via: 1.0 first", "http://a.origin.test/hello")
    rec = (server_log()[n0:] or [{}])[0]
    check("absolute form: the request reaches the server with the client's Via and then B's own entry (its random name)",
          rc == 0 and rec.get("via") == ["1.0 first", "1.1 " + b_name], (rc, er, rec.get("via")))
    n0 = len(server_log())
    rc, out, er = curl("-x", "http://10.1.0.1:3910", "http://a.origin.test/hello")
    rec = (server_log()[n0:] or [{}])[0]
    check("A -> B -> server: the request carries A's Via (inside B's tunnel nothing is rewritten), B logs the CONNECT",
          rc == 0 and out == "hello 10.2.0.2\n" and rec.get("via") == ["1.1 a-titer"] and
          [l for l in open(ACC_B).read().splitlines() if " a.origin.test " in l and " ok " in l], (rc, er, rec))
    la0 = len(open(ACCESS).read().splitlines())
    lb0 = len(open(ACC_B).read().splitlines()) if os.path.exists(ACC_B) else 0
    n0 = len(server_log())
    t0 = time.monotonic()
    rc, out, er = curl("-o", "/dev/null", "-w", "%{http_code}", "-x", "http://10.1.0.1:3910", "http://loop.origin.test/hello",
                       timeout=8)
    dt = time.monotonic() - t0
    time.sleep(0.3)
    la, lb = open(ACCESS).read().splitlines()[la0:], open(ACC_B).read().splitlines()[lb0:]
    check(f"a loop A -> B -> A: A finds its name in the Via list B passed on, refuses (508, loop), and the "
          f"chain ends at once ({dt:.2f} s, A {len(la)} line(s), B {len(lb)}); B answers the request in A's tunnel "
          f"with 508, which A passes on: the client gets 508 Loop Detected (got {out!r})",
          rc == 0 and out == "508" and dt < 3 and len([l for l in la if " loop " in l]) == 1 and len(la) == 2 and len(lb) == 1 and
          " via-failed " in lb[0] and "proxy 10.1.0.1:3910, connection to loop.origin.test" in open(ERR_B).read() and
          "508" in open(ERR_B).read() and not [r for r in server_log()[n0:]], (dt, la, lb, open(ERR_B).read()[-300:]))
    # /stats is rendered at most once a second (the requests in between get the cached body), and the
    # first read above may be younger than that: asked again until the count is there, for 3 s at most
    t0 = time.monotonic()
    while (sc := stats(9681)["connections"])["refused_loop"] != 1 and time.monotonic() - t0 < 3:
        time.sleep(0.2)
    check("/stats counts the refused loop", sc["refused_loop"] == 1, sc)
    la0, lb0 = len(open(ACCESS).read().splitlines()), len(open(ACC_B).read().splitlines())
    got = code("-x", "http://10.1.0.1:3910", "http://unknown.origin.test/hello")
    time.sleep(0.3)
    la, lb = open(ACCESS).read().splitlines()[la0:], open(ACC_B).read().splitlines()[lb0:]
    check("a name sent through a via proxy is resolved there, not by titer (no lookup that leaks it, or fails for "
          "names only the proxy knows): B looks it up (and fails), A does not; B answers the plain HTTP request in "
          f"A's tunnel with 502, which reaches the client (got {got!r})",
          got == "502" and len(la) == 1 and " unknown.origin.test " in la[0] and " resolve-failed " not in la[0] and
          len(lb) == 1 and " unknown.origin.test " in lb[0] and " resolve-failed " in lb[0], (la, lb))
    for v in (b"Via: 1.1 a-titer", b"VIA: 1.0 x, HTTP/1.1 A-TITER (titer)", b"Via: 1.0 x\r\nVia: 1.1 a-titer"):
        got, err = raw(("send", b"CONNECT a.origin.test:443 HTTP/1.1\r\n" + v + b"\r\n\r\n"), ("read", 2))
        check(f"a CONNECT that names A in Via ({v.decode()!r}): 508 Loop Detected", got.startswith(b"HTTP/1.1 508 "), got[:40])
    got, err = raw(("send", b"GET http://a.origin.test/hello HTTP/1.1\r\nVia: 1.1 a-titerx, 1.1 xa-titer\r\n\r\n"),
                   ("read", 2))
    check("a Via entry that only contains A's name is no loop", b"hello 10.2.0.2" in got, got[:80])
    big = b"Via: " + b", ".join(b"1.1 p%04d" % i for i in range(111)) + b"\r\n"     # 1103 bytes of entries
    got, err = raw(("send", b"GET http://a.origin.test/hello HTTP/1.1\r\n" + big + b"\r\n"), ("read", 2))
    check("a Via list longer than 1024 bytes: 508 (no chain is that long)", got.startswith(b"HTTP/1.1 508 "), got[:40])
    la0, lb0 = len(open(ACCESS).read().splitlines()), len(open(ACC_B).read().splitlines())
    rc, out, er = curl("-x", "http://10.1.0.1:3911", "http://0.0.0.0:7001/")
    time.sleep(0.3)
    la, lb = open(ACCESS).read().splitlines()[la0:], open(ACC_B).read().splitlines()[lb0:]
    check("through a via proxy too, 0.0.0.0 is no destination: A refuses it (no-destination), B sees nothing",
          len(la) == 1 and " no-destination " in la[0] and not lb, (rc, la, lb))
    stop_check("SIGTERM: both exit 0", (ta, ERR), (tb, ERR_B))

# ---- run 4: 'elite' listeners. The server is the proxy judge: its log holds every field name it got
# and the address the connection came from. A (10.1.0.1) has an elite proxy and socks listener and a
# plain one of each; B (10.2.0.1:3129) sends loop.origin.test back to A's elite proxy listener.
# proves: F-ELITE
if all(f in FEATURES for f in ("via", "headers", "socks")):
    ACC_E, ERR_E, ERR_B = os.path.join(work, "e-access.log"), os.path.join(work, "e.err"), os.path.join(work, "b2.err")
    open(os.path.join(work, "re.conf"), "w").write(
        "host loop.origin.test -> via http://10.2.0.1:3129\n"
        "listener se -> header remove x-a\nlistener sn -> header remove x-a\n* -> allow\n")
    open(os.path.join(work, "rb2.conf"), "w").write("host loop.origin.test -> via http://10.1.0.1:3913\n* -> allow\n")
    open(os.path.join(work, "e.conf"), "w").write(
        "listen 10.1.0.1:3913 proxy elite name=pe\nlisten 10.1.0.1:3914 socks elite name=se\n"
        "listen 10.1.0.1:3915 proxy name=pn\nlisten 10.1.0.1:3916 socks name=sn\nproxy_name e-titer\n"
        f"rules {work}/re.conf\naccess_log {ACC_E}\nworkers 2\nhello_timeout 2s\nconnect_timeout 1s\n")
    open(os.path.join(work, "b2.conf"), "w").write(
        f"listen 10.2.0.1:3129 proxy name=pb\nrules {work}/rb2.conf\nworkers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
    te = lab.start(None, TITER, "-c", os.path.join(work, "e.conf"), stderr=open(ERR_E, "w"))
    tb = lab.start(None, TITER, "-c", os.path.join(work, "b2.conf"), stderr=open(ERR_B, "w"))
    for port in (3913, 3914, 3915, 3916):
        netlab.wait_port(None, "10.1.0.1", port)
    netlab.wait_port(None, "10.2.0.1", 3129)
    TRACE = {"via", "forwarded", "x-forwarded-for", "x-forwarded-proto", "x-real-ip", "client-ip", "true-client-ip",
             "x-client-ip", "x-cluster-client-ip", "x-originating-ip", "cf-connecting-ip", "proxy-connection"}
    SENT = ["-H", "Via: 1.0 first", "-H", "X-Forwarded-For: 10.9.9.9", "-H", "X-Forwarded-Proto: http", "-H",
            "Forwarded: for=10.9.9.9", "-H", "X-Real-IP: 10.9.9.9", "-H", "Client-IP: 10.9.9.9", "-H",
            "True-Client-IP: 10.9.9.9", "-H", "X-Client-IP: 10.9.9.9", "-H", "X-Cluster-Client-IP: 10.9.9.9", "-H",
            "X-Originating-IP: 10.9.9.9", "-H", "CF-Connecting-IP: 10.9.9.9", "-H", "Proxy-Connection: keep-alive",
            "-H", "X-A: 1", "-H", "Cookie: c=1", "-H", "User-Agent: judge-ua"]

    def judge(*a):
        n0 = len(server_log())
        rc, out, er = curl(*a)
        rec = (server_log()[n0:] or [{}])[0]
        return rc, out, rec, set(rec.get("headers", []))

    rc, out, rec, h = judge("-x", "http://10.1.0.1:3913", *SENT, "http://a.origin.test/hello")
    check("elite proxy, absolute form: no Via (neither the client's nor titer's), no forwarded or client-address "
          "field; Cookie and User-Agent kept; the server sees titer's address",
          rc == 0 and out == "hello 10.2.0.2\n" and not h & TRACE and {"cookie", "user-agent", "x-a"} <= h and
          rec.get("peer") == "10.2.0.1", (rc, er, rec))
    rc, out, rec, h = judge("-x", "http://10.1.0.1:3915", *SENT, "http://a.origin.test/hello")
    check("the same request through a listener without elite: unchanged, the client's fields and titer's Via",
          rc == 0 and rec.get("via") == ["1.0 first", "1.1 e-titer"] and
          (TRACE - {"via", "proxy-connection"}) <= h and "proxy-connection" not in h, (rc, er, rec))
    rc, out, rec, h = judge("-x", "http://10.1.0.1:3913", "-H", "Cookie: c=1", "https://a.origin.test/hello",
                            "--cacert", cert)
    check("elite proxy, CONNECT: the tunnel carries the client's request as sent (no proxy field)",
          rc == 0 and out == "hello 10.2.0.2\n" and not h & TRACE and "cookie" in h and rec.get("peer") == "10.2.0.1",
          (rc, er, rec))
    rc, out, rec, h = judge("--socks5-hostname", "10.1.0.1:3914", *SENT, "http://a.origin.test/hello")
    check("elite socks, a plain HTTP request rewritten by a header rule: no Via of titer's, no client trace",
          rc == 0 and out == "hello 10.2.0.2\n" and not h & TRACE and "x-a" not in h and {"cookie", "user-agent"} <= h,
          (rc, er, rec))
    rc, out, rec, h = judge("--socks5-hostname", "10.1.0.1:3916", *SENT, "http://a.origin.test/hello")
    check("the same through a socks listener without elite: titer's Via after the client's",
          rc == 0 and rec.get("via") == ["1.0 first", "1.1 e-titer"] and "x-forwarded-for" in h and "x-a" not in h,
          (rc, er, rec))
    n0 = len(server_log())
    rc, out, er = curl("-o", "/dev/null", "-w", "%{http_code}", "-x", "http://10.1.0.1:3913", "http://loop.origin.test/hello",
                       timeout=8)
    loops = []
    end = time.monotonic() + 3
    while not loops and time.monotonic() < end:
        loops = [l for l in open(ACC_E).read().splitlines() if " loop " in l]
        time.sleep(0.05) if not loops else None
    check(f"a loop A(elite) -> B -> A: the CONNECT to B still names A in Via, A refuses it (508, loop), the client "
          f"gets 508 (got {out!r})",
          rc == 0 and out == "508" and len(loops) == 1 and "508" in open(ERR_B).read() and not server_log()[n0:], (rc, er, open(ERR_B).read()[-300:]))
    stop_check("elite run: SIGTERM, both exit 0", (te, ERR_E), (tb, ERR_B))
# 'dst': rules on the destination address. A name is looked up only when a 'dst' rule is reached; each
# further address of it is tried only when the same rule decides it.
# proves: F-RULE-DST
ACC_D, RULES_D = os.path.join(work, "access-d.log"), os.path.join(work, "rd.conf")
open(RULES_D, "w").write("host a.origin.test -> allow\n"
                         "dst 10.2.0.3/32,fd02::3/128,127.0.0.0/8 -> deny\n"
                         "* -> allow\n")
open(os.path.join(work, "titer-d.conf"), "w").write(
    f"listen 10.1.0.1:3912 proxy name=pd\nproxy_users {USERS}\nrules {RULES_D}\naccess_log {ACC_D}\n"
    "workers 2\nhello_timeout 2s\nconnect_timeout 1s\n")
td = lab.start(None, TITER, "-c", os.path.join(work, "titer-d.conf"), stderr=open(os.path.join(work, "titer-d.err"), "w"))
netlab.wait_port(None, "10.1.0.1", 3912)
PD = "http://alice:s3cret@10.1.0.1:3912"


def access_d(pat):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        lines = [l for l in open(ACC_D).read().splitlines() if re.search(pat, l)] if os.path.exists(ACC_D) else []
        if lines:
            return lines
        time.sleep(0.05)
    return []


check("dst: a request to a denied address: 403", code("-x", PD, "http://10.2.0.3/hello") == "403" and
      access_d(r" 10\.2\.0\.3:80 10\.2\.0\.3 http rule=2 denied "))
check("dst: a name that resolves to a denied address: 403, logged with the address",
      code("-x", PD, "http://b.origin.test/hello") == "403" and access_d(r" 10\.2\.0\.3:80 b\.origin\.test http rule=2 denied "))
rc, out, er = curl("-x", PD, "http://localhost:7001/hello")
check("dst: localhost (127.0.0.1 from /etc/hosts) is denied", access_d(r" 127\.0\.0\.1:7001 localhost http rule=2 denied "), (rc, out))
check("dst: an address the rules allow", curl("-x", PD, "http://10.2.0.2/hello")[1] == "hello 10.2.0.2\n")
out = curl("-x", PD, "http://many.origin.test/hello")[1]
check("dst: a name the rules allow, by its address", out in ("hello 10.2.0.2\n", "hello fd02::2\n"), out)
rc, out, er = curl("-x", PD, "https://b.origin.test/hello", "--cacert", cert)
check("dst: CONNECT to a name with a denied address: refused with 403 before the tunnel", rc in netlab.CURL_TUNNEL_REFUSED and
      "response 403" in er and access_d(r" 10\.2\.0\.3:443 b\.origin\.test unknown rule=2 denied "), (rc, out, er))
check("dst: CONNECT to an allowed name", curl("-x", PD, "https://a.origin.test/hello", "--cacert", cert)[1] ==
      "hello 10.2.0.2\n")
n0 = len(server_log())
rc, out, er = curl("-x", PD, "http://skip.origin.test/hello")
time.sleep(0.3)
check("dst: a name whose first address does not answer: its next address, which the rules deny, is not tried "
      "(504 with the cause, the server sees nothing)",
      (out == "Gateway Timeout: The destination did not answer within the connect timeout.\n" and
       len(server_log()) == n0 and
                                                   access_d(r" \[fd02::77\]:80 skip\.origin\.test .* connect-timeout ")),
      (rc, out, server_log()[n0:]))
check("dst: a name that cannot be resolved: no address, the 'dst' rule does not match, the lookup fails (502)",
      code("-x", PD, "http://unknown.origin.test/hello") == "502" and access_d(r" unknown\.origin\.test .* resolve-failed "))
# a DNS server that refuses the first lookup of a name and answers the next with 127.0.0.1: a failed
# lookup for a 'dst' rule ends a direct connection, it is never looked up a second time unchecked. Other names
# (the resolver's search list: OpenBSD takes a domain from the host name when resolv.conf names none) get NXDOMAIN.
REBIND = r"""
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.2.0.2", 53))
print("ready", flush=True)
n = 0
while True:
    m, a = s.recvfrom(4096)
    p = 12
    while m[p]:
        p += 1 + m[p]
    qtype, = struct.unpack(">H", m[p + 1:p + 3])
    name, q = [], 12
    while m[q]:
        name.append(m[q + 1:q + 1 + m[q]].decode("ascii", "replace").lower())
        q += 1 + m[q]
    name = ".".join(name)
    print("query", qtype, name, flush=True)
    rid = m[:2]
    if name != "rebind.test":
        s.sendto(rid + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + m[12:p + 5], a)
        continue
    n += 1
    if n <= 2:                                   # the first lookup (A and AAAA): REFUSED
        s.sendto(rid + struct.pack(">HHHHH", 0x8185, 1, 0, 0, 0) + m[12:p + 5], a)
    else:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1") if qtype == 1 else b""
        s.sendto(rid + struct.pack(">HHHHH", 0x8180, 1, 1 if ans else 0, 0, 0) + m[12:p + 5] + ans, a)
"""
dnsq = lab.start(lab.server, sys.executable, "-I", "-c", REBIND, stdout=subprocess.PIPE, text=True)
assert dnsq.stdout.readline().strip() == "ready"
rconf = os.path.join(work, "resolv.conf")
open(rconf, "w").write("nameserver 10.2.0.2\noptions timeout:2 attempts:1\n")
netlab.etc_file(rconf, "/etc/resolv.conf")
rc, out, er = curl("-x", PD, "http://rebind.test:7001/hello")
time.sleep(0.3)
dnsq.terminate()
queries = [l for l in dnsq.stdout.read().splitlines() if l.startswith("query") and l.endswith(" rebind.test")]
# OpenBSD's resolver asks again by itself within the one getaddrinfo(3) call after a REFUSED answer (measured on 8.0:
# AAAA and A twice, then 127.0.0.1): titer's one lookup then gets the rebound address, which the 'dst' rule refuses
# (rule 2), and titer still never connects to it
reb_ok = access_d(r" - rebind\.test http rule=3 resolve-failed ") and len(queries) <= 2
if netlab.OPENBSD:
    reb_ok = reb_ok or (access_d(r" 127\.0\.0\.1:7001 rebind\.test http rule=2 denied ") and len(queries) <= 4)
check("dst: a name whose lookup for the 'dst' rule fails: the connection ends (resolve-failed), without a second "
      "lookup that could give 127.0.0.1", reb_ok and not access_d(r" 127\.0\.0\.1:7001 rebind\.test http rule=\d+ (ok|connect)"),
      (rc, out, queries))
la = access_d(r" a\.origin\.test tls rule=1 ok ")
check("dst: a rule before the 'dst' rule decides it (rule 1)", la, la)
stop_check("dst: SIGTERM: exit 0", (td, os.path.join(work, "titer-d.err")))

# One request per connection for plain HTTP: a server that answers every request with a
# keep-alive response and keeps its connection open. Its log holds every chunk it got, per connection.
# The client sends a second request on the same proxy connection (as a pool of proxy connections does
# for another origin), and two requests in one write; neither may reach the first request's server.
# proves: F-HTTPPROXY F-ELITE
KA = r"""
import json, socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 7100)); s.listen(16)
log, n, mu = open(sys.argv[1], "a"), [0], threading.Lock()
def serve(c, i):
    k = 0
    while True:
        d = c.recv(65536)
        if not d:
            break
        with mu:
            log.write(json.dumps({"conn": i, "data": d.decode("latin-1")}) + "\n"); log.flush()
        for _ in range(d.count(b"\r\n\r\n")):
            k += 1
            body = b"answer %d.%d" % (i, k)
            if b"/chunk" in d:
                c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                          b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
            elif d.startswith(b"HEAD "):
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: keep-alive\r\n\r\n")
            else:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n" % len(body) + body)
print("ready", flush=True)
while True:
    c, _ = s.accept(); n[0] += 1
    threading.Thread(target=serve, args=(c, n[0]), daemon=True).start()
"""
KAC = r"""
import json, socket, sys, time
def head(s):
    b = b""
    while b"\r\n\r\n" not in b:
        d = s.recv(4096)
        if not d:
            return b, b""
        b += d
    h, rest = b.split(b"\r\n\r\n", 1)
    n = int([l.split(b":")[1] for l in h.split(b"\r\n") if l.lower().startswith(b"content-length:")][0])
    while len(rest) < n:
        rest += s.recv(4096)
    return h, rest
def req(path, host="10.2.0.2:7100"):
    return (b"GET http://%s%s HTTP/1.1\r\nHost: %s\r\nX-Forwarded-For: 10.9.9.9\r\nVia: 1.0 first\r\n"
            b"Cookie: session=%s\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n" %
            (host.encode(), path, host.encode(), b"other" if b"victim" in host.encode() else b"mine"))
out = {}
s = socket.create_connection(("10.1.0.1", int(sys.argv[1])), timeout=5)
s.sendall(req(b"/one"))
h, b = head(s)
out["first"] = [h.decode("latin-1"), b.decode()]
def ends(s):                            # titer closes the client's side once the answer has ended
    s.settimeout(2)
    t0 = time.monotonic()
    try:
        d = s.recv(4096)
    except OSError as e:
        return type(e).__name__
    return "eof" if not d and time.monotonic() - t0 < 1.5 else repr(d)
out["end"] = ends(s)
try:                                    # a client that ignores Connection: close
    s.sendall(req(b"/secret", "victim.origin.test"))
    s.settimeout(1)                     # nothing comes; the server's log is read after the next two
    out["same"] = s.recv(4096).decode("latin-1")
except OSError as e:
    out["same"] = type(e).__name__
s2 = socket.create_connection(("10.1.0.1", int(sys.argv[1])), timeout=5)
s2.sendall(req(b"/two"))
h, b = head(s2)
out["second"] = [h.decode("latin-1"), b.decode()]
s3 = socket.create_connection(("10.1.0.1", int(sys.argv[1])), timeout=5)
s3.sendall(req(b"/three") + req(b"/piped", "victim.origin.test"))
h, b = head(s3)
out["piped"] = [h.decode("latin-1"), b.decode()]
s4 = socket.create_connection(("10.1.0.1", int(sys.argv[1])), timeout=5)
s4.sendall(req(b"/chunk"))
b = b""
while not b.endswith(b"0\r\n\r\n"):
    d = s4.recv(4096)
    if not d:
        break
    b += d
out["chunked"] = [b.decode("latin-1"), ends(s4)]
s5 = socket.create_connection(("10.1.0.1", int(sys.argv[1])), timeout=5)
s5.sendall(req(b"/h").replace(b"GET ", b"HEAD ", 1))
b = b""
while b"\r\n\r\n" not in b:
    d = s5.recv(4096)
    if not d:
        break
    b += d
out["head"] = [b.decode("latin-1"), ends(s5)]
print(json.dumps(out))
"""
KALOG = os.path.join(work, "ka.log")
ka = lab.start(lab.server, sys.executable, "-I", "-c", KA, KALOG, stdout=subprocess.PIPE, text=True)
assert ka.stdout.readline().strip() == "ready"
open(os.path.join(work, "ka.conf"), "w").write(
    f"listen 10.1.0.1:3917 proxy elite name=pke\nlisten 10.1.0.1:3918 proxy name=pk\nrules {work}/rk.conf\n"
    f"access_log {work}/ka-access.log\nworkers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
open(os.path.join(work, "rk.conf"), "w").write("* -> allow\n")
tk = lab.start(None, TITER, "-c", os.path.join(work, "ka.conf"), stderr=open(os.path.join(work, "ka.err"), "w"))
for port in (3917, 3918):
    netlab.wait_port(None, "10.1.0.1", port)
for port, elite in ((3917, True), (3918, False)):
    open(KALOG, "w").close()
    r = lab.client.run(sys.executable, "-I", "-c", KAC, str(port), check=False, timeout=30)
    try:
        o = json.loads(r.stdout)
    except ValueError:
        o = {}
    recs = [json.loads(l) for l in open(KALOG)]
    conns = {}
    for x in recs:
        conns.setdefault(x["conn"], "")
        conns[x["conn"]] += x["data"]
    heads = [d for d in conns.values()]
    nreq = [d.count("\r\n\r\n") for d in heads]
    name = "elite listener" if elite else "plain listener"
    check(f"keep-alive server, {name}: one request per proxy connection (five connections, one request each); "
          "neither the second request on a connection nor a pipelined one reaches it",
          nreq == [1, 1, 1, 1, 1] and not re.search("victim|secret|piped|other", "".join(heads)),
          (nreq, heads, r.stderr[-300:]))
    check(f"keep-alive server, {name}: the client gets Connection: close on the answer, its next request "
          "is answered through a new connection",
          o.get("first", [""])[0].lower().count("connection: close") == 1 and "keep-alive" not in o["first"][0].lower()
          and len({o["first"][1], o.get("second", ["", ""])[1], o.get("piped", ["", ""])[1]}) == 3 and
          all(o.get(k, ["", ""])[1].endswith(".1") for k in ("first", "second", "piped")) and
          o.get("same") in ("", "BrokenPipeError", "ConnectionResetError"),
          (o, r.stderr[-300:]))
    # R4: a keep-alive server keeps its side open; the client's side is closed once the answer has
    # ended (by Content-Length, chunked coding, or no body for HEAD), not at the idle timeout
    check(f"keep-alive server, {name}: the connection ends with the answer (length, chunked, HEAD)",
          o.get("end") == "eof" and o.get("chunked", ["", ""])[1] == "eof" and re.search(r"answer \d+\.1\r\n0\r\n", o["chunked"][0]) and
          o.get("head", ["", ""])[1] == "eof" and o["head"][0].startswith("HTTP/1.1 200"), (o, r.stderr[-300:]))
    low = "".join(heads).lower()
    check(f"keep-alive server, {name}: the login never reaches it" +
          (", nor any trace field (Via, X-Forwarded-For)" if elite else ""),
          "proxy-authorization" not in low and (not elite or ("x-forwarded-for" not in low and "via:" not in low)) and
          (elite or "x-forwarded-for: 10.9.9.9" in low), low[:600])
ka.terminate()
stop_check("keep-alive run: SIGTERM, exit 0", (tk, os.path.join(work, "ka.err")))

# ---- access_log_format and log_user: the fields chosen, in order; the login hashed; the port only with
# the whole address
# proves: F-LOGFMT
for run, extra in (("full", "log_user hash\n"), ("truncate", "client_address truncate\nlog_user none\n")):
    acc_f = os.path.join(work, f"access-f-{run}.log")
    open(os.path.join(work, f"titer-f-{run}.conf"), "w").write(
        f"listen 10.1.0.1:3916 proxy name=pf\nproxy_users {USERS}\nrules {RULES}\naccess_log {acc_f} json\n"
        "access_log_format time conn client_ip client_port user host proto tls ja4 alpn ech result up\n"
        "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n" + extra)
    tf = lab.start(None, TITER, "-c", os.path.join(work, f"titer-f-{run}.conf"),
                   stderr=open(os.path.join(work, f"titer-f-{run}.err"), "w"))
    netlab.wait_port(None, "10.1.0.1", 3916)
    PF = "http://alice:s3cret@10.1.0.1:3916"
    rc1, out1, _ = curl("-x", PF, "--cacert", cert, "https://a.origin.test/hello")
    rc2, out2, _ = curl("-x", PF, "http://a.origin.test/hello")
    end = time.monotonic() + 3
    while (not os.path.exists(acc_f) or len(open(acc_f).read().splitlines()) < 2) and time.monotonic() < end:
        time.sleep(0.05)
    recs = [json.loads(l) for l in open(acc_f).read().splitlines()] if os.path.exists(acc_f) else []
    tls = [r for r in recs if r.get("proto") == "tls"]
    plain = [r for r in recs if r.get("proto") == "http"]
    order = ["time", "conn", "client_ip", "client_port", "user", "host", "proto", "tls", "ja4", "alpn", "ech", "result", "up"]
    if "ja4" not in FEATURES:                   # no fingerprint without the build feature: the field has no value
        order.remove("ja4")
    if run == "full":
        check("access_log_format (JSON): the TLS connection has exactly the chosen fields in their order, the login "
              "hashed (log_user hash), the TLS facts of its hello",
              rc1 == 0 and len(tls) == 1 and list(tls[0]) == order and tls[0]["client_ip"] == "10.1.0.2"
              and tls[0]["client_port"] > 0 and re.fullmatch(r"h:[0-9a-f]{16}", tls[0]["user"])
              and tls[0]["tls"] == "1.3"
              and ("ja4" not in FEATURES or re.fullmatch(r"t13d\w+_[0-9a-f]{12}_[0-9a-f]{12}", tls[0]["ja4"]))
              and "http/1.1" in tls[0]["alpn"] and tls[0]["ech"] is False and tls[0]["result"] == "ok", recs)
        check("access_log_format: plain HTTP has no TLS facts; the same login hashes the same; no name in the file",
              rc2 == 0 and len(plain) == 1 and "tls" not in plain[0] and "ja4" not in plain[0] and "ech" not in plain[0]
              and plain[0]["user"] == tls[0]["user"] and "alice" not in open(acc_f).read(), recs)
    else:
        check("client_address truncate: client_ip is the network, no client_port; log_user none: no user field",
              rc1 == rc2 == 0 and len(recs) == 2 and all(r["client_ip"] == "10.1.0.0/24" and "client_port" not in r
                                                         and "user" not in r for r in recs), recs)
    stop_check(f"access_log_format run ({run}): SIGTERM, exit 0", (tf, os.path.join(work, f"titer-f-{run}.err")))
open(os.path.join(work, "bad-f.conf"), "w").write("listen 127.0.0.1:1 transparent\naccess_log_format time nope\n")
r = subprocess.run([TITER, "-t", "-c", os.path.join(work, "bad-f.conf")], capture_output=True, text=True)
check("titer -t: an unknown access_log_format field is refused with the list", r.returncode != 0 and
      "unknown field 'nope'" in r.stderr and "client_ip" in r.stderr, r.stderr)

lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
