#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The SOCKS5 server (listen ... socks), end to end in unprivileged network namespaces, with curl as
the client (socks5h: titer resolves the name; socks5: the client sends an address) and a raw
client for what curl does not do: the rules on the TLS name inside the tunnel, connect_mismatch,
IPv6, RFC 1929 logins, messages pipelined in one write or split, refused commands and address
types with their reply codes, a slow client, unknown names and loops; SOCKS 4 and 4a (curl --socks4,
--socks4a and a raw client: rules, the access-log field and metric, refused requests, limits, the refusal
while logins are needed); and UDP ASSOCIATE
with a UDP echo server (addresses, names, IPv6, the rules per destination with bind and mark,
datagrams from others, fragments, many destinations, the association's end and idle timeout).

usage: tests/integ/test_socks.py [path/to/titer]     (exit 77 = skipped)
proves: F-SOCKS F-SOCKS4 F-SOCKS-UDP
"""
import atexit, json, os, re, shutil, socket, subprocess, sys, tempfile, time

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
if "socks" not in FEATURES:
    print("SKIP: titer was built without socks")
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


# names for titer's resolver and curl: this test's own /etc/hosts (its mount namespace is private)
hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 a.origin.test\n10.2.0.3 b.origin.test\n" +
                       "".join(f"10.2.0.2 {n}.origin.test\n" for n in ("v", "bound", "marked", "up", "rl", "pp", "cls", "logged", "hk",
                                                                 "hkno", "hkup")) +
                       "fd02::3 d6.origin.test\n")
netlab.etc_file(hosts, "/etc/hosts")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
lab = netlab.Lab("", routing=True)            # routing: a second titer address and a marked route
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

ACCESS, ERR, RULES = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "r.conf")
USERS, CTL = os.path.join(work, "users"), os.path.join(work, "ctl.sock")
open(USERS, "w").write("alice:s3cret\n")
open(RULES, "w").write("host b.origin.test -> deny\nconnect_mismatch yes -> deny\n" +
                       "* -> allow\n")
open(os.path.join(work, "titer.conf"), "w").write(
    f"listen 10.1.0.1:1080 socks name=sk\nproxy_users {USERS}\nrules {RULES}\naccess_log {ACCESS}\n"
    "workers 2\nhello_timeout 2s\nconnect_timeout 1s\n" + (f"admin_socket {CTL}\n" if "admin" in FEATURES else ""))
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "w"))
netlab.wait_port(None, "10.1.0.1", 1080)

SH = "socks5h://alice:s3cret@10.1.0.1:1080"        # titer resolves the name
S5 = "socks5://alice:s3cret@10.1.0.1:1080"         # curl resolves it and sends the address


def curl(*a, timeout=10):
    r = lab.client.run("curl", "-sS", "--max-time", str(timeout), *a, check=False, timeout=timeout + 5)
    return r.returncode, r.stdout, r.stderr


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


def logged(pat):
    """Access-log lines matching pat now (no waiting)."""
    return [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []


def wait_more(pat, n0, bound=3):
    """The lines matching pat after the first n0, once there are more than n0 (at most bound seconds)."""
    end = time.monotonic() + bound
    while time.monotonic() < end and len(logged(pat)) <= n0:
        time.sleep(0.05)
    return logged(pat)[n0:]


# a client of the test's own in the client namespace: steps "send HEX", "sleep S", "rst", "read" (until
# the end, or 3 s); prints what it read (hex) and the error it ended with
RAWC = r"""
import binascii, json, socket, struct, sys, time
s = socket.create_connection(("10.1.0.1", 1080), timeout=5)
got, err = b"", ""
try:
    for st in json.loads(sys.argv[1]):
        op, arg = st[0], st[1] if len(st) > 1 else None
        if op == "send":
            s.sendall(binascii.unhexlify(arg))
        elif op == "sleep":
            time.sleep(arg)
        elif op == "rst":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            break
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



OK = b"\x05\x00\x00\x01" + bytes(6)                                  # success, BND 0.0.0.0:0
GREET = b"\x05\x01\x02"                                              # user/password only
LOGIN = b"\x01\x05alice\x06s3cret"


def req(atyp_addr, port, cmd=1):
    return bytes([5, cmd, 0]) + atyp_addr + port.to_bytes(2, "big")


def name(n):
    return b"\x03" + bytes([len(n)]) + n


# ---- CONNECT with curl --------------------------------------------------------------------
t0 = time.monotonic()
rc, out, er = curl("-x", SH, "--cacert", cert, "https://a.origin.test/hello")
dt = time.monotonic() - t0
check(f"socks5h: TLS to the name the client asked for, resolved by titer, answered at once ({dt:.2f} s)",
      rc == 0 and out == "hello 10.2.0.2\n" and dt < 1.0 and access(r" sk .* a\.origin\.test tls rule=3 ok "),
      (rc, out, er))
rc, out, er = curl("-x", S5, "--cacert", cert, "https://a.origin.test/hello")
check("socks5 (the client sends an address): the rules still see the TLS name",
      rc == 0 and out == "hello 10.2.0.2\n" and len(access(r" a\.origin\.test tls rule=3 ok ")) == 2, (rc, out, er))
rc, out, er = curl("-x", S5, "--cacert", cert, "https://b.origin.test/hello")
check("the TLS name inside the tunnel is denied by its rule (b.origin.test: the server never sees it)",
      rc != 0 and access(r" b\.origin\.test tls rule=1 denied ") and
      not [r for r in server_log() if r.get("sni") == "b.origin.test"], (rc, er))
rc, out, er = curl("-x", SH, "--cacert", cert, "--connect-to", "c.origin.test:443:a.origin.test:443",
                   "https://c.origin.test/hello")
check("connect_mismatch: a tunnel to a.origin.test with the TLS name c.origin.test is denied",
      rc != 0 and access(r" c\.origin\.test tls rule=2 denied "), (rc, er))
rc, out, er = curl("-x", SH, "http://a.origin.test/hello")
check("plain HTTP through the tunnel (decided by its Host)", rc == 0 and out == "hello 10.2.0.2\n" and
      access(r" a\.origin\.test http rule=3 ok "), (rc, out, er))
rc, out, er = curl("-x", SH, "http://b.origin.test/hello")
check("a tunnel to a denied name: reply 2 (not allowed by ruleset) before any success, curl exit 97",
      rc == 97 and "(2)" in er and access(r" b\.origin\.test unknown rule=1 denied "), (rc, out, er))
rc, out, er = curl("-x", SH, "--connect-to", "b.origin.test:80:a.origin.test:80", "http://b.origin.test/hello")
check("plain HTTP to a denied Host in a tunnel to an allowed name: the 403 answer inside the tunnel, the server never "
      "sees it", out == "Forbidden\n" and access(r" b\.origin\.test http rule=1 denied ") and
      not [r for r in server_log() if r.get("host_header") == "b.origin.test"], (rc, out, er))
rc, out, er = curl("-x", S5, "http://[fd02::2]:80/hello")
check("an IPv6 address", rc == 0 and out == "hello fd02::2\n", (rc, out, er))

# ---- logins -----------------------------------------------------------------------------
check("no refusal logged before the login tests", not logged(r" auth-required "))
rc, out, er = curl("-x", "socks5h://alice:wrong@10.1.0.1:1080", "http://a.origin.test/hello")
check("a wrong password: refused, logged as auth-required", rc != 0 and access(r" auth-required "), (rc, er))
got, err = raw(("send", GREET), ("read", 1))
check("the method chosen: user/password (05 02)", got == b"\x05\x02", (got, err))
got, err = raw(("send", GREET + b"\x01\x05alice\x05wrong"), ("read", 2))
check("a wrong password: 01 01 and a close (not a reset)", got == b"\x05\x02\x01\x01" and not err, (got, err))
t0 = time.monotonic()
got, err = raw(("send", GREET + b"\x01\x05alice\x05wrong"), ("read", 3), ("sleep", 1.3))
check("a client that stays after the refusal: closed after 1 s without a reset",
      got == b"\x05\x02\x01\x01" and not err and time.monotonic() - t0 < 3, (got, err))
n0 = len(logged(""))
raw(("send", GREET[:2]), ("sleep", 0.1))          # then a normal close (nothing from titer left unread)
time.sleep(0.3)
new = logged("")[n0:]
check("a client that closes in the middle of its greeting: logged at once as client-closed",
      len(new) == 1 and " client-closed " in new[0], new)
got, err = raw(("send", b"\x05\x01\x00"), ("read", 2))
check("a client without user/password while logins are needed: 05 ff and a close", got == b"\x05\xff" and not err,
      (got, err))
got, err = raw(("send", GREET + LOGIN + req(name(b"a.origin.test"), 80) +
                b"GET /hello HTTP/1.1\r\nHost: a.origin.test\r\n\r\n"), ("read", 2))
check("greeting, login, request and the first bytes in one write", got.startswith(b"\x05\x02\x01\x00" + OK) and
      b"hello 10.2.0.2" in got, (got[:40], err))
got, err = raw(("send", GREET[:2]), ("sleep", 0.2), ("send", GREET[2:] + LOGIN[:4]), ("sleep", 0.2),
               ("send", LOGIN[4:] + req(b"\x01" + bytes([10, 2, 0, 3]), 80)[:5]), ("sleep", 0.2),
               ("send", req(b"\x01" + bytes([10, 2, 0, 3]), 80)[5:] + b"GET /hello HTTP/1.1\r\nHost: 10.2.0.3\r\n\r\n"),
               ("read", 2))
check("every message split across reads is waited for", got.startswith(b"\x05\x02\x01\x00" + OK) and
      b"hello 10.2.0.3" in got, (got[:40], err))

# ---- refused requests and their reply codes ---------------------------------------------
for what, msg, rep in (("BIND", req(b"\x01" + bytes([10, 2, 0, 2]), 80, cmd=2), 7),
                       ("address type 2", bytes([5, 1, 0, 2, 1, 2, 3, 4, 0, 80]), 8),
                       ("port 0", req(b"\x01" + bytes([10, 2, 0, 2]), 0), 4),
                       ("a name that is not a host name", req(name(b"a..b"), 80), 4)):
    got, err = raw(("send", GREET + LOGIN + msg), ("read", 2))
    check(f"{what}: reply {rep}, then a close", got == b"\x05\x02\x01\x00" + bytes([5, rep, 0, 1]) + bytes(6) and
          not err, (got, err))
n0 = len(open(ACCESS).read().splitlines())
for what, msg in (("SOCKS 4", b"\x04\x01\x00\x50\x0a\x02\x00\x02user\x00"),
                  ("SOCKS 4a", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00a.origin.test\x00")):
    n0 = len(logged(r" auth-required "))
    got, err = raw(("send", msg), ("read", 2))
    check(f"{what} while logins are needed (no password in SOCKS 4): 00 5b and a close, logged as auth-required",
          got == b"\x00\x5b" + bytes(6) and not err and len(access(r" auth-required ")) > n0, (got, err))
rc, out, er = curl("--socks4a", "10.1.0.1:1080", "http://a.origin.test/hello")
check("curl --socks4a while logins are needed: refused", rc != 0 and "hello" not in out, (rc, er))
trap = socket.socket()
trap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
trap.bind(("10.1.0.1", 7002))
trap.listen(8)
trap.setblocking(False)
n0 = len(logged(r" bad-request "))
got, err = raw(("send", GREET + b"\x04\x01\x1b\x5a\x0a\x01\x00\x01\x00"), ("read", 3))
try:
    trap.accept()
    reached = True
except BlockingIOError:
    reached = False
trap.close()
check("a SOCKS5 greeting, then a SOCKS 4 request instead of the login: closed as bad-request, no connection made",
      got == b"\x05\x02" and not reached and len(wait_more(r" bad-request ", n0)) == 1, (got, err, reached))
n0 = len(logged(r" bad-request "))
got, err = raw(("send", b"\x03\x01\x00\x50\x0a\x02\x00\x02\x00"), ("read", 2))
check("version 3: closed with a reset, logged as bad-request", got == b"" and err == "ConnectionResetError" and
      len(access(r" bad-request ")) > n0, (got, err))
t0 = time.monotonic()
got, err = raw(("send", GREET + LOGIN[:3]), ("read", 5))
dt = time.monotonic() - t0
check(f"a login that never ends: closed at hello_timeout ({dt:.2f} s)", got == b"\x05\x02" and 1.9 < dt < 3,
      (got, err, dt))
check("... logged as bad-request", access(r" unknown rule=0 bad-request "))
t0 = time.monotonic()
got, err = raw(("read", 5))
dt = time.monotonic() - t0
check(f"a client that sends nothing (a browser's spare connection): closed at hello_timeout ({dt:.2f} s), logged "
      "as idle-timeout", got == b"" and 1.9 < dt < 3 and access(r" idle-timeout "), (got, err, dt))
trap = socket.socket()
trap.bind(("0.0.0.0", 7001))
trap.listen(8)
trap.setblocking(False)
got, err = raw(("send", GREET + LOGIN + req(b"\x01" + bytes(4), 7001)), ("read", 3))
try:
    trap.accept()
    reached = True
except BlockingIOError:
    reached = False
trap.close()
check("a request for 0.0.0.0 (what DNS blocklists answer) is no destination: no connection to this machine, "
      "logged as no-destination", not reached and access(r" no-destination ") and
      "the unspecified address is no destination" in open(ERR).read(), (got, err, reached))

# ---- titerctl conns: the states of a SOCKS5 connection --------------------------------
if "admin" in FEATURES:
    import socket
    titerctl = os.path.join(work, "titerctl")
    os.symlink(TITER, titerctl)

    def conns():
        return subprocess.run([titerctl, "-s", CTL, "conns"], capture_output=True, text=True, timeout=5).stdout

    s = socket.create_connection(("10.1.0.1", 1080), timeout=3)
    s.sendall(GREET)
    s.recv(2)
    mid = conns()
    s.sendall(b"\x01\x05alice\x05wrong")
    s.recv(2)                                   # refused: titer waits for the client to close (closing)
    late = conns()
    s.close()
    check("titerctl conns names a connection in its handshake 'socks' and one after its refusal 'closing'",
          re.search(r" sk 10\.1\.0\.1:\d+ - - socks ", mid) and re.search(r" sk 10\.1\.0\.1:\d+ - - closing ", late),
          (mid, late))
    s = socket.create_connection(("10.1.0.1", 1080), timeout=3)
    s.sendall(b"\x04\x01\x00\x50\x0a\x02")      # a SOCKS 4 request, not complete yet
    t_end = time.monotonic() + 3                    # bounded: until titer has accepted it
    while True:
        v4mid = conns()
        if re.search(r" sk 10\.1\.0\.1:\d+ - - socks ", v4mid) or time.monotonic() > t_end:
            break
        time.sleep(0.05)
    s.close()
    check("titerctl conns names a SOCKS 4 connection in its handshake 'socks' as well",
          re.search(r" sk 10\.1\.0\.1:\d+ - - socks ", v4mid), v4mid)
else:
    print("skip titerctl conns: titer was built without admin")

# ---- names and failures ---------------------------------------------------------------
rc, out, er = curl("-x", SH, "http://unknown.origin.test/")
check("an unknown name: the tunnel is closed, logged as resolve-failed",
      rc != 0 and access(r" unknown\.origin\.test .* resolve-failed "), (rc, er))
rc, out, er = curl("-x", S5, "http://10.2.0.2:1/")
check("a refused port: the tunnel is closed, logged as connect-failed", rc != 0 and access(r" connect-failed "),
      (rc, er))
rc, out, er = curl("-x", S5, "http://10.1.0.1:1080/")
check("a tunnel to titer itself: refused as a loop", rc != 0 and access(r" loop "), (rc, er))

t.terminate()
check("SIGTERM: exit 0", t.wait(5) == 0)

# ---- run 2: no logins (a private address) -----------------------------------------------
ADMIN = "admin" in FEATURES
# run 2's rules: those of run 1 with the loopback denied by its addresses (the third rule)
RULES2 = os.path.join(work, "r2.conf")
r1 = open(RULES).read().splitlines(keepends=True)
open(RULES2, "w").write("".join(r1[:2]) + "dst 127.0.0.0/8 -> deny\n" + "".join(r1[2:]))
open(os.path.join(work, "t2.conf"), "w").write(
    f"listen 10.1.0.1:1080 socks name=sk\naccess_log {ACCESS}\nworkers 2\nhello_timeout 2s\nconnect_timeout 1s\n"
    f"rules {RULES2}\naccess_log_format time listener client dst host proto rule result up down ms user socks\n" +
    ("admin 127.0.0.1:9181\nadmin_users none\n" if ADMIN else ""))
t = lab.start(None, TITER, "-c", os.path.join(work, "t2.conf"), stderr=open(ERR, "a"))
netlab.wait_port(None, "10.1.0.1", 1080)


def socks_metric():
    import urllib.request
    m = urllib.request.urlopen("http://127.0.0.1:9181/metrics", timeout=5).read().decode()
    return {v: int(n) for v, n in re.findall(r'^titer_socks_requests_total\{version="(4a?|5)"\} (\d+)$', m, re.M)}
rc, out, er = curl("-x", "socks5h://10.1.0.1:1080", "http://a.origin.test/hello")
check("without proxy_users no login is asked for (05 00)", rc == 0 and out == "hello 10.2.0.2\n", (rc, er))
n_bad = len(logged(r" bad-request "))
got, err = raw(("send", GREET), ("read", 2))
time.sleep(0.2)
check("a client that offers only user/password: 05 ff, logged as bad-request", got == b"\x05\xff" and not err and
      len(logged(r" bad-request ")) == n_bad + 1, (got, err))

# ---- SOCKS 4 and 4a (no logins) ------------------------------------------------------------
m0 = socks_metric() if ADMIN else {}
rc, out, er = curl("--socks4", "10.1.0.1:1080", "http://a.origin.test/hello")
check("curl --socks4 (curl resolves, sends 10.2.0.2): the page, logged with socks=4 and the Host",
      rc == 0 and out == "hello 10.2.0.2\n" and access(r" 10\.2\.0\.2:80 a\.origin\.test http rule=\d+ ok .* socks=4$"),
      (rc, er))
rc, out, er = curl("--socks4a", "10.1.0.1:1080", "--cacert", cert, "https://a.origin.test/hello")
check("curl --socks4a (titer resolves the name): TLS through the tunnel, logged with socks=4a",
      rc == 0 and out == "hello 10.2.0.2\n" and access(r" a\.origin\.test tls rule=\d+ ok .* socks=4a$"), (rc, er))
rc, out, er = curl("-x", "socks4a://bob@10.1.0.1:1080", "http://a.origin.test/hello")
check("a SOCKS 4 user-id is no login: served, no user= in the log",
      rc == 0 and out == "hello 10.2.0.2\n" and not logged(r" user=bob"), (rc, er))
rc, out, er = curl("--socks4a", "10.1.0.1:1080", "--cacert", cert, "https://b.origin.test/hello")
check("curl --socks4a to a denied host: reply 91 (rejected) before any success, logged as denied",
      rc == 97 and "(91)" in er and access(r" b\.origin\.test unknown rule=1 denied .* socks=4a$"), (rc, er))
rc, out, er = curl("--socks4a", "10.1.0.1:1080", "--cacert", cert, "--connect-to", "c.origin.test:443:a.origin.test:443",
                   "https://c.origin.test/hello")
check("connect_mismatch: a 4a tunnel to a.origin.test with the TLS name c.origin.test is denied",
      rc != 0 and access(r" c\.origin\.test tls rule=2 denied .* socks=4a$"), (rc, er))
rc, out, er = curl("--socks4a", "10.1.0.1:1080", "http://unknown.origin.test/")
check("SOCKS 4a with an unknown name: the tunnel is closed, logged as resolve-failed",
      rc != 0 and access(r" unknown\.origin\.test .* resolve-failed .* socks=4a$"), (rc, er))
rc, out, er = curl("--socks4", "10.1.0.1:1080", "http://10.1.0.1:1080/")
check("SOCKS 4 to titer itself: refused as a loop", rc != 0 and access(r" loop .* socks=4$"), (rc, er))
got, err = raw(("send", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00a.origin.test\x00GET /hello HTTP/1.1\r\nHost: a.origin.test\r\n\r\n"),
               ("read", 2))
check("a 4a request and the first bytes in one write: 00 5a, then the answer", got.startswith(b"\x00\x5a" + bytes(6)) and
      b"hello 10.2.0.2" in got, (got[:40], err))
r4a = b"\x04\x01\x00\x50\x00\x00\x00\x01id\x00a.origin.test\x00"
steps = [x for i in range(0, len(r4a), 3) for x in (("send", r4a[i:i + 3]), ("sleep", 0.05))]
got, err = raw(*steps, ("send", b"GET /hello HTTP/1.1\r\nHost: a.origin.test\r\n\r\n"), ("read", 2))
check("a 4a request split across reads is waited for", got.startswith(b"\x00\x5a" + bytes(6)) and
      b"hello 10.2.0.2" in got, (got[:40], err))
for what, msg in (("BIND", b"\x04\x02\x00\x50\x0a\x02\x00\x02\x00"),
                  ("port 0", b"\x04\x01\x00\x00\x0a\x02\x00\x02\x00"),
                  ("address 0.0.0.0", b"\x04\x01\x00\x50\x00\x00\x00\x00\x00"),
                  ("a 4a name that is not a host name", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00a..b\x00"),
                  ("a user-id of 256 bytes", b"\x04\x01\x00\x50\x0a\x02\x00\x02" + b"u" * 256),
                  ("a 4a name of 256 bytes", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00" + b"a" * 256)):
    n0 = len(logged(r" bad-request "))
    got, err = raw(("send", msg), ("read", 2))
    new = wait_more(r" bad-request ", n0)
    check(f"SOCKS 4 {what}: 00 5b and a close, logged as bad-request (no socks= field: not served)",
          got == b"\x00\x5b" + bytes(6) and not err and len(new) == 1 and "socks=" not in new[0], (got, err, new))
for zero in (b"0", b"0.0.0.0", b"0.0.0.0.", b"0x0"):
    n0 = len(logged(r" bad-request "))
    got, err = raw(("send", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00" + zero + b"\x00"), ("read", 2))
    new = wait_more(r" bad-request ", n0)
    check(f"a 4a name that spells 0.0.0.0 ({zero.decode()}): 00 5b at once, logged as bad-request",
          got == b"\x00\x5b" + bytes(6) and not err and len(new) == 1 and "socks=" not in new[0], (got, err, new))
# numeric spellings of the loopback are names to titer, resolved by the system's resolver: glibc's and FreeBSD's read
# them as inet_aton(3) does (127.0.0.1), then the dst rule denies them; OpenBSD's reads none (no address): the lookup
# fails, nothing is connected to. Reply 91 before any success either way
for spelled in (b"127.1", b"2130706433", b"0x7f.1"):
    got, err = raw(("send", b"\x04\x01\x00\x50\x00\x00\x00\x01\x00" + spelled + b"\x00GET / HTTP/1.1\r\nHost: " + spelled +
                    b"\r\n\r\n"),
                   ("read", 2))
    if netlab.OPENBSD:
        check(f"a 4a name {spelled.decode()} (the loopback spelled as a number): OpenBSD's resolver gives no address, "
              "resolve-failed, reply 91 before any success",
              got == b"\x00\x5b" + bytes(6) and
              access(r" - " + re.escape(spelled.decode()) + r" unknown rule=\d+ resolve-failed up=0 down=0 .* socks=4a$"),
              (got[:60], err, logged(re.escape(spelled.decode()))))
        continue
    check(f"a 4a name {spelled.decode()} (the loopback spelled as a number): denied by dst 127.0.0.0/8 (rule 3), "
          "reply 91 before any success",
          got == b"\x00\x5b" + bytes(6) and
          access(r" 127\.0\.0\.1:80 " + re.escape(spelled.decode()) + r" unknown rule=3 denied .* socks=4a$"),
          (got[:60], err, logged(re.escape(spelled.decode()))))
# SOCKS5 to 0.0.0.0 by name as by address: reply 2, no destination (documented in chapter 5)
got, err = raw(("send", b"\x05\x01\x00" + req(name(b"0.0.0.0"), 80)), ("read", 3))
check("SOCKS5 to the name 0.0.0.0: reply 2 before any success, closed as no-destination",
      got == b"\x05\x00\x05\x02\x00\x01" + bytes(6) and
      access(r" no-destination .* socks=5$"), (got, err, logged("no-destination")))
got, err = raw(("send", b"\x04\x01\x00\x50\x0a\x02\x00\x02" + b"u" * 255 + b"\x00GET /hello HTTP/1.1\r\nHost: 10.2.0.2\r\n\r\n"),
               ("read", 2))
check("SOCKS 4 with the longest user-id (255 bytes): served", got.startswith(b"\x00\x5a") and b"hello 10.2.0.2" in got,
      (got[:40], err))
t0 = time.monotonic()
got, err = raw(("send", b"\x04\x01\x00\x50\x0a\x02\x00\x02us"), ("read", 5))
dt = time.monotonic() - t0
check(f"a SOCKS 4 request that never ends: closed at hello_timeout ({dt:.2f} s), logged as bad-request",
      got == b"" and 1.9 < dt < 3 and access(r" unknown rule=0 bad-request "), (got, err, dt))
if ADMIN:
    m1 = socks_metric()
    check("titer_socks_requests_total counts the served requests by version (4: 3, 4a: 10, 5: 1)",
          m1.get("4", 0) - m0.get("4", 0) == 3 and m1.get("4a", 0) - m0.get("4a", 0) == 10 and
          m1.get("5", 0) - m0.get("5", 0) == 1, (m0, m1))
t.terminate()
check("SIGTERM: exit 0", t.wait(5) == 0)

# ---- run 3: UDP ASSOCIATE ----------------------------------------------------------------
ECHO = r"""
import selectors, socket, sys
sel = selectors.DefaultSelector()
# bound to each address: an answer leaves from the address the datagram came to (with a
# wildcard bind the kernel picks the source, and titer drops answers from another address)
for addr in ("10.2.0.2", "10.2.0.3", "fd02::2", "fd02::3"):
    for port in range(5300, 5318):
        s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((addr, port))
        sel.register(s, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for k, _ in sel.select():
        d, a = k.fileobj.recvfrom(65535)
        ip = a[0]
        k.fileobj.sendto(b"" if d == b"empty" else b"port %d" % a[1] if d == b"port" else b"echo " + ip.encode() + b" " + d, a)
"""
echo = lab.start(lab.server, sys.executable, "-I", "-c", ECHO, stdout=subprocess.PIPE, text=True)
assert echo.stdout.readline().strip() == "ready"
# the client: logs in, asks for UDP ASSOCIATE, then takes one JSON command per line on stdin
UDPC = r"""
import json, socket, sys
host, port, login, req = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]), bytes.fromhex(sys.argv[4])
t = socket.create_connection((host, port), timeout=5)
socks = []
if req == b"auto":                           # the request names the client's own UDP port
    socks.append(socket.socket(t.family, socket.SOCK_DGRAM))
    socks[0].bind((t.getsockname()[0], 0))
    req = (b"\x05\x03\x00" + (b"\x01" + bytes(4) if t.family == socket.AF_INET else b"\x04" + bytes(16)) +
           socks[0].getsockname()[1].to_bytes(2, "big"))
def rd(n):
    b = b""
    while len(b) < n:
        d = t.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b
if login:
    t.sendall(b"\x05\x01\x02"); rd(2)
    u, p = login[0].encode(), login[1].encode()
    t.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p); rd(2)
else:
    t.sendall(b"\x05\x01\x00"); rd(2)
t.sendall(req)
h = rd(4)
a = rd(4 if h[3] == 1 else 16)
bp = int.from_bytes(rd(2), "big")
fam = socket.AF_INET if h[3] == 1 else socket.AF_INET6
bnd = (socket.inet_ntop(fam, a), bp)
print(json.dumps({"rep": h[1], "bnd": list(bnd)}), flush=True)
for line in sys.stdin:
    c = json.loads(line)
    out = None
    if c[0] == "send":
        while len(socks) <= c[1]:               # bound to the client's own address (not the wildcard)
            socks.append(socket.socket(fam, socket.SOCK_DGRAM))
            socks[-1].bind((t.getsockname()[0], 0))
        socks[c[1]].sendto(bytes.fromhex(c[2]), bnd)
    elif c[0] == "recv":                     # datagrams until none came for c[2] s (or c[3] of them came)
        out = []
        socks[c[1]].settimeout(c[2])
        try:
            while len(c) < 4 or len(out) < c[3]:
                out.append(socks[c[1]].recv(70000).hex())
        except OSError:
            pass
    elif c[0] == "sendas":                   # from another address, with the client's own port number
        o = socket.socket(fam, socket.SOCK_DGRAM)
        o.bind((c[1], socks[0].getsockname()[1]))
        o.sendto(bytes.fromhex(c[2]), bnd)
        o.settimeout(0.5)
        try:
            out = [o.recv(70000).hex()]
        except OSError:
            out = []
    elif c[0] == "close":
        t.close()
    elif c[0] == "rst":
        t.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        t.close()
    elif c[0] == "tcp":                      # the control connection: wait for its end (c[2]: bytes to send first)
        if len(c) > 2:
            t.sendall(bytes.fromhex(c[2]))
        t.settimeout(c[1])
        try:
            out = "eof" if t.recv(100) == b"" else "data"
        except socket.timeout:
            out = "timeout"
        except OSError as e:
            out = type(e).__name__
    print(json.dumps(out), flush=True)
"""


class Assoc:
    def __init__(self, host="10.1.0.1", port=1080, login=("alice", "s3cret"), want=b"\x01" + bytes(6)):
        self.p = lab.start(lab.client, sys.executable, "-I", "-c", UDPC, host, str(port), json.dumps(login),
                           "auto".encode().hex() if want == "auto" else (b"\x05\x03\x00" + want).hex(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        line = self.p.stdout.readline()
        self.info = json.loads(line) if line else {"rep": None, "bnd": None}

    def do(self, *c):
        self.p.stdin.write(json.dumps(c) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        return json.loads(line) if line else "client ended"

    def ask(self, atyp_addr, port, data=b"hi", sock=0, wait=1.0, count=None):
        if self.info["rep"] != 0:            # no association: nothing to send to (the check names the reply)
            return []
        self.do("send", sock, (b"\x00\x00\x00" + atyp_addr + port.to_bytes(2, "big") + data).hex())
        return [bytes.fromhex(x) for x in self.do("recv", sock, wait, *([count] if count else []))]

    def end(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        self.p.wait(5)


def v4(a):
    return b"\x01" + socket.inet_aton(a)


def v6(a):
    return b"\x04" + socket.inet_pton(socket.AF_INET6, a)


import socket  # noqa: E402
UR = os.path.join(work, "u.conf")
# actions UDP cannot follow, each with the feature that has it (a titer without it refuses the word)
UNFIT = (("rl", "ratelimit 1mbit", "ratelimit"), ("pp", "proxy_protocol v2", "proxyproto"),
         ("cls", "bind classifier", "classifier"))
open(UR, "w").write(
                    "proto udp host b.origin.test -> deny\n" +
                    ("host v.origin.test -> via socks5://10.2.0.2:1\n" if "via" in FEATURES else "") +
                    "proto udp host bound.origin.test -> bind 10.2.0.10\nproto udp host marked.origin.test -> mark 2\n"
                    "host up.origin.test -> upstream 10.2.0.2:5300\n" +
                    "".join(f"host {n}.origin.test -> {a}\n" for n, a, f in UNFIT if f in FEATURES) +
                    "proto udp host logged.origin.test -> log\nproto udp nohost listener ud -> deny\n"
                    "dst fd02::3/128 -> deny\n" +
                    "* -> allow\n")
open(os.path.join(work, "t3.conf"), "w").write(
    f"listen 10.1.0.1:1080 socks name=sk\nlisten [fd01::1]:1080 socks name=sk6\nlisten *:1081 socks name=ds\n"
    f"listen 10.1.0.1:1082 socks name=ud\n" + (f"classifier {work}/classifier.sock\n" if "classifier" in FEATURES else "") +
    f"proxy_users {USERS}\nrules {UR}\naccess_log {ACCESS}\nworkers 2\nidle_timeout 3s\n" +
    (f"admin_socket {CTL}\n" if "admin" in FEATURES else ""))
open(ERR, "w").close()
t = lab.start(None, TITER, "-c", os.path.join(work, "t3.conf"), stderr=open(ERR, "a"))
netlab.wait_port(None, "10.1.0.1", 1080)
netlab.wait_port(None, "10.1.0.1", 1081)
netlab.wait_port(None, "10.1.0.1", 1082)


def errlog():
    return open(ERR).read()


u = Assoc()
check("UDP ASSOCIATE: success, the relay's address is the one the client reached titer on",
      u.info["rep"] == 0 and u.info["bnd"][0] == "10.1.0.1" and u.info["bnd"][1] > 0, u.info)
got = u.ask(v4("10.2.0.2"), 5300)
check("a datagram to an address: relayed, the answer comes back with the server's address in its header",
      got == [b"\x00\x00\x00" + v4("10.2.0.2") + (5300).to_bytes(2, "big") + b"echo 10.2.0.1 hi"], got)
got = u.ask(b"\x03\x0da.origin.test", 5301, b"by name")
check("a datagram to a name: titer resolves it (the first datagram waits for the answer)",
      got == [b"\x00\x00\x00" + v4("10.2.0.2") + (5301).to_bytes(2, "big") + b"echo 10.2.0.1 by name"], got)
got = u.ask(v6("fd02::2"), 5302)
check("an IPv6 destination", len(got) == 1 and got[0].startswith(b"\x00\x00\x00" + v6("fd02::2") +
      (5302).to_bytes(2, "big") + b"echo fd02::") and got[0].endswith(b" hi"), got)
got = u.ask(b"\x03\x0db.origin.test", 5300, wait=0.5)
check("a destination its rule denies: dropped, logged", got == [] and "b.origin.test" in errlog() and
      "refused: denied" in errlog(), (got, errlog()[-300:]))
for un in (v4("0.0.0.0"), b"\x04" + bytes(16)):
    got = u.ask(un, 5300, wait=0.5)
    check(f"a datagram to {'0.0.0.0' if len(un) == 5 else '::'}: dropped (it would reach this machine), logged",
          got == [] and "-> refused: no destination (0.0.0.0 or ::)" in errlog(), (got, errlog()[-300:]))
# 'dst' (proves: F-RULE-DST): the destination address decides, for an address and for a name once resolved
got = u.ask(v6("fd02::3"), 5310, wait=0.5)
check("dst: a datagram to an address a 'dst' rule denies: dropped, logged", got == [] and
      re.search(r"socks udp 'sk': \[?fd02::3\]?:5310 -> refused: denied", errlog()), (got, errlog()[-300:]))
got = u.ask(b"\x03\x0ed6.origin.test", 5311, wait=0.5)
check("dst: a datagram to a name that resolves to it: looked up, then dropped", got == [] and
      re.search(r"socks udp 'sk': .*fd02::3.*5311 -> refused: denied", errlog()), (got, errlog()[-300:]))
got = u.ask(v6("fd02::2"), 5312)
check("dst: another address of the same server is relayed", len(got) == 1 and got[0].endswith(b" hi"), got)
rc, out, er = curl("-x", "socks5h://alice:s3cret@10.1.0.1:1080", "http://d6.origin.test/hello", timeout=3)
check("dst: a TCP connection through SOCKS5 to a name that resolves to it: reply 2, logged with the address",
      rc == 97 and "(2)" in er and access(r" \[fd02::3\]:80 d6\.origin\.test unknown rule=\d+ denied "), (rc, out, er))
if "via" in FEATURES:
    got = u.ask(b"\x03\x0dv.origin.test", 5300, wait=0.5)
    check("a destination whose rule says via: dropped, never sent directly", got == [] and
          "do not apply to UDP" in errlog(), (got, errlog()[-300:]))
for name in ["up"] + [n for n, _, f in UNFIT if f in FEATURES]:
    n = f"{name}.origin.test".encode()
    got = u.ask(b"\x03" + bytes([len(n)]) + n, 5300, wait=0.4)
    check(f"a destination whose rule has an action UDP cannot follow ({name}): dropped, logged", got == [] and
          re.search(rf"socks udp 'sk': {name}\.origin\.test -> refused: the rule's actions do not apply to UDP", errlog()),
          (got, errlog()[-300:]))
for n, _, f in UNFIT:
    if f not in FEATURES:
        print(f"skip a destination whose rule has {f}: titer was built without {f}")
if "via" not in FEATURES:
    print("skip a destination whose rule says via: titer was built without via")
got = u.ask(b"\x03\x12logged.origin.test", 5300)
check("the log action: the allowed destination is logged with its address",
      got[:1] and got[0].endswith(b"echo 10.2.0.1 hi") and
      "socks udp 'sk': logged.origin.test 10.2.0.2:5300 -> allowed: rule" in errlog(), (got, errlog()[-300:]))
check("... a destination without log is not", "a.origin.test 10.2.0.2:5301 -> allowed" not in errlog())
got = u.ask(b"\x03\x13unknown.origin.test", 5300, wait=0.5)
check("a name that does not resolve: dropped, logged", got == [] and
      "socks udp: cannot resolve unknown.origin.test" in errlog(), (got, errlog()[-300:]))
got = u.ask(b"\x03\x0da.origin.test", 5304, b"n", count=1)
got2 = u.ask(v4("10.2.0.3"), 5304, b"a", count=1)
check("an address and a name on the same port are two destinations",
      got[:1] and got[0][4:8] == socket.inet_aton("10.2.0.2") and got2[:1] and got2[0][4:8] == socket.inet_aton("10.2.0.3"),
      (got, got2))
p1 = u.ask(v4("10.2.0.2"), 5305, b"port", count=1)
p2 = u.ask(v4("10.2.0.2"), 5305, b"port", count=1)
check("datagrams to the same destination share its socket (the server sees one source port)",
      p1[:1] and p1 == p2 and p1[0][10:].startswith(b"port "), (p1, p2))
got = u.ask(v4("10.2.0.2"), 5300, b"empty", count=1)
check("an empty answer is relayed (the header alone)",
      got == [b"\x00\x00\x00" + v4("10.2.0.2") + (5300).to_bytes(2, "big")], got)
got = u.ask(b"\x03\x11bound.origin.test", 5300)
check("bind per destination: the server sees the rule's source address", got[-1:] and
      got[-1].endswith(b"echo 10.2.0.10 hi"), got)
got = u.ask(b"\x03\x12marked.origin.test", 5300)
check("mark per destination: the marked route is taken (the server sees the second link's address)", got[-1:] and
      got[-1].endswith(b"echo 10.3.0.1 hi"), got)
netlab.addr_add(lab.client, "c1", "10.1.0.3/24")
got = u.do("sendas", "10.1.0.3", (b"\x00\x00\x00" + v4("10.2.0.2") + (5300).to_bytes(2, "big") + b"spoof").hex())
own = u.do("recv", 0, 0.3)                      # an accepted datagram would be answered to the client's port
check("a datagram from another address (with the client's port): dropped, not relayed",
      got == [] and not [x for x in own if bytes.fromhex(x).endswith(b"spoof")], (got, own))
got = u.ask(v4("10.2.0.2"), 5300, b"other", sock=1, wait=0.5)
own = u.do("recv", 0, 0.3)
check("a datagram from another port of the client: dropped, not relayed (the first datagram fixed the port)",
      got == [] and not [x for x in own if bytes.fromhex(x).endswith(b"other")], (got, own))
got = u.ask(v4("10.2.0.2"), 5300, wait=0.5)[:1]
check("... while the client's own port still works", got[:1] and got[0].endswith(b"echo 10.2.0.1 hi"), got)
u.do("send", 0, (b"\x00\x00\x01" + v4("10.2.0.2") + (5300).to_bytes(2, "big") + b"frag").hex())
got = u.do("recv", 0, 0.5)
check("a fragment (FRAG 1): dropped", got == [], got)
n = 0
for port in range(5300, 5318):                  # 18 destinations, 16 slots: the oldest are replaced
    got = u.ask(v4("10.2.0.3"), port, b"m", count=1)
    n += got == [b"\x00\x00\x00" + v4("10.2.0.3") + port.to_bytes(2, "big") + b"echo 10.2.0.1 m"]
check("18 destinations one after another (16 slots): each answered, from its own port", n == 18, n)
got = u.ask(v4("10.2.0.3"), 5300, count=1)
check("... and a replaced destination is made again", got[:1] and got[0].endswith(b"echo 10.2.0.1 hi"), got)
if "admin" in FEATURES:
    out = subprocess.run([titerctl, "-s", CTL, "conns"], capture_output=True, text=True, timeout=5).stdout
    check("titerctl conns: the association in state udp, with the relay's address",
          re.search(r" sk 10\.1\.0\.2:\d+ 10\.1\.0\.1:%d - udp " % u.info["bnd"][1], out), out)
u.do("close")
time.sleep(0.2)
got = u.ask(v4("10.2.0.2"), 5300, wait=0.5)
check("the end of the TCP connection ends the association (the relay answers no more)", got == [], got)
u.end()

u = Assoc()
n0 = len(logged(""))
got = u.ask(v4("10.2.0.2"), 5300)
u.do("close")
time.sleep(0.3)
new = logged("")[n0:]
check("the access log: one line for the association, proto udp, the payload bytes each way",
      got and len(new) == 1 and re.search(r" sk 10\.1\.0\.2:\d+ 10\.1\.0\.1:\d+ - udp rule=0 ok up=2 down=16 ", new[0]),
      (got, new))
u.end()

t0 = time.monotonic()
u = Assoc()
u.ask(v4("10.2.0.2"), 5300)
end = u.do("tcp", 6)
dt = time.monotonic() - t0
check(f"an association without datagrams for idle_timeout is closed ({dt:.1f} s), logged as idle-timeout",
      end in ("eof", "ConnectionResetError") and 2.9 < dt < 5 and logged(r" udp .* idle-timeout "), (end, dt))
u.end()

u = Assoc()
u.ask(v4("10.2.0.2"), 5300)
u.do("rst")
time.sleep(0.3)
check("a client that resets the TCP connection: the association ends, logged as client-reset",
      logged(r" udp .* client-reset "))
u.end()

u = Assoc(port=1082)
got = u.ask(v4("10.2.0.2"), 5300, wait=0.5)
check("a denied address destination: dropped, logged with its address", got == [] and
      "socks udp 'ud': 10.2.0.2:5300 -> refused: denied" in errlog(), (got, errlog()[-300:]))
u.end()

for host, lport, what in (("10.1.0.1", 1080, "an IPv4 listener"), ("10.1.0.1", 1081, "a dual-stack listener"),
                          ("fd01::1", 1081, "an IPv6 client of a dual-stack listener")):
    u = Assoc(host=host, port=lport, want="auto")
    other = u.ask(v4("10.2.0.2"), 5300, b"first", sock=1, wait=0.4)
    own = u.ask(v4("10.2.0.2"), 5300, count=1)
    check(f"a request that names the client's port ({what}): a first datagram from another port is dropped, the "
          "named one is answered", u.info["rep"] == 0 and other == [] and own[:1] and own[0].endswith(b"echo 10.2.0.1 hi"),
          (u.info, other, own))
    u.end()

u = Assoc()
end = u.do("tcp", 2, "78")
check("bytes on the TCP connection after the request: closed, logged as bad-request",
      end in ("eof", "ConnectionResetError") and logged(r" udp .* bad-request "), end)
u.end()

u = Assoc(host="fd01::1")
got = u.ask(v4("10.2.0.2"), 5300)
check("an association over IPv6 (relay fd01::1) to an IPv4 destination",
      u.info["bnd"] and u.info["bnd"][0] == "fd01::1" and got[:1] and got[0].endswith(b"echo 10.2.0.1 hi"), (u.info, got))
u.end()
u = Assoc(port=1081)
got = u.ask(v4("10.2.0.2"), 5300)
check("an association on a dual-stack listener (*:1081) from an IPv4 client",
      u.info["bnd"] and u.info["bnd"][0] == "10.1.0.1" and got[:1] and got[0].endswith(b"echo 10.2.0.1 hi"), (u.info, got))
u.end()

t.terminate()
check("SIGTERM: exit 0", t.wait(5) == 0)
lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
