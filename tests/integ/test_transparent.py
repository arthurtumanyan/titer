#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Transparent proxy, end to end, in unprivileged network namespaces.

Clients in the client namespace connect to server addresses; nftables in the router
namespace redirects ports 80, 443, 8000 and 8001 to titer (FreeBSD and OpenBSD, tests/integ/netlab.py: vnet jails or
routing domains, with pf rdr or divert-to of the router's client interface). Every expectation is checked
against what the client received and what the test server logged (tests/integ/server.py),
never against titer's own output.

usage: tests/integ/test_transparent.py [--quick] [path/to/titer]    (exit 77 = skipped)
proves: F-PROXY-TRANSPARENT F-PROXY-NOMITM F-PROXY-IPV6 F-PROXY-HTTP F-PROXY-DENY F-PROXY-HALFCLOSE
proves: F-PROXY-INTEGRITY F-PROXY-TIMEOUTS F-PROXY-LIMITS F-PROXY-LOOP F-PROXY-SERVERFIRST F-PROXY-CONCURRENCY
proves: F-PROXY-ACCESSLOG F-PROXY-SHUTDOWN F-PROXY-CPU F-PROXY-BACKPRESSURE F-PROXY-DUALSTACK F-PROXY-DEFAULT
proves: F-RULE-TIME F-HTTP-HOST F-RULE-LOG F-DENY-PAGE F-DENY-ALERT
"""
import atexit, hashlib, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, textwrap, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
QUICK = "--quick" in sys.argv          # smaller transfers and fewer connections, for mutation testing
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
MB = 1 if QUICK else 10              # transfer sizes scale with this
HERE = os.path.dirname(os.path.abspath(__file__))
# The work directory holds up to ~100 MB of transfer files: always removed at exit. Under mutation
# testing it is created inside the mutant's own tree (TITER_TEST_TMP), which the runner removes even
# when it has to kill a hung test.
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = skipped = 0
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()


def skip(name, why):
    global skipped
    skipped += 1
    print(f"SKIP {name}: {why}", flush=True)



_t_last = [time.monotonic()]


def check(name, ok, detail=""):
    """Prints the result and the seconds spent since the previous check, so slow steps show."""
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
            # mutation testing needs one failure only: a broken titer would otherwise make every
            # later check wait for its own client timeout (helpers die with this process)
            print(f"{os.path.relpath(__file__)}: stopped at the first failure (TITER_FAIL_FAST)")
            sys.exit(1)


# The ruleset is the one documented in handbook chapter 6 ("nft titer-integ" block), so the
# commands administrators copy are the ones tested. Only the test server's extra ports
# (8000-8004, 8013, 8015) are added to the documented port set.
_admin = open(os.path.join(ROOT, "docs", "handbook", "06-transparent.md")).read()
_m = re.search(r"^```nft titer-integ\n(.*?)^```", _admin, re.M | re.S)
if not _m or "{ 80, 443 }" not in _m.group(1):
    print("FAIL docs/handbook: no 'nft titer-integ' block with the port set { 80, 443 }")
    sys.exit(1)
NFT = _m.group(1).replace("{ 80, 443 }", "{ 80, 443, 8000, 8001, 8002, 8003, 8004, 8013, 8015, 8099 }")

# ---- certificate for the origin server --------------------------------------
cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
cert_sha256 = netlab.sh("openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256").stdout.split("=")[1].strip()

lab = netlab.Lab(NFT if netlab.LINUX else "")
if not netlab.LINUX:                    # pf: rdr (FreeBSD) or divert-to (OpenBSD) of the lab's client interface
    netlab.redirect("c0", None, [80, 443, 8000, 8001, 8002, 8003, 8004, 8013, 8015, 8099], "10.1.0.1", 299,
                    to6="fd01::1")
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"


def server_log():
    try:
        return [json.loads(l) for l in open(srvlog)]
    except FileNotFoundError:
        return []


def wait_log(pred, timeout=5):
    t = time.time() + timeout
    while time.time() < t:
        recs = [r for r in server_log() if pred(r)]
        if recs:
            return recs
        time.sleep(0.05)
    return []


def start_titer(conf_text, rules_text="* -> allow\n", log_format=""):
    conf = os.path.join(work, "titer.conf")
    rules = os.path.join(work, "rules.conf")
    open(rules, "w").write(rules_text)
    log = os.path.join(work, "access.json" if log_format else "access.log")
    open(conf, "w").write(netlab.divert_listeners(conf_text) + "rules rules.conf\naccess_log " + log + (" " + log_format if log_format else "") + "\n")
    p = lab.start(None, TITER, "-c", conf, stderr=open(os.path.join(work, "titer.err"), "a"))
    netlab.wait_port(None, "0.0.0.0", 299)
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


def curl(*args, timeout=20):
    return lab.client.run("curl", "-sS", "--max-time", str(timeout), *args, check=False, timeout=timeout + 5)


def cpu_ms(pid):
    """User + system CPU time of a process in milliseconds, read by the system (independent of titer): /proc on
    Linux, ps(1) on the BSDs (netlab.cpu_seconds, 10 ms steps)."""
    return int(netlab.cpu_seconds(pid) * 1000)


def fd_count(pid):
    return netlab.open_fds(pid)


def fd_kinds(pid):
    """(descriptors that are not pipes, pipe descriptors); on FreeBSD without the channels to the sandbox helper,
    which each worker opens at its first connect (src/capsicum.c) and keeps"""
    k = netlab.fd_kinds(pid)
    k.pop("sandbox-helper", None)
    pipes = sum(n for t, n in k.items() if t.startswith("pipe"))
    return sum(k.values()) - pipes, pipes


BASE = "listen 0.0.0.0:299 transparent name=lan\nlisten [::]:299 transparent name=lan6\nworkers 2\n" \
       "hello_timeout 2s\nconnect_timeout 2s\nidle_timeout 3s\n"

# ============================================================================
t = start_titer(BASE)
idle_fds = fd_count(t.pid)

# TLS through the redirect: the client gets the origin's own certificate and content
r = curl("--resolve", "www.origin.test:443:10.2.0.2", "--cacert", cert, "-w", "%{http_code}", "https://www.origin.test/hello")
check("tls: request through titer succeeds with the origin's certificate verified", r.returncode == 0 and r.stdout.startswith("hello 10.2.0.2"), r.stderr)
recs = wait_log(lambda x: x.get("sni") == "www.origin.test")
check("tls: server saw the client's SNI", bool(recs), server_log())
check("tls: server saw the router address as peer (titer connected, transparently routed)",
      bool(recs) and recs[-1]["peer"] == "10.2.0.1", recs)
# no MITM: the certificate the client received is the origin's
r = lab.client.run("sh", "-c", "echo | openssl s_client -connect 10.2.0.3:443 -servername x.origin.test 2>/dev/null "
                                "| openssl x509 -noout -fingerprint -sha256", check=False)
check("tls: certificate seen by the client is the origin's (not decrypted)", cert_sha256 in r.stdout, r.stdout + r.stderr)
check("tls: destination address preserved (10.2.0.3 answered)",
      bool(wait_log(lambda x: x.get("sni") == "x.origin.test" and x.get("local") == "10.2.0.3")))

# the longest valid hostname (253 characters) passes through and is logged whole
LONG = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57, "origin.test"])[-253:].lstrip(".")
LONG = "x" * (253 - len(LONG) - 1) + "." + LONG if len(LONG) < 253 else LONG
LONG_SNI = r"""
import socket, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("10.2.0.2", 443), timeout=10), server_hostname=sys.argv[1])
s.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
print(s.recv(100).split(b"\r\n")[0].decode())
"""
r = lab.client.run(sys.executable, "-I", "-c", LONG_SNI, LONG, check=False)
check("tls: a 253-character server name passes through and reaches the server unchanged",
      len(LONG) == 253 and r.stdout.strip() == "HTTP/1.1 200 OK" and bool(wait_log(lambda x: x.get("sni") == LONG)),
      r.stdout + r.stderr)

# IPv6
r = curl("-g", "--resolve", "v6.origin.test:443:[fd02::2]", "--cacert", cert, "https://v6.origin.test/hello")
check("ipv6: TLS through titer", r.returncode == 0 and "hello fd02::2" in r.stdout, r.stderr)
check("ipv6: server saw SNI", bool(wait_log(lambda x: x.get("sni") == "v6.origin.test")))

# plain HTTP
r = curl("-H", "Host: plain.origin.test", "http://10.2.0.2/hello")
check("http: request through titer", r.returncode == 0 and r.stdout == "hello 10.2.0.2\n", r.stderr)
check("http: server saw the Host header", bool(wait_log(lambda x: x.get("host_header") == "plain.origin.test")))

# the bytes unchanged, both directions, large
r = curl("--resolve", "big.origin.test:443:10.2.0.2", "--cacert", cert, f"https://big.origin.test/bytes/{5000000 * MB}",
         "-o", os.path.join(work, "dl"))
N = 5000000 * MB
data = b"".join(hashlib.sha256(j.to_bytes(8, "big")).digest() for j in range((N + 31) // 32))[:N]
got = open(os.path.join(work, "dl"), "rb").read() if os.path.exists(os.path.join(work, "dl")) else b""
check(f"unchanged: {5 * MB} MB download byte-identical", got == data, f"{len(got)} bytes; curl: {r.stderr.strip()[-200:]}")
up = os.path.join(work, "up")
open(up, "wb").write(os.urandom(3000000 * MB))
r = curl("--resolve", "up.origin.test:443:10.2.0.2", "--cacert", cert, "--data-binary", "@" + up, "https://up.origin.test/sha")
check(f"unchanged: {3 * MB} MB upload byte-identical", r.stdout.strip() == hashlib.sha256(open(up, "rb").read()).hexdigest(), r.stdout + r.stderr)

# half-close: client sends, shuts down writing, then still receives the answer
CLIENT_HALF = r"""
import hashlib, socket, sys
s = socket.create_connection((sys.argv[1], 8000), timeout=10)
data = bytes(range(256)) * 4000
s.sendall(b"x" + data)
s.shutdown(socket.SHUT_WR)
ans = b""
while True:
    d = s.recv(4096)
    if not d: break
    ans += d
print(ans.decode().strip() == "%d %s" % (len(data) + 1, hashlib.sha256(b"x" + data).hexdigest()))
"""
for addr in ("10.2.0.2", "fd02::2"):
    r = lab.client.run(sys.executable, "-I", "-c", CLIENT_HALF, addr, check=False)
    check(f"half-close ({addr}): request delivered in full after the client's FIN, answer received", r.stdout.strip() == "True", r.stdout + r.stderr)

# server-first protocol: the client sends nothing; the server's greeting arrives once
# titer decides without a hostname, i.e. after hello_timeout (2 s)
GREET = r"""
import socket, sys, time
s = socket.create_connection((sys.argv[1], 8002), timeout=10)
t = time.time()
d = s.recv(10)
print(round(time.time() - t, 2), d.decode().strip())
"""
r = lab.client.run(sys.executable, "-I", "-c", GREET, "10.2.0.2", check=False)
p = r.stdout.split()
check("server-first: greeting arrives after ~hello_timeout without client bytes",
      len(p) == 2 and p[1] == "hi" and 1.8 <= float(p[0]) <= 3.0, r.stdout + r.stderr)

# a client that sends an incomplete request head and half-closes is still forwarded, with its bytes
EARLY = r"""
import socket
s = socket.create_connection(("10.2.0.2", 8000), timeout=10)
s.sendall(b"GET /x HTTP/1.1\r\nHost: a")          # incomplete: titer waits for more, then sees EOF
s.shutdown(socket.SHUT_WR)
print(s.recv(200).decode().strip().split()[0])
"""
r = lab.client.run(sys.executable, "-I", "-c", EARLY, check=False)
check("early half-close: an incomplete request head and FIN are forwarded at once", r.stdout.strip() == "24", r.stdout + r.stderr)
SILENTFIN = r"""
import socket
s = socket.create_connection(("10.2.0.2", 8000), timeout=10)
s.shutdown(socket.SHUT_WR)
print(s.recv(200).decode().strip().split()[0])
"""
r = lab.client.run(sys.executable, "-I", "-c", SILENTFIN, check=False)
check("immediate FIN without data: forwarded, server answers for 0 bytes", r.stdout.strip() == "0", r.stdout + r.stderr)

# deny rules: the server must never see the connection
stop(t)
t = start_titer(BASE, "host blocked.origin.test -> deny log\nhost reset.origin.test -> deny reset\n"
                      "host alert.origin.test -> deny alert\nhost ok.origin.test -> allow log\n"
                      "host closed.origin.test -> deny close\n* -> allow\n")
before = len(server_log())
r = curl("--resolve", "blocked.origin.test:443:10.2.0.2", "--cacert", cert, "https://blocked.origin.test/hello")
check("deny: client fails", r.returncode != 0, r.stdout)
# what a TLS client gets: the alert for 'deny' alone, nothing for 'deny close'
TLSDENY = r"""
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
s = socket.create_connection(("10.2.0.2", 443), timeout=10)
try:
    ctx.wrap_socket(s, server_hostname=sys.argv[1])
    print("handshake")
except ssl.SSLError as e:
    print("alert" if "ACCESS_DENIED" in str(e) else "eof" if isinstance(e, ssl.SSLEOFError) or "EOF" in str(e) else repr(e))
except OSError as e:
    print(repr(e))
"""
r = lab.client.run(sys.executable, "-I", "-c", TLSDENY, "blocked.origin.test", check=False)
check("deny (tls): a bare deny answers the hello with a TLS access_denied alert", r.stdout.strip() == "alert", r.stdout + r.stderr)
r = lab.client.run(sys.executable, "-I", "-c", TLSDENY, "closed.origin.test", check=False)
check("deny close (tls): the connection ends without an alert", r.stdout.strip() == "eof", r.stdout + r.stderr)
r = curl("--resolve", "reset.origin.test:443:10.2.0.2", "--cacert", cert, "https://reset.origin.test/hello")
check("deny reset: client sees a reset", r.returncode != 0 and ("reset" in r.stderr.lower() or "35" in str(r.returncode)), r.stderr)
r = curl("--resolve", "alert.origin.test:443:10.2.0.2", "--cacert", cert, "https://alert.origin.test/hello")
check("deny alert: client receives a TLS access_denied alert", "access denied" in r.stderr.lower() or "alert" in r.stderr.lower(), r.stderr)
r = curl("-H", "Host: alert.origin.test", "-w", "%{http_code}", "http://10.2.0.2/hello")
check("deny alert (http): client receives 403", r.stdout.endswith("403"), r.stdout + r.stderr)
time.sleep(0.5)
check("deny: server saw none of the denied connections",
      not [x for x in server_log()[before:] if x.get("sni") in ("blocked.origin.test", "reset.origin.test", "alert.origin.test")
           or x.get("sni") == "closed.origin.test" or x.get("host_header") == "alert.origin.test"], server_log()[before:])
r = curl("--resolve", "ok.origin.test:443:10.2.0.2", "--cacert", cert, "https://ok.origin.test/hello")
check("deny: other names still pass", r.returncode == 0, r.stderr)
# 'log' on a rule: one info line per decision it makes (rules 1 and 4 have it, rule 2 has not)
err = open(os.path.join(work, "titer.err")).read()
logged = re.findall(r"titer\[info\]: \S+ 10\.1\.0\.2:\d+ host=(\S+) proto=tls: rule (\d) \(\S+rules\.conf:\d\): (\w+)", err)
check("log on a rule: each TCP decision of that rule is logged at info (client, host, rule, verdict), other rules' are not",
      ("blocked.origin.test", "1", "denied") in logged and ("ok.origin.test", "4", "allowed") in logged and
      not [l for l in logged if l[0] == "reset.origin.test"], (logged, err[-600:]))

# malformed HTTP (two Host headers) is refused, not forwarded
before = len(server_log())
SMUGGLE = r"""
import socket
s = socket.create_connection(("10.2.0.2", 80), timeout=5)
s.sendall(b"GET / HTTP/1.1\r\nHost: a.origin.test\r\nHost: b.origin.test\r\n\r\n")
print(repr(s.recv(100)))
"""
r = lab.client.run(sys.executable, "-I", "-c", SMUGGLE, check=False)
time.sleep(0.3)
check("http smuggling form: refused, server never sees it", r.stdout.strip() == "b''" and len(server_log()) == before, r.stdout + r.stderr)

# hellos titer cannot read are refused, not decided without a name: the server could still
# read the name, and rules on names would be bypassed (an incomplete TLS hello, one with more
# extensions than titer reads, an alert record before a hello, a hello in a record of version 2.1 or 0x4747, an HTTP head or method unfinished
# within hello_timeout, a target and a Host naming different hosts, requests that servers read
# but titer does not: an empty line first, a method in lower case or with '_', a tab as a
# separator, a space before the method, a version other than HTTP/1.x, the HTTP/0.9 form)
UNREAD = r"""
import socket, struct, sys, time
def hello(n_ext):
    exts = b"".join(struct.pack("!HH", 0x7000 + i, 0) for i in range(n_ext))
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
cases = {"half": (8002, bytes([22, 3, 1, 1, 0, 1, 0, 0]), False),
         "ext129": (8002, hello(129), False),
         "ext129fin": (8002, hello(129), True),
         "halffin": (8002, bytes([22, 3, 1, 1, 0, 1, 0, 0]), True),
         "nottls": (8002, b"\x16\x00" + bytes(10), False),
         "nottls47": (8002, b"\x16\x47\x47\x00\x04\x02" + bytes(6), False),
         "head": (80, b"GET / HTTP/1.1\r\nHost: a.origin.test\r\n", False),
         "differs": (80, b"GET http://a.origin.test/ HTTP/1.1\r\nHost: b.origin.test\r\n\r\n", False),
         "alert": (8002, bytes([21, 3, 1, 0, 2, 1, 90]) + hello(1), False),
         "vers2": (8002, b"\x16\x02\x01" + hello(1)[3:], False),
         "vers47": (8002, b"\x16\x47\x47" + hello(1)[3:], False),
         "method": (80, b"GE", False),
         "crlf": (80, b"\r\nGET / HTTP/1.1\r\nHost: a.origin.test\r\n\r\n", False),
         "lower": (80, b"get / HTTP/1.1\r\nHost: a.origin.test\r\n\r\n", False),
         "odd": (80, b"GET_X / HTTP/1.1\r\nHost: a.origin.test\r\n\r\n", False),
         "tab": (80, b"GET\t/\tHTTP/1.1\r\nHost: a.origin.test\r\n\r\n", False),
         "lead": (80, b" GET / HTTP/1.1\r\nHost: a.origin.test\r\n\r\n", False),
         "v01": (80, b"GET / HTTP/01.1\r\nHost: a.origin.test\r\n\r\n", False),
         "h09": (80, b"GET /\r\nHost: a.origin.test\r\n\r\n", False)}
for k, (port, data, fin) in cases.items():
    s = socket.create_connection(("10.2.0.2", port), timeout=10)
    s.sendall(data)
    if fin:
        s.shutdown(socket.SHUT_WR)
    t = time.time()
    d = s.recv(10)
    print(k, round(time.time() - t, 2), repr(d))
"""
before = len(server_log())
r = lab.client.run(sys.executable, "-I", "-c", UNREAD, check=False)
res = {f[0]: (float(f[1]), f[2]) for f in (l.split() for l in r.stdout.splitlines()) if len(f) == 3}
time.sleep(0.3)
check("unreadable hello: an incomplete TLS hello is closed after ~hello_timeout, not forwarded",
      "half" in res and res["half"][1] == "b''" and 1.8 <= res["half"][0] <= 3.0, r.stdout + r.stderr)
check("unreadable hello: a ClientHello with 129 extensions is closed at once, not forwarded",
      "ext129" in res and res["ext129"][1] == "b''" and res["ext129"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: a ClientHello with 129 extensions and the client's FIN is still refused",
      "ext129fin" in res and res["ext129fin"][1] == "b''" and res["ext129fin"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: an incomplete TLS hello cut short by the client's FIN is passed on at once",
      "halffin" in res and res["halffin"][1].startswith("b'hi") and res["halffin"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: 0x16 without a TLS record after it is another protocol, decided at once",
      "nottls" in res and res["nottls"][1].startswith("b'hi") and res["nottls"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: 0x16 0x47 with no ClientHello in its record is another protocol, decided at once",
      "nottls47" in res and res["nottls47"][1].startswith("b'hi") and res["nottls47"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: an HTTP head unfinished within hello_timeout is closed, not forwarded",
      "head" in res and res["head"][1] == "b''" and 1.8 <= res["head"][0] <= 3.0, r.stdout + r.stderr)
check("unreadable hello: an absolute-form target with another Host is refused at once",
      "differs" in res and res["differs"][1] == "b''" and res["differs"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: an alert record before the ClientHello is refused at once",
      "alert" in res and res["alert"][1] == "b''" and res["alert"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: a ClientHello in a record of version 2.1 (read by Go's crypto/tls) is refused at once",
      "vers2" in res and res["vers2"][1] == "b''" and res["vers2"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: a ClientHello in a record of version 0x4747 (read by s2n-tls) is refused at once",
      "vers47" in res and res["vers47"][1] == "b''" and res["vers47"][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: an HTTP method unfinished within hello_timeout is closed, not forwarded",
      "method" in res and res["method"][1] == "b''" and 1.8 <= res["method"][0] <= 3.0, r.stdout + r.stderr)
for k in ("crlf", "lower", "odd", "tab", "lead", "v01", "h09"):
    check(f"unreadable hello: an HTTP request servers read but titer does not ({k}) is refused at once",
          k in res and res[k][1] == "b''" and res[k][0] < 1.0, r.stdout + r.stderr)
check("unreadable hello: the servers saw only the three passed on (8, 12 and 12 bytes), none of the refused ones",
      sorted((x.get("port"), x.get("received")) for x in server_log()[before:]) == [(8002, 8), (8002, 12), (8002, 12)],
      server_log()[before:])
alog = open(os.path.join(work, "access.log")).read()
check("unreadable hello: logged as bad-hello and malformed-http",
      alog.count(" bad-hello ") >= 8 and alog.count(" malformed-http ") >= 9, alog[-1500:])

# data that is neither TLS nor an HTTP request line (a lowercase first byte, as in many text
# protocols) is decided at once, not held until hello_timeout
OTHER = r"""
import socket, time
s = socket.create_connection(("10.2.0.2", 8002), timeout=10)
s.sendall(b"hello there")         # no line end yet: an HTTP parser would wait for more
t = time.time()
d = s.recv(10)
print(round(time.time() - t, 2), d.decode().strip())
"""
r = lab.client.run(sys.executable, "-I", "-c", OTHER, check=False)
p = r.stdout.split()
check("other protocols: lowercase first bytes are forwarded at once (no wait for hello_timeout)",
      len(p) == 2 and p[1] == "hi" and float(p[0]) < 1.0, r.stdout + r.stderr)

# idle timeout: a relayed connection with no traffic is closed after idle_timeout
IDLE = r"""
import socket, time
s = socket.create_connection(("10.2.0.2", 8001), timeout=20)
s.sendall(b"x")
t = time.time()
try:
    d = s.recv(10)
except ConnectionResetError:
    d = b"RST"
print(round(time.time() - t, 1), repr(d))
"""
r = lab.client.run(sys.executable, "-I", "-c", IDLE, check=False)
p = r.stdout.split()
check("idle timeout: silent relayed connection closed after ~3 s", len(p) >= 1 and 2.5 <= float(p[0]) <= 5.5, r.stdout + r.stderr)

# loop: connecting to titer's own port without a redirect is refused at once. Checked through the
# kernel's socket table: without the loop check titer would connect to itself again and again.
LOOP = r"""
import socket, subprocess, sys, time
s = socket.create_connection(("127.0.0.1", 299), timeout=5)
s.sendall(b"x")
time.sleep(0.5)
if sys.platform.startswith("linux"):
    n = len([l for l in subprocess.run(["ss", "-Htan", "( dport = :299 )"], capture_output=True, text=True).stdout.splitlines() if l.strip()])
else:
    n = len([l for l in subprocess.run(["netstat", "-an", "-p", "tcp"], capture_output=True, text=True).stdout.splitlines()
             if l.startswith("tcp") and len(l.split()) > 4 and l.split()[4].endswith(".299")])
try:
    d = s.recv(10)
    res = "EOF" if d == b"" else "DATA"
except ConnectionResetError:
    res = "RST"
print(res, n)
"""
# the listener's own address: OpenBSD binds it to the router's address (netlab.divert_listeners), elsewhere it takes
# every address of the router, 127.0.0.1 among them
LOOP = LOOP.replace('("127.0.0.1", 299)', '("10.1.0.1", 299)') if netlab.OPENBSD else LOOP
r = netlab.sh(sys.executable, "-I", "-c", LOOP, check=False)
check("loop: a connection to titer itself is reset, and titer opens no connection to itself",
      len(r.stdout.split()) == 2 and r.stdout.split()[0] == "RST" and int(r.stdout.split()[1]) <= 1,
      r.stdout + r.stderr)
HINT = "the client sent a proxy request to a transparent listener"
werr = open(os.path.join(work, "titer.err")).read()
check("loop: the refusal is logged, without the proxy hint for bytes that are no proxy request",
      "that is titer itself, it would loop\n" in werr and HINT not in werr, werr[-300:])
for what, first, hint in (
        ("CONNECT", b"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n", True),
        ("an absolute-form URL", b"GET http://www.example.com/ HTTP/1.1\r\nHost: www.example.com\r\n\r\n", True),
        ("a SOCKS5 greeting", b"\x05\x01\x00", True), ("a SOCKS5 greeting of two bytes", b"\x05\x01", True),
        ("two bytes that are no proxy request", b"xy", False), ("a version-5 byte without methods", b"\x05\x00", False),
        ("a request line in origin form", b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n", False)):
    n0, l0 = werr.count(HINT), werr.count("that is titer itself, it would loop")
    netlab.sh(sys.executable, "-I", "-c", LOOP.replace('b"x"', repr(first)), check=False)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 3 and \
            open(os.path.join(work, "titer.err")).read().count("that is titer itself, it would loop") == l0:
        time.sleep(0.02)
    werr = open(os.path.join(work, "titer.err")).read()
    if hint:
        check(f"loop: a client set up to use titer as its proxy ({what} to a transparent listener) is told to use a "
              "proxy or socks listener", werr.count(HINT) == n0 + 1 and "needs a 'listen ... proxy' or 'listen ... "
              "socks' listener)" in werr, werr[-400:])
    else:
        check(f"loop: {what}: refused without the proxy hint",
              werr.count("that is titer itself, it would loop") == l0 + 1 and werr.count(HINT) == n0, werr[-400:])

# connect failure: the server refuses (nothing listens on port 8099) -> the client is reset at once
# (an address without a host would be a connect timeout instead, checked above)
REFUSED = r"""
import socket, time
t = time.monotonic()
s = socket.create_connection(("10.2.0.2", 8099), timeout=5)
try:
    s.sendall(b"x")
    d = s.recv(10)
    res = "EOF" if d == b"" else "DATA"
except ConnectionResetError:
    res = "RST"
print(res, round(time.monotonic() - t, 3))
"""
r = lab.client.run(sys.executable, "-I", "-c", REFUSED, check=False, timeout=10)
p = r.stdout.split()
check("connect failure: a refusing destination resets the client at once",
      len(p) == 2 and p[0] == "RST" and float(p[1]) < 0.5, r.stdout + r.stderr)
stop(t)

# ---- idle deadlines met in their own millisecond ------------------------------
# One worker kept busy by a transfer passes its timers many times per millisecond, so an idle
# deadline is reached in its own millisecond (an idle worker's wait overshoots it, by the time
# spent since its clock was read): 40 silent connections with idle_timeout 20ms, opened 10 ms apart,
# each one closed.
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 20ms").replace("workers 2", "workers 1"))
SHORT = r"""
import socket, threading, time
closed, sent, busy = [], [0], threading.Event()
def stream():
    s = socket.create_connection(("10.2.0.2", 8000), timeout=5)
    try:
        while not busy.is_set():
            s.sendall(b"x" * 65536)
            sent[0] += 1
    except OSError:
        pass
def one():
    s = socket.create_connection(("10.2.0.2", 8001), timeout=5)
    s.sendall(b"x")
    t = time.monotonic()
    try:
        s.recv(10)
    except ConnectionResetError:
        pass
    except OSError:
        return
    closed.append(time.monotonic() - t)
st = threading.Thread(target=stream)
st.start()
while not sent[0] and st.is_alive():
    time.sleep(0.001)
ts = [threading.Thread(target=one) for _ in range(40)]
for x in ts:                                 # deadlines 10 ms apart: a pause of the worker misses few
    x.start()
    time.sleep(0.01)
for x in ts: x.join()
busy.set()
st.join()
print(len(closed), round(max(closed, default=0), 3), sent[0])
"""
r = lab.client.run(sys.executable, "-I", "-c", SHORT, check=False, timeout=30)
p = r.stdout.split()
check("idle_timeout 20ms next to a transfer: 40 silent connections are all closed, within 1 s",
      len(p) == 3 and p[0] == "40" and float(p[1]) < 1.0, r.stdout + r.stderr[-300:])
stop(t)

# ---- no busy loops: titer must not use CPU while connections wait --------------
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 60s").replace("connect_timeout 2s", "connect_timeout 4s"))
WAITERS = r"""
import socket, struct, sys, time
mode = sys.argv[1]
socks = []
for i in range(10 if mode in ("fullback", "fullreset") else 20 if mode in ("halfclosed", "serverdone", "halfreset") else 40):
    if mode == "connect":            # destination does not answer: connections stay in CONNECT
        s = socket.create_connection(("10.2.0.99", 8000), timeout=5)
        s.sendall(b"x")
        s.sendall(b"more data that titer has not read yet")
    elif mode == "idle":             # relayed, silent
        s = socket.create_connection(("10.2.0.2", 8001), timeout=5)
        s.sendall(b"x")
    elif mode == "halfclosed":       # the client has finished sending (FIN), the server stays silent
        s = socket.create_connection(("10.2.0.2", 8001), timeout=5)
        s.sendall(b"x")
        s.shutdown(socket.SHUT_WR)
    elif mode == "serverdone":       # the server answered and closed, the client never reads or closes
        s = socket.create_connection(("10.2.0.2", 80), timeout=5)
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: done.origin.test\r\nConnection: close\r\n\r\n")
    elif mode in ("halfreset", "fullreset"):   # after a FIN, or with the pipe to a server that never reads full: a reset
        s = socket.create_connection(("10.2.0.2", 8001), timeout=5)
        s.sendall(b"x")
        if mode == "halfreset":
            s.shutdown(socket.SHUT_WR)
        else:
            s.setblocking(False)
            try:
                while True:
                    s.send(b"y" * 65536)
            except BlockingIOError:
                pass
        time.sleep(0.3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        continue
    elif mode == "fullback":         # the client never reads a large answer: the server-to-client side fills up
        s = socket.create_connection(("10.2.0.2", 80), timeout=5)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.sendall(b"GET /zeros/50000000 HTTP/1.1\r\nHost: big.origin.test\r\n\r\n")
    else:                            # relayed, receiver never reads: pipe and windows fill up
        s = socket.create_connection(("10.2.0.2", 8001), timeout=5)
        s.setblocking(False)
        try:
            while True:
                s.send(b"y" * 65536)
        except BlockingIOError:
            pass
    socks.append(s)
print("ready", flush=True)
time.sleep(30)
"""
# all kinds of waiting connections at the same time: together they must stay under the budget
# one kind alone had before (stricter, and one 3 s measurement). The half-closed kinds matter:
# a socket at end of stream is always readable, so watching it for input would spin; a reset one
# always reports its hang-up, even when nothing is asked of it.
MODES = ("idle", "connect", "full", "fullback", "halfclosed", "serverdone", "halfreset", "fullreset")
def resets():
    return [l for l in open(os.path.join(work, "access.log")).read().splitlines() if ":8001 " in l and " client-reset " in l]
n_resets = len(resets())
ps = [lab.start(lab.client, sys.executable, "-I", "-c", WAITERS, m, stdout=subprocess.PIPE, text=True) for m in MODES]
ready = [p.stdout.readline().strip() == "ready" for p in ps]
time.sleep(1.0)                      # let buffers fill and data stop moving
c0 = cpu_ms(t.pid)
time.sleep(2.0)
used = cpu_ms(t.pid) - c0
check(f"no busy loop: connections waiting ({', '.join(MODES)}) together cost titer under 60 ms CPU in 2 s",
      all(ready) and used < 60, f"{used} ms, ready {ready}")
check("... and the 30 connections the clients reset (after a FIN, or with a full pipe) ended at once as client-reset",
      len(resets()) - n_resets == 30, (len(resets()) - n_resets, sorted({l.split(" rule=")[1].split(" up=")[0] for l in
      open(os.path.join(work, "access.log")).read().splitlines() if ":8001 " in l})))
SRVRESET = r"""
import select, socket, time
s = socket.create_connection(("10.2.0.2", 8015), timeout=5)
s.setblocking(False)
end = time.monotonic() + 1.5                 # keeps titer's pipe to the server full until the reset
while time.monotonic() < end:
    if select.select([], [s], [], 0.05)[1]:
        try:
            s.send(b"z" * 65536)
        except BlockingIOError:
            pass
        except OSError:
            break
"""
lab.client.run(sys.executable, "-I", "-c", SRVRESET, check=False, timeout=20)
end = time.time() + 5                        # bounded: the line is written when titer has closed both sides
while not (sr := [l for l in open(os.path.join(work, "access.log")).read().splitlines() if ":8015 " in l]) and \
        time.time() < end:
    time.sleep(0.02)
check("a server that ends its side and then resets while the client's data still waits for it: upstream-reset",
      len(sr) == 1 and " upstream-reset " in sr[0], sr)
r = lab.client.run(sys.executable, "-I", "-c", "import socket\ns=socket.create_connection(('10.2.0.2',8013),timeout=5)\n"
                   "s.sendall(b'x')\ntry:\n print(len(s.recv(100)))\nexcept OSError as e:\n print(type(e).__name__)",
                   check=False, timeout=20)
end = time.monotonic() + 3
while not (sr := [l for l in open(os.path.join(work, "access.log")).read().splitlines() if ":8013 " in l]) and \
        time.monotonic() < end:
    time.sleep(0.05)
check("a server that resets the connection after the first bytes, while nothing waits for it: upstream-reset",
      len(sr) == 1 and " upstream-reset " in sr[0], (sr, r.stdout))
for p in ps:
    p.kill()
    p.wait()
stop(t)

# ---- backpressure: slow receivers get every byte --------------------------------
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 60s"))
SLOWUP = r"""
import hashlib, os, socket
data = os.urandom(int(os.environ.get("N", "4000000")))
s = socket.create_connection(("10.2.0.2", 8003), timeout=60)
s.sendall(b"x" + data)
s.shutdown(socket.SHUT_WR)
buf = b""
while True:
    d = s.recv(65536)
    if not d: break
    buf += d
ans = buf.lstrip(b".").decode().split()
print(ans == [str(len(data) + 1), hashlib.sha256(b"x" + data).hexdigest()] and buf.count(b".") > 10)
"""
# more than titer's (auto-tuned, several MB) send buffer, so writes towards the server really block
r = lab.client.run("env", "N=12000000", sys.executable, "-I", "-c", SLOWUP, check=False, timeout=120)
check("backpressure: upload to a slow reader arrives complete and unchanged", r.stdout.strip() == "True", r.stdout + r.stderr)
SLOWDOWN = r"""
import hashlib, socket, ssl, sys, time
n = int(sys.argv[1])
ctx = ssl.create_default_context(cafile=sys.argv[2])
raw = socket.socket()
raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)   # small window: titer must hold back
raw.settimeout(60)
raw.connect(("10.2.0.2", 443))
s = ctx.wrap_socket(raw, server_hostname="slow.origin.test")
s.sendall(b"GET /bytes/%d HTTP/1.1\r\nHost: slow.origin.test\r\n\r\n" % n)
buf = b""
while True:
    d = s.recv(8192)
    if not d: break
    buf += d
    time.sleep(0.002)
body = buf.split(b"\r\n\r\n", 1)[1]
want = b"".join(hashlib.sha256(j.to_bytes(8, "big")).digest() for j in range((n + 31) // 32))[:n]
print(body == want)
"""
BLOCKED = r"""
import select, socket, time
s = socket.create_connection(("10.2.0.2", 8004), timeout=10)
s.setblocking(False)
got, sent, mid, t = 0, 0, -1, time.time()
while time.time() - t < 2.0:                  # the server never reads: this direction blocks completely
    if mid < 0 and time.time() - t > 1.5:
        mid = sent
    r, w, _ = select.select([s], [s], [], 0.05)
    if w:
        try: sent += s.send(b"u" * 65536)
        except BlockingIOError: pass
    if r:
        d = s.recv(100)
        if not d: break
        got += len(d)
print(got >= 25, sent > 1000000, sent == mid, sent)
"""
r = lab.client.run(sys.executable, "-I", "-c", BLOCKED, check=False, timeout=30)
# Linux's buffers grow past 1 MB while the client writes (tcp_wmem, tcp_rmem); FreeBSD's and OpenBSD's stay smaller:
# there the client's writes are seen to stop for the last half second (the direction blocked), after 128 KiB on
# FreeBSD and 32 KiB on OpenBSD, whose socket buffers are smaller still (70952 bytes measured on 8.0)
bp = r.stdout.split()
check("backpressure: with one direction blocked, data keeps flowing the other way",
      len(bp) == 4 and bp[0] == "True" and (bp[1] == "True" if netlab.LINUX else
      bp[2] == "True" and int(bp[3]) > (32768 if netlab.OPENBSD else 131072)), r.stdout + r.stderr)
r = lab.client.run(sys.executable, "-I", "-c", SLOWDOWN, str(1000000 * MB // 2 + 500000), cert, check=False, timeout=120)
check("backpressure: download by a slow reader arrives complete and unchanged", r.stdout.strip() == "True", r.stdout + r.stderr)
stop(t)

# ---- HTTP details --------------------------------------------------------------
t = start_titer(BASE, "host methods.origin.test,pieces.origin.test -> deny\n* -> allow\n")
before = len(server_log())
RAWHTTP = r"""
import socket, sys, time
s = socket.create_connection(("10.2.0.2", 80), timeout=10)
parts = sys.argv[1].encode().decode("unicode_escape").encode().split(b"|")
for i, p in enumerate(parts):
    s.sendall(p)
    if i + 1 < len(parts): time.sleep(0.3)
try:
    print(repr(s.recv(200)))
except ConnectionResetError:
    print("RST")
"""
for method in ("ACL", "ZQ"):
    r = lab.client.run(sys.executable, "-I", "-c", RAWHTTP, method + " / HTTP/1.1\\r\\nHost: methods.origin.test\\r\\n\\r\\n", check=False)
    check(f"http: method {method} is recognised and its Host is used (denied by rule)", r.stdout.startswith("b'HTTP/1.1 403 "), r.stdout + r.stderr)
r = lab.client.run(sys.executable, "-I", "-c", RAWHTTP, "GET / HTTP/1.1\\r\\n|Host: pieces.origin|.test\\r\\n|\\r\\n", check=False)
check("http: a request head that arrives in pieces is read whole (denied by its Host)", r.stdout.startswith("b'HTTP/1.1 403 "), r.stdout + r.stderr)
time.sleep(0.3)
check("http: none of the denied requests reached the server",
      not [x for x in server_log()[before:] if x.get("host_header") in ("methods.origin.test", "pieces.origin.test")])
stop(t)
t = start_titer(BASE, "host alert.origin.test -> deny alert\nhost page.origin.test -> deny log\n"
                      "host closed.origin.test -> deny close\n* -> allow\n")
want403 = repr(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\n"
               b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nForbidden\n")
for name in ("alert", "page"):
    r = lab.client.run(sys.executable, "-I", "-c", RAWHTTP, f"GET / HTTP/1.1\\r\\nHost: {name}.origin.test\\r\\n\\r\\n", check=False)
    check(f"deny{' alert' if name == 'alert' else ''} (http): without Accept text/html the 403 is exactly the documented bytes",
          r.stdout.strip() == want403, r.stdout)
r = lab.client.run(sys.executable, "-I", "-c", RAWHTTP, "GET / HTTP/1.1\\r\\nHost: closed.origin.test\\r\\n\\r\\n", check=False)
check("deny close (http): the connection ends without an answer", r.stdout.strip() == "b''", r.stdout + r.stderr)
# a browser's request gets the built-in HTML page with the facts of the denial
PAGE = r"""
import socket, sys
s = socket.create_connection(("10.2.0.2", 80), timeout=10)
s.sendall(sys.argv[1].encode().decode("unicode_escape").encode())
d = b""
while True:
    k = s.recv(65536)
    if not k: break
    d += k
print(d.decode("utf-8", "replace"))
"""
BROWSER = "GET / HTTP/1.1\\r\\nHost: page.origin.test\\r\\nUser-Agent: Mozilla/5.0\\r\\n" \
          "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\\r\\n\\r\\n"
r = lab.client.run(sys.executable, "-I", "-c", PAGE, BROWSER, check=False)
head, _, body = r.stdout.replace("\r\n", "\n").partition("\n\n")
clen = re.search(r"Content-Length: (\d+)", head)
check("deny (http): a browser gets the built-in HTML page (403, text/html, no-store, its own CSP)",
      head.startswith("HTTP/1.1 403 Forbidden") and "Content-Type: text/html; charset=utf-8" in head and
      "Cache-Control: no-store" in head and "Content-Security-Policy: default-src 'none'" in head and
      clen and int(clen.group(1)) == len(body.encode()) - 1 and body.startswith("<!doctype html>"), r.stdout[:600])
check("deny (http): the page names the host, the rule's position, the client and the connection",
      "<code>page.origin.test</code>" in body and "<dd>2</dd>" in body and "<dd>10.1.0.2</dd>" in body and
      re.search(r"<dt>Request</dt><dd>\d+</dd>", body) and re.search(r"<dd>20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ</dd>", body), body[:900])
r = lab.client.run(sys.executable, "-I", "-c", PAGE, BROWSER.replace("GET ", "HEAD ", 1), check=False)
head, _, body = r.stdout.replace("\r\n", "\n").partition("\n\n")
check("deny (http): a HEAD request gets the head alone", head.startswith("HTTP/1.1 403 ") and body.strip() == "", r.stdout[:400])
stop(t)
# deny_page: an administrator's template, escaped facts; read again by a reload; a refused file keeps the old one
pagefile = os.path.join(work, "deny.html")
open(pagefile, "w").write("<h1>Blocked: {{host}}</h1><p>rule {{rule}} {{id}} {{client}} </p>\n")
os.chmod(pagefile, 0o644)
t = start_titer(BASE + f"deny_page {pagefile}\n", "host page.origin.test -> deny\n* -> allow\n")
r = lab.client.run(sys.executable, "-I", "-c", PAGE, BROWSER, check=False)
head, _, body = r.stdout.replace("\r\n", "\n").partition("\n\n")
check("deny_page: the template is sent with its placeholders filled, without the built-in CSP",
      re.fullmatch(r"<h1>Blocked: page\.origin\.test</h1><p>rule 1 \d+ 10\.1\.0\.2 </p>\n\n?", body) is not None and
      "Content-Security-Policy" not in head, r.stdout[:600])
open(pagefile, "w").write("<h1>Second {{host}}</h1>\n")
t.send_signal(signal.SIGHUP)
deadline = time.time() + 5
while time.time() < deadline:
    r = lab.client.run(sys.executable, "-I", "-c", PAGE, BROWSER, check=False)
    if "Second" in r.stdout:
        break
    time.sleep(0.1)
check("deny_page: a reload reads the file again", "<h1>Second page.origin.test</h1>" in r.stdout, r.stdout[:400])
open(pagefile, "w").write("<h1>{{hots}}</h1>\n")
t.send_signal(signal.SIGHUP)
time.sleep(0.5)
r = lab.client.run(sys.executable, "-I", "-c", PAGE, BROWSER, check=False)
check("deny_page: a reload with a refused template keeps the page in use, and says why",
      "<h1>Second page.origin.test</h1>" in r.stdout and "unknown placeholder {{hots}}" in open(os.path.join(work, "titer.err")).read(),
      r.stdout[:400])
stop(t)
os.chmod(pagefile, 0o664)
open(pagefile, "w").write("<h1>{{host}}</h1>\n")
r = subprocess.run([TITER, "-t", "-c", os.path.join(work, "titer.conf")], capture_output=True, text=True)
check("deny_page: titer -t refuses a template writable by its group", r.returncode != 0 and "writable by group" in r.stderr, r.stderr)
# a page of 64 KiB to a client with a small receive window that waits before it reads: sent as it takes it
os.chmod(pagefile, 0o644)
filler = "".join(f"<p>{i:05d} {{{{host}}}}</p>\n" if i % 16 == 0 else f"<p>{i:05d} filler text</p>\n" for i in range(3000))
big = filler[:65536 - 64] + "<p>end {{id}}</p>\n"
assert big.count("{{") <= 256
open(pagefile, "w").write(big)
t = start_titer(BASE + f"deny_page {pagefile}\n", "host page.origin.test -> deny\n* -> allow\n")
SLOWPAGE = r"""
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.settimeout(10)
s.connect(("10.2.0.2", 80))
s.sendall(sys.argv[1].encode().decode("unicode_escape").encode())
time.sleep(0.4)
d = b""
while True:
    k = s.recv(1024)
    if not k: break
    d += k
    time.sleep(0.001)
h, _, b = d.partition(b"\r\n\r\n")
import re
n = int(re.search(rb"Content-Length: (\d+)", h).group(1))
print(n, len(b), b.count(b"page.origin.test"), b.rstrip().endswith(b"</p>"))
"""
r = lab.client.run(sys.executable, "-I", "-c", SLOWPAGE, BROWSER, check=False, timeout=20)
p = r.stdout.split()
check("deny_page: a page larger than one send arrives whole (Content-Length bytes, every placeholder filled)",
      len(p) == 4 and int(p[0]) == int(p[1]) > 65536 and int(p[2]) == big.count("{{host}}") and p[3] == "True",
      r.stdout + r.stderr)
# a client that sends more (one byte, then its end of stream) and reads late: dropped while the page waits,
# the worker does not spin on the unread input (the review's finding B-1)
SLOWMORE = SLOWPAGE.replace("time.sleep(0.4)", "s.sendall(b'x')\nif sys.argv[2] == 'eof': s.shutdown(socket.SHUT_WR)\n"
                                                "time.sleep(2)")
for how in ("byte", "eof"):
    c0 = cpu_ms(t.pid)
    r = lab.client.run(sys.executable, "-I", "-c", SLOWMORE, BROWSER, how, check=False, timeout=20)
    used = cpu_ms(t.pid) - c0
    p = r.stdout.split()
    check(f"deny_page: a client that sends more ({how}) while the page waits: no busy loop ({used} ms of CPU in 2 s), "
          "the page whole", used < 300 and len(p) == 4 and int(p[0]) == int(p[1]) > 65536, (used, r.stdout + r.stderr))
stop(t)
t = start_titer(BASE, "host alert.origin.test -> deny alert\n* -> allow\n")
EARLYT = r"""
import socket, time
s = socket.create_connection(("10.2.0.2", 8000), timeout=10)
t = time.time()
s.sendall(b"GET /x HTTP/1.1\r\nHost: a")
s.shutdown(socket.SHUT_WR)
d = s.recv(200)
print(round(time.time() - t, 2), d.decode().split()[0])
"""
r = lab.client.run(sys.executable, "-I", "-c", EARLYT, check=False)
p = r.stdout.split()
check("early half-close is forwarded at once, not after hello_timeout", len(p) == 2 and p[1] == "24" and float(p[0]) < 1.0, r.stdout + r.stderr)
stop(t)

# ---- connect timeout, default deny, time rules, dual stack, exact access log ----
t = start_titer(BASE)
CT = r"""
import socket, time
s = socket.create_connection(("10.2.0.99", 8000), timeout=10)
s.sendall(b"x")
t = time.time()
try:
    d = s.recv(10); r = "EOF" if d == b"" else "DATA"
except ConnectionResetError:
    r = "RST"
print(round(time.time() - t, 1), r)
"""
r = lab.client.run(sys.executable, "-I", "-c", CT, check=False)
p = r.stdout.split()
check("connect timeout: an unanswered destination is given up after ~connect_timeout (2 s), client reset",
      len(p) == 2 and 1.8 <= float(p[0]) <= 2.6 and p[1] == "RST", r.stdout + r.stderr)
stop(t)
t = start_titer(BASE + "default deny\n", "host ok.origin.test -> allow\n")
r = curl("--resolve", "ok.origin.test:443:10.2.0.2", "--cacert", cert, "https://ok.origin.test/hello")
r2 = curl("--resolve", "other.origin.test:443:10.2.0.2", "--cacert", cert, "https://other.origin.test/hello")
check("default deny: a matching allow rule passes, everything else is refused", r.returncode == 0 and r2.returncode != 0, r.stderr + r2.stderr)
stop(t)
today = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][time.localtime().tm_wday]
other = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][(time.localtime().tm_wday + 3) % 7]
t = start_titer(BASE, f"host today.origin.test time {today} 00:00-24:00 -> deny\n"
                      f"host other.origin.test time {other} 00:00-24:00 -> deny\n* -> allow\n")
r = curl("--resolve", "today.origin.test:443:10.2.0.2", "--cacert", cert, "https://today.origin.test/hello")
r2 = curl("--resolve", "other.origin.test:443:10.2.0.2", "--cacert", cert, "https://other.origin.test/hello")
check("time rules: a window covering today denies, one on another day does not",
      r.returncode != 0 and r2.returncode == 0, r.stderr + r2.stderr)
stop(t)
# the window is read in titer's own time zone (TZ), also after the sandbox is entered (FreeBSD: the zone file is
# read before capability mode, by the first log line or by the tzset() of capsicum_enter): a zone whose weekday differs from UTC's now (UTC+14 from 10:00 UTC,
# UTC-12 before 12:00 UTC); the rule of UTC's weekday must not match
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
utc = time.gmtime()
zone, shift = ("Etc/GMT-14", 14) if utc.tm_hour >= 10 else ("Etc/GMT+12", -12)
zday = DAYS[time.gmtime(time.time() + shift * 3600).tm_wday]
open(os.path.join(work, "rules.conf"), "w").write(f"host zone.origin.test time {zday} 00:00-24:00 -> deny\n"
                                                  f"host utc.origin.test time {DAYS[utc.tm_wday]} 00:00-24:00 -> deny\n"
                                                  "* -> allow\n")
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), env=dict(os.environ, TZ=zone),
              stderr=open(os.path.join(work, "titer.err"), "a"))
netlab.wait_port(None, "0.0.0.0", 299)
r = curl("--resolve", "zone.origin.test:443:10.2.0.2", "--cacert", cert, "https://zone.origin.test/hello")
r2 = curl("--resolve", "utc.origin.test:443:10.2.0.2", "--cacert", cert, "https://utc.origin.test/hello")
check(f"time rules in titer's time zone (TZ={zone}): its weekday's window denies, UTC's weekday's does not",
      r.returncode != 0 and r2.returncode == 0, r.stderr + r2.stderr)
stop(t)
# 'dst' (proves: F-RULE-DST): the original destination address decides, the name is the same
t = start_titer(BASE, "dst 10.2.0.3/32 -> deny\n* -> allow\n")
r = curl("--resolve", "same.origin.test:443:10.2.0.2", "--cacert", cert, "https://same.origin.test/hello")
r2 = curl("--resolve", "same.origin.test:443:10.2.0.3", "--cacert", cert, "https://same.origin.test/hello")
check("dst: the original destination decides: the same name to 10.2.0.2 passes, to 10.2.0.3 is denied",
      r.returncode == 0 and "hello 10.2.0.2" in r.stdout and r2.returncode != 0, r.stderr + r2.stderr)
stop(t)
t = start_titer(BASE, "listener lan6 -> deny\n* -> allow\n")
r = curl("--resolve", "v4.origin.test:443:10.2.0.2", "--cacert", cert, "https://v4.origin.test/hello")
r2 = curl("-g", "--resolve", "v6.origin.test:443:[fd02::2]", "--cacert", cert, "https://v6.origin.test/hello")
check("listeners: with 0.0.0.0:P and [::]:P, IPv4 clients arrive on the IPv4 listener and IPv6 clients on the IPv6 one",
      r.returncode == 0 and r2.returncode != 0, r.stderr + r2.stderr)
stop(t)
t = start_titer("listen [::]:299 transparent\nworkers 2\nhello_timeout 2s\nidle_timeout 3s\n")
r = curl("--resolve", "v4.origin.test:443:10.2.0.2", "--cacert", cert, "https://v4.origin.test/hello", timeout=5)
r2 = curl("-g", "--resolve", "v6.origin.test:443:[fd02::2]", "--cacert", cert, "https://v6.origin.test/hello")
check("listeners: '[::]:PORT' alone is IPv6 only (IPv4 clients are not taken)", r.returncode != 0 and r2.returncode == 0,
      r.stderr + r2.stderr)
stop(t)
# OpenBSD: pf's divert-to reaches only a socket bound to the address its rule names, never one on any address, so a
# '*:PORT' listener takes no diverted connection there (titer.conf(5) listen, titer -t warns): the case does not exist
if netlab.OPENBSD:
    skip("dual stack: one '*:PORT' listener (and its log of IPv4 as plain IPv4)",
         "OpenBSD's divert-to needs a listener on the address its rule names")
else:
    n_before = len(open(os.path.join(work, "access.log")).read().splitlines())
    # the IPv4 client's rule binds an IPv4 source: this works only if the IPv4-mapped destination
    # the dual-stack socket reports is used as plain IPv4
    t = start_titer("listen *:299 transparent\nworkers 2\nhello_timeout 2s\nidle_timeout 3s\n",
                    "host v4.origin.test -> bind 10.2.0.1\n* -> allow\n")
    r = curl("--resolve", "v4.origin.test:443:10.2.0.2", "--cacert", cert, "https://v4.origin.test/hello")
    r2 = curl("-g", "--resolve", "v6.origin.test:443:[fd02::2]", "--cacert", cert, "https://v6.origin.test/hello")
    check("dual stack: one '*:PORT' listener serves IPv4 (mapped) and IPv6 clients; an IPv4 bind works for the IPv4 one",
          r.returncode == 0 and "hello 10.2.0.2" in r.stdout and r2.returncode == 0 and "hello fd02::2" in r2.stdout,
          r.stderr + r2.stderr)
    stop(t)
    lines = open(os.path.join(work, "access.log")).read().splitlines()[n_before:]
    check("dual stack: IPv4 clients and destinations are logged as plain IPv4, not ::ffff:",
          any(" 10.2.0.2:443 v4.origin.test " in l for l in lines) and not any("::ffff:" in l for l in lines), lines)
n_before = len(open(os.path.join(work, "access.log")).read().splitlines())
t = start_titer(BASE, "host no.origin.test -> deny\n")       # everything else: the default
for name in ("a.origin.test", "b.origin.test", "no.origin.test"):
    curl("--resolve", f"{name}:443:10.2.0.2", "--cacert", cert, f"https://{name}/hello")
lab.client.run(sys.executable, "-I", "-c", EARLY, check=False)
lab.client.run(sys.executable, "-I", "-c", SMUGGLE, check=False)
stop(t)
lines = open(os.path.join(work, "access.log")).read().splitlines()[n_before:]
check("access log: exactly one line per connection (5 connections, 5 lines)", len(lines) == 5, lines)
check("access log: connections decided by the default are logged with rule=0, the denying rule as rule=1",
      any(" a.origin.test tls rule=0 ok " in l for l in lines) and any(" no.origin.test tls rule=1 denied " in l for l in lines), lines)
check("access log: a denied connection shows where the client wanted to go",
      any(" 10.2.0.2:443 no.origin.test " in l and " denied " in l for l in lines), lines)

# ---- PROXY header on a transparent listener ---------------------------------------
if "proxyproto" in FEATURES:
    # The header names an IPv6 client, but the connection to titer is IPv4: the original
    # destination must still be looked up as IPv4 (it belongs to the socket, not to the client).
    t = start_titer("listen 0.0.0.0:299 transparent name=lan proxy_protocol\nworkers 2\nhello_timeout 2s\n"
                    "connect_timeout 2s\nidle_timeout 3s\n")
    PPT = textwrap.dedent(r"""
    import socket
    s = socket.create_connection(("10.2.0.2", 8000), timeout=10)
    s.sendall(b"PROXY TCP6 2001:db8::5 2001:db8::6 1000 8000\r\nabcde")
    s.shutdown(socket.SHUT_WR)
    d = b""
    try:
        while True:
            x = s.recv(4096)
            if not x: break
            d += x
    except OSError:
        pass
    print(d.split()[0].decode() if d.split() else "-")
    """)
    r = lab.client.run(sys.executable, "-I", "-c", PPT, check=False)
    stop(t)
    check("PROXY in on a transparent listener: an IPv6 header over an IPv4 connection still reaches the original "
          "(IPv4) destination", r.stdout.strip() == "5", r.stdout + r.stderr)
else:
    skip("PROXY in on a transparent listener", "built without proxyproto")

# ---- JSON access log ------------------------------------------------------------
t = start_titer(BASE, "host no.origin.test -> deny\n", log_format="json")
jpath = os.path.join(work, "access.json")


def json_lines(n, timeout=5):
    """bounded wait for n lines of the JSON access log: titer writes a connection's line when it has closed both
    sides, which may come a few milliseconds after curl ends"""
    end = time.time() + timeout
    while time.time() < end:
        try:
            if open(jpath).read().count("\n") >= n:
                return True
        except OSError:
            pass
        time.sleep(0.02)
    return False


curl("--resolve", "j.origin.test:443:10.2.0.2", "--cacert", cert, "https://j.origin.test/hello")
json_lines(1)
curl("--resolve", "no.origin.test:443:10.2.0.2", "--cacert", cert, "https://no.origin.test/hello")
json_lines(2)
stop(t)
try:
    recs = [json.loads(l) for l in open(jpath)]
except (OSError, ValueError) as e:
    recs = [{"error": str(e)}]
ok = len(recs) == 2
if ok:
    a, d = recs
    ok = (set(a) == {"time", "listener", "client", "dst", "host", "proto", "rule", "result", "up", "down", "ms"}
          and a["host"] == "j.origin.test" and a["proto"] == "tls" and a["rule"] == 0 and a["result"] == "ok"
          and a["listener"] == "lan" and a["dst"] == "10.2.0.2:443" and a["client"].startswith("10.1.0.2:")
          and a["up"] > 0 and a["down"] > 0 and isinstance(a["ms"], int)
          and d["host"] == "no.origin.test" and d["rule"] == 1 and d["result"] == "denied" and d["up"] == 0)
check("access log json: one valid JSON object per connection with the documented fields and values", ok, recs)

# ---- limits ------------------------------------------------------------------
# idle_timeout well above the test's duration, and all sockets checked at the same moment
# (checking them one by one with waits let the idle timeout close the later ones)
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 60s") + "max_connections_per_client 20\n")
HOLD = r"""
import select, socket, sys, time
n, port = int(sys.argv[1]), int(sys.argv[2])
socks, closed = [], 0
for i in range(n):
    # titer refuses an over-limit connection with a reset right after accepting it; under load the
    # reset can arrive before connect() or send() return, which reports it there. Counted as refused;
    # any other error still fails the test.
    try:
        s = socket.create_connection(("10.2.0.2", port), timeout=5)
    except ConnectionResetError:
        closed += 1
        continue
    try:
        s.sendall(b"x")
        socks.append(s)
    except (ConnectionResetError, BrokenPipeError):
        closed += 1
time.sleep(1.5)
readable, _, _ = select.select(socks, [], [], 0)   # a refused connection is readable (RST/EOF)
for s in readable:
    s.setblocking(False)
    try:
        if s.recv(1) == b"":
            closed += 1
    except ConnectionResetError:
        closed += 1
    except BlockingIOError:                         # nothing to read: still open
        pass
print(n - closed)
"""
r = lab.client.run(sys.executable, "-I", "-c", HOLD, "30", "8001", check=False)
check("max_connections_per_client 20: 30 connections from one client -> exactly 20 stay open", r.stdout.strip() == "20", r.stdout + r.stderr)
stop(t)
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 60s") + "max_connections 12\n")
r = lab.client.run(sys.executable, "-I", "-c", HOLD, "30", "8001", check=False)
check("max_connections 12: of 30 connections exactly 12 stay open", r.stdout.strip() == "12", r.stdout + r.stderr)
stop(t)

# ---- concurrency and fd hygiene ---------------------------------------------------
t = start_titer(BASE.replace("idle_timeout 3s", "idle_timeout 30s"))
base_fds = fd_kinds(t.pid)
MANY = r"""
import hashlib, socket, sys, threading
N = int(sys.argv[1])
ok = [0]
lock = threading.Lock()
def one(i):
    try:
        s = socket.create_connection(("10.2.0.2" if i % 2 else "fd02::2", 8000), timeout=30)
        data = i.to_bytes(4, "big") * 1000
        s.sendall(b"x" + data)
        s.shutdown(socket.SHUT_WR)
        ans = b""
        while True:
            d = s.recv(4096)
            if not d: break
            ans += d
        if ans.decode().strip() == "%d %s" % (len(data) + 1, hashlib.sha256(b"x" + data).hexdigest()):
            with lock: ok[0] += 1
    except Exception as e:
        print("err", e, file=sys.stderr)
ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
for t in ts: t.start()
for t in ts: t.join()
print(ok[0])
"""
NCONN = "200" if QUICK else "2000"
r = lab.client.run(sys.executable, "-I", "-c", MANY, NCONN, check=False, timeout=180)
check(f"concurrency: {NCONN} parallel connections (IPv4 and IPv6), every byte verified", r.stdout.strip() == NCONN, r.stdout + r.stderr[-500:])
time.sleep(1)
# each of the 2 workers keeps up to 32 empty pipes (2 descriptors each) for its next connections
now_fds = fd_kinds(t.pid)
check("fd hygiene: after all connections closed titer holds no extra socket or other descriptor, and no more "
      "pipes than its 2 workers keep (2 * 32 pipes)", now_fds[0] == base_fds[0] and now_fds[1] <= base_fds[1] + 2 * 32 * 2,
      f"{now_fds} vs {base_fds}")

# graceful stop: exits 0
check("shutdown: SIGTERM ends titer with exit status 0", stop(t) == 0)

# ---- access log -------------------------------------------------------------
lines = open(os.path.join(work, "access.log")).read().splitlines()
check("access log: one line per connection, with the hostname", any(" www.origin.test tls " in l and " ok " in l for l in lines), lines[:3])
check("access log: denied connections are logged as denied", any("blocked.origin.test" in l and "denied" in l for l in lines))

lab.close()
print(f"tests/integ/test_transparent.py: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
