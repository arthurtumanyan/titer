#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Names resolved by titer for the connections it makes, end to end in unprivileged network
namespaces: the sni listener (connects to the name in the TLS hello or the HTTP Host, on the
port the client connected to), upstreams and 'via' proxies given by name, the next address of
a name and the next upstream of a list when a lookup fails, lookups that take too long
(a DNS server that never answers), a name that resolves to titer itself, and a second TLS
ClientHello on a relayed connection.

usage: tests/integ/test_sni.py [path/to/titer]     (exit 77 = skipped)
proves: F-SNI F-RESOLVE F-TLS-AGAIN
"""
import atexit, json, os, re, shutil, subprocess, sys, tempfile, time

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
# slow.origin.test: an IPv6 address nobody answers first, then the server; self.test: titer itself.
hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 a.origin.test\n10.2.0.3 b.origin.test\n"
                       "fd02::77 slow.origin.test\n10.2.0.2 slow.origin.test\n10.1.0.1 self.test\n"
                       "10.2.0.2 socks.proxy.test\n")
netlab.etc_file(hosts, "/etc/hosts")
# only the file: a name that is not in it fails at once (no DNS server is asked, until the last part)
nss = os.path.join(work, "nsswitch.conf")
open(nss, "w").write("hosts: files\n")
netlab.etc_file(nss, "/etc/nsswitch.conf")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
lab = netlab.Lab("")
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
pxlog = os.path.join(work, "proxies.log")
if "via" in FEATURES:
    px = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "proxies.py"), pxlog)
    netlab.wait_port(lab.server, "10.2.0.2", 1080)

ACCESS, ERR, RULES = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "r.conf")
rules = ("host b.origin.test listener edge -> deny\n"
         "host up.test -> upstream b.origin.test:443\n"
         "host slowup.test -> upstream slow.origin.test:443\n"
         "listener rev host nameup.test -> upstream a.origin.test:443\n")
if "balance" in FEATURES:                       # lists of upstreams
    rules += "host list.test -> upstream nobody.test:443,a.origin.test:443\n"
if "via" in FEATURES:
    rules += ("host via.test -> via socks5://socks.proxy.test:1080\n"
              "host vianame.test -> upstream named.elsewhere.test:443 via socks5://socks.proxy.test:1080\n"
              "host viabad.test -> via socks5://nobody.test:1080\n")
rules += "* -> allow\n"
open(RULES, "w").write(rules)
CONF = (f"listen 10.1.0.1:443 sni name=edge\nlisten 10.1.0.1:80 sni name=edge80\n"
        f"listen 10.1.0.1:8443 reverse name=rev\nrules {RULES}\naccess_log {ACCESS}\n"
        "workers 2\nhello_timeout 2s\nconnect_timeout 1s\n" + os.environ.get("TITER_SNI_EXTRA", ""))
open(os.path.join(work, "titer.conf"), "w").write(CONF)
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "w"))
try:
    netlab.wait_port(None, "10.1.0.1", 443)
except RuntimeError:
    print(open(ERR).read())
    raise


def curl(*a, timeout=10):
    r = lab.client.run("curl", "-sS", "--max-time", str(timeout), *a, check=False, timeout=timeout + 5)
    return r.returncode, r.stdout, r.stderr


def tls(name, port=443, path="/hello"):
    """GET https://name/path, connected to titer (the name only in the SNI and Host)."""
    return curl("-k", "--resolve", f"{name}:{port}:10.1.0.1", f"https://{name}:{port}{path}")


def server_log():
    try:
        return [json.loads(l) for l in open(srvlog)]
    except FileNotFoundError:
        return []


def access(pat, wait=3):
    end = time.monotonic() + wait
    while True:
        lines = [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []
        if lines or time.monotonic() >= end:
            return lines
        time.sleep(0.05)


def err_text():
    return open(ERR).read()


# ---- the sni listener ----------------------------------------------------------------
rc, out, e = tls("a.origin.test")
sl = [r for r in server_log() if r.get("sni") == "a.origin.test"]
check("sni: TLS to the name in the hello, resolved by titer, on the port the client connected to",
      rc == 0 and out == "hello 10.2.0.2\n" and len(sl) == 1 and sl[0].get("port") == 443, (rc, out, e, sl))
rc, out, e = curl("--resolve", "b.origin.test:80:10.1.0.1", "http://b.origin.test/hello")
check("sni: plain HTTP to the name in Host, on port 80", rc == 0 and out == "hello 10.2.0.3\n", (rc, out, e))
rc, out, e = tls("slow.origin.test")
check("sni: a name whose first address does not answer: its next address",
      rc == 0 and out == "hello 10.2.0.2\n" and access(r" slow\.origin\.test .* ok "), (rc, out, e))
rc, out, e = tls("unknown.origin.test")
check("sni: an unknown name is closed, logged as resolve-failed",
      rc != 0 and access(r" unknown\.origin\.test .* resolve-failed ")
      and "cannot resolve unknown.origin.test" in err_text(), (rc, out, e))
n0 = len(server_log())
rc, out, e = curl("-k", "https://10.1.0.1/hello")
check("sni: no name in the hello (an address in the URL) is no-destination; nothing reaches a server",
      rc != 0 and access(r" no-destination ") and len(server_log()) == n0
      and "no host name in a connection on sni listener 'edge'" in err_text(), (rc, out, e))
rc, out, e = tls("b.origin.test")
check("sni: the rules apply (deny)", rc != 0 and access(r" b\.origin\.test .* denied "), (rc, out, e))
rc, out, e = tls("self.test")
check("sni: a name that resolves to titer itself is refused as a loop, with the likely cause",
      rc != 0 and access(r" self\.test .* loop ") and "a name resolved to titer's own address" in err_text(),
      (rc, out, e))

# ---- upstreams given by name -------------------------------------------------------------
rc, out, e = tls("up.test")
check("an upstream given by name is resolved per connection", rc == 0 and out == "hello 10.2.0.3\n", (rc, out, e))
rc, out, e = curl("-k", "--resolve", "nameup.test:8443:10.1.0.1", "https://nameup.test:8443/hello")
check("reverse listener: an upstream given by name", rc == 0 and out == "hello 10.2.0.2\n", (rc, out, e))
if "balance" in FEATURES:
    res = [tls("list.test") for _ in range(4)]
    check("an upstream name that does not resolve: the next upstream of the list (every connection gets through)",
          all(r[0] == 0 and r[1] == "hello 10.2.0.2\n" for r in res) and "cannot resolve nobody.test" in err_text()
          and not access(r" list\.test .* resolve-failed ", wait=0), res)
rc, out, e = tls("slowup.test")
check("an upstream name whose first address does not answer: its next address",
      rc == 0 and out == "hello 10.2.0.2\n", (rc, out, e))

# ---- via proxies given by name ------------------------------------------------------------------
if "via" in FEATURES:
    def px_log():
        try:
            return [json.loads(l) for l in open(pxlog)]
        except FileNotFoundError:
            return []
    rc, out, e = tls("via.test")
    pl = px_log()
    # the proxy resolves every name it does not know to 10.2.0.2
    check("via: a proxy given by name is resolved, and the client's name goes to it as it is",
          rc == 0 and out == "hello 10.2.0.2\n" and any(r.get("host") == "via.test" and r.get("port") == 443 for r in pl),
          (rc, out, e, pl))
    rc, out, e = tls("vianame.test")
    pl = px_log()
    check("via: an upstream given by name goes to the proxy by name (titer does not look it up)",
          rc == 0 and out == "hello 10.2.0.2\n" and any(r.get("host") == "named.elsewhere.test" for r in pl)
          and "cannot resolve named.elsewhere.test" not in err_text(), (rc, out, e, pl))
    rc, out, e = tls("viabad.test")
    check("via: a proxy name that does not resolve fails the connection (resolve-failed)",
          rc != 0 and access(r" viabad\.test .* resolve-failed "), (rc, out, e))
else:
    print("SKIP via: titer was built without via")

# ---- lookups that take too long -------------------------------------------------------------
# a DNS server that never answers, asked for names not in the hosts file
hang = lab.start(lab.server, sys.executable, "-I", "-c",
                 "import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                 "s.bind(('10.2.0.2',53))\nprint('ready',flush=True)\nwhile True: s.recv(4096)",
                 stdout=subprocess.PIPE, text=True)
assert hang.stdout.readline().strip() == "ready"
rconf = os.path.join(work, "resolv.conf")
open(rconf, "w").write("nameserver 10.2.0.2\noptions timeout:5 attempts:1\n")
netlab.etc_file(rconf, "/etc/resolv.conf")
open(nss, "w").write("hosts: files dns\n")      # the bind mount shows the new text
open(RULES, "w").write("host hangup.test -> upstream hang.test:443\n" +
                       ("host hanglist.test -> upstream hang.test:443,a.origin.test:443\n" if "balance" in FEATURES else "")
                       + "* -> allow\n")
t.terminate()
t.wait(timeout=10)
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "a"))
netlab.wait_port(None, "10.1.0.1", 443)
t0 = time.monotonic()
rc, out, e = tls("hang.test")
dt = time.monotonic() - t0
check("sni: a lookup that takes longer than connect_timeout (1 s) ends the connection as resolve-timeout",
      rc != 0 and 0.8 < dt < 4 and access(r" hang\.test .* resolve-timeout ")
      and "cannot resolve hang.test within connect_timeout" in err_text(), (rc, out, e, dt))
rc, out, e = tls("hangup.test")
check("an upstream whose lookup takes too long: resolve-timeout", rc != 0 and access(r" hangup\.test .* resolve-timeout "),
      (rc, out, e))
if "balance" in FEATURES:
    res = [tls("hanglist.test") for _ in range(2)]
    check("an upstream whose lookup takes too long: the next upstream of the list",
          all(r[0] == 0 and r[1] == "hello 10.2.0.2\n" for r in res), res)
rc, out, e = tls("a.origin.test")
check("titer still answers after the lookups that were given up (their late results are dropped)",
      rc == 0 and out == "hello 10.2.0.2\n", (rc, out, e))

# ---- an sni listener is never an open proxy by accident -----------------------------------------
c2 = os.path.join(work, "open.conf")
open(c2, "w").write("listen 0.0.0.0:443 sni\n")
r = subprocess.run([TITER, "-t", "-c", c2], capture_output=True, text=True)
check("an sni listener on all addresses is refused without open_proxy yes",
      r.returncode == 1 and "an sni listener on a public address (or all addresses) would be an open proxy" in r.stderr,
      r.stderr)
open(c2, "w").write("listen 0.0.0.0:443 sni\nopen_proxy yes\n")
r = subprocess.run([TITER, "-t", "-c", c2], capture_output=True, text=True)
check("... and accepted with open_proxy yes", r.returncode == 0, r.stderr)

# ---- an sni listener behind a sender of PROXY headers -----------------------------------
# The header's destination (the address the client reached on a balancer) is not where an sni listener
# connects: the name is. A sink on that address, and the real server of the name on the listener's port.
if "proxyproto" in FEATURES:
    SINKS = r"""
import json, socket, sys, threading
def sink(addr):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr); s.listen(4)
    while True:
        c, _ = s.accept()
        d = c.recv(16)
        print(json.dumps({"at": "%s:%d" % addr, "got": d.hex()}), flush=True)
        c.close()
for a in (("10.2.0.2", 9443), ("10.2.0.3", 7300)):
    threading.Thread(target=sink, args=(a,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""
    HELLO = r"""
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(i, o, server_hostname="a.origin.test")
try:
    obj.do_handshake()
except ssl.SSLWantReadError:
    pass
s = socket.create_connection(("10.1.0.1", 9443), timeout=5)
s.sendall(b"PROXY TCP4 10.9.9.9 10.2.0.3 5555 7300\r\n" + o.read())
s.settimeout(3)
try:
    s.recv(100)
except OSError:
    pass
"""
    sk = lab.start(lab.server, sys.executable, "-I", "-c", SINKS, stdout=subprocess.PIPE, text=True)
    assert sk.stdout.readline().strip() == "ready"
    PPCONF, PPACC = os.path.join(work, "pp.conf"), os.path.join(work, "pp-access.log")
    open(PPCONF, "w").write(f"listen 10.1.0.1:9443 sni name=spp proxy_protocol\nrules {RULES}\naccess_log {PPACC}\n"
                            "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
    tp = lab.start(None, TITER, "-c", PPCONF, stderr=open(os.path.join(work, "pp.err"), "w"))
    netlab.wait_port(None, "10.1.0.1", 9443)
    lab.client.run(sys.executable, "-I", "-c", HELLO, check=False, timeout=15)
    hit = json.loads(sk.stdout.readline())      # the first connection titer made (the client waits for it)
    tp.terminate()
    sk.terminate()
    rest = [json.loads(l) for l in sk.stdout.read().splitlines() if l.startswith("{")]
    check("sni listener with proxy_protocol: the hello goes to the name's server on the listener's port, nothing "
          "to the destination the PROXY header names",
          hit["at"] == "10.2.0.2:9443" and hit["got"].startswith("1603") and
          not any(x["at"] == "10.2.0.3:7300" for x in rest), (hit, rest, open(PPACC).read()))
    check("... the access log names the real client of the header and the name's address",
          re.search(r" spp 10\.9\.9\.9:5555 10\.2\.0\.2:9443 a\.origin\.test tls ", open(PPACC).read()),
          open(PPACC).read())
    check("... SIGTERM: exit 0", tp.wait(5) == 0)

# ---- a second ClientHello on a connection decided by the first ---------------------------------
# A server that records what reaches it and answers a hello with a HelloRetryRequest (or, for plain.test, with a
# ServerHello), and a client that sends its second hello whole or in pieces. No handshake is completed.
AGAIN_SRV = r"""
import json, socket, threading
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
def rec(rnd):
    m = b"\x03\x03" + rnd + b"\0" + b"\x13\x01\0" + b"\0\0"
    m = b"\x02" + len(m).to_bytes(3, "big") + m
    return b"\x16\x03\x03" + len(m).to_bytes(2, "big") + m
def one(c):
    got, first = b"", 0
    try:
        got = c.recv(65536)
        first = len(got)
        c.sendall(rec(b"\x09" * 32 if b"plain.test" in got else RETRY))
        while True:
            b = c.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    print(json.dumps({"first": first, "rest": got[first:].hex()}), flush=True)
    c.close()
l = socket.create_server(("10.2.0.2", 9444))
print("ready", flush=True)
while True:
    c, _ = l.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
"""
AGAIN_CLI = r"""
import socket, sys, time
def hello(name):
    n = name.encode()
    sni = (len(n) + 3).to_bytes(2, "big") + b"\0" + len(n).to_bytes(2, "big") + n
    ext = b"\0\0" + len(sni).to_bytes(2, "big") + sni
    m = b"\x03\x03" + b"\x07" * 32 + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + len(ext).to_bytes(2, "big") + ext
    m = b"\x01" + len(m).to_bytes(3, "big") + m
    return b"\x16\x03\x01" + len(m).to_bytes(2, "big") + m
a, b, step, wait = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == "wait"
s = socket.create_connection(("10.1.0.1", 9444), timeout=5)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.settimeout(5)
second = hello(b) if b != "-" else b"\x17\x03\x03\x00\x20" + b"z" * 32
if sys.argv[4] == "early":                              # early data in front of it, more than one look takes
    second, wait = (b"\x17\x03\x03\x10\x00" + b"e" * 4096) * 3 + second, True
try:
    if wait:
        s.sendall(hello(a))
        if not s.recv(4096):
            sys.exit("closed before the answer")
    else:
        second = hello(a) + second
    for i in range(0, len(second), step):
        s.sendall(second[i:i + step])
        time.sleep(0.002 if step < 1000 else 0)
    s.shutdown(socket.SHUT_WR)
    while s.recv(4096):
        pass
    print("end")
except OSError as e:
    print("reset", e.errno)
"""
sk = lab.start(lab.server, sys.executable, "-I", "-c", AGAIN_SRV, stdout=subprocess.PIPE, text=True)
assert sk.stdout.readline().strip() == "ready"
AGCONF, AGACC = os.path.join(work, "again.conf"), os.path.join(work, "again-access.log")
AGRULES = os.path.join(work, "again-rules.conf")
open(AGRULES, "w").write("host evil.test -> deny\n* -> upstream 10.2.0.2:9444\n")
open(AGCONF, "w").write(f"listen 10.1.0.1:9444 reverse name=again\nrules {AGRULES}\naccess_log {AGACC}\n"
                        "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
ta = lab.start(None, TITER, "-c", AGCONF, stderr=open(os.path.join(work, "again.err"), "w"))
netlab.wait_port(None, "10.1.0.1", 9444)
LEN = 5 + 4 + 2 + 32 + 1 + 4 + 2 + 2 + 4 + 5            # a hello of AGAIN_CLI without its name


def again(first, second, step=65536, wait="wait"):
    r = lab.client.run(sys.executable, "-I", "-c", AGAIN_CLI, first, second, str(step), wait, check=False, timeout=15)
    seen = json.loads(sk.stdout.readline())
    return r.stdout.strip(), seen["first"] - LEN - len(first), bytes.fromhex(seen["rest"])


for step in (65536, 40, 7):
    out, extra, rest = again("good.test", "good.test", step)
    check(f"a second hello for the same name after a retry request reaches the server (pieces of {step})",
          out == "end" and extra == 0 and b"good.test" in rest and len(rest) == LEN + 9, (out, extra, rest))
    out, extra, rest = again("good.test", "evil.test", step)
    check(f"... one for another name does not: the connection is closed (pieces of {step})",
          out.startswith(("reset", "end")) and extra == 0 and len(rest) < LEN + 9, (out, extra, rest))
early = 3 * (5 + 4096)
out, extra, rest = again("good.test", "good.test", 65536, "early")
check("a second hello for the same name behind 12 KB of early data reaches the server",
      out == "end" and extra == 0 and len(rest) == early + LEN + 9, (out, extra, len(rest)))
out, extra, rest = again("good.test", "evil.test", 65536, "early")
check("... one for another name does not", b"evil.test" not in rest and len(rest) < early + LEN + 9, (out, extra, len(rest)))
out, extra, rest = again("good.test", "good.test", 65536, "together")
check("a second hello sent without waiting for the server, the same name: relayed",
      out == "end" and extra + len(rest) == LEN + 9, (out, extra, rest))
out, extra, rest = again("good.test", "evil.test", 65536, "together")
check("... another name in the same piece as the first hello: nothing reaches the server",
      extra == -LEN - 9 and rest == b"", (out, extra, rest))
out, extra, rest = again("plain.test", "-")
check("... after a ServerHello the connection is relayed as it is", out == "end" and rest == b"\x17\x03\x03\x00\x20" +
      b"z" * 32, (out, extra, rest))
lines = open(AGACC).read().splitlines()
bad = [l for l in lines if " bad-hello " in l]
check("... the access log says bad-hello, with the first name", len(bad) == 5 and all(" good.test " in l for l in bad),
      lines)
ta.terminate()
check("... SIGTERM: exit 0", ta.wait(5) == 0)
sk.terminate()

t.terminate()
rc = t.wait(timeout=10)
check("titer stops cleanly (no sanitizer report)", rc == 0 and "Sanitizer" not in err_text(), err_text()[-2000:])
if failed:
    print(err_text()[-3000:])
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
