#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The answers a refused or failed connection gets, case by case, with real clients: a proxy listener's plain HTTP
request and CONNECT (403, 502, 504 with the page and Proxy-Status, before any 200), SOCKS5 and SOCKS 4a (the reply
codes 2, 3, 4, 5, 6 and 91 before any success), a tunnel whose rules need the ClientHello (success first, then the
fatal TLS alert: access_denied 49, unrecognized_name 112, internal_error 80), an sni listener's TLS and plain HTTP
after their hello (the alert, the error page), the error_page template and the built-in page after a reload.
The access log, the origin server's log (what reached it) and titer_error_answers_total are the independent views.

usage: tests/integ/test_answers.py [path/to/titer]     (exit 77 = skipped)
proves: F-ANSWERS F-ERROR-PAGE F-CONNECT-EARLY
"""
import atexit, json, os, re, shutil, signal, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()
os.umask(0o022)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "httpproxy" not in FEATURES or "socks" not in FEATURES:
    print("SKIP: titer was built without httpproxy or socks")
    sys.exit(77)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            sys.exit(1)


def wait_for(cond, bound, step=0.05):
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() >= end:
            return v
        time.sleep(step)


def P(name):
    return os.path.join(work, name)


# names for titer's resolver: this test's own /etc/hosts
open(P("hosts"), "w").write("127.0.0.1 localhost\n10.2.0.2 a.origin.test b.origin.test alpn.origin.test "
                            "x.late.test fronted.test\n")
netlab.sh("mount", "--bind", P("hosts"), "/etc/hosts")


def ossl(*a):
    netlab.sh("openssl", *a, cwd=work)


ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "srv.key",
     "-out", "srv.crt", "-days", "2", "-subj", "/CN=origin.test",
     "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test,DNS:fronted.test")

# a.origin.test:9 never answers: its SYNs are dropped on the way out (a connect timeout every time; an address
# without a neighbour would fail at once once the kernel remembers that)
lab = netlab.Lab("table inet answers {\n chain out {\n  type filter hook output priority 0;\n"
                 "  ip daddr 10.2.0.2 tcp dport 9 drop\n }\n}\n")
srvlog = P("server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), P("srv.crt"), P("srv.key"), srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"


def server_log():
    try:
        return [json.loads(l) for l in open(srvlog)]
    except FileNotFoundError:
        return []


ACCESS, ERR = P("access.log"), P("titer.err")
# rule 1: denied by the name asked for; 2: a deny that needs the hello (passed over before the answer);
# 3: an allow that needs the hello (the tunnel is answered first); 4: another route for one TLS name
open(P("r.conf"), "w").write("host b.origin.test -> deny\nhost alpn.origin.test alpn h2 -> deny\n"
                             "proto tls host .late.test -> allow\nhost fronted.test -> allow upstream 10.2.0.3:443\n"
                             "* -> allow\n")
EPAGE = os.path.join(ROOT, "examples", "pages", "error.html")
shutil.copy(EPAGE, P("error.html"))
os.chmod(P("error.html"), 0o644)
BASE = ("listen 10.1.0.1:3910 proxy name=px\nlisten 10.1.0.1:1080 socks name=sk\nlisten 10.1.0.1:443 sni name=s443\n"
        "listen 10.1.0.1:8444 sni name=s8444\nlisten 10.1.0.1:80 sni name=s80\n"
        f"rules {P('r.conf')}\naccess_log {ACCESS}\nadmin 127.0.0.1:9682\nworkers 2\nhello_timeout 2s\n"
        "connect_timeout 1s\n")
open(P("titer.conf"), "w").write(BASE + f"error_page {P('error.html')}\n")
t = lab.start(None, TITER, "-c", P("titer.conf"), stderr=open(ERR, "w"))
for port in (3910, 1080, 443, 8444, 80):
    netlab.wait_port(None, "10.1.0.1", port)


def curl(*a, timeout=10):
    """curl's exit code, its output (bytes as latin-1: CRLF kept) and its messages"""
    r = subprocess.run(lab.client.argv("curl", "-sS", "--max-time", str(timeout), *a), capture_output=True,
                       timeout=timeout + 5)
    return r.returncode, r.stdout.decode("latin-1"), r.stderr.decode("latin-1")


def access(pat, n=1):
    def got():
        lines = [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []
        return lines if len(lines) >= n else None
    return wait_for(got, 3) or []


def get(path):
    with urllib.request.urlopen(f"http://127.0.0.1:9682{path}", timeout=5) as r:
        return r.read().decode()


def metric(pat):
    x = re.search(pat + r" (\d+)$", get("/metrics"), re.M)
    return int(x.group(1)) if x else -1


# A client of its own in the client namespace (raw bytes on the wire): "pre" sent first, the proxy's answer read
# (an HTTP head, or "pre_n" bytes), then, with "sni", a TLS handshake through Python's ssl module (MemoryBIO:
# the first bytes titer sends back are kept raw, so that an alert's number is read from the wire), and with
# "get" a request inside the session; the answer of each step and the error it ended with.
RAWC = r"""
import json, socket, ssl, sys
a = json.loads(sys.argv[1])
s = socket.create_connection((a["host"], a["port"]), timeout=5)
out = {"pre": "", "raw": "", "tls": "", "http": "", "err": ""}
def recv_head(n):
    got = b""
    while (n and len(got) < n) or (not n and b"\r\n\r\n" not in got):
        d = s.recv(1 if not n else n - len(got))
        if not d:
            break
        got += d
    return got
try:
    for step in a.get("pre", []):
        s.sendall(bytes.fromhex(step[0]))
        out["pre"] += recv_head(step[1]).hex()
    if a.get("rest"):
        s.settimeout(3)
        rest = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            rest += d
        out["pre"] += rest.hex()
    if a.get("sni"):
        if a.get("ca") == "system":
            ctx = ssl.create_default_context()
        elif a.get("ca"):
            ctx = ssl.create_default_context(cafile=a["ca"])
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if a.get("alpn"):
            ctx.set_alpn_protocols(a["alpn"])
        inc, o = ssl.MemoryBIO(), ssl.MemoryBIO()
        t = ctx.wrap_bio(inc, o, server_hostname=a["sni"])
        raw = b""
        while True:
            try:
                t.do_handshake()
                out["tls"] = "ok"
                break
            except ssl.SSLWantReadError:
                d = o.read()
                if d:
                    s.sendall(d)
                r = s.recv(65536)
                if not r:
                    out["tls"] = "eof"
                    break
                raw += r
                inc.write(r)
            except ssl.SSLError as e:
                out["tls"] = e.reason or str(e)
                break
        out["raw"] = raw[:16].hex()
        if out["tls"] == "ok" and a.get("get"):
            t.write(("GET %s HTTP/1.1\r\nHost: %s\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
                     % (a["get"], a["sni"])).encode())
            s.sendall(o.read())
            body = b""
            while True:
                try:
                    chunk = t.read(65536)
                    if not chunk:               # close_notify read
                        break
                    body += chunk
                except ssl.SSLWantReadError:
                    r = s.recv(65536)
                    if not r:
                        break
                    inc.write(r)
                except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                    break
                d = o.read()
                if d:
                    s.sendall(d)
            out["http"] = body.decode("latin-1")
except OSError as e:
    out["err"] = type(e).__name__ + ": " + str(e)
print(json.dumps(out))
"""


def raw(port, pre=(), sni=None, **kw):
    a = {"host": "10.1.0.1", "port": port, "pre": [[b.hex(), n] for b, n in pre], "sni": sni, **kw}
    r = lab.client.run(sys.executable, "-I", "-c", RAWC, json.dumps(a), check=False, timeout=30)
    d = json.loads(r.stdout or '{"pre": "", "raw": "", "tls": "", "http": "", "err": "no output"}')
    d["pre"] = bytes.fromhex(d["pre"])
    d["raw"] = bytes.fromhex(d["raw"])
    return d


def connect(target):
    return (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode(), 0)


def alert(raw_bytes, number):
    """a fatal alert record with this description first on the wire"""
    return raw_bytes[:7] == bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, number])


def socks5(name, port):
    n = name.encode()
    return [(b"\x05\x01\x00", 2), (b"\x05\x01\x00\x03" + bytes([len(n)]) + n + port.to_bytes(2, "big"), 10)]


def socks4a(name, port):
    return [(b"\x04\x01" + port.to_bytes(2, "big") + b"\x00\x00\x00\x01u\x00" + name.encode() + b"\x00", 8)]


PX = "http://10.1.0.1:3910"
HTML = ("-H", "Accept: text/html")

# ---- a proxy listener's plain HTTP request ------------------------------------------------------------------
rc, out, er = curl("-x", PX, "-i", "http://b.origin.test/")
check("plain HTTP, denied: 403 Forbidden with Proxy-Status http_request_denied and the text answer (kept)",
      out.startswith("HTTP/1.1 403 Forbidden") and re.search(r"(?m)^Proxy-Status: \S+; error=http_request_denied\r$", out)
      and out.endswith("\r\n\r\nForbidden\n") and access(r" b\.origin\.test http rule=1 denied "), (rc, out[:400], er))
n_srv = len(server_log())
cases = [("http://nx.origin.test/", "502 Bad Gateway", "dns_error", "resolve-failed",
          "The name of the destination could not be resolved."),
         ("http://a.origin.test:1/", "502 Bad Gateway", "connection_refused", "connect-failed",
          "The destination refused the connection."),
         ("http://a.origin.test:9/", "504 Gateway Timeout", "connection_timeout", "connect-timeout",
          "The destination did not answer within the connect timeout.")]
for url, status, perr, result, detail in cases:
    rc, out, er = curl("-x", PX, "-i", *HTML, url)
    head, _, body = out.partition("\r\n\r\n")
    check(f"plain HTTP {url}: {status}, Proxy-Status {perr}, the error_page template with status, reason and detail",
          head.startswith(f"HTTP/1.1 {status}\r\n") and f"\r\nProxy-Status: " in head and f"; error={perr}\r" in head
          + "\r" and "Content-Type: text/html; charset=utf-8" in head and "titer-example-error" in body and
          f"<b>{status}</b>" in body and f"<code>{result}</code>" in body and detail in body and
          access(rf" {result} "), (rc, out[:900], er))
check("the failed requests reached no server", len(server_log()) == n_srv, server_log()[n_srv:])

# ---- CONNECT: decided and connected before its answer ---------------------------------------------------------
d = raw(3910, [connect("b.origin.test:443")], rest=True)
check("CONNECT, denied by the name asked for: 403 before any 200, Proxy-Status, the text page, then the close",
      d["pre"].startswith(b"HTTP/1.1 403 Forbidden\r\n") and b" 200 " not in d["pre"] and
      re.search(rb"\r\nProxy-Status: \S+; error=http_request_denied\r\n", d["pre"]) and d["pre"].endswith(b"Forbidden\n")
      and access(r" b\.origin\.test unknown rule=1 denied "), d)
rc, out, er = curl("-x", PX, "-k", "https://b.origin.test/")
check("curl: CONNECT tunnel failed, response 403 (exit 56)", rc == 56 and "CONNECT tunnel failed, response 403" in er,
      (rc, er))
for target, status, perr, result in (("nx.origin.test:443", "502 Bad Gateway", "dns_error", "resolve-failed"),
                                     ("a.origin.test:1", "502 Bad Gateway", "connection_refused", "connect-failed"),
                                     ("a.origin.test:9", "504 Gateway Timeout", "connection_timeout",
                                      "connect-timeout")):
    d = raw(3910, [connect(target)], rest=True)
    check(f"CONNECT {target}: {status} before any 200, Proxy-Status {perr}, logged as {result}",
          d["pre"].startswith(f"HTTP/1.1 {status}\r\n".encode()) and b" 200 " not in d["pre"] and
          f"; error={perr}\r\n".encode() in d["pre"] and access(rf" {target.split(':')[0]} .* {result} "), d)
rc, out, er = curl("-x", PX, "-k", "https://nx.origin.test/")
check("curl: CONNECT tunnel failed, response 502 (exit 56)", rc == 56 and "response 502" in er, (rc, er))
n_srv = len(server_log())
d = raw(3910, [connect("a.origin.test:443")], sni="a.origin.test", get="/hello")
check("CONNECT allowed: 200 once the server is connected, then TLS through the same connection",
      d["pre"] == b"HTTP/1.1 200 Connection established\r\n\r\n" and d["tls"] == "ok" and "hello 10.2.0.2" in d["http"]
      and wait_for(lambda: len(server_log()) == n_srv + 1, 3) and server_log()[-1].get("sni") == "a.origin.test", d)
d = raw(3910, [connect("alpn.origin.test:443")], sni="alpn.origin.test", alpn=["h2", "http/1.1"])
check("CONNECT whose deny rule needs the hello (alpn h2): 200, then the alert access_denied (49) on the wire",
      d["pre"].startswith(b"HTTP/1.1 200 ") and alert(d["raw"], 49) and "ACCESS_DENIED" in d["tls"].upper() and
      access(r" alpn\.origin\.test tls rule=2 denied "), d)
n_srv = len(server_log())
d = raw(3910, [connect("alpn.origin.test:443")], sni="alpn.origin.test", get="/hello")
check("the same name without h2: the connection made before the 200 carries the tunnel (one server connection)",
      d["tls"] == "ok" and "hello 10.2.0.2" in d["http"] and wait_for(lambda: len(server_log()) == n_srv + 1, 3) and
      len(server_log()) == n_srv + 1, (d, server_log()[n_srv:]))
d = raw(3910, [connect("a.origin.test:443")], sni="fronted.test", get="/hello")
check("a hello decided by another rule than the CONNECT (upstream 10.2.0.3): connected again by that rule",
      d["tls"] == "ok" and "hello 10.2.0.3" in d["http"], d)
for target, number, word, result in (("x.late.test:1", 80, "INTERNAL_ERROR", "connect-failed"),
                                     ("nx.late.test:443", 112, "UNRECOGNIZED_NAME", "resolve-failed")):
    d = raw(3910, [connect(target)], sni=target.split(":")[0])
    check(f"CONNECT {target} whose allow rule needs the hello: 200 first, then the fatal alert {number} ({result})",
          d["pre"].startswith(b"HTTP/1.1 200 ") and alert(d["raw"], number) and word in d["tls"].upper() and
          access(rf" {target.split(':')[0]} tls rule=3 {result} "), d)

# ---- SOCKS5 and SOCKS 4a -------------------------------------------------------------------------------------
for name, port, code, result in (("b.origin.test", 443, 2, "denied"), ("nx.origin.test", 443, 4, "resolve-failed"),
                                 ("a.origin.test", 1, 5, "connect-failed"), ("a.origin.test", 9, 6,
                                                                              "connect-timeout")):
    d = raw(1080, socks5(name, port), rest=True)
    check(f"SOCKS5 CONNECT {name}:{port}: reply {code} before any success, then the close ({result})",
          d["pre"][:2] == b"\x05\x00" and len(d["pre"]) == 12 and d["pre"][2:4] == bytes([5, code]) and
          access(rf" {name} .* {result} "), d)
rc, out, er = curl("-x", "socks5h://10.1.0.1:1080", "-k", "https://b.origin.test/")
check("curl socks5h: the denial is reported as the server's reply 2 (exit 97)", rc == 97 and "(2)" in er, (rc, er))
rc, out, er = curl("-x", "socks5h://10.1.0.1:1080", "-k", "https://a.origin.test:1/")
check("curl socks5h: a refused port is reply 5 (exit 97)", rc == 97 and "(5)" in er, (rc, er))
d = raw(1080, socks4a("b.origin.test", 443), rest=True)
check("SOCKS 4a CONNECT, denied: reply 91 (rejected) before any 90", d["pre"][:2] == b"\x00\x5b" and len(d["pre"]) == 8, d)
d = raw(1080, socks4a("a.origin.test", 1), rest=True)
check("SOCKS 4a CONNECT to a refused port: reply 91", d["pre"][:2] == b"\x00\x5b", d)
rc, out, er = curl("-x", "socks4a://10.1.0.1:1080", "-k", "https://b.origin.test/")
check("curl socks4a: request rejected (exit 97)", rc == 97 and "rejected" in er.lower(), (rc, er))
d = raw(1080, socks5("x.late.test", 1), sni="x.late.test")
check("SOCKS5 whose allow rule needs the hello: success first, then the alert internal_error (80)",
      d["pre"][2:4] == b"\x05\x00" and alert(d["raw"], 80), d)

# ---- after the hello, without a CA: an sni listener ----------------------------------------------------------
for port, sni, number, word, result in ((443, "b.origin.test", 49, "ACCESS_DENIED", "denied"),
                                        (443, "nx.origin.test", 112, "UNRECOGNIZED_NAME", "resolve-failed"),
                                        (8444, "a.origin.test", 80, "INTERNAL_ERROR", "connect-failed")):
    d = raw(port, sni=sni)
    check(f"sni listener {port}, {sni}: the fatal alert {number} after the hello ({result})",
          alert(d["raw"], number) and word in d["tls"].upper() and access(rf" {sni} tls .*{result} "), d)
rc, out, er = curl("--resolve", "nx.origin.test:443:10.1.0.1", "-k", "https://nx.origin.test/")
check("curl: the alert unrecognized name (exit 35)", rc == 35 and "unrecognized name" in er.lower(), (rc, er))
rc, out, er = curl("--resolve", "a.origin.test:8444:10.1.0.1", "-k", "https://a.origin.test:8444/")
check("curl: the alert internal error (exit 35)", rc == 35 and "internal error" in er.lower(), (rc, er))
rc, out, er = curl("-i", "--resolve", "nx.origin.test:80:10.1.0.1", *HTML, "http://nx.origin.test/")
check("sni listener, plain HTTP: 502 with the error page (no Proxy-Status: no proxy was asked)",
      out.startswith("HTTP/1.1 502 Bad Gateway\r\n") and "Proxy-Status" not in out and "resolve-failed" in out, out[:600])

# ---- the built-in error page after a reload ------------------------------------------------------------------
open(P("titer.conf"), "w").write(BASE)
t.send_signal(signal.SIGHUP)
check("reload without error_page", wait_for(lambda: "reload" in open(ERR).read().lower() or
                                            "configuration" in open(ERR).read().lower(), 5), open(ERR).read()[-600:])


def builtin_page():
    rc, out, er = curl("-x", PX, "-i", *HTML, "http://nx.origin.test/")
    return out if "<h1>Connection failed</h1>" in out else None


out = wait_for(builtin_page, 5, 0.2) or ""
check("the built-in error page: status, reason, detail, the facts; its own Content-Security-Policy",
      "Content-Security-Policy: default-src 'none'" in out and "<dd>502 Bad Gateway</dd>" in out and
      "<dd>resolve-failed</dd>" in out and "could not be resolved" in out and "<code>nx.origin.test</code>" in out and
      "titer-example-error" not in out, out[:1500])
rc, out, er = curl("-x", PX, "-i", "http://nx.origin.test/")
check("without Accept text/html: a line of text with the status and the detail",
      out.endswith("\r\n\r\nBad Gateway: The name of the destination could not be resolved.\n"), out[-200:])
m = get("/metrics")
check("titer_error_answers_total: pages, alerts and replies counted",
      metric(r'titer_error_answers_total\{answer="page"\}') >= 8 and metric(r'titer_error_answers_total\{answer="alert"\}') >= 5
      and metric(r'titer_error_answers_total\{answer="reply"\}') >= 4 and
      metric(r'titer_deny_answers_total\{answer="reply"\}') >= 2, re.findall(r"titer_(?:error|deny)_answers.*", m))
# ---- a CONNECT whose client is silent longer than the server waits ---------------------------------------------
# The upstream is connected for the CONNECT, before its 200; a server that closes a silent connection after 1 s
# (an idle or header timeout) has closed it when the client's first bytes come 1.5 s later: they go on a new
# connection, nothing was sent on the closed one
IMPATIENT = r"""
import socket, sys, threading
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 9300))
s.listen(16)
print("ready", flush=True)
def one(c):
    c.settimeout(1.0)
    try:
        if c.recv(4096):
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
    except OSError:
        pass
    c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
"""
imp = lab.start(lab.server, sys.executable, "-I", "-c", IMPATIENT, stdout=subprocess.PIPE, text=True)
assert imp.stdout.readline().strip() == "ready"
SLOW = r"""
import socket, time
c = socket.create_connection(("10.1.0.1", 3910), timeout=10)
c.sendall(b"CONNECT a.origin.test:9300 HTTP/1.1\r\nHost: a.origin.test:9300\r\n\r\n")
head = b""
while b"\r\n\r\n" not in head:
    d = c.recv(4096)
    if not d:
        break
    head += d
time.sleep(1.5)
c.sendall(b"GET / HTTP/1.1\r\nHost: a.origin.test\r\n\r\n")
got = b""
while True:
    d = c.recv(4096)
    if not d:
        break
    got += d
print(repr((head[:40], got[-6:])))
"""
r = lab.client.run(sys.executable, "-I", "-c", SLOW, check=False, timeout=20)
lines = access(r"10\.2\.0\.2:9300 .* ok ")
check("CONNECT, the client silent 1.5 s, the server closing silent connections after 1 s: the tunnel's request "
      "is answered (connected again for the first bytes)",
      "HTTP/1.1 200 " in r.stdout and "hello\\n" in r.stdout and len(lines) == 1, (r.stdout, r.stderr, lines))
imp.terminate()

t.terminate()
t.wait(timeout=10)

open(P("bad.html"), "w").write("<p>{{oops}}</p>")
os.chmod(P("bad.html"), 0o644)
open(P("t.conf"), "w").write(f"listen 10.1.0.1:3912 proxy\nerror_page {P('bad.html')}\n")
r = subprocess.run([TITER, "-t", "-c", P("t.conf")], capture_output=True, text=True)
check("titer -t: an error_page template with an unknown placeholder is refused, naming the directive",
      r.returncode == 1 and re.search(r"error_page \S+bad\.html: unknown placeholder \{\{oops\}\}", r.stderr + r.stdout),
      (r.returncode, r.stderr))

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
