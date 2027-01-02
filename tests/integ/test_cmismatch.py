#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""connect_mismatch on connections to an address, end to end in unprivileged network
namespaces: a CONNECT to an address (proxy listener), a SOCKS5 CONNECT to an address and a transparent
listener carry a TLS name (or an HTTP Host) the client chose; so does a QUIC flow by TPROXY (hand-made client
Initials). Under an allow-list whose rules test
connect_mismatch, titer looks that name up with its own resolver (the lab's DNS server, tests/integ/dnsserver.py,
which answers every name with 10.2.0.2 and fd02::2) and lets the connection through only when the destination
address is among the answer's addresses: the allowed name sent to 10.2.0.3 is denied, to 10.2.0.2 and fd02::2
(also through a dual-stack listener, IPv4-mapped) allowed; a name whose lookup fails (REFUSED) or never comes
back counts as a mismatch too. The DNS server's own query log shows that no lookup is made for a name no rule
with connect_mismatch is reached for, nor by a rule set without connect_mismatch, which behaves as before.
What reached the server is read from the test server's log, never from titer's output alone.

usage: tests/integ/test_cmismatch.py [path/to/titer]     (exit 77 = skipped)
proves: F-HTTPPROXY F-SOCKS F-PROXY-TRANSPARENT F-QUIC-RELAY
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
HAVE_PX, HAVE_SOCKS = "httpproxy" in FEATURES, "socks" in FEATURES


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


def wait_for(cond, bound):
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() >= end:
            return v
        time.sleep(0.05)


# titer's resolver: no names in /etc/hosts, the lab's DNS server for everything (this mount namespace is private)
hosts, rconf = os.path.join(work, "hosts"), os.path.join(work, "resolv.conf")
open(hosts, "w").write("127.0.0.1 localhost\n")
open(rconf, "w").write("nameserver 10.2.0.2\noptions timeout:5 attempts:1\n")
netlab.etc_file(hosts, "/etc/hosts")
netlab.etc_file(rconf, "/etc/resolv.conf")
nss = os.path.join(work, "nsswitch.conf")                       # not the host's systemd-resolved, whose socket is reached
open(nss, "w").write("hosts: files dns\n")                     # from every network namespace
netlab.etc_file(nss, "/etc/nsswitch.conf")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=allowed.test",
          "-addext", "subjectAltName=DNS:allowed.test,DNS:nocheck.test")
# QUIC by TPROXY on Linux (the blocks of handbook chapter 7), by pf rdr-to on FreeBSD (titer system apply's form);
_ch7 = open(os.path.join(ROOT, "docs", "handbook", "07-tproxy-quic.md")).read()
QBLOCKS = dict(re.findall(r"```\w+ (titer-integ-quic\S*)\n(.*?)```", _ch7, re.S))
# the documented listener port (tcp/udp 299) is the test's own here: its titers listen on unprivileged ports
QBLOCKS = {k: v.replace(" to :299 ", " to :4433 ") for k, v in QBLOCKS.items()}
HAVE_QUIC = "quic" in FEATURES and "titer-integ-quic" in QBLOCKS
lab = netlab.Lab("")
atexit.register(lab.close)
# the clients' ports 80 and 443 to the transparent listener
netlab.redirect("c0", None, [80, 443], "10.1.0.1", 8443, to6="fd01::1")
if HAVE_QUIC and netlab.LINUX:
    netlab.sh("nft", "-f", "-", input=QBLOCKS["titer-integ-quic"])
    for line in QBLOCKS["titer-integ-quic-routing"].splitlines():
        if line.strip():
            netlab.sh(*line.split())
elif HAVE_QUIC:
    # FreeBSD: rdr-to 127.0.0.1; OpenBSD: divert-to the router's address, where the quic listener is bound
    netlab.redirect("c0", None, 443, "10.1.0.1" if netlab.OPENBSD else "127.0.0.1", 4433, proto="udp")
srvlog, dnslog = os.path.join(work, "server.log"), os.path.join(work, "dns.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
dns = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "dnsserver.py"), "10.2.0.2", dnslog,
                stdout=subprocess.PIPE, text=True)
assert dns.stdout.readline().strip() == "ready"

ACCESS, ERR, RULES = os.path.join(work, "access.log"), os.path.join(work, "titer.err"), os.path.join(work, "r.conf")
ALLOW = "allowed.test,refused.test,silent.test"
# the allow-list of handbook chapter 11: the allowed names are checked, nocheck.test is allowed without a check
CHECKED = (f"host {ALLOW} connect_mismatch yes -> deny\n"
           f"host {ALLOW} -> allow\n"
           "host nocheck.test -> allow\n"
           "* -> deny\n")
# the addresses the redirect names (OpenBSD's divert-to reaches only a socket bound to the rule's address)
LISTEN = "listen 10.1.0.1:8443 transparent name=tp\nlisten [fd01::1]:8443 transparent name=tp6\n"
if HAVE_PX:
    LISTEN += "listen 10.1.0.1:3910 proxy name=px\n"
if HAVE_SOCKS:
    LISTEN += "listen 10.1.0.1:1080 socks name=sk\n"


def start(rules, extra="", listen=None):
    open(RULES, "w").write(rules)
    open(ACCESS, "w").close()
    conf = os.path.join(work, "titer.conf")
    open(conf, "w").write(f"{listen or LISTEN}rules {RULES}\naccess_log {ACCESS}\nworkers 2\nhello_timeout 2s\n"
                          "connect_timeout 1s\n" + extra)
    n0 = open(ERR).read().count(" started ") if os.path.exists(ERR) else 0
    p = lab.start(None, TITER, "-c", conf, stderr=open(ERR, "a"))
    if listen:                          # no TCP port to wait for: the start line
        wait_for(lambda: open(ERR).read().count(" started ") > n0, 5)
        return p
    netlab.wait_port(None, "10.1.0.1", 8443)
    if HAVE_PX:
        netlab.wait_port(None, "10.1.0.1", 3910)
    if HAVE_SOCKS:
        netlab.wait_port(None, "10.1.0.1", 1080)
    return p


def stop(p):
    p.terminate()
    rc = p.wait(5)
    tail = "".join(open(ERR).readlines()[-40:]) if os.path.exists(ERR) else ""
    check("SIGTERM: exit 0", rc == 0, f"exit {rc}; the last lines of titer's log:\n{tail}")


# the client: MODE (connect, socks, direct) to ADDR port PORT, then TLS with server name NAME (or plain HTTP with
# Host NAME for port 80); prints the first line of the answer, or the error it ended with
CLIENT = r"""
import socket, ssl, struct, sys
mode, addr, port, name = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
try:
    if mode == "direct":
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(5); s.connect((addr, port))
    elif mode == "connect":
        s = socket.create_connection(("10.1.0.1", 3910), timeout=5)
        h = f"[{addr}]" if ":" in addr else addr
        s.sendall(f"CONNECT {h}:{port} HTTP/1.1\r\nHost: {h}:{port}\r\n\r\n".encode())
        r = b""
        while b"\r\n\r\n" not in r:
            d = s.recv(4096)
            if not d:
                break
            r += d
        if not r.startswith(b"HTTP/1.1 200"):
            print("connect:", r.split(b"\r\n")[0].decode(errors="replace")); sys.exit()
    else:
        s = socket.create_connection(("10.1.0.1", 1080), timeout=5)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        a = socket.inet_pton(fam, addr)
        s.sendall(b"\x05\x01\x00" + (b"\x04" if fam == socket.AF_INET6 else b"\x01") + a + struct.pack(">H", port))
        r = s.recv(64)
        if r[1:2] != b"\x00":
            print("socks: reply", r[1:2].hex()); sys.exit()
    if port == 443:
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        s = c.wrap_socket(s, server_hostname=name)
    s.sendall(f"GET /hello HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
    r = b""
    while True:
        d = s.recv(4096)
        if not d:
            break
        r += d
    print(r.split(b"\r\n\r\n", 1)[-1].decode(errors="replace").strip() if r.startswith(b"HTTP/1.1 200")
          else "answer: " + r.split(b"\r\n")[0].decode(errors="replace"))
except Exception as e:
    print("error:", type(e).__name__, e)
"""


def client(mode, addr, name, port=443):
    r = lab.client.run(sys.executable, "-I", "-c", CLIENT, mode, addr, str(port), name, check=False, timeout=20)
    return r.stdout.strip()


def lines(path):
    try:
        return open(path).read().splitlines()
    except FileNotFoundError:
        return []


def queries():
    return [json.loads(l)["name"] for l in lines(dnslog)]


def case(mode, addr, name, port=443):
    """(client output, the access-log line it made, names the DNS server was asked for, server log entries)"""
    na, nq, ns = len(lines(ACCESS)), len(lines(dnslog)), len(lines(srvlog))
    out = client(mode, addr, name, port)
    got = wait_for(lambda: lines(ACCESS)[na:], 3)
    return out, got[0] if got else "", queries()[nq:], [json.loads(l) for l in lines(srvlog)[ns:]]


def served(entries, local, sni):
    """the server saw a connection to local carrying sni (or the Host of a plain request)"""
    return [e for e in entries if str(e.get("local", "")).startswith(local) and
            (e.get("sni") == sni or e.get("host_header") == sni)]


MODES = [("direct", "transparent listener")]
if HAVE_PX:
    MODES.append(("connect", "CONNECT to an address"))
if HAVE_SOCKS:
    MODES.append(("socks", "SOCKS5 CONNECT to an address"))

t = start(CHECKED)
for mode, what in MODES:
    out, al, q, se = case(mode, "10.2.0.3", "allowed.test")
    check(f"{what}: the allowed TLS name sent to another address (10.2.0.3) is denied as connect_mismatch (rule 1), "
          "after a lookup of the name",
          "hello" not in out and re.search(r" allowed\.test tls rule=1 denied", al) is not None and
          "allowed.test" in q and not served(se, "10.2.0.3", "allowed.test"), (out, al, q, se))
    out, al, q, se = case(mode, "10.2.0.2", "allowed.test")
    check(f"{what}: the allowed TLS name sent to its own address (10.2.0.2) is allowed (rule 2)",
          out == "hello 10.2.0.2" and re.search(r" allowed\.test tls rule=2 ok", al) is not None and
          "allowed.test" in q, (out, al, q))
    out, al, q, se = case(mode, "fd02::2", "allowed.test")
    check(f"{what}: IPv6: the allowed TLS name sent to its AAAA address (fd02::2) is allowed (rule 2)",
          out == "hello fd02::2" and re.search(r" allowed\.test tls rule=2 ok", al) is not None, (out, al, q))
    out, al, q, se = case(mode, "fd02::3", "allowed.test")
    check(f"{what}: IPv6: the allowed TLS name sent to fd02::3 is denied (rule 1)",
          "hello" not in out and re.search(r" allowed\.test tls rule=1 denied", al) is not None and
          not served(se, "fd02::3", "allowed.test"), (out, al, q))
    out, al, q, se = case(mode, "10.2.0.2", "refused.test")
    check(f"{what}: a name whose lookup fails (REFUSED) counts as a mismatch: denied (rule 1)",
          "hello" not in out and re.search(r" refused\.test tls rule=1 denied", al) is not None and
          "refused.test" in q, (out, al, q))
    out, al, q, se = case(mode, "10.2.0.3", "nocheck.test")
    check(f"{what}: a name no rule with connect_mismatch is reached for is decided without a lookup (rule 3)",
          out == "hello 10.2.0.3" and re.search(r" nocheck\.test tls rule=3 ok", al) is not None and
          "nocheck.test" not in q, (out, al, q))

out, al, q, se = case("direct", "10.2.0.2", "silent.test")
check("a name whose lookup never comes back counts as a mismatch at connect_timeout: denied (rule 1)",
      "hello" not in out and re.search(r" silent\.test tls rule=1 denied", al) is not None and "silent.test" in q,
      (out, al, q))
out, al, q, se = case("direct", "10.2.0.3", "allowed.test", port=80)
check("transparent, plain HTTP: the allowed Host sent to another address is denied (rule 1)",
      "hello" not in out and re.search(r" allowed\.test http rule=1 denied", al) is not None and
      not served(se, "10.2.0.3", "allowed.test"), (out, al, q))
out, al, q, se = case("direct", "10.2.0.2", "allowed.test", port=80)
check("transparent, plain HTTP: the allowed Host sent to its own address is allowed (rule 2)",
      out == "hello 10.2.0.2" and re.search(r" allowed\.test http rule=2 ok", al) is not None, (out, al, q))
err = open(ERR).read()
check("the error log tells a mismatch from a failed lookup",
      "connect_mismatch: 10.2.0.3:443 is not an address of allowed.test" in err and
      "the name refused.test could not be looked up (resolve-failed): counted as a mismatch" in err and
      "the name silent.test could not be looked up (resolve-timeout)" in err, err[-2000:])
stop(t)

# the same allow-list without connect_mismatch: as before, no lookup at all, the fronted name passes
t = start(f"host {ALLOW} -> allow\n* -> deny\n")
for mode, what in MODES:
    out, al, q, se = case(mode, "10.2.0.3", "allowed.test")
    check(f"{what}: rules without connect_mismatch: no lookup, allowed as before (rule 1)",
          out == "hello 10.2.0.3" and re.search(r" allowed\.test tls rule=1 ok", al) is not None and not q,
          (out, al, q))
stop(t)

# QUIC flows (a quic listener by TPROXY): the destination is the address the client sent to.
# Hand-made client Initials carry the hello of RFC 9001 A.2, whose name example.com (11 bytes) is swapped for
# silent.test and refused.xyz (the lab's DNS server: no answer, REFUSED).
if HAVE_QUIC:
    from quicinit import HELLO, crypto, initial  # noqa: E402

    def quic_flow(dst, name, port):
        hello = HELLO.replace(b"example.com", name.encode())
        assert len(hello) == len(HELLO)
        code = (f"import socket,sys\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('10.1.0.2',{port}))\n"
                f"s.sendto(bytes.fromhex(sys.argv[1]),('{dst}',443))\n")
        lab.client.run(sys.executable, "-I", "-c", code, initial(bytes(range(1, 9)), 0, crypto(0, hello)).hex(),
                       check=False)

    def quic_line(port):
        got = wait_for(lambda: [l for l in lines(ACCESS) if f" 10.1.0.2:{port} " in l], 4)
        return got[0] if got else ""

    QA = "example.com,silent.test,refused.xyz"
    t = start(f"host {QA} connect_mismatch yes -> deny\nhost {QA} -> allow\n* -> deny\n", "idle_timeout 1s\n",
              listen=f"listen {'10.1.0.1' if netlab.OPENBSD else '0.0.0.0'}:4433 quic name=q\n")
    nq = len(lines(dnslog))
    quic_flow("10.2.0.3", "example.com", 41001)
    al = quic_line(41001)
    check("quic: the allowed name sent to another address (10.2.0.3) is denied as connect_mismatch (rule 1), after "
          "a lookup", re.search(r" 10\.2\.0\.3:443 example\.com quic rule=1 denied", al) is not None and
          "example.com" in queries()[nq:], (al, queries()[nq:]))
    quic_flow("10.2.0.2", "example.com", 41002)
    al = quic_line(41002)
    # OpenBSD: a relayed flow's replies need a socket bound to the server's address, made by titer-opener, which never
    # binds an address of this machine (the lab's server is an rdomain of the same machine) and does not run in the
    # lab: the rule's decision is the same, the flow ends refused (tests/openbsd/test_quic.sh relays QUIC there)
    relayed = r" 10\.2\.0\.2:443 example\.com quic rule=2 " + ("refused up=0 " if netlab.OPENBSD else "closed up=1200 ")
    check("quic: the allowed name sent to its own address (10.2.0.2) is relayed (rule 2)",
          re.search(relayed, al) is not None, al)
    quic_flow("10.2.0.2", "refused.xyz", 41003)
    al = quic_line(41003)
    check("quic: a name whose lookup fails (REFUSED) counts as a mismatch: denied (rule 1)",
          re.search(r" refused\.xyz quic rule=1 denied", al) is not None, al)
    quic_flow("10.2.0.2", "silent.test", 41004)
    al = quic_line(41004)
    check("quic: a name whose lookup never comes back counts as a mismatch at connect_timeout: denied (rule 1)",
          re.search(r" silent\.test quic rule=1 denied", al) is not None, al)
    stop(t)

lab.close()
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
