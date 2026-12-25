#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""TPROXY, reverse proxy, egress choice (bind, dev, mark, upstream) and the PROXY protocol,
end to end in unprivileged network namespaces.

The lab (tests/integ/netlab.py, routing=True) has a second router-server link and an extra
router address. The nftables ruleset and the TPROXY routing commands are read from
handbook chapter 7. Each check is decided by what the origin server observed (peer address,
local address and port, the PROXY header it parsed itself) or by what the client got.

usage: tests/integ/test_routing.py [--quick] [path/to/titer]     (exit 77 = skipped)
proves: F-PROXY-TPROXY F-PROXY-KEEPCLIENT F-ROUTE-BIND F-ROUTE-DEV F-ROUTE-MARK F-ROUTE-UPSTREAM
proves: F-PROXY-REVERSE F-PP-OUT F-PP-IN F-PROXY-LOOP F-PROXY-ACCESSLOG F-CLASSIFIER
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


# ---- the documented TPROXY setup (handbook chapter 7) ----------------------------------------------
admin = open(os.path.join(ROOT, "docs", "handbook", "07-tproxy-quic.md")).read()
m_nft = re.search(r"^```nft titer-integ-tproxy\n(.*?)^```", admin, re.M | re.S)
m_ip = re.search(r"^```sh titer-integ-tproxy-routing\n(.*?)^```", admin, re.M | re.S)
if not m_nft or not m_ip or "{ 80, 443 }" not in m_nft.group(1):
    print("FAIL docs/handbook: blocks 'nft titer-integ-tproxy' / 'sh titer-integ-tproxy-routing' missing")
    sys.exit(1)
# the documented listener port (tcp/udp 299) is the test's own here: its titers listen on unprivileged ports
NFT = m_nft.group(1).replace("{ 80, 443 }", "{ 80, 443, 8000, 8001, 8005 }").replace(" to :299 ", " to :9443 ")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
lab = netlab.Lab(NFT if netlab.LINUX else "", routing=True)
if netlab.LINUX:
    for line in m_ip.group(1).splitlines():
        if line.strip():
            netlab.sh(*line.split())
else:
    # pf: rdr (FreeBSD) or divert-to (OpenBSD) of the lab's client interface; on FreeBSD a tproxy listener without
    # keep_client_ip takes what pf redirects, as a transparent one; the second link's interface is put in FIB 2, so
    # that `dev s2` (the interface's FIB) leaves over it as Linux's SO_BINDTODEVICE does
    netlab.redirect("c0", None, [80, 443, 8000, 8001, 8005], "10.1.0.1", 9443, to6="fd01::1")
    if netlab.FREEBSD:
        netlab.sh("ifconfig", "s2", "fib", "2")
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


ACCESS = os.path.join(work, "access.log")


def start_titer(conf_text, rules_text, port=9443):
    open(os.path.join(work, "rules.conf"), "w").write(rules_text)
    open(os.path.join(work, "titer.conf"), "w").write(
        netlab.divert_listeners(conf_text) + f"workers 2\nhello_timeout 2s\nconnect_timeout 2s\nidle_timeout 5s\nrules rules.conf\naccess_log {ACCESS}\n")
    p = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(os.path.join(work, "titer.err"), "a"))
    netlab.wait_port(None, "0.0.0.0", port)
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


def curl(*a, timeout=15):
    return lab.client.run("curl", "-sS", "--max-time", str(timeout), *a, check=False, timeout=timeout + 5)


def tls(name, addr="10.2.0.2", port=443, family_opt=()):
    host = f"[{addr}]" if ":" in addr else addr
    return curl(*family_opt, "-g", "--resolve", f"{name}:{port}:{host}", "--cacert", cert, f"https://{name}:{port}/hello")


def access_lines():
    try:
        return open(ACCESS).read().splitlines()
    except FileNotFoundError:
        return []


RAW = r"""
import socket, sys
host, port, payload = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode().decode("unicode_escape").encode("latin-1")
s = socket.create_connection((host, port), timeout=10)
print(s.getsockname()[1], flush=True)                # the client's own port, for PROXY header checks
import errno
try:
    s.sendall(payload)
    s.shutdown(socket.SHUT_WR)
except OSError as e:
    # a reset that arrives first shows up here as ECONNRESET, EPIPE or (on shutdown) ENOTCONN
    if e.errno in (errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN):
        print("RST"); sys.exit(0)
    raise
try:
    d = b""
    while True:
        x = s.recv(4096)
        if not x: break
        d += x
    print(repr(d))
except ConnectionResetError:
    print("RST")
"""


def raw(host, port, payload):
    r = lab.client.run(sys.executable, "-I", "-c", RAW, host, str(port), payload, check=False, timeout=30)
    out = r.stdout.split("\n")
    return (int(out[0]) if out and out[0].isdigit() else -1), (out[1] if len(out) > 1 else r.stderr)


# ============================================================================
# TPROXY without and with keep_client_ip
t = start_titer("listen 0.0.0.0:9443 tproxy name=lan\nlisten [::]:9443 tproxy name=lan6\n", "* -> allow\n")
r = tls("tp.origin.test")
recs = wait_log(lambda x: x.get("sni") == "tp.origin.test")
check("tproxy: TLS through a TPROXY listener reaches the server with its SNI", r.returncode == 0 and bool(recs), r.stderr)
check("tproxy: without keep_client_ip the server sees the router's address", bool(recs) and recs[-1]["peer"] == "10.2.0.1", recs)
r = tls("tp3.origin.test", "10.2.0.3")
check("tproxy: the original destination is kept (10.2.0.3 answered)",
      bool(wait_log(lambda x: x.get("sni") == "tp3.origin.test" and x.get("local") == "10.2.0.3")), r.stderr)
r = tls("tp6.origin.test", "fd02::2")
check("tproxy: IPv6", r.returncode == 0 and bool(wait_log(lambda x: x.get("sni") == "tp6.origin.test")), r.stderr)
LOOP = r"""
import socket, subprocess, time
s = socket.create_connection(("10.1.0.1", 9443), timeout=5)
s.sendall(b"x")
time.sleep(0.5)
try:
    n = len([l for l in subprocess.run(["ss", "-Htan", "( dport = :9443 )"], capture_output=True, text=True).stdout.splitlines() if l.strip()])
except FileNotFoundError:
    n = 0
try:
    d = s.recv(10); res = "EOF" if d == b"" else "DATA"
except ConnectionResetError:
    res = "RST"
print(res, n)
"""
r = lab.client.run(sys.executable, "-I", "-c", LOOP, check=False)
p = r.stdout.split()
check("tproxy loop: a direct connection to titer's TPROXY port is reset, not proxied to itself",
      len(p) == 2 and p[0] == "RST", r.stdout + r.stderr)
time.sleep(0.3)
check("tproxy loop: logged as 'loop'", any(" loop " in l and ":9443 " in l for l in access_lines()), access_lines()[-3:])
stop(t)

KEEPCONF = "listen 0.0.0.0:9443 tproxy name=lan keep_client_ip\nlisten [::]:9443 tproxy name=lan6 keep_client_ip\n"
IPFW_SET = None
if netlab.FREEBSD:
    # pf has no divert-reply: titer's ipfw rules (beside pf, set 30) take the server's answers to the client's address
    # to titer; the rules are those `titer system show` prints for this configuration with firewall yes (its listener
    # ports below 1024: the firewall refuses higher ones; the rules do not depend on the port)
    open(os.path.join(work, "keep.conf"), "w").write(KEEPCONF.replace(":9443 ", ":299 ") + "firewall yes\nfirewall_interfaces c0\n")
    r = netlab.sh(TITER, "system", "show", "-c", os.path.join(work, "keep.conf"), check=False)
    m = re.search(r"^ipfw -q /dev/stdin <<'EOF'\n(.*?)^EOF$", r.stdout, re.S | re.M)
    check("keep_client_ip on FreeBSD: titer system show prints titer's ipfw rules (TCP, IPv4 and IPv6)",
          bool(m) and " tcp from not me to any ip4 out " in m.group(1) and " tcp from not me6 to any ip6 out " in m.group(1)
          and "fwd ::1,1023 ip6 from any to any in" in m.group(1) and " sockarg record-state " in m.group(1), r.stdout + r.stderr)
    if m:
        netlab.sh("ipfw", "-q", "/dev/stdin", input=m.group(1))
        IPFW_SET = "30"
if netlab.LINUX or netlab.FREEBSD:
    t = start_titer(KEEPCONF, "host keepdev.origin.test -> dev nosuchdev0\n* -> allow\n")
    r = tls("keep.origin.test")
    recs = wait_log(lambda x: x.get("sni") == "keep.origin.test")
    check("keep_client_ip: the server sees the client's own address (10.1.0.2)",
          r.returncode == 0 and bool(recs) and recs[-1]["peer"] == "10.1.0.2", (r.stderr, recs))
    r = tls("keep6.origin.test", "fd02::2")
    recs = wait_log(lambda x: x.get("sni") == "keep6.origin.test")
    check("keep_client_ip: IPv6 (fd01::2)", r.returncode == 0 and bool(recs) and recs[-1]["peer"] == "fd01::2", (r.stderr, recs))
    before = len(server_log())
    r = tls("keepdev.origin.test")
    time.sleep(0.3)
    check("keep_client_ip with a dev that cannot be used: connect-failed, not sent without it",
          r.returncode != 0 and not [x for x in server_log()[before:] if x.get("sni") == "keepdev.origin.test"]
          and any("keepdev.origin.test" in l and " connect-failed " in l for l in access_lines()), (r.stderr, access_lines()[-2:]))
    stop(t)
    if IPFW_SET:
        netlab.sh("ipfw", "-q", "delete", "set", IPFW_SET)
else:
    print("note keep_client_ip: run by tests/openbsd/test_tproxy.sh with the divert-reply of the anchor titer-test")

# ---- egress choice --------------------------------------------------------------
RULES = """host bind.origin.test -> bind 10.2.0.10
host bindm.origin.test -> bind ::ffff:10.2.0.10
host bind6.origin.test -> bind fd02::10
host dev.origin.test -> dev s2
host mark.origin.test -> mark 0x2
host up.origin.test -> upstream 10.2.0.3:8000
host badbind.origin.test -> bind 10.2.0.10
host loopup.origin.test -> upstream 10.1.0.1:9443
* -> allow
"""
t = start_titer("listen 0.0.0.0:9443 tproxy name=lan\nlisten [::]:9443 tproxy name=lan6\n", RULES)
r = tls("bind.origin.test")
recs = wait_log(lambda x: x.get("sni") == "bind.origin.test")
check("bind: the server sees the chosen source address 10.2.0.10", bool(recs) and recs[-1]["peer"] == "10.2.0.10", (r.stderr, recs))
r = tls("bindm.origin.test")
recs = wait_log(lambda x: x.get("sni") == "bindm.origin.test")
check("bind written as IPv4-mapped IPv6 (::ffff:10.2.0.10) is the IPv4 address", bool(recs) and recs[-1]["peer"] == "10.2.0.10",
      (r.stderr, recs))
r = tls("bind6.origin.test", "fd02::2")
recs = wait_log(lambda x: x.get("sni") == "bind6.origin.test")
check("bind: IPv6 source fd02::10", bool(recs) and recs[-1]["peer"] == "fd02::10", (r.stderr, recs))
if netlab.OPENBSD:     # dev is the routing table of the interface's rdomain there; the lab's second link shares the
    # router's rdomain (tests/openbsd/test_devmark.sh runs OpenBSD's dev with links of their own rdomains)
    print("SKIP dev: the connection leaves through the second link: on OpenBSD dev takes the table of the "
          "interface's rdomain, and the lab's links share one (tests/openbsd/test_devmark.sh)", flush=True)
else:
    r = tls("dev.origin.test")
    recs = wait_log(lambda x: x.get("sni") == "dev.origin.test")
    check("dev: the connection leaves through the second link (server sees 10.3.0.1)",
          bool(recs) and recs[-1]["peer"] == "10.3.0.1", (r.stderr, recs))
r = tls("mark.origin.test")
recs = wait_log(lambda x: x.get("sni") == "mark.origin.test")
check("mark: mark 0x2 selects routing table 102, the second link (server sees 10.3.0.1)",
      bool(recs) and recs[-1]["peer"] == "10.3.0.1", (r.stderr, recs))
r = tls("nomark.origin.test")
recs = wait_log(lambda x: x.get("sni") == "nomark.origin.test")
check("mark: without the mark the normal route is used (server sees 10.2.0.1)",
      bool(recs) and recs[-1]["peer"] == "10.2.0.1", (r.stderr, recs))
# upstream override: the client asked for 10.2.0.2:8000; the rule sends it to 10.2.0.3:8000
before = len(server_log())
req = "GET / HTTP/1.1\\r\\nHost: up.origin.test\\r\\n\\r\\n"
nreq = len(req.encode().decode("unicode_escape"))          # the bytes actually sent
cport, ans = raw("10.2.0.2", 8000, req)
recs = [x for x in server_log()[before:] if x.get("port") == 8000]
check("upstream: the rule's upstream (10.2.0.3:8000) is used instead of the original destination (10.2.0.2)",
      bool(recs) and recs[-1].get("local") == "10.2.0.3" and recs[-1].get("received") == nreq
      and ans.startswith(f"b'{nreq} "),
      (recs, ans))
before = len(server_log())
r = tls("badbind.origin.test", "fd02::2")
time.sleep(0.5)
check("bind with the wrong address family: client reset, server not reached, logged as connect-failed",
      r.returncode != 0 and not [x for x in server_log()[before:] if x.get("sni") == "badbind.origin.test"]
      and any("badbind.origin.test" in l and " connect-failed " in l for l in access_lines()), (r.stderr, access_lines()[-2:]))
r = tls("loopup.origin.test")
time.sleep(0.3)
check("upstream pointing at titer itself is refused as 'loop'", r.returncode != 0 and
      any("loopup.origin.test" in l and " loop " in l for l in access_lines()), access_lines()[-2:])
stop(t)

# ---- PROXY protocol out -----------------------------------------------------------
for ver in (1, 2):
    t = start_titer("listen 0.0.0.0:9443 tproxy name=lan\nlisten [::]:9443 tproxy name=lan6\n",
                    f"* -> proxy_protocol v{ver}\n")
    for addr, fmt in (("10.2.0.2", "{}:{}"), ("fd02::2", "[{}]:{}")):
        before = len(server_log())
        cport, ans = raw(addr, 8005, "x" * 1000)
        client = "10.1.0.2" if ":" not in addr else "fd01::2"
        recs = [x for x in server_log()[before:] if x.get("port") == 8005]
        pp = recs[-1].get("pp") if recs else None
        ok = (pp is not None and pp.get("version") == ver and pp.get("src") == fmt.format(client, cport)
              and pp.get("dst") == fmt.format(addr, 8005) and recs[-1].get("received") == 1000
              and ans.startswith("b'1000 "))
        check(f"PROXY v{ver} out ({addr}): the server reads the client's address and port and the original "
              f"destination, then exactly the client's bytes", ok, (pp, recs[-1:] if recs else None, ans))
    stop(t)
t = start_titer("listen [::]:9443 tproxy name=lan6\nlisten 0.0.0.0:9443 tproxy name=lan\n",
                "* -> upstream 10.2.0.2:8005 proxy_protocol v1\n")
before = len(server_log())
cport, ans = raw("fd02::2", 8000, "y" * 10)
recs = [x for x in server_log()[before:] if x.get("port") == 8005]
check("PROXY out to an IPv4 upstream for an IPv6 client: the header carries the client and the address it "
      "wanted (both IPv6), not the upstream", bool(recs) and recs[-1].get("pp", {}).get("src") == f"[fd01::2]:{cport}"
      and recs[-1].get("pp", {}).get("dst") == "[fd02::2]:8000" and recs[-1].get("received") == 10, recs)
stop(t)

# a name to connect to has no address: the header names the one the client connected to (titer's)
t = start_titer("listen 10.1.0.1:9447 sni name=sn\nlisten 10.1.0.1:9448 proxy name=px\n",
                "listener sn -> upstream 10.2.0.2:8005 proxy_protocol v1\n"
                "listener px -> upstream 10.2.0.2:8005 proxy_protocol v1\n", port=9447)
for lport, payload in ((9447, "GET / HTTP/1.1\\r\\nHost: pp.sni.test\\r\\n\\r\\n"),
                       (9448, "CONNECT pp.px.test:443 HTTP/1.1\\r\\nHost: pp.px.test:443\\r\\n\\r\\nq")):
    before = len(server_log())
    cport, ans = raw("10.1.0.1", lport, payload)
    recs = [x for x in server_log()[before:] if x.get("port") == 8005]
    got = recs[-1].get("pp", {}) if recs else {}
    check(f"PROXY out on {'an sni' if lport == 9447 else 'a proxy'} listener with an upstream: the client and the "
          f"address it connected to (not UNKNOWN)",
          got.get("src") == f"10.1.0.2:{cport}" and got.get("dst") == f"10.1.0.1:{lport}", (recs, ans))
stop(t)

# ---- reverse proxy and PROXY protocol in ---------------------------------------------
t = start_titer("listen 0.0.0.0:9444 reverse name=rev\nlisten 0.0.0.0:9445 reverse name=lb proxy_protocol\n"
                "listen *:9446 reverse name=ds\n"
                "max_connections_per_client 1\n",
                "listener rev host www.origin.test -> upstream 10.2.0.2:443\n"
                "listener rev host self.origin.test -> upstream 10.1.0.1:9444\n"
                "listener rev host self6.origin.test -> upstream [fd01::1]:9444\n"
                "listener rev host far.origin.test -> upstream 10.2.0.2:9446\n"
                "listener ds -> upstream 10.2.0.2:8005 proxy_protocol v1\n"
                "listener lb client 198.51.100.0/24 -> deny\n"
                "listener lb host greet.pp.test -> upstream 10.2.0.2:8002\n"
                "listener lb -> upstream 10.2.0.2:8005 proxy_protocol v2\n"
                "listener rev -> deny\n", port=9444)
r = curl("--resolve", "www.origin.test:9444:10.1.0.1", "--cacert", cert, "https://www.origin.test:9444/hello")
recs = wait_log(lambda x: x.get("sni") == "www.origin.test")
check("reverse: a client connecting to titer reaches the rule's upstream with its SNI",
      r.returncode == 0 and r.stdout.startswith("hello 10.2.0.2") and bool(recs), r.stderr)
r = curl("--resolve", "nope.origin.test:9444:10.1.0.1", "--cacert", cert, "https://nope.origin.test:9444/hello")
check("reverse: no matching upstream -> refused", r.returncode != 0)
r = curl("--resolve", "self.origin.test:9444:10.1.0.1", "--cacert", cert, "https://self.origin.test:9444/hello")
time.sleep(0.3)
check("reverse: an upstream that is titer itself is refused as 'loop'",
      r.returncode != 0 and any("self.origin.test" in l and " loop " in l for l in access_lines()), access_lines()[-2:])
r = curl("--resolve", "self6.origin.test:9444:10.1.0.1", "--cacert", cert, "https://self6.origin.test:9444/hello")
time.sleep(0.3)
check("reverse: an IPv6 upstream that is titer itself is refused as 'loop'",
      r.returncode != 0 and any("self6.origin.test" in l and " loop " in l for l in access_lines()), access_lines()[-2:])
# with ip_nonlocal_bind every address binds: that alone must not make a destination titer itself
# (Linux only: the BSDs bind a foreign address per socket, IP_BINDANY or SO_BINDANY, with no such switch)
NONLOCAL = ("/proc/sys/net/ipv4/ip_nonlocal_bind", "/proc/sys/net/ipv6/ip_nonlocal_bind") if netlab.LINUX else ()
was = [open(f).read() for f in NONLOCAL]
for f in NONLOCAL:
    open(f, "w").write("1")
r = curl("--resolve", "far.origin.test:9444:10.1.0.1", "--cacert", cert, "https://far.origin.test:9444/hello")
time.sleep(0.3)
far = [l for l in access_lines() if "far.origin.test" in l]
check("ip_nonlocal_bind on: an upstream elsewhere on one of titer's ports is not taken for titer (connect-failed, "
      "not loop)", r.returncode != 0 and far and " connect-failed " in far[-1], far[-1:])
for name in ("self", "self6"):
    r = curl("--resolve", f"{name}.origin.test:9444:10.1.0.1", "--cacert", cert, f"https://{name}.origin.test:9444/hello")
    time.sleep(0.3)
    own = [l for l in access_lines() if f" {name}.origin.test " in l]
    check(f"ip_nonlocal_bind on: an {'IPv4' if name == 'self' else 'IPv6'} upstream that is titer itself is still a loop",
          r.returncode != 0 and len(own) >= 2 and " loop " in own[-1], own[-2:])
for f, v in zip(NONLOCAL, was):
    open(f, "w").write(v)
for addr, want in (("10.1.0.1", "10.1.0.2:"), ("fd01::1", "[fd01::2]:")):
    before = len(server_log())
    cport, ans = raw(addr, 9446, "d" * 4)
    recs = [x for x in server_log()[before:] if x.get("port") == 8005]
    got = recs[-1].get("pp", {}) if recs else {}
    check(f"dual stack '*:PORT' listener, {'IPv4' if '.' in addr else 'IPv6'} client: the PROXY header names the "
          f"client in its own family (IPv4 not as ::ffff:)",
          got.get("src") == f"{want}{cport}" and got.get("dst", "").startswith(f"{addr}:9446" if '.' in addr
                                                                              else f"[{addr}]:9446"), (recs, ans))
before = len(server_log())
cport, ans = raw("10.1.0.1", 9445, "PROXY TCP4 203.0.113.5 10.1.0.1 4321 9445\\r\\n" + "z" * 50)
recs = [x for x in server_log()[before:] if x.get("port") == 8005]
check("PROXY in (v1) -> out (v2): the server sees the client named in the incoming header",
      bool(recs) and recs[-1].get("pp", {}).get("src") == "203.0.113.5:4321"
      and recs[-1].get("pp", {}).get("dst") == "10.1.0.1:9445" and recs[-1].get("received") == 50, (recs, ans))
v2 = "\\r\\n\\r\\n\\x00\\r\\nQUIT\\n\\x21\\x11\\x00\\x0c" + "\\xcb\\x00\\x71\\x06" + "\\x0a\\x01\\x00\\x01" + "\\x10\\xe1\\x24\\xe5"
before = len(server_log())
cport, ans = raw("10.1.0.1", 9445, v2 + "q" * 7)
recs = [x for x in server_log()[before:] if x.get("port") == 8005]
check("PROXY in (v2): binary header accepted, its client used",
      bool(recs) and recs[-1].get("pp", {}).get("src") == "203.0.113.6:4321" and recs[-1].get("received") == 7, (recs, ans))
before = len(server_log())
cport, ans = raw("10.1.0.1", 9445, "PROXY TCP4 198.51.100.7 10.1.0.1 4321 9445\\r\\n" + "z" * 5)
time.sleep(0.3)
check("PROXY in: rules see the header's client (198.51.100.0/24 denied, server never reached)",
      not [x for x in server_log()[before:] if x.get("port") == 8005] and ans in ("b''", "RST"), ans)
before = len(server_log())
cport, ans = raw("10.1.0.1", 9445, "GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
time.sleep(0.3)
check("PROXY in: a connection without a header is reset and logged as bad-proxy-header",
      ans == "RST" and not server_log()[before:] and any(" bad-proxy-header " in l for l in access_lines()), (ans, access_lines()[-1:]))
before = len(server_log())
cport, ans = raw("10.1.0.1", 9445, "PROXY UNKNOWN\\r\\n" + "u" * 3)
recs = [x for x in server_log()[before:] if x.get("port") == 8005]
check("PROXY in: UNKNOWN keeps the connection's own client address",
      bool(recs) and recs[-1].get("pp", {}).get("src", "").startswith("10.1.0.2:"), recs)
HOLD2 = r"""
import socket, sys, time
def conn(src):
    s = socket.create_connection(("10.1.0.1", 9445), timeout=5)
    s.sendall(("PROXY TCP4 %s 10.1.0.1 1000 9445\r\nx" % src).encode())
    return s
a, b, c = conn("203.0.113.20"), conn("203.0.113.21"), conn("203.0.113.20")
time.sleep(1.0)
def state(s):
    s.setblocking(False)
    try:
        d = s.recv(1)
        return "closed" if d == b"" else "data"
    except ConnectionResetError:
        return "closed"
    except BlockingIOError:
        return "open"
print(state(a), state(b), state(c))
"""
r = lab.client.run(sys.executable, "-I", "-c", HOLD2, check=False)
st = r.stdout.split()
# a and c name the same client: exactly one of them gets the single slot (with two workers either
# may be processed first); b names another client and must be open
check("PROXY in: the per-client limit (1) counts the header's clients, not the sender",
      len(st) == 3 and st[1] == "open" and sorted([st[0], st[2]]) == ["closed", "open"], r.stdout + r.stderr)
# a connection to the PROXY listener that ends before its header was never counted: its end must not
# release a slot of the sender's own address (counted on a listener without PROXY protocol)
HOLD3 = r"""
import socket, time
h = socket.create_connection(("10.1.0.1", 9446), timeout=5)
h.sendall(b"x")
time.sleep(0.3)
b = socket.create_connection(("10.1.0.1", 9445), timeout=5)
b.sendall(b"GET / HTTP/1.1\r\n\r\n")
try:
    b.recv(1)
except OSError:
    pass
b.close()
time.sleep(0.3)
s = socket.create_connection(("10.1.0.1", 9446), timeout=5)
s.settimeout(1)
try:
    s.sendall(b"y")                 # refused at once: OpenBSD's reset may come before this send
    print("closed" if s.recv(1) == b"" else "data")
except (ConnectionResetError, BrokenPipeError):
    print("closed")
except socket.timeout:
    print("open")
"""
r = lab.client.run(sys.executable, "-I", "-c", HOLD3, check=False)
check("PROXY in: a connection that ends before its header releases nothing: the sender's own limit (1) holds",
      r.stdout.strip() == "closed", r.stdout + r.stderr)
# A header and the request behind it may arrive in any pieces. Each case names its own client
# (the limit is 1 per client), all run at the same time. The 8002 server greets at once, so a
# greeting proves that the host rule matched; "together" must be decided without waiting for
# hello_timeout (2 s).
PIECES = r"""
import socket, sys, threading, time
H = "PROXY TCP4 %s 10.1.0.1 1000 9445\r\n"
REQ = b"GET / HTTP/1.1\r\nHost: greet.pp.test\r\n\r\n"
res = {}
def mk():
    return socket.create_connection(("10.1.0.1", 9445), timeout=5)
def greeted(s, t):
    s.settimeout(t)
    try:
        return s.recv(3) == b"hi\n"
    except OSError:
        return False
def split_header():
    s, h = mk(), (H % "203.0.113.50").encode()
    s.sendall(h[:12]); time.sleep(0.3); s.sendall(h[12:]); time.sleep(0.3); s.sendall(REQ)
    res["split_header"] = greeted(s, 1.5)
def split_request():
    s = mk()
    s.sendall((H % "203.0.113.51").encode() + REQ[:20]); time.sleep(0.3); s.sendall(REQ[20:])
    res["split_request"] = greeted(s, 1.5)
def together():
    s = mk()
    s.sendall((H % "203.0.113.52").encode() + REQ)
    res["together"] = greeted(s, 1.2)
def incomplete():
    s = mk()
    s.sendall(b"PROXY TCP4 203.0.113.53 10.1")
    s.settimeout(4)
    try:
        res["incomplete"] = "closed" if s.recv(16) == b"" else "data"
    except ConnectionResetError:
        res["incomplete"] = "closed"
    except OSError:
        res["incomplete"] = "open"
def eof_partial():
    s = mk()
    s.sendall((H % "203.0.113.54").encode() + REQ[:20]); s.shutdown(socket.SHUT_WR)
    s.settimeout(1.5); d = b""
    try:
        while True:
            x = s.recv(4096)
            if not x: break
            d += x
    except OSError:
        pass
    res["eof_partial"] = d.split()[0].decode("latin-1") if d.split() else "-"   # bytes the server got
ts = [threading.Thread(target=f) for f in (split_header, split_request, together, incomplete, eof_partial)]
for t in ts: t.start()
for t in ts: t.join()
print(" ".join(f"{k}={res.get(k)}" for k in ("split_header", "split_request", "together", "incomplete", "eof_partial")))
"""
bad_before = sum(" bad-proxy-header " in l for l in access_lines())
r = lab.client.run(sys.executable, "-I", "-c", PIECES, check=False, timeout=30)
res = dict(kv.split("=", 1) for kv in r.stdout.split())
check("PROXY in: a header split into two pieces is reassembled; the request behind it is routed by host",
      res.get("split_header") == "True", r.stdout + r.stderr)
check("PROXY in: header and part of the request first, the rest later: routed by host",
      res.get("split_request") == "True", r.stdout + r.stderr)
check("PROXY in: header and request together are decided at once, not at hello_timeout",
      res.get("together") == "True", r.stdout + r.stderr)
check("PROXY in: header, partial request, end of stream: forwarded at once without hostname (default rule)",
      res.get("eof_partial") == "20", r.stdout + r.stderr)
time.sleep(0.3)
bad = [l for l in access_lines() if " bad-proxy-header " in l]
check("PROXY in: a header still incomplete at hello_timeout is reset as bad-proxy-header, never forwarded",
      res.get("incomplete") == "closed" and len(bad) == bad_before + 1
      and not [x for x in server_log() if "203.0.113.53" in json.dumps(x)], (res, bad[-1:]))
# the per-client slot taken for the header's client is given back when the connection ends
ok = True
for i in range(2):
    cport, ans = raw("10.1.0.1", 9445, "PROXY TCP4 203.0.113.60 10.1.0.1 1000 9445\\r\\n" + "y" * 5)
    ok = ok and ans.startswith("b'5 ")
    wait_access = time.time() + 5
    while time.time() < wait_access and sum("203.0.113.60" in l for l in access_lines()) <= i:
        time.sleep(0.05)
check("PROXY in: the header client's slot is released at close (limit 1, two connections one after the other)",
      ok, ans)
stop(t)

# ---- bind classifier ----------------------------------------------------------------
# A classifier on a unix socket: it answers
# "category<TAB>address" per host name, in several forms, and logs every question.
CLS = r"""
import json, os, socket, sys, threading, time
path, logpath = sys.argv[1], sys.argv[2]
ANS = {"cls1.origin.test": b"web\t10.2.0.10\n", "cls6.origin.test": b"web\tfd02::10\n",
       "cls0.origin.test": b"default\t0.0.0.0\n", "clshttp.origin.test": b"HTTP/1.0 200 OK\r\n\r\ncat\t10.2.0.10\n",
       "clsbad.origin.test": b"garbage\n", "clsopen.origin.test": b"web\t10.2.0.10\n",
       "clsv4for6.origin.test": b"web\t10.2.0.10\n", "clsnoeol.origin.test": b"web\t10.2.0.10",
       "clslong.origin.test": b"x" * 600}
def h(c):
    req = b""
    for _ in range(500):                      # look at the question without taking it yet
        req = c.recv(4096, socket.MSG_PEEK)
        if not req or b"\r\n\r\n" in req:
            break
        time.sleep(0.01)
    if b"\r\n\r\n" not in req:
        return
    host = [l.split(b":", 1)[1].strip().decode() for l in req.split(b"\r\n") if l.lower().startswith(b"host:")][0]
    with open(logpath, "a") as f:
        f.write(json.dumps({"host": host, "request": req.decode()}) + "\n")
    if host == "clsreset.origin.test":
        c.close()                             # closed with the question unread: titer gets a reset
        return
    c.recv(len(req))
    if host in ("clsslow.origin.test", "clsgone.origin.test"):
        time.sleep(2)
    end = "sent"
    try:
        if host == "clssplit.origin.test":    # the answer in two pieces, split inside the address
            c.sendall(b"web\t10.2.")
            time.sleep(0.1)
            c.sendall(b"0.10\n")
        elif host == "clsempty.origin.test":
            end = "none"                      # no answer at all
        else:
            c.sendall(ANS.get(host, b"none\t0.0.0.0\n"))
    except OSError as e:                      # titer gave up on this question and closed
        end = type(e).__name__
    with open(logpath, "a") as f:
        f.write(json.dumps({"host": host, "end": end}) + "\n")
    if host == "clsopen.origin.test":
        time.sleep(3)                         # the answer is complete without the end of the connection
    c.close()
if os.path.exists(path):
    os.unlink(path)
s = socket.socket(socket.AF_UNIX)
s.bind(path)
s.listen(64)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
"""
CSOCK, CLOG = os.path.join(work, "classifier.sock"), os.path.join(work, "classifier.log")
CERR = os.path.join(work, "classifier.err")


def start_classifier():
    p = lab.start(None, sys.executable, "-I", "-c", CLS, CSOCK, CLOG, stdout=subprocess.PIPE, text=True,
                  stderr=open(CERR, "a"))
    assert p.stdout.readline().strip() == "ready"
    return p


def cls_records(host):
    try:
        return [r for r in map(json.loads, open(CLOG)) if r["host"] == host]
    except FileNotFoundError:
        return []


def asked(host):
    return sum("request" in r for r in cls_records(host))


def peer_for(name, addr="10.2.0.2"):
    r = tls(name, addr)
    recs = wait_log(lambda x: x.get("sni") == name)
    return (recs[-1]["peer"] if recs and r.returncode == 0 else None), r


cls = start_classifier()
t = start_titer("listen 0.0.0.0:9443 tproxy name=lan\nlisten [::]:9443 tproxy name=lan6\n"
                f"classifier {CSOCK}\nclassifier_timeout 300ms\nclassifier_ttl 2s\n", "* -> bind classifier\n")
p, r = peer_for("cls1.origin.test")
check("bind classifier: the classifier's address is the source (10.2.0.10)", p == "10.2.0.10", (p, r.stderr))
reqs = [json.loads(l) for l in open(CLOG)]
reqs = [r for r in reqs if "request" in r]
check("the classifier is asked GET /cc with the name in Host:",
      reqs and reqs[0]["request"] == "GET /cc HTTP/1.0\r\nHost: cls1.origin.test\r\nConnection: Close\r\n\r\n", reqs[:1])
p, r = peer_for("cls6.origin.test", "fd02::2")
check("bind classifier: an IPv6 answer for an IPv6 destination (fd02::10)", p == "fd02::10", (p, r.stderr))
p, r = peer_for("clsv4for6.origin.test", "fd02::2")
ref, _ = peer_for("clsnone6.origin.test", "fd02::2")          # answered 0.0.0.0: the default route
check("an IPv4 answer for an IPv6 destination: the default route (the same source as without an answer)",
      p is not None and p == ref, (p, ref))
p, r = peer_for("cls0.origin.test")
check("0.0.0.0 from the classifier: the default route", p == "10.2.0.1", (p, r.stderr))
p, r = peer_for("clshttp.origin.test")
check("an answer behind an HTTP head is read from its body", p == "10.2.0.10", (p, r.stderr))
p, r = peer_for("clsbad.origin.test")
check("an answer without an address: the default route", p == "10.2.0.1", (p, r.stderr))
p, r = peer_for("clsnoeol.origin.test")
check("an answer without a newline, ended by closing the connection, is used", p == "10.2.0.10", (p, r.stderr))
p, r = peer_for("clssplit.origin.test")
check("an answer that arrives in two pieces (split inside the address) is read whole", p == "10.2.0.10", (p, r.stderr))
for name, why in (("clslong", "an answer longer than 512 bytes"), ("clsempty", "no answer before the end"),
                  ("clsreset", "a reset connection")):
    p, r = peer_for(f"{name}.origin.test")
    p2, r2 = peer_for(f"{name}.origin.test")
    check(f"{why}: the default route, and it is not cached (asked again)",
          p == p2 == "10.2.0.1" and asked(f"{name}.origin.test") == 2, (p, p2, asked(f"{name}.origin.test")))
# a unix socket closed with the question unread: Linux resets the peer, FreeBSD and OpenBSD end its stream (unix(4))
check("the reset is logged", ("classifier: Connection reset by peer; using the default route for clsreset.origin.test"
                              if netlab.LINUX else "classifier: no answer for clsreset.origin.test; using the default route")
      in open(os.path.join(work, "titer.err")).read())
longname = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 49 + ".origin.test"   # 253 characters
tls(longname)
tls(longname)
time.sleep(0.2)
check("the answer for a name of 253 characters (the longest) is cached too", asked(longname) == 1, asked(longname))
t0 = time.monotonic()
p, r = peer_for("clsopen.origin.test")
dt = time.monotonic() - t0
check(f"a complete answer line is used without waiting for the classifier to close ({dt:.2f} s)",
      p == "10.2.0.10" and dt < 1.5, (p, dt))
t0 = time.monotonic()
p, r = peer_for("clsslow.origin.test")
dt = time.monotonic() - t0
check(f"a classifier slower than classifier_timeout (300 ms): the default route ({dt:.2f} s)",
      p == "10.2.0.1" and 0.3 <= dt < 1.5, (p, dt))
t0 = time.monotonic()
peer_for("clsslow.origin.test")
check(f"a classifier that was too slow is asked again next time (no answer is not cached)",
      asked("clsslow.origin.test") == 2, asked("clsslow.origin.test"))
GONE = r"""
import socket, ssl, struct, time
ctx = ssl.create_default_context()
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(inc, out, server_hostname="clsgone.origin.test")
try:
    tls.do_handshake()
except ssl.SSLWantReadError:
    pass
s = socket.create_connection(("10.2.0.2", 443), timeout=5)
s.sendall(out.read())                                 # a real ClientHello, then a reset
time.sleep(0.1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
s.close()
"""
lab.client.run(sys.executable, "-I", "-c", GONE, check=False, timeout=10)
gone = []
end = time.monotonic() + 3
while not gone and time.monotonic() < end:
    gone = [l for l in access_lines() if " clsgone.origin.test " in l]
    time.sleep(0.05)
ms = int(re.search(r" ms=(\d+)", gone[0]).group(1)) if gone else -1
check(f"a client that resets while the classifier is asked is closed at once ({ms} ms; classifier_timeout 300 ms)",
      gone and " client-closed " in gone[0] and 0 <= ms < 290, gone)
cport, ans = raw("10.2.0.2", 8000, "z" * 10)
time.sleep(0.2)
check("a connection without a host name is not asked about (default route), and is served",
      ans.startswith("b'10 ") and all(json.loads(l)["host"] for l in open(CLOG)), ans)
# a fresh answer first: the first question of this name (above) may be older than classifier_ttl on a slow host
# (OpenBSD lab: the cases between took more than 2 s), and its expiry is not what is checked here
peer_for("cls1.origin.test")
n1 = asked("cls1.origin.test")
for _ in range(3):
    peer_for("cls1.origin.test")
check("answers are cached: three more connections, no more questions", asked("cls1.origin.test") == n1 >= 1,
      (n1, asked("cls1.origin.test")))
time.sleep(2.2)
p, r = peer_for("cls1.origin.test")
t_asked = time.monotonic()
check("after classifier_ttl the classifier is asked again", asked("cls1.origin.test") == n1 + 1 and p == "10.2.0.10",
      (n1, asked("cls1.origin.test")))
time.sleep(max(0, t_asked + 1.5 - time.monotonic()))
peer_for("cls1.origin.test")                       # a hit 1.5 s in: must not extend the 2 s
time.sleep(max(0, t_asked + 2.3 - time.monotonic()))
peer_for("cls1.origin.test")
check("using a cached answer does not make it live longer", asked("cls1.origin.test") == n1 + 2,
      (n1, asked("cls1.origin.test")))
ends, end = [], time.monotonic() + 5            # the slow answers are sent 2 s after the question
while len(ends) < 2 and time.monotonic() < end:
    ends = [r["end"] for r in cls_records("clsslow.origin.test") if "end" in r]
    time.sleep(0.05)
check("a classifier that answers after classifier_timeout finds the connection closed by titer",
      len(ends) == 2 and all(e in ("BrokenPipeError", "ConnectionResetError") for e in ends), ends)
cls.kill()
cls.wait()
os.unlink(CSOCK)
check("the classifier printed no traceback", "Traceback" not in open(CERR).read(), open(CERR).read()[-2000:])
p, r = peer_for("cls1.origin.test")
p2, r2 = peer_for("clsdown.origin.test")
check("classifier gone: cached answers still used, other names take the default route",
      p == "10.2.0.10" and p2 == "10.2.0.1", (p, p2))
cls = start_classifier()
p2, r2 = peer_for("clsdown.origin.test")
check("the classifier back: a name that failed while it was gone is asked (failures are not cached)",
      asked("clsdown.origin.test") == 1 and p2 == "10.2.0.1", (asked("clsdown.origin.test"), p2))
stop(t)

if failed:                                   # titer's own view, to help find the cause
    print("--- titer stderr (last lines):")
    print("\n".join(open(os.path.join(work, "titer.err")).read().splitlines()[-25:]))
    print("--- access log (last lines):")
    print("\n".join(access_lines()[-15:]))
lab.close()
print(f"tests/integ/test_routing.py: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
