#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The dns listener end to end, in unprivileged network namespaces, asked with dig (and a raw client
for what dig does not send): names the rules of its listener send to titer answered with the
address the query came to (IPv4 and IPv6) or answer=, blocked names with 0.0.0.0 and :: (with
deny_answer=titer with titer's address, and a client of such a name gets the 403 page), other
types of those names empty, everything else relayed to the servers of dns_upstream (from
/etc/resolv.conf without titer itself, or as reloaded) with another ID and port per query, over
TCP for TCP clients; replies with the wrong ID or question ignored, a server that does not answer
replaced by the next, SERVFAIL when none answers; malformed queries; a client resolving through
titer and connecting to its sni listener; a name resolved by titer that points at itself refused
as a loop; the sockets across a binary upgrade (a client asking UDP and TCP queries in turn
without a pause while it runs); a line per answered query in the access log (each answer kind,
dns_access_log no by a reload) and the dns metrics; a reload of a titer.conf without the dns listeners in use
(kept: their servers taken for them).

usage: tests/integ/test_dns.py [path/to/titer]     (exit 77 = skipped)
proves: F-DNS F-DNS-FORWARD F-DNS-LOG
"""
import atexit, ctypes, json, os, re, shutil, signal, socket, struct, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "dns" not in FEATURES:
    print("SKIP: titer was built without dns")
    sys.exit(77)
if not shutil.which("dig"):
    print("SKIP: dig is needed")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
if netlab.LINUX:
    ctypes.CDLL(None).prctl(36, 1)              # PR_SET_CHILD_SUBREAPER: the titer of an upgrade comes back here
passed = failed = 0
_t_last = [time.monotonic()]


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


def stray_titers():
    """titers whose parent is this test (left by an upgrade), as pids"""
    return netlab.children(os.getpid(), "titer")


def kill_strays():
    for p in stray_titers():
        try:
            os.kill(p, signal.SIGKILL)
        except ProcessLookupError:
            pass


atexit.register(kill_strays)

# titer's own lookups: this test's hosts file first, then the DNS servers of its resolv.conf, the
# first of which is titer (as on a machine that uses titer for DNS); titer forwards to the others
hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.2 web.test\n")
netlab.etc_file(hosts, "/etc/hosts")
nss = os.path.join(work, "nsswitch.conf")
open(nss, "w").write("hosts: files dns\n")
netlab.etc_file(nss, "/etc/nsswitch.conf")
rconf = os.path.join(work, "resolv.conf")
open(rconf, "w").write("nameserver 10.1.0.1\nnameserver 10.2.0.2\noptions timeout:2 attempts:1\n")
netlab.etc_file(rconf, "/etc/resolv.conf")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=web.test", "-addext", "subjectAltName=DNS:web.test")
lab = netlab.Lab("")
atexit.register(lab.close)
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
dnslog, silentlog, v6log = (os.path.join(work, n) for n in ("dns.log", "silent.log", "v6.log"))
for a, lg, extra in (("10.2.0.2", dnslog, []), ("10.2.0.3", silentlog, ["--silent"]), ("fd02::2", v6log, [])):
    p = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "dnsserver.py"), a, lg, *extra,
                  stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"

RULES, ERR, CONF = os.path.join(work, "r.conf"), os.path.join(work, "titer.err"), os.path.join(work, "titer.conf")
open(RULES, "w").write(
    "listener d,d6,fixed,any,fix4,any4,v6only,dpage,dpagefix host *.ads.test -> deny\n"
    "listener d,d6,fixed,any,fix4,any4,v6only host web.test,loop.test,mine.test -> allow\n"
    "listener d host logged.test -> allow log\n"
    "listener d host up.test -> upstream 10.2.0.2:443\n"
    "listener d host night.test client 10.1.0.0/24 -> deny\n"
    "listener d host night.test -> allow\n"
    "listener d6 host night6.test client fd01::2/128 -> deny\n"
    "listener d6 host night6.test -> allow\n"
    "listener any,edge80 -> deny\n"
    "listener d6 host logged6.test -> allow log\n"
    "host notdns.test -> deny\n"
    "* -> allow\n"
    "listener d,dpage host gone.test -> deny close\n"
    "listener dpage host dlog.test -> deny log\n")
DNS_LISTEN = ["listen 10.1.0.1:53 dns name=d", "listen [fd01::1]:53 dns name=d6",
              "listen 10.1.0.1:5353 dns name=fixed answer=10.9.9.9,fd09::9,10.9.9.8 ttl=7", "listen 10.1.0.1:5354 dns",
              "listen *:5355 dns name=any", "listen 10.1.0.1:5358 dns name=fix4 answer=10.9.9.7",
              "listen 0.0.0.0:5359 dns name=any4", "listen [::]:5356 dns name=v6only",
              "listen *:5382 dns name=dpage deny_answer=titer",
              "listen 10.1.0.1:5383 dns name=dpagefix deny_answer=titer answer=10.9.9.6,fd09::6 ttl=9"]
CTL, ALOG = os.path.join(work, "ctl.sock"), os.path.join(work, "access.log")
REST = (f"open_proxy yes\nlisten 10.1.0.1:443 sni name=edge\nlisten 10.1.0.1:80 sni name=edge80\nrules {RULES}\nworkers 2\nconnect_timeout 2s\n"
        f"hello_timeout 3s\naccess_log {ALOG}\n" + (f"admin_socket {CTL}\n" if "admin" in FEATURES else ""))
BASE = "\n".join(DNS_LISTEN) + "\n" + REST
open(CONF, "w").write(BASE)
t = lab.start(None, *netlab.supervisor(TITER, work), "-c", CONF, stderr=open(ERR, "w"))
try:
    netlab.wait_port(None, "10.1.0.1", 53)
except RuntimeError:
    print(open(ERR).read())
    raise


def err_text():
    return open(ERR).read()


def dig(name, qtype="A", server="10.1.0.1", port=53, *opts, timeout=3):
    """dig's view: (status, flags, [(name, ttl, type, data)]), or (None, ...) without an answer"""
    r = lab.client.run("dig", f"@{server}", "-p", str(port), "+noall", "+answer", "+comments", "+tries=1",
                       f"+time={timeout}", *opts, name, qtype, check=False, timeout=timeout + 10)
    st = re.search(r"status: ([A-Z]+)", r.stdout)
    fl = re.search(r";; flags: ([a-z ]+);", r.stdout)
    ans = [tuple(l.split()[i] for i in (0, 1, 3, 4)) for l in r.stdout.splitlines() if l and not l.startswith(";")]
    return (st.group(1) if st else None, fl.group(1).split() if fl else [], ans)


def addrs(res):
    return sorted(a[3] for a in res[2])


def dnslog_lines(path=dnslog):
    try:
        return [json.loads(l) for l in open(path)]
    except FileNotFoundError:
        return []


# the access log's lines for queries: (listener, client, name, qtype, rule, answer, rcode, ms)
QLINE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (\S+) (\S+) (\S+) (\S+) dns rule=(\d+) (\w+) rcode=(\w+) ms=(\d+)$")


def qlines():
    try:
        text = open(ALOG).read().splitlines()
    except FileNotFoundError:
        return []
    return [m.groups() for m in map(QLINE.match, text) if m]


def qlines_after(n0, want, bound=3.0):
    """the query lines after the first n0, once `want` of them are there (the line is written just
    after the answer is sent) or bound seconds passed"""
    deadline = time.monotonic() + bound
    while len(qlines()) < n0 + want and time.monotonic() < deadline:
        time.sleep(0.02)
    return qlines()[n0:]


CTLBIN = os.path.join(work, "bin", "titerctl")


def metrics():
    """the samples of titerctl metrics: {'name{labels}': value}"""
    if not os.path.exists(CTLBIN):
        os.makedirs(os.path.dirname(CTLBIN), exist_ok=True)
        os.symlink(TITER, CTLBIN)
    r = subprocess.run([CTLBIN, "-s", CTL, "metrics"], capture_output=True, text=True, timeout=10)
    return {m.group(1): int(m.group(2)) for m in re.finditer(r"^(\S+) (\d+)$", r.stdout, re.M)}


# a raw client in the client namespace: sends each hex message (UDP: one datagram each; TCP: all on
# one connection, each with its length), prints the replies as a JSON list of hex strings
RAW = r"""
import json, socket, struct, sys, time
proto, host, port, wait = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
msgs = [bytes.fromhex(h) for h in sys.argv[5:]]
def rx(s, n):                                   # recv(MSG_WAITALL) returns short reads on a socket with a timeout
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            break
        b += c
    return b
out = []
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
if proto == "udp":
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(wait)
    for m in msgs:
        s.sendto(m, (host, port))
    try:
        while True:
            out.append(s.recv(65535).hex())
    except socket.timeout:
        pass
else:
    s = socket.create_connection((host, port), timeout=wait)
    s.sendall(b"".join(struct.pack(">H", len(m)) + m for m in msgs))
    try:
        while len(out) < len(msgs):
            h = rx(s, 2)
            if len(h) < 2:
                break
            out.append(rx(s, struct.unpack(">H", h)[0]).hex())
    except socket.timeout:
        pass
print(json.dumps(out))
"""


def raw(proto, msgs, host="10.1.0.1", port=53, wait=1.0):
    r = lab.client.run(sys.executable, "-I", "-c", RAW, proto, host, str(port), str(wait), *[m.hex() for m in msgs],
                       check=False, timeout=wait + 10)
    try:
        return [bytes.fromhex(h) for h in json.loads(r.stdout)]
    except ValueError:
        return [r.stdout + r.stderr]


def query(name, qtype=1, qid=0x4242, flags=0x0100, qd=1, an=0, qclass=1):
    w = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".") if l) + b"\0"
    return struct.pack(">HHHHHH", qid, flags, qd, an, 0, 0) + w + struct.pack(">HH", qtype, qclass)


def script(code, *a, timeout=30):
    """a Python snippet in the client namespace; its output parsed as JSON"""
    r = lab.client.run(sys.executable, "-I", "-c", code, *[str(x) for x in a], check=False, timeout=timeout)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return r.stdout + r.stderr


# a TCP connection that stays open until the other side closes it: prints "up", then the seconds it was open
HOLD = r"""
import socket, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
t = time.monotonic()
print("up", flush=True)
s.settimeout(30)
try:
    s.recv(10)
except OSError:
    pass
print(round(time.monotonic() - t, 2), flush=True)
"""


def hold(host, port):
    p = lab.client.popen(sys.executable, "-I", "-c", HOLD, host, str(port), stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "up"
    return p


# a TCP client that connects and sends its whole query only when told to ("go" on stdin): what it got
LATE = r"""
import socket, struct, sys
q = struct.pack(">HHHHHH", 8, 0x0100, 1, 0, 0, 0) + b"\x03web\x04test\x00" + struct.pack(">HH", 1, 1)
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
print("up", flush=True)
sys.stdin.readline()
s.settimeout(5)
try:
    s.sendall(struct.pack(">H", len(q)) + q)
    a = s.recv(4096)
    print("ok" if a[2:4] == q[:2] and a.endswith(bytes([10, 1, 0, 1])) else "bad:" + a.hex(), flush=True)
except OSError as e:
    print(type(e).__name__, flush=True)
"""

# a TCP client that sends half a query, then the rest when told to ("go" on stdin): what it got
PART = r"""
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x03web\x04test\x00" + struct.pack(">HH", 1, 1)
m = struct.pack(">H", len(q)) + q
s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
s.sendall(m[:8])
print(s.getsockname()[1], flush=True)
sys.stdin.readline()
s.settimeout(5)
try:
    s.sendall(m[8:])
    a = b""
    while len(a) < 2 or len(a) < 2 + struct.unpack(">H", a[:2])[0]:
        c = s.recv(4096)
        if not c:
            break
        a += c
    print("ok" if a[2:4] == q[:2] and a.endswith(bytes([10, 1, 0, 1])) else "bad:" + a.hex(), flush=True)
except OSError as e:
    print(type(e).__name__, flush=True)
"""


def unread(pid, cport):
    """bytes the titer pid has not read yet on its TCP connection from client port cport (None: no such)"""
    for s in netlab.tcp_sockets():          # the router's sockets: titer's (the client runs in its own namespace)
        if s["lport"] == 53 and s["fport"] == cport and s["state"] == "ESTAB":
            return s["recvq"]
    return None


def held_for(p, timeout=20):
    try:
        return float(p.communicate(timeout=timeout)[0])
    except (subprocess.TimeoutExpired, ValueError):
        p.kill()
        return None

# ---- names titer answers ---------------------------------------------------------------------
r = dig("web.test")
check("an allowed name: titer's address, the one the query came to", r[0] == "NOERROR" and addrs(r) == ["10.1.0.1"]
      and r[2][0][1] == "60" and "aa" not in r[1] and "ra" in r[1], r)
r = dig("web.test", "AAAA")
check("an allowed name over IPv4: no IPv6 address, an empty answer", r[0] == "NOERROR" and r[2] == [], r)
r = dig("web.test", "AAAA", "fd01::1")
r4 = dig("web.test", "A", "fd01::1")
check("over IPv6: AAAA is titer's IPv6 address, A empty", r[0] == "NOERROR" and addrs(r) == ["fd01::1"]
      and r4[0] == "NOERROR" and r4[2] == [], (r, r4))
r4, r6 = dig("web.test", "A", "10.1.0.1", 5355), dig("web.test", "AAAA", "fd01::1", 5355)
r46 = dig("web.test", "A", "10.2.0.1", 5355)
check("a listener on all addresses (IPv4 and IPv6 on one socket): the address each query came to",
      addrs(r4) == ["10.1.0.1"] and addrs(r6) == ["fd01::1"] and addrs(r46) == ["10.2.0.1"], (r4, r6, r46))
r, rh, rs = dig("mine.test", "HTTPS"), dig("mine.test", "SVCB"), dig("mine.test", "MX")
check("other types of a name titer answers: empty (no HTTPS or SVCB record sends a client elsewhere)",
      all(x[0] == "NOERROR" and x[2] == [] for x in (r, rh, rs)), (r, rh, rs))
r = dig("WEB.Test")
check("names are matched without case; the question comes back as asked", addrs(r) == ["10.1.0.1"]
      and r[2][0][0] == "WEB.Test.", r)
r = dig("up.test")
check("a rule with an upstream also sends the name to titer", addrs(r) == ["10.1.0.1"], r)
r6, r4 = dig("x.ads.test", "AAAA"), dig("y.z.ads.test")
check("a denied name: 0.0.0.0 and ::", addrs(r4) == ["0.0.0.0"] and addrs(r6) == ["::"], (r4, r6))
r = dig("x.ads.test", "TXT")
check("a denied name, other types: empty", r[0] == "NOERROR" and r[2] == [], r)
r, r6, rt = dig("gone.test"), dig("gone.test", "AAAA"), dig("gone.test", "TXT")
check("deny close: NXDOMAIN without records, for every type (Firefox's DoH canary)",
      all(x[0] == "NXDOMAIN" and x[2] == [] for x in (r, r6, rt)), (r, r6, rt))
r = dig("night.test")
check("rule conditions apply (the client's address)", addrs(r) == ["0.0.0.0"], r)
r, r6 = dig("web.test", "A", port=5353), dig("web.test", "AAAA", port=5353)
check("answer= and ttl=: those addresses for allowed names, with that TTL", addrs(r) == ["10.9.9.8", "10.9.9.9"]
      and addrs(r6) == ["fd09::9"] and {a[1] for a in r[2]} == {"7"}, (r, r6))
r = dig("x.ads.test", port=5353)
check("answer= does not change a denied name", addrs(r) == ["0.0.0.0"] and r[2][0][1] == "7", r)
# deny_answer=titer: a denied name gets titer's address (the one the query came to, or answer=), so that the
# client's connection comes to titer and gets the deny answer there
r4, r6 = dig("x.ads.test", "A", "10.1.0.1", 5382), dig("x.ads.test", "AAAA", "fd01::1", 5382)
r46, r64 = dig("x.ads.test", "AAAA", "10.1.0.1", 5382), dig("x.ads.test", "A", "fd01::1", 5382)
check("deny_answer=titer: a denied name gets the address the query came to (A over IPv4, AAAA over IPv6), the "
      "other family an empty answer", addrs(r4) == ["10.1.0.1"] and addrs(r6) == ["fd01::1"] and r4[2][0][1] == "60"
      and all(x[0] == "NOERROR" and x[2] == [] for x in (r46, r64)), (r4, r6, r46, r64))
r, r6, rt = dig("x.ads.test", "A", port=5383), dig("x.ads.test", "AAAA", port=5383), dig("x.ads.test", "TXT", port=5383)
check("deny_answer=titer with answer=: those addresses with ttl=; other types empty", addrs(r) == ["10.9.9.6"] and
      addrs(r6) == ["fd09::6"] and r[2][0][1] == "9" and rt[0] == "NOERROR" and rt[2] == [], (r, r6, rt))
r, r6 = dig("gone.test", "A", port=5382), dig("gone.test", "AAAA", port=5382)
check("deny_answer=titer: deny close stays NXDOMAIN without records", all(x[0] == "NXDOMAIN" and x[2] == []
      for x in (r, r6)), (r, r6))
r = dig("dlog.test", "A", port=5382)
check("deny_answer=titer: 'log' on the rule names the answer", addrs(r) == ["10.1.0.1"] and
      re.search(r"dns: dlog\.test A from 10\.1\.0\.2: rule \d+ \(.*\): blocked, titer's address", err_text()), r)
r = dig("x.ads.test", "A", port=5382)
rc = lab.client.run("curl", "-sS", "--max-time", "10", "-H", "Accept: text/html", "-o", "/dev/null", "-w",
                    "%{http_code}", "--resolve", f"x.ads.test:80:{(addrs(r) or ['0.0.0.0'])[0]}", "http://x.ads.test/",
                    check=False, timeout=20)
check("deny_answer=titer: the client of a denied name reaches titer's sni listener and gets the 403 page",
      rc.stdout == "403" and re.search(r"edge80 10\.1\.0\.2:\d+ 10\.1\.0\.1:80 x\.ads\.test http rule=9 denied", open(ALOG).read()) is not None,
      (r, rc.returncode, rc.stdout, rc.stderr, open(ALOG).read()[-600:]))
r, r6 = dig("web.test", "A", port=5358), dig("web.test", "AAAA", port=5358)
check("answer= with IPv4 addresses only: AAAA is empty", addrs(r) == ["10.9.9.7"] and r6[0] == "NOERROR" and r6[2] == [],
      (r, r6))
r, r2 = dig("web.test", "A", "10.1.0.1", 5359), dig("web.test", "A", "10.2.0.1", 5359)
check("an IPv4 listener on all addresses: the address each query came to", addrs(r) == ["10.1.0.1"]
      and addrs(r2) == ["10.2.0.1"], (r, r2))
r, r4 = dig("web.test", "AAAA", "fd01::1", 5356), dig("web.test", "A", "10.1.0.1", 5356, timeout=1)
check("[::]:PORT is IPv6 only", addrs(r) == ["fd01::1"] and r4[0] is None, (r, r4))
r = dig("web.test", "A", "10.1.0.1", 5355, "+tcp")
check("TCP on a listener on all addresses: the address the connection came to", addrs(r) == ["10.1.0.1"], r)
r = dig("night6.test", "AAAA", "fd01::1")
check("rule conditions apply (an IPv6 client's address)", addrs(r) == ["::"], r)
n0 = len(dnslog_lines())
r = dig("logged.test")
check("'log' on the rule: the answer is logged", addrs(r) == ["10.1.0.1"] and
      re.search(r"dns: logged\.test A from 10\.1\.0\.2: rule 3 \(.*r\.conf:3\): titer's address", err_text()), r)
r = dig("logged.test", "AAAA")
check("... also an empty answer", r[2] == [] and
      re.search(r"dns: logged\.test AAAA from 10\.1\.0\.2: rule 3 \(.*r\.conf:3\): an empty answer", err_text()), r)
r = dig("logged6.test", "AAAA", "fd01::1")
check("... and the IPv6 address", addrs(r) == ["fd01::1"] and
      re.search(r"dns: logged6\.test AAAA from fd01::2: rule \d+ \(.*\): titer's address", err_text()), r)
check("titer's own answers never reach a server", len(dnslog_lines()) == n0, dnslog_lines()[n0:])

# ---- names titer forwards --------------------------------------------------------------------
r = dig("example.test")
l = [x for x in dnslog_lines() if x["name"] == "example.test"]
check("a name no rule of the listener matches is forwarded to the server of resolv.conf that is not titer",
      addrs(r) == ["10.2.0.2"] and r[2][0][1] == "300" and len(l) == 1 and l[0]["src"] == "10.2.0.1"
      and l[0]["proto"] == "udp", (r, l))
r1, r2 = dig("notdns.test"), dig("other.test")
check("rules without 'listener' do not apply to queries (not '* -> allow', not 'host ... -> deny')",
      addrs(r1) == ["10.2.0.2"] and addrs(r2) == ["10.2.0.2"], (r1, r2))
r = dig("web.test", port=5354)
check("a dns listener without a name forwards everything", addrs(r) == ["10.2.0.2"], r)
reps = raw("udp", [query("web.test", qclass=3, qid=0x5151)])
check("a name titer answers, in another class (CH): forwarded", len(reps) == 1 and reps[0][:2] == b"\x51\x51"
      and any(x["name"] == "web.test" for x in dnslog_lines()), reps)
reps = raw("udp", [query("a b.test", qid=0x5252)], port=5355)
check("a name that is no host name is forwarded, even with a rule for every name of the listener",
      len(reps) == 1 and reps[0][-4:] == bytes([10, 2, 0, 2]) and any(x["name"] == "a b.test" for x in dnslog_lines()),
      reps)
r = dig("web.test", "A", "fd01::1", 53)
check("a listener's rules are its own: d6 matches web.test, d's 'logged.test' rule is not d6's",
      r[0] == "NOERROR" and r[2] == [] and addrs(dig("logged.test", "A", "fd01::1")) == ["10.2.0.2"], r)
ids_before = {(x["id"], x["sport"]) for x in dnslog_lines()}
reps = raw("udp", [query(f"id{i}.test", qid=0x7000 + i) for i in range(8)], wait=1.0)
got = {struct.unpack(">H", m[:2])[0] for m in reps if isinstance(m, bytes)}
l = [x for x in dnslog_lines() if x["name"].startswith("id") and x["name"].endswith(".test")]
check("each forwarded query: a random ID of titer's, a port of its own; the client gets its own ID back",
      got == {0x7000 + i for i in range(8)} and len(l) == 8 and not {x["id"] for x in l} & {0x7000 + i for i in range(8)}
      and len({x["sport"] for x in l}) == 8 and len({x["id"] for x in l}) >= 7, (got, l))
r = dig("spoof.test")
check("replies with another ID or for another question are ignored; the real one goes to the client",
      addrs(r) == ["10.2.0.77"], r)
r = dig("refused.test")
check("the server's answer is relayed as it is (REFUSED)", r[0] == "REFUSED", r)
r = dig("big.test", "A", "10.1.0.1", 53, "+ignore")      # dig would ask again over TCP itself
check("over UDP a truncated answer is relayed with TC", "tc" in r[1] and r[2] == [], r)
r = dig("big.test", "A", "10.1.0.1", 53, "+tcp")
l = [x for x in dnslog_lines() if x["name"] == "big.test"]
check("a TCP client: forwarded over TCP, the whole answer (40 records)", len(r[2]) == 40 and "tc" not in r[1]
      and [x["proto"] for x in l] == ["udp", "tcp"], (len(r[2]), r[1], l))
r = dig("slowtcp.test", "A", "10.1.0.1", 53, "+tcp")
check("a TCP reply that comes in pieces", addrs(r) == ["10.2.0.2"], r)
r = dig("empty.test")
check("an empty datagram from the server is ignored", addrs(r) == ["10.2.0.2"], r)
t0 = time.monotonic()
r = dig("closetcp.test", "A", "10.1.0.1", 53, "+tcp", timeout=6)
dt = time.monotonic() - t0
l = [x for x in dnslog_lines() if x["name"] == "closetcp.test"]
check("a server that closes the TCP connection without an answer: asked again at once, then SERVFAIL",
      r[0] == "SERVFAIL" and dt < 1.5 and len(l) == 2, (r, dt, l))
PIECES = r"""
import json, socket, struct, sys, time
def rx(s, n):                                   # recv(MSG_WAITALL) returns short reads on a socket with a timeout
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            break
        b += c
    return b
m = bytes.fromhex(sys.argv[1])
s = socket.create_connection(("10.1.0.1", 53))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
f = struct.pack(">H", len(m)) + m
for part in (f[:1], f[1:2], f[2:4], f[4:]):          # the length byte by byte, 2 bytes, the rest
    s.sendall(part)
    time.sleep(0.15)
s.settimeout(5)
h = rx(s, 2)
print(json.dumps(rx(s, struct.unpack(">H", h)[0]).hex()))
"""
out = script(PIECES, query("web.test", qid=0x6161).hex())
check("TCP: a query that comes in pieces (the length byte by byte)", isinstance(out, str) and
      out.startswith("6161") and out.endswith("0a010001"), out)
BULK = r"""
import json, socket, struct, sys, time
def rx(s, n):                                   # recv(MSG_WAITALL) returns short reads on a socket with a timeout
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            break
        b += c
    return b
n = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # a small window: titer's writes are cut short
s.connect(("10.1.0.1", 53))
for i in range(n):
    w = b"\x04huge\x04test\x00"
    m = struct.pack(">HHHHHH", i + 1, 0x0100, 1, 0, 0, 0) + w + struct.pack(">HH", 1, 1)
    s.sendall(struct.pack(">H", len(m)) + m)
time.sleep(1.0)                                 # titer's answers fill the socket buffers meanwhile
s.settimeout(20)
out = []
for i in range(n):
    h = rx(s, 2)
    if len(h) < 2:
        break
    m = rx(s, struct.unpack(">H", h)[0])
    out.append([struct.unpack(">H", m[:2])[0], struct.unpack(">H", m[6:8])[0], len(m)])
print(json.dumps(out))
"""
out = script(BULK, 60, timeout=60)
check("TCP: a client that does not read: 60 answers of 64 KB wait for it and arrive whole, in order",
      isinstance(out, list) and [x[0] for x in out] == list(range(1, 61)) and all(x[1] == 4000 for x in out), str(out)[:300])
r = dig("web.test", "A", "10.1.0.1", 53, "+tcp")
check("a TCP client, a name titer answers", addrs(r) == ["10.1.0.1"], r)
reps = raw("tcp", [query("web.test", qid=1), query("tcp2.test", qid=2), query("x.ads.test", qid=3)], wait=3)
check("TCP: queries in a row on one connection, answered in order",
      [struct.unpack(">H", m[:2])[0] for m in reps if isinstance(m, bytes)] == [1, 2, 3]
      and reps[0][-4:] == bytes([10, 1, 0, 1]) and reps[1][-4:] == bytes([10, 2, 0, 2])
      and reps[2][-4:] == bytes(4), reps)

# ---- what titer does not take ------------------------------------------------------------------
reps = raw("udp", [query("a.test", qd=2, qid=0x1111), query("a.test", flags=0x1100, qid=0x2222),
                   query("a.test", flags=0x8180, qid=0x3333), b"\x01\x02\x03", query("a.test", an=1, qid=0x4444)])
codes = {struct.unpack(">H", m[:2])[0]: m[3] & 0xf for m in reps if isinstance(m, bytes) and len(m) >= 12}
check("malformed: FORMERR; another opcode: NOTIMP; a response or a short message: nothing",
      codes == {0x1111: 1, 0x2222: 4, 0x4444: 1}, (codes, reps))
r = dig("web.test")
check("titer answers after them", addrs(r) == ["10.1.0.1"], r)

# ---- the access log and the counters: one line per query answered ------------------------------
HAS_ADMIN = "admin" in FEATURES
m0 = metrics() if HAS_ADMIN else {}
C = r"10\.1\.0\.2:\d+"


def one_line(n0, want_re, what):
    l = qlines_after(n0, 1)
    ok = len(l) == 1 and re.fullmatch(want_re, " ".join(l[0][:7]))
    check(what, ok, (l, open(ALOG).read()[-600:] if os.path.exists(ALOG) else "no access log"))


n0 = len(qlines())
dig("web.test")
one_line(n0, rf"d {C} web\.test A 2 answered NOERROR", "access log: a name titer answers: listener, client, name, "
         "type, rule, 'answered', NOERROR")
n0 = len(qlines())
dig("web.test", "A", "10.1.0.1", 53, "+tcp")
one_line(n0, rf"d {C} web\.test A 2 answered NOERROR", "access log: ... also over TCP")
n0 = len(qlines())
dig("x.ads.test", "AAAA")
one_line(n0, rf"d {C} x\.ads\.test AAAA 1 blocked NOERROR", "access log: a denied name: 'blocked'")
n0 = len(qlines())
dig("gone.test")
one_line(n0, rf"d {C} gone\.test A 13 blocked NXDOMAIN", "access log: a name denied with 'deny close': 'blocked', NXDOMAIN")
n0 = len(qlines())
dig("web.test", "TXT")
one_line(n0, rf"d {C} web\.test type16 2 nodata NOERROR", "access log: another type of a name titer answers: 'nodata'")
n0 = len(qlines())
dig("logged-fwd.test")
one_line(n0, rf"d {C} logged-fwd\.test A 0 forwarded NOERROR", "access log: a forwarded name: 'forwarded', rule 0")
n0 = len(qlines())
dig("refused.test")
one_line(n0, rf"d {C} refused\.test A 0 forwarded REFUSED", "access log: the server's REFUSED: 'forwarded', rcode REFUSED")
n0 = len(qlines())
dig("x.test", port=5354)
one_line(n0, rf"- {C} x\.test A 0 forwarded NOERROR", "access log: a listener without a name: '-'")
n0 = len(qlines())
raw("udp", [query("a.test", qd=2, qid=0x1111), query("a.test", flags=0x1100, qid=0x2222),
            query("a.test", flags=0x8180, qid=0x3333)], wait=0.5)
l = qlines_after(n0, 2)
check("access log: a malformed query and another opcode: 'refused' with FORMERR and NOTIMP, no name; a response: "
      "no line", sorted(" ".join(x[2:7]) for x in l) == ["- - 0 refused FORMERR", "- - 0 refused NOTIMP"], l)
n0 = len(qlines())
raw("udp", [query('a"b\\c\x01\n{x}.test', qid=0x5353)], port=5355)
l = qlines_after(n0, 1)
check("access log: a name that is no host name (quotes, control characters) is not written: '-'; an IPv4 client "
      "of a listener on all addresses as IPv4", len(l) == 1 and l[0][2] == "-" and l[0][5] == "forwarded"
      and re.fullmatch(C, l[0][1]) and "\x01" not in open(ALOG).read(), l)
if HAS_ADMIN:
    m1 = metrics()
    d = {k: m1.get(f'titer_dns_queries_total{{listener="{li}",answer="{k}"}}', -1)
         - m0.get(f'titer_dns_queries_total{{listener="{li}",answer="{k}"}}', 0)
         for li, k in (("d", "answered"), ("d", "blocked"), ("d", "nodata"), ("d", "forwarded"), ("d", "refused"),
                       ("d", "servfail"))}
    d["unnamed"] = (m1.get('titer_dns_queries_total{listener="10.1.0.1:5354",answer="forwarded"}', -1)
                    - m0.get('titer_dns_queries_total{listener="10.1.0.1:5354",answer="forwarded"}', 0))
    check("metrics: titer_dns_queries_total per listener (its address without a name) and answer kind",
          d == {"answered": 2, "blocked": 2, "nodata": 1, "forwarded": 2, "refused": 2, "servfail": 0, "unnamed": 1}
          and 'titer_dns_queries_total{listener="any4",answer="servfail"}' in m1, d)

# ---- through titer to titer -------------------------------------------------------------------------
r = dig("web.test")
rc = lab.client.run("curl", "-sS", "-k", "--max-time", "10", "--resolve", f"web.test:443:{addrs(r)[0]}",
                    "https://web.test/hello", check=False, timeout=20)
check("a client that resolves through titer reaches the server through titer's sni listener",
      rc.returncode == 0 and rc.stdout == "hello 10.2.0.2\n", (rc.returncode, rc.stdout, rc.stderr))
rc = lab.client.run("curl", "-sS", "-k", "--max-time", "10", "--resolve", "loop.test:443:10.1.0.1",
                    "https://loop.test/hello", check=False, timeout=20)
check("titer's own lookup asks titer, which answers itself: refused as a loop, with the likely cause",
      rc.returncode != 0 and "a name resolved to titer's own address" in err_text(), (rc.returncode, err_text()[-500:]))

# a client that resets its connection while titer writes an answer to it: closed (its place is free again,
# see the limit of 256 below)
RESET = r"""
import socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.connect(("10.1.0.1", 53))
w = b"\x04huge\x04test\x00"
for i in range(4):
    m = struct.pack(">HHHHHH", i + 1, 0x0100, 1, 0, 0, 0) + w + struct.pack(">HH", 1, 1)
    s.sendall(struct.pack(">H", len(m)) + m)
s.recv(1000)                                    # an answer is under way
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
s.close()
print('"reset"')
"""
check("a client that resets its connection while an answer is written to it", script(RESET) == "reset")
r = dig("web.test")
check("titer answers after it", addrs(r) == ["10.1.0.1"], r)

# ---- servers that do not answer ------------------------------------------------------------------
idle_c = hold("10.1.0.1", 53)                   # an idle client: its timer must not delay the next try
m0, n0 = metrics() if HAS_ADMIN else {}, len(qlines())
t0 = time.monotonic()
r = dig("silent.test", timeout=8)
dt = time.monotonic() - t0
idle_c.kill()
l = [x for x in dnslog_lines() if x["name"] == "silent.test"]
check("no answer from the only server: asked twice, 2 s each, then SERVFAIL", r[0] == "SERVFAIL" and 3.5 < dt < 6
      and len(l) == 2, (r, dt, l))
l = qlines_after(n0, 1)
check("access log: no answer from the servers: 'servfail', SERVFAIL, the time it took",
      len(l) == 1 and re.fullmatch(rf"d {C} silent\.test A 0 servfail SERVFAIL", " ".join(l[0][:7]))
      and 3500 <= int(l[0][7]) < 6000, l)
if HAS_ADMIN:
    m1 = metrics()
    sf, ff = ('titer_dns_queries_total{listener="d",answer="servfail"}', "titer_dns_forward_failures_total")
    check("metrics: the SERVFAIL counted; titer_dns_forward_failures_total counts the two tries without a reply",
          m1.get(sf, -1) - m0.get(sf, 0) == 1 and m1.get(ff, -1) - m0.get(ff, 0) == 2,
          {k: (m0.get(k), m1.get(k)) for k in (sf, ff)})
LIMIT = r"""
import json, socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
w = b"\x06silent\x04test\x00"
t0 = time.monotonic()
for i in range(int(sys.argv[1])):
    s.sendto(struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + w + struct.pack(">HH", 1, 1), ("10.1.0.1", 53))
    if i % 10 == 9:                             # paced by the clock, one a millisecond: titer's socket buffer takes
        late = t0 + (i + 1) / 1000 - time.monotonic()   # about 200 at once, and a sleep of 10 ms lasts 20 where the
        if late > 0:                                    # clock ticks at 100 Hz (OpenBSD)
            time.sleep(late)
s.settimeout(0.5)                               # all within 2 s: before the first queries are asked again
codes = []
try:
    while True:
        codes.append(s.recv(512)[3] & 0xf)
except socket.timeout:
    pass
print(json.dumps(codes))
"""
n0 = len([x for x in dnslog_lines() if x["name"] == "silent.test"])
out = script(LIMIT, 1100)
n1 = len([x for x in dnslog_lines() if x["name"] == "silent.test"])
check("1024 queries under way at most: the 76 more get SERVFAIL at once", out == [2] * 76 and n1 - n0 == 1024,
      (str(out)[:200], n1 - n0))
deadline = time.monotonic() + 10
while time.monotonic() < deadline and addrs(dig("recover.test", timeout=1)) != ["10.2.0.2"]:
    time.sleep(0.2)
check("... and forwarding again when they are done", addrs(dig("recover2.test")) == ["10.2.0.2"])
# a client that goes away while its query is under way, over TCP
s = lab.client.popen(sys.executable, "-I", "-c", RAW, "tcp", "10.1.0.1", "53", "0.3", query("silent.test").hex(),
                     stdout=subprocess.DEVNULL)
s.wait(10)
def reload(upstream, extra=""):
    n = err_text().count("configuration and rules reloaded")
    open(CONF, "w").write(BASE + f"dns_upstream {upstream}\n" + extra)
    t.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and err_text().count("configuration and rules reloaded") <= n:
        time.sleep(0.05)
    time.sleep(0.3)                             # inotify may see the write too: one more reload of the same text


reload("10.2.0.2:5399 10.2.0.2")
t0 = time.monotonic()
r, rt = dig("refused.port.test"), dig("refused.port.test", "A", "10.1.0.1", 53, "+tcp")
dt = time.monotonic() - t0
check("a server whose port is closed (ICMP unreachable, TCP reset): the next one at once, UDP and TCP",
      addrs(r) == ["10.2.0.2"] and addrs(rt) == ["10.2.0.2"] and dt < 1.5, (r, rt, dt))
reload("10.2.0.3 [fd02::2]:53")
t0 = time.monotonic()
r = dig("failover.test", timeout=8)
dt = time.monotonic() - t0
check("dns_upstream changed by a reload; a server that does not answer: the next one (IPv6) after 2 s",
      addrs(r) == ["10.2.0.2"] and 1.8 < dt < 4 and any(x["name"] == "failover.test" for x in dnslog_lines(silentlog))
      and any(x["name"] == "failover.test" for x in dnslog_lines(v6log)), (r, dt, err_text()[-400:]))
t0 = time.monotonic()
r = dig("silent.test", timeout=8)
dt = time.monotonic() - t0
check("two servers, neither answers: each asked once, then SERVFAIL", r[0] == "SERVFAIL" and 3.5 < dt < 6, (r, dt))
reload("10.2.0.2", "dns_access_log no\n")
m0, n0, a0 = metrics() if HAS_ADMIN else {}, len(qlines()), os.path.getsize(ALOG)
r1, r2 = dig("web.test"), dig("quiet.test")
l = qlines_after(n0, 1, 0.5)                    # the bound of a line that would come: none must
m1 = metrics() if HAS_ADMIN else {}
k = 'titer_dns_queries_total{listener="d",answer="answered"}'
check("dns_access_log no (by a reload): no lines for queries; they are still answered and counted",
      addrs(r1) == ["10.1.0.1"] and addrs(r2) == ["10.2.0.2"] and l == [] and os.path.getsize(ALOG) == a0
      and (not HAS_ADMIN or m1.get(k, -1) - m0.get(k, 0) == 1), (r1, r2, l, err_text()[-400:]))
reload("10.2.0.2")
n0 = len(qlines())
dig("web.test")
check("dns_access_log yes again (by a reload): the lines are back", len(qlines_after(n0, 1)) == 1)


# a reload of a titer.conf without these dns listeners keeps them (only a new process changes listeners);
# their servers come from the listeners kept: resolv.conf's other than titer, never titer's own listener
def reload_text(text):
    """titer.conf replaced by text and SIGHUP; the line of its outcome (a reload by inotify says another cause)"""
    k = len(err_text().splitlines())
    open(CONF, "w").write(text)
    t.send_signal(signal.SIGHUP)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        new = [x for x in err_text().splitlines()[k:] if "reloaded (SIGHUP)" in x]
        if new:
            return new[0]
        time.sleep(0.05)
    return ""


line = reload_text(REST)
r = dig("kept.test", timeout=4)
check("a reload without the dns listeners: those in use go on forwarding to resolv.conf's server",
      "configuration and rules reloaded" in line and addrs(r) == ["10.2.0.2"], (line, r, err_text()[-400:]))
line = reload_text(REST + "listen 10.1.0.1:5370 dns\ndns_upstream 10.1.0.1:53\n")
r = dig("kept2.test", timeout=4)
check("a reload whose dns_upstream is a dns listener in use (the file names another one) is refused",
      "not reloaded" in line and "dns_upstream 10.1.0.1:53 is titer's own dns listener" in line
      and addrs(r) == ["10.2.0.2"], (line, r))
reload("10.2.0.2")

# TCP clients that send nothing, while nothing else happens: 256 are served, the rest closed at once, the
# 256 after 10 s
MANY = r"""
import json, select, socket, time
ss = [socket.create_connection(("10.1.0.1", 53)) for _ in range(260)]
t = time.monotonic()
time.sleep(0.5)
def closed(s):
    try:
        return s.recv(1, socket.MSG_DONTWAIT) == b""
    except BlockingIOError:
        return False
    except OSError:
        return True
early = [s for s in ss if closed(s)]
rest = [s for s in ss if s not in early]
last = None
while rest and time.monotonic() - t < 15:
    r, _, _ = select.select(rest, [], [], 15 - (time.monotonic() - t))
    for s in r:
        if closed(s):
            rest.remove(s)
            last = time.monotonic() - t
print(json.dumps([len(early), len(rest), last and round(last, 2)]))
"""
out = script(MANY, timeout=40)
check("256 TCP clients at most (the 4 more closed at once); a client without a query is closed after 10 s",
      isinstance(out, list) and out[0] == 4 and out[1] == 0 and 9.5 <= out[2] < 11.5, out)

# A TCP client that does not take its answer: a small receive window and segments (the answer, about
# 64 KB, does not fit into titer's socket buffer); titer closes it 10 s after the answer was ready, with
# the rest of the answer unsent
UNREAD = r"""
import json, socket, struct, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
try:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 88)
except OSError:                                   # FreeBSD: no less than net.inet.tcp.minmss (216)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 216)
s.connect(("10.1.0.1", 53))
q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x04huge\x04test\x00" + struct.pack(">HH", 1, 1)
s.sendall(struct.pack(">H", len(q)) + q)
t = time.monotonic()
time.sleep(10.5)                                  # past the 10 s for the answer; then read what is there
s.settimeout(3)
got, eof = b"", False
try:
    while True:
        k = s.recv(65536)
        if not k:
            eof = True
            break
        got += k
except OSError:
    pass
want = struct.unpack(">H", got[:2])[0] + 2 if len(got) >= 2 else -1
print(json.dumps([eof, len(got), want, round(time.monotonic() - t, 2)]))
"""
out = script(UNREAD, timeout=30)
check("a TCP client that does not take its answer is closed 10 s after it was ready (the rest unsent)",
      isinstance(out, list) and out[0] and 0 < out[1] < out[2], out)

# ---- sockets titer cannot have, and a plain stop -----------------------------------------------------
def start_other(conf_text, wait=5):
    c = os.path.join(work, "other.conf")
    open(c, "w").write(conf_text)
    return subprocess.run([TITER, "-c", c], capture_output=True, text=True, timeout=wait)


r = start_other(f"listen 10.1.0.1:53 dns\nrules {RULES}\n")
check("a dns listener on a UDP port in use (this titer's): titer does not start",
      r.returncode == 1 and "listen 10.1.0.1:53 dns (udp): Address already in use" in r.stderr, r.stderr)
tcp_only = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_only.bind(("10.1.0.1", 5360))
tcp_only.listen(1)
r = start_other(f"listen 10.1.0.1:5360 dns\nrules {RULES}\n")
tcp_only.close()
check("... on a TCP port in use: titer does not start",
      r.returncode == 1 and "listen 10.1.0.1:5360 dns (tcp): Address already in use" in r.stderr, r.stderr)
oerr = os.path.join(work, "other.err")
open(os.path.join(work, "other.conf"), "w").write(f"listen 10.1.0.1:5361 dns name=d\nrules {RULES}\n")
o = lab.start(None, TITER, "-c", os.path.join(work, "other.conf"), stderr=open(oerr, "w"))
netlab.wait_port(None, "10.1.0.1", 5361)
r = dig("web.test", "A", "10.1.0.1", 5361)
o.terminate()
try:
    orc = o.wait(5)
except subprocess.TimeoutExpired:
    o.kill()
    orc = None
check("SIGTERM stops a titer with a dns listener at once", addrs(r) == ["10.1.0.1"] and orc == 0
      and "Sanitizer" not in open(oerr).read(), (r, orc, open(oerr).read()[-500:]))

# ---- a binary upgrade -------------------------------------------------------------------------------
def wait_for(cond, timeout, step=0.02):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return bool(cond())


def stop_pid(pid):
    """SIGTERM to a titer this test is the parent of (directly, or as subreaper); its exit status"""
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        p, st = os.waitpid(pid, os.WNOHANG)
        if p:
            return os.waitstatus_to_exitcode(st)
        time.sleep(0.05)
    os.kill(pid, signal.SIGKILL)
    return None


if "upgrade" in FEATURES:
    old = t.pid if netlab.LINUX else netlab.supervised(t, TITER)[0]
    # the new titer reads its configuration with the dns listeners in another order: each takes its own sockets
    BASE = "\n".join(reversed(DNS_LISTEN)) + "\n" + REST
    open(CONF, "w").write(BASE + "dns_upstream 10.2.0.2\n")
    time.sleep(0.3)
    # a client that asks without a pause, a UDP and a TCP query (each on a new connection) in turn, each
    # answered within 1 s or counted as lost, until the file stop exists; one line per query
    STREAM = r"""
import os, socket, struct, sys, time
stop, n = sys.argv[1], 0
def ask(proto):
    q = struct.pack(">HHHHHH", n & 0xffff, 0x0100, 1, 0, 0, 0) + b"\x03web\x04test\x00" + struct.pack(">HH", 1, 1)
    try:
        if proto == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k:
                k.settimeout(1)
                k.sendto(q, ("10.1.0.1", 53))
                m = k.recv(65535)
        else:
            with socket.create_connection(("10.1.0.1", 53), timeout=1) as k:
                k.settimeout(1)
                k.sendall(struct.pack(">H", len(q)) + q)
                m = b""
                while len(m) < 2 or len(m) < 2 + struct.unpack(">H", m[:2])[0]:
                    c = k.recv(4096)
                    if not c:
                        break
                    m += c
                m = m[2:]
    except OSError as e:
        return type(e).__name__
    return "ok" if m[:2] == q[:2] and m[-4:] == bytes([10, 1, 0, 1]) else "bad:" + m.hex()
end = time.monotonic() + 60
while not os.path.exists(stop) and time.monotonic() < end:
    proto = "tcp" if n % 2 else "udp"
    t = time.monotonic()
    r = ask(proto)
    print(f"{t:.4f} {time.monotonic():.4f} {proto} {r}", flush=True)
    n += 1
"""
    stop_file, sout = os.path.join(work, "stream.stop"), os.path.join(work, "stream.out")
    streamer = lab.start(lab.client, sys.executable, "-I", "-c", STREAM, stop_file, stdout=open(sout, "w"))

    def streamed():
        try:
            return [l.split() for l in open(sout).read().splitlines() if l.count(" ") == 3]
        except FileNotFoundError:
            return []

    wait_for(lambda: len(streamed()) >= 4, 10)
    # forwarded queries under way when the upgrade starts (the server answers 1 s late): the old titer answers
    SLOW = r"""
import json, socket, struct, sys, time
q = struct.pack(">HHHHHH", 9, 0x0100, 1, 0, 0, 0) + b"\x04slow\x04test\x00" + struct.pack(">HH", 1, 1)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.sendto(q, ("10.1.0.1", 53))
c = socket.create_connection(("10.1.0.1", 53))
c.sendall(struct.pack(">H", len(q)) + q)
print("sent", flush=True)
u.settimeout(4)
c.settimeout(4)
got = []
for f in (lambda: u.recv(2048), lambda: c.recv(2048)[2:]):
    try:
        m = f()
        got.append(m[:2] == q[:2] and m[-4:] == bytes([10, 2, 0, 2]))
    except OSError as e:
        got.append(type(e).__name__)
print(json.dumps(got), flush=True)
"""
    n_slow = sum(l["name"] == "slow.test" for l in dnslog_lines())
    slow = lab.client.popen(sys.executable, "-I", "-c", SLOW, stdout=subprocess.PIPE, text=True)
    # both forwarded by the old titer before the signal (else the new one could take the UDP query)
    slow_sent = slow.stdout.readline().strip() == "sent" and wait_for(
        lambda: sum(l["name"] == "slow.test" for l in dnslog_lines()) >= n_slow + 2, 3)
    t_sig = time.monotonic()
    t.send_signal(signal.SIGUSR2)
    if netlab.LINUX:
        try:
            t.wait(20)
        except subprocess.TimeoutExpired:
            pass
        old_rc = t.poll()
    else:                                   # the old titer is titer-supervise's child: its status in its log
        wait_for(lambda: old not in netlab.supervised(t, TITER), 20)
        m = re.search(r"titer-supervise: titer \(pid %d\) before the upgrade has ended (with status|by signal) (\d+)"
                      % old, err_text())
        old_rc = (int(m[2]) if m[1] == "with status" else -int(m[2])) if m else None
    t_end, n_end = time.monotonic(), len(streamed())
    wait_for(lambda: len(streamed()) >= n_end + 4, 10)      # and a few more with only the new titer
    open(stop_file, "w").close()
    try:
        streamer.wait(10)
    except subprocess.TimeoutExpired:
        streamer.kill()
    try:
        slow_got = json.loads(slow.communicate(timeout=10)[0])
    except (subprocess.TimeoutExpired, ValueError) as e:
        slow.kill()
        slow_got = repr(e)
    check("a binary upgrade: forwarded queries under way (UDP and TCP) are answered by the old titer",
          slow_sent and slow_got == [True, True], (slow_sent, slow_got))
    lines = streamed()
    during = [l for l in lines if float(l[1]) > t_sig and float(l[0]) < t_end]   # under way while both ran
    new = stray_titers() if netlab.LINUX else netlab.supervised(t, TITER)
    check("a binary upgrade: the new titer answers on the same sockets, no UDP or TCP query of a client that asks "
          "without a pause is lost meanwhile",
          old_rc == 0 and len(new) == 1 and new[0] != old and len(lines) >= n_end + 4
          and {l[2] for l in during} == {"udp", "tcp"} and all(l[3] == "ok" for l in lines)
          and addrs(dig("fwd-after.test")) == ["10.2.0.2"],
          (old_rc, new, len(lines), len(during), [l for l in lines if l[3] != "ok"][:5], err_text()[-600:]))
    got = [addrs(dig("web.test", "A", port=5353)), addrs(dig("web.test", "A", port=5358)),
           addrs(dig("web.test", "A", "10.2.0.1", 5359)), addrs(dig("web.test", "AAAA", "fd01::1", 5356)),
           addrs(dig("web.test", "A", "10.1.0.1", 5355, "+tcp")), addrs(dig("web.test", "AAAA", "fd01::1")),
           addrs(dig("x.test", port=5354))]
    taken = re.findall(r"listen (\S+) dns: the UDP and TCP sockets from the previous titer", err_text())
    # on the BSDs "*:PORT" has IPv4 sockets of its own (config.h listener_v4_split), taken as well
    n_split = 0 if netlab.LINUX else sum(" *:" in " " + l for l in DNS_LISTEN)
    check("... with the listeners in another order, each listener has its own sockets again",
          got == [["10.9.9.8", "10.9.9.9"], ["10.9.9.7"], ["10.2.0.1"], ["fd01::1"], ["10.1.0.1"], ["fd01::1"],
                  ["10.2.0.2"]] and len(set(taken)) == len(DNS_LISTEN) + n_split, (got, taken))
    if "admin" in FEATURES and len(new) == 1:
        ctl = os.path.join(work, "titerctl")
        os.symlink(TITER, ctl)
        conn, dconn = hold("10.1.0.1", 443), hold("10.1.0.1", 53)     # a connection that holds the drain up
        part = lab.client.popen(sys.executable, "-I", "-c", PART, "10.1.0.1", "53", stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        pport = int(part.stdout.readline())
        part_read = wait_for(lambda: unread(new[0], pport) == 0, 5)          # titer has read the half
        late = lab.client.popen(sys.executable, "-I", "-c", LATE, "10.1.0.1", "53", stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        late_up = late.stdout.readline().strip() == "up"
        t_late = time.monotonic()
        r = subprocess.run([ctl, "-s", CTL, "drain"], capture_output=True, text=True, timeout=10)
        try:                                # its query right after the drain began: under way, not idle
            late.stdin.write("go\n")
            late.stdin.flush()
            t_late = time.monotonic() - t_late
            lres = late.communicate(timeout=10)[0].strip()
        except (OSError, subprocess.TimeoutExpired):
            late.kill()
            lres = None
        r1 = dig("web.test", timeout=1)
        t_dns = held_for(dconn, 5)
        check("a drain: no more queries are taken; a TCP client without a query under way is closed at once",
              r.returncode == 0 and r1[0] is None and t_dns is not None and t_dns < 1.5, (r, r1, t_dns))
        try:
            part.stdin.write("go\n")
            part.stdin.flush()
            pres = part.communicate(timeout=10)[0].strip()
        except (OSError, subprocess.TimeoutExpired):
            part.kill()
            pres = None
        check("... a TCP query partly read when the drain starts is still answered",
              part_read and pres == "ok", (part_read, pres))
        check("... a TCP client accepted just before the drain, whose query comes right after it, is answered "
              "(not reset)", late_up and lres == "ok" and t_late < 0.4, (late_up, lres, round(t_late, 3)))
        p, st = 0, 0
        deadline = time.monotonic() + 10
        if netlab.LINUX:
            while time.monotonic() < deadline and not p:
                p, st = os.waitpid(new[0], os.WNOHANG)
                time.sleep(0.05)
            rcs = [os.waitstatus_to_exitcode(st) if p else None]
        else:                               # titer-supervise ends with the titer it keeps, with its status
            try:
                rcs = [t.wait(10)]
            except subprocess.TimeoutExpired:
                rcs = [None]
            p = rcs[0] is not None
        check("... titer ends when the connection that held it ends (hello_timeout)", p and held_for(conn, 5) is not None,
              rcs)
    elif netlab.LINUX:
        rcs = [stop_pid(p) for p in new]
    else:
        t.terminate()                       # titer-supervise passes it on, and ends with the titer's status
        rcs = [t.wait(timeout=10)]
else:
    print("SKIP upgrade: titer was built without upgrade")
    t.terminate()
    rcs = [t.wait(timeout=10)]
check("titer stops cleanly (no sanitizer report)", rcs == [0] and "Sanitizer" not in err_text(), (rcs, err_text()[-2000:]))
if failed:
    print(err_text()[-3000:])
lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
