#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The quic listener end to end, in unprivileged network namespaces: HTTP/3 (aioquic) through
TPROXY, with the nftables rules and routing of handbook chapter 7 (FreeBSD, as root: in the vnet jails of
tests/integ/netlab.py, the UDP redirected by pf rdr-to to the listener as `titer system apply` loads it, keep_client_ip
with the ipfw rules `titer system show` prints; OpenBSD, as root: in the routing domains of tests/integ/netlab.py, the
UDP diverted by pf divert-to to listeners on the router's address, the reply sockets made by titer-opener(8), which
binds no address of the machine: the clients ask for foreign addresses that pf rdr-to maps onto the servers in their
routing domain, netlab.server_aliases; keep_client_ip refused there; a check about a mechanism another system lacks
is skipped, with its reason). Names the rules allow reach the server they asked for, over IPv4 and IPv6, and the
answers come back from that server's address; denied names (by host, JA4, client network, or the default verdict) get nothing, and the server
sees nothing; an upstream rule sends a flow elsewhere; rules whose actions do not apply to UDP
refuse the flow; plain UDP is decided as proto udp, zero-length datagrams included; datagrams sent joined
(UDP_SEGMENT) arrive as they were, both ways, over IPv4 and IPv6, to titer's own address and above the MTU of the client's link (Linux); a flow sent to
titer's own address (also a second address, IPv6, and a dual-stack listener) goes to the rule's
upstream and is answered from that address (none: the name in the hello is resolved, on the
listener's port, only from a private address of titer's or with open_proxy yes; no name:
no-destination), one to titer's quic listener is refused as a loop; upstream names are resolved
per flow (a name that resolves to titer: a loop; one that does not resolve: resolve-failed; one
whose lookup hangs: resolve-timeout after connect_timeout); keep_client_ip on a quic listener: the
server sees the client's address (IPv4 and IPv6), not for a flow sent to titer's own address; `log` on a rule logs its decisions and nothing else is logged at info; flows end
after idle_timeout with their bytes in the access log, in accounting and (denied) as deny events; a
hello that never completes ends after hello_timeout; a flow is decided after 16 datagrams or 64 KB
without a hello; Initials with conflicting CRYPTO data are decided without a name; the flows
waiting for a hello are capped, and max_connections caps all flows; many flows at once; Chrome
over HTTP/3 (when installed); a binary upgrade: the socket is handed over, the old titer goes on
relaying its flows, stops at once on SIGTERM (drain_timeout 0: a drain without end), and ends them at drain_timeout; the JSON access log.

The QUIC client and server are aioquic's, from the Python named by TITER_AIOQUIC_PYTHON (default
~/.cache/titer/venv/bin/python, else the Python that runs the test); without it the test is skipped. Hand-made Initials (for what a
real client does not send) are built here with the cryptography package. TITER_TEST_CHROME=0
leaves Chrome out.

Twenty binary upgrades in a row: in each, a flow started on the titer that then hands over is still
relayed by it (same socket to the server) until idle_timeout, and the next flow goes to the new
titer (the owner of its socket to the server, in /proc/PID/fd), which alone holds the listener.

usage: tests/integ/test_quic.py [path/to/titer]     (exit 77 = skipped)
proves: F-QUIC-RELAY F-QUIC-BATCH F-CTL-QUIC
"""
import atexit, ctypes, hashlib, json, os, re, resource, shutil, signal, socket, struct, subprocess, sys, tempfile, time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

AIOQUIC_PY = os.environ.get("TITER_AIOQUIC_PYTHON") or os.path.expanduser("~/.cache/titer/venv/bin/python")
if not os.environ.get("TITER_AIOQUIC_PYTHON") and not os.path.exists(AIOQUIC_PY):
    AIOQUIC_PY = sys.executable                 # aioquic of the system's Python (OpenBSD: the package py3-aioquic)
netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
_args = [a for a in sys.argv[1:] if a != "--quick"]      # --quick: the same run
TITER = os.path.abspath(_args[0] if _args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "quic" not in FEATURES:
    print("SKIP: titer was built without quic")
    sys.exit(77)
if subprocess.run([AIOQUIC_PY, "-c", "import aioquic"], capture_output=True).returncode != 0:
    print(f"SKIP: aioquic is needed ({AIOQUIC_PY}; set TITER_AIOQUIC_PYTHON)")
    sys.exit(77)
try:
    from cryptography.hazmat.primitives import hashes                       # noqa: E402
    from cryptography.hazmat.primitives import hmac as chmac                # noqa: E402
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes   # noqa: E402
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM          # noqa: E402
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand          # noqa: E402
except ImportError:
    print("SKIP: the cryptography package is needed")
    sys.exit(77)

work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
if netlab.LINUX:
    ctypes.CDLL(None).prctl(36, 1)              # PR_SET_CHILD_SUBREAPER: the titer of an upgrade comes back here
# the BSDs: titer-supervise keeps the titers of an upgrade (netlab.supervisor); it is their parent, not this test
passed = failed = skipped = 0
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
            sys.exit(1)


def skip(name, why):
    global skipped
    skipped += 1
    print(f"SKIP {name}: {why}", flush=True)


def wait_for(cond, timeout, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return bool(cond())


# ---- the lab: the rules and routing of handbook chapter 7, plus ports for plain UDP ---------------------
_admin = open(os.path.join(ROOT, "docs", "handbook", "07-tproxy-quic.md")).read()
blocks = dict(re.findall(r"```\w+ (titer-integ-quic\S*)\n(.*?)```", _admin, re.S))
# the documented listener port (tcp/udp 299) is the test's own here: its titers listen on unprivileged ports
blocks = {k: v.replace(" to :299 ", " to :4433 ") for k, v in blocks.items()}
if "titer-integ-quic" not in blocks or "titer-integ-quic-routing" not in blocks:
    print("FAIL docs/handbook: no 'nft titer-integ-quic' and 'sh titer-integ-quic-routing' blocks")
    sys.exit(1)
nft = blocks["titer-integ-quic"] + """
table inet titer_quic_test {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta nfproto ipv4 udp dport 8443 tproxy ip to :4433 meta mark set 1 accept
    meta nfproto ipv4 udp dport 8444 tproxy ip to :4437 meta mark set 1 accept
    meta nfproto ipv4 udp dport 8447 tproxy ip to :4433 meta mark set 1 accept
    meta nfproto ipv6 udp dport 8447 tproxy ip6 to :4433 meta mark set 1 accept
    meta nfproto ipv4 udp dport 4443 tproxy ip to :4434 meta mark set 1 accept
    meta nfproto ipv6 udp dport 4443 tproxy ip6 to :4434 meta mark set 1 accept
  }
}
"""
lab = netlab.Lab(nft if netlab.LINUX else "")
if netlab.LINUX:
    for line in blocks["titer-integ-quic-routing"].splitlines():
        if line.strip():
            netlab.sh(*line.split())
else:
    # pf rdr-to the listeners, as `titer system apply` loads it (the quic listener reads the original destination from
    # pf's state; IPv4 to 127.0.0.1, IPv6 to the address of the interface the packet came in on: the kernel drops
    # one redirected to ::1): the TPROXY rules above, by port: 443 and 8443 to :4433 (IPv4 and IPv6), 8444 to the
    # dual-stack :4437, 4443 to the keep_client_ip listeners :4434. OpenBSD: divert-to, which reaches a listener
    # bound to the address its rule names: the router's 10.1.0.1 and fd01::1 (netlab.divert_listeners below)
    to4 = "10.1.0.1" if netlab.OPENBSD else "127.0.0.1"
    netlab.reassemble("c0")                     # datagrams above the link's MTU (8 KB ones below) arrive whole
    netlab.redirect("c0", None, [443, 8443], to4, 4433, to6="fd01::1", proto="udp")
    netlab.redirect("c0", None, 8444, to4, 4437, proto="udp")
    netlab.redirect("c0", None, 4443, to4, 4434, to6="fd01::1", proto="udp")
# the server address a client asks for: 10.2.0.2 and fd02::2. OpenBSD: titer-opener makes the reply socket of a diverted
# flow bound to the address the client asked for and binds no address of the machine in any routing domain (the
# servers' are, in theirs): the client asks for 10.22.0.2 and fd22::2, which the router routes to the server and pf
# rdr-to maps onto 10.2.0.2 and fd02::2 there; what the server answers and sees is the same. The rules' upstreams and
# the names titer resolves keep the servers' own addresses (titer connects to them; no reply socket is made)
SRV, SRV6 = netlab.server_aliases() if netlab.OPENBSD else ("10.2.0.2", "fd02::2")
SRV_RE = re.escape(SRV)
netlab.addr_add(None, "c0", "10.1.0.10/24")                             # a second address of titer's
netlab.addr_add(None, "c0", "fd01::10/64")
netlab.addr_add(None, "c0", "203.0.113.1/24")                           # and a public one (TEST-NET-3)
IPFW_SET = None
if netlab.OPENBSD:
    kconf = os.path.join(work, "keep.conf")
    open(kconf, "w").write("listen 10.1.0.1:4434 quic name=qk keep_client_ip\n")
    r = netlab.sh(TITER, "-t", "-c", kconf, check=False)
    check("keep_client_ip on a quic listener (OpenBSD): refused by titer -t, with the reason",
          r.returncode != 0 and "keep_client_ip on a quic listener: not on OpenBSD" in r.stdout + r.stderr,
          r.stdout + r.stderr)
    # the reply sockets of the diverted flows, for the ports the client asks for (as rc.d starts it); titer-opener
    # loads the anchor of a test build (titer-test-opener), which the lab's main ruleset calls
    netlab.openbsd_test_build(TITER)
    netlab.opener(lab, TITER, work, (443, 8443, 8444, 4443), user="nobody")
elif not netlab.LINUX:
    # keep_client_ip: pf has no divert-reply; titer's ipfw rules (beside pf, set 30) take the servers' answers to the
    # client's address to titer. They are the rules `titer system show` prints for the keep_client_ip listeners
    kconf = os.path.join(work, "keep.conf")
    open(kconf, "w").write("listen 0.0.0.0:299 quic name=qk keep_client_ip\nlisten [::]:299 quic name=qk6 keep_client_ip\n"
                           "firewall yes\nfirewall_interfaces c0\n")
    r = netlab.sh(TITER, "system", "show", "-c", kconf, check=False)
    m = re.search(r"^ipfw -q /dev/stdin <<'EOF'\n(.*?)^EOF$", r.stdout, re.S | re.M)
    check("keep_client_ip on a quic listener (FreeBSD): titer system show prints titer's ipfw rules for UDP, IPv4 and IPv6",
          bool(m) and " udp from not me to any ip4 out " in m.group(1) and " udp from not me6 to any ip6 out " in m.group(1)
          and " sockarg record-state " in m.group(1), r.stdout + r.stderr)
    if m:
        netlab.sh("ipfw", "-q", "/dev/stdin", input=m.group(1))
        IPFW_SET = "30"
        atexit.register(netlab.sh, "ipfw", "-q", "delete", "set", IPFW_SET, check=False)
# names for titer's resolver: this test's own /etc/hosts (its mount namespace is private), and only it
hosts_file = os.path.join(work, "hosts")
open(hosts_file, "w").write("127.0.0.1 localhost\n10.2.0.3 up.name.test\n10.2.0.2 sni.test.example\n"
                            "10.2.0.2 pub.test.example\n10.1.0.1 self.test.example\nfd02::2 k6.name.test\n"
                            "10.2.0.3 dstqa.test.example\n10.2.0.2 dstqb.test.example\n")
netlab.etc_file(hosts_file, "/etc/hosts")
nss_file = os.path.join(work, "nsswitch.conf")
open(nss_file, "w").write("hosts: files\n")
netlab.etc_file(nss_file, "/etc/nsswitch.conf")

cert, key = os.path.join(work, "c.pem"), os.path.join(work, "k.pem")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
          "-out", cert, "-days", "2", "-subj", "/CN=a.test.example", "-addext", "subjectAltName=DNS:*.test.example")
srv_out = open(os.path.join(work, "server.out"), "w")
lab.start(lab.server, AIOQUIC_PY, os.path.join(HERE, "h3peer.py"), "server", cert, key,
          "10.2.0.2:443", "10.2.0.3:443", "[fd02::2]:443", "10.2.0.2:4433", "10.2.0.2:4443", "[fd02::2]:4443",
          "retry:10.2.0.2:4446", stdout=srv_out, stderr=subprocess.STDOUT)
# plain UDP: "echo:DATA from ADDR:PORT"; an empty datagram is answered with an empty one
echo_code = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('10.2.0.2',8443))\n"
             "while True:\n d,a=s.recvfrom(65535)\n s.sendto(b'echo:'+d+(' from %s:%d'%a[:2]).encode() if d else b'',a)\n")
lab.start(lab.server, sys.executable, "-I", "-c", echo_code)
# and one on titer's own machine, for an upstream on a local address
lab.start(None, sys.executable, "-I", "-c", echo_code.replace("AF_INET,", "AF_INET6,").replace("('10.2.0.2',8443)",
                                                                                              "('::1',8445)"))
# joined datagrams (UDP_SEGMENT): those of a burst up to its datagram "end" are answered with one datagram that lists
# their sizes and the hash of their bytes, then sent back in one joined send
burst_code = """import hashlib, json, socket, sys
def burst(s, d, seg, a):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    s.sendmsg([d], [(17, 103, seg.to_bytes(2, sys.byteorder))], 0, a)
def take(s, n):
    got, a = [], None
    while not n or sum(map(len, got)) < n:
        d, a = s.recvfrom(65535)
        if d == b"end":
            break
        got.append(d)
    return got, a
def told(got):
    return json.dumps([[len(d) for d in got], hashlib.sha256(b"".join(got)).hexdigest()]).encode()
"""
burst_server = burst_code + """s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
s.bind((sys.argv[1], 8447))
while True:
    got, a = take(s, 0)
    s.sendto(told(got), a)
    if got:
        burst(s, b"".join(got), len(got[0]), a)
"""
if netlab.LINUX:
    for burst_address in ("10.2.0.2", "fd02::2"):
        lab.start(lab.server, sys.executable, "-I", "-c", burst_server, burst_address)
if not wait_for(lambda: "ready" in open(os.path.join(work, "server.out")).read(), 15):
    print("FAIL the HTTP/3 server did not start: " + open(os.path.join(work, "server.out")).read())
    sys.exit(1)

# deny events go to a unix datagram socket of the test's
EVSOCK = os.path.join(work, "ev.sock")
evs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
evs.bind(EVSOCK)
evs.settimeout(0.2)
events = []


def read_events():
    while True:
        try:
            events.append(evs.recv(65536).decode())
        except OSError:
            return events


RULES = os.path.join(work, "rules")
ACCESS = os.path.join(work, "access.log")
rules = ("host blocked.test.example -> deny log\n"
         "host dstqa.test.example,dstqb.test.example dst 10.2.0.3/32 -> deny\n"
         "host up.test.example -> upstream 10.2.0.3:443\n"
         "host loop.test.example -> upstream 10.1.0.1:4433\n"
         "host cidr.test.example client 10.1.0.0/24 -> deny\n"
         "host cidr.test.example client fd01::/64 -> deny\n"
         "host cidrno.test.example client 10.9.0.0/16,fd09::/64 -> deny\n"
         "host cidr1.test.example client 10.1.0.2/32,fd01::2/128 -> deny\n"
         "listener q host rev.test.example -> upstream 10.2.0.2:443\n"
         "listener qr,qd -> upstream 10.2.0.2:8443\n"
         "listener qr6 -> upstream [::1]:8445\n"
         "host nameup.test.example -> upstream up.name.test:443\n"
         "host nameloop.test.example -> upstream self.test.example:4433\n"
         "host namebad.test.example -> upstream nobody.name.test:443\n"
         "host k6.test.example -> upstream k6.name.test:4443 log\n"
         "proto udp udp_port 4443 -> deny\n"
         "proto udp -> allow\n")
if "ja4" in FEATURES:
    rules = "host ja4.test.example ja4 q13d* -> deny\n" + rules
UNSUPPORTED = []
for feat, host, action in (("via", "via", "via socks5://10.2.0.2:1080"), ("ratelimit", "rl", "ratelimit 1mbit"),
                           ("proxyproto", "pp", "upstream 10.2.0.2:443 proxy_protocol v2")):
    if feat in FEATURES:
        rules = f"host {host}.test.example -> {action}\n" + rules
        UNSUPPORTED.append(f"{host}.test.example")
rules = ("host retry.test.example proto quic -> upstream 10.2.0.2:4446\n"   # servers that send a Retry
         "host r.retry.tst proto quic -> upstream 10.2.0.2:4447\n") + rules
if netlab.LINUX:
    rules = "listener qb -> upstream 10.2.0.2:8447\n" + rules        # bursts to titer's own address
rules += "host *.test.example proto quic alpn h3 -> allow log\n"
open(RULES, "w").write(rules)
_lines = [l for l in rules.splitlines() if l.strip() and not l.startswith("#")]
UDP_PORT_RULE = _lines.index("proto udp udp_port 4443 -> deny") + 1      # the rule numbers of the access log
UDP_ALLOW_RULE = _lines.index("proto udp -> allow") + 1
admin = "admin" in FEATURES
CONF = (f"""listen 0.0.0.0:4433 quic name=q
listen [::]:4433 quic name=q6
listen 0.0.0.0:4433 tproxy name=t
listen 10.1.0.10:4436 quic name=qr
listen [fd01::10]:4436 quic name=qr6
listen *:4437 quic name=qd
listen 0.0.0.0:4434 quic name=qk keep_client_ip
listen [::]:4434 quic name=qk6 keep_client_ip
rules {RULES}
access_log {ACCESS}
idle_timeout 3s
hello_timeout 2s
default deny
log_level info
drain_timeout 0
"""
    + ("listen *:4438 quic name=qb\n" if netlab.LINUX else "")
    + ("admin 127.0.0.1:9901\nadmin_users none\naccount_max 100\n" if admin else "")
    + (f"events unix:{EVSOCK}\n" if "events" in FEATURES else ""))
if netlab.OPENBSD:
    # keep_client_ip on a quic listener is refused there (checked above): qk and qk6 without it, for the original port
    # 4443 they get; the listeners on any address bound to the router's (divert-to), and titer's public address
    # 203.0.113.1, which a client reaches on 4433 without a divert, gets a listener of its own
    CONF = netlab.divert_listeners(CONF.replace(" keep_client_ip\n", "\n"), quic=True) + \
        "listen 203.0.113.1:4433 quic name=qp\n"
CONFFILE = os.path.join(work, "titer.conf")
open(CONFFILE, "w").write(CONF)
ERRFILE = os.path.join(work, "titer.err")
titer_err = open(ERRFILE, "w")


def start_titer(conf=CONFFILE, supervised=False):
    """supervised (the BSDs): under titer-supervise, which makes a binary upgrade there (netlab.supervisor)"""
    n = err_text().count("started ")
    if supervised and not netlab.LINUX:
        p = netlab.Supervised(lab.start(None, *netlab.supervisor(TITER, work), "-c", conf, stdout=titer_err,
                                        stderr=subprocess.STDOUT))
    else:
        p = lab.start(None, TITER, "-c", conf, stdout=titer_err, stderr=subprocess.STDOUT)
    if not wait_for(lambda: err_text().count("started ") > n, 10):
        print("FAIL titer did not start: " + err_text())
        sys.exit(1)
    return p


def err_text():
    return open(ERRFILE).read()


def access():
    try:
        return open(ACCESS).read().splitlines()
    except OSError:
        return []


def get(host, addr=SRV, port=443, timeout=4):
    r = lab.client.run(AIOQUIC_PY, os.path.join(HERE, "h3peer.py"), "client", host, addr, str(port), cert,
                       str(timeout), check=False, timeout=timeout + 10)
    return r.stdout.strip()


def server_lines():
    return [l for l in open(os.path.join(work, "server.out")).read().splitlines() if l != "ready"]


def udp(msgs, dst, dport, port=0, src="10.1.0.2", fam="4", wait=3):
    """Send msgs from one socket in the client namespace; returns the replies as (bytes hex, source)."""
    code = (f"import socket,sys\ns=socket.socket(socket.AF_INET{'6' if fam == '6' else ''},socket.SOCK_DGRAM)\n"
            f"s.bind(('{src}',{port}))\ns.settimeout({wait})\n"
            f"for h in sys.argv[1:]:\n s.sendto(bytes.fromhex(h),('{dst}',{dport}))\n"
            " try:\n  d,a=s.recvfrom(65535)\n  print(d.hex(),a[0],a[1])\n except OSError:\n  print('none')\n")
    r = lab.client.run(sys.executable, "-I", "-c", code, *[m.hex() for m in msgs], check=False, timeout=60)
    out = []
    for l in r.stdout.splitlines():
        f = l.split()
        out.append(None if f == ["none"] else (bytes.fromhex(f[0]) if len(f) == 3 else b"", f[-2] + ":" + f[-1]))
    return out


def fields(host=None, result=None, port=None, client="10.1.0.2"):
    """access-log lines (split) by host, result and client port"""
    out = []
    for l in access():
        f = l.split()
        if len(f) < 11:
            continue
        if (host is None or f[4] == host) and (result is None or f[7] == result) and \
                (port is None or f[2] == f"{client}:{port}"):
            out.append(f)
    return out


def ms(f):
    return int(f[10].split("=")[1])


titer = start_titer(supervised=True)

# the open-file limit counts 2 descriptors per quic flow (max_connections of them) besides the 6 per TCP
# connection: a titer started with a soft limit of 1024 raises it to max_connections * 8 + 64 per worker (its kept
# pipes) + 1024
FDCONF, FDERR = os.path.join(work, "fd.conf"), os.path.join(work, "fd.err")
if netlab.LINUX:
    hard = int([l.split() for l in open("/proc/self/limits") if l.startswith("Max open files")][0][4])
else:
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]       # the system's cap per process (kern.maxfilesperproc)
# max_connections 1000, fewer where the hard limit is below what those need (OpenBSD: the lab's processes get a
# quarter of kern.maxfiles, the file table of the whole system), so that the soft limit titer sets is the formula's
MAXC = 1000 if hard >= 1000 * 8 + 2 * 64 + 1024 else (hard - 2 * 64 - 1024) // 8
open(FDCONF, "w").write(f"listen 0.0.0.0:4498 quic\nmax_connections {MAXC}\nworkers 2\n")
KTRACE = os.path.join(work, "fd.ktrace")


def nofile_titer(conf, soft, hard, err):
    """titer started with the open-file limits soft and hard (prlimit on Linux, the shell's ulimit elsewhere)"""
    if netlab.LINUX:
        return subprocess.Popen(["prlimit", f"--nofile={soft}:{hard}", TITER, "-c", conf], stderr=open(err, "w"))
    if netlab.OPENBSD:              # traced: no tool shows another process's limits there (nofile_soft)
        return subprocess.Popen(["ktrace", "-f", KTRACE, "-t", "ct", "sh", "-c",
                                 f'ulimit -H -n {hard} && ulimit -S -n {soft} && exec "$0" -c "$1"', TITER, conf],
                                stderr=open(err, "w"))
    return subprocess.Popen(["sh", "-c", f'ulimit -H -n {hard} && ulimit -S -n {soft} && exec "$0" -c "$1"', TITER, conf],
                            stderr=open(err, "w"))


def nofile_soft(p):
    """the soft open-file limit the running process p has (/proc/PID/limits, procstat -l), or None. OpenBSD: the soft
    limit of the last setrlimit(RLIMIT_NOFILE) of p that succeeded, from its ktrace (nofile_titer; the shell's ulimit
    before the exec of titer is one: a titer that sets none keeps that one), read after p has ended"""
    if netlab.LINUX:
        lim = [l.split() for l in open(f"/proc/{p.pid}/limits") if l.startswith("Max open files")]
        return int(lim[0][3]) if lim else None
    if netlab.OPENBSD:
        p.terminate()
        p.wait(timeout=10)
        soft, cur = None, None
        for l in netlab.sh("kdump", "-f", KTRACE).stdout.splitlines():
            f = l.split()
            if len(f) < 3 or f[0] != str(p.pid):
                continue
            if f[2] == "CALL":
                cur = "nofile" if "setrlimit(RLIMIT_NOFILE," in l else None
            elif f[2] == "STRU" and cur == "nofile" and "struct rlimit" in l:
                cur = int(re.search(r"cur=(\d+)", l).group(1))
            elif f[2] == "RET" and f[3:4] == ["setrlimit"] and isinstance(cur, int):
                soft = cur if f[4:5] == ["0"] else soft
                cur = None
        return soft
    for l in netlab.procstat("-l", p.pid).stdout.splitlines():
        f = l.split()
        if len(f) >= 5 and f[2] == "openfiles":
            return int(f[3])
    return None


fdp = nofile_titer(FDCONF, 1024, hard, FDERR)
wait_for(lambda: "started" in open(FDERR).read(), 5)
lim = nofile_soft(fdp)
fdp.terminate()
fdp.wait(timeout=10)
check(f"the open-file limit is raised for the quic flows too (max_connections {MAXC} * 8 + 2 * 64 + 1024)",
      MAXC >= 64 and lim == MAXC * 8 + 2 * 64 + 1024, (hard, MAXC, lim, open(FDERR).read()[-300:]))

# the packaged defaults: under the hard limit the shipped service files set (LimitNOFILE= of titer.service and
# titer@.service, TITER_NOFILE of the OpenRC script; systemd's own default hard limit, 524288, where a unit sets none)
# the default max_connections (65536) with quic and dns listeners and 64 workers starts without the open-file warning,
# its soft limit raised to what it needs (under systemd's default hard limit titer warned "open-file limit 524288 is
# low for max_connections 65536 with quic and dns listeners (needs about 525888)")


def shipped_hard(path, key):
    m = re.search(r"^\s*" + key + r"=(?:[0-9]+:)?([0-9]+)\s*$", open(os.path.join(ROOT, path)).read(), re.M)
    return int(m.group(1)) if m else 524288


def openrc_hard():
    m = re.search(r"TITER_NOFILE:-([0-9]+)", open(os.path.join(ROOT, "packaging/openrc/titer.initd")).read())
    return int(m.group(1)) if m else 0


if not netlab.LINUX:
    skip("the open-file limit under the hard limits of the packaged service files",
         "the files are systemd's LimitNOFILE and OpenRC's TITER_NOFILE; the rc scripts of FreeBSD and OpenBSD set no "
         "limit (a process is capped at kern.maxfilesperproc there, on OpenBSD at its login class and kern.maxfiles, "
         "which the first check above runs under)")
elif "dns" in FEATURES:
    open(FDCONF, "w").write("listen 0.0.0.0:4497 quic\nlisten 127.0.0.1:5397 dns answer=10.9.9.9\nworkers 64\n")
    need = 65536 * 8 + 1024 + 256 + 64 * 32 * 2 + 64
    for what, h in (("titer.service", shipped_hard("packaging/systemd/titer.service", "LimitNOFILE")),
                    ("titer@.service", shipped_hard("packaging/systemd/titer@.service", "LimitNOFILE")),
                    ("the OpenRC script", openrc_hard())):
        if not h:
            check(f"{what}: sets a hard limit of open files", False, "none set")
            continue
        if h > hard:
            print(f"SKIP {what}: its hard limit {h} is above this process's {hard}", flush=True)
            continue
        open(FDERR, "w").close()
        fdp = nofile_titer(FDCONF, 1024, h, FDERR)
        wait_for(lambda: "started" in open(FDERR).read(), 10)
        lim = [l.split() for l in open(f"/proc/{fdp.pid}/limits") if l.startswith("Max open files")]
        fdp.terminate()
        fdp.wait(timeout=10)
        err = open(FDERR).read()
        check(f"{what}: hard limit {h}: max_connections 65536 with quic and dns listeners and 64 workers starts without "
              "the open-file warning, its soft limit raised to the need", "started" in err and "open-file limit" not in err
              and lim and int(lim[0][3]) >= need, (h, lim, err[-400:]))
else:
    print("SKIP the open-file limit of the packaged defaults: titer was built without dns", flush=True)

# ---- refused at the start -------------------------------------------------------------------------
BUSY = os.path.join(work, "busy.conf")
BUSY_ADDR = "10.1.0.1:4433" if netlab.OPENBSD else "0.0.0.0:4433"       # OpenBSD: the address of the listener q
open(BUSY, "w").write(f"listen {BUSY_ADDR} quic\n")
p = subprocess.Popen([TITER, "-c", BUSY], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
try:
    err = p.communicate(timeout=10)[1]
except subprocess.TimeoutExpired:           # a titer that started: it is stopped
    p.terminate()
    try:
        err = p.communicate(timeout=5)[1]
    except subprocess.TimeoutExpired:
        p.kill()
        err = p.communicate()[1]
check("a quic port in use refuses the start", p.returncode == 1 and f"listen {BUSY_ADDR} quic: Address already in use"
      in err, (p.returncode, err[-300:]))
open(BUSY, "w").write("listen 0.0.0.0:4499 quic\n")
if netlab.LINUX:
    r = subprocess.run(["setpriv", "--bounding-set=-net_admin,-net_raw", "--inh-caps=-net_admin,-net_raw", TITER, "-c", BUSY],
                       capture_output=True, text=True, timeout=10)
    check("without CAP_NET_ADMIN and CAP_NET_RAW a quic listener refuses the start, and says why",
          r.returncode == 1 and "listen 0.0.0.0:4499 quic: needs CAP_NET_ADMIN or CAP_NET_RAW (IP_TRANSPARENT)" in r.stderr,
          (r.returncode, r.stderr[-300:]))
elif netlab.OPENBSD:
    # OpenBSD: divert-to gives each datagram's original destination, and titer-opener (here for the user nobody) makes
    # the reply sockets: a titer without root starts and asks it at the start, without an error
    import pwd
    os.chmod(work, 0o755)
    os.chmod(BUSY, 0o644)
    p = subprocess.Popen(netlab.as_user(pwd.getpwnam("nobody").pw_uid) + [TITER, "-c", BUSY], stderr=subprocess.PIPE,
                         text=True)
    wait_for(lambda: p.poll() is not None, 1.0)
    p.terminate()
    try:
        err = p.communicate(timeout=10)[1]
    except subprocess.TimeoutExpired:
        p.kill()
        err = p.communicate()[1]
    os.chmod(work, 0o700)
    check("without root a quic listener starts, and titer-opener serves it (no error at its start)",
          re.search(r"started \d+ worker\(s\), 1 listener\(s\)", err) and "titer[error]" not in err and
          "dropped until it runs" not in err, err[-400:])
else:
    # FreeBSD: pf's original destinations come from /dev/pf, which only root opens; a titer without root starts and says so
    os.chmod(work, 0o755)
    os.chmod(BUSY, 0o644)
    p = subprocess.Popen(netlab.as_user(65534) + [TITER, "-c", BUSY], stderr=subprocess.PIPE, text=True)
    wait_for(lambda: p.poll() is not None, 1.0)
    p.terminate()
    try:
        err = p.communicate(timeout=10)[1]
    except subprocess.TimeoutExpired:
        p.kill()
        err = p.communicate()[1]
    os.chmod(work, 0o700)
    check("without root a quic listener starts and says that pf's original destinations are not readable (/dev/pf)",
          re.search(r"started \d+ worker\(s\), 1 listener\(s\)", err) and "the original destinations of pf rdr-to are not readable: /dev/pf: Permission denied" in err, err[-400:])

# ---- allowed, denied, routed ---------------------------------------------------------------------
body = get("a.test.example")
check("an allowed name over IPv4: the server it asked for answers (titer's flow socket as client)",
      body == "a.test.example 10.2.0.2 443 10.2.0.1", body)
check("'log' on the rule logs the decision, with the client's address and port",
      re.search(r"^(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3} )?titer\[info\]: quic 10\.1\.0\.2:\d+ -> " + SRV_RE + r":443 a\.test\.example: rule$", err_text(), re.M),
      err_text()[-400:])
body6 = get("b.test.example", SRV6)
check("over IPv6", body6 == "b.test.example fd02::2 443 fd02::1", body6)
n_srv = len(server_lines())
body = get("blocked.test.example", timeout=2)
check("a denied name gets nothing", body == "ERROR timeout", body)
check("and the server sees nothing of it", len(server_lines()) == n_srv, server_lines()[n_srv:])
check("'log' on a deny rule logs the denial",
      re.search(r"quic 10\.1\.0\.2:\d+ -> " + SRV_RE + r":443 blocked\.test\.example: denied$", err_text(), re.M),
      err_text()[-400:])
body = get("up.test.example")
check("an upstream rule: the flow goes to the upstream", body == "up.test.example 10.2.0.3 443 10.2.0.1", body)
check("a rule without 'log' logs nothing at info", "up.test.example" not in err_text(), err_text()[-300:])
if "ja4" in FEATURES:
    body = get("ja4.test.example", timeout=2)
    check("a JA4 rule (q13d*) decides a QUIC flow", body == "ERROR timeout", body)
body = get("other.example.org", timeout=2)
check("no rule matches: the default verdict (deny), rule=0, and nothing logged",
      body == "ERROR timeout" and (lambda f: f and f[0][6] == "rule=0")(fields("other.example.org", "denied")) and
      "other.example.org" not in err_text(), (body, fields("other.example.org")))
body = get("cidr.test.example", timeout=2)
check("a client network rule (10.1.0.0/24) denies an IPv4 client", body == "ERROR timeout", body)
body = get("cidr.test.example", SRV6, timeout=2)
check("and one for fd01::/64 an IPv6 client", body == "ERROR timeout", body)
body = get("cidr1.test.example", timeout=2)
body6 = get("cidr1.test.example", SRV6, timeout=2)
check("the client's whole address counts (10.1.0.2/32, fd01::2/128)", body == body6 == "ERROR timeout", (body, body6))
body = get("cidrno.test.example")
body6 = get("cidrno.test.example", SRV6)
check("client networks the clients are not in do not match (IPv4 and IPv6)",
      body.startswith("cidrno.test.example 10.2.0.2") and body6.startswith("cidrno.test.example fd02::2"), (body, body6))
body = get("loop.test.example", timeout=2)
check("an upstream that is titer's own quic listener: refused as a loop",
      body == "ERROR timeout" and re.search(r"quic 10\.1\.0\.2:\d+ -> 10\.1\.0\.1:4433 loop\.test\.example: refused: loop",
                                            err_text()), body)
for h in UNSUPPORTED:
    body = get(h, timeout=2)
    check(f"a rule with an action UDP cannot follow ({h.split('.')[0]}): the flow is refused",
          body == "ERROR timeout" and f"{h}: refused: the rule's actions do not apply to UDP" in err_text() and
          fields(h, "refused"), (body, err_text()[-300:]))

LONG = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 48]) + ".test.example"    # 253 characters, the most
assert len(LONG) == 253
body = get(LONG, timeout=2)
check("a name of 253 characters is read whole (the rule allows it, the server's certificate does not)",
      wait_for(lambda: fields(LONG), 6) and fields(LONG)[0][7] == "closed", (body, access()[-2:]))

# ---- straight to titer's address: the rule's upstream -------------------------------------------
body = get("rev.test.example", "10.1.0.1", 4433)
check("a flow sent to titer's own address goes to the rule's upstream, the answers come from titer",
      body == "rev.test.example 10.2.0.2 443 10.2.0.1", body)
body = get("x.test.example", "10.1.0.1", 4433, timeout=2)
check("sent to titer's own address without an upstream: the name is resolved; one that does not resolve: resolve-failed",
      body == "ERROR timeout" and wait_for(lambda: fields("x.test.example", "resolve-failed"), 3) and
      "cannot resolve x.test.example: " in err_text(), (body, err_text()[-300:]))
r = udp([b"via-qr"], "10.1.0.10", 4436)
check("plain UDP to titer's second address: relayed to the upstream, answered from that address",
      r[0] and r[0][0].startswith(b"echo:via-qr from 10.2.0.1:") and r[0][1] == "10.1.0.10:4436", r)
r = udp([b"via-qr6"], "fd01::10", 4436, src="fd01::2", fam="6")
check("the same over IPv6 (fd01::10), to an upstream on a local address of titer's ([::1]:8445)",
      r[0] and r[0][0].startswith(b"echo:via-qr6 from ::1:") and r[0][1] == "fd01::10:4436", r)
r = udp([b"dual"], "10.1.0.1", 4437)
check("a dual-stack listener: an IPv4 client sent to titer, answered from 10.1.0.1:4437",
      r[0] and r[0][0].startswith(b"echo:dual from 10.2.0.1:") and r[0][1] == "10.1.0.1:4437", r)
r = udp([b"dualtp"], SRV, 8444)
check("and an IPv4 flow it gets by TPROXY, answered from the original destination",
      r[0] and r[0][0].startswith(b"echo:dualtp from 10.2.0.1:") and r[0][1] == f"{SRV}:8444", r)

# ---- names resolved for flows, keep_client_ip -----------------------------------------------------
body = get("sni.test.example", "10.1.0.1", 4433)
check("sent to titer's own (private) address without an upstream: the name in the hello is resolved, port = the "
      "listener's, answered from titer's address", body == "sni.test.example 10.2.0.2 4433 10.2.0.1", body)
# 'dst' (proves: F-RULE-DST): sent to titer's own address, the flow is decided by its name's address
body = get("dstqa.test.example", "10.1.0.1", 4433, timeout=2)
check("dst: a flow to titer's own address whose name resolves to an address a 'dst' rule denies: denied",
      body == "ERROR timeout" and wait_for(lambda: fields("dstqa.test.example", "denied"), 3), (body, access()[-2:]))
body = get("dstqb.test.example", "10.1.0.1", 4433)
check("dst: the same rule, a name with another address: relayed to it",
      body == "dstqb.test.example 10.2.0.2 4433 10.2.0.1", body)
body = get("self.test.example", "10.1.0.1", 4433, timeout=2)
check("a name that resolves to titer's own quic listener: refused as a loop",
      body == "ERROR timeout" and wait_for(lambda: fields("self.test.example", "loop"), 3) and
      re.search(r"quic 10\.1\.0\.2:\d+ -> 10\.1\.0\.1:4433 self\.test\.example: refused: loop", err_text()), body)
body = get("nameup.test.example")
check("an upstream given by name is resolved per flow", body == "nameup.test.example 10.2.0.3 443 10.2.0.1", body)
body = get("nameloop.test.example", timeout=2)
check("an upstream name that resolves to titer's own quic listener: refused as a loop",
      body == "ERROR timeout" and wait_for(lambda: fields("nameloop.test.example", "loop"), 3), body)
body = get("namebad.test.example", timeout=2)
check("an upstream name that does not resolve: resolve-failed, the reason logged",
      body == "ERROR timeout" and wait_for(lambda: fields("namebad.test.example", "resolve-failed"), 3) and
      "cannot resolve nobody.name.test: " in err_text() and "namebad.test.example: refused: resolve-failed" in err_text(),
      (body, err_text()[-400:]))
body = get("pub.test.example", "203.0.113.1", 4433, timeout=2)
check("sent to a public address of titer's without an upstream: refused without open_proxy yes (not an open proxy)",
      body == "ERROR timeout" and wait_for(lambda: fields("pub.test.example", "refused"), 3) and
      "pub.test.example: refused: no upstream, and the name of a flow sent to a public address of titer's is "
      "resolved only with 'open_proxy yes'" in err_text(), (body, err_text()[-400:]))
r = udp([b"plain"], "10.1.0.1", 4433, port=40103, wait=0.5)
check("plain UDP to titer's own address without an upstream: no name to resolve, no-destination",
      r == [None] and wait_for(lambda: fields(port=40103, result="no-destination"), 3), (r, fields(port=40103)))
if netlab.OPENBSD:
    for what in ("keep_client_ip on a quic listener: the server sees the client's own address (10.1.0.2), titer decided the flow",
                 "over IPv6 (fd01::2), to an upstream given by name",
                 "keep_client_ip: a flow sent to titer's own address is refused (nothing to answer from)"):
        skip(what, "keep_client_ip on a quic listener is refused on OpenBSD (pf sends no UDP answer to the client's "
             "address back to titer; the refusal is checked above)")
else:
    body = get("k.test.example", "10.2.0.2", 4443)
    check("keep_client_ip on a quic listener: the server sees the client's own address (10.1.0.2), titer decided the flow",
          body == "k.test.example 10.2.0.2 4443 10.1.0.2" and
          re.search(r"quic 10\.1\.0\.2:\d+ -> 10\.2\.0\.2:4443 k\.test\.example: rule", err_text()), (body, err_text()[-300:]))
    body = get("k6.test.example", "fd02::2", 4443)
    check("over IPv6 (fd01::2), to an upstream given by name", body == "k6.test.example fd02::2 4443 fd01::2" and
          re.search(r"quic \[fd01::2\]:\d+ -> \[fd02::2\]:4443 k6\.test\.example: rule", err_text()), (body, err_text()[-300:]))
    body = get("k2.test.example", "10.1.0.1", 4434, timeout=2)
    check("keep_client_ip: a flow sent to titer's own address is refused (nothing to answer from)",
          body == "ERROR timeout" and wait_for(lambda: fields("k2.test.example", "refused"), 3) and
          "k2.test.example: refused: keep_client_ip does not apply to a flow sent to titer's own address" in err_text(),
          (body, err_text()[-300:]))

# ---- plain UDP ------------------------------------------------------------------------------------
for address, source, family, sport in ((SRV, "10.1.0.2", "4", 40104), (SRV6, "fd01::2", "6", 40105)):
    client = source if family == "4" else f"[{source}]"
    result = udp([b"plain"], address, 4443, port=sport, src=source, fam=family, wait=0.3)
    check(f"IPv{family} plain UDP refused by original port 4443 on listener port 4434",
          result == [None] and wait_for(lambda: fields(port=sport, client=client, result="denied"), 3), (result, fields(port=sport, client=client)))
    # the rule that decided it is 'proto udp udp_port 4443 -> deny' (L-FW-04), not the default deny
    fd = fields(port=sport, client=client, result="denied")
    check(f"IPv{family} the refusal is the udp_port rule's (rule {UDP_PORT_RULE}), on the original port 4443, as proto udp",
          fd and fd[0][5] == "udp" and fd[0][6] == f"rule={UDP_PORT_RULE}" and fd[0][3].endswith(":4443"), fd)
r = udp([b"hi", b"", b"again"], SRV, 8443, port=40100)
check("plain UDP is decided as proto udp and relayed; the answer comes from the server's address",
      r[0] and re.fullmatch(rb"echo:hi from 10\.2\.0\.1:\d+", r[0][0]) and r[0][1] == f"{SRV}:8443", r)
check("an empty datagram is relayed both ways", r[1] == (b"", f"{SRV}:8443"), r)
check("and the flow goes on after it", r[2] and r[2][0].startswith(b"echo:again"), r)
udp([b""], SRV, 8443, port=40101, wait=0.2)
udp([b"x"], "10.1.0.1", 8443, port=40102, wait=0.2)

# ---- joined datagrams: a burst sent in one call (UDP_SEGMENT) arrives as the datagrams it was made of ------
def bursts(size, n, port, dst=SRV, dport=8447):
    """n bytes as datagrams of size bytes (the last one shorter), short headers, joined from the client to the server
    and back; returns what the server saw and what the client got back, each as [sizes, hash], and what was sent"""
    code = burst_code + (f"""
v6 = {":" in dst}
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
s.bind(("fd01::2" if v6 else "10.1.0.2", {port}))
s.settimeout(5)
a = ("{dst}", {dport})
d = b"".join(bytes([64, i // 256, i % 256]) + bytes([i % 251]) * {size - 3} for i in range({n // size + 1}))[:{n}]
burst(s, d, {size}, a)
s.sendto(b"end", a)
print(s.recvfrom(65535)[0].decode())
print(told(take(s, {n})[0]).decode())
print(told([d[i:i + {size}] for i in range(0, {n}, {size})]).decode())
""")
    r = lab.client.run(sys.executable, "-I", "-c", code, check=False, timeout=30)
    return r.stdout.splitlines() or [r.stderr[-300:]]


def segments():
    """whether this kernel takes a burst apart (UDP_SEGMENT, Linux 4.18)"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.setsockopt(17, 103, 1200)
        except OSError:
            return False
    return True


if not netlab.LINUX or not segments():
    skip("joined datagrams (UDP_SEGMENT, UDP_GRO)", "Linux only, from 4.18 on")
else:
    for what, size, n, port in (("40 of 1200 bytes and one of 333", 1200, 40 * 1200 + 333, 40110),
                                ("64 of 100 bytes", 100, 6400, 40111), ("two, the second of 1 byte", 1200, 1201, 40112)):
        r = bursts(size, n, port)
        check(f"a burst of datagrams, {what}: the server and the client get the same datagrams in the same order",
              len(r) == 3 and r[0] == r[2] and r[1] == r[2], [x[:200] for x in r])
    # over IPv6, and to titer's own address on a dual-stack listener, whose replies leave from the listener
    for what, port, dst, dport in (("over IPv6", 40114, SRV6, 8447), ("to titer's own address", 40115, "10.1.0.10", 4438),
                                   ("to titer's own IPv6 address", 40116, "fd01::10", 4438)):
        r = bursts(1200, 20 * 1200 + 7, port, dst, dport)
        check(f"a burst of datagrams {what}: the server and the client get the same datagrams in the same order",
              len(r) == 3 and r[0] == r[2] and r[1] == r[2], [x[:200] for x in r])
    # the client's link takes no datagram of this size whole: the kernel refuses to take a joined send apart there, and
    # each datagram goes out in fragments, as one that came alone
    netlab.sh("ip", "link", "set", "c0", "mtu", "1300")
    r = bursts(1400, 10 * 1400 + 50, 40113)
    netlab.sh("ip", "link", "set", "c0", "mtu", "1500")
    check("a burst of datagrams above the MTU of the client's link: the same datagrams arrive, in fragments",
          len(r) == 3 and r[0] == r[2] and r[1] == r[2], [x[:200] for x in r])
    f = [wait_for(lambda: fields(port=p, result="closed"), 6) and fields(port=p, result="closed")[0]
         for p in (40110, 40113)]
    check("the bytes of the bursts are in the access log",
          all(f) and [x[8] for x in f] == [f"up={40 * 1200 + 333 + 3}", f"up={10 * 1400 + 50 + 3}"] and
          all(int(x[9].split("=")[1]) > int(x[8].split("=")[1]) for x in f), f)

# ---- the access log, accounting and deny events --------------------------------------------------
f = fields("blocked.test.example", "denied")
check("a denied flow is logged at once as denied, proto quic", f and f[0][5] == "quic" and f[0][3] == f"{SRV}:443",
      access()[-5:])
ok = wait_for(lambda: fields("a.test.example", "closed"), 8)
f = fields("a.test.example", "closed")
check("an allowed flow ends after idle_timeout (3 s), logged with its bytes both ways",
      ok and f[0][1] == "q" and f[0][3] == f"{SRV}:443" and int(f[0][8].split("=")[1]) > 1200 and
      int(f[0][9].split("=")[1]) > 1000 and 3000 <= ms(f[0]) < 6000, f)
ok = wait_for(lambda: fields("b.test.example", "closed"), 5)
f = fields("b.test.example", "closed")
check("the IPv6 flow too, on listener q6", ok and f[0][1] == "q6" and f[0][3] == f"[{SRV6}]:443", f)
ok = wait_for(lambda: fields(port=40100, result="closed"), 6)
f = fields(port=40100, result="closed")
check("the plain UDP flow: proto udp, no host, the bytes of all three datagrams",
      ok and f[0][4] == "-" and f[0][5] == "udp" and f[0][8] == "up=7" and int(f[0][9].split("=")[1]) > 30, f)
check(f"plain UDP to the original port 8443 is not the udp_port 4443 rule's: decided by 'proto udp -> allow' (rule {UDP_ALLOW_RULE}), "
      "relayed", ok and f[0][6] == f"rule={UDP_ALLOW_RULE}" and f[0][7] == "closed" and f[0][3] == f"{SRV}:8443", f)
check("a zero-length first datagram makes no flow", not fields(port=40101), fields(port=40101))
f = fields(port=40102)
check("a flow TPROXY sends to titer's own machine (10.1.0.1:8443) is refused as a loop: relayed, it would come "
      "back over the loopback interface", f and f[0][7] == "loop" and f[0][3] == "10.1.0.1:8443" and
      re.search(r"quic 10\.1\.0\.2:40102 -> 10\.1\.0\.1:8443 -: refused: loop", err_text()), (f, err_text()[-300:]))
if admin:
    st = json.loads(urllib.request.urlopen("http://127.0.0.1:9901/stats?top=100", timeout=5).read())
    hosts = {h["host"]: h for h in st["hosts"]}
    clients = {c["client"]: c for c in st["clients"]}
    a = hosts.get("a.test.example", {})
    check("accounting counts a QUIC flow as a connection of its host, with its bytes",
          a.get("conns") == 1 and a.get("denied") == 0 and a.get("up", 0) > 1200 and a.get("down", 0) > 1000, a)
    check("and a denied one as denied", hosts.get("blocked.test.example", {}).get("denied") == 1,
          hosts.get("blocked.test.example"))
    check("the client counted by its address, without the port",
          clients.get("10.1.0.2", {}).get("conns", 0) >= 5 and clients.get("fd01::2", {}).get("conns", 0) >= 1,
          list(clients)[:5])
if "events" in FEATURES:
    ev = [e for e in read_events() if "blocked.test.example" in e]
    check("a denied flow is a deny event: one JSON object, proto quic, without a newline",
          len(ev) == 1 and json.loads(ev[0])["result"] == "denied" and json.loads(ev[0])["proto"] == "quic" and
          not ev[0].endswith("\n"), ev)


# ---- hand-made Initials ---------------------------------------------------------------------------
from quicinit import HELLO, crypto, hkdf_label, initial  # noqa: E402


def send_raw(datagrams, port, dst=SRV, dport=443, gap=0.02):
    code = (f"import socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            f"s.bind(('10.1.0.2',{port}))\n"
            f"for h in sys.argv[1:]:\n s.sendto(bytes.fromhex(h),('{dst}',{dport}))\n time.sleep({gap})\n")
    lab.client.run(sys.executable, "-I", "-c", code, *[d.hex() for d in datagrams], check=False)


dcid = bytes(range(1, 9))
send_raw([initial(dcid, 0, crypto(0, HELLO[:100]))], 40001)
ok = wait_for(lambda: fields(port=40001, result="hello-timeout"), 5)
f = fields(port=40001, result="hello-timeout")
check("a hello that never completes ends after hello_timeout (2 s), as hello-timeout, proto quic",
      ok and 2000 <= ms(f[0]) < 2900 and f[0][5] == "quic" and f[0][4] == "-", f)
alt = bytearray(HELLO)
alt[50] ^= 1
send_raw([initial(dcid, 0, crypto(0, HELLO[:80])), initial(dcid, 1, crypto(40, bytes(alt[40:])))], 40002)
ok = wait_for(lambda: fields(port=40002, result="bad-hello"), 3)
check("CRYPTO data that contradicts itself: dropped as bad-hello, not decided without a name",
      ok and fields(port=40002)[0][4] == "-" and fields(port=40002)[0][5] == "quic", fields(port=40002))
send_raw([initial(dcid, 0, crypto(0, HELLO))], 40003)
ok = wait_for(lambda: fields("example.com", "denied", 40003), 3)
check("the RFC 9001 hello (example.com, ALPN alpn) is read and decided by its name", ok, access()[-3:])
# what a server discards is not read: a whole hello in a 600-byte datagram, the rest of a hello
# under a packet number used before
TWO = (r"import socket,sys,time" "\n"
       r"s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)" "\n"
       r"s.bind(('10.1.0.2',int(sys.argv[1])))" "\n"
       r"first,then=sys.argv[2].split(','),sys.argv[3].split(',')" "\n"
       r"for h in first:" "\n" r" s.sendto(bytes.fromhex(h),('" + SRV + r"',443)); time.sleep(0.02)" "\n"
       r"print('sent',flush=True); sys.stdin.readline()" "\n"
       r"for h in then:" "\n" r" s.sendto(bytes.fromhex(h),('" + SRV + r"',443)); time.sleep(0.02)" "\n"
       r"print('done',flush=True)" "\n")


def send_two(first, then, port, pause=0.4):
    """first, then after pause the datagrams then, from one client process: its start (slow under load)
    is not inside the flow's hello_timeout. True when the flow showed nothing in between."""
    p = lab.client.popen(sys.executable, "-I", "-c", TWO, str(port), ",".join(d.hex() for d in first),
                         ",".join(d.hex() for d in then), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    time.sleep(pause)               # what a server discards: no decision may follow from it
    nothing = not fields(port=port)
    p.stdin.write("go\n")
    p.stdin.flush()
    p.stdout.readline()
    p.wait(10)
    return nothing


none_small = send_two([initial(dcid, 0, crypto(0, HELLO), size=600)], [initial(dcid, 1, crypto(0, HELLO))], 40006)
check("an Initial in a datagram below 1200 bytes is not read; the same hello in 1200 bytes is",
      none_small and wait_for(lambda: fields("example.com", "denied", 40006), 3), fields(port=40006))
none_dup = send_two([initial(dcid, 0, crypto(0, HELLO[:80])), initial(dcid, 0, crypto(80, HELLO[80:]))],
                    [initial(dcid, 1, crypto(80, HELLO[80:]))], 40007)
check("a packet number used before is not read; the rest under a new one completes the hello",
      none_dup and wait_for(lambda: fields("example.com", "denied", 40007), 3), fields(port=40007))
send_raw([b"", initial(dcid, 0, crypto(0, HELLO))], 40008)
check("an empty datagram is not read: the hello after it from the same port is decided by its name",
      wait_for(lambda: fields("example.com", "denied", 40008), 3), fields(port=40008))
# a flow decided as plain UDP ('proto udp -> allow') passes no QUIC connection unread: junk first,
# then a valid Initial of a name the rules deny. Relayed, the
# server would answer it (a CONNECTION_CLOSE at least: ALPN "alpn" is not h3).
ANSWER = ("import socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
          "s.bind(('10.1.0.2',int(sys.argv[1])))\n"
          f"for h in sys.argv[2:]:\n s.sendto(bytes.fromhex(h),('{SRV}',443))\n time.sleep(0.2)\n"
          "s.settimeout(1.5)\ntry:\n s.recv(2000)\n print('answer')\nexcept socket.timeout:\n print('none')\n")
for port, first, what in ((40010, b"junk" * 300, "junk"),):
    r = lab.client.run(sys.executable, "-I", "-c", ANSWER, str(port), first.hex(), initial(dcid, 1, crypto(0, HELLO)).hex(),
                       check=False)
    check(f"a udp flow ({what} first) passes no QUIC Initial unread: the server never answers it",
          r.stdout.strip() == "none", r.stdout + r.stderr)
# without a hello: decided after 16 datagrams, or after 64 KB
part = [initial(dcid, i, crypto(0, HELLO[:50])) for i in range(16)]
send_raw(part[:15], 40004)
time.sleep(0.3)
none15 = not fields(port=40004)
send_raw(part[15:], 40004)
check("a flow is held for 15 datagrams without a hello, dropped at the 16th as bad-hello",
      none15 and wait_for(lambda: fields(port=40004, result="bad-hello"), 2), fields(port=40004))
big = [initial(dcid, i, crypto(0, HELLO[:50]), size=8192) for i in range(8)]
send_raw(big[:7], 40005)
time.sleep(0.3)
none7 = not fields(port=40005)
send_raw(big[7:], 40005)
check("and for 7 datagrams of 8 KB, dropped as bad-hello when the 8th makes 64 KB",
      none7 and wait_for(lambda: fields(port=40005, result="bad-hello"), 2), fields(port=40005))

# the flows waiting for a hello are capped: 300 incomplete hellos, 30 from each of 10 client addresses
# (each below its share of 32; paced: the listener's receive buffer holds about 200 datagrams; 30 ms after every
# tenth, a pause the scheduler's tick (10 ms on OpenBSD) does not stretch beyond hello_timeout for the 300)
for x in [21] + list(range(31, 41)):
    netlab.addr_add(lab.client, "c1", f"10.1.0.{x}/24")
n_ht = len(fields(result="hello-timeout"))
code = ("import socket,sys,time\nd=bytes.fromhex(sys.argv[1])\nss=[]\n"
        "for x in range(31,41):\n for p in range(41000,41030):\n  s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        f"  s.bind(('10.1.0.%d'%x,p))\n  s.sendto(d,('{SRV}',443))\n  ss.append(s)\n  p%10==9 and time.sleep(0.03)\n")
lab.client.run(sys.executable, "-I", "-c", code, initial(dcid, 0, crypto(0, HELLO[:100])).hex(), check=False)
ok = wait_for(lambda: re.search(r"titer\[warn\]: quic: \d+ new flow\(s\) dropped: \d+ flows, 256 waiting", err_text()), 3)
check("at most 256 flows wait for a hello; more are dropped, with a warning", ok, err_text()[-300:])
check("the warning comes once for the burst (at most every 10 s)", len(re.findall(r"new flow\(s\) dropped", err_text())) == 1)
ok = wait_for(lambda: len(fields(result="hello-timeout")) - n_ht >= 256, 6)
check("the 256 waiting flows end after hello_timeout", len(fields(result="hello-timeout")) - n_ht == 256,
      len(fields(result="hello-timeout")) - n_ht)
body = get("a2.test.example")
check("then new flows are taken again", body.startswith("a2.test.example 10.2.0.2"), body)
# one client address has at most 32 of the waiting flows: 40 incomplete hellos from 10.1.0.2, then a
# flow of its own (dropped) and one of another address (relayed)
n_ht = len(fields(result="hello-timeout"))
code = ("import socket,sys,time\nd=bytes.fromhex(sys.argv[1])\nss=[]\n"
        "for p in range(41400,41440):\n s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n s.bind(('10.1.0.2',p))\n"
        f" s.sendto(d,('{SRV}',443))\n ss.append(s)\n p%10==9 and time.sleep(0.03)\n")
lab.client.run(sys.executable, "-I", "-c", code, initial(dcid, 0, crypto(0, HELLO[:100])).hex(), check=False)
mine = udp([b"own"], SRV, 8443, port=41500, wait=1)
other = udp([b"other"], SRV, 8443, port=41501, src="10.1.0.21", wait=3)
wait_for(lambda: len(fields(result="hello-timeout")) - n_ht >= 32, 6)
ports = sorted(int(f[2].split(":")[1]) for f in fields(result="hello-timeout")[n_ht:] if f[2].startswith("10.1.0.2:"))
check("one client address has at most 32 flows waiting for a hello: its next ones are dropped, another "
      "address's flow is relayed", mine == [None] and other[0] and other[0][0].startswith(b"echo:other") and
      ports == list(range(41400, 41432)), (mine, other, ports))

# ---- many flows at once --------------------------------------------------------------------------
with ThreadPoolExecutor(20) as ex:
    bodies = list(ex.map(lambda i: get(f"n{i}.test.example", timeout=8), range(40)))
check("40 HTTP/3 clients, 20 at a time: all answered by the server they asked for",
      all(b == f"n{i}.test.example 10.2.0.2 443 10.2.0.1" for i, b in enumerate(bodies)),
      [b for b in bodies if "ERROR" in b][:3])

# ---- a real browser: headless Chrome forced onto QUIC (when installed) ------------------------------
chrome = next((c for c in ("google-chrome", "chromium-browser", "chromium") if shutil.which(c) and
               not os.path.realpath(shutil.which(c)).startswith("/snap/")), None)   # a snap cannot run in the lab
if chrome and os.environ.get("TITER_TEST_CHROME", "1") != "0":
    spki = subprocess.run(f"openssl x509 -in {cert} -pubkey -noout | openssl pkey -pubin -outform der | "
                          "openssl dgst -sha256 -binary | base64", shell=True, capture_output=True, text=True).stdout.strip()
    prof = os.path.join(work, "chrome")
    tries = []
    for _ in range(2):              # once more only when Chrome printed nothing at all (it did not run: seen
        t0 = time.monotonic()       # once in 2800 runs under the load of mutation testing); a wrong page fails
        r = lab.client.run(chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                           f"--user-data-dir={prof}", "--enable-quic", "--origin-to-force-quic-on=web.test.example:443",
                           f"--host-resolver-rules=MAP web.test.example {SRV}",
                           f"--ignore-certificate-errors-spki-list={spki}",
                           "--dump-dom", "https://web.test.example/", check=False, timeout=60,
                           env=dict(os.environ, HOME=prof))
        tries.append((r.returncode, round(time.monotonic() - t0, 1)))
        if r.stdout.strip():
            break
    check("Chrome over HTTP/3 through titer: the page of the name it asked for",
          "web.test.example 10.2.0.2 443 10.2.0.1" in r.stdout, (tries, r.stdout[-300:], r.stderr[-500:]))
    check("and titer decided it by the name in Chrome's QUIC Initials (the server speaks only QUIC)",
          re.search(r"quic 10\.1\.0\.2:\d+ -> " + SRV_RE + r":443 web\.test\.example: rule", err_text()) is not None,
          err_text()[-300:])


# ---- titerctl conns and kill, and the flow metrics: a titer of its own on 10.1.0.1:4440 and :4441 ----
# (flows sent to titer's own address: the rule's upstream; the second listener has no name)
if admin:
    ACC3, CONF3, RULES3 = os.path.join(work, "access3.log"), os.path.join(work, "titer3.conf"), os.path.join(work, "rules3")
    CTL3, titerctl = os.path.join(work, "ctl3.sock"), os.path.join(work, "titerctl")
    os.symlink(TITER, titerctl)
    open(RULES3, "w").write("host blocked.test.example,d.block.tst -> deny\nhost *.test.example proto quic -> upstream 10.2.0.2:443\n"
                            "client 10.1.0.0/24 -> upstream 10.2.0.2:8443\n")
    open(CONF3, "w").write(f"listen 10.1.0.1:4440 quic name=k\nlisten 10.1.0.1:4441 quic\nrules {RULES3}\n"
                           f"access_log {ACC3}\nadmin 127.0.0.1:9902\nadmin_users none\nadmin_socket {CTL3}\nidle_timeout 20s\n"
                           "hello_timeout 3s\ndefault deny\n")
    t3 = start_titer(CONF3)

    def ctl3(*a):
        r = subprocess.run([titerctl, "-s", CTL3, *a], capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout, r.stderr

    def fields3(host=None, result=None):
        out = []
        for l in (open(ACC3).read().splitlines() if os.path.exists(ACC3) else []):
            f = l.split()
            if len(f) >= 11 and (host is None or f[4] == host) and (result is None or f[7] == result):
                out.append(f)
        return out

    def metrics3():
        """GET /metrics as {family: [sample lines]} (a family's samples follow its TYPE line) and {sample: value}"""
        fam, cur, vals = {}, None, {}
        for l in urllib.request.urlopen("http://127.0.0.1:9902/metrics", timeout=5).read().decode().splitlines():
            if l.startswith("# TYPE "):
                cur = l.split()[2]
                fam.setdefault(cur, [])
            elif not l.startswith("#"):
                fam[cur].append(l)
                v = l.rsplit(" ", 1)[1]           # a _sum in seconds has a fraction
                vals[l.rsplit(" ", 1)[0]] = float(v) if "." in v else int(v)
        return fam, vals

    body = get("a.test.example", "10.1.0.1", 4440)
    n_srv = len(server_lines())
    get("blocked.test.example", "10.1.0.1", 4440, timeout=1)
    r = udp([b"ctl"], "10.1.0.1", 4441, port=40600)
    send_raw([initial(bytes(range(1, 9)), 0, crypto(0, HELLO[:100]))], 40500, dst="10.1.0.1", dport=4440)
    rc, out, er = ctl3("conns")
    lines = {l.split()[2]: l for l in out.splitlines()}
    by_host = {l.split()[4]: l for l in out.splitlines()}
    check("titerctl conns lists the flows (the setup): an HTTP/3 flow relayed, a denied one, plain UDP, a hello",
          body == "a.test.example 10.2.0.2 443 10.2.0.1" and r[0] and r[0][0].startswith(b"echo:ctl") and
          rc == 0 and len(lines) == 4, (body, r, rc, out, er))
    check("a relayed HTTP/3 flow: ID LISTENER CLIENT DST HOST flow up= down= age= proto=quic",
          re.fullmatch(r"\d+ k 10\.1\.0\.2:\d+ 10\.2\.0\.2:443 a\.test\.example flow up=\d{4,} down=\d{3,} age=\d+s proto=quic",
                       by_host.get("a.test.example", "")), out)
    check("a denied flow: state dropped, the address it was sent to as destination",
          re.fullmatch(r"\d+ k 10\.1\.0\.2:\d+ 10\.1\.0\.1:4440 blocked\.test\.example dropped up=\d+ down=0 age=\d+s proto=quic",
                       by_host.get("blocked.test.example", "")), out)
    check("a plain UDP flow on the listener without a name: listener -, no host, proto udp, the bytes both ways",
          re.fullmatch(r"\d+ - 10\.1\.0\.2:40600 10\.2\.0\.2:8443 - flow up=3 down=\d{2,} age=\d+s proto=udp",
                       lines.get("10.1.0.2:40600", "")), out)
    check("a flow waiting for its hello: state hello, proto quic (an authenticated Initial), no host, no bytes yet",
          re.fullmatch(r"\d+ k 10\.1\.0\.2:40500 10\.1\.0\.1:4440 - hello up=0 down=0 age=\d+s proto=quic",
                       lines.get("10.1.0.2:40500", "")), out)
    ids = [int(l.split()[0]) for l in out.splitlines()]
    check("four distinct ids", len(set(ids)) == 4, ids)
    fa = by_host.get("a.test.example", "0").split()[0]
    fb = by_host.get("blocked.test.example", "0").split()[0]
    rc, out, er = ctl3("kill", fa)
    ok = wait_for(lambda: fields3("a.test.example", "killed"), 3)
    f = fields3("a.test.example", "killed")
    check("titerctl kill ID ends a relayed flow: the access log has it as killed, proto quic, with its bytes, and the "
          "audit line names the command",
          rc == 0 and out == f"connection {fa} closed\n" and ok and f[0][5] == "quic" and f[0][1] == "k" and
          int(f[0][8].split("=")[1]) > 1200 and int(f[0][9].split("=")[1]) > 1000 and
          re.search(rf"titerctl \(uid 0, pid \d+\): kill {fa}: done", err_text()), (rc, out, er, f, err_text()[-300:]))
    check("the server saw one request of that flow and nothing more", len(server_lines()) == n_srv, server_lines()[n_srv:])
    rc, out, er = ctl3("kill", fa)
    check("a killed flow is gone: kill again exits 1 with the reason", rc == 1 and er == f"titerctl: no connection {fa}\n", (rc, out, er))
    rc, out, er = ctl3("kill", fb)
    check("killing a denied flow ends it without another access-log line (it was logged when decided)",
          rc == 0 and len(fields3("blocked.test.example")) == 1 and fields3("blocked.test.example")[0][7] == "denied" and
          fb not in [l.split()[0] for l in ctl3("conns")[1].splitlines()], (rc, out, fields3("blocked.test.example")))
    ok = wait_for(lambda: fields3(result="hello-timeout"), 5)
    body = get("a.test.example", "10.1.0.1", 4440)
    rc, out, er = ctl3("conns")
    check("after the hello timeout and a new HTTP/3 flow: conns shows the UDP flow and the new one, with a new id",
          ok and body.startswith("a.test.example 10.2.0.2") and rc == 0 and len(out.splitlines()) == 2 and
          all(int(l.split()[0]) > max(ids) for l in out.splitlines() if " proto=quic" in l), (ok, body, out))
    fam, vals = metrics3()
    want = {}
    for f in fields3():
        want[("k" if f[1] == "k" else "10.1.0.1:4441", f[7])] = want.get(("k" if f[1] == "k" else "10.1.0.1:4441", f[7]), 0) + 1
    totals = {(k.split('"')[1], k.split('"')[3]): v for k, v in vals.items() if k.startswith("titer_quic_flows_total{")}
    check("titer_quic_flows_total{listener,result}: one sample per quic listener (its name, or its address) and result, "
          "equal to the access log: killed 1, denied 1, hello-timeout 1 on k, nothing on 10.1.0.1:4441",
          set(l for l, _ in totals) == {"k", "10.1.0.1:4441"} and
          all(totals.get(k) == v for k, v in want.items()) and sum(totals.values()) == sum(want.values()) == 3 and
          sorted(r for l, r in totals if l == "k") == sorted(["closed", "denied", "refused", "loop", "no-destination",
                                                               "bad-hello", "hello-timeout", "resolve-failed", "resolve-timeout",
                                                               "drained", "stopped", "killed"]),
          (totals, want))
    check("titer_quic_flows_active{listener}: one flow on each listener now",
          vals.get('titer_quic_flows_active{listener="k"}') == 1 and vals.get('titer_quic_flows_active{listener="10.1.0.1:4441"}') == 1,
          fam.get("titer_quic_flows_active"))
    # the ended flows' bytes (access log) and the open ones' (titerctl conns, as they moved)
    opn = [dict(kv.split("=", 1) for kv in l.split() if "=" in kv) for l in out.splitlines()]
    def moved(proto, d):
        return sum(int(f[8 if d == "up" else 9].split("=")[1]) for f in fields3() if f[5] == proto) + \
            sum(int(o[d]) for o in opn if o.get("proto") == proto)
    up_q, down_q, up_u, down_u = moved("quic", "up"), moved("quic", "down"), moved("udp", "up"), moved("udp", "down")
    check("the flows' bytes in titer_bytes_total{direction,proto}: those of the ended flows (access log) and of the open "
          "ones (titerctl conns), the samples without proto (the TCP connections) kept first and the family declared once",
          fam.get("titer_bytes_total") == [f'titer_bytes_total{{direction="up"}} 0', f'titer_bytes_total{{direction="down"}} 0',
                                           f'titer_bytes_total{{direction="up",proto="quic"}} {up_q}',
                                           f'titer_bytes_total{{direction="down",proto="quic"}} {down_q}',
                                           f'titer_bytes_total{{direction="up",proto="udp"}} {up_u}',
                                           f'titer_bytes_total{{direction="down",proto="udp"}} {down_u}'] and up_q > 1200 and
          up_u > 0 and
          len(fam.get("titer_quic_flows_total", [])) == 24 and len(fam.get("titer_quic_flows_active", [])) == 2,
          (fam.get("titer_bytes_total"), (up_q, down_q, up_u, down_u), out, [f[5:10] for f in fields3()]))
    stats = json.loads(urllib.request.urlopen("http://127.0.0.1:9902/stats", timeout=5).read())
    check("/stats roles: the listen modes, quic included", stats.get("roles") == ["quic"], stats.get("roles"))
    js = stats.get("quic", {})
    fl = js.get("flows", [{}, {}])
    check("/stats: the same under \"quic\": bytes per proto, and per listener the flows open and ended by result",
          js.get("bytes") == {"quic": {"up": up_q, "down": down_q}, "udp": {"up": up_u, "down": down_u}} and
          [(f.get("listener"), f.get("active")) for f in fl] == [("k", 1), ("10.1.0.1:4441", 1)] and
          fl[0].get("total") == {"closed": 0, "denied": 1, "refused": 0, "loop": 0, "no-destination": 0,
                                 "bad-hello": 0, "hello-timeout": 1, "resolve-failed": 0, "resolve-timeout": 0, "drained": 0,
                                 "stopped": 0, "killed": 1} and
          sum(fl[1].get("total", {1: 1}).values()) == 0, js)
    t3.terminate()
    t3.wait(5)
    check("stopped with two flows open: both logged as stopped", len(fields3(result="stopped")) == 2, fields3())
    # (titer3 again, started anew, so that the flows above keep their timing)
    t3 = start_titer(CONF3)
    # a denied flow ends hello_timeout (3 s) after its last datagram, not idle_timeout (20 s): a client that
    # has gone is not listed as connected; a datagram after that starts a new flow, decided and logged again
    dhello = HELLO.replace(b"example.com", b"d.block.tst")

    def dflows(port):
        return [f for f in fields3("d.block.tst") if f[2] == f"10.1.0.2:{port}"]

    def listed(port):
        return any(l.split()[2] == f"10.1.0.2:{port}" for l in ctl3("conns")[1].splitlines())
    t0 = time.monotonic()
    send_raw([initial(bytes([0xd1] * 8), 0, crypto(0, dhello))], 40700, dst="10.1.0.1", dport=4440)
    ok = wait_for(lambda: dflows(40700), 3) and listed(40700)
    gone = wait_for(lambda: not listed(40700), 3 + 2.5)
    took = time.monotonic() - t0
    check("a denied flow is listed as dropped, then gone hello_timeout (3 s) after its last datagram, well before "
          "idle_timeout (20 s), without another access-log line",
          ok and gone and 2.9 <= took < 5.5 and len(dflows(40700)) == 1 and dflows(40700)[0][7] == "denied",
          (ok, gone, round(took, 2), dflows(40700), ctl3("conns")[1]))
    send_raw([initial(bytes([0xd2] * 8), i, crypto(0, dhello)) for i in range(5)], 40701, dst="10.1.0.1", dport=4440, gap=1.0)
    send_raw([initial(bytes([0xd3] * 8), i, crypto(0, dhello)) for i in range(3)], 40702, dst="10.1.0.1", dport=4440, gap=3.6)
    ok = wait_for(lambda: len(dflows(40702)) == 3 and not listed(40701) and not listed(40702), 3 + 2.5)
    check("a client resending on one port: every 1 s (within hello_timeout) one flow and one denied record; every "
          "3.6 s (after it) a new flow and record per datagram; then nothing left listed",
          ok and len(dflows(40701)) == 1 and len(dflows(40702)) == 3,
          ([f[2] for f in fields3("d.block.tst")], ctl3("conns")[1]))
    t3.terminate()
    t3.wait(5)


# ---- a server's Retry ------------------------------------------------------------------------------
# The client's Initials after a Retry come under the Retry's connection ID, with the keys of that ID and
# the hello again (RFC 9000 17.2.5.2): passed on when the hello is decided as the flow was, else dropped.
body = get("retry.test.example", "10.1.0.1", 4437)
check("a server that sends a Retry: the connection completes through titer (HTTP/3)",
      body.startswith("retry.test.example 10.2.0.2 4446 "), body)
# a server that answers each first Initial with a Retry whose connection ID is sha256(DCID)[:8], and logs
# the DCID of every long-header datagram ('short' for the others)
RETRY_SRV = r"""
import hashlib, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.2.0.2", 4447))
log = open(sys.argv[1], "a", buffering=1)
issued = set()                                  # the IDs of its Retries: no Retry for a DCID among them
while True:
    d, a = s.recvfrom(65535)
    if not d or not d[0] & 0x80:
        log.write("short\n")
        continue
    dcid = d[6:6 + d[5]]
    scid = d[7 + d[5]:7 + d[5] + d[6 + d[5]]]
    log.write(dcid.hex() + "\n")
    new = hashlib.sha256(dcid).digest()[:8]
    if dcid not in issued:
        issued.add(new)
        s.sendto(b"\xf0\x00\x00\x00\x01" + bytes([len(scid)]) + scid + b"\x08" + new + b"token" + bytes(16), a)
"""
retry_log = os.path.join(work, "retry.log")
open(retry_log, "w").close()
lab.start(lab.server, sys.executable, "-I", "-c", RETRY_SRV, retry_log)
RETRY_CLI = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.2", int(sys.argv[1])))
s.settimeout(3)
d1, d2 = bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])
for _ in range(20):                             # the server's socket may not be bound yet
    s.sendto(d1, ("10.1.0.1", 4437))
    try:
        r = s.recv(65535)
        break
    except OSError:
        r = b""
print("retry" if r[:1] == b"\xf0" else "none:" + r.hex(), flush=True)
s.sendto(d2, ("10.1.0.1", 4437))
s.sendto(b"\x40" + bytes(30), ("10.1.0.1", 4437))  # short header: always relayed, after d2
"""


def retry_round(port, dcid, hello_after):
    new = hashlib.sha256(dcid).digest()[:8]
    d1 = initial(dcid, 0, crypto(0, HELLO.replace(b"example.com", b"r.retry.tst")))
    d2 = initial(new, 1, crypto(0, hello_after))
    n0 = len(open(retry_log).read().split())
    r = lab.client.run(sys.executable, "-I", "-c", RETRY_CLI, str(port), d1.hex(), d2.hex(), check=False, timeout=30)
    wait_for(lambda: "short" in open(retry_log).read().split()[n0:], 5)
    return r.stdout.strip(), open(retry_log).read().split()[n0:], new.hex()


out, seen, new = retry_round(40031, bytes([0xa1] * 8), HELLO.replace(b"example.com", b"r.retry.tst"))
check("after a Retry, the hello under its connection ID with the same name and rule goes on to the server",
      out == "retry" and seen[-2:] == [new, "short"], (out, seen, new))
out, seen, new = retry_round(40032, bytes([0xa2] * 8), HELLO.replace(b"example.com", b"b.retry.tst"))
check("... one with another name is dropped (no second connection to another name after a Retry)",
      out == "retry" and new not in seen and seen[-1:] == ["short"] and
      "quic 10.1.0.2:40032 r.retry.tst: the hello after the server's Retry is dropped: another name or rule"
      in err_text(), (out, seen, new))

# ---- binary upgrade ----------------------------------------------------------------------------------
def holder(port, go, n_after=1, every=0.0):
    """A client flow: 'before' at once, then (when the file go exists) n_after datagrams, every s apart."""
    code = ("import os,socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            f"s.bind(('10.1.0.2',{port}))\ns.settimeout(3)\n"
            f"def ask(m):\n s.sendto(m,('{SRV}',8443))\n"
            " try:\n  print(s.recv(999).decode(),flush=True)\n except OSError:\n  print('none',flush=True)\n"
            f"ask(b'before')\nend=time.time()+30\nwhile not os.path.exists('{go}') and time.time()<end:\n time.sleep(0.02)\n"
            f"for i in range({n_after}):\n ask(b'after')\n time.sleep({every})\n")
    out = open(os.path.join(work, f"holder{port}.out"), "w")
    return lab.start(lab.client, sys.executable, "-I", "-c", code, stdout=out), os.path.join(work, f"holder{port}.out")


def ended(pid):
    if not netlab.LINUX:
        return not netlab.alive(pid)
    try:
        return open(f"/proc/{pid}/stat").read().split(") ", 1)[1].split()[0] == "Z"
    except OSError:
        return True


def bsd_sockets(proto):
    """FreeBSD: the sockets of this jail (sockstat -i) as (pid, local, foreign, id, command) of the IPv4 `proto` ones; id
    is the socket's inp_gencnt, the same for every process that holds it. OpenBSD: those of the router's routing domain
    from fstat(1), which names a TCP socket's protocol control block (the id) but no UDP one's: a UDP socket's id is its
    local and foreign address (a connected socket's are its own; an unconnected one's are those of every socket bound
    there)"""
    out = []
    if netlab.OPENBSD:
        dom = str(netlab.router_rdomain())
        for l in netlab.sh("fstat").stdout.splitlines():
            f = l.split()      # USER CMD PID FD internet[6] stream|dgram tcp|udp [PCB] LOCAL [<-- FOREIGN] [rtable N]
            if len(f) < 8 or f[4] != "internet" or f[6] != proto or "rtable" not in f or f[f.index("rtable") + 1] != dom:
                continue
            rest = f[7:f.index("rtable")]
            pcb = rest.pop(0) if rest[0].startswith("0x") else None
            loc, fo = rest[0], (rest[2] if len(rest) >= 3 and rest[1] in ("<--", "-->", "<->") else "*:*")
            out.append((int(f[2]), loc, fo, pcb or f"{loc}|{fo}", f[1]))
        return out
    for l in netlab.sh("sockstat", "-4", "-i", "-P", proto).stdout.splitlines()[1:]:
        f = l.split()          # a socket of no process (closing, its last descriptor gone) has ?? for user and pid
        if len(f) >= 8 and f[2].isdigit():
            out.append((int(f[2]), f[5], f[6], f[7], f[1]))
    return out


def tcp_listeners(port):
    """ids of the listening TCP sockets on port (this namespace)"""
    out = set()
    if not netlab.LINUX:
        return {i for _, loc, fo, i, _c in bsd_sockets("tcp") if loc.endswith(f":{port}") and fo == "*:*"}
    for l in open("/proc/net/tcp").read().splitlines()[1:]:
        f = l.split()
        if f[1].endswith(f":{port:04X}") and f[3] == "0A":
            out.add(f[9])
    return out


def new_pid(after_count):
    pids = re.findall(r"upgrade: starting \S+ \(pid (\d+)\)", err_text())
    return int(pids[after_count]) if len(pids) > after_count else None


if "upgrade" in FEATURES:
    go = os.path.join(work, "go1")
    hp, hout = holder(42000, go, n_after=150, every=0.2)    # in use until the SIGTERM below
    wait_for(lambda: "echo:before" in open(hout).read(), 5)
    before = open(hout).read().split()
    old = titer.pid
    tcp_before = tcp_listeners(4433)
    # the new process reads titer.conf again: the quic listeners in another order must still get their own sockets
    lines = open(CONFFILE).read().splitlines(True)
    quic = [l for l in lines if " quic " in l]
    open(CONFFILE, "w").write("".join(quic[::-1] + [l for l in lines if " quic " not in l]))
    os.kill(old, signal.SIGUSR2)
    ok = wait_for(lambda: err_text().count("quic: the UDP socket from the previous titer") == len(quic), 10)
    check(f"a binary upgrade hands every quic socket over ({len(quic)} listeners, a TCP one on the same address)", ok,
          err_text()[-600:])
    check("the old titer is still there while its flow is in use", titer.poll() is None)
    open(go, "w").close()
    wait_for(lambda: open(hout).read().count("echo:") >= 2, 5)
    after = open(hout).read().split()
    check("the old titer goes on relaying its flow (same socket to the server)",
          len(after) >= 6 and after[3] == "echo:after" and after[5] == before[2], (before, after))
    body = get("up2.test.example")
    check("after the upgrade new flows are relayed (by the new titer)", body.startswith("up2.test.example 10.2.0.2"), body)
    r1 = udp([b"re-qr"], "10.1.0.10", 4436)
    r2 = udp([b"re-qd"], "10.1.0.1", 4437)
    check("each listener got its own socket back, also with the listeners in another order",
          r1[0] and r1[0][1] == "10.1.0.10:4436" and r2[0] and r2[0][1] == "10.1.0.1:4437", (r1, r2))
    t0 = time.monotonic()
    os.kill(old, signal.SIGTERM)
    ok = wait_for(lambda: titer.poll() is not None, 5)
    hp.kill()
    check("SIGTERM stops the draining titer at once, and its flow is logged as stopped",
          ok and time.monotonic() - t0 < 2 and fields(port=42000, result="stopped"), (fields(port=42000)))
    tcp_after = tcp_listeners(4433)
    check("the TCP listener on the quic listener's address got its own sockets back (not new ones)",
          tcp_before and tcp_after == tcp_before, (tcp_before, tcp_after))
    # drain_timeout: a reload makes it 1 s, then an upgrade with a flow that stays busy
    keep = [l for l in open(CONFFILE).readlines() if not l.startswith("drain_timeout")]
    open(CONFFILE, "w").write("".join(keep) + "drain_timeout 1s\n")
    second = new_pid(0)
    os.kill(second, signal.SIGHUP)
    wait_for(lambda: "configuration reloaded" in err_text() or "reloaded" in err_text(), 5)
    go2 = os.path.join(work, "go2")
    hp2, hout2 = holder(42001, go2, n_after=30, every=0.2)
    wait_for(lambda: "echo:before" in open(hout2).read(), 5)
    open(go2, "w").close()
    os.kill(second, signal.SIGUSR2)
    t0 = time.monotonic()
    ok = wait_for(lambda: ended(second), 8)
    took = time.monotonic() - t0
    check("drain_timeout ends a busy flow of the old titer: it exits after about 1 s",
          ok and 0.8 < took < 4, took)
    check("and logs the flow as drained", wait_for(lambda: fields(port=42001, result="drained"), 2), fields(port=42001))
    for h in (hp, hp2):                         # nothing of theirs may reach the next titer
        h.kill()
        h.wait()
    try:
        os.waitpid(second, os.WNOHANG)
    except ChildProcessError:
        pass


# ---- twenty binary upgrades in a row, each with a flow on the titer that hands over ------------------
def udp_socks(local=None, remote=None):
    """inodes of the IPv4 UDP sockets of this namespace by local and remote address ("A.B.C.D:PORT")"""
    def hx(a):
        ip, port = a.rsplit(":", 1)
        return "%08X:%04X" % (struct.unpack("<I", socket.inet_aton(ip))[0], int(port))
    out = set()
    if not netlab.LINUX:
        star = lambda a: ("*:*" if a == "0.0.0.0:0" else a.replace("0.0.0.0:", "*:")) if a else a   # noqa: E731  (sockstat's)
        return {i for _, loc, fo, i, _c in bsd_sockets("udp") if (local is None or loc == star(local)) and
                (remote is None or fo == star(remote))}
    for l in open("/proc/net/udp").read().splitlines()[1:]:
        f = l.split()
        if (local is None or f[1] == hx(local)) and (remote is None or f[2] == hx(remote)):
            out.add(f[9])
    return out


def holders_of(inodes):
    """pids of the processes with a descriptor of one of these sockets"""
    if not netlab.LINUX:
        # the titers' (not titer-supervise's, which holds the listeners too: they are handed to it)
        return {pid for pid, _, _, i, c in bsd_sockets("udp") + bsd_sockets("tcp") if i in inodes and c == os.path.basename(TITER)}
    want, out = {f"socket:[{i}]" for i in inodes}, set()
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            for fd in os.listdir(f"/proc/{d}/fd"):
                if os.readlink(f"/proc/{d}/fd/{fd}") in want:
                    out.add(int(d))
                    break
        except OSError:
            pass
    return out


if "upgrade" in FEATURES:
    # the old titers end their flows at idle_timeout (3 s), not at a drain_timeout (0: none; the default is 30 s)
    keep = [l for l in open(CONFFILE).readlines() if not l.startswith("drain_timeout")]
    open(CONFFILE, "w").write("".join(keep) + "drain_timeout 0\n")
    cur, n_up, ROUNDS = new_pid(1), len(re.findall(r"upgrade: starting", err_text())), 20
    n_re = err_text().count("reloaded (SIGHUP)")
    os.kill(cur, signal.SIGHUP)                             # the titer in use too
    wait_for(lambda: err_text().count("reloaded (SIGHUP)") > n_re, 5)
    # the quic listener's socket (handed over each time; OpenBSD: bound to the router's address, divert-to)
    lsock = udp_socks(("10.1.0.1" if netlab.OPENBSD else "0.0.0.0") + ":4433", "0.0.0.0:0")
    bad, olds, t0 = [], [], time.monotonic()
    for i in range(ROUNDS):
        port, go = 42100 + i, os.path.join(work, f"go-r{i}")
        hp, hout = holder(port, go)
        ok = wait_for(lambda: "echo:before" in open(hout).read(), 5)
        before = open(hout).read().split()
        up = udp_socks(before[2], f"{SRV}:8443") if ok and len(before) >= 3 else set()
        own = holders_of(up)
        if not (ok and up and own == {cur} and holders_of(lsock) == {cur}):
            bad.append((i, "the new flow is not relayed by the titer that holds the listener", before, up, own, cur,
                        holders_of(lsock), lsock, [r for r in bsd_sockets("udp") if ":4433" in r[1]] if not netlab.LINUX else None))
            break
        if not netlab.LINUX:        # titer-supervise keeps 8 titers at most (the one that serves, a new one, those draining)
            wait_for(lambda: len(netlab.supervised_pids(titer.sup.pid)) < 8, 15)
        os.kill(cur, signal.SIGUSR2)
        ok = wait_for(lambda: new_pid(n_up) is not None, 10)
        nxt = new_pid(n_up)
        n_up += 1
        if not ok or not wait_for(lambda: holders_of(lsock) == {nxt}, 10):
            bad.append((i, "the listener is not handed over to the new titer alone", nxt, holders_of(lsock)))
            break
        open(go, "w").close()
        wait_for(lambda: open(hout).read().count("echo:") == 2, 5)
        after = open(hout).read().split()
        if not (len(after) >= 6 and after[3] == "echo:after" and after[5] == before[2] and holders_of(up) == {cur}):
            bad.append((i, "the old titer does not go on relaying its flow", before, after, holders_of(up), cur))
            break
        olds.append((cur, port, hp))
        cur = nxt
    took = time.monotonic() - t0
    check(f"{ROUNDS} binary upgrades in a row: in each, a flow started on the titer is relayed by it after the "
          "upgrade (same socket to the server), the next flow by the new titer, which alone holds the listener",
          not bad and len(olds) == ROUNDS, (bad, len(olds), err_text()[-600:]))
    ok = wait_for(lambda: all(ended(p) for p, _, _ in olds), 10)
    check("... every old titer ends when its flow has been idle for idle_timeout, and logs it as closed",
          ok and all(fields(port=port, result="closed") for _, port, _ in olds),
          ([p for p, _, _ in olds if not ended(p)], [port for _, port, _ in olds if not fields(port=port, result="closed")]))
    print(f"     ({len(olds)} upgrades in {took:.1f} s)", flush=True)
    for p, _, h in olds:
        h.kill()
        h.wait()
        try:
            os.waitpid(p, os.WNOHANG)
        except ChildProcessError:
            pass


def titers():
    if not netlab.LINUX:
        rows = (l.split(None, 2) for l in netlab.sh("ps", "-axo", "pid=", "-o", "stat=", "-o", "comm=").stdout.splitlines())
        return [int(r[0]) for r in rows if len(r) == 3 and r[2] == os.path.basename(TITER) and not r[1].startswith("Z")]
    return [int(d) for d in os.listdir("/proc") if d.isdigit() and os.path.exists(f"/proc/{d}/exe") and
            os.path.realpath(f"/proc/{d}/exe") == os.path.realpath(TITER) and
            open(f"/proc/{d}/stat").read().split()[2] != "Z"]


def stop_all():
    pids = titers()
    for p in pids:
        os.kill(p, signal.SIGTERM)
    ok = wait_for(lambda: not titers(), 15)
    for p in pids:
        try:
            os.waitpid(p, os.WNOHANG)
        except ChildProcessError:
            pass
    return ok


check("every titer stops on SIGTERM (a sanitizer build writes its report first)", stop_all())

# ---- a second titer: the JSON access log, and max_connections for all flows ---------------------------
ACCESS2 = os.path.join(work, "access2.log")
CONF2 = os.path.join(work, "titer2.conf")
RULES2 = os.path.join(work, "rules2")
open(RULES2, "w").write("host nothing.example -> deny\n")      # no rule matches: the default (allow)
open(CONF2, "w").write(netlab.divert_listeners("listen 0.0.0.0:4433 quic name=q\n", quic=True) +
                       f"rules {RULES2}\naccess_log {ACCESS2} json\nidle_timeout 8s\nmax_connections 2\n")
start_titer(CONF2)
a = udp([b"one"], SRV, 8443, port=43001, wait=3)
b = udp([b"two"], SRV, 8443, port=43002, wait=3)
c = udp([b"three"], SRV, 8443, port=43003, wait=1)
first_drop = time.monotonic()
check("max_connections 2: two flows are relayed, a third gets nothing while they last",
      a[0] and b[0] and c == [None], (a, b, c))
check("... with the warning", re.search(r"quic: 1 new flow\(s\) dropped: 2 flows", err_text()), err_text()[-300:])
ok = wait_for(lambda: len(open(ACCESS2).read().splitlines()) >= 2 if os.path.exists(ACCESS2) else False, 15)
text = open(ACCESS2).read() if os.path.exists(ACCESS2) else ""
try:
    recs = [json.loads(l) for l in text.splitlines()]
except ValueError:
    recs = []
check("the JSON access log: one object per line, with the flow's fields (allowed by the default: rule 0)",
      ok and text.endswith("\n") and len(recs) == 2 and all(r["proto"] == "udp" and r["result"] == "closed" and
      r["rule"] == 0 and
      r["listener"] == "q" and r["dst"] == f"{SRV}:8443" and r["up"] == 3 for r in recs), text)
time.sleep(max(0.0, first_drop + 10.5 - time.monotonic()))     # the warning comes again after 10 s
udp([b"four"], SRV, 8443, port=43004, wait=1)
udp([b"five"], SRV, 8443, port=43005, wait=1)
udp([b"six"], SRV, 8443, port=43006, wait=1)
check("10 s later the warning comes again, with the flows dropped since",
      len(re.findall(r"quic: 1 new flow\(s\) dropped: 2 flows", err_text())) == 2, err_text()[-400:])
check("every titer stops on SIGTERM", stop_all())

# ---- max_connections_per_client counts a client's quic flows ---------------------------------------------
CONF_PC = os.path.join(work, "titer-pc.conf")
open(CONF_PC, "w").write(netlab.divert_listeners("listen 0.0.0.0:4433 quic name=q\n", quic=True) +
                         f"rules {RULES2}\nidle_timeout 8s\nmax_connections_per_client 2\n")
start_titer(CONF_PC)
a = udp([b"one"], SRV, 8443, port=43101, wait=3)
b = udp([b"two"], SRV, 8443, port=43102, wait=3)
c = udp([b"three"], SRV, 8443, port=43103, wait=1)
d = udp([b"four"], SRV, 8443, port=43104, src="10.1.0.21", wait=3)
check("max_connections_per_client 2: a client's two quic flows are relayed, its third gets nothing, another "
      "client's flow is relayed", a[0] and b[0] and c == [None] and d[0], (a, b, c, d))
check("every titer stops on SIGTERM", stop_all())

# ---- a third titer: open_proxy yes resolves names for flows sent to a public address; a lookup that hangs ------
hang = lab.start(lab.server, sys.executable, "-I", "-c",          # a DNS server that never answers
                 "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('10.2.0.2',53))\n"
                 "while True: s.recv(4096)")
rconf = os.path.join(work, "resolv.conf")
open(rconf, "w").write("nameserver 10.2.0.2\noptions timeout:5 attempts:1\n")
netlab.etc_file(rconf, "/etc/resolv.conf")
open(nss_file, "w").write("hosts: files dns\n")      # the bind mount shows the new text; titer starts after it
CONF3 = os.path.join(work, "titer3.conf")
open(CONF3, "w").write(netlab.divert_listeners("listen 0.0.0.0:4433 quic name=q\n", quic=True) +
                       ("listen 203.0.113.1:4433 quic name=qp\n" if netlab.OPENBSD else "") +
                       f"rules {RULES2}\naccess_log {ACCESS}\nopen_proxy yes\nconnect_timeout 1s\nidle_timeout 3s\nlog_level info\n")
start_titer(CONF3)
body = get("pub.test.example", "203.0.113.1", 4433)
check("open_proxy yes: a flow sent to a public address of titer's is resolved by its name",
      body == "pub.test.example 10.2.0.2 4433 10.2.0.1", body)
t0 = time.monotonic()
body = get("hang.test.example", "203.0.113.1", 4433, timeout=3)
check("a lookup that takes longer than connect_timeout (1 s): resolve-timeout, logged",
      body == "ERROR timeout" and wait_for(lambda: fields("hang.test.example", "resolve-timeout"), 3) and
      1000 <= ms(fields("hang.test.example", "resolve-timeout")[0]) < 2500 and
      "cannot resolve hang.test.example within connect_timeout" in err_text(),
      (body, fields("hang.test.example"), err_text()[-300:]))
body = get("pub.test.example", "203.0.113.1", 4433)
check("titer still relays after the lookup that was given up", body == "pub.test.example 10.2.0.2 4433 10.2.0.1", body)
hang.kill()
check("every titer stops on SIGTERM (a lookup may still hang)", stop_all())
check("no errors in titer's log", not re.search(r"Sanitizer|runtime error|seccomp: system call [^f]", err_text()),
      err_text()[-800:])
if failed:                                       # what titer did, for a failure seen once under load
    print("titer's log (end):\n" + err_text()[-4000:])
    print("access log (end):\n" + "".join(open(ACCESS).readlines()[-60:]) if os.path.exists(ACCESS) else "no access log")
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
