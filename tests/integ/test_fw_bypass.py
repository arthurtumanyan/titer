#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The forward guard of `firewall yes`, end to end in unprivileged network namespaces.

A client opens long downloads (IPv4 and IPv6, port 80) through the router while the table inet titer is absent:
the router forwards them, and the kernel's connection tracking keeps forwarding them, unredirected, after the table
is loaded (nat sees a connection's first packet only). Then `titer system apply` (as root, chrooted into
tests/sysroot.sh's tmpfs) loads the firewall of a transparent listener on both families and quic listeners, while
titer itself is not running: each download must end at once with a reset at the client and at the server (the
guard rejects the client's packets and the server's replies); UDP to port 443, which TPROXY lets through while no
quic listener has a socket, gets an ICMP port unreachable instead of reaching the server. Then titer starts: a new
download reaches the server from the router's address (titer's own connection), titer's counters
(titer_connections_accepted_total) grow, and none of it is rejected. `titer system undo` removes the guard with the
table. Decided by what the client and the server observed, and by the guard's counters.

On FreeBSD (as root, netlab's vnet jails): the router's own firewall is pf's main ruleset (`pass all`, a state for every
flow it forwards), its states (pfctl -ss) take the place of connection tracking, the apply ends the states of the
connections the anchor refuses (pfctl -k id), the anchor's rules count the rejected packets (pfctl -a titer -vsr), and
the router's port forward is a `rdr pass` rule. UDP flows are made by datagrams (pf has no interface to create
states): 2000 of them in place of 70000.

On OpenBSD (as root, netlab's routing domains): as on FreeBSD, with the host's own pf as the router's firewall (its main
ruleset passes with a state; one pf for every routing domain, the states of the router's domain read), the anchor of a
test build, titer-test (gmake PF_ANCHOR_TEST=titer-test), the listeners on the addresses divert-to names, the
interfaces under their pair(4) names, and the router's port forward a `pass in quick ... rdr-to` rule of the lab's own
anchor, evaluated before titer's.

usage: tests/integ/test_fw_bypass.py [path/to/titer]     (exit 77 = skipped)
proves: F-SYSCHANGE-GUARD
"""
import atexit, os, re, shutil, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
if " firewall" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout:
    print("SKIP: titer without the feature firewall")
    sys.exit(77)
# FreeBSD: titer system apply as root trusts titer.conf and the directory of its accepted plans (beside the work
# directory) only below directories that are root's and not writable by others, which /tmp is not: /var/run
FB = netlab.FREEBSD
BSD = not netlab.LINUX
ANCHOR = netlab.openbsd_test_build(TITER)   # OpenBSD: a test build only (exit 77 otherwise); FreeBSD: titer
C0 = netlab.IF["c0"]                        # the router's link to the client (OpenBSD: its pair(4) name)
work = tempfile.mkdtemp(prefix="titer-fwb-", dir=os.environ.get("TITER_TEST_TMP") or ("/var/run" if BSD else None))
sysroot = work + ".root"
if not BSD:
    os.mkdir(sysroot)
atexit.register(lambda: (subprocess.run(["umount", "-R", sysroot], capture_output=True) if not BSD else None,
                         shutil.rmtree(sysroot, ignore_errors=True), shutil.rmtree(work, ignore_errors=True),
                         shutil.rmtree(work + "-system", ignore_errors=True) if BSD else None))
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


def wait_for(cond, bound, step=0.05):
    """cond() until true, at most bound seconds, every step seconds; its last value"""
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() > end:
            return v
        time.sleep(step)


def ct_dump():
    """this namespace's connection tracking table through ctnetlink (no conntrack binary): a list of
    (id, protocol, source, destination, destination port, source port, direction) of each entry's original direction
    (direction: "orig"; FreeBSD: the states of pf, "in" for one made by a packet that came in on an interface, "out"
    for one made by a packet that left, as pf prints them: two states for a flow the router forwards)"""
    import ipaddress, socket, struct
    if BSD:
        return [(e["id"], {"tcp": 6, "udp": 17}.get(e["proto"], e["proto"]), e["src"], e["dst"], e["dport"] or 0,
                 e["sport"] or 0, e["dir"]) for e in netlab.pf_states()]
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)          # NETLINK_NETFILTER
    s.settimeout(5)

    def attrs(b):
        out, i = {}, 0
        while i + 4 <= len(b):
            ln, t = struct.unpack_from("=HH", b, i)
            if ln < 4:
                break
            out[t & 0x3fff] = b[i + 4:i + ln]
            i += (ln + 3) & ~3
        return out
    got = []
    for seq, fam in ((1, socket.AF_INET), (2, socket.AF_INET6)):
        s.send(struct.pack("=IHHII", 20, 1 << 8 | 1, 0x301, seq, 0) + struct.pack("=BBH", fam, 0, 0))
        done = False
        while not done:
            buf = s.recv(1 << 16)
            i = 0
            while i + 16 <= len(buf):
                ln, typ = struct.unpack_from("=IH", buf, i)
                if typ in (2, 3) or ln < 16:            # NLMSG_ERROR, NLMSG_DONE
                    done = True
                    break
                a = attrs(buf[i + 20:i + ln])
                orig, cid = attrs(a.get(1, b"")), struct.unpack(">I", a[12])[0] if 12 in a else None
                ip, pr = attrs(orig.get(1, b"")), attrs(orig.get(2, b""))
                k = (1, 2) if fam == socket.AF_INET else (3, 4)
                if k[0] in ip and 1 in pr:
                    got.append((cid, pr[1][0], str(ipaddress.ip_address(ip[k[0]])), str(ipaddress.ip_address(ip[k[1]])),
                                struct.unpack(">H", pr[3])[0] if 3 in pr else 0,
                                struct.unpack(">H", pr[2])[0] if 2 in pr else 0, "orig"))
                i += (ln + 3) & ~3
    s.close()
    return got


BULK_DST = "10.2.0.3" if BSD else "10.2.0.2"     # the BSDs: an address the server's service does not listen on


def ct_create_udp(n):
    """n connection tracking entries of forwarded UDP to 10.2.0.2:443 from 10.1.0.2 and 10.1.0.3 (ports from 1024),
    made through ctnetlink (IPCTNL_MSG_CT_NEW) as the router's flows of many clients would; the number made.
    FreeBSD: n datagrams of the client to 10.2.0.3:443 from n ports, which pf's `pass all` makes states of (the server
    has no service there: an ICMP port unreachable comes back, the states stay)"""
    import socket, struct
    if BSD:
        # OpenBSD: each datagram from a port of its own, the socket closed after it (the state is pf's): the file
        # table is one for the whole system there (kern.maxfiles), too small for n sockets held at once
        k = lab.start(lab.client, sys.executable, "-I", "-c", "import socket, sys, time\nss = []\nfor i in range(int(sys.argv[1])):\n"
                      " s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                      " s.bind(('10.1.0.2', 20000 + i if sys.argv[3] == '1' else 0))\n"
                      " s.sendto(b'x', (sys.argv[2], 443))\n s.close() if sys.argv[3] == '1' else ss.append(s)\n"
                      "print('sent', flush=True)\ntime.sleep(60)",
                      str(n), BULK_DST, "1" if netlab.OPENBSD else "0", stdout=subprocess.PIPE, text=True)
        if k.stdout.readline().strip() != "sent":
            return 0
        wait_for(lambda: sum(1 for e in ct_dump() if e[1] == 17 and e[3] == BULK_DST and e[4] == 443 and
                             e[6] == "in") >= n, 10)
        return sum(1 for e in ct_dump() if e[1] == 17 and e[3] == BULK_DST and e[4] == 443 and e[6] == "in")

    def attr(t, data):
        return struct.pack("=HH", 4 + len(data), t) + data + b"\0" * (-len(data) % 4)

    def tuple_(src, dst, sport, dport):
        ip = attr(1, socket.inet_aton(src)) + attr(2, socket.inet_aton(dst))
        pr = attr(1, b"\x11") + attr(2, struct.pack(">H", sport)) + attr(3, struct.pack(">H", dport))
        return attr(1 | 0x8000, ip) + attr(2 | 0x8000, pr)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.settimeout(5)
    made = 0
    for k in range(n):
        src, sport = ("10.1.0.2", "10.1.0.3")[k % 2], 1024 + k // 2
        body = (attr(1 | 0x8000, tuple_(src, "10.2.0.2", sport, 443)) +
                attr(2 | 0x8000, tuple_("10.2.0.2", src, 443, sport)) + attr(7, struct.pack(">I", 300)))
        msg = struct.pack("=BBH", socket.AF_INET, 0, 0) + body
        s.send(struct.pack("=IHHII", 16 + len(msg), 1 << 8 | 0, 0x1 | 0x4 | 0x400 | 0x200, k + 10, 0) + msg)
        if k % 256 == 255 or k == n - 1:            # an acknowledgement every 256, so the socket never overflows
            while True:
                b = s.recv(1 << 16)
                ln, typ, _, seq = struct.unpack_from("=IHHI", b, 0)
                if typ == 2 and seq == k + 10:
                    break
    s.close()
    return sum(1 for e in ct_dump() if e[1] == 17 and e[3] == "10.2.0.2" and e[4] == 443 and e[2].startswith("10.1.0."))


def guard_counts(rdr=False):
    """FreeBSD and OpenBSD: the packets each block rule of the anchor titer counted (pfctl -a titer -vsr): {(direction, protocol):
    packets} added up over the rules of a direction and a protocol (pf has a rule for each port of a list); rdr: the
    UDP redirect rules too, as ("rdr", "udp") (pf redirects a datagram to the quic port before the rules that block)"""
    out, rule, got = netlab.sh("pfctl", "-a", ANCHOR, "-vsr").stdout, None, {}
    for line in out.splitlines():
        m = re.match(r"^block return (in|out) quick .*? proto (tcp|udp) ", line)
        r = rdr and re.match(r"^pass in quick .*? proto (udp) .* (rdr|divert)-to ", line)    # OpenBSD: divert-to
        if m:
            rule = (m.group(1), m.group(2))
        elif r:
            rule = ("rdr", "udp")
        elif rule and (n := re.search(r"Packets: (\d+)", line)):
            got[rule] = got.get(rule, 0) + int(n.group(1))
            rule = None
        elif not line.startswith(" "):
            rule = None
    return got


# a router's own firewall that tracks connections (as every router that masquerades does): the downloads below are
# known to connection tracking before the table inet titer exists
lab = netlab.Lab("" if BSD else "table inet lab {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n"
                 "    ct state invalid drop\n  }\n}\n")
if BSD:                       # the router's own firewall: pf's main ruleset, a state for every flow it passes
    netlab.bsd_router_pf(lab)

# ---- the server: a download that never ends (it writes as long as it may), a short answer, a UDP echo ----------
SERVER = r'''
import os, socket, sys, threading, time
log = open(sys.argv[1], "a", buffering=1)
def conn(c, peer):
    req = b""
    while b"\r\n\r\n" not in req:
        d = c.recv(4096)
        if not d:
            return
        req += d
    path = req.split(b" ")[1].decode()
    if path == "/quiet":
        # the headers, then nothing until the test creates LOG.go; then one write, and a second one that tells
        # whether a reset came back
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
        for _ in range(500):
            if os.path.exists(sys.argv[1] + ".go"):
                break
            time.sleep(0.02)
        try:
            c.sendall(b"late")
            time.sleep(0.5)
            c.sendall(b"later")
            log.write(f"quiet {peer[0]} sent\n")
        except OSError as e:
            log.write(f"quiet {peer[0]} ended {type(e).__name__}\n")
        c.close()
        return
    if path == "/stream":
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
        try:
            while True:
                c.sendall(b"x" * 4096)
                time.sleep(0.01)
        except OSError as e:
            log.write(f"stream {peer[0]} ended {type(e).__name__}\n")
    else:
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
        log.write(f"get {peer[0]}\n")
    c.close()
def tcp(fam, addr, port=80):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(16)
    while True:
        c, peer = s.accept()
        threading.Thread(target=conn, args=(c, peer), daemon=True).start()
def udp(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, 443))
    while True:
        d, peer = s.recvfrom(2048)
        log.write(f"udp {peer[0]}\n")
        s.sendto(d, peer)
for fam, addr in ((socket.AF_INET, "10.2.0.2"), (socket.AF_INET6, "fd02::2")):
    threading.Thread(target=tcp, args=(fam, addr), daemon=True).start()
    threading.Thread(target=tcp, args=(fam, addr, 8080), daemon=True).start()
    threading.Thread(target=udp, args=(fam, addr), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
'''
# ---- the client's download: prints "flowing" after 64 KB, then how it ended -------------------------------------
STREAM = r'''
import socket, sys, time
port = int(sys.argv[2]) if len(sys.argv) > 2 else 80
s = socket.create_connection((sys.argv[1], port), timeout=10,
                             source_address=(sys.argv[3], 0) if len(sys.argv) > 3 else None)
s.sendall(b"GET /stream HTTP/1.1\r\nHost: download.test\r\n\r\n")
s.settimeout(0.2)
got, said = 0, False
try:
    while True:
        try:
            d = s.recv(65536)
        except socket.timeout:
            # nothing came for 0.2 s: the client speaks (as a browser's HTTP/2 PING or a keepalive would)
            s.send(b"\r\n")
            continue
        if not d:
            print("eof", flush=True)
            break
        got += len(d)
        if got > 65536 and not said:
            print("flowing", flush=True)
            said = True
except ConnectionResetError:
    print("reset", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
# ---- a client that waits silently: prints what arrives after the headers within 3 s ----------------------------
QUIET = r'''
import os, socket, sys, time
s = socket.create_connection((sys.argv[1], 80), timeout=10)
s.sendall(b"GET /quiet HTTP/1.1\r\nHost: download.test\r\n\r\n")
h = b""
while b"\r\n\r\n" not in h:
    h += s.recv(4096)
print("waiting", flush=True)
for _ in range(3000):                   # the 3 s count from the server's late write: the apply may take longer
    if os.path.exists(sys.argv[2] + ".go"):
        break
    time.sleep(0.02)
s.settimeout(3)
try:
    d = s.recv(4096)
    print("data" if d else "eof", flush=True)
except socket.timeout:
    print("nothing", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
UDP = r'''
import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((sys.argv[1], 443))
try:
    s.send(b"quic?")
    s.recv(2048)
    s.send(b"quic?")
    print("answered:", s.recv(2048).decode(), flush=True)
except ConnectionRefusedError:
    print("refused", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
GET = r'''
import socket, sys
s = socket.create_connection((sys.argv[1], 80), timeout=5)
s.sendall(b"GET / HTTP/1.1\r\nHost: download.test\r\n\r\n")
b = b""
while True:
    d = s.recv(4096)
    if not d:
        break
    b += d
print(b.decode(errors="replace").split("\r\n\r\n", 1)[-1].strip(), flush=True)
'''
slog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, slog, stdout=subprocess.PIPE, text=True)
check("the server is ready", srv.stdout.readline().strip() == "ready")


def server_log():
    with open(slog) as fh:
        return fh.read()


# ---- downloads forwarded before the firewall is loaded ------------------------------------------------------------
streams = {}
for addr in ("10.2.0.2", "fd02::2"):
    p = lab.start(lab.client, sys.executable, "-I", "-c", STREAM, addr, stdout=subprocess.PIPE, text=True)
    streams[addr] = p
for addr, p in streams.items():
    check(f"a download from {addr} flows through the router without a table inet titer",
          p.stdout.readline().strip() == "flowing")

# ---- the firewall of a transparent listener (both families) and quic listeners, titer not running ---------------
os.mkdir(os.path.join(work, "state"), 0o755)
shutil.copy(TITER, os.path.join(work, "titer"))
conf = os.path.join(work, "titer.conf")
with open(conf, "w") as fh:
    # OpenBSD: the listeners on the addresses divert-to names (netlab)
    fh.write(netlab.divert_listeners("listen 0.0.0.0:299 transparent name=lan\nlisten [::]:298 tproxy name=lan6\n"
                                     "listen 0.0.0.0:299 quic name=quic\n"
                                     "listen [::]:299 quic name=quic6\n", quic=True) +
             "admin 127.0.0.1:9681\nadmin_users none\n"
             f"firewall yes\nfirewall_interfaces {C0}\nfirewall_ports 80 443\nfirewall_quic_ports 443\n"
             "user root\ndefault allow\n")
os.chmod(conf, 0o644)
env = dict(os.environ, TITER_JOURNAL=os.path.join(work, "state", "changes.json"))


def system(*verb):
    """titer system VERB... as root, chrooted into a tmpfs whose directories down to the work directory are root's
    (FreeBSD: in the router jail, where the test runs as root)"""
    if BSD:
        return subprocess.run([os.path.join(work, "titer"), "system"] + list(verb), env=env, capture_output=True,
                              text=True, timeout=60)
    return subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c",
                           'sh "$1/tests/sysroot.sh" "$2" "$3" && shift 3 && exec chroot "$R" "$@"', "sh",
                           ROOT, sysroot, work, os.path.join(work, "titer"), "system"] + list(verb),
                          env=dict(env, R=sysroot), capture_output=True, text=True, timeout=60)


# ---- connections tracked before the table that the guard is not for ------------------------------------------------
# a forwarded UDP flow to a port that is not redirected, and a download of the router itself (a local address)
lab.client.run(sys.executable, "-I", "-c", "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
               "s.sendto(b'x', ('10.2.0.2', 9999))", check=False)
own = lab.start(None, sys.executable, "-I", "-c", STREAM, "10.2.0.2", stdout=subprocess.PIPE, text=True)
check("the router's own download flows", own.stdout.readline().strip() == "flowing")
# a forwarded connection where both sides are silent when the apply comes: its first packet afterwards is the
# server's, so connection tracking takes it up with the server's side as the original direction
quiet = lab.start(lab.client, sys.executable, "-I", "-c", QUIET, "10.2.0.2", slog, stdout=subprocess.PIPE, text=True)
check("a silent forwarded connection is open", quiet.stdout.readline().strip() == "waiting")
# a connection the other way, from the server's network (s0, not one of firewall_interfaces) to port 80 of a host on
# the client's side: the guard is not for it, it stays tracked
HOLD = ("import socket, sys, time\nif sys.argv[1] == 'listen':\n s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        " s.bind(('10.1.0.2', 80)); s.listen(1)\n"
        " print('ready', flush=True); c, _ = s.accept(); time.sleep(60)\nelse:\n"
        " c = socket.create_connection(('10.1.0.2', 80)); print('open', flush=True); time.sleep(60)\n")
hold_l = lab.start(lab.client, sys.executable, "-I", "-c", HOLD, "listen", stdout=subprocess.PIPE, text=True)
hold_ok = hold_l.stdout.readline().strip() == "ready"
hold_c = lab.start(lab.server, sys.executable, "-I", "-c", HOLD, "connect", stdout=subprocess.PIPE, text=True)
check("a connection from the server's side to port 80 of the client's host is open",
      hold_ok and hold_c.stdout.readline().strip() == "open")
# services of the router itself on the redirected ports (a web interface on 80, a UDP service on 443), listening on
# every address: a socket of the port is not a socket of a forwarded connection, so the apply deletes those entries
WILD = ("import socket, threading\nfor fam, typ, a, p in ((socket.AF_INET, socket.SOCK_STREAM, '0.0.0.0', 80),\n"
        " (socket.AF_INET6, socket.SOCK_STREAM, '::', 80), (socket.AF_INET, socket.SOCK_DGRAM, '0.0.0.0', 443)):\n"
        " s = socket.socket(fam, typ); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        " if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)\n"
        " s.bind((a, p)); typ == socket.SOCK_STREAM and s.listen(4); globals()['k%d%d' % (fam, p)] = s\n"
        "print('ready', flush=True); threading.Event().wait()\n")
wild = lab.start(None, sys.executable, "-I", "-c", WILD, stdout=subprocess.PIPE, text=True)
check("the router listens on TCP port 80 (both families) and UDP port 443 of every address",
      wild.stdout.readline().strip() == "ready")
# a client behind another router: its address (10.9.0.2) is in no subnet of the router's interfaces, the router
# reaches it through c0 (a route), and the guard rejects its connections (they arrive on c0)
if FB:
    netlab.local_addr(lab.client, "10.9.0.2")
    netlab.sh("route", "-q", "add", "-net", "10.9.0.0/24", "10.1.0.2")
elif BSD:                                     # OpenBSD: the router's routing domain
    netlab.local_addr(lab.client, "10.9.0.2")
    netlab.sh("route", "-T", str(netlab.router_rdomain()), "-qn", "add", "-net", "10.9.0.0/24", "10.1.0.2")
else:
    lab.client.run("ip", "addr", "add", "10.9.0.2/32", "dev", "lo")
    netlab.sh("ip", "route", "add", "10.9.0.0/24", "via", "10.1.0.2", "dev", "c0")
routed = lab.start(lab.client, sys.executable, "-I", "-c", STREAM, "10.2.0.2", "80", "10.9.0.2", stdout=subprocess.PIPE,
                   text=True)
check("a download of a client behind another router (10.9.0.2) flows", routed.stdout.readline().strip() == "flowing")
# more entries of forwarded flows than one batch of the apply's deletion held before (65536)
BULK = 2000 if BSD else 70000
check(f"{BULK} entries of forwarded UDP to port 443 made in connection tracking", ct_create_udp(BULK) == BULK)
before_ct = ct_dump()
fwd_ids = {e[0] for e in before_ct if e[1] == 6 and e[2] in ("10.1.0.2", "fd01::2", "10.9.0.2") and e[4] == 80 and
           e[6] != "out"}
keep_ids = {e[0] for e in before_ct if ((e[1] == 17 and e[4] == 9999) or (e[1] == 6 and e[2] in ("10.2.0.1", "10.2.0.2")
                                                                            and e[4] == 80)) and
            (e[6] != "out" or e[2] == "10.2.0.1")}      # FreeBSD: the state of the packet that came in, and the router's own
check("connection tracking knows both forwarded downloads, the routed client's, the silent connection, the UDP flow, "
      "the router's own download and the connection from the server's side",
      len(fwd_ids) == 4 and len(keep_ids) == 3, [e for e in before_ct if e[1] == 6])

r = system("apply", "-c", conf)
check("titer system apply loads the firewall", r.returncode == 0, r.stdout + r.stderr)
# right after the apply, before any later packet: the forwarded downloads' entries deleted (a flowtable would have
# kept switching them past the forward chain), the other two kept (fwguard-3)
after_ct = {e[0] for e in ct_dump()}
bulk_left = sum(1 for e in ct_dump() if e[1] == 17 and e[3] == BULK_DST and e[4] == 443 and e[2].startswith("10.1.0.") and
                e[6] != "out")
check("the apply takes the four forwarded connections out of connection tracking, the routed client's too (their "
      "entries are gone)", not fwd_ids & after_ct, (fwd_ids & after_ct, r.stdout))
check(f"... and all {BULK} UDP entries, more than one batch, and names them all ({BULK + 4})",
      bulk_left == 0 and f"{BULK + 4} forwarded connection(s)" in r.stdout and "stay tracked" not in r.stderr,
      (bulk_left, r.stdout, r.stderr))
check("... the forwarded UDP flow to another port, the router's own download and the connection from the server's "
      "network (not one of firewall_interfaces) stay tracked", keep_ids <= after_ct,
      keep_ids - after_ct)
# the server's side first, while both clients still exist (a client killed later would reset it too)
wait_for(lambda: len(re.findall(r"^stream \S+ ended", server_log(), re.M)) >= 3, 3)
ends = re.findall(r"^stream (\S+) ended (\S+)$", server_log(), re.M)
# FreeBSD reports a write after a reset as a broken pipe (the send side is shut by the reset: EPIPE before ECONNRESET)
ends = [(a, "ConnectionResetError" if BSD and n == "BrokenPipeError" else n) for a, n in ends]
check("the server's side of the downloads that bypassed titer gets a reset once the firewall is loaded (the guard "
      "answers its replies)", sorted(ends) == [("10.1.0.2", "ConnectionResetError"), ("10.9.0.2", "ConnectionResetError"),
                       ("fd01::2", "ConnectionResetError")],
      ends)
for addr, p in streams.items():
    out = wait_for(lambda: p.poll() is not None, 3) and p.stdout.read().strip()
    # on the BSDs the reset that arrives while the client speaks (its keepalive after 0.2 s of silence) shuts its send side:
    # the send fails with EPIPE before a recv sees ECONNRESET, as for the server's side above
    if BSD and out == "error BrokenPipeError":
        out = "reset"
    check(f"... and the client's side of the download from {addr} at its next packet",
          out == "reset", repr(out) if out else "still open 3 s after the apply")
    if p.poll() is None:
        p.kill()
for addr in ("10.2.0.2", "fd02::2"):
    out = lab.client.run(sys.executable, "-I", "-c", UDP, addr, check=False).stdout.strip()
    check(f"UDP to {addr}:443 with no quic listener running: an ICMP port unreachable, not the server", out == "refused",
          out)
check("... and the server got none of it", "udp " not in server_log(), server_log())
# the silent connection's server speaks first: tracked anew, server to client, and still rejected (the guard's rules
# name no conntrack direction)
open(slog + ".go", "w").close()
out = wait_for(lambda: quiet.poll() is not None, 5) and quiet.stdout.read().strip()
wait_for(lambda: "quiet " in server_log(), 3)
check("a forwarded connection tracked anew from the server's side is rejected: the client gets nothing, the server "
      "a reset", out == "nothing" and re.search(r"quiet 10\.1\.0\.2 ended (ConnectionResetError%s)" % ("|BrokenPipeError" if BSD else ""),
                                              server_log()) is not None, (out, server_log()))
check("the router's own download still flows (not forwarded: the guard and the apply leave it alone)",
      own.poll() is None)
own.kill()
routed.kill()
if BSD:
    counted = guard_counts()
    # the servers' replies meet the rules for packets out (a reset); the two datagrams meet the anchor's UDP redirect
    # to the quic listeners, which are not running: an ICMP port unreachable
    c2 = guard_counts(rdr=True)
    check("the guard's counters show the rejected packets (the servers' side of both downloads, both datagrams)",
          len(counted) == 4 and counted[("out", "tcp")] >= 2 and c2[("rdr", "udp")] >= 2, c2)
else:
    rules = subprocess.run(["nft", "list", "chain", "inet", "titer", "forward"], capture_output=True, text=True).stdout
    counted = [int(n) for n in re.findall(r"counter packets (\d+)", rules)]
    # the clients' next packets, tracked anew, meet the redirect to titer's closed port (a reset of the router's own);
    # the servers' packets and the UDP datagrams meet the guard
    srv_rej = re.search(r'oifname "c0" tcp sport \{ 80, 443 \} counter packets (\d+)', rules)
    udp_rej = re.search(r'iifname "c0" udp dport 443 counter packets (\d+)', rules)
    check("the guard's counters show the rejected packets (the servers' side of both downloads, both datagrams)",
          len(counted) == 4 and srv_rej and int(srv_rej.group(1)) >= 2 and udp_rej and int(udp_rej.group(1)) >= 2, rules)

# ---- titer starts: a new download goes through it ---------------------------------------------------------------
err = open(os.path.join(work, "titer.err"), "w")
lab.start(None, TITER, "-c", conf, stdout=err, stderr=err)
check("titer is up", wait_for(lambda: netlab.listening(None, 299) if BSD else
                              netlab.sh("ss", "-ltn", check=False).stdout.count(":299 ") >= 1, 10))


def accepted():
    try:
        m = urllib.request.urlopen("http://127.0.0.1:9681/metrics", timeout=5).read().decode()
    except OSError:
        return None
    v = re.search(r"^titer_connections_accepted_total (\d+)$", m, re.M)
    return int(v.group(1)) if v else None


before = wait_for(lambda: accepted() is not None, 10, 0.5) and accepted()   # the admin endpoint limits its rate
for addr, seen in (("10.2.0.2", "10.2.0.1"), ("fd02::2", "fd02::1")):
    out = lab.client.run(sys.executable, "-I", "-c", GET, addr, check=False).stdout.strip()
    check(f"a new connection to {addr}:80 goes through titer: answered, the server sees the router ({seen})",
          out == "hello" and f"get {seen}\n" in server_log(), (out, server_log()))
after = wait_for(lambda: (accepted() or 0) >= (before or 0) + 2, 5, 0.5) and accepted()
check("titer's counters grow by the two connections", before is not None and after and after >= before + 2,
      (before, after))
if BSD:
    rules2 = guard_counts()
    check("the guard rejected none of them (nothing redirected is forwarded)", rules2 == counted, (rules2, counted))
else:
    rules2 = subprocess.run(["nft", "list", "chain", "inet", "titer", "forward"], capture_output=True, text=True).stdout
    check("the guard rejected none of them (nothing redirected is forwarded)",
          sum(int(n) for n in re.findall(r"counter packets (\d+)", rules2)) == sum(counted), rules2)

# ---- a second apply that widens the guard (port 8080) takes the connections it now covers out of tracking ----------
p8080 = lab.start(lab.client, sys.executable, "-I", "-c", STREAM, "10.2.0.2", "8080", stdout=subprocess.PIPE, text=True)
check("a forwarded download to port 8080 (not redirected yet) flows", p8080.stdout.readline().strip() == "flowing")
# an IPv6 download through titer's tproxy listener: its entry has forwarded-looking addresses, but titer's socket
v6 = lab.start(lab.client, sys.executable, "-I", "-c", STREAM, "fd02::2", stdout=subprocess.PIPE, text=True)
check("an IPv6 download through titer (TPROXY) flows", v6.stdout.readline().strip() == "flowing")
v6port = re.search(r"\[fd01::2\]:(\d+)\s+\[fd02::2\]:80", lab.client.run("sockstat", "-6", "-c", "-P", "tcp").stdout) if FB else \
    re.search(r"^tcp6 .* fd01::2\.(\d+) +fd02::2\.80 +ESTABLISHED", lab.client.run("netstat", "-an", "-f", "inet6", "-p", "tcp").stdout, re.M) \
    if BSD else re.search(r"\]:(\d+)\s+\[fd02::2\]:80", lab.client.run("ss", "-tnH", check=False).stdout)
ct2 = ct_dump()
id8080 = {e[0] for e in ct2 if e[1] == 6 and e[2] == "10.1.0.2" and e[4] == 8080 and e[6] != "out"}
idv6 = {e[0] for e in ct2 if e[1] == 6 and e[2] == "fd01::2" and e[3] == "fd02::2" and e[4] == 80 and e[6] != "out" and
        v6port and e[5] == int(v6port.group(1))}
with open(conf) as fh:
    text = fh.read()
with open(conf, "w") as fh:
    fh.write(text.replace("firewall_ports 80 443\n", "firewall_ports 80 443 8080\n"))
r = system("apply", "-c", conf)
after2 = {e[0] for e in ct_dump()}
check("a second apply with port 8080 added takes the download to port 8080 out of connection tracking",
      r.returncode == 0 and len(id8080) == 1 and not id8080 & after2 and "1 forwarded connection(s)" in r.stdout,
      (id8080, after2 & id8080, r.stdout, r.stderr))
check("... and keeps the entry of titer's TPROXY connection (titer has its socket), which keeps flowing",
      len(idv6) == 1 and idv6 <= after2 and v6.poll() is None, (idv6, v6.poll()))
p8080.kill()
v6.kill()
p8080.wait()
v6.wait()
if BSD:
    # the counters of the new ruleset, once the last packet of the download to port 8080 (the reset of its client's
    # end, refused by the widened guard) is counted: two reads 0.1 s apart that agree, within 3 s
    last = [guard_counts()]

    def settled():
        now = guard_counts()
        same, last[0] = now == last[0], now
        return same
    wait_for(settled, 3, 0.1)
    counted = last[0]
else:
    rules_w = subprocess.run(["nft", "list", "chain", "inet", "titer", "forward"], capture_output=True, text=True).stdout
    counted = [int(n) for n in re.findall(r"counter packets (\d+)", rules_w)]    # the counters of the new ruleset

# ---- a port forward of the router's own firewall (DNAT in another table) is left alone (fwguard-1) --------------
# the client connects to the router's address, port 8080; the router's table sends it on to the server's port 80:
# titer does not redirect it (its destination is local), the connection is forwarded with port 80 and carries the
# DNAT bit, so the guard must not touch it (a guard written `ct status != dnat` compares the whole status word and
# resets it)
if FB:         # the router's pf.conf: a port forward written `rdr pass` (pf filters it no more, the anchor included)
    netlab.sh("pfctl", "-q", "-f", "-", input="rdr pass on c0 inet proto tcp to 10.1.0.1 port 8080 -> 10.2.0.2 port 80\n"
              "rdr pass on c0 inet6 proto tcp to fd01::1 port 8080 -> fd02::2 port 80\nanchor \"titer\"\npass all\n")
elif BSD:      # OpenBSD: the same in the lab's anchor, evaluated before titer's (pf's rdr pass is FreeBSD's)
    netlab.pf_anchor(f"pass in quick on {C0} inet proto tcp to 10.1.0.1 port 8080 rdr-to 10.2.0.2 port 80\n"
                     f"pass in quick on {C0} inet6 proto tcp to fd01::1 port 8080 rdr-to fd02::2 port 80\n")
else:
    subprocess.run(["nft", "-f", "-"], check=True, text=True, input="table inet portfwd {\n  chain prerouting {\n    type nat hook prerouting priority dstnat;\n"
                   "    iifname \"c0\" meta nfproto ipv4 tcp dport 8080 dnat ip to 10.2.0.2:80\n"
                   "    iifname \"c0\" meta nfproto ipv6 tcp dport 8080 dnat ip6 to [fd02::2]:80\n  }\n}\n")
for addr, peer in (("10.1.0.1", "10.1.0.2"), ("fd01::1", "fd01::2")):
    out = lab.client.run(sys.executable, "-I", "-c", GET.replace("80), timeout", "8080), timeout"), addr,
                         check=False)
    check(f"a port forward {addr}:8080 -> port 80 of the server completes through the guard (the server sees the "
          f"client {peer})", out.stdout.strip() == "hello" and f"get {peer}\n" in server_log(),
          (out.stdout, out.stderr, server_log()))
if BSD:
    rules3 = guard_counts()
    check("... and the guard's counters did not move", rules3 == counted, (rules3, counted))
else:
    rules3 = subprocess.run(["nft", "list", "chain", "inet", "titer", "forward"], capture_output=True, text=True).stdout
    check("... and the guard's counters did not move", sum(int(n) for n in re.findall(r"counter packets (\d+)", rules3))
          == sum(counted), rules3)

# ---- undo: the guard goes with the table ------------------------------------------------------------------------
r = system("undo", "-c", conf)
check("titer system undo removes the table inet titer, its forward chain with it (FreeBSD: empties the anchor titer)",
      r.returncode == 0 and (not netlab.sh("pfctl", "-a", ANCHOR, "-sr").stdout.strip() if BSD else
                             subprocess.run(["nft", "list", "table", "inet", "titer"], capture_output=True).returncode != 0),
      r.stdout + r.stderr)

print(f"test_fw_bypass: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
