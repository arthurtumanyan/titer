#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""firewall_forward deny strict, firewall_bypass of whole protocols and the refusals of firewall_forward deny in the
access log and /stats, end to end in unprivileged network namespaces (netlab: a client behind the
router that runs titer, a server beyond it).

1. deny strict with firewall_bypass tcp/22 proto/253: GRE, ESP, SCTP and IPv6 in IPv4 (IP protocols 47, 50, 132,
   41) from the client reach nothing at the server; IP protocol 253 (bypassed) reaches it with the client's address;
   ping of both families is answered; an ICMP "fragmentation needed" and an ICMPv6 "packet too big" (path MTU
   discovery) reach the server; TCP to port 8080 is still reset; tcp/22 passes.
2. Every refused flow is in the access log with the listener firewall, the client, the destination (with the port
   where the protocol has one), the protocol and the result forward-denied, its first refusal at once; a burst of
   1000 GRE packets to one destination makes at most 4 lines whose packets add up to the last line's total (the
   summaries every TITER_FWLOG_SUMMARY_S=1 s); /stats forward_drops.top names that flow first with its count.
3. plain deny (strict dropped, the protocol entry dropped): GRE, ESP, SCTP and protocol 41 reach the server again,
   from the client's address, and no line names them.

Decided by what the client and the server observe, titer's access log and /stats.

On FreeBSD (as root, netlab's vnet jails; the router's pf has a main ruleset of its own that calls the anchor titer, and
pflog0): the states of pf take the place of connection tracking (made by raw packets of the protocols, read with
pfctl -ss), the anchor's rules the place of the chain forward_deny, pflog0 and bpf(4) the place of NFLOG.

On OpenBSD (as root, netlab's routing domains; the host's own pf is the router's firewall, its main ruleset made to call
the anchor of a test build, titer-test: gmake PF_ANCHOR_TEST=titer-test): as on FreeBSD, the anchor's rules read with
pfctl -a titer-test -sr and the interfaces under their pair(4) names.

usage: tests/integ/test_fw_strict.py [path/to/titer]     (exit 77 = skipped)
proves: F-SYSCHANGE-STRICT F-FWLOG-FLOWS
"""
import atexit, base64, json, os, re, shutil, struct, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
features = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout
if " firewall" not in features:
    print("SKIP: titer without the feature firewall")
    sys.exit(77)
API = False
# FreeBSD and OpenBSD: titer system apply as root trusts titer.conf and the directory of its accepted plans (beside the
# work directory) only below directories that are root's and not writable by others, which /tmp is not: /var/run
FB = netlab.FREEBSD
BSD = not netlab.LINUX
ANCHOR = netlab.openbsd_test_build(TITER)   # OpenBSD: a test build only (exit 77 otherwise); FreeBSD: titer
work = tempfile.mkdtemp(prefix="titer-fws-", dir=os.environ.get("TITER_TEST_TMP") or ("/var/run" if BSD else None))
os.chmod(work, 0o755)
C0 = netlab.IF["c0"]                        # the router's link to the client (OpenBSD: its pair(4) name)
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


lab = netlab.Lab("" if BSD else "table inet lab {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n"
                 "  }\n}\n")
if BSD:                       # the router's own firewall (state of every flow it passes) and pflog0 for the drops
    netlab.bsd_router_pf(lab, pflog=True)

# ---- the server: echo on TCP 8080 and 22; raw sockets of IP protocols 47, 50, 132, 41, 253, ICMP and ICMPv6 ------
SERVER = r'''
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def tcp(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.2.0.2", port))
    s.listen(16)
    while True:
        c, peer = s.accept()
        c.sendall(b"pong %d\n" % port)
        log.write(f"tcp {port} {peer[0]}\n")
        c.close()
def raw(proto):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    while True:
        d, peer = s.recvfrom(4096)
        ihl = (d[0] & 15) * 4
        dst = socket.inet_ntoa(d[16:20])
        body = d[ihl:]
        if proto == 1:                                  # ICMP: the type, the code and the marker after 8 bytes
            log.write(f"icmp {body[0]} {body[1]} {peer[0]} {body[8:].decode(errors='replace')}\n")
        else:
            log.write(f"raw {proto} {peer[0]} {dst} {body.decode(errors='replace')}\n")
def raw6():
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    while True:
        d, peer = s.recvfrom(4096)
        log.write(f"icmp6 {d[0]} {d[1]} {peer[0]} {d[8:].decode(errors='replace')}\n")
for p in (47, 50, 132, 41, 253, 1):
    threading.Thread(target=raw, args=(p,), daemon=True).start()
if sys.platform.startswith("openbsd"):           # ESP and IP in IP: the kernel takes them (netlab.bpf_ip_watch)
    sys.path.insert(0, sys.argv[3])
    import netlab
    netlab.bpf_ip_watch(sys.argv[2], (50, 41), lambda p, src, dst, body:
                        log.write(f"raw {p} {src} {dst} {body.decode(errors='replace')}\n"))
threading.Thread(target=raw6, daemon=True).start()
for p in (8080, 22):
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
'''
TCP = r'''
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
    print(s.recv(100).decode().strip() or "closed", flush=True)
except ConnectionResetError:
    print("reset", flush=True)
except ConnectionRefusedError:
    print("refused", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
# n raw packets of IP protocol p with the text as their payload, to the address
RAW = r'''
import socket, struct, sys
def crc32c(b):
    c = 0xffffffff
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ (0x82f63b78 if c & 1 else 0)
    return ~c & 0xffffffff
def sctp(t):
    # pf drops an SCTP packet that is no well formed one before its rules see it: the ports of the text, an INIT chunk
    # (verification tag 0) whose last parameter, of a type no one knows, holds the text, the CRC32c of the packet
    init = struct.pack("!BBHIIHHI", 1, 0, 24 + len(t), 1, 65535, 1, 1, 1) + struct.pack("!HH", 0x8100, 4 + len(t)) + t
    pk = t[:4] + bytes(8) + init
    pk += bytes(-len(pk) % 4)
    return pk[:8] + struct.pack("<I", crc32c(pk)) + pk[12:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, int(sys.argv[2]))
d = sys.argv[3].encode()
if sys.argv[2] == "132" and sys.platform.startswith("freebsd"):
    d = sctp(d)
for _ in range(int(sys.argv[4])):
    s.sendto(d, (sys.argv[1], 0))
'''
# ICMP type 3 code 4 (fragmentation needed, next-hop MTU 1280) quoting an IPv4 header and 8 bytes of a UDP datagram that
# the server sent to the client, then a marker (an ICMP error that quotes less is dropped by FreeBSD's kernel at once:
# icmp_input wants the header of the datagram the error is about)
PMTU4 = r'''
import socket, struct, sys
def csum(b):
    b += b"\0" * (len(b) & 1)
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff
quoted = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 17, 0, socket.inet_aton("10.2.0.2"),
                     socket.inet_aton("10.1.0.2")) + struct.pack("!HHHH", 9, 9, 8, 0)
body = quoted + sys.argv[2].encode()
h = struct.pack("!BBHHH", 3, 4, 0, 0, 1280) + body
h = h[:2] + struct.pack("!H", csum(h)) + h[4:]
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).sendto(h, (sys.argv[1], 0))
'''
# ICMPv6 type 2 (packet too big, MTU 1280) quoting an IPv6 header and 8 bytes of a UDP datagram, then a marker; the
# kernel sums ICMPv6
PMTU6 = r'''
import socket, struct, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
quoted = struct.pack("!IHBB16s16s", 6 << 28, 8, 17, 64, socket.inet_pton(socket.AF_INET6, "fd02::2"),
                     socket.inet_pton(socket.AF_INET6, "fd01::2")) + struct.pack("!HHHH", 9, 9, 8, 0)
s.sendto(struct.pack("!BBHI", 2, 0, 0, 1280) + quoted + sys.argv[2].encode(), (sys.argv[1], 0))
'''


def tcp(addr, port):
    return lab.client.run(sys.executable, "-I", "-c", TCP, addr, str(port), check=False).stdout.strip()


def raw_send(addr, proto, text, n=1):
    lab.client.run(sys.executable, "-I", "-c", RAW, addr, str(proto), text, str(n), check=False)


def ping(addr):
    """ping of one family: the server's answer (FreeBSD's ping counts -W in milliseconds, -t is the bound in seconds;
    OpenBSD's waits -w seconds, its IPv6 form is ping6)"""
    ping = shutil.which("ping6" if netlab.OPENBSD and ":" in addr else "ping")
    if not ping:
        return None
    return lab.client.run(ping, "-c", "1", *(("-t", "5") if FB else ("-w", "5") if BSD else ("-W", "5")), addr,
                          check=False)


slog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, slog, netlab.IF["s1"], os.path.dirname(os.path.abspath(__file__)), stdout=subprocess.PIPE, text=True)
check("the server is ready", srv.stdout.readline().strip() == "ready")


def server_log():
    with open(slog) as fh:
        return fh.read()


def sees(proto, text, peer="10.1.0.2", dst="10.2.0.2"):
    """whether the server's log has the raw packet of the IP protocol with the text from peer to dst: the packet's own
    text where it starts with it; on FreeBSD an SCTP packet (a well formed one) holds the text behind its header, and
    an ICMP error behind the datagram it quotes (the ports, the tag and the checksum of SCTP are not text)"""
    if FB and proto == 132:
        return re.search(r"^raw 132 %s %s fw.-.{0,80}?%s" % (re.escape(peer), re.escape(dst), re.escape(text)),
                         server_log(), re.M | re.S) is not None
    return f"raw {proto} {peer} {dst} {text}" in server_log()


os.mkdir(os.path.join(work, "state"), 0o755)
os.mkdir(os.path.join(work, "modules"), 0o755)
shutil.copy(TITER, os.path.join(work, "titer"))
conf = os.path.join(work, "titer.conf")
alog = os.path.join(work, "access.log")
users = os.path.join(work, "users")
tokens = os.path.join(work, "tokens")
TOK = "f" * 28 + "-strict"
with open(users, "w") as fh:
    fh.write("anna:pw-anna-1\n")
with open(tokens, "w") as fh:
    fh.write(f"panel:read:{TOK}\n")
os.chmod(users, 0o600)
os.chmod(tokens, 0o600)
ADMIN = "admin_users none\n"
BASE = ("listen *:299 transparent name=lan\nlisten 0.0.0.0:299 quic name=quic\n"
        "admin 127.0.0.1:9681\nuser root\n"
        + ADMIN
        + f"access_log {alog}\nfirewall yes\nfirewall_interfaces {C0}\nfirewall_ports 80 443\n"
        "firewall_quic_ports 443\ndefault allow\n")


def write_conf(extra):
    with open(conf, "w") as fh:            # OpenBSD: the listeners on the address divert-to names (netlab)
        fh.write(netlab.divert_listeners(BASE, quic=True) + extra)
    os.chmod(conf, 0o640)


env = dict(os.environ, TITER_JOURNAL=os.path.join(work, "state", "changes.json"),
           TITER_MODULES_DIR=os.path.join(work, "modules"))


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


def admin(path, token=None):
    try:
        rq = urllib.request.Request("http://127.0.0.1:9681" + path)
        if token:
            rq.add_header("Authorization", f"Bearer {token}")
        elif API:                           # the login of admin_users
            rq.add_header("Authorization", "Basic " + base64.b64encode(b"anna:pw-anna-1").decode())
        return urllib.request.urlopen(rq, timeout=5).read().decode()
    except OSError:
        return None


def stats():
    try:
        return json.loads(admin("/stats") or "")["forward_drops"]
    except (ValueError, KeyError):
        return None


errf = os.path.join(work, "titer.err")
titer = None


def start_titer():
    global titer
    if titer and titer.poll() is None:
        titer.terminate()
        titer.wait(10)
    e = open(errf, "a")
    titer = lab.start(None, TITER, "-c", conf, stdout=e, stderr=e, env=dict(os.environ, TITER_FWLOG_SUMMARY_S="1",
                                                                     STATE_DIRECTORY=os.path.join(work, "state")))
    up = wait_for(lambda: (netlab.listening(None, 299) if BSD else netlab.sh("ss", "-ltn", check=False).stdout.count(":299 ") >= 1)
                  and admin("/metrics"), 10, 0.2)
    check("titer is up", bool(up), open(errf).read()[-2000:])


def err_text():
    with open(errf) as fh:
        return fh.read()


def acc():
    try:
        with open(alog) as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def fw_lines(client, dst, proto):
    """the access log's refusal lines of one flow: (packets, total) each"""
    pat = re.compile(r"^\S+ firewall " + re.escape(client) + " " + re.escape(dst) + " - " + re.escape(proto) +
                     r" rule=0 forward-denied packets=(\d+) total=(\d+)$")
    return [(int(m.group(1)), int(m.group(2))) for m in (pat.match(ln) for ln in acc()) if m]


PROTOS = ((47, "gre"), (50, "esp"), (132, "sctp"), (41, "ipv6"))


def ct_create(proto, src, dst):
    """one connection tracking entry of a forwarded flow of an IP protocol without ports (IPCTNL_MSG_CT_NEW);
    FreeBSD and OpenBSD: one raw packet of the protocol from the client, which pf's `pass all` makes a state of"""
    import socket as so
    if BSD:
        raw_send(dst, proto, "fws-state")
        return wait_for(lambda: any(e["dir"] == "in" and e["proto"] == str(proto) and e["src"] == src
                                    for e in netlab.pf_states()), 3)

    def attr(t, data):
        return struct.pack("=HH", 4 + len(data), t) + data + b"\0" * (-len(data) % 4)

    def tuple_(a, b):
        ip = attr(1, so.inet_aton(a)) + attr(2, so.inet_aton(b))
        return attr(1 | 0x8000, ip) + attr(2 | 0x8000, attr(1, bytes([proto])))
    s = so.socket(so.AF_NETLINK, so.SOCK_RAW, 12)
    s.settimeout(5)
    body = attr(1 | 0x8000, tuple_(src, dst)) + attr(2 | 0x8000, tuple_(dst, src)) + attr(7, struct.pack(">I", 300))
    msg = struct.pack("=BBH", so.AF_INET, 0, 0) + body
    s.send(struct.pack("=IHHII", 16 + len(msg), 1 << 8 | 0, 0x1 | 0x4 | 0x400 | 0x200, 7, 0) + msg)
    b = s.recv(1 << 16)
    s.close()
    return len(b) >= 20 and struct.unpack_from("=IHHIIi", b, 0)[5] == 0


def ct_protos():
    """the IP protocols of this namespace's IPv4 connection tracking entries from 10.1.0.2 (conntrack -L, else none);
    FreeBSD: those of the states of pf that came in from 10.1.0.2 (the numbers pf prints for the protocols it has no
    name for)"""
    import socket as so
    if BSD:
        return {int(e["proto"]) for e in netlab.pf_states() if e["dir"] == "in" and e["src"] == "10.1.0.2" and
                e["proto"].isdigit()}
    s = so.socket(so.AF_NETLINK, so.SOCK_RAW, 12)
    s.settimeout(5)
    s.send(struct.pack("=IHHII", 20, 1 << 8 | 1, 0x301, 9, 0) + struct.pack("=BBH", so.AF_INET, 0, 0))
    got, done = set(), False
    while not done:
        buf = s.recv(1 << 16)
        i = 0
        while i + 16 <= len(buf):
            ln, typ = struct.unpack_from("=IH", buf, i)
            if typ in (2, 3) or ln < 16:
                done = True
                break
            m = buf[i + 20:i + ln]
            k = m.find(so.inet_aton("10.1.0.2"))
            pn = m.find(b"\x05\x00\x01\x00", k) if k >= 0 else -1      # CTA_PROTO_NUM: length 5, type 1
            if pn >= 0:
                got.add(m[pn + 4])
            i += (ln + 3) & ~3
    s.close()
    return got


made = ct_create(254, "10.1.0.2", "10.2.0.2") and ct_create(253, "10.1.0.2", "10.2.0.2")
check("connection tracking (FreeBSD: pf's states) holds a forwarded flow of IP protocols 254 and 253", made and {253, 254} <= ct_protos(),
      ct_protos())

# ---- 1. deny strict ---------------------------------------------------------------------------------------------
write_conf("firewall_forward deny strict\nfirewall_bypass tcp/22 proto/253\n")
r = system("apply", "-c", conf)
check("titer system apply loads firewall_forward deny strict", r.returncode == 0, r.stdout + r.stderr)
left = ct_protos()
check("the apply of strict deletes the entry of the refused protocol 254 and keeps the bypassed 253",
      254 not in left and 253 in left, (left, r.stdout))
if BSD:
    pfr = netlab.sh("pfctl", "-a", ANCHOR, "-sr").stdout
    refused = set(re.findall(r"^block return in log quick on " + C0 + r" proto (\S+) from any to ! <titer_stay> ! tagged titer_self$",
                             pfr, re.M))
    check("the anchor's rules log and refuse every IP protocol but ICMP, ICMPv6 and the bypassed 253 (TCP and UDP "
          "by their own rules)", {"gre", "esp", "sctp", "ipv6", "udp"} <= refused and
          not {"icmp", "ipv6-icmp", "253", "tcp"} & refused and f"block return in log quick on {C0} proto tcp" in pfr, sorted(refused))
else:
    nft = subprocess.run(["nft", "list", "chain", "inet", "titer", "forward_deny"], capture_output=True, text=True).stdout
    check("the chain forward_deny passes ICMP and ICMPv6 and the bypassed protocols, refuses the rest",
          "meta l4proto { icmp, ipv6-icmp } return" in nft and "meta l4proto @fw_bypass_proto return" in nft and
          "l4proto != { tcp, udp }" not in nft, nft)
start_titer()
check("titer counts the refusals (NFLOG group, FreeBSD: pflog0 through bpf)", wait_for(lambda: (stats() or {}).get("reason") == "counting", 5),
      err_text()[-1500:])
for proto, name in PROTOS:
    raw_send("10.2.0.2", proto, f"fws-{name}")
raw_send("10.2.0.2", 253, "fws-253")
check("IP protocol 253 (firewall_bypass proto/253) passes: the server gets it from the client's address",
      wait_for(lambda: sees(253, "fws-253"), 3), server_log())
for proto, name in PROTOS:
    check(f"{name} (IP protocol {proto}) is refused under strict: the server gets nothing",
          not sees(proto, f"fws-{name}"), server_log())
for addr in ("10.2.0.2", "fd02::2"):
    pr = ping(addr)
    check(f"ping {addr} passes under strict", pr is not None and pr.returncode == 0,
          (pr.stdout + pr.stderr) if pr else "no ping")
lab.client.run(sys.executable, "-I", "-c", PMTU4, "10.2.0.2", "fws-pmtu4", check=False)
check("an ICMP fragmentation needed (path MTU discovery) passes", wait_for(
    lambda: re.search(r"^icmp 3 4 10\.1\.0\.2 .{0,60}?fws-pmtu4", server_log(), re.M | re.S), 3), server_log())
lab.client.run(sys.executable, "-I", "-c", PMTU6, "fd02::2", "fws-pmtu6", check=False)
check("an ICMPv6 packet too big passes", wait_for(lambda: re.search(r"^icmp6 2 0 fd01::2 .{0,80}?fws-pmtu6", server_log(), re.M | re.S), 3),
      server_log())
out = tcp("10.2.0.2", 8080)
check("TCP to 10.2.0.2:8080 past titer is still reset", out in ("reset", "refused") and "tcp 8080 " not in server_log(),
      (out, server_log()))
out = tcp("10.2.0.2", 22)
check("tcp/22 (firewall_bypass) passes with the client's address", out == "pong 22" and "tcp 22 10.1.0.2" in server_log(),
      (out, server_log()))

# ---- 2. every refusal visible: the access log and /stats ----------------------------------------------------------
for proto, name in PROTOS:
    t = f"fws-{name}"                       # SCTP has ports: its destination port is bytes 2 and 3 of the payload
    dst = "10.2.0.2" + (f":{ord(t[2]) << 8 | ord(t[3])}" if proto == 132 else "")
    got = wait_for(lambda: fw_lines("10.1.0.2", dst, name), 3)
    check(f"the access log names the refusal of {name}: client, destination, protocol, forward-denied, count 1",
          bool(got) and got[0] == (1, 1), [ln for ln in acc() if " firewall " in ln])
got = wait_for(lambda: fw_lines("10.1.0.2", "10.2.0.2:8080", "tcp"), 3)
check("... and of TCP to port 8080, with the port", bool(got) and got[0][0] >= 1, [ln for ln in acc() if " firewall " in ln])
out = tcp("fd02::2", 8080)
got = wait_for(lambda: fw_lines("fd01::2", "[fd02::2]:8080", "tcp"), 3)
check("... and of IPv6 TCP, the destination as [ADDR]:PORT", out in ("reset", "refused") and bool(got),
      [ln for ln in acc() if " firewall " in ln])
check("nothing logged for ICMP, the bypassed protocol 253 or tcp/22",
      not [ln for ln in acc() if " firewall " in ln and (" icmp " in ln or " ipv6-icmp " in ln or " 253 " in ln or
                                                         ":22 " in ln)], [ln for ln in acc() if " firewall " in ln])
raw_send("10.2.0.3", 47, "burst", 1000)


def burst_done():
    ls = fw_lines("10.1.0.2", "10.2.0.3", "gre")
    return ls if ls and sum(p for p, _ in ls) == ls[-1][1] and ls[-1][1] >= 900 else None


ls = wait_for(burst_done, 6, 0.2)
ls = ls or fw_lines("10.1.0.2", "10.2.0.3", "gre")
check("a burst of 1000 GRE packets: the first line at once (count 1), a summary after it, the counts add up to the "
      "total (at least 900 of the 1000 read)", bool(ls) and ls[0] == (1, 1) and len(ls) >= 2 and
      sum(p for p, _ in ls) == ls[-1][1] and ls[-1][1] >= 900, ls)
check("... in at most 4 lines", 1 <= len(ls) <= 4, ls)
fd = stats() or {}
top = fd.get("top") or []
check("/stats forward_drops.top: the burst's flow first, with client, destination, protocol and count",
      bool(top) and top[0].get("client") == "10.1.0.2" and top[0].get("dst") == "10.2.0.3" and
      top[0].get("proto") == "gre" and top[0].get("packets", 0) >= 900 and "port" not in top[0] and
      top[0].get("last", 0) >= top[0].get("first", 1), fd)
check("/stats forward_drops: the flows counted, none dropped from the table, nothing unlogged",
      fd.get("flows", 0) >= 6 and fd.get("flows_evicted") == 0 and fd.get("unlogged") == 0, fd)
check("... the TCP flow in top with its port", any(e.get("proto") == "tcp" and e.get("port") == 8080 and
                                                   e.get("dst") == "10.2.0.2:8080" for e in top), top)

# ---- 3. plain deny: every protocol but TCP and UDP passes again ------------------------------------------------------
write_conf("firewall_forward deny\nfirewall_bypass tcp/22\n")
r = system("apply", "-c", conf)
check("apply of plain deny", r.returncode == 0, r.stdout + r.stderr)
start_titer()
before = len(acc())
for proto, name in PROTOS:
    raw_send("10.2.0.2", proto, f"fwd-{name}")
for proto, name in PROTOS:
    check(f"{name} (IP protocol {proto}) passes under plain deny: the server gets it from the client's address",
          wait_for(lambda: sees(proto, f"fwd-{name}"), 3), server_log())
check("... and no line names them", not [ln for ln in acc()[before:] if " firewall " in ln], acc()[before:])
titer.terminate()
titer.wait(10)
r = system("undo", "-c", conf)
check("titer system undo", r.returncode == 0, r.stdout + r.stderr)

print(f"test_fw_strict: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
