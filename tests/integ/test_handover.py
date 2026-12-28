#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Handed-over connections (listen option handover), end to end in unprivileged network namespaces.

`titer system apply` loads the firewall of a handover listener on both families and titer serves; a client behind the
router opens TLS and HTTP connections to a server behind it. Whether the kernel carries a connection is judged by what
the server sees (the client's own address, not the router's), by titerctl conns (state kernel) and by the access log;
whether a byte got past titer by what the server received.

Besides ordinary clients the test sends TCP segments of its own (raw IP packets from an address no kernel of the lab
owns, so that no kernel answers in between): the hello in pieces, out of order, twice with other bytes, never whole; a
permitted hello that dies on its way to the server, followed by one for another name, with an acknowledgement forged in
the server's name; a second connection on the addresses of a released one. Then what happens to the connections when
titer reloads, stops, is killed, starts again or is replaced by an upgrade, and to new ones while nothing reads the
queues.

With --flowtable the same with firewall_flowtable: the server's packets go on through the kernel's flowtable.

Needs a kernel with nftables' queue statement and connection tracking in its messages (CONFIG_NFT_QUEUE,
CONFIG_NETFILTER_NETLINK_GLUE_CT). usage: tests/integ/test_handover.py [path/to/titer] [--flowtable]     (exit 77 = skipped)
proves: F-HANDOVER F-HANDOVER-FIRSTBYTES F-HANDOVER-RELAY F-HANDOVER-FAILCLOSED F-HANDOVER-CUT F-HANDOVER-UPGRADE F-HANDOVER-FLOWTABLE
"""
import atexit, json, os, random, re, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = [a for a in sys.argv[1:] if not a.startswith("-")]
FLOW = "firewall_flowtable s0\n" if "--flowtable" in sys.argv else ""
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
if " handover" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout:
    print("SKIP: titer without the feature handover")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-ho-", dir=os.environ.get("TITER_TEST_TMP") or None)
sysroot = work + ".root"
os.mkdir(sysroot)
atexit.register(lambda: (failed and os.path.exists(terr) and print("titer:", open(terr).read()[-3000:], flush=True), os.rmdir(sysroot), shutil.rmtree(work, ignore_errors=True)))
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
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() > end:
            return v
        time.sleep(step)


lab = netlab.Lab("table inet lab {\n  chain forward {\n    type filter hook forward priority 10; policy accept;\n"
                 "    ct state invalid drop\n  }\n}\n")
probe = subprocess.run(["nft", "-f", "-"], input="table inet probe {\n chain a {\n ct label set 124 queue to 1\n }\n"
                       " ct timeout t {\n protocol tcp\n l3proto ip\n policy = { close : 2s }\n }\n}\ndelete table inet probe\n", text=True, capture_output=True)
if probe.returncode:
    print("SKIP: this kernel or nft has no queue statement, no ct label or no ct timeout:", probe.stderr.strip()[:200])
    sys.exit(77)
S4, S6, C4, C6, R4, R6 = "10.2.0.2", "fd02::2", "10.1.0.2", "fd01::2", "10.1.0.66", "fd01::66"

# ---- the server: every connection's bytes and end into a log; what it gets it sends back -----------------------
SERVER = r'''
import json, socket, sys, threading, time
log = open(sys.argv[1], "a", buffering=1)
mu = threading.Lock()
def say(**k):
    with mu:
        log.write(json.dumps(k) + "\n")
def conn(c, peer, port):
    who = [peer[0], peer[1], port]
    say(ev="open", who=who)
    try:
        if port in (25,):
            c.sendall(b"220 ready\r\n")
        while True:
            d = c.recv(65536)
            if not d:
                say(ev="eof", who=who)
                break
            say(ev="data", who=who, d=d[:4096].hex(), n=len(d))
            if d.startswith(b"PUSH"):
                for _ in range(int(d.split()[1])):
                    c.sendall(b"x" * 65536)
            c.sendall(b"echo:" + d)
    except OSError as e:
        say(ev="reset", who=who, e=type(e).__name__)
    c.close()
def tcp(fam, addr, port):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(512)
    while True:
        c, peer = s.accept()
        threading.Thread(target=conn, args=(c, peer, port), daemon=True).start()
for fam, addr in ((socket.AF_INET, "10.2.0.2"), (socket.AF_INET, "10.2.0.3"), (socket.AF_INET6, "fd02::2")):
    for port in (80, 443, 25):
        threading.Thread(target=tcp, args=(fam, addr, port), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
'''
slog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, slog, stdout=subprocess.PIPE, text=True)
srv.stdout.readline()


def seen(port=None, peer=None, sport=None):
    """the server's events, of one client address and port, or of one port"""
    try:
        with open(slog) as f:
            ev = [json.loads(x) for x in f if x.endswith("\n")]
    except OSError:
        return []
    return [e for e in ev if (port is None or e["who"][2] == port) and (peer is None or e["who"][0] == peer) and
            (sport is None or e["who"][1] == sport)]


def got(sport, peer=None):
    return b"".join(bytes.fromhex(e["d"]) for e in seen(sport=sport, peer=peer) if e["ev"] == "data")


# ---- a client that does what it is told: one JSON line a command, one a result ----------------------------------
CLIENT = r'''
import json, socket, sys, time
ss = {}
for line in sys.stdin:
    a = json.loads(line)
    op, r = a["op"], {}
    try:
        if op == "open":
            s = socket.socket(socket.AF_INET6 if ":" in a["dst"] else socket.AF_INET)
            s.settimeout(a.get("t", 5))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if a.get("src"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(tuple(a["src"]))
            if a.get("rst"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            s.connect((a["dst"], a["port"]))
            ss[a["id"]] = s
            r["sport"] = s.getsockname()[1]
        elif op == "send":
            ss[a["id"]].sendall(bytes.fromhex(a["d"]))
        elif op == "pieces":
            for i in range(0, len(a["d"]), 2 * a["by"]):
                ss[a["id"]].sendall(bytes.fromhex(a["d"][i:i + 2 * a["by"]]))
                time.sleep(a.get("gap", 0))
        elif op == "recv":
            ss[a["id"]].settimeout(a.get("t", 5))
            n, b = a.get("n", 0), b""
            while True:
                d = ss[a["id"]].recv(65536)
                b += d
                if not d or len(b) >= n:
                    break
            r["d"], r["n"] = b[:2000].hex(), len(b)
        elif op == "shut":
            ss[a["id"]].shutdown(socket.SHUT_WR)
        elif op == "close":
            if a["id"] in ss:
                ss.pop(a["id"]).close()
        r["ok"] = True
    except OSError as e:
        r.update(ok=False, e=type(e).__name__)
    print(json.dumps(r), flush=True)
'''
titer, terr = None, os.path.join(work, "titer.err")
cl = lab.start(lab.client, sys.executable, "-I", "-c", CLIENT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def do(op, id=0, **k):
    if titer and titer.poll() not in (None, 0, -signal.SIGKILL) and op == "open":
        print(f"FAIL titer ended with {titer.returncode}", flush=True)
        os._exit(1) if not print(open(terr).read()[-6000:], flush=True) else None
    cl.stdin.write(json.dumps(dict(k, op=op, id=id)) + "\n")
    cl.stdin.flush()
    return json.loads(cl.stdout.readline())


def reset_seen(id, t=0.5):
    """sends on a connection and tells whether it was reset: the kernel reports that once, to the client's next send or its
    next read, whichever comes first"""
    a = do("send", id=id, d=b"late".hex())
    if a["ok"]:
        a = do("recv", id=id, t=t)
    return a.get("e") == "ConnectionResetError"


def hello(name, alpn=None, small=False):
    """a TLS ClientHello for name, from OpenSSL (small: in one segment, whatever key shares it offers by default)"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if small:
        ctx.set_ecdh_curve("prime256v1")
    if alpn:
        ctx.set_alpn_protocols(alpn)
    out = ssl.MemoryBIO()
    o = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def http(name, more=""):
    return f"GET / HTTP/1.1\r\nHost: {name}\r\n{more}\r\n".encode()


GOOD, BAD = hello("good.test"), hello("bad.test")

# ---- titer -------------------------------------------------------------------------------------------------------
os.chmod(work, 0o755)
etc, var = os.path.join(work, "etc"), os.path.join(work, "var")
os.mkdir(etc)
os.mkdir(var, 0o700)
conf, rules, alog, ctl = (os.path.join(etc, "titer.conf"), os.path.join(etc, "rules.conf"), os.path.join(work, "access.log"),
                          os.path.join(work, "ctl.sock"))
RULES = """host bad.test -> deny
host relay.test client 10.1.0.2 -> ratelimit 100mbit
host log.test -> allow log
* -> allow
"""
NO_RELAY = "host bad.test -> deny\nhost log.test -> allow log\n* -> allow\n"


def write(path, text):
    with open(path + ".new", "w") as f:
        f.write(text)
    os.chmod(path + ".new", 0o644)
    os.rename(path + ".new", path)


def config(more="", mode="transparent", listen=None):
    write(conf, (listen or f"listen 0.0.0.0:299 {mode} handover name=lan\nlisten [::]:299 {mode} handover name=lan6\n") +
          f"firewall yes\nfirewall_interfaces c0\nfirewall_ports 80 443 25\nrules {rules}\naccess_log {alog}\n"
          f"admin_socket {ctl}\nhello_timeout 2s\nlandlock no\nworkers 1\nlog_level info\n{FLOW}{more}")


shutil.copy(TITER, os.path.join(work, "titer"))
TITER = os.path.join(work, "titer")
env = dict(os.environ, TITER_JOURNAL=os.path.join(var, "changes.json"))


def system(*a):
    """titer system as root, chrooted (in a mount namespace of its own) into a tmpfs whose directories down to the work
    directory are root's"""
    return subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c",
                           'sh "$1/tests/sysroot.sh" "$2" "$3" && shift 3 && exec chroot "$R" "$@"', "sh",
                           ROOT, sysroot, work, TITER, "system", *a, "-c", conf],
                          env=dict(env, R=sysroot), capture_output=True, text=True, timeout=60)


def start():
    global titer
    n = os.path.getsize(terr) if os.path.exists(terr) else 0
    titer = lab.start(None, TITER, "-c", conf, stderr=open(terr, "a"))
    ok = wait_for(lambda: titer.poll() is not None or os.path.exists(ctl) and control("status") != "", 10)
    if titer.poll() is not None or not ok:
        with open(terr) as f:
            f.seek(n)
            print("titer did not start:", f.read()[-2000:])
        sys.exit(1)


def stop(sig=signal.SIGTERM):
    titer.send_signal(sig)
    titer.wait(20)


def control(*a):
    return subprocess.run([TITER, "ctl", "-s", ctl, *a], capture_output=True, text=True).stdout


def conns(state=None):
    """{the client's port: (id, state, host)}"""
    got_ = {}
    for line in control("conns").splitlines():
        w = line.split()
        if len(w) > 6 and w[0].isdigit() and (state is None or w[5] == state):
            got_[int(w[2].rsplit(":", 1)[1])] = (int(w[0]), w[5], w[4])
    return got_


def logged(sport):
    """the access log's records of a client port"""
    try:
        with open(alog) as f:
            return [x for x in f if re.search(r"[:\]]%d " % sport, x)]
    except OSError:
        return []


def result(sport, bound=5):
    x = wait_for(lambda: logged(sport), bound)
    return x[-1].strip() if x else ""


def in_kernel(sport, bound=3):
    return bool(wait_for(lambda: conns("kernel").get(sport), bound))


def direct(port, first, dst=S4, id=1, **k):
    """opens a connection, sends first, reads the answer; the client's port and the answer"""
    o = do("open", id=id, dst=dst, port=port, **k)
    if not o["ok"]:
        return 0, o["e"].encode()
    s = do("send", id=id, d=first.hex())
    a = do("recv", id=id, t=4)
    return o["sport"], bytes.fromhex(a["d"]) if a["ok"] else a["e"].encode()


write(rules, NO_RELAY)
config()
r = system("apply")
if r.returncode:
    print("FAIL titer system apply:", r.stdout + r.stderr)
    sys.exit(1)

# ---- without titer nothing passes --------------------------------------------------------------------------------
o = do("open", dst=S4, port=443)
check("titer not running: a new connection is refused", not o["ok"] and o["e"] == "ConnectionRefusedError", o)
o = do("open", dst=S6, port=80)
check("titer not running: refused over IPv6 too", not o["ok"] and o["e"] == "ConnectionRefusedError", o)
start()
check("the byte counts of connection tracking are on", open("/proc/sys/net/netfilter/nf_conntrack_acct").read().strip() == "1")

# ---- decided by the first bytes ------------------------------------------------------------------------------------
for name, dst, peer in (("IPv4", S4, C4), ("IPv6", S6, C6)):
    for kind, port, good, bad in (("TLS", 443, GOOD, BAD), ("HTTP", 80, http("good.test"), http("bad.test"))):
        p, a = direct(port, good, dst)
        check(f"{name} {kind}: an allowed connection reaches the server", a == b"echo:" + good, a[:60])
        check(f"{name} {kind}: from the client's own address", [e["who"][0] for e in seen(sport=p)][:1] == [peer], seen(sport=p)[:1])
        check(f"{name} {kind}: the kernel carries it", in_kernel(p), control("conns"))
        check(f"{name} {kind}: titerctl names its host", conns().get(p, (0, 0, ""))[2] == "good.test", control("conns"))
        do("send", id=1, d=b"PUSH 32".hex())
        b = do("recv", id=1, n=32 * 65536, t=20)
        check(f"{name} {kind}: 2 MB come back through the kernel", b["ok"] and b["n"] >= 32 * 65536, b)
        if FLOW and shutil.which("conntrack"):
            ct = subprocess.run(["conntrack", "-L", "-f", "ipv6" if peer == C6 else "ipv4", "-p", "tcp", "--sport", str(p)], capture_output=True, text=True).stdout
            check(f"{name} {kind}: in the flowtable", "[OFFLOAD]" in ct, ct)
        do("close", id=1)
        x = result(p, 16)
        check(f"{name} {kind}: its end is logged with its bytes", " ok " in x and "good.test" in x and
              int(re.search(r"down=(\d+)|$", x)[1] or 0) > 2000000 or re.search(r"\b2[12]\d{5}\b", x), x)
        p, a = direct(port, bad, dst, id=2)
        check(f"{name} {kind}: a denied one gets a reset", a == b"ConnectionResetError", a[:60])
        check(f"{name} {kind}: the server got no byte of it", got(p, peer) == b"", got(p, peer)[:60])
        x = result(p)
        check(f"{name} {kind}: logged as denied", " denied " in x and "bad.test" in x, x)
        do("close", id=2)

SMALL = {GOOD: hello("good.test", small=True), BAD: hello("bad.test", small=True)}
for hex_, ok in ((GOOD, True), (BAD, False)):
    p = do("open", id=1, dst=S4, port=443)["sport"]
    do("pieces", id=1, d=hex_.hex(), by=300)
    a = do("recv", id=1, t=6)
    check("a hello in pieces of 300 bytes is " + ("allowed" if ok else "denied by its name"),
          (a["ok"] and wait_for(lambda: got(p) == GOOD, 3)) if ok else a.get("e") == "ConnectionResetError" and got(p) == b"" and " denied " in result(p),
          (a, len(got(p)), result(p, 0)))
    do("close", id=1)
p = do("open", id=1, dst="10.2.0.3", port=25)["sport"]
do("send", id=1, d=GOOD[:200].hex())
t = time.monotonic()
a = do("recv", id=1, t=6)
check("a hello that never ends is refused", a.get("e") == "ConnectionResetError" and
      time.monotonic() - t < 4 and got(p) == b"" and re.search("bad-hello|hello-stalled", result(p)), (a, time.monotonic() - t, result(p, 0)))
p, a = direct(80, b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n")
check("a request with two hosts is refused", a == b"ConnectionResetError" and got(p) == b"" and "malformed-http" in result(p),
      (a, result(p, 0)))
o = do("open", id=1, dst=S4, port=25)
t = time.monotonic()
a = do("recv", id=1, t=8)
check("a server that speaks first is heard after the decision without a name", a["ok"] and
      bytes.fromhex(a["d"]).startswith(b"220") and time.monotonic() - t > 1.5, (a, time.monotonic() - t))
check("and the kernel carries it", in_kernel(o["sport"]) or do("send", id=1, d=b"x".hex()) and in_kernel(o["sport"]), control("conns"))
do("close", id=1)
write(rules, "nohost -> deny\n" + NO_RELAY)
control("reload")
o = do("open", id=1, dst=S4, port=25)
a = do("recv", id=1, t=4)
check("nothing of it is heard when the rules deny connections without a name", not a["ok"], a)
check("logged as denied", " denied " in result(o["sport"], 4), result(o["sport"], 0))
do("close", id=1)
write(rules, NO_RELAY)
control("reload")

# ---- segments of the test's own ------------------------------------------------------------------------------------
GOOD, BAD = SMALL[GOOD], SMALL[BAD]
# raw IP packets from an address nobody answers for: written in the client's namespace, read there as they arrive
RAW = r'''
import json, socket, struct, sys, threading
tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
tx6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
txs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
txs.bind(("c1", 0))
rx = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
rx.bind(("c1", 0x0800))
def read():
    while True:
        d, a = rx.recvfrom(70000)
        if a[2] != 4 and d[9] == 6 and socket.inet_ntoa(d[16:20]) == sys.argv[1]:
            h = (d[0] & 15) * 4
            sp, dp, seq, ack, off, fl = struct.unpack_from(">HHIIBB", d, h)
            n = struct.unpack_from(">H", d, 2)[0]
            print(json.dumps([dp, seq, ack, fl & 63, d[h + (off >> 4) * 4:n].hex()]), flush=True)
threading.Thread(target=read, daemon=True).start()
print("[]", flush=True)
for line in sys.stdin:
    p = bytes.fromhex(line)
    if p[0] >> 4 == 6:
        tx6.sendto(p, (socket.inet_ntop(socket.AF_INET6, p[24:40]), 0))
    else:
        tx.sendto(p, (socket.inet_ntoa(p[16:20]), 0))
'''
mac = json.loads(lab.client.run("ip", "-j", "link", "show", "c1").stdout)[0]["address"]
for a in (R4, R6):
    netlab.sh("ip", "neigh", "replace", a, "lladdr", mac, "dev", "c0", "nud", "permanent")
lab.client.run("sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind")
raw = lab.start(lab.client, sys.executable, "-I", "-c", RAW, R4, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
raw.stdout.readline()
inbox, inmu = [], threading.Condition()


def raw_read():
    for line in raw.stdout:
        with inmu:
            inbox.append(json.loads(line))
            inmu.notify_all()


threading.Thread(target=raw_read, daemon=True).start()
FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32


def csum(b):
    b += b"\0" * (len(b) & 1)
    s = sum(struct.unpack(f">{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def packet(src, dst, sp, dp, seq, ack, fl, data=b"", ttl=64, opt=b"", frag=0, bad=False):
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    h = struct.pack(">HHIIBBHHH", sp, dp, seq & 0xffffffff, ack & 0xffffffff, (20 + len(opt)) // 4 << 4, fl, 64000, 0,
                    9 if fl & URG else 0) + opt
    ck = csum(s + d + struct.pack(">HH", 6, len(h) + len(data)) + h + data) ^ (0x5555 if bad else 0)
    seg = h[:16] + struct.pack(">H", ck) + h[18:] + data
    ident = random.randrange(1, 65535)

    def ip(body, off, more):
        x = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, (0x2000 if more else 0) | off // 8, ttl, 6, 0, s, d)
        return x[:10] + struct.pack(">H", csum(x)) + x[12:] + body
    if not frag:
        return [ip(seg, 0, False)]
    return [ip(seg[i:i + frag], i, i + frag < len(seg)) for i in range(0, len(seg), frag)]


class Raw:
    """a TCP client made of single segments; una: what the server acknowledged last"""
    port = 20000

    def __init__(self, dport=443, sport=None, isn=None, dst=S4):
        Raw.port += 1
        self.p, self.dp, self.dst = sport or Raw.port, dport, dst
        self.isn = random.randrange(1 << 32) if isn is None else isn
        self.base, self.rcv, self.una = self.isn + 1, 0, 0
        self.mark = len(inbox)

    def send(self, off, data=b"", fl=PSH | ACK, **k):
        for x in packet(R4, self.dst, self.p, self.dp, self.base + off, self.rcv, fl, data, **k):
            raw.stdin.write(x.hex() + "\n")
        raw.stdin.flush()

    def wait(self, cond, bound=2):
        """the first segment from now on that cond (seq, ack, flags, data) holds for"""
        end = time.monotonic() + bound
        with inmu:
            while True:
                for i in range(self.mark, len(inbox)):
                    p, seq, ack, fl, d = inbox[i]
                    if p == self.p and cond(seq, ack, fl, bytes.fromhex(d)):
                        self.mark = i + 1
                        return seq, ack, fl, bytes.fromhex(d)
                left = end - time.monotonic()
                if left <= 0:
                    return None
                inmu.wait(left)

    def open(self, bound=3):
        self.send(-1, fl=SYN, opt=b"\x02\x04\x05\xb4")
        x = self.wait(lambda s, a, f, d: f & (SYN | ACK) == SYN | ACK, bound)
        if not x:
            return False
        self.rcv = x[0] + 1
        self.send(0, fl=ACK)
        return True

    def acked(self, off, bound=2):
        return self.wait(lambda s, a, f, d: f & ACK and not f & RST and (a - self.base - off) & 0xffffffff < 1 << 31, bound)

    def have(self, data):
        """the server's kernel acknowledges before the server has read"""
        return bool(wait_for(lambda: self.got() == data, 3))

    def reset(self, bound=2):
        return self.wait(lambda s, a, f, d: f & RST, bound) is not None

    def got(self):
        return got(self.p, R4)

    def end(self):
        self.send(0, fl=RST)


def raw_case(name, port=443, **k):
    c = Raw(port, **k)
    if not c.open():
        check(name + ": handshake", False, control("conns"))
    return c


c = raw_case("a hello whose second half comes first")
c.send(100, GOOD[100:])
time.sleep(0.2)
c.send(0, GOOD[:100])
c.send(100, GOOD[100:])
check("a hello whose second half comes first is decided once it is whole", c.acked(len(GOOD)) and c.have(GOOD), result(c.p, 0))
c = raw_case("out of order, denied")
c.send(100, BAD[100:])
c.send(0, BAD[:100])
c.send(100, BAD[100:])
check("the same with a denied name", c.reset() and c.got() == b"", result(c.p, 0))

c = raw_case("only a later part", 80, dst="10.2.0.3")
c.send(300, GOOD[300:])
check("a part without what comes before it is refused after hello_timeout, not decided without a name", c.reset(5) or
      "hello-stalled" in result(c.p, 1), result(c.p, 0))
check("and the server got nothing of it", c.got() == b"")

c = raw_case("bytes sent twice")
half = GOOD.index(b"good.test")
c.send(0, GOOD[:half + 4])
c.send(half, b"evil" + GOOD[half + 4:])
check("a byte sent again as another one ends the connection", c.reset() and c.got() == b"" and "bad-hello" in result(c.p),
      result(c.p, 0))
c = raw_case("same bytes twice")
c.send(0, GOOD[:half + 4])
c.send(half, GOOD[half:])
check("the same bytes sent again do not", c.acked(len(GOOD)) and c.have(GOOD), result(c.p, 0))

# a client that goes on only once what it sent is acknowledged, which the server cannot do: it sends the same again
c = Raw(443, dst="10.2.0.3")
c.open()
t = time.monotonic()
for _ in range(3):
    c.send(0, GOOD[:100])
    time.sleep(0.05)
check("a hello that comes only as it is acknowledged is refused before hello_timeout", c.reset() and "hello-stalled" in result(c.p) and
      time.monotonic() - t < 2 and c.got() == b"", result(c.p, 0))
c = Raw(443, dst="10.2.0.3")
c.open()
c.send(0, GOOD[:100])
check("the client's next connection is the listener's, which acknowledges", c.acked(100) and c.p not in conns("hello") or
      conns().get(c.p, (0, "", ""))[1] == "hello", control("conns"))
c.send(100, BAD[100:])
c.wait(lambda s, a, f, d: f & (RST | FIN))
check("and decides it", c.p not in conns("relay") and not c.got(), (control("conns"), result(c.p, 0)))
c.end()

c = raw_case("urgent")
c.send(0, GOOD, fl=PSH | ACK | URG)
check("urgent data is refused", c.reset() and c.got() == b"", result(c.p, 0))
c = raw_case("a bad checksum")
c.send(0, GOOD, bad=True)
c.send(0, BAD)
check("a segment with a wrong checksum decides nothing", c.reset() and c.got() == b"" and " denied " in result(c.p), result(c.p, 0))
c = raw_case("fragments")
c.send(0, GOOD, frag=64)
check("a hello in IP fragments is read whole", c.acked(len(GOOD)) and c.have(GOOD), result(c.p, 0))
c = raw_case("fragments, denied")
c.send(0, BAD, frag=64)
check("and denied by its name", c.reset() and c.got() == b"", result(c.p, 0))

lab.server.run("nft", "-f", "-", input="table inet hop {\n chain a {\n  type filter hook prerouting priority raw; ip ttl 1 drop\n }\n}\n")     # the hop where they die: behind the router
for forged in (False, True):
    what = "a permitted hello that dies on its way" + (", acknowledged in the server's name by the client" if forged else "")
    c = raw_case(what)
    c.send(0, GOOD, ttl=2)
    time.sleep(0.2)
    if forged:
        for x in packet(S4, R4, 443, c.p, c.rcv, c.base + len(GOOD), ACK):
            raw.stdin.write(x.hex() + "\n")
        raw.stdin.flush()
        time.sleep(0.2)
    c.send(0, BAD)
    check(what + ": the one that follows it does not pass", c.reset(3) and b"bad.test" not in c.got(), (c.got()[:80], result(c.p, 0)))

c = raw_case("a second connection")
c.send(0, GOOD)
check("a connection of the test's own is released", c.acked(len(GOOD)) and in_kernel(c.p), control("conns"))
c.send(len(GOOD), BAD)
check("what follows the hello is not read", c.acked(len(GOOD) + len(BAD)) and c.have(GOOD + BAD))
n = len(seen(sport=c.p, peer=R4))
d = Raw(443, sport=c.p)
d.send(-1, fl=SYN)
time.sleep(0.3)
d.rcv = 1
d.send(0, BAD)
time.sleep(0.5)
check("a new SYN on its addresses gets nothing past titer", got(c.p, R4) == GOOD + BAD, got(c.p, R4)[-80:])
check("and ends it", c.p not in conns(), control("conns"))

c = raw_case("addresses used again")
c.send(0, GOOD)
check("a connection that will end is released", c.acked(len(GOOD)) and in_kernel(c.p), control("conns"))
c.send(len(GOOD), fl=FIN | ACK)
check("the server ends it too", c.wait(lambda s, a, f, d: f & FIN) is not None)
c.wait(lambda s, a, f, d: False, 0.3)
c.rcv = max(x[1] + len(x[4]) // 2 for x in inbox if x[0] == c.p and x[3] & FIN) + 1
for i in range(4):
    c.send(len(GOOD) + 1, fl=ACK, ttl=64 if i < 2 else 2)       # the last ones are heard by the router alone
time.sleep(0.2)
d = Raw(443, sport=c.p, isn=c.base + 200000)
check("after its end another connection starts on its addresses, at the second SYN at the latest", d.open(1) or d.open(), control("conns"))
d.send(0, BAD)
check("which titer decides by its own hello", d.reset() and b"bad.test" not in got(c.p, R4), result(c.p, 0))

# a server that has the connection already: its next acknowledgement is one of bytes it never read in it
c = raw_case("an older connection of the server's")
for i in range(3):              # new to titer, and dead before the server; the first ends the entry of the connection above
    c.send(-len(GOOD) - 1, fl=SYN, ttl=2)
    time.sleep(0.1)
isn = c.rcv - 1
def forge(**k):
    for x in packet(S4, R4, 443, c.p, **k):
        raw.stdin.write(x.hex() + "\n")
    raw.stdin.flush()
forge(seq=isn, ack=c.base - len(GOOD), fl=SYN | ACK)
time.sleep(0.1)
c.send(-len(GOOD), GOOD)
time.sleep(0.2)
c.send(0, BAD)
time.sleep(0.3)
check("a SYN/ACK made on the client's side starts no connection: nothing passes", c.got() == b"" and not in_kernel(c.p, 0.3), (c.got()[:60], control("conns")))

c = raw_case("a connection that ends in fragments")
c.send(0, GOOD)
check("a connection to be reset is released", c.acked(len(GOOD)) and in_kernel(c.p), control("conns"))
c.send(len(GOOD), b"", fl=RST | ACK, opt=b"\1" * 20, frag=24)
time.sleep(0.1)
d = Raw(443, sport=c.p, isn=c.base + 300000)
if d.open(0.5) or d.open():
    d.send(0, BAD)
check("after a reset in fragments the next connection is read too", d.reset() and b"bad.test" not in got(c.p, R4), (control("conns"), result(c.p, 0)))

ports, opened = set(), 0
for i in range(40):             # the end of one and the start of the next at once: often the same entry of the kernel's again
    c = raw_case("ends and starts")
    c.send(0, GOOD)
    c.acked(len(GOOD))
    c.rcv += 1
    d = Raw(443, sport=c.p, isn=c.base + 400000)
    c.send(len(GOOD), fl=RST | ACK)
    d.send(-1, fl=SYN, opt=b"\2\4\5\xb4")
    if d.wait(lambda s, a, f, x: f & SYN, 0.3) or d.open():
        opened += 1
    d.rcv = d.rcv or c.rcv
    ports.add(c.p)
    d.send(0, BAD)
    if b"bad.test" in got(c.p, R4):
        break
time.sleep(0.3)
leaks = sorted(p for p in ports if b"bad.test" in got(p, R4))
check("forty connections each reset and followed at once by another on the same addresses: none unread", not leaks and opened >= 20, (leaks, opened, i))


def waiting():
    """packets in titer's queues, as the kernel counts them"""
    with open("/proc/net/netfilter/nfnetlink_queue") as f:
        return sum(int(x.split()[2]) for x in f if x.split()[0].startswith("2980"))


for i in range(20):
    c = raw_case("reset in the middle of a hello")
    c.send(0, GOOD[:100])
    c.send(100, fl=RST | ACK)
check("a connection reset in the middle of its hello leaves nothing in the queue", wait_for(lambda: waiting() == 0, 8), waiting())

def send6(port, seq, fl, data=b"", ack=0, hops=64, ext=0):
    """a segment from R6 behind ext bytes of IPv6 destination options"""
    s6, d6 = socket.inet_pton(socket.AF_INET6, R6), socket.inet_pton(socket.AF_INET6, S6)
    h = struct.pack(">HHIIBBHHH", port, 443, seq & 0xffffffff, ack & 0xffffffff, 5 << 4, fl, 64000, 0, 0)
    ck = csum(s6 + d6 + struct.pack(">II", 20 + len(data), 6) + h + data)
    opts = bytes([6, ext // 8 - 1, 1, ext - 4]) + b"\0" * (ext - 4) if ext else b""
    x = struct.pack(">IHBB", 6 << 28, len(opts) + 20 + len(data), 60 if opts else 6, hops) + s6 + d6 + opts + h[:16] + struct.pack(">H", ck) + h[18:] + data
    raw.stdin.write(x.hex() + "\n")
    raw.stdin.flush()


lab.server.run("nft", "add", "rule", "inet", "hop", "a", "ip6", "hoplimit", "1", "drop")
for ext in (88, 248):           # a SYN titer read, dead before the server; one behind options that the server reads, whose data starts later
    port, b = 30000 + ext, 5000000
    send6(port, b - 1, SYN, hops=2)
    time.sleep(0.1)
    for _ in range(2):
        send6(port, b - 1 + len(GOOD), SYN, ext=ext)
        time.sleep(0.1)
    send6(port, b, ACK | PSH, GOOD, ack=1)
    time.sleep(0.1)
    send6(port, b + len(GOOD), ACK | PSH, BAD, ack=1)
    time.sleep(0.3)
    check(f"IPv6: a SYN behind {ext} bytes of options starts no unread connection", not conns("kernel").get(port) and got(port, R6) == b"", (control("conns"), got(port, R6)[:50]))

c = raw_case("data after the end")
c.send(0, GOOD[:50], fl=PSH | ACK | FIN, ttl=2)
time.sleep(0.2)
c.send(50, GOOD[50:])
check("data after the client's end of stream does not pass", not c.acked(len(GOOD), 1) and b"good.test" not in c.got(), c.got())

c = Raw(443)
c.send(-1, GOOD, fl=SYN)
x = c.wait(lambda s, a, f, d: f & (SYN | ACK) == SYN | ACK, 3)
check("a SYN with data goes to the listener", x is not None and c.p not in conns(), (x, control("conns")))
c.end()

# ---- rules only a relay can follow -------------------------------------------------------------------------------
p0, a = direct(443, GOOD, id=3)
in_kernel(p0)
write(rules, RULES)
control("reload")
check("a reload that still allows it leaves a connection alone", bool(wait_for(lambda: conns("kernel").get(p0), 2)))
p, a = direct(443, GOOD)
who = [e["who"][0] for e in seen() if e["ev"] == "data"][-1]
check("a rule with a rate limit that may match sends the connection through the relay", a == b"echo:" + GOOD and who == "10.2.0.1" and
      conns().get(p, (0, ""))[1] == "relay", (who, control("conns")))
do("close", id=1)
p, a = direct(443, GOOD, dst=S6)
check("a client it does not name stays in the kernel", a == b"echo:" + GOOD and in_kernel(p), control("conns"))
do("close", id=1)
c = raw_case("a client the relay rule does not name")
c.send(0, GOOD)
check("also over IPv4", c.acked(len(GOOD)) and in_kernel(c.p), control("conns"))
c.end()
write(rules, "client 10.1.0.0/24 -> deny\n" + NO_RELAY)
control("reload")
t = time.monotonic()
gone = wait_for(lambda: p0 not in conns(), 4)
check("a reload that denies it cuts a connection the kernel carries", gone and "rules-changed" in result(p0), result(p0, 0))
check("the client gets a reset", wait_for(lambda: reset_seen(3, 3), 3) and b"late" not in got(p0), got(p0)[-40:])
do("close", id=3)
write(rules, NO_RELAY)
control("reload")

# ---- another table that offloads ------------------------------------------------------------------------------------
p, a = direct(443, GOOD, dst=S6)
check("one released before another table offloads", in_kernel(p), control("conns"))
o2 = do("open", id=2, dst=S6, port=80)
do("send", id=2, d=b"GET / HT".hex())
netlab.sh("nft", "-f", "-", input="table inet other {\n flowtable ft {\n hook ingress priority 0; devices = { c0, s0 }\n }\n chain forward {\n"
          " type filter hook forward priority 0; policy accept;\n meta l4proto { tcp, udp } flow add @ft\n }\n}\n")
check("another table's flowtable: what the kernel carried is cut", wait_for(lambda: p not in conns("kernel"), 3) and " refused " in result(p), (control("conns"), result(p, 0)))
a = do("recv", id=2, t=4)
check("an undecided one is refused", not a["ok"] and got(o2["sport"], C6) == b"", a)
do("close", id=1)
do("close", id=2)
for dst in (S4, S6):            # with a pause: the end of the handshake alone would do to offload it
    o = do("open", id=1, dst=dst, port=443)
    time.sleep(0.2)
    do("send", id=1, d=BAD.hex())
    a = do("recv", id=1, t=4)
    check("a denied name gets nothing through", got(o["sport"]) == b"" and " denied " in result(o["sport"]), (got(o["sport"])[:40], result(o["sport"], 0)))
    do("close", id=1)
p, a = direct(443, GOOD)
check("an allowed one goes through the listener", a == b"echo:" + GOOD and not in_kernel(p, 0.3) and got(p, C4) == b"", (a[:40], control("conns")))
do("close", id=1)
netlab.sh("nft", "delete", "table", "inet", "other")
def again():
    p, a = direct(443, GOOD)
    k = a == b"echo:" + GOOD and in_kernel(p, 0.5)
    do("close", id=1)
    return k
check("the table gone, the kernel carries connections again", wait_for(again, 25), control("conns"))

# ---- titerctl, the limits, the metrics ------------------------------------------------------------------------------
p, a = direct(443, GOOD)
in_kernel(p)
check("titerctl kill cuts it", "closed" in control("kill", str(conns()[p][0])) or p not in conns(), control("conns"))
check("with a reset", reset_seen(1, 3) and " killed " in result(p), result(p, 0))
do("close", id=1)
m = control("metrics")
check("the metrics count them", re.search(r'titer_handover_ended_total\{result="killed"\} 1\b', m) and
      re.search(r'titer_handover_ended_total\{result="denied"\} [1-9]', m) and
      re.search(r'titer_bytes_total\{direction="down",proto="handover"\} [1-9]\d{6}', m), m[-3000:])

def leaves(d, at):
    return {k for n, v in d.items() for k in (leaves(v, f"{at}.{n}") if isinstance(v, dict) else [f"{at}.{n}"])}
with open(os.path.join(ROOT, "docs", "MONITORING.md")) as f:
    cells = [c for x in f if x.startswith("| `handover.") for c in re.findall(r"`(handover\.[^`]+)`", x.split("|")[1])]
keys = {k for c in cells for k in ([c] if "{" not in c else [c.split("{")[0] + x for x in c.split("{")[1].rstrip("}").split(",")])}
st = json.loads(control("stats"))
check("/stats has the keys docs/MONITORING.md names, and no others", keys and leaves(st.get("handover", {}), "handover") == keys, (keys, st.get("handover")))

config("max_connections_per_client 3\nidle_timeout 4s\n")
control("reload")
ps = [direct(443, GOOD, id=10 + i)[0] for i in range(3)]
o = do("open", id=20, dst=S4, port=443)
a = do("send", id=20, d=GOOD.hex()) and do("recv", id=20, t=3) if o["ok"] else o        # the listener's reset may come before the open is over
check("max_connections_per_client counts what the kernel carries", all(in_kernel(p) for p in ps) and not (a["ok"] and a["n"]), (o, a, control("conns")))
do("close", id=20)
for _ in range(3):
    do("send", id=10, d=b"ping".hex())
    do("recv", id=10)
    time.sleep(1.5)
check("idle_timeout cuts an idle one", wait_for(lambda: ps[1] not in conns(), 4) and "idle-timeout" in result(ps[1]), (result(ps[1], 0), control("conns")))
do("send", id=10, d=b"ping".hex())
check("and leaves one with traffic", ps[0] in conns() and do("recv", id=10)["ok"], control("conns"))
for i in range(3):
    do("close", id=10 + i)
config()
control("reload")

# ---- the end of titer ----------------------------------------------------------------------------------------------
p, a = direct(443, GOOD)
in_kernel(p)
o4 = do("open", id=4, dst="10.2.0.3", port=80)
do("send", id=4, d=b"GET / HT".hex())
titer.send_signal(signal.SIGSTOP)
do("send", id=4, d=b"TP/1.1\r\n\r\n".hex())
o = do("open", id=3, dst="10.2.0.3", port=443, t=1.5)
check("a titer that does not answer: nothing passes, new or undecided", not o["ok"] and got(o4["sport"]) == b"", o)
do("close", id=3)
titer.send_signal(signal.SIGCONT)
do("close", id=4)
p3, a = direct(443, GOOD, id=3, dst="10.2.0.3")
check("and once it does it goes on", a == b"echo:" + GOOD, a[:40])
do("close", id=3)
o2 = do("open", id=2, dst=S4, port=443)
do("send", id=2, d=GOOD[:100].hex())
time.sleep(0.2)
check("one undecided when titer is killed", o2["ok"] and result(o2["sport"], 0) == "" and got(o2["sport"]) == b"", result(o2["sport"], 0))
titer.kill()
titer.wait()
os.path.exists(ctl) and os.unlink(ctl)
do("send", id=1, d=b"still".hex())
a = do("recv", id=1, t=3)
check("titer killed: a released connection goes on", a["ok"] and bytes.fromhex(a["d"]) == b"echo:still", a)
o = do("open", id=3, dst=S4, port=443)
check("titer killed: a new one is refused", o.get("e") == "ConnectionRefusedError", o)
do("send", id=2, d=GOOD[100:].hex())
a = do("recv", id=2, t=3)
check("titer killed: an undecided one gets nothing through", not a["ok"] and got(o2["sport"]) == b"", (a, got(o2["sport"]), result(o2["sport"], 0)))
start()
gone = wait_for(lambda: reset_seen(1), 5)
check("titer started again: a connection it does not know is cut", gone)
a = do("recv", id=2, t=5)
check("and the undecided one is refused", a.get("e") == "ConnectionResetError" and got(o2["sport"]) == b"", a)
do("close", id=1)
do("close", id=2)

with open(conf) as f:           # an upgrade may take longer than 2 s on a slow machine
    text = f.read()
write(conf, text.replace("hello_timeout 2s", "hello_timeout 15s"))
control("reload")
p, a = direct(443, GOOD)
in_kernel(p)
c = raw_case("an upgrade in the middle of a hello")
c.send(0, GOOD[:100])
old = titer.pid
control("upgrade")
new = wait_for(lambda: (re.search(r"pid[ =:]+(\d+)", control("status")) or [0, "0"])[1], 5)
wait_for(lambda: titer.poll() is not None, 10)
check("after a binary upgrade the old process ends at once", titer.poll() is not None, open(terr).read()[-1500:])
check("the new one knows the connection", conns("kernel").get(p, (0, 0, ""))[2] == "good.test", control("conns"))
do("send", id=1, d=b"after".hex())
a = do("recv", id=1, t=3)
check("which goes on", a["ok"] and bytes.fromhex(a["d"]) == b"echo:after", a)
c.send(100, GOOD[100:])
check("one in the middle of its hello is decided by the new process", c.acked(len(GOOD)) and c.have(GOOD), result(c.p, 0))
check("no record says that it ended", not logged(p), logged(p))
c.end()
pids = subprocess.run(["pgrep", "-x", "titer"], capture_output=True, text=True).stdout.split()
np = [int(x) for x in pids if os.path.exists(f"/proc/{x}/cmdline") and conf in open(f"/proc/{x}/cmdline").read()]
write(rules, "client 10.1.0.0/24 -> deny\n" + NO_RELAY)
control("reload")
check("and by its rules", wait_for(lambda: p not in conns(), 4) and "rules-changed" in result(p), result(p, 0))
do("close", id=1)
write(rules, NO_RELAY)
control("reload")

p, a = direct(443, GOOD)
in_kernel(p)
for x in np:
    os.kill(x, signal.SIGTERM)
gone = wait_for(lambda: reset_seen(1), 5)
check("a stop cuts what the kernel carries", gone and " stopped " in result(p), result(p, 0))
o = do("open", id=3, dst=S4, port=443)
check("and new connections are refused", o.get("e") == "ConnectionRefusedError", o)
do("close", id=1)

# ---- TPROXY -----------------------------------------------------------------------------------------------------------
wait_for(lambda: not any(os.path.exists(f"/proc/{x}") for x in np), 5)
os.path.exists(ctl) and os.unlink(ctl)
config(mode="tproxy")
r = system("apply")
check("a tproxy listener with handover: the firewall loads", r.returncode == 0, r.stdout + r.stderr)
start()
for dst in (S4, S6):
    p, a = direct(443, GOOD, dst=dst)
    check(f"tproxy {dst}: allowed, in the kernel", a == b"echo:" + GOOD and in_kernel(p), (a[:40], control("conns")))
    do("close", id=1)
    p, a = direct(443, BAD, dst=dst)
    check(f"tproxy {dst}: denied", a == b"ConnectionResetError" and got(p) == b"", a[:40])
    do("close", id=1)
stop()

r = system("undo")
check("undo takes the table back", r.returncode == 0 and "titer" not in subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout,
      r.stdout + r.stderr)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
