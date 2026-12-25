#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""firewall_forward deny, firewall_bypass, firewall_ports all and firewall_quic_ports all, end to end in unprivileged
network namespaces (netlab: a client behind the router that runs titer, a server beyond it).

1. deny with the ports of a usual router (80 443, UDP 443): titer relays HTTP on port 80 (the server sees the
   router's address, the answer comes back); TCP to port 8080 and DNS over TLS (853), UDP to 51820 (WireGuard) and
   to 53 (DNS to an outside resolver), of both families where the server has them, get no answer from the server (a
   reset, an ICMP administratively prohibited) and reach nothing; titer counts each drop per protocol and port
   (titer_forward_dropped_total, /stats "forward_drops") and logs the first of each. Every other protocol passes
   without firewall_bypass: ping of both families is answered, GRE and ESP packets reach the server with the
   client's address, and nothing of them is counted.
2. firewall_bypass tcp/22 udp/5000: those pass by the kernel's forwarding, the server sees the client's own address.
3. firewall_ports all, firewall_quic_ports all (deny kept): TCP to port 8080 of both families is relayed by titer
   (the server sees the router, the access log has the connection), a rule `dst 10.2.0.3/32 -> deny` refuses the
   same port of the other address; UDP to port 5000 (no longer bypassed) goes through the quic listener as a udp
   flow; DNS (UDP 53) is not taken and is dropped; a broadcast datagram to a service of the router itself still
   reaches it (only unicast is taken); tcp/22 stays bypassed.
4. firewall_forward allow with the explicit ports: port 8080 is forwarded directly again; titer system undo removes
   the table, and the client reaches port 8080 with its own address.
5. listeners of IPv4 alone: the apply of deny deletes the connection tracking entries of forwarded flows of both
   families, IPv6 (no listener of that family) included. Where the user namespace maps a second uid: titer runs as
   user titer under deny without a quic or tproxy listener and holds no capability, yet counts the drops; a binary
   upgrade (SIGUSR2) hands the bound NFLOG socket to the new process, which counts on; a titer started with allow
   and reloaded with deny reports titer_forward_drop_log{reason="restart_needed"} 0 and says so in its log.

Decided by what the client and the server observe, titer's metrics and logs.

On FreeBSD (as root, netlab's vnet jails; the router's pf has a main ruleset of its own that calls the anchor titer, and
pflog0): the anchor's rules replace the table inet titer, pflog0 read through bpf(4) replaces NFLOG, the states of pf
(made by datagrams of the client, read with pfctl -ss) replace connection tracking; titer as user titer is checked by
its uid and the descriptor of pflog0 it keeps (FreeBSD has no process capabilities).

On OpenBSD (as root, netlab's routing domains): as on FreeBSD, with the host's own pf as the router's firewall (one pf
for every routing domain, the states of the router's domain read), the anchor of a test build, titer-test (gmake
PF_ANCHOR_TEST=titer-test), the listeners on the addresses divert-to names, the interfaces under their pair(4) names;
the server sees ESP through bpf(4) (the kernel takes ESP itself); titer as a user is the system's _titer (skipped on
a host without it).

usage: tests/integ/test_fw_forward.py [path/to/titer]     (exit 77 = skipped)
proves: F-SYSCHANGE-FORWARD
"""
import atexit, json, os, re, shutil, signal, subprocess, sys, tempfile, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace(more_ids=True)
MORE = bool(os.environ.get("TITER_MORE_IDS"))

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
if " firewall" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout:
    print("SKIP: titer without the feature firewall")
    sys.exit(77)
# with a second uid the work directory must be reachable by it (titer as user titer reads titer.conf at a reload
# and starts its own binary at an upgrade)
# FreeBSD: titer system apply as root trusts titer.conf and the directory of its accepted plans (beside the work
# directory) only below directories that are root's and not writable by others, which /tmp is not: /var/run
FB = netlab.FREEBSD
BSD = not netlab.LINUX
ANCHOR = netlab.openbsd_test_build(TITER)   # OpenBSD: a test build only (exit 77 otherwise); FreeBSD: titer
C0 = netlab.IF["c0"]                        # the router's link to the client (OpenBSD: its pair(4) name)
work = tempfile.mkdtemp(prefix="titer-fwf-", dir=os.environ.get("TITER_TEST_TMP") or
                        ("/var/run" if BSD else "/tmp" if MORE else None))
os.chmod(work, 0o755)
sysroot = work + ".root"
if not BSD:
    os.mkdir(sysroot)
atexit.register(lambda: (subprocess.run(["umount", "-R", sysroot], capture_output=True) if not BSD else None,
                         shutil.rmtree(sysroot, ignore_errors=True), shutil.rmtree(work, ignore_errors=True),
                         shutil.rmtree(work + "-system", ignore_errors=True) if BSD else None))
passed = failed = skipped = 0


def skip(name, why):
    global skipped
    skipped += 1
    print(f"SKIP {name}: {why}", flush=True)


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

# ---- the server: HTTP on 80, a line echo on 8080, 22 and 853, a datagram echo on 51820, 53 and 5000 ---------------
SERVER = r'''
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def conn(c, peer, port):
    try:
        req = c.recv(4096)
        if port == 80:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
        else:
            c.sendall(b"pong %d\n" % port)
        log.write(f"tcp {port} {c.getsockname()[0]} {peer[0]}\n")
    except OSError:
        pass
    c.close()
def tcp(fam, addr, port):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(16)
    while True:
        c, peer = s.accept()
        threading.Thread(target=conn, args=(c, peer, port), daemon=True).start()
def udp(fam, addr, port):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, port))
    while True:
        d, peer = s.recvfrom(2048)
        log.write(f"udp {port} {addr} {peer[0]}\n")
        s.sendto(b"echo " + d, peer)
def raw(proto):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    while True:
        d, peer = s.recvfrom(2048)
        log.write(f"raw {proto} {peer[0]} {d[20:].decode(errors='replace')}\n")
for p in (47, 50):                                      # GRE, ESP
    threading.Thread(target=raw, args=(p,), daemon=True).start()
if sys.platform.startswith("openbsd"):                  # ESP: the kernel takes it (netlab.bpf_ip_watch)
    sys.path.insert(0, sys.argv[3])
    import netlab
    netlab.bpf_ip_watch(sys.argv[2], (50,), lambda p, src, dst, body:
                        log.write(f"raw {p} {src} {body.decode(errors='replace')}\n"))
for fam, addrs in ((socket.AF_INET, ("10.2.0.2", "10.2.0.3")), (socket.AF_INET6, ("fd02::2",))):
    for addr in addrs:
        for p in (80, 8080, 22, 853):
            threading.Thread(target=tcp, args=(fam, addr, p), daemon=True).start()
        for p in (51820, 53, 5000):
            threading.Thread(target=udp, args=(fam, addr, p), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
'''
# a TCP exchange: prints the answer, "reset", "refused", "closed" or "error NAME"
TCP = r'''
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
    s.sendall(b"GET / HTTP/1.1\r\nHost: fwf.test\r\n\r\n" if sys.argv[2] == "80" else b"ping\n")
    b = b""
    while True:
        d = s.recv(4096)
        if not d:
            break
        b += d
    t = b.decode(errors="replace")
    print(t.split("\r\n\r\n", 1)[-1].strip() if t else "closed", flush=True)
except ConnectionResetError:
    print("reset", flush=True)
except ConnectionRefusedError:
    print("refused", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
# a datagram exchange: prints the answer, or "rejected" (an ICMP error came back), or "silent"
UDP = r'''
import errno, socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.5)
s.connect((sys.argv[1], int(sys.argv[2])))
out = "silent"
for _ in range(2):
    try:
        s.send(b"datagram")
        out = s.recv(2048).decode()
        break
    except socket.timeout:
        continue
    except OSError as e:
        out = "rejected " + errno.errorcode.get(e.errno, str(e.errno))
        break
print(out, flush=True)
'''


RAW = r'''
import socket, sys
socket.socket(socket.AF_INET, socket.SOCK_RAW, int(sys.argv[2])).sendto(sys.argv[3].encode(), (sys.argv[1], 0))
'''


def raw_send(addr, proto, text):
    lab.client.run(sys.executable, "-I", "-c", RAW, addr, str(proto), text, check=False)


def tcp(addr, port):
    return lab.client.run(sys.executable, "-I", "-c", TCP, addr, str(port), check=False).stdout.strip()


def udp(addr, port):
    return lab.client.run(sys.executable, "-I", "-c", UDP, addr, str(port), check=False).stdout.strip()


slog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, slog, netlab.IF["s1"],
                os.path.dirname(os.path.abspath(__file__)), stdout=subprocess.PIPE, text=True)
check("the server is ready", srv.stdout.readline().strip() == "ready")


def server_log():
    with open(slog) as fh:
        return fh.read()


def seen(proto, port, dst, peer):
    return f"{proto} {port} {dst} {peer}\n" in server_log()


os.mkdir(os.path.join(work, "state"), 0o755)
shutil.copy(TITER, os.path.join(work, "titer"))
conf = os.path.join(work, "titer.conf")
alog = os.path.join(work, "access.log")
# OpenBSD: the listeners on the addresses divert-to names (netlab)
# and the IPv6 side of "*:299" a listener of its own there
BASE = (netlab.divert_listeners("listen *:299 transparent name=lan\nlisten 0.0.0.0:299 quic name=quic\n", quic=True) +
        ("listen [fd01::1]:299 transparent name=lan6\n" if netlab.OPENBSD else "") +
        "admin 127.0.0.1:9681\nadmin_users none\nuser root\n"
        f"access_log {alog}\nfirewall yes\nfirewall_interfaces {C0}\n")


def write_conf(extra):
    with open(conf, "w") as fh:
        fh.write(BASE + extra)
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


def admin(path):
    try:
        return urllib.request.urlopen("http://127.0.0.1:9681" + path, timeout=5).read().decode()
    except OSError:
        return None


def dropped(m, proto, port=None):
    """titer_forward_dropped_total of proto (and port) in metrics text m, 0 when absent"""
    lab_ = f'proto="{proto}",port="{port}"' if port is not None else f'proto="{proto}"'
    v = re.search(r"^titer_forward_dropped_total\{" + re.escape(lab_) + r"\} (\d+)$", m or "", re.M)
    return int(v.group(1)) if v else 0


errf = os.path.join(work, "titer.err")
titer = None


def start_titer():
    global titer
    if titer and titer.poll() is None:
        titer.terminate()
        titer.wait(10)
    e = open(errf, "a")
    titer = lab.start(None, TITER, "-c", conf, stdout=e, stderr=e)
    up = wait_for(lambda: (netlab.listening(None, 299) if BSD else netlab.sh("ss", "-ltn", check=False).stdout.count(":299 ") >= 1)
                  and admin("/metrics"), 10, 0.2)
    check("titer is up", bool(up), open(errf).read()[-2000:])


def err_text():
    with open(errf) as fh:
        return fh.read()


# ---- 1. deny with the usual ports -------------------------------------------------------------------------------
write_conf("firewall_ports 80 443\nfirewall_quic_ports 443\nfirewall_forward deny\nfirewall_bypass tcp/22 udp/5000\n"
           "default allow\n")
r = system("apply", "-c", conf)
check("titer system apply loads firewall_forward deny", r.returncode == 0, r.stdout + r.stderr)
start_titer()
check("titer binds the NFLOG group of the drops", wait_for(lambda: "the drops are counted" in err_text(), 5),
      err_text()[-2000:])
out = tcp("10.2.0.2", 80)
check("HTTP to 10.2.0.2:80 goes through titer: answered, the server sees the router (10.2.0.1)",
      out == "hello" and seen("tcp", 80, "10.2.0.2", "10.2.0.1"), (out, server_log()))
for addr, port in (("10.2.0.2", 8080), ("fd02::2", 8080), ("10.2.0.2", 853)):
    t0 = time.monotonic()
    out = tcp(addr, port)
    took = time.monotonic() - t0
    check(f"TCP to {addr}:{port} past titer: reset at once, the server gets nothing",
          out in ("reset", "refused") and took < 2.5 and f"tcp {port} {addr} " not in server_log(),
          (out, took, server_log()))
for addr, port in (("10.2.0.2", 51820), ("10.2.0.2", 53), ("fd02::2", 51820)):
    out = udp(addr, port)
    check(f"UDP to {addr}:{port} past titer: an ICMP error back, the server gets nothing",
          out.startswith("rejected") and f"udp {port} {addr} " not in server_log(), (out, server_log()))
ping = shutil.which("ping")
if ping:
    for addr in ("10.2.0.2", "fd02::2"):
        # the first IPv6 echo waits for neighbour discovery on both links (about 2 s here): bounded at 5 s
        # (FreeBSD's ping counts -W in milliseconds, -t is the bound in seconds)
        # (OpenBSD's waits -w seconds, its IPv6 form is ping6)
        pr = lab.client.run(shutil.which("ping6") if netlab.OPENBSD and ":" in addr else ping, "-c", "1",
                            *(("-t", "5") if FB else ("-w", "5") if BSD else ("-W", "5")), addr, check=False)
        check(f"ping {addr} passes under deny without firewall_bypass (only TCP and UDP are refused)",
              pr.returncode == 0, pr.stdout + pr.stderr)
for proto, name in ((47, "GRE"), (50, "ESP")):
    raw_send("10.2.0.2", proto, f"fwf-{name}")
    check(f"{name} (IP protocol {proto}) passes under deny without firewall_bypass: the server gets it from the "
          "client's address", wait_for(lambda: f"raw {proto} 10.1.0.2 fwf-{name}" in server_log(), 3), server_log())
m = wait_for(lambda: (lambda t: t if dropped(t, "udp", 51820) >= 2 else None)(admin("/metrics")), 5, 0.2) or \
    admin("/metrics")
check("titer_forward_drop_log is 1", re.search(r'^titer_forward_drop_log\{reason="counting"\} 1$', m or "", re.M)
      is not None, m)
check("the drops counted per protocol and port: tcp/8080 (both families), tcp/853, udp/53, udp/51820",
      dropped(m, "tcp", 8080) >= 2 and dropped(m, "tcp", 853) >= 1 and dropped(m, "udp", 53) >= 1 and
      dropped(m, "udp", 51820) >= 2, [ln for ln in (m or "").splitlines() if "forward_drop" in ln])
check("nothing counted for ICMP, GRE or ESP (they passed)",
      not re.search(r'^titer_forward_dropped_total\{proto="(icmp|ipv6-icmp|gre|esp)"', m or "", re.M),
      [ln for ln in (m or "").splitlines() if "forward_drop" in ln])
check("nothing counted for the port titer relayed (tcp/80) nor the bypassed ones",
      dropped(m, "tcp", 80) == 0 and dropped(m, "tcp", 22) == 0 and dropped(m, "udp", 5000) == 0)
st = admin("/stats")
try:
    fd = json.loads(st)["forward_drops"]
except (TypeError, ValueError, KeyError):
    fd = None
check("/stats has forward_drops: bound, reason counting, tcp 8080 counted",
      fd is not None and fd["bound"] is True and fd.get("reason") == "counting" and any(e["proto"] == "tcp" and e.get("port") == 8080 and
                                                       e["packets"] >= 2 for e in fd["dropped"]), st)
check("the error log names the first drop of each protocol and port, once",
      err_text().count("firewall_forward deny: dropped tcp 10.1.0.2 -> 10.2.0.2 port 8080") == 1 and
      "firewall_forward deny: dropped udp 10.1.0.2 -> 10.2.0.2 port 53" in err_text(), err_text()[-3000:])

# ---- 2. firewall_bypass ---------------------------------------------------------------------------------------
out = tcp("10.2.0.2", 22)
check("tcp/22 (firewall_bypass) is forwarded directly: answered, the server sees the client (10.1.0.2)",
      out == "pong 22" and seen("tcp", 22, "10.2.0.2", "10.1.0.2"), (out, server_log()))
out = udp("10.2.0.2", 5000)
check("udp/5000 (firewall_bypass) is forwarded directly, the reply comes back",
      out == "echo datagram" and seen("udp", 5000, "10.2.0.2", "10.1.0.2"), (out, server_log()))
out = tcp("fd02::2", 22)
check("... and tcp/22 over IPv6 too", out == "pong 22" and seen("tcp", 22, "fd02::2", "fd01::2"), (out, server_log()))

# ---- 3. firewall_ports all, firewall_quic_ports all -----------------------------------------------------------
rules = os.path.join(work, "titer.rules")
FOREIGN = "10.77.0.10"                       # OpenBSD: an address no host of the lab has (see below)
with open(rules, "w") as fh:
    fh.write("dst 10.2.0.3/32 -> deny\n" + (f"dst {FOREIGN}/32 -> upstream 10.2.0.2:5000\n" if netlab.OPENBSD else ""))
os.chmod(rules, 0o644)
write_conf("firewall_ports all\nfirewall_quic_ports all\nfirewall_forward deny\nfirewall_bypass tcp/22\n"
           f"rules {rules}\ndefault allow\n")
r = system("apply", "-c", conf)
check("apply with firewall_ports all and firewall_quic_ports all", r.returncode == 0, r.stdout + r.stderr)
# a service of the router itself on UDP 6767 of every address: a broadcast datagram of the client must reach it
BCAST_SRV = ("import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
             "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('0.0.0.0', 6767))\n"
             "print('ready', flush=True)\ns.settimeout(5)\ntry:\n d, peer = s.recvfrom(100)\n"
             " print('got ' + peer[0], flush=True)\nexcept OSError:\n print('nothing', flush=True)\n")
netlab.opener(lab, TITER, work, (5000,))     # OpenBSD: the reply sockets of the quic listener's flows, as rc.d starts it
start_titer()                                # before titer
def acc_lines():
    try:
        with open(alog) as fh:
            return fh.read().splitlines()[before_acc:]
    except OSError:
        return []


before_acc = 0
before_acc = len(acc_lines())
out = tcp("10.2.0.2", 8080)
check("TCP to 10.2.0.2:8080 is relayed by titer: answered, the server sees the router",
      out == "pong 8080" and seen("tcp", 8080, "10.2.0.2", "10.2.0.1"), (out, server_log()))
out = tcp("fd02::2", 8080)
check("... over IPv6 too (the server sees fd02::1)", out == "pong 8080" and seen("tcp", 8080, "fd02::2", "fd02::1"),
      (out, server_log()))
out = tcp("10.2.0.3", 8080)
check("the rule dst 10.2.0.3/32 -> deny refuses TCP to 10.2.0.3:8080: the server gets nothing",
      out in ("reset", "closed", "refused") and "tcp 8080 10.2.0.3 " not in server_log(), (out, server_log()))


got = wait_for(lambda: [ln for ln in acc_lines() if "10.2.0.3" in ln or "10.2.0.2" in ln], 5)
check("the access log has both connections to port 8080 with the rule's verdict",
      any(" 10.2.0.2:8080 " in ln and " rule=0 ok " in ln for ln in got or []) and
      any(" 10.2.0.3:8080 " in ln and " rule=1 denied " in ln for ln in got or []), got)
# OpenBSD: the replies of a diverted flow leave by a socket titer-opener binds to the address the client asked for,
# never one of this machine's (the server's addresses are, in its routing domain): the client asks for a foreign
# address, FOREIGN, which the rule sends on to the server
out = udp(FOREIGN if netlab.OPENBSD else "10.2.0.2", 5000)
check("UDP to 10.2.0.2:5000 (no longer bypassed) goes through the quic listener: the server sees the router" +
      (f" (OpenBSD: to {FOREIGN}, the rule's upstream the server)" if netlab.OPENBSD else ""),
      out == "echo datagram" and seen("udp", 5000, "10.2.0.2", "10.2.0.1"), (out, server_log(), err_text()[-1500:]))
m0 = dropped(admin("/metrics"), "udp", 53)
out = udp("10.2.0.2", 53)
check("DNS (UDP 53) to an outside resolver is not taken under deny and is dropped",
      out.startswith("rejected") and "udp 53 10.2.0.2 " not in server_log(), (out, server_log()))
check("... and counted", wait_for(lambda: dropped(admin("/metrics"), "udp", 53) > m0, 5, 0.2))
out = udp("fd02::2", 5000)
check("IPv6 UDP (no quic listener of that family) is dropped by deny",
      out.startswith("rejected") and "udp 5000 fd02::2 " not in server_log(), (out, server_log()))
out = tcp("10.2.0.2", 22)
check("tcp/22 stays bypassed (the client's own address)", out == "pong 22" and
      server_log().count("tcp 22 10.2.0.2 10.1.0.2\n") == 2, (out, server_log()))
bsrv = lab.start(None, sys.executable, "-I", "-c", BCAST_SRV, stdout=subprocess.PIPE, text=True)
bready = bsrv.stdout.readline().strip() == "ready"
lab.client.run(sys.executable, "-I", "-c", "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
               "s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.sendto(b'x', ('10.1.0.255', 6767))",
               check=False)
bout = bsrv.stdout.readline().strip() if bready else "not ready"
check("a broadcast datagram of the client still reaches the router's own service (only unicast is taken)",
      bout == "got 10.1.0.2", bout)

# ---- 4. firewall_forward allow, then undo -----------------------------------------------------------------------
write_conf("firewall_ports 80 443\nfirewall_quic_ports 443\nfirewall_forward allow\ndefault allow\n")
r = system("apply", "-c", conf)
if BSD:
    pfr = netlab.sh("pfctl", "-a", ANCHOR, "-sr").stdout
    check("apply with firewall_forward allow: the anchor has no rule that refuses and logs", r.returncode == 0 and
          "block" in pfr and " log " not in pfr, r.stdout + r.stderr + pfr)
else:
    check("apply with firewall_forward allow", r.returncode == 0 and
          "forward_deny" not in subprocess.run(["nft", "list", "table", "inet", "titer"], capture_output=True,
                                               text=True).stdout, r.stdout + r.stderr)
out = tcp("10.2.0.2", 8080)
check("TCP to port 8080 is forwarded directly again (the server sees 10.1.0.2)",
      out == "pong 8080" and seen("tcp", 8080, "10.2.0.2", "10.1.0.2"), (out, server_log()))
r = system("undo", "-c", conf)
check("titer system undo removes the table inet titer (FreeBSD: empties the anchor titer)", r.returncode == 0 and
      (not netlab.sh("pfctl", "-a", ANCHOR, "-sr").stdout.strip() if BSD else
       subprocess.run(["nft", "list", "table", "inet", "titer"], capture_output=True).returncode != 0),
      r.stdout + r.stderr)
out = udp("10.2.0.2", 51820)
check("after the undo UDP 51820 is forwarded directly", out == "echo datagram" and
      seen("udp", 51820, "10.2.0.2", "10.1.0.2"), (out, server_log()))
titer.terminate()
titer.wait(10)


# ---- 5. a family without a listener; titer as a user: no capability, the socket across an upgrade, a reload -----
def ct_dump():
    """this namespace's connection tracking entries through ctnetlink: (protocol, source, destination, dport);
    FreeBSD: the states of pf that came in on an interface"""
    import ipaddress, socket as so, struct
    if BSD:
        return [({"udp": 17, "tcp": 6}.get(e["proto"], e["proto"]), e["src"], e["dst"], e["dport"] or 0)
                for e in netlab.pf_states() if e["dir"] == "in"]
    s = so.socket(so.AF_NETLINK, so.SOCK_RAW, 12)          # NETLINK_NETFILTER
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
    for seq, fam in ((1, so.AF_INET), (2, so.AF_INET6)):
        s.send(struct.pack("=IHHII", 20, 1 << 8 | 1, 0x301, seq, 0) + struct.pack("=BBH", fam, 0, 0))
        done = False
        while not done:
            buf = s.recv(1 << 16)
            i = 0
            while i + 16 <= len(buf):
                ln, typ = struct.unpack_from("=IH", buf, i)
                if typ in (2, 3) or ln < 16:                 # NLMSG_ERROR, NLMSG_DONE
                    done = True
                    break
                a = attrs(buf[i + 20:i + ln])
                orig = attrs(a.get(1, b""))
                ip, pr = attrs(orig.get(1, b"")), attrs(orig.get(2, b""))
                k = (1, 2) if fam == so.AF_INET else (3, 4)
                if k[0] in ip and 1 in pr:
                    got.append((pr[1][0], str(ipaddress.ip_address(ip[k[0]])), str(ipaddress.ip_address(ip[k[1]])),
                                struct.unpack(">H", pr[3])[0] if 3 in pr else 0))
                i += (ln + 3) & ~3
    s.close()
    return got


def ct_create_udp(src, dst, sport, dport):
    """one connection tracking entry of forwarded UDP (IPCTNL_MSG_CT_NEW), as a flow of a client would make;
    FreeBSD: a datagram of the client from that port (the server echoes it), which pf's `pass all` makes a state of"""
    import socket as so, struct
    if BSD:
        lab.client.run(sys.executable, "-I", "-c", "import socket, sys\ns = socket.socket(socket.AF_INET6 if ':' in "
                       "sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)\ns.bind((sys.argv[1], int(sys.argv[3])))\n"
                       "s.sendto(b'x', (sys.argv[2], int(sys.argv[4])))", src, dst, str(sport), str(dport))
        return wait_for(lambda: (17, src, dst, dport) in ct_dump(), 3)
    v6 = ":" in src
    fam = so.AF_INET6 if v6 else so.AF_INET

    def attr(t, data):
        return struct.pack("=HH", 4 + len(data), t) + data + b"\0" * (-len(data) % 4)

    def tuple_(a, b, sp, dp):
        ip = (attr(3, so.inet_pton(fam, a)) + attr(4, so.inet_pton(fam, b)) if v6 else
              attr(1, so.inet_pton(fam, a)) + attr(2, so.inet_pton(fam, b)))
        pr = attr(1, b"\x11") + attr(2, struct.pack(">H", sp)) + attr(3, struct.pack(">H", dp))
        return attr(1 | 0x8000, ip) + attr(2 | 0x8000, pr)
    s = so.socket(so.AF_NETLINK, so.SOCK_RAW, 12)
    s.settimeout(5)
    body = (attr(1 | 0x8000, tuple_(src, dst, sport, dport)) + attr(2 | 0x8000, tuple_(dst, src, dport, sport)) +
            attr(7, struct.pack(">I", 300)))
    msg = struct.pack("=BBH", fam, 0, 0) + body
    s.send(struct.pack("=IHHII", 16 + len(msg), 1 << 8 | 0, 0x1 | 0x4 | 0x400 | 0x200, 77, 0) + msg)
    b = s.recv(1 << 16)
    s.close()
    rc = struct.unpack_from("=IHHIIi", b, 0)[5] if len(b) >= 20 else None  # NLMSG_ERROR: the header, then the errno
    if rc:
        print("ct_create", src, dst, rc, flush=True)
    return rc == 0


TUSER = "_titer" if netlab.OPENBSD else "titer"     # the service user of the packages
V4ONLY = (netlab.divert_listeners("listen 0.0.0.0:299 transparent name=lan\n") + "admin 127.0.0.1:9681\nadmin_users none\n"
          f"firewall yes\nfirewall_interfaces {C0}\nfirewall_ports 80 443\ndefault allow\ndrain_timeout 0\n")
# a client behind another router of the LAN, IPv6: its address (fd09::2) is in no network of the router's interfaces;
# the router reaches it through c0 (a route by the client), so its flows come from the LAN and deny refuses them
if netlab.LINUX:
    netlab.sh("ip", "-6", "route", "add", "fd09::/64", "via", "fd01::2", "dev", "c0")
else:
    netlab.local_addr(lab.client, "fd09::2")
    if FB:
        netlab.sh("route", "-q", "add", "-inet6", "-net", "fd09::/64", "fd01::2")
    else:                                   # OpenBSD: the router's routing domain
        netlab.sh("route", "-T", str(netlab.router_rdomain()), "-qn", "add", "-inet6", "fd09::/64", "fd01::2")
FLOWS = (("fd01::2", "fd02::2", 40001, 51820), ("10.1.0.2", "10.2.0.2", 40002, 51820),
         ("fd09::2", "fd02::2", 40003, 51820))
made = all(ct_create_udp(*f) for f in FLOWS)
check("connection tracking (FreeBSD: pf's states) holds a forwarded UDP flow of each family (to port 51820), and one "
      "of a client behind another router of the LAN (fd09::2)", made and
      all((17, f[0], f[1], f[3]) in ct_dump() for f in FLOWS), ct_dump())
with open(conf, "w") as fh:
    fh.write(V4ONLY + "firewall_forward deny\nuser " + (TUSER if MORE else "root") + "\n")
r = system("apply", "-c", conf)
left = ct_dump()
check("apply of deny with listeners of IPv4 alone: the IPv6 flow's entry is deleted (deny drops it; no listener of "
      "that family)", r.returncode == 0 and (17, "fd01::2", "fd02::2", 51820) not in left, (r.stdout, r.stderr, left))
check("... and the IPv4 flow's", (17, "10.1.0.2", "10.2.0.2", 51820) not in left, left)
check("... and the IPv6 flow of the client behind another router of the LAN (fd09::2: the route to it leaves by c0)",
      (17, "fd09::2", "fd02::2", 51820) not in left, left)

if BSD:                                    # the host's own user (FreeBSD: titer, the jail shares /etc/passwd;
    import pwd                             # OpenBSD: _titer, the routing domains share the host's)
    try:
        TUID = str(pwd.getpwnam(TUSER).pw_uid)
    except KeyError:
        MORE = False
if not MORE:
    print("skip titer as a user (capabilities, upgrade, reload): " +
          (f"no user {TUSER} on this host" if BSD else "the user namespace maps no second uid"), flush=True)
else:
    if not BSD:
        TUID = "1000"
        for name, text in (("passwd", "root:x:0:0::/root:/bin/sh\ntiter:x:1000:1000::/:/bin/false\n"),
                           ("group", "root:x:0:\ntiter:x:1000:\n")):
            path = os.path.join(work, name)
            with open(path, "w") as fh:
                fh.write(text)
            os.chmod(path, 0o644)
            netlab.sh("mount", "--bind", path, f"/etc/{name}")
    UBIN = os.path.join(work, "titer")
    open(errf, "w").close()

    def status(pid):
        out = {}
        if BSD:                            # no capabilities: the user ids of the process
            out["Uid"] = netlab.sh("ps", "-o", "uid=", "-o", "ruid=", "-o", "svuid=", "-p", str(pid)).stdout.split()
            return out
        for line in open(f"/proc/{pid}/status"):
            k, _, v = line.partition(":")
            if k in ("Uid", "CapEff", "CapPrm", "CapAmb"):
                out[k] = v.split() if k == "Uid" else int(v, 16)
        return out

    def start_user():
        e = open(errf, "a")
        if BSD:                 # a binary upgrade needs titer-supervise, as the rc.d service starts titer
            p = netlab.Supervised(lab.start(None, *netlab.supervisor(UBIN, work), "-c", conf, stdout=e, stderr=e))
        else:
            p = lab.start(None, UBIN, "-c", conf, stdout=e, stderr=e)
        ok = wait_for(lambda: admin("/metrics"), 10, 0.2)
        check("titer starts as user titer", bool(ok) and p.poll() is None, err_text()[-1500:])
        return p

    up = start_user()
    st = status(up.pid)
    if BSD:
        check("under deny titer runs as user titer (user id, real user id, saved user id)",
              st["Uid"] == [TUID] * 3, st)
        skip("titer keeps no capability (CapEff, CapPrm, CapAmb 0)",
             "the BSDs have no process capabilities; it is the pflog0 descriptor, opened as root, that titer keeps "
             "across the user switch (below: it counts the drops)")
    else:
        check("under deny without a quic or tproxy listener titer keeps no capability (CapEff, CapPrm, CapAmb 0)",
              st["Uid"] == [TUID] * 4 and st["CapEff"] == st["CapPrm"] == st["CapAmb"] == 0, st)
    m = admin("/metrics") or ""
    check("... and counts the drops all the same (the group bound at the start)",
          re.search(r'^titer_forward_drop_log\{reason="counting"\} 1$', m, re.M) is not None,
          [ln for ln in m.splitlines() if "forward_drop" in ln])
    out = tcp("10.2.0.2", 8080)
    m = wait_for(lambda: (lambda t: t if dropped(t, "tcp", 8080) >= 1 else None)(admin("/metrics")), 5, 0.2)
    check("a drop of tcp/8080 is counted", out in ("reset", "refused") and m is not None, (out, err_text()[-800:]))
    mark = len(err_text())
    os.kill(up.pid, signal.SIGUSR2)
    new = wait_for(lambda: re.search(r"upgrade: the new titer \(pid (\d+)\) serves", err_text()[mark:]), 15, 0.1)
    check("SIGUSR2: a new titer serves", new is not None, err_text()[-2500:])
    if new:
        npid = int(new.group(1))
        gone = wait_for(lambda: up.poll() is not None, 10, 0.1)
        check("... the titer before exits", gone)
        st = status(npid)
        if BSD:
            check("... the new titer runs as user titer", st["Uid"] == [TUID] * 3, st)
        else:
            check("... the new titer took the bound socket over",
                  "the drops are counted (NFLOG group 29801, taken over from the titer before)" in err_text()[mark:],
                  err_text()[mark:][-1500:])
            check("... and holds no capability either", st["CapEff"] == st["CapPrm"] == st["CapAmb"] == 0, st)
        m = admin("/metrics") or ""
        check("... titer_forward_drop_log{reason=\"counting\"} 1 in the new titer",
              re.search(r'^titer_forward_drop_log\{reason="counting"\} 1$', m, re.M) is not None,
              [ln for ln in m.splitlines() if "forward_drop" in ln])
        out = tcp("10.2.0.2", 8081)
        out2 = tcp("fd02::2", 8081)
        m = wait_for(lambda: (lambda t: t if dropped(t, "tcp", 8081) >= 2 else None)(admin("/metrics")), 5, 0.2)
        check("... and counts the drops after the upgrade (tcp/8081 of both families)", m is not None,
              (out, out2, [ln for ln in (admin("/metrics") or "").splitlines() if "forward_drop" in ln]))
        os.kill(npid, signal.SIGTERM)
        wait_for(lambda: not netlab.alive(npid), 10, 0.1)
    # started with allow, reloaded with deny: nothing bound, no capability to bind it now
    with open(conf, "w") as fh:
        fh.write(V4ONLY + f"firewall_forward allow\nuser {TUSER}\n")
    wait_for(lambda: admin("/metrics") is None, 5, 0.1)
    up = start_user()
    mark = len(err_text())
    with open(conf, "w") as fh:
        fh.write(V4ONLY + f"firewall_forward deny\nuser {TUSER}\n")
    os.kill(up.pid, signal.SIGHUP)
    m = wait_for(lambda: (lambda t: t if t and 'titer_forward_drop_log{reason="restart_needed"} 0' in t else None)(
        admin("/metrics")), 8, 0.2)
    check("a reload that turns deny on: titer_forward_drop_log{reason=\"restart_needed\"} 0", m is not None,
          ([ln for ln in (admin("/metrics") or "").splitlines() if "forward_drop" in ln], err_text()[mark:][-800:]))
    st = admin("/stats")
    try:
        fd = json.loads(st)["forward_drops"]
    except (TypeError, ValueError, KeyError):
        fd = None
    check("... /stats forward_drops: bound false, reason restart_needed",
          fd is not None and fd["bound"] is False and fd.get("reason") == "restart_needed", st)
    check("... and the error log says the drops are enforced but not counted until titer restarts",
          "the drops are enforced but not counted until titer restarts" in err_text()[mark:], err_text()[mark:][-800:])
    os.kill(up.pid, signal.SIGTERM)
    up.wait(10)
system("undo", "-c", conf)

print(f"test_fw_forward: {passed} passed, {failed} failed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
