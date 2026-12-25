#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A name's other addresses after a CONNECT (proxy and socks listeners) whose tunnel's first bytes decide: the
tunnel goes only to addresses that the rules decide the same way with those bytes, and it is decided with the
address the connection made for the CONNECT reached. IPv4 on loopback only, in a network and mount namespace of
its own (an /etc/hosts of the test's; on FreeBSD, as root, the router's vnet jail of tests/integ/netlab.py, whose
loopback has 127.0.0.2 to 127.0.0.255, and the host's /etc/hosts replaced for the run): evil.test and ok.test have
127.0.0.2 first, where nothing listens, then 127.0.0.3 (the address the rules deny) and 127.0.0.4.

usage: tests/integ/test_connect_alternates.py [path/to/titer]     (exit 77 = skipped)
proves: F-RULE-DST
"""
import os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

if not netlab.LINUX:
    netlab.reexec_in_namespace()                # the BSD lab's router, where this test goes on (as root)
elif os.environ.get("TITER_ALT_NS") != "1":
    NS = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private"]
    if shutil.which("unshare") is None or subprocess.run(NS + ["true"], stderr=subprocess.DEVNULL).returncode != 0:
        print("SKIP: no user, network and mount namespaces (unshare)")
        sys.exit(77)
    sys.exit(subprocess.run(NS + [sys.executable, "-I", os.path.abspath(__file__), TITER],
                            env=dict(os.environ, TITER_ALT_NS="1")).returncode)

netlab.lo_up()
work = tempfile.mkdtemp(prefix="titer-alt-")
hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n127.0.0.2 evil.test\n127.0.0.3 evil.test\n"
                       "127.0.0.2 ok.test\n127.0.0.4 ok.test\n")
netlab.etc_file(hosts, "/etc/hosts")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    passed += bool(ok)
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" {detail}"), flush=True)


got = {"127.0.0.3": b"", "127.0.0.4": b""}


def serve(addr):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, 8443))
    srv.listen(16)
    while True:
        s, _ = srv.accept()
        s.settimeout(2)
        try:
            d = s.recv(4096)
            got[addr] += d
            if d:
                s.sendall(b"SECRET-FROM-" + addr.encode())
        except OSError:
            pass
        s.close()


for a in got:
    threading.Thread(target=serve, args=(a,), daemon=True).start()


def hello(name):
    n = name.encode()
    e = struct.pack(">HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(e)) + e
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def tunnel(s, ok, name):
    out = b""
    if ok:
        s.sendall(hello(name))
        s.settimeout(3)
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                out += d
        except OSError:
            pass
    s.close()
    return out


def connect(port, name):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(f"CONNECT {name}:8443 HTTP/1.1\r\nHost: {name}:8443\r\n\r\n".encode())
    return tunnel(s, s.recv(4096).startswith(b"HTTP/1.1 200"), name)


def socks(port, name):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name.encode() + (8443).to_bytes(2, "big"))
    return tunnel(s, s.recv(10)[:2] == b"\x05\x00", name)


def start(tag, rules, listens):
    open(os.path.join(work, f"{tag}.rules"), "w").write(rules)
    conf = os.path.join(work, f"{tag}.conf")
    open(conf, "w").write(listens + f"rules {work}/{tag}.rules\naccess_log {work}/{tag}.log\n"
                          "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
    t = subprocess.Popen([TITER, "-c", conf], stderr=open(os.path.join(work, f"{tag}.err"), "w"))
    for port in [int(l.split()[1].split(":")[1]) for l in listens.splitlines()]:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
    return t


def log(tag, name):
    time.sleep(0.2)
    return [l for l in open(os.path.join(work, f"{tag}.log")).read().splitlines() if f" {name} " in l]


# A: the address is denied by a rule of its own; the CONNECT is decided by the tunnel's first bytes (proto tls)
ta = start("a", "dst 127.0.0.3/32 -> deny\nproto tls -> allow\n* -> deny\n",
           "listen 127.0.0.1:3910 proxy name=px\nlisten 127.0.0.1:3911 socks name=sx\n")
out = connect(3910, "evil.test")
check("CONNECT to a name whose first address does not answer: its next address, which the rules deny, is not tried",
      b"SECRET" not in out and not got["127.0.0.3"] and any(" connect-failed " in l for l in log("a", "evil.test")),
      (out, log("a", "evil.test")))
out = socks(3911, "evil.test")
check("SOCKS5 to that name: the denied address is not tried either",
      b"SECRET" not in out and not got["127.0.0.3"], (out, log("a", "evil.test")))
out = connect(3910, "ok.test")
check("CONNECT to a name whose next address the rules allow: the tunnel goes there",
      out == b"SECRET-FROM-127.0.0.4", (out, log("a", "ok.test")))
ta.terminate()
ta.wait(5)

# B: the address is denied only for TLS; the connection made for the CONNECT reached the second address
tb = start("b", "dst 127.0.0.3/32 proto tls -> deny\n* -> allow\n", "listen 127.0.0.1:3912 proxy name=pb\n")
out = connect(3912, "evil.test")
check("CONNECT whose early connection reached the name's second address: the tunnel is decided with that address",
      b"SECRET" not in out and not got["127.0.0.3"] and
      any(" 127.0.0.3:8443 evil.test tls rule=1 denied " in l for l in log("b", "evil.test")),
      (out, log("b", "evil.test")))
got["127.0.0.4"] = b""
out = connect(3912, "ok.test")
check("CONNECT whose early connection reached an allowed second address: it carries the tunnel",
      out == b"SECRET-FROM-127.0.0.4" and got["127.0.0.4"].startswith(b"\x16\x03\x01"), (out, log("b", "ok.test")))
tb.terminate()
tb.wait(5)

# C: the server closes the early connection after the tunnel was decided with the address that connection
# reached and before the decision is carried out. The close is made to fall between the two by a preload that
# answers the second one-byte peek on the connection to 127.0.0.3 with an end of stream (the first is the
# server's real answer): titer then must not connect anew to the name's first address, which the decision
# never saw (127.0.0.2, listening by then, and denied for TLS).
SHIM = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
static int peeks;
static ssize_t fake(int fd, size_t n, int flags)
{
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    if (n != 1 || (flags & (MSG_PEEK | MSG_DONTWAIT)) != (MSG_PEEK | MSG_DONTWAIT) ||
        getpeername(fd, (struct sockaddr *)&a, &al) != 0 || a.sin_family != AF_INET ||
        a.sin_addr.s_addr != htonl(0x7f000003) || ntohs(a.sin_port) != 8443)
        return -2;
    return ++peeks == 2 ? 0 : -2;
}
ssize_t recv(int fd, void *b, size_t n, int flags)
{
    static ssize_t (*real)(int, void *, size_t, int);
    if (!real)
        real = (ssize_t (*)(int, void *, size_t, int))dlsym(RTLD_NEXT, "recv");
    ssize_t r = fake(fd, n, flags);
    return r == -2 ? real(fd, b, n, flags) : r;
}
ssize_t __recv_chk(int fd, void *b, size_t n, size_t bl, int flags)
{
    (void)bl;
    return recv(fd, b, n, flags);
}
"""
shim_c = os.path.join(work, "peekshim.c")
shim_so = os.path.join(work, "peekshim.so")
open(shim_c, "w").write(SHIM)
cc = subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-o", shim_so, shim_c, *(["-ldl"] if sys.platform.startswith("linux") else [])], capture_output=True, text=True)
if cc.returncode != 0:
    print("SKIP: no C compiler for the peek preload: " + cc.stderr[-200:])
else:
    got2 = []

    def serve2():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.2", 8443))
        srv.listen(4)
        while True:
            s, _ = srv.accept()
            s.settimeout(2)
            try:
                d = s.recv(4096)
                got2.append(d)
                if d:
                    s.sendall(b"SECRET-FROM-127.0.0.2")
            except OSError:
                pass
            s.close()

    open(os.path.join(work, "c.rules"), "w").write("dst 127.0.0.2/32 proto tls -> deny\n* -> allow\n")
    conf = os.path.join(work, "c.conf")
    open(conf, "w").write("listen 127.0.0.1:3913 proxy name=pc\n" + f"rules {work}/c.rules\naccess_log {work}/c.log\n"
                          "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n")
    tc = subprocess.Popen([TITER, "-c", conf], stderr=open(os.path.join(work, "c.err"), "w"),
                          env=dict(os.environ, LD_PRELOAD=shim_so))
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", 3913), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    got["127.0.0.3"] = b""
    s = socket.create_connection(("127.0.0.1", 3913), 3)
    s.sendall(b"CONNECT evil.test:8443 HTTP/1.1\r\nHost: evil.test:8443\r\n\r\n")
    answered = s.recv(4096).startswith(b"HTTP/1.1 200")
    threading.Thread(target=serve2, daemon=True).start()      # the first address answers from now on
    time.sleep(0.2)
    out = tunnel(s, answered, "evil.test")
    check("CONNECT whose early connection the server closes between the decision and its use: no new connection "
          "to an address the decision did not see",
          answered and not got2 and b"SECRET-FROM-127.0.0.2" not in out, (answered, out, got2, log("c", "evil.test")))
    tc.terminate()
    tc.wait(5)

# D: the tunnel's first bytes decide a rule with an upstream. Nothing listens on the upstream:
# the failed attempt must end the connection and never fall back to the name's next address (127.0.0.3, which a
# rule of its own denies and which no rule with the upstream ever decided).
td = start("d", "dst 127.0.0.3/32 -> deny\nproto tls -> upstream 127.0.0.9:8443\n* -> deny\n",
           "listen 127.0.0.1:3914 proxy name=pd\nlisten 127.0.0.1:3915 socks name=sd\n")
got["127.0.0.3"] = b""
out = connect(3914, "evil.test")
check("CONNECT decided by its tunnel's first bytes to an upstream that refuses: no direct connection to the "
      "name's other address",
      b"SECRET" not in out and not got["127.0.0.3"] and
      any(" connect-failed " in l and "127.0.0.3" not in l for l in log("d", "evil.test")),
      (out, got["127.0.0.3"][:16], log("d", "evil.test")))
got["127.0.0.3"] = b""
out = socks(3915, "evil.test")
check("SOCKS5 to that name with the same rules: no direct connection to the name's other address either",
      b"SECRET" not in out and not got["127.0.0.3"], (out, got["127.0.0.3"][:16], log("d", "evil.test")))
td.terminate()
td.wait(5)

print(f"test_connect_alternates: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
