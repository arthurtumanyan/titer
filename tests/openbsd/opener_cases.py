# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The requests of tests/openbsd/test_opener.sh to titer-opener, written from the record layout of
titer-opener(8) and src/opener.h's layout table (not from src/opener.c). Prints one 'ok'/'FAIL' line per check.
opener_cases.py SOCK user|other|root|idle|slots"""
import array
import errno
import ipaddress
import os
import socket
import struct
import sys
import time

SOCK, MODE = sys.argv[1], sys.argv[2]
failed = 0


def check(name, cond):
    global failed
    print(("ok   " if cond else "FAIL ") + name, flush=True)
    failed += 0 if cond else 1


def conn():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(2)
    s.connect(SOCK)
    return s


def addr(a):
    ip = ipaddress.ip_address(a)
    return (4 if ip.version == 4 else 6), ip.packed.ljust(16, b"\0")


def req(op, local=None, lport=0, peer=None, pport=0, rid=7, fam=None):
    f, la = addr(local) if local else (0, bytes(16))
    _, pa = addr(peer) if peer else (0, bytes(16))
    return b"TOP1" + struct.pack(">HBBI", op, fam if fam is not None else f, 0, rid) + la + \
        struct.pack(">H", lport) + pa + struct.pack(">H", pport)


def reply(s):
    """(op, id, error, version, nports, fd or None); None when the connection was closed"""
    fds = array.array("i")
    try:
        msg, anc, flags, _ = s.recvmsg(64, socket.CMSG_SPACE(4 * fds.itemsize))
    except (ConnectionResetError, socket.timeout):
        return None
    if not msg:
        return None
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
    if len(msg) != 20 or msg[:4] != b"TOR1":
        return ("bad", msg)
    op, _, rid, err, ver, nports = struct.unpack(">HHIiBB", msg[4:18])
    return op, rid, err, ver, nports, (list(fds) or None)


def hello(s):
    s.send(req(3))
    r = reply(s)
    ports = s.recv(64) if r and r[2] == 0 else b""
    return r, ports


def closed(s):
    try:
        s.settimeout(2)
        return s.recv(64) == b""
    except (ConnectionResetError, BrokenPipeError):
        return True
    except socket.timeout:
        return False


def udp(s, local, lport, peer, pport, rid=9):
    s.send(req(1, local, lport, peer, pport, rid))
    return reply(s)


if MODE == "user":
    s = conn()
    r, ports = hello(s)
    check("HELLO: version 1, the ports of -p (443, 8443) in the record after it",
          r and r[0] == 3 and r[2] == 0 and r[3] == 1 and r[4] == 2 and
          ports == struct.pack(">HH", 443, 8443) + bytes(12))
    r = udp(s, "192.0.2.10", 443, "10.99.1.2", 5555, rid=0x01020304)
    ok = r and r[2] == 0 and r[1] == 0x01020304 and r[5] and len(r[5]) == 1
    if ok:
        u = socket.socket(fileno=r[5][0])
        ok = u.type == socket.SOCK_DGRAM and u.getsockname() == ("192.0.2.10", 443) and \
            u.getpeername() == ("10.99.1.2", 5555)
        ok = ok and not (os.get_blocking(u.fileno()))
        u.close()
    check("UDP_REPLY of a foreign address: one non-blocking UDP socket bound to 192.0.2.10:443, connected to the "
          "client, the request id echoed", bool(ok))
    r = udp(s, "2001:db8::10", 443, "fd99:1::2", 5555)
    ok = r and r[2] == 0 and r[5]
    if ok:
        u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, fileno=r[5][0])
        ok = u.getsockname()[:2] == ("2001:db8::10", 443) and u.getpeername()[:2] == ("fd99:1::2", 5555)
        u.close()
    check("UDP_REPLY over IPv6 (2001:db8::10 port 443)", bool(ok))
    for local, why in (("10.99.1.1", "an address of this machine (pair0)"),
                       ("10.1.0.1", "an address of this machine in another rdomain (200)"),
                       ("10.99.1.255", "pair0's broadcast"), ("255.255.255.255", "the limited broadcast"),
                       ("127.0.0.1", "loopback"), ("0.0.0.5", "0/8"), ("224.0.0.1", "multicast"),
                       ("240.0.0.1", "240/4"), ("169.254.1.1", "link-local"),
                       ("198.51.100.7", "a prefix of -x (198.51.100.0/24)"), ("fe80::1", "IPv6 link-local"),
                       ("fec0::1", "IPv6 site-local"), ("::ffff:192.0.2.1", "IPv4-mapped"), ("::1", "IPv6 loopback"),
                       ("fd99:1::1", "this machine's IPv6 address (pair0)")):
        peer = "fd99:1::2" if ":" in local else "10.99.1.2"
        r = udp(s, local, 443, peer, 5555)
        check("refused (EADDRNOTAVAIL, no descriptor): %s %s" % (local, why),
              r and r[2] == errno.EADDRNOTAVAIL and not r[5])
    r = udp(s, "192.0.2.10", 53, "10.99.1.2", 5555)
    check("a port not in -p (53): EACCES", r and r[2] == errno.EACCES and not r[5])
    for peer, why in (("0.0.0.0", "unspecified"), ("127.0.0.1", "loopback"), ("10.99.1.1", "this machine (pair0)"),
                      ("224.0.0.1", "multicast")):
        r = udp(s, "192.0.2.10", 443, peer, 5555)
        check("peer %s (%s): EINVAL" % (peer, why), r and r[2] == errno.EINVAL and not r[5])
    for peer, why in (("::1", "loopback"), ("fe80::1", "link-local"), ("::ffff:10.99.1.2", "IPv4-mapped"),
                      ("fd99:1::1", "this machine (pair0)")):
        r = udp(s, "2001:db8::10", 443, peer, 5555)
        check("peer %s (%s): EINVAL" % (peer, why), r and r[2] == errno.EINVAL and not r[5])
    r = udp(s, "192.0.2.10", 443, "10.99.1.2", 0)
    check("peer port 0: EINVAL", r and r[2] == errno.EINVAL)
    # a request that carries a descriptor: the opener reads it without a control buffer and goes on
    fd = os.open("/dev/null", os.O_RDONLY)
    s.sendmsg([req(1, "192.0.2.11", 443, "10.99.1.2", 5555)],
              [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
    os.close(fd)
    r = reply(s)
    check("a request carrying a descriptor: served, the opener goes on", r and r[2] == 0 and r[5])
    if r and r[5]:
        os.close(r[5][0])
    # the rate: 2048 at once, then 1024 a second: never more served than that allows; refusals whenever the opener
    # answers faster than the rate refills
    errs = []
    t0 = time.monotonic()
    for i in range(5000):
        r = udp(s, "192.0.2.12", 443, "10.99.1.2", 1024 + i)
        if r is None:
            break
        errs.append(r[2])
        if r[5]:
            os.close(r[5][0])
    took = time.monotonic() - t0
    bound = 2048 + 1024 * took
    served = errs.count(0)
    check("the rate: at most 2048 + 1024 a second served (%d in %.2f s, bound %d; EAGAIN %d)" %
          (served, took, bound, errs.count(errno.EAGAIN)),
          len(errs) == 5000 and served <= bound + 16 and (bound + 16 >= 5000 or errs.count(errno.EAGAIN) > 0) and
          served + errs.count(errno.EAGAIN) == 5000)
    time.sleep(1.2)
    r = udp(s, "192.0.2.12", 443, "10.99.1.2", 4000)
    check("the rate recovered after a second", r and r[2] == 0)
    if r and r[5]:
        os.close(r[5][0])
    # malformed records close the connection; the opener goes on
    for name, rec in (("a record of 100 bytes", req(1, "192.0.2.10", 443, "10.99.1.2", 5555) + bytes(52)),
                      ("another magic", b"XOP1" + req(3)[4:]),
                      ("an unknown op", req(2, "192.0.2.10", 443, "10.99.1.2", 5555)),
                      ("family 5", req(1, "192.0.2.10", 443, "10.99.1.2", 5555, fam=5)),
                      ("an IPv4 address with bytes past the fourth",
                       req(1, "192.0.2.10", 443, "10.99.1.2", 5555)[:20] + b"\1" + req(1, "192.0.2.10", 443, "10.99.1.2", 5555)[21:]),
                      ("HELLO with an address", req(3, "192.0.2.10", 443, fam=0))):
        t = conn()
        if not name.startswith("HELLO"):
            hello(t)
        t.send(rec)
        r = reply(t)
        check("%s: EINVAL and the connection closed" % name, r and r[2] == errno.EINVAL and closed(t))
        t.close()
    t = conn()
    t.send(req(1, "192.0.2.10", 443, "10.99.1.2", 5555))
    r = reply(t)
    check("a request before HELLO: EINVAL and closed", r and r[2] == errno.EINVAL and closed(t))
    r, _ = hello(conn())
    check("the opener still serves after them", r and r[2] == 0)
elif MODE == "reconnect":
    s = conn()
    hello(s)
    r = udp(s, "192.0.2.10", 443, "10.99.1.2", 5555)
    u = socket.socket(fileno=r[5][0])
    u.connect(("10.99.1.2", 6001))
    here = u.getsockname()
    check("connected again, the socket is bound to this machine's address, port 443 (%s:%d)" % here[:2],
          here == ("10.99.1.1", 443))
    try:
        u.send(b"out"); sent = "sent"
    except OSError as e:
        sent = e.strerror
    check("the guard refuses what it sends (%s)" % sent, sent == "Permission denied")
    u.settimeout(2.5)
    try:
        d = u.recv(64); got = repr(d)
    except OSError:
        got = "nothing"
    check("the guard refuses what reaches it from the peer (%s)" % got, got == "nothing")
elif MODE == "xtwice":
    s = conn()
    hello(s)
    for local in ("10.77.0.10", "192.0.2.10"):
        r = udp(s, local, 443, "10.99.1.2", 5555)
        check("two -x: %s (in one of them) refused" % local, r and r[2] == errno.EADDRNOTAVAIL and not r[5])
elif MODE == "idle":
    t = conn()
    time.sleep(1.6)
    check("a connection without HELLO within 1 s is closed", closed(t))
elif MODE == "slots":
    a, b = conn(), conn()
    hello(a)
    time.sleep(0.2)
    hello(b)
    c = conn()
    r, _ = hello(c)
    check("-n 2: a third connection is served", r and r[2] == 0)
    check("the connection idle longest was closed for it", closed(a))
    b.send(req(3))
    check("the other one is still served", reply(b) is not None)
elif MODE == "other":
    try:
        t = conn()
        t.send(req(3))
        check("a connection of another user: closed without a reply", reply(t) is None)
    except OSError as e:
        check("a connection of another user: refused (%s)" % e.strerror, True)
elif MODE == "root":
    r, _ = hello(conn())
    check("a connection of root (titer without user): served", r and r[2] == 0)
sys.exit(1 if failed else 0)
