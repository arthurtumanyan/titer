#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A DNS server for the lab, on UDP and TCP port 53 of one address. Every query is logged as one
JSON line (proto, source address and port, ID, name, type) before it is answered:

  silent.test     no answer at all
  big.test        over UDP an empty answer with TC set; over TCP 40 A records
  spoof.test      (UDP) first a reply with another ID, then one for another name, then the real one
  refused.test, refused.xyz   REFUSED
  slowtcp.test    (TCP) the reply in pieces: the length, 2 bytes, then the rest, 0.2 s apart
  huge.test       (TCP) 4000 A records, about 64 KB
  closetcp.test   (TCP) the connection closed without an answer
  empty.test      (UDP) first an empty datagram, then the real answer
  slow.test       the usual answer, 1 s late
  use-application-dns.net  A 192.0.2.53 (a public address, as the real name has none: Firefox's DNS-over-HTTPS
                  canary that resolves, chapter 9)
  anything else   A ADDR (10.2.0.2 for an IPv6 ADDR; AAAA fd02::2), TTL 300

usage: dnsserver.py ADDR LOGFILE [--silent] [--hosts FILE]    (--silent: logs, answers nothing)

--hosts FILE: a name of that hosts file gets its IPv4 addresses from it and no AAAA record (an empty answer), as a
resolver ends a lookup with what the hosts file has (glibc's "hosts: files dns"); OpenBSD's resolver takes each
address family from the first source that has it, and would take the AAAA of this server for such a name
"""
import json, selectors, socket, struct, sys, threading, time

addr, logf = sys.argv[1], sys.argv[2]
silent = "--silent" in sys.argv[3:]
HOSTS = {}
if "--hosts" in sys.argv[3:]:
    for line in open(sys.argv[sys.argv.index("--hosts") + 1]):
        w = line.split("#")[0].split()
        if len(w) >= 2 and ":" not in w[0]:
            for n in w[1:]:
                HOSTS.setdefault(n.lower(), []).append(socket.inet_aton(w[0]))
log = open(logf, "a", buffering=1)


def parse(m):
    p, labels = 12, []
    while m[p]:
        labels.append(m[p + 1:p + 1 + m[p]].decode("latin-1"))
        p += 1 + m[p]
    qtype, = struct.unpack(">H", m[p + 1:p + 3])
    return ".".join(labels), qtype, p + 5


def reply(m, qend, answers, rcode=0, tc=False, rid=None):
    rid = struct.unpack(">H", m[:2])[0] if rid is None else rid
    flags = 0x8000 | (0x0100 & struct.unpack(">H", m[2:4])[0]) | 0x0080 | rcode | (0x0200 if tc else 0)
    head = struct.pack(">HHHHHH", rid, flags, 1, len(answers), 0, 0)
    body = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 300, len(d)) + d for t, d in answers)
    return head + m[12:qend] + body


def answer(m, proto, src):
    name, qtype, qend = parse(m)
    log.write(json.dumps({"proto": proto, "src": src[0], "sport": src[1], "id": struct.unpack(">H", m[:2])[0],
                          "name": name, "qtype": qtype}) + "\n")
    lname = name.lower()
    if silent or lname == "silent.test":
        return []
    if lname in ("refused.test", "refused.xyz"):
        return [reply(m, qend, [], rcode=5)]
    if lname == "closetcp.test" and proto == "tcp":
        return None
    if lname == "huge.test" and proto == "tcp":
        return [reply(m, qend, [(1, struct.pack(">I", 0x0a030000 + i)) for i in range(4000)])]
    if lname == "big.test":
        if proto == "udp":
            return [reply(m, qend, [], tc=True)]
        return [reply(m, qend, [(1, bytes([10, 2, 1, i])) for i in range(40)])]
    a4 = socket.inet_aton("10.2.0.2" if ":" in addr else addr)
    a6 = socket.inet_pton(socket.AF_INET6, "fd02::2")
    if lname == "empty.test" and proto == "udp":
        return [b"", reply(m, qend, [(1, a4)])]
    if lname == "spoof.test" and proto == "udp":
        other = bytearray(m)
        other[13] ^= 0x01                           # another name: a byte of its first label
        return [reply(m, qend, [(1, b"\x0a\x02\x00\x66")], rid=struct.unpack(">H", m[:2])[0] ^ 0x5555),
                reply(bytes(other), qend, [(1, b"\x0a\x02\x00\x67")]),
                reply(m, qend, [(1, b"\x0a\x02\x00\x4d")])]
    if lname in HOSTS:
        return [reply(m, qend, [(1, a) for a in HOSTS[lname]] if qtype == 1 else [])]
    if lname == "use-application-dns.net":
        a4 = socket.inet_aton("192.0.2.53")
    ans = [(1, a4)] if qtype == 1 else [(28, a6)] if qtype == 28 else []
    return [reply(m, qend, ans)]


def tcp_client(c, src):
    with c:
        while True:
            h = c.recv(2, socket.MSG_WAITALL)
            if len(h) < 2:
                return
            m = c.recv(struct.unpack(">H", h)[0], socket.MSG_WAITALL)
            replies = answer(m, "tcp", src)
            if replies is None:
                return
            if parse(m)[0].lower() == "slow.test":
                time.sleep(1.0)
            for r in replies:
                framed = struct.pack(">H", len(r)) + r
                if parse(m)[0].lower() == "slowtcp.test":     # the length, 2 bytes, then the rest
                    for part in (framed[:2], framed[2:4], framed[4:]):
                        c.sendall(part)
                        time.sleep(0.2)
                else:
                    c.sendall(framed)


fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
u = socket.socket(fam, socket.SOCK_DGRAM)
u.bind((addr, 53))
t = socket.socket(fam, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind((addr, 53))
t.listen(64)
sel = selectors.DefaultSelector()
sel.register(u, selectors.EVENT_READ)
sel.register(t, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for key, _ in sel.select():
        if key.fileobj is u:
            m, src = u.recvfrom(65535)
            try:
                replies = answer(m, "udp", src)
                if parse(m)[0].lower() == "slow.test":
                    threading.Timer(1.0, lambda rs, a: [u.sendto(r, a) for r in rs], (replies, src)).start()
                    continue
                for r in replies:
                    u.sendto(r, src)
            except (IndexError, struct.error):
                pass
        else:
            try:
                c, src = t.accept()
            except ConnectionAbortedError:  # reset while queued (FreeBSD, OpenBSD)
                continue
            threading.Thread(target=tcp_client, args=(c, src), daemon=True).start()
