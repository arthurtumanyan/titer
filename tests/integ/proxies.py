# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Upstream proxies for titer's 'via' tests, written from RFC 1928 (SOCKS5) and RFC 9110 9.3.6
(HTTP CONNECT), independently of titer. Runs inside the server namespace.

  socks5 on port 1080, http on port 3910, IPv4 and IPv6, every address.

Names are resolved by a fixed table, so that a test can tell a name from an address:
"refuse.*" is refused (SOCKS5 reply 5 "connection refused", HTTP 403), "v6.*" is fd02::2,
every other name 10.2.0.2. Addresses are used as given. Names that change the proxy's own
behaviour (for the client's reply reader):
  close.*      the proxy closes the connection instead of replying
  slow.*       the reply is sent in pieces, 50 ms apart
  longreply.*  SOCKS5: the bound address in the reply is a 255-character name (the longest reply)
  huge.*       HTTP: 9000 bytes of header lines that never end

After connecting, the proxy waits up to 150 ms for the destination to speak first and sends
its reply and those first bytes in one write, so that a client must not read past the end
of the reply. Then it relays both ways, passing half-closes on.

Every request is logged as one JSON line: kind, atyp (SOCKS5), the requested host and port,
the result.

usage: proxies.py LOGFILE
"""
import json, select, socket, struct, sys, threading, time

logpath = sys.argv[1]
lock = threading.Lock()


def log(rec):
    with lock, open(logpath, "a") as f:
        f.write(json.dumps(rec) + "\n")


def resolve(host):
    if host.startswith("refuse."):
        return None
    if host.startswith("v6."):
        return "fd02::2"
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return host
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET, host)
        return host
    except OSError:
        return "10.2.0.2"


def recv_exact(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise ValueError("closed")
        b += d
    return b


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def first_bytes(up):
    r, _, _ = select.select([up], [], [], 0.15)
    return up.recv(65536) if r else b""


def splice(c, up, reply, host=""):
    if host.startswith("slow."):
        for i in range(0, len(reply), max(1, len(reply) // 3)):
            c.sendall(reply[i:i + max(1, len(reply) // 3)])
            time.sleep(0.05)
        reply = b""
    c.sendall(reply + first_bytes(up))
    t = threading.Thread(target=pipe, args=(up, c), daemon=True)
    t.start()
    pipe(c, up)
    t.join()


def socks5(c, rec):
    ver, nm = recv_exact(c, 2)
    methods = recv_exact(c, nm)
    if ver != 5 or 0 not in methods:
        c.sendall(b"\x05\xff")
        rec["result"] = "no method"
        return
    c.sendall(b"\x05\x00")
    ver, cmd, rsv, atyp = recv_exact(c, 4)
    rec["atyp"] = atyp
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, recv_exact(c, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
    elif atyp == 3:
        host = recv_exact(c, recv_exact(c, 1)[0]).decode("ascii")
    else:
        raise ValueError("atyp")
    port = struct.unpack("!H", recv_exact(c, 2))[0]
    rec.update(host=host, port=port, cmd=cmd, rsv=rsv, ver=ver)
    if host.startswith("close."):
        rec["result"] = "closed"
        return
    addr = resolve(host)
    up = None
    if addr:
        try:
            up = socket.create_connection((addr, port), timeout=2)
        except OSError:
            up = None
    if not up:
        rec["result"] = "refused"
        log(dict(rec))                  # before replying: the client's next attempt comes after it
        rec["logged"] = True
        c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        return
    rec["result"] = "ok"
    log(dict(rec))                      # logged before relaying, so that tests see it at once
    rec["logged"] = True
    up.settimeout(None)
    la = up.getsockname()
    if host.startswith("longreply."):
        reply = b"\x05\x00\x00\x03\xff" + b"r" * 255 + struct.pack("!H", la[1])
    elif ":" in la[0]:
        reply = b"\x05\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, la[0]) + struct.pack("!H", la[1])
    else:
        reply = b"\x05\x00\x00\x01" + socket.inet_pton(socket.AF_INET, la[0]) + struct.pack("!H", la[1])
    splice(c, up, reply, host)


def http(c, rec):
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        d = c.recv(1)
        if not d:
            raise ValueError("closed in the request")
        head += d
        if len(head) > 8192:
            raise ValueError("request too long")
    lines = head.decode("latin-1").split("\r\n")
    rec["request"] = lines[0]
    rec["host_header"] = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("host:")), None)
    method, target, version = lines[0].split(" ")
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    rec.update(host=host, port=int(port))
    if host.startswith("close."):
        rec["result"] = "closed"
        return
    if host.startswith("huge."):
        rec["result"] = "huge"
        log(dict(rec))
        rec["logged"] = True
        c.sendall(b"HTTP/1.1 200 OK\r\n" + b"X-Filler: " + b"f" * 8990 + b"\r\n")
        time.sleep(3)
        return
    addr = resolve(host) if method == "CONNECT" else None
    up = None
    if addr:
        try:
            up = socket.create_connection((addr, int(port)), timeout=2)
        except OSError:
            up = None
    if not up:
        rec["result"] = "refused"
        log(dict(rec))                  # before replying, as above
        rec["logged"] = True
        c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        return
    rec["result"] = "ok"
    log(dict(rec))                      # logged before relaying, so that tests see it at once
    rec["logged"] = True
    up.settimeout(None)
    splice(c, up, b"HTTP/1.1 200 Connection established\r\nVia: 1.1 testproxy\r\n\r\n", host)


def handle(c, kind):
    rec = {"kind": kind, "peer": c.getpeername()[0]}
    try:
        (socks5 if kind == "socks5" else http)(c, rec)
    except Exception as e:  # noqa: BLE001 - logged for the test
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        if not rec.pop("logged", False):
            log(rec)
        try:
            c.close()
        except OSError:
            pass


def serve(family, port, kind):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
    s.listen(256)
    while True:
        try:
            c, _ = s.accept()
        except ConnectionAbortedError:      # reset while queued (FreeBSD, OpenBSD): the port goes on
            continue
        threading.Thread(target=handle, args=(c, kind), daemon=True).start()


for fam in (socket.AF_INET, socket.AF_INET6):
    threading.Thread(target=serve, args=(fam, 1080, "socks5"), daemon=True).start()
    threading.Thread(target=serve, args=(fam, 3910, "http"), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
