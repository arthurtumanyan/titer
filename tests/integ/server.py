# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Test origin server for titer's integration tests. Runs inside the server namespace.

Ports (IPv4 and IPv6, every address):
  443  TLS (certificate given on the command line) carrying a tiny HTTP/1.1 server
   80  the same HTTP server in clear text
 8000  raw: reads until the client half-closes, then answers "<count> <sha256>\n" and closes
 8001  raw: never reads, never answers (backpressure / idle tests)
 8002  raw, server speaks first: sends "hi\n" at once, then reads until EOF and closes
 8004  raw: never reads, sends one byte every 50 ms for 3 s (data back while the client's
       direction is blocked completely)
 8005  raw, PROXY protocol: reads a v1 or v2 header (parsed here, independently of titer),
       logs its addresses, then answers like 8000
 8003  raw, slow reader: reads 64 KiB every 10 ms and answers each chunk with ".", so data flows
       both ways while the client's direction is pushed back; at EOF answers like 8000
 8008  raw: accepts and closes at once (health checks: "closed without a TLS answer")
 8013  raw: resets the connection after the first bytes (health checks: "Connection reset by peer")
 8014  raw: sends a TLS alert record (handshake_failure) and waits for EOF: a TLS answer
 8012  raw: sends 0x16 0x99 (a TLS record type, then no TLS version) and waits for EOF
 8015  raw: never reads; ends its side (FIN) after 0.3 s, resets the connection 0.3 s later
 8006, 8007  raw, "who am I": sends "<local address>:<local port>\n" at once, then reads until
       EOF (the connection stays open as long as the client keeps it: load-balancing tests).
       One selector loop per address family serves both ports, not a thread per connection, so
       that the server closes its side at once also at thousands of connections per second

Every connection is logged as one JSON line to the log file: port, peer address, local
address, the SNI the TLS handshake carried, request line, byte counts. Tests read this log
as the independent view of what reached the server.

HTTP paths: /hello -> "hello <local address>\n"; /bytes/N -> N deterministic bytes;
/zeros/N -> N zero bytes, streamed at once (for tests that need data flowing immediately);
POST /sha -> sha256 of the body.
"""
import hashlib, json, selectors, socket, ssl, struct, sys, threading, time

cert, key, logpath = sys.argv[1:4]
lock = threading.Lock()


def log(rec):
    with lock, open(logpath, "a") as f:
        f.write(json.dumps(rec) + "\n")


def pattern(n):
    out, i = bytearray(), 0
    while len(out) < n:
        out += hashlib.sha256(i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


def read_head(f):
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        ch = f.read(1)
        if not ch:
            return None
        head += ch
        if len(head) > 131072:                     # past titer's 64 KiB, for heads passed on undecoded
            return None
    return bytes(head)


def http(conn, rec):
    f = conn.makefile("rb")
    head = read_head(f)
    if head is None:
        return
    lines = head.decode("latin-1").split("\r\n")
    rec["request"] = lines[0]
    hdr = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    rec["host_header"] = hdr.get("host")
    rec["headers"] = [l.split(":", 1)[0].lower() for l in lines[1:] if ":" in l]
    rec["youtube_restrict"] = [l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("youtube-restrict:")]
    rec["via"] = [l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("via:")]
    method, path = lines[0].split(" ")[:2]
    if method == "POST" and path == "/sha":
        n = int(hdr.get("content-length", "0"))
        h, left = hashlib.sha256(), n
        while left:
            chunk = f.read(min(left, 65536))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
        body = (h.hexdigest() + "\n").encode()
        rec["received"] = n - left
    elif path.startswith("/zeros/"):
        n = int(path[7:])
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
        chunk = bytes(65536)
        left = n
        while left:
            conn.sendall(chunk[:min(left, 65536)])
            left -= min(left, 65536)
        rec["sent"] = n
        return
    elif path.startswith("/bytes/") and int(path[7:]) > 1 << 20:
        # a large body streamed as it is computed (the bytes of pattern(n)): computed whole first, 50 MB took 9 s on a
        # slower host, longer than a relay's idle timeout of the tests, which then ended the silent connection
        n = int(path[7:])
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
        out, i, left = bytearray(), 0, n
        while left:
            while len(out) < min(left, 65536):
                out += hashlib.sha256(i.to_bytes(8, "big")).digest()
                i += 1
            k = min(left, 65536)
            conn.sendall(bytes(out[:k]))
            del out[:k]
            left -= k
        rec["sent"] = n
        return
    elif path.startswith("/bytes/"):
        body = pattern(int(path[7:]))
    elif path.startswith("/bighead/"):             # a head as some large sites send: a long content-security-policy
        n = int(path[9:])
        body = b"big head\n"
        tail = b"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        if n <= 60000:
            head = b"HTTP/1.1 200 OK\r\nContent-Security-Policy: " + b"c" * n + tail
        else:                                      # over 60000: lines of at most 60000 bytes (curl takes 100 KB
            total = 42 + n + len(tail)              # a line), the head N + 84 bytes long as with one line
            lines, left = [], total - 17 - len(tail) + 2   # the bytes between the status line and the tail
            while left > 0:
                k = min(60000, left)
                if left - k and left - k < 12:      # no last line too short for its name
                    k -= 12
                lines.append(b"X-Pad: " + b"c" * (k - 9) + b"\r\n")
                left -= k
            head = b"HTTP/1.1 200 OK\r\n" + b"".join(lines)[:-2] + tail
            assert len(head) == total, (len(head), total)
        conn.sendall(head + body)
        rec["sent"] = len(body)
        return
    else:
        body = f"hello {conn.getsockname()[0]}\n".encode()
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
    rec["sent"] = len(body)


def recv_exact(conn, n):
    b = b""
    while len(b) < n:
        d = conn.recv(n - len(b))
        if not d:
            raise ValueError("connection closed inside the PROXY header")
        b += d
    return b


def read_proxy_header(conn):
    """PROXY protocol v1/v2 as specified (haproxy.org proxy-protocol.txt), written separately
    from titer's parser. Returns {"version", "src", "dst"} or {"version", "local": True}."""
    first = recv_exact(conn, 12)
    if first == b"\r\n\r\n\x00\r\nQUIT\n":
        vc, fam, ln = struct.unpack("!BBH", recv_exact(conn, 4))
        body = recv_exact(conn, ln)
        if vc >> 4 != 2:
            raise ValueError("bad v2 version")
        if vc & 15 == 0 or fam == 0:
            return {"version": 2, "local": True}
        if fam == 0x11:
            s, d, sp, dp = struct.unpack("!4s4sHH", body[:12])
            return {"version": 2, "src": f"{socket.inet_ntop(socket.AF_INET, s)}:{sp}",
                    "dst": f"{socket.inet_ntop(socket.AF_INET, d)}:{dp}"}
        if fam == 0x21:
            s, d, sp, dp = struct.unpack("!16s16sHH", body[:36])
            return {"version": 2, "src": f"[{socket.inet_ntop(socket.AF_INET6, s)}]:{sp}",
                    "dst": f"[{socket.inet_ntop(socket.AF_INET6, d)}]:{dp}"}
        raise ValueError("bad v2 family")
    line = first
    while not line.endswith(b"\r\n"):
        line += recv_exact(conn, 1)
        if len(line) > 107:
            raise ValueError("v1 line too long")
    parts = line[:-2].decode("ascii").split(" ")
    if parts[:2] == ["PROXY", "UNKNOWN"]:
        return {"version": 1, "local": True}
    if len(parts) != 6 or parts[0] != "PROXY" or parts[1] not in ("TCP4", "TCP6"):
        raise ValueError("bad v1 line")
    fmt = "{}:{}" if parts[1] == "TCP4" else "[{}]:{}"
    return {"version": 1, "src": fmt.format(parts[2], parts[4]), "dst": fmt.format(parts[3], parts[5])}


def peek_sni(conn):
    """The server_name of the ClientHello waiting on conn, read without taking it (MSG_PEEK), or None. A
    TLS library calls its SNI callback only on some paths (LibreSSL not before a HelloRetryRequest)."""
    conn.settimeout(5)
    d, end = b"", time.monotonic() + 5
    try:
        while time.monotonic() < end:
            d = conn.recv(16384, socket.MSG_PEEK)
            if not d or d[0] != 0x16 or (len(d) >= 5 and len(d) >= 5 + int.from_bytes(d[3:5], "big")):
                break
            time.sleep(0.01)
    except OSError:
        return None
    finally:
        conn.settimeout(None)
    try:
        if len(d) < 9 or d[0] != 0x16 or d[5] != 1:
            return None
        i = 9 + 2 + 32                                  # record and handshake headers, version, random
        i += 1 + d[i]                                   # session id
        i += 2 + int.from_bytes(d[i:i + 2], "big")      # cipher suites
        i += 1 + d[i]                                   # compression methods
        stop = i + 2 + int.from_bytes(d[i:i + 2], "big")
        i += 2
        while i + 4 <= stop:
            t, n = int.from_bytes(d[i:i + 2], "big"), int.from_bytes(d[i + 2:i + 4], "big")
            if t == 0 and d[i + 6] == 0:                # server_name, host_name
                return d[i + 9:i + 9 + int.from_bytes(d[i + 7:i + 9], "big")].decode("ascii")
            i += 4 + n
    except (IndexError, UnicodeDecodeError):
        pass
    return None


def handle(conn, port, ctx):
    try:
        rec = {"port": port, "peer": conn.getpeername()[0], "local": conn.getsockname()[0]}
    except OSError:                 # reset before this thread ran (health checks close with RST)
        conn.close()
        return
    try:
        if port == 443:
            raw_sni = peek_sni(conn)
            conn = ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
            try:
                conn.do_handshake()
            finally:                        # the name is known also when the handshake fails
                rec["sni"] = getattr(conn, "titer_sni", None) or raw_sni
            rec["tls_version"] = conn.version()
            http(conn, rec)
        elif port == 80:
            http(conn, rec)
        elif port == 8000:
            h, n = hashlib.sha256(), 0
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                h.update(d)
                n += len(d)
            rec["received"] = n
            conn.sendall(f"{n} {h.hexdigest()}\n".encode())
        elif port == 8001:
            threading.Event().wait(60)
        elif port == 8005:
            rec["pp"] = read_proxy_header(conn)
            h, n = hashlib.sha256(), 0
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                h.update(d)
                n += len(d)
            rec["received"] = n
            conn.sendall(f"{n} {h.hexdigest()}\n".encode())
        elif port == 8004:
            for _ in range(60):
                conn.sendall(b"t")
                time.sleep(0.05)
        elif port == 8003:
            h, n = hashlib.sha256(), 0
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                h.update(d)
                n += len(d)
                conn.sendall(b".")
                time.sleep(0.01)
            rec["received"] = n
            conn.sendall(f"{n} {h.hexdigest()}\n".encode())
        elif port == 8015:
            time.sleep(0.3)
            conn.shutdown(socket.SHUT_WR)
            time.sleep(0.3)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif port == 8008:
            # FIN at once; then the ClientHello is read, since a close with unread bytes sends a reset instead
            # (RFC 1122 4.2.2.13), which is what a slower thread sees when the ClientHello came first
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(5)
            while conn.recv(65536):
                pass
        elif port == 8013:
            conn.recv(1)            # after the first bytes (a check's ClientHello), not at accept
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif port == 8014:
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            while conn.recv(65536):
                pass
        elif port == 8012:
            conn.sendall(b"\x16\x99")
            while conn.recv(65536):
                pass
        elif port == 8002:
            conn.sendall(b"hi\n")
            n = 0
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                n += len(d)
            rec["received"] = n
    except Exception as e:  # noqa: BLE001 - the log shows what went wrong
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        log(rec)
        try:
            if port in (443, 80):
                # FIN first, then what the client still sends (TLS: its close_notify) read away: a close with
                # unread bytes is a reset (RFC 1122 4.2.2.13), and whether they came yet is a matter of timing
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(2)
                while conn.recv(65536):
                    pass
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass


def listening(family, port):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    if port == 8003:                 # small receive buffer, so that the slow reader really pushes back
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    s.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
    s.listen(4096)
    return s


def serve(family, port, ctx):
    s = listening(family, port)
    while True:
        try:
            c, _ = s.accept()
        except ConnectionAbortedError:      # reset while queued (FreeBSD, OpenBSD): the port goes on
            continue
        threading.Thread(target=handle, args=(c, port, ctx), daemon=True).start()


def who_end(sel, conn, rec):
    sel.unregister(conn)
    conn.close()
    log(rec)


def serve_who(family):
    """Ports 8006 and 8007 of one family: accept, send the local address, close on EOF or reset."""
    sel = selectors.DefaultSelector()
    for port in (8006, 8007):
        s = listening(family, port)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, port)
    while True:
        for key, _ in sel.select():
            if isinstance(key.data, int):           # a listening socket: every connection waiting
                while True:
                    try:
                        c, peer = key.fileobj.accept()
                    except BlockingIOError:
                        break
                    except ConnectionAbortedError:  # reset while queued
                        continue
                    rec = {"port": key.data, "peer": peer[0]}
                    try:
                        la = c.getsockname()
                        rec["local"] = la[0]
                        # a few bytes into a fresh socket's empty send buffer: never short
                        c.send((f"[{la[0]}]:{la[1]}\n" if ":" in la[0] else f"{la[0]}:{la[1]}\n").encode())
                    except OSError as e:
                        rec["error"] = f"{type(e).__name__}: {e}"
                        c.close()
                        log(rec)
                        continue
                    c.setblocking(False)
                    sel.register(c, selectors.EVENT_READ, rec)
                continue
            conn, rec = key.fileobj, key.data
            try:
                if not conn.recv(65536):
                    who_end(sel, conn, rec)
            except BlockingIOError:
                pass
            except OSError as e:
                rec["error"] = f"{type(e).__name__}: {e}"
                who_end(sel, conn, rec)


def sni_cb(sock, name, _ctx):
    sock.titer_sni = name          # stored on this connection's socket: no sharing between threads


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.sni_callback = sni_cb
for fam in (socket.AF_INET, socket.AF_INET6):
    for p in (443, 80, 8000, 8001, 8002, 8003, 8004, 8005, 8008, 8012, 8013, 8014, 8015):
        threading.Thread(target=serve, args=(fam, p, ctx), daemon=True).start()
    threading.Thread(target=serve_who, args=(fam,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
