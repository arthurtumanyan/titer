# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A small Redis server for titer's tests, written from the RESP2 specification
(redis.io/docs/reference/protocol-spec), independently of titer.

Commands: AUTH [user] password, SELECT db, PING, GET, SET (its options taken, no expiry), MGET, DEL, EXPIRE (a reply only),
MULTI and EXEC, ZADD key score member..., ZCARD, ZREMRANGEBYSCORE, ZRANGEBYSCORE and ZREVRANGEBYSCORE (WITHSCORES, LIMIT), SADD, SREM, SMEMBERS, HSET, HDEL, HINCRBY, HGETALL,
PUBLISH, SUBSCRIBE, XADD key [MAXLEN [~|=] n] *|id field value..., XLEN, and RESETSUBS (for tests: reset every subscriber's connection). Every command but AUTH is logged as one JSON line (with the client's
address), so a test can see what titer asked for. Data lives in memory only.

usage: fakeredis.py ADDRESS PORT PASSWORD LOGFILE [CERT KEY CA PLAINPORT]
With CERT KEY CA, PORT speaks TLS only (Python's ssl module) and asks for a client certificate signed by CA, as
Redis with tls-auth-clients yes; PLAINPORT serves the same data without TLS (for the tests to fill it).
"""
import json, socket, ssl, struct, sys, threading

addr, port, password, logpath = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
tls = None
if len(sys.argv) > 8:
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[5], sys.argv[6])
    tls.load_verify_locations(sys.argv[7])
    tls.verify_mode = ssl.CERT_REQUIRED
lock = threading.Lock()
dbs = {}                      # db -> {key: bytes | set of bytes}
subs = {}                     # channel -> set of sockets


def log(rec):
    with lock, open(logpath, "a") as f:
        f.write(json.dumps(rec) + "\n")


def enc(v):
    if v is None:
        return b"$-1\r\n"
    if isinstance(v, int):
        return b":%d\r\n" % v
    if isinstance(v, (bytes, bytearray)):
        return b"$%d\r\n%s\r\n" % (len(v), v)
    if isinstance(v, list):
        return b"*%d\r\n" % len(v) + b"".join(enc(x) for x in v)
    if isinstance(v, str) and v.startswith("-"):
        return v.encode() + b"\r\n"
    return b"+" + v.encode() + b"\r\n"


def read_command(f):
    line = f.readline()
    if not line:
        return None
    if not line.startswith(b"*"):
        raise ValueError("not an array")
    args = []
    for _ in range(int(line[1:-2])):
        hdr = f.readline()
        if not hdr.startswith(b"$"):
            raise ValueError("not a bulk string")
        n = int(hdr[1:-2])
        args.append(f.read(n + 2)[:-2])
    return args


def bound(b):
    """a score bound of ZREMRANGEBYSCORE (-inf, +inf, N, (N) as a test of a score: f(score, is_lower)"""
    b = b.decode()
    if b in ("-inf", "+inf", "inf"):
        v, excl = float(b), False
    else:
        excl = b.startswith("(")
        v = float(b.lstrip("("))
    return lambda sc, lower: (sc > v if excl else sc >= v) if lower else (sc < v if excl else sc <= v)


def run(c, d, cmd, args):
    """one command on the data d of the client's db: (reply, the subscribers a PUBLISH reaches)"""
    targets = ()
    r = None
    if cmd == "PING":
        r = "PONG"
    elif cmd == "GET":
        v = d.get(args[1])
        r = "-WRONGTYPE Operation against a key holding the wrong kind of value" if isinstance(v, set) else v
    elif cmd == "SET":                       # options (EX seconds, ...) taken, the expiry not kept
        d[args[1]] = args[2]
        r = "OK"
    elif cmd == "MGET":
        r = [d.get(k) if isinstance(d.get(k), bytes) else None for k in args[1:]]
    elif cmd == "EXPIRE":
        r = int(args[1] in d)
    elif cmd == "ZADD":
        z = d.setdefault(args[1], {})
        if not isinstance(z, dict) or len(args) < 4 or len(args) % 2:
            r = "-ERR syntax error"
        else:
            r = sum(1 for m in args[3::2] if m not in z)
            z.update((m, float(sc)) for sc, m in zip(args[2::2], args[3::2]))
    elif cmd == "ZCARD":
        r = len(d.get(args[1], {}))
    elif cmd == "ZREMRANGEBYSCORE":
        z = d.get(args[1], {})
        lo, hi = bound(args[2]), bound(args[3])
        out = [m for m, sc in z.items() if lo(sc, True) and hi(sc, False)]
        for m in out:
            del z[m]
        r = len(out)
    elif cmd in ("ZRANGEBYSCORE", "ZREVRANGEBYSCORE"):     # key min max [WITHSCORES] [LIMIT offset count]
        z = d.get(args[1], {})
        rev = cmd == "ZREVRANGEBYSCORE"
        lo, hi = bound(args[3] if rev else args[2]), bound(args[2] if rev else args[3])
        out = sorted(((sc, m) for m, sc in z.items() if lo(sc, True) and hi(sc, False)), reverse=rev)
        rest, withscores = args[4:], False
        while rest:
            if rest[0].upper() == b"WITHSCORES":
                withscores, rest = True, rest[1:]
            elif rest[0].upper() == b"LIMIT" and len(rest) >= 3:
                off, cnt = int(rest[1]), int(rest[2])
                out = out[off:] if cnt < 0 else out[off:off + cnt]
                rest = rest[3:]
            else:
                break
        # a score as Redis writes it (%.17g): an integral one without a fraction
        fmt = lambda sc: (b"%d" % sc if abs(sc) < 1e17 and sc == int(sc) else
                          b"inf" if sc == float("inf") else b"-inf" if sc == float("-inf") else repr(sc).encode())
        r = [x for sc, m in out for x in ((m, fmt(sc)) if withscores else (m,))]
    elif cmd == "DEL":
        r = int(d.pop(args[1], None) is not None)
    elif cmd == "SADD":
        s = d.setdefault(args[1], set())
        r = sum(1 for a in args[2:] if a not in s)
        s.update(args[2:])
    elif cmd == "SREM":
        s = d.get(args[1], set())
        r = sum(1 for a in args[2:] if a in s)
        s.difference_update(args[2:])
    elif cmd == "SMEMBERS":
        v = d.get(args[1], set())
        r = "-WRONGTYPE Operation against a key holding the wrong kind of value" if not isinstance(v, set) \
            else sorted(v)
    elif cmd == "HSET":
        h = d.setdefault(args[1], {})
        if not isinstance(h, dict) or len(args) < 4 or len(args) % 2:
            r = "-ERR wrong number of arguments for 'hset' command"
        else:
            r = sum(1 for k in args[2::2] if k not in h)
            h.update(zip(args[2::2], args[3::2]))
    elif cmd == "HDEL":
        h = d.get(args[1], {})
        r = sum(1 for k in args[2:] if h.pop(k, None) is not None) if isinstance(h, dict) else 0
    elif cmd == "HINCRBY":
        h = d.setdefault(args[1], {})
        if not isinstance(h, dict):
            r = "-WRONGTYPE Operation against a key holding the wrong kind of value"
        else:
            h[args[2]] = int(h.get(args[2], 0)) + int(args[3])
            r = h[args[2]]
    elif cmd == "HGETALL":
        h = d.get(args[1], {})
        r = [x for k in sorted(h) for x in (k, h[k] if isinstance(h[k], bytes) else str(h[k]).encode())]
    elif cmd == "XADD":
        a, maxlen = args[2:], None
        if a and a[0].upper() == b"MAXLEN":
            a = a[1:]
            if a and a[0] in (b"~", b"="):
                a = a[1:]
            maxlen, a = int(a[0]), a[1:]
        st = d.setdefault(args[1], [])
        if not isinstance(st, list) or not a or len(a) % 2 != 1:
            r = "-ERR wrong number of arguments for 'xadd' command"
        else:
            r = b"%d-0" % (len(st) + 1)
            st.append(a[1:])
            if maxlen:
                del st[:-maxlen]
    elif cmd == "XLEN":
        r = len(d.get(args[1], []))
    elif cmd == "PUBLISH":
        targets = list(subs.get(args[1], ()))
        r = len(targets)
    elif cmd == "SUBSCRIBE":
        for ch in args[1:]:
            subs.setdefault(ch, set()).add(c)
        r = None
    elif cmd == "RESETSUBS":            # each subscriber's handler closes with linger 0: a reset
        targets = {s for v in subs.values() for s in v}
        for s in targets:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.shutdown(socket.SHUT_RD)
        r = len(targets)
    else:
        r = f"-ERR unknown command '{cmd}'"
    return r, targets


def handle(c):
    f = c.makefile("rb")
    authed, db, queued, targets = False, 0, None, ()
    peer = c.getpeername()[0]
    try:
        while True:
            args = read_command(f)
            if args is None:
                return
            cmd = args[0].upper().decode()
            if cmd != "AUTH":
                log({"peer": peer, "db": db, "cmd": [a.decode("latin-1") for a in args]})
            if cmd == "AUTH":
                ok = args[-1].decode() == password and len(args) in (2, 3)
                authed = ok
                c.sendall(enc("OK" if ok else "-WRONGPASS invalid username-password pair"))
                continue
            if not authed:
                c.sendall(enc("-NOAUTH Authentication required."))
                continue
            with lock:
                d = dbs.setdefault(db, {})
                if cmd == "SELECT":
                    db = int(args[1])
                    r = "OK"
                elif cmd == "MULTI":
                    queued, r = [], "OK"
                elif cmd == "EXEC" and queued is not None:
                    r = [run(c, d, a[0].upper().decode(), a)[0] for a in queued]
                    queued = None
                elif queued is not None:
                    queued.append(args)
                    r = "QUEUED"
                else:
                    r, targets = run(c, d, cmd, args)
            if cmd == "SUBSCRIBE":
                for i, ch in enumerate(args[1:]):
                    c.sendall(enc([b"subscribe", ch, i + 1]))
                continue
            if cmd == "PUBLISH":
                for s in targets:
                    try:
                        s.sendall(enc([b"message", args[1], args[2]]))
                    except OSError:
                        pass
            c.sendall(enc(r))
    except (OSError, ValueError):
        pass
    finally:
        with lock:
            for s in subs.values():
                s.discard(c)
        f.close()
        c.close()


def listener(p):
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, p))
    s.listen(64)
    return s


def tls_handle(c):
    try:
        c.settimeout(10)
        t = tls.wrap_socket(c, server_side=True)    # the handshake: a client without a certificate is refused
        t.settimeout(None)
    except (OSError, ssl.SSLError) as e:
        log({"cmd": "TLS-REFUSED", "why": str(e)[:200]})
        c.close()
        return
    handle(t)


def serve(s, fn):
    while True:
        try:
            c, _ = s.accept()
        except ConnectionAbortedError:      # reset while queued (FreeBSD, OpenBSD): the port goes on
            continue
        threading.Thread(target=fn, args=(c,), daemon=True).start()


srv = listener(port)
if tls:
    threading.Thread(target=serve, args=(listener(int(sys.argv[8])), handle), daemon=True).start()
print("ready", flush=True)
serve(srv, tls_handle if tls else handle)
