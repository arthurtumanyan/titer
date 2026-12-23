# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Client-side driver for titer's balancing, health, via and rate-limit tests. Runs inside the
client namespace and keeps running, so that connections can stay open between commands.

One JSON command per input line, one JSON answer per output line:
  {"op": "who", "addr", "port", "pp": PROXY header or null, "hold": id or null, "send": text}
        connect, send the header and the text, read one line (the "who am I" servers answer
        with their address); with hold the connection stays open under that id
        -> {"who": line or null, "ms", "err"}
  {"op": "close", "id"}                       close a held connection
  {"op": "peek", "id"}                        has the other side closed a held connection?
        -> {"closed": true/false} (an RST counts as closed)
  {"op": "download", "addr", "port", "n", "skip", "src"}
        GET /zeros/n over plain HTTP; times when `skip` body bytes had arrived and the end
        -> {"n": body bytes, "t0": connect time, "t_skip", "t_end"}   (monotonic seconds)
  {"op": "upload", "addr", "port", "n", "src"}
        send n bytes of "z", half-close, read "<count> <sha256>" -> {"reply", "t0", "t_end"}
  {"op": "par", "jobs": [commands]}          run commands at the same time -> {"results": [...]}
  {"op": "http", "addr", "port", "host"}       GET /hello with that Host -> {"status": first line or null}
                                               (null also for titer's own 403 of a denied request: "denied": true)
  {"op": "bg", "id", "cmd": command}           start a command in the background -> {"started": id}
  {"op": "wait", "id", "timeout"}              its result, waiting at most timeout seconds -> {"result"}
  {"op": "load", "addr", "port", "threads", "seconds", "stop": name or absent}
        each thread: "who" again and again until the seconds have passed or, with stop, until
        {"op": "stop", "name"} ends it earlier
        -> {"answers": {line: count}, "errors": {error: count}, "stopped": ended by stop}
  {"op": "stop", "name"}                      end the load of that name -> {"stopping": name}
  {"op": "hold_many", "addr", "port", "n", "name"}
        n "who" connections, 30 at a time, all kept open under that name
        -> {"answers": {line: count}, "errors": {error: count}}
  {"op": "close_many", "name", "over"}        close all of them, spread evenly over `over` seconds
        (0: at once) -> {"closed": count}
  {"op": "slurp", "addr", "port"}             read until EOF -> {"n": bytes, "ms"} or {"err"}
Every socket has a timeout, so that no command can hang the test.
"""
import json, socket, sys, threading, time

held = {}
bg = {}                                     # id -> (thread, result holder)
stops = {}                                  # load name -> threading.Event


def conn(addr, port, src=None, timeout=10):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if src:
        s.bind((src, 0))
    s.connect((addr, port))
    return s


def who(c):
    t = time.monotonic()
    try:
        s = conn(c["addr"], c["port"], c.get("src"), c.get("timeout", 10))
        if c.get("pp"):
            s.sendall(c["pp"].encode("latin-1"))
        s.sendall(c.get("send", "x").encode())
        line = b""
        while not line.endswith(b"\n"):
            d = s.recv(1)
            if not d:
                break
            line += d
        r = {"who": line.decode().strip() or None, "ms": round((time.monotonic() - t) * 1000)}
        if c.get("hold") is not None:
            held[c["hold"]] = s
        else:
            s.close()
        return r
    except OSError as e:
        return {"who": None, "err": f"{type(e).__name__}: {e}", "ms": round((time.monotonic() - t) * 1000)}


def download(c):
    t0 = time.monotonic()
    try:
        s = conn(c["addr"], c["port"], c.get("src"), 30)
        s.sendall(f"GET /zeros/{c['n']} HTTP/1.1\r\nHost: rate.test\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                return {"err": "closed in the head"}
            head += d
        body = len(head.split(b"\r\n\r\n", 1)[1])
        t_skip = time.monotonic() if body >= c["skip"] else None
        while body < c["n"]:
            d = s.recv(1 << 16)
            if not d:
                break
            body += len(d)
            if t_skip is None and body >= c["skip"]:
                t_skip = time.monotonic()
        s.close()
        return {"n": body, "t0": t0, "t_skip": t_skip, "t_end": time.monotonic()}
    except OSError as e:
        return {"err": f"{type(e).__name__}: {e}"}


def upload(c):
    t0 = time.monotonic()
    try:
        s = conn(c["addr"], c["port"], c.get("src"), 30)
        chunk = b"z" * 65536
        left = c["n"]
        while left:
            k = min(left, len(chunk))
            s.sendall(chunk[:k])
            left -= k
        s.shutdown(socket.SHUT_WR)
        reply = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            reply += d
        s.close()
        return {"reply": reply.decode().strip(), "t0": t0, "t_end": time.monotonic()}
    except OSError as e:
        return {"err": f"{type(e).__name__}: {e}"}


def load(c):
    answers, errors, lock = {}, {}, threading.Lock()
    end = time.monotonic() + c["seconds"]
    stop = stops.setdefault(c["stop"], threading.Event()) if c.get("stop") else threading.Event()

    def one():
        while time.monotonic() < end and not stop.is_set():
            r = who({"addr": c["addr"], "port": c["port"], "timeout": 5})
            with lock:
                if r["who"]:
                    answers[r["who"]] = answers.get(r["who"], 0) + 1
                else:
                    e = r.get("err", "no answer")
                    errors[e] = errors.get(e, 0) + 1
    th = [threading.Thread(target=one) for _ in range(c["threads"])]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return {"answers": answers, "errors": errors, "stopped": stop.is_set()}


def slurp(c):
    t = time.monotonic()
    try:
        s = conn(c["addr"], c["port"], None, 10)
        n = 0
        while d := s.recv(4096):
            n += len(d)
        s.close()
        return {"n": n, "ms": round((time.monotonic() - t) * 1000)}
    except OSError as e:
        return {"err": f"{type(e).__name__}: {e}"}


def run(c):
    op = c["op"]
    if op == "load":
        return load(c)
    if op == "slurp":
        return slurp(c)
    if op == "hold_many":
        answers, errors, lock = {}, {}, threading.Lock()

        def some(k):
            for i in range(k, c["n"], 30):
                r = who({"addr": c["addr"], "port": c["port"], "timeout": 5, "hold": (c["name"], i)})
                with lock:
                    if r["who"]:
                        answers[r["who"]] = answers.get(r["who"], 0) + 1
                    else:
                        errors[r.get("err", "no answer")] = errors.get(r.get("err", "no answer"), 0) + 1
        th = [threading.Thread(target=some, args=(k,)) for k in range(30)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        return {"answers": answers, "errors": errors}
    if op == "close_many":
        mine = [k for k in held if isinstance(k, tuple) and k[0] == c["name"]]
        # by the clock: a sleep is rounded up to the system's tick (a 33 us sleep is 20 ms on OpenBSD), so that
        # one only when the closes are ahead by a millisecond or more
        t0 = time.monotonic()
        for j, k in enumerate(mine):
            held.pop(k).close()
            ahead = t0 + c.get("over", 0) * (j + 1) / len(mine) - time.monotonic()
            if ahead >= 0.001:
                time.sleep(ahead)
        return {"closed": len(mine)}
    if op == "stop":
        stops.setdefault(c["name"], threading.Event()).set()
        return {"stopping": c["name"]}
    if op == "who":
        return who(c)
    if op == "close":
        s = held.pop(c["id"], None)
        if s:
            s.close()
        return {"closed": s is not None}
    if op == "peek":
        s = held[c["id"]]
        try:
            s.setblocking(False)
            d = s.recv(1, socket.MSG_PEEK)
            return {"closed": d == b""}
        except BlockingIOError:
            return {"closed": False}
        except OSError:
            return {"closed": True}
        finally:
            s.setblocking(True)
            s.settimeout(10)
    if op == "http":
        try:
            s = conn(c["addr"], c["port"], None, 5)
            s.sendall(f"GET /hello HTTP/1.1\r\nHost: {c['host']}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                d = s.recv(4096)
                if not d:
                    break
                data += d
            s.close()
            if data.startswith(b"HTTP/1.1 403 Forbidden\r\n") and data.endswith(b"\r\n\r\nForbidden\n"):
                return {"status": None, "denied": True}     # a bare deny answers plain HTTP (the test server never 403s)
            return {"status": data.split(b"\r\n", 1)[0].decode() if data else None}
        except OSError as e:
            return {"status": None, "err": f"{type(e).__name__}: {e}"}
    if op == "download":
        return download(c)
    if op == "upload":
        return upload(c)
    if op == "par":
        out = [None] * len(c["jobs"])

        def one(i, j):
            out[i] = run(j)
        th = [threading.Thread(target=one, args=(i, j)) for i, j in enumerate(c["jobs"])]
        for t in th:
            t.start()
        for t in th:
            t.join()
        return {"results": out}
    if op == "bg":
        box = {}

        def job():
            box["r"] = run(c["cmd"])
        th = threading.Thread(target=job, daemon=True)
        th.start()
        bg[c["id"]] = (th, box)
        return {"started": c["id"]}
    if op == "wait":
        th, box = bg.pop(c["id"])
        th.join(c.get("timeout", 60))
        return {"result": box.get("r", {"err": "still running"})}
    return {"err": "unknown op"}


for line in sys.stdin:
    print(json.dumps(run(json.loads(line))), flush=True)
