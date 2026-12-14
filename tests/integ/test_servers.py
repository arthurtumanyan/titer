#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""titer against the real servers it talks to, not stand-ins:
Redis 7.4 (redis:7.4.12-alpine) and Riak KV 2.2.3
(titer-test-riak:2.2.3, tests/integ/servers/riak.Dockerfile), each in a Docker container with its port published on
the loopback address; titer and the clients run on the host. Every Redis user titer logs in as is an ACL user
allowed only the commands the documentation names for its use.

Run 1, every Redis and Riak use at once: rules from a Redis string and a Riak object, lists from a Redis set
and a Riak object, rules added, broken and removed in both while titer runs (seen at once after a PUBLISH on
redis_channel; in run 1b by the poll alone), a PUBLISH on redis_channel, events PUBLISHed, account_redis hashes;
what each server holds is read back with its own commands. A Riak object with siblings refused at start.

usage: tests/integ/test_servers.py [path/to/titer]     (exit 77 = skipped)
proves: F-SRC-REDIS F-SRC-RIAK F-SRC-PUSH F-ACCOUNT-REDIS F-EVENTS
"""
import atexit, collections, http.client, http.server, json, os, re, shutil, signal, socket, socketserver
import subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
REDIS_IMAGE = "redis:7.4.12-alpine"
RIAK_IMAGE = os.environ.get("TITER_RIAK_IMAGE", "titer-test-riak:2.2.3")   # titer-test-riak:3.x: Riak KV 3.2.6

argv = sys.argv[1:]
TITER = os.path.abspath(argv[0] if argv else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"netsrc", "events", "account", "admin"} <= set(FEATURES):
    print("SKIP: titer was built without netsrc, events, account or admin")
    sys.exit(77)
if subprocess.run(["docker", "info"], capture_output=True).returncode:
    print("SKIP: docker is not usable by this user")
    sys.exit(77)
missing = [i for i in (REDIS_IMAGE, RIAK_IMAGE)
           if subprocess.run(["docker", "image", "inspect", i], capture_output=True).returncode]
if missing:
    print(f"SKIP: images missing: {' '.join(missing)} (make servers-images)")
    sys.exit(77)

work = tempfile.mkdtemp(prefix="titer-servers-", dir=os.environ.get("TITER_TEST_TMP") or None)
os.chmod(work, 0o755)
passed = failed = 0
_t_last = [time.monotonic()]
TAG = f"titer-servers-{os.getpid()}"
containers = []


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t_last[0] = now - _t_last[0], now
    if ok:
        passed += 1
        print(f"ok   {name} [{dt:.1f}s]", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} [{dt:.1f}s] {str(detail)[:800]}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            sys.exit(1)


def wait_for(cond, timeout, step=0.25):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)                    # the admin endpoint answers 429 to a faster poll
    return cond()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def docker(*a, check=True, timeout=180):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"docker {' '.join(a)}: {r.stderr.strip()}")
    return r.stdout


procs = []


def cleanup():
    for p in procs:
        if p.poll() is None:
            p.kill()
    for c in containers:
        subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    if failed and os.environ.get("TITER_KEEP"):
        print(f"kept: {work}")
    elif os.path.isdir(work):
        shutil.rmtree(work, ignore_errors=True)


atexit.register(cleanup)
signal.signal(signal.SIGTERM, lambda *a: sys.exit(1))

HOSTS = ["127.0.0.1"]


def publish(port, inner):
    out = []
    for h in HOSTS:
        out += ["-p", f"{h}:{port}:{inner}"]
    return out


# ---- a RESP client, written from the Redis protocol specification ----------------------------------
class Resp:
    def __init__(self, port, user=None, pw=None, host="127.0.0.1", timeout=10):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        if pw is not None:
            r = self.cmd("AUTH", *([user] if user else []), pw)
            if r != "OK":
                raise RuntimeError(f"AUTH: {r}")

    def _line(self):
        while b"\r\n" not in self.buf:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError("closed")
            self.buf += d
        l, self.buf = self.buf.split(b"\r\n", 1)
        return l

    def _bulk(self, n):
        while len(self.buf) < n + 2:
            d = self.s.recv(65536)
            if not d:
                raise ConnectionError("closed")
            self.buf += d
        b, self.buf = self.buf[:n], self.buf[n + 2:]
        return b

    def reply(self):
        l = self._line()
        t, v = l[:1], l[1:]
        if t == b"+":
            return v.decode()
        if t == b"-":
            return RuntimeError(v.decode())
        if t == b":":
            return int(v)
        if t == b"$":
            return None if int(v) < 0 else self._bulk(int(v))
        if t == b"*":
            return None if int(v) < 0 else [self.reply() for _ in range(int(v))]
        raise RuntimeError(f"RESP: {l!r}")

    def send(self, *args):
        out = b"*%d\r\n" % len(args)
        for a in args:
            a = a if isinstance(a, bytes) else str(a).encode()
            out += b"$%d\r\n%s\r\n" % (len(a), a)
        self.s.sendall(out)

    def cmd(self, *args):
        self.send(*args)
        return self.reply()

    def close(self):
        self.s.close()


PW = "adm1n-pw"                             # the default user's password; titer logs in as the ACL users
USERS = {   # name: (password, key and channel patterns, commands): only what titer.conf.5 names for the use
    "src": ("src-pw", ["~titer:*", "&titer:reload"], ["+select", "+get", "+smembers", "+subscribe"]),
    "ev": ("ev-pw", ["&titer:events"], ["+select", "+publish"]),
    "acct": ("acct-pw", ["~titer:*"], ["+select", "+hincrby"]),
}


# ---- the servers ------------------------------------------------------------------------------------
RP, KP = free_port(), free_port()


def start_redis():
    name = f"{TAG}-redis"
    docker("run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--name", name, *publish(RP, 6379), REDIS_IMAGE, "redis-server", "--requirepass", PW,
           "--save", "3600 1", "--appendonly", "no")
    containers.append(name)
    return name


def redis_up():
    try:
        c = Resp(RP, None, PW, timeout=2)
        ok = c.cmd("PING") == "PONG"
        c.close()
        return ok
    except (OSError, RuntimeError):
        return False


REDIS = start_redis()
RIAK = f"{TAG}-riak"
docker("run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--name", RIAK, *publish(KP, 8098), RIAK_IMAGE)
containers.append(RIAK)


def riak_up():
    """Riak stores and reads an object (/ping answers before riak_kv takes writes)"""
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{KP}/buckets/probe/keys/p", data=b"p", method="PUT",
                                     headers={"Content-Type": "text/plain"})
        with urllib.request.urlopen(req, timeout=3) as r:
            if r.status not in (200, 204):
                return False
        with urllib.request.urlopen(f"http://127.0.0.1:{KP}/buckets/probe/keys/p", timeout=3) as r:
            return r.read() == b"p"
    except (OSError, http.client.HTTPException):
        return False


t0 = time.monotonic()
up = wait_for(redis_up, 30) and wait_for(riak_up, 90)
check(f"the servers are up: Redis, Riak ({time.monotonic() - t0:.1f} s)", up)
if not up:
    sys.exit(1)


def set_users():
    """the ACL users (kept in memory only: made again after a restart of Redis)"""
    c = Resp(RP, None, PW)
    for u, (p, pats, cmds) in USERS.items():
        r = c.cmd("ACL", "SETUSER", u, "reset", "on", ">" + p, *pats, *cmds)
        assert r == "OK", r
    c.close()


set_users()
admin = Resp(RP, None, PW)
# a bucket type of Riak 2.x has allow_mult=true unless made without: a second PUT without the vclock would
# make siblings (titer refuses them, and keeps its last copy)
# (Riak 2.x: riak-admin; Riak 3.x: riak admin, its riak-admin finds no node. A type is activated once it has spread
# over the ring: activate is tried until the status says active)
RIAK_ADMIN = ["riak-admin"] if "Usage: riak" in docker("exec", RIAK, "riak", "admin", "bucket-type", "list",
                                                       check=False) else ["riak", "admin"]


def bucket_type(t, props):
    docker("exec", RIAK, *RIAK_ADMIN, "bucket-type", "create", t, props)
    check(f"Riak bucket type {t} active", wait_for(
        lambda: docker("exec", RIAK, *RIAK_ADMIN, "bucket-type", "activate", t, check=False) is not None and
        "is active" in docker("exec", RIAK, *RIAK_ADMIN, "bucket-type", "status", t, check=False), 30, 0.5))


for t in ("logs", "conf"):
    bucket_type(t, '{"props":{"allow_mult":false}}')
bucket_type("sib", '{"props":{"allow_mult":true}}')


def riak_put(path, body, ctype="text/plain"):
    req = urllib.request.Request(f"http://127.0.0.1:{KP}{path}", data=body.encode(), method="PUT",
                                 headers={"Content-Type": ctype})
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status in (200, 204), r.status


def riak_get(path, raw=False):
    with urllib.request.urlopen(f"http://127.0.0.1:{KP}{path}", timeout=10) as r:
        return r if raw else r.read()


# ---- an origin, the clients --------------------------------------------------------------------------------
OP = free_port()


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\n")


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


threading.Thread(target=TS(("127.0.0.1", OP), Origin).serve_forever, daemon=True).start()
HP, AP = free_port(), free_port()


def get(host):
    """the status line of a GET with this Host through listener h, None when titer denies (a bare deny answers
    plain HTTP with its 403; the origin here never answers 403)"""
    try:
        s = socket.create_connection(("127.0.0.1", HP), timeout=5)
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        d = b""
        while True:
            b = s.recv(4096)
            if not b:
                break
            d += b
        s.close()
    except OSError:
        d = b""
    line = d.split(b"\r\n", 1)[0].decode() if d else None
    if line is None or line == "HTTP/1.1 403 Forbidden":
        denied_hosts.append(host)
        return None
    return line


denied_hosts = []


OK = "HTTP/1.1 200 OK"


# ---- titer ----------------------------------------------------------------------------------------------
ERR = os.path.join(work, "titer.err")


def start_titer(extra, name, rules=True):
    conf = os.path.join(work, f"{name}.conf")
    rf = os.path.join(work, "r.conf")
    open(rf, "w").write(f"listener h -> upstream 127.0.0.1:{OP}\n")
    open(conf, "w").write(f"listen 127.0.0.1:{HP} reverse name=h\n" +
                          (f"rules {rf}\n" if rules else "") +
                          f"admin 127.0.0.1:{AP}\nadmin_users none\nworkers 2\nsource_timeout 500ms\n"
                          "drain_timeout 2s\nhealth_check off\n" + extra)
    e = open(f"{ERR}.{name}", "w")
    t = subprocess.Popen([TITER, "-c", conf], stderr=e, stdout=subprocess.DEVNULL)
    procs.append(t)
    t.errfile = f"{ERR}.{name}"
    end = time.monotonic() + 10
    while time.monotonic() < end and t.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", HP), timeout=1).close()
            return t
        except OSError:
            time.sleep(0.05)
    print(open(t.errfile).read())
    raise RuntimeError(f"titer {name} did not start")


def stop_titer(t):
    t.send_signal(signal.SIGTERM)
    return t.wait(30)


def stats():
    for _ in range(30):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{AP}/stats", timeout=5) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code != 429:
                raise
            time.sleep(0.3)
    raise RuntimeError("/stats: 429 for 9 s")


def errtext(t):
    return open(t.errfile).read()


def set_redis_rules(text):
    c = Resp(RP, None, PW)
    c.cmd("SELECT", 1)
    assert c.cmd("SET", "titer:rules", text) == "OK"
    c.close()


def took(cond, timeout, after=None):
    """seconds until cond() holds (polled every 50 ms), None if not within timeout"""
    t0 = time.monotonic()
    if after:
        after()
    while True:
        if cond():
            return round(time.monotonic() - t0, 2)
        if time.monotonic() - t0 > timeout:
            return None
        time.sleep(0.05)


def live_rules(t, label, push, limit):
    """rules changed in Redis and in Riak while titer runs: added, broken (the rules in use stay), removed;
    push: PUBLISH titer:reload after each change; otherwise only the poll (source_interval) sees them"""
    pub = (lambda: admin.cmd("PUBLISH", "titer:reload", "rules")) if push else None
    rk, rd = f"riak-live-{label}.example", f"redis-live-{label}.example"
    check(f"{label}: before the change {rd} and {rk} are allowed", get(rd) == OK and get(rk) == OK)
    set_redis_rules(f"listener h host {rd} -> deny\n" + REDIS_RULES)
    dt = took(lambda: get(rd) is None, limit, pub)
    check(f"{label}: a rule added to the Redis string is used while titer runs ({dt} s, within {limit} s)",
          dt is not None and get("fine.example") == OK and get("ads.example") is None, errtext(t)[-400:])
    riak_put("/types/conf/buckets/titer/keys/rules", f"listener h host {rk} -> deny\n" + RIAK_RULES)
    dt = took(lambda: get(rk) is None, limit, pub)
    check(f"{label}: a rule added to the Riak object is used while titer runs ({dt} s, within {limit} s)",
          dt is not None and get("riak-rule.example") is None and get(rd) is None, errtext(t)[-400:])
    n_err = errtext(t).count("unknown action")
    set_redis_rules("listener h host broken.example -> bogus\n" + REDIS_RULES)
    dt = took(lambda: errtext(t).count("unknown action") > n_err, limit, pub)
    check(f"{label}: a broken rule in Redis is refused with its source and line ({dt} s); the rules in use stay",
          dt is not None and f"redis://127.0.0.1:{RP}/1/titer:rules:1: unknown action 'bogus'" in errtext(t) and
          get(rd) is None and get(rk) is None and get("fine.example") == OK and "src-pw" not in errtext(t),
          errtext(t)[-400:])
    set_redis_rules(REDIS_RULES)
    riak_put("/types/conf/buckets/titer/keys/rules", RIAK_RULES)
    dt = took(lambda: get(rd) == OK and get(rk) == OK, limit, pub)
    check(f"{label}: the rules removed from Redis and Riak: both names allowed again ({dt} s)",
          dt is not None and get("riak-rule.example") is None, errtext(t)[-400:])


# ==== run 1: every Redis and Riak use at once ===========================================================
admin.cmd("SELECT", 1)
REDIS_RULES = f"listener h hostlist rads,kads -> deny\nlistener h -> upstream 127.0.0.1:{OP}\n"
RIAK_RULES = "listener h host riak-rule.example -> deny\n"
admin.cmd("SET", "titer:rules", REDIS_RULES)
admin.cmd("SADD", "titer:ads", "ads.example", ".track.example")
riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n")
riak_put("/types/conf/buckets/titer/keys/rules", RIAK_RULES)
admin.cmd("SELECT", 0)
R1 = (f"rules riak://127.0.0.1:{KP}/types/conf/buckets/titer/keys/rules\n"
      f"rules redis://src:src-pw@127.0.0.1:{RP}/1/titer:rules\n"
      f"list rads redis://src:src-pw@127.0.0.1:{RP}/1/titer:ads format plain\n"
      f"list kads riak://127.0.0.1:{KP}/titer/ads\n"
      "source_interval 30s\n"
      f"events redis://ev:ev-pw@127.0.0.1:{RP}/3/titer:events\n"
      f"account_redis redis://acct:acct-pw@127.0.0.1:{RP}/4/titer:acct\naccount_interval 1s\n")
mon = Resp(RP, None, PW)
mon.send("MONITOR")
assert mon.reply() == "OK"
monitored = []


def monitor_loop():
    while True:
        try:
            monitored.append(mon.reply())
        except (OSError, ConnectionError):
            return


threading.Thread(target=monitor_loop, daemon=True).start()
evsub = Resp(RP, None, PW)
evsub.cmd("SELECT", 3)
evsub.send("SUBSCRIBE", "titer:events")
assert evsub.reply()[0] == b"subscribe"
events = []


def event_loop():
    while True:
        try:
            m = evsub.reply()
        except (OSError, ConnectionError):
            return
        if isinstance(m, list) and m[0] == b"message":
            events.append(json.loads(m[2]))


threading.Thread(target=event_loop, daemon=True).start()
t = start_titer(R1, "run1", rules=False)
check("run 1: rules from a Redis string and a Riak object (types path), lists from a Redis set and a Riak object",
      get("ads.example") is None and get("x.track.example") is None and get("riak-ad.example") is None and
      get("riak-rule.example") is None and get("fine.example") == OK,
      [get(h) for h in ("ads.example", "riak-rule.example", "fine.example")])


def mon_cmds():
    out = []
    for m in list(monitored):
        if isinstance(m, str):
            g = re.match(r'[\d.]+ \[(\d+) [^\]]+\] (.*)', m)
            if g:
                out.append((int(g.group(1)), [x.strip('"') for x in re.findall(r'"(?:[^"\\]|\\.)*"', g.group(2))]))
    return out


cmds = mon_cmds()
check("Redis (MONITOR): GET titer:rules and SMEMBERS titer:ads in database 1, SUBSCRIBE titer:reload",
      (1, ["GET", "titer:rules"]) in cmds and (1, ["SMEMBERS", "titer:ads"]) in cmds and
      any(c[1] == ["SUBSCRIBE", "titer:reload"] for c in cmds), cmds[:20])
check("Redis: titer is a subscriber of titer:reload (PUBSUB NUMSUB)",
      admin.cmd("PUBSUB", "NUMSUB", "titer:reload") == [b"titer:reload", 1])

# push: a new name in the set, a change of the Riak object, one PUBLISH (source_interval 30 s: only the push)
admin.cmd("SELECT", 1)
admin.cmd("SADD", "titer:ads", "pushed.example")
riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n0.0.0.0 riak-pushed.example\n")
admin.cmd("SELECT", 0)
tp = time.monotonic()
admin.cmd("PUBLISH", "titer:reload", "now")
ok = wait_for(lambda: get("pushed.example") is None and get("riak-pushed.example") is None, 5, 0.05)
dt = time.monotonic() - tp
check(f"PUBLISH titer:reload: the Redis set and the Riak object changed are used at once ({dt:.2f} s; "
      "source_interval 30 s)", ok and dt < 2, (get("pushed.example"), get("riak-pushed.example")))
n_reload = errtext(t).count("rules reloaded")
admin.cmd("PUBLISH", "titer:reload", "again")
ok = wait_for(lambda: errtext(t).count("rules reloaded") > n_reload, 3, 0.05)
check("PUBLISH with nothing changed: rebuilt from the same sources (every message reloads), the names stay denied",
      ok and get("pushed.example") is None and get("riak-pushed.example") is None and get("fine.example") == OK,
      errtext(t)[-600:])
live_rules(t, "push", True, 1.0)              # source_interval 30 s: only PUBLISH can be this fast

# traffic: allowed and denied hosts
for h in ("fine.example", "fine.example", "ads.example", "riak-rule.example", "x.track.example"):
    get(h)

check(f"events: one JSON message per denied connection ({len(denied_hosts)}) PUBLISHed on titer:events "
      "(database 3, ACL user ev), with the fields of the access log",
      wait_for(lambda: sorted(e["host"] for e in events) == sorted(denied_hosts), 5) and
      all(e.get("listener") == "h" and e.get("result") == "denied" and e.get("client", "").startswith("127.0.0.1:")
          for e in events), (sorted(denied_hosts), events[:3]))
pubs = [c for c in mon_cmds() if c[1][:1] == ["PUBLISH"] and c[1][1] == "titer:events"]
check("events: as many PUBLISH titer:events as denied connections, in database 3",
      len(pubs) == len(events) and all(c[0] == 3 for c in pubs), (len(pubs), len(events)))
st_before = stats()
rc = stop_titer(t)
check("run 1: titer stops (exit 0)", rc == 0, errtext(t)[-400:])
acct = Resp(RP, None, PW)
acct.cmd("SELECT", 4)


def hash_of(key):
    r = acct.cmd("HGETALL", key)
    return {r[i].decode(): int(r[i + 1]) for i in range(0, len(r), 2)}


hosts = {h["host"]: h for h in st_before.get("hosts", [])}
fine = hash_of("titer:acct:host:fine.example")
ads = hash_of("titer:acct:host:ads.example")
check("account_redis: HINCRBY titer:acct:host:NAME in database 4 (ACL user acct); after the stop the hashes "
      "hold titer's counts", fine.get("conns", 0) >= 2 and fine.get("down", 0) > 0 and ads.get("denied", 0) >= 2 and
      (not hosts or (fine.get("conns") == hosts.get("fine.example", {}).get("conns", fine.get("conns")))),
      (fine, ads, hosts.get("fine.example")))
clients = acct.cmd("KEYS", "titer:acct:client:*")
check("account_redis: a hash per client (titer:acct:client:127.0.0.1)", b"titer:acct:client:127.0.0.1" in clients,
      clients)
e1 = errtext(t)
check("run 1: no Redis error in titer's messages (NOPERM, WRONGTYPE, ERR), no password",
      not re.search(r"NOPERM|WRONGTYPE|-ERR|failing", e1) and not any(p in e1 for p, _, _ in USERS.values()) and
      PW not in e1, e1[-800:])

# ==== run 1b: the same changes seen by the poll alone (redis_channel off, source_interval 1 s) =========
R1B = (f"rules riak://127.0.0.1:{KP}/types/conf/buckets/titer/keys/rules\n"
       f"rules redis://src:src-pw@127.0.0.1:{RP}/1/titer:rules\n"
       f"list rads redis://src:src-pw@127.0.0.1:{RP}/1/titer:ads format plain\n"
       f"list kads riak://127.0.0.1:{KP}/titer/ads\nsource_interval 1s\nredis_channel off\n")
t = start_titer(R1B, "run1b", rules=False)
check("run 1b: redis_channel off: titer does not subscribe (PUBSUB NUMSUB 0)",
      admin.cmd("PUBSUB", "NUMSUB", "titer:reload") == [b"titer:reload", 0])
live_rules(t, "poll", False, 3.0)               # within source_interval 1 s and the rebuild
check("run 1b: titer stops (exit 0)", stop_titer(t) == 0, errtext(t)[-400:])

# ==== Riak siblings: refused at start ==================================================================
for b in ("0.0.0.0 one.example\n", "0.0.0.0 two.example\n"):
    riak_put("/types/sib/buckets/titer/keys/l", b)
SIB = f"list s riak://127.0.0.1:{KP}/types/sib/buckets/titer/keys/l\n"
conf = os.path.join(work, "sib.conf")
open(conf, "w").write(f"listen 127.0.0.1:{HP} reverse name=h\n" + SIB + f"rules {os.path.join(work, 'r.conf')}\nsource_timeout 2s\nhealth_check off\n")
r = subprocess.run([TITER, "-c", conf], capture_output=True, text=True, timeout=20)
check("Riak: an object with siblings (allow_mult, two PUTs) is refused at start, the source named",
      r.returncode == 1 and "list s:" in r.stderr and "sibling" in r.stderr.lower(), (r.returncode, r.stderr[-400:]))

print(f"{os.path.relpath(__file__, ROOT)}: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
