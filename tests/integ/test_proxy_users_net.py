#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""proxy_users and proxy_user_features from the real servers: Redis 7.4 (redis:7.4.12-alpine, an ACL user
allowed only SELECT, HGETALL and SUBSCRIBE) and Riak KV 2.2.3 (titer-test-riak:2.2.3), each in a Docker
container with its port published on the loopback address; titer, an origin and the clients run on the host.
On FreeBSD and OpenBSD (tests/integ/redisrun.py) the system's redis-server and, Riak having no package there,
tests/integ/fakeriak.py (Riak's HTTP API for objects; a pause is SIGSTOP).

Run 1 (Redis hashes, redis_channel): logins and features of HTTP proxy (plain requests and CONNECT) and
SOCKS5 (CONNECT and UDP ASSOCIATE) as the hashes say; 403 / reply 2 and the result user-feature with the
login in the access log; HSET and HDEL seen at once after a PUBLISH on titer:reload (source_interval 30 s);
open tunnels of a removed login or a removed feature ended (user-revoked), a login on a connection accepted
before the change checked against the new logins; more users than the limit (no more users allowed); the hash
deleted: no logins at all;
a key of the wrong type and a feature name that does not exist keep the logins in use; titer -t fetches
both and names the mistake. Run 2 (Riak objects, the poll alone, source_interval 1 s): the logins and
features of the objects, a change of each seen by the poll, Riak down and the object deleted (404): the logins in
use stay, the object emptied: no logins at all. A refused reload makes no new version. Run 3: a refresh that failed (a typo in a features file) is built again at the next
poll once fixed; a users change does not read admin_users again. Run 4: a server that trickles its answer holds
up no titerctl command.

usage: tests/integ/test_proxy_users_net.py [path/to/titer]     (exit 77 = skipped)
proves: F-USERS-NET F-USER-FEATURES F-USERS-REVOKE F-USERS-LIMIT F-USERS-RETRY
"""
import atexit, http.server, json, os, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from ports import free_port                     # tests/integ/ports.py
import redisrun                                 # tests/integ/redisrun.py: the containers, or the BSDs' servers
REDIS_IMAGE = "redis:7.4.12-alpine"
RIAK_IMAGE = os.environ.get("TITER_RIAK_IMAGE", "titer-test-riak:2.2.3")   # titer-test-riak:3.x: Riak KV 3.2.6

TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"netsrc", "httpproxy", "socks"} <= set(FEATURES):
    print("SKIP: titer was built without netsrc, httpproxy or socks")
    sys.exit(77)
_ok, _why = redisrun.available(REDIS_IMAGE)
if not _ok:
    print(f"SKIP: {_why}")
    sys.exit(77)
# Riak: its container on Linux; on the BSDs (no Riak package) tests/integ/fakeriak.py, Riak's HTTP API for objects
FAKERIAK = redisrun.native() is not None
if not FAKERIAK and subprocess.run(["docker", "image", "inspect", RIAK_IMAGE], capture_output=True).returncode:
    print(f"SKIP: {RIAK_IMAGE} missing (make servers-images)")
    sys.exit(77)

work = tempfile.mkdtemp(prefix="titer-pusers-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0
_t_last = [time.monotonic()]
TAG = f"titer-pusers-{os.getpid()}"
containers, procs = [], []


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


def wait_for(cond, timeout, step=0.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


def docker(*a, check=True, timeout=180):
    r = subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"docker {' '.join(a)}: {r.stderr.strip()}")
    return r.stdout


def cleanup():
    for p in procs:
        if p.poll() is None:
            p.kill()
    for c in containers:
        c.stop() if hasattr(c, "stop") else subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    shutil.rmtree(work, ignore_errors=True)


atexit.register(cleanup)


# ---- a RESP client (the Redis protocol specification) -----------------------------------------------------
class Resp:
    def __init__(self, port, user=None, pw=None, timeout=5):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.f = self.s.makefile("rb")
        if pw is not None:
            r = self.cmd("AUTH", *([user] if user else []), pw)
            if r != "OK":
                raise RuntimeError(f"AUTH: {r}")

    def reply(self):
        l = self.f.readline().rstrip(b"\r\n")
        t, v = l[:1], l[1:]
        if t == b"+":
            return v.decode()
        if t == b"-":
            return RuntimeError(v.decode())
        if t == b":":
            return int(v)
        if t == b"$":
            return None if int(v) < 0 else self.f.read(int(v) + 2)[:-2]
        if t == b"*":
            return [self.reply() for _ in range(int(v))]
        raise RuntimeError(f"RESP: {l!r}")

    def cmd(self, *args):
        out = b"*%d\r\n" % len(args)
        for a in args:
            a = a if isinstance(a, bytes) else str(a).encode()
            out += b"$%d\r\n%s\r\n" % (len(a), a)
        self.s.sendall(out)
        return self.reply()


# ---- the servers ---------------------------------------------------------------------------------------
PW = "adm1n-pw"
RP, KP = free_port(), free_port()
REDIS, RIAK = f"{TAG}-redis", f"{TAG}-riak"
REDIS_S = redisrun.Redis(REDIS, REDIS_IMAGE, {6379: RP}, ["--requirepass", PW, "--save", "", "--appendonly", "no"],
                         memory="1g")
containers.append(REDIS_S)
if FAKERIAK:
    RIAK_S = redisrun.FakeRiak(KP, os.path.join(work, "riak.log"))
    containers.append(RIAK_S)
else:
    docker("run", "-d", "--memory=2g", "--memory-swap=2g", "--pids-limit=2048", "--name", RIAK,
           "-p", f"127.0.0.1:{KP}:8098", RIAK_IMAGE)
    containers.append(RIAK)


def redis_up():
    try:
        return Resp(RP, None, PW, timeout=2).cmd("PING") == "PONG"
    except (OSError, RuntimeError):
        return False


def riak_put(key, body):
    req = urllib.request.Request(f"http://127.0.0.1:{KP}/buckets/titer/keys/{key}", data=body.encode(), method="PUT",
                                 headers={"Content-Type": "text/plain"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status in (200, 204)


def riak_up():
    try:
        return riak_put("probe", "p")
    except OSError:
        return False


t0 = time.monotonic()
up = wait_for(redis_up, 30, 0.25) and wait_for(riak_up, 90, 0.5)
check(f"the servers are up: Redis, Riak ({time.monotonic() - t0:.1f} s)", up)
if not up:
    sys.exit(1)
admin = Resp(RP, None, PW)
# the ACL user titer logs in as: only what titer.conf(5) names for proxy_users from Redis
assert admin.cmd("ACL", "SETUSER", "users", "reset", "on", ">users-pw", "~titer:*", "&titer:reload",
                 "+select", "+hgetall", "+subscribe") == "OK"
admin.cmd("SELECT", 2)
admin.cmd("HSET", "titer:users", "alice", "a:pw", "bob", "b-pw")        # a password may hold ':'
admin.cmd("HSET", "titer:feat", "alice", "role=office", "bob", "http, udp")


# ---- an origin, the clients ----------------------------------------------------------------------------
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"hello origin\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


OP = free_port()
class Quiet(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass                                 # a tunnel titer ended (user-revoked) resets the origin's side


origin = Quiet(("127.0.0.1", OP), Origin)
threading.Thread(target=origin.serve_forever, daemon=True).start()


def basic(user, pw):
    import base64
    return base64.b64encode(f"{user}:{pw}".encode()).decode()


def http_status(port, user, pw, connect):
    """the status of a plain request (GET http://...) or a CONNECT through the proxy listener (0: no answer)"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError:
        return 0
    auth = f"Proxy-Authorization: Basic {basic(user, pw)}\r\n" if user else ""
    if connect:
        s.sendall(f"CONNECT 127.0.0.1:{OP} HTTP/1.1\r\nHost: 127.0.0.1:{OP}\r\n{auth}\r\n".encode())
    else:
        s.sendall(f"GET http://127.0.0.1:{OP}/ HTTP/1.1\r\nHost: 127.0.0.1:{OP}\r\n{auth}\r\n".encode())
    data = b""
    try:
        while b"\r\n" not in data:
            d = s.recv(4096)
            if not d:
                break
            data += d
    except OSError:
        pass
    s.close()
    try:
        return int(data.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def socks_reply(port, user, pw, cmd=1):
    """the reply code of a SOCKS5 request after the login (-1: the login failed)"""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"\x05\x01\x02")
    if s.recv(2) != b"\x05\x02":
        return -2
    u, p = user.encode(), pw.encode()
    s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
    if s.recv(2) != b"\x01\x00":
        s.close()
        return -1
    s.sendall(b"\x05" + bytes([cmd]) + b"\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", OP))
    r = s.recv(10)
    s.close()
    return r[1] if len(r) >= 2 else -3


def hold_connect(port, user, pw):
    """an open CONNECT tunnel (the socket), or None"""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"CONNECT 127.0.0.1:{OP} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {basic(user, pw)}\r\n\r\n"
              .encode())
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(4096)
        if not d:
            return None
        head += d
    return s if head.startswith(b"HTTP/1.1 200") else None


def hold_socks(port, user, pw):
    """an open SOCKS5 CONNECT (the socket), or None"""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    u, p = user.encode(), pw.encode()
    s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
    if s.recv(2) != b"\x01\x00":
        return None
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", OP))
    r = s.recv(10)
    return s if len(r) == 10 and r[1] == 0 else None


def closed(s, timeout=5):
    """titer ended the connection within timeout"""
    s.settimeout(timeout)
    try:
        return s.recv(1) == b""
    except ConnectionResetError:
        return True
    except OSError:
        return False


# ---- titer ---------------------------------------------------------------------------------------------
RULES = os.path.join(work, "rules.conf")
open(RULES, "w").write("* -> allow\n")


def start_titer(name, users, feat, extra=""):
    hp, sp = free_port(), free_port()
    acc = os.path.join(work, f"{name}.access")
    conf = os.path.join(work, f"{name}.conf")
    open(conf, "w").write(f"listen 127.0.0.1:{hp} proxy name=hp\nlisten 127.0.0.1:{sp} socks name=sp\n"
                          f"rules {RULES}\naccess_log {acc} json\nproxy_users {users}\nproxy_user_features {feat}\n"
                          f"{extra}")
    log = open(os.path.join(work, f"{name}.log"), "w+")
    p = subprocess.Popen([TITER, "-c", conf], stdout=log, stderr=subprocess.STDOUT)
    procs.append(p)
    ok = wait_for(lambda: p.poll() is None and http_status(hp, "", "", False) == 407, 15, 0.2)
    return p, hp, sp, acc, log, conf, ok


def logtext(t):
    t[4].flush()
    return open(t[4].name).read()


def records(acc):
    try:
        return [json.loads(l) for l in open(acc) if l.strip()]
    except (OSError, ValueError):
        return []


def stop(t):
    t[0].terminate()
    try:
        return t[0].wait(10)
    except subprocess.TimeoutExpired:
        t[0].kill()
        return -9


# ==== run 1: Redis hashes, pushed by PUBLISH titer:reload ===================================================
RU = f"redis://users:users-pw@127.0.0.1:{RP}/2/titer:users"
RF = f"redis://users:users-pw@127.0.0.1:{RP}/2/titer:feat"
t = start_titer("r1", RU, RF, "source_interval 30s\nproxy_role office connect,socks\nproxy_role tunnel connect\n")
check("run 1: titer starts with proxy_users and proxy_user_features from Redis hashes (ACL user: SELECT, HGETALL, "
      "SUBSCRIBE only)", t[6], logtext(t)[-600:])
hp, sp, acc = t[1], t[2], t[3]
got = {
    "alice connect": http_status(hp, "alice", "a:pw", True), "alice http": http_status(hp, "alice", "a:pw", False),
    "bob http": http_status(hp, "bob", "b-pw", False), "bob connect": http_status(hp, "bob", "b-pw", True),
    "wrong password": http_status(hp, "alice", "a:pX", True), "no login": http_status(hp, "", "", True),
}
check("HTTP proxy: alice (office role) gets CONNECT 200 and 403 for a plain request; bob (http, udp) the other "
      "way round; a wrong password and none get 407",
      got == {"alice connect": 200, "alice http": 403, "bob http": 200, "bob connect": 403, "wrong password": 407,
              "no login": 407}, got)
got = {"alice connect": socks_reply(sp, "alice", "a:pw"), "alice udp": socks_reply(sp, "alice", "a:pw", 3),
       "bob connect": socks_reply(sp, "bob", "b-pw"), "bob udp": socks_reply(sp, "bob", "b-pw", 3),
       "wrong": socks_reply(sp, "bob", "x")}
check("SOCKS5: alice CONNECT succeeds (0), UDP ASSOCIATE gets reply 2; bob the other way round; a wrong "
      "password fails the login", got == {"alice connect": 0, "alice udp": 2, "bob connect": 2, "bob udp": 0,
                                          "wrong": -1}, got)
wait_for(lambda: sum(r.get("result") == "user-feature" for r in records(acc)) >= 4, 5)
uf = sorted((r.get("user"), r.get("listener")) for r in records(acc) if r.get("result") == "user-feature")
check("access log: each refusal is user-feature with the login and the listener",
      uf == [("alice", "hp"), ("alice", "sp"), ("bob", "hp"), ("bob", "sp")] and
      open(acc).read().count('"result":"user-feature"') == 4, uf)   # the grep of handbook chapter 4
mon = Resp(RP, None, PW, timeout=10)
check("Redis: titer subscribed to titer:reload as the ACL user (PUBSUB NUMSUB 1)",
      mon.cmd("PUBSUB", "NUMSUB", "titer:reload")[1] == 1)

# HSET a new user, HDEL alice, one PUBLISH: seen at once (source_interval 30 s: only the push)
admin.cmd("HSET", "titer:users", "carol", "c-pw")
admin.cmd("HSET", "titer:feat", "carol", "all")
admin.cmd("HDEL", "titer:users", "alice")
t1 = time.monotonic()
admin.cmd("PUBLISH", "titer:reload", "users")
ok = wait_for(lambda: http_status(hp, "carol", "c-pw", False) == 200, 5)
dt = time.monotonic() - t1
check(f"PUBLISH titer:reload: carol (HSET, feature all) logs in, alice (HDEL) gets 407, bob unchanged ({dt:.2f} s)",
      ok and dt < 3 and http_status(hp, "alice", "a:pw", True) == 407 and socks_reply(sp, "carol", "c-pw", 3) == 0 and
      http_status(hp, "bob", "b-pw", False) == 200, (ok, dt, logtext(t)[-400:]))
# the subscription cut (CLIENT KILL): a change PUBLISHed meanwhile is missed, so titer fetches once when it is
# subscribed again (after its first wait of 5 s), not at the next poll (source_interval 30 s)
admin.cmd("CLIENT", "KILL", "TYPE", "pubsub")
time.sleep(0.5)
admin.cmd("HSET", "titer:users", "zed", "z-pw")
admin.cmd("PUBLISH", "titer:reload", "lost")
t1 = time.monotonic()
ok = wait_for(lambda: http_status(hp, "zed", "z-pw", False) != 407, 12)         # zed has no features: 403
check(f"a subscription that comes back after an outage fetches once: the change made meanwhile is used "
      f"({time.monotonic() - t1:.1f} s; source_interval 30 s)", ok and time.monotonic() - t1 < 10, logtext(t)[-400:])
admin.cmd("HDEL", "titer:users", "zed")             # the user counts of the checks below stay as they are
admin.cmd("PUBLISH", "titer:reload", "x")
wait_for(lambda: http_status(hp, "zed", "z-pw", False) == 407, 5)
check("titer logs the new logins: 'proxy_users reloaded (a network source changed)'",
      "proxy_users reloaded (a network source changed)" in logtext(t), logtext(t)[-400:])

# a feature that does not exist: refused, the logins in use stay
admin.cmd("HSET", "titer:feat", "bob", "http,bogus")
admin.cmd("PUBLISH", "titer:reload", "users")
ok = wait_for(lambda: "unknown feature, word 2 of the line" in logtext(t), 5)
check("an unknown feature in the hash: logged with the source (no password), line and word (not the word itself), "
      "the logins in use stay",
      ok and "redis://127.0.0.1:" in logtext(t) and "users-pw" not in logtext(t) and "bogus" not in logtext(t) and
      http_status(hp, "bob", "b-pw", False) == 200 and http_status(hp, "carol", "c-pw", True) == 200,
      logtext(t)[-500:])
r = subprocess.run([TITER, "-t", "-c", t[5]], capture_output=True, text=True, timeout=30)
check("titer -t fetches both hashes and names the mistake (exit 1)",
      r.returncode == 1 and "unknown feature, word 2 of the line" in r.stderr and "bogus" not in r.stderr,
      (r.returncode, r.stderr))
admin.cmd("HSET", "titer:feat", "bob", "http")
r = subprocess.run([TITER, "-t", "-c", t[5]], capture_output=True, text=True, timeout=30)
check("titer -t with good hashes: exit 0", r.returncode == 0, (r.returncode, r.stderr))

# open connections of a login that is removed, or loses the feature it uses, are ended (user-revoked)
admin.cmd("HSET", "titer:users", "dan", "d-pw", "eve", "e-pw")
admin.cmd("HSET", "titer:feat", "dan", "connect", "eve", "role=office")
admin.cmd("PUBLISH", "titer:reload", "users")
wait_for(lambda: http_status(hp, "dan", "d-pw", True) == 200, 5)
td, te, tb = hold_connect(hp, "dan", "d-pw"), hold_socks(sp, "eve", "e-pw"), hold_connect(hp, "eve", "e-pw")
check("tunnels open: dan's CONNECT, eve's SOCKS5 CONNECT and CONNECT", td and te and tb)
pending = socket.create_connection(("127.0.0.1", hp), timeout=5)     # accepted now, the login comes later
admin.cmd("HDEL", "titer:users", "dan")
admin.cmd("HSET", "titer:feat", "eve", "role=tunnel")
t1 = time.monotonic()
admin.cmd("PUBLISH", "titer:reload", "users")
ok = td and te and closed(td) and closed(te)
dt = time.monotonic() - t1
check(f"PUBLISH: dan's tunnel (login removed) and eve's SOCKS tunnel (role changed) are ended ({dt:.2f} s); "
      "eve's CONNECT tunnel (connect kept) stays", ok and dt < 3 and tb and not closed(tb, 0.5), logtext(t)[-400:])
wait_for(lambda: sum(r.get("result") == "user-revoked" for r in records(acc)) >= 2, 5)
rv = sorted((r.get("user"), r.get("listener")) for r in records(acc) if r.get("result") == "user-revoked")
check("access log: user-revoked with the login; titer logs the number ended",
      rv == [("dan", "hp"), ("eve", "sp")] and "2 open connection(s) ended (user-revoked)" in logtext(t), (rv, logtext(t)[-300:]))
pending.sendall(f"CONNECT 127.0.0.1:{OP} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic {basic('dan', 'd-pw')}\r\n\r\n"
                .encode())
st = pending.recv(64)
check("a connection accepted before the change, logging in after it: checked against the new logins (407)",
      st.startswith(b"HTTP/1.1 407"), st)
admin.cmd("HSET", "titer:users", "eve", "e-pw2")       # eve's password changed: her open tunnel was the old one's
admin.cmd("PUBLISH", "titer:reload", "users")
check("a changed password: the tunnel opened with the old one is ended, the new one logs in, the old one gets 407",
      tb and closed(tb) and http_status(hp, "eve", "e-pw2", True) == 200 and http_status(hp, "eve", "e-pw", True) == 407,
      logtext(t)[-300:])
for x in (td, te, tb, pending):
    if x:
        x.close()

# more users than the limit: the first 1024 by name are used, the log says no more users are allowed
admin.cmd("HSET", "titer:users", *[a for i in range(1030) for a in (f"z{i:04d}", f"zp{i}")])
admin.cmd("PUBLISH", "titer:reload", "users")
ok = wait_for(lambda: "no more users allowed" in logtext(t), 5)
check("1033 users in the hash: 'no more users allowed: at most 1024, 9 more' logged; the 1024 first by name log in "
      "(bob, carol, eve, z0000-z1020; z1020 has no features: 403), z1021 on cannot (407)", ok and "at most 1024, 9 more" in logtext(t) and
      http_status(hp, "carol", "c-pw", False) == 200 and http_status(hp, "z1020", "zp1020", False) == 403 and
      http_status(hp, "z1021", "zp1021", False) == 407 and
      http_status(hp, "bob", "b-pw", False) == 200,
      (ok, [l for l in logtext(t).splitlines() if "users" in l][-3:], http_status(hp, "carol", "c-pw", False),
       http_status(hp, "z1020", "zp1020", False), http_status(hp, "z1021", "zp1021", False)))
admin.cmd("HDEL", "titer:users", *[f"z{i:04d}" for i in range(1030)])

# every login removed: none left, every client refused (never the logins of before)
admin.cmd("DEL", "titer:users")
admin.cmd("PUBLISH", "titer:reload", "users")
ok = wait_for(lambda: "no users: every client of the proxy and socks listeners is refused" in logtext(t), 5)
check("DEL of the users hash: no logins at all, bob and carol get 407 and a failed SOCKS login",
      ok and http_status(hp, "bob", "b-pw", False) == 407 and http_status(hp, "carol", "c-pw", True) == 407 and
      socks_reply(sp, "carol", "c-pw") == -1 and http_status(hp, "", "", True) == 407, logtext(t)[-400:])
admin.cmd("HSET", "titer:users", "bob", "b-pw", "carol", "c-pw")
admin.cmd("PUBLISH", "titer:reload", "users")
check("the hash made again: the logins work again", wait_for(lambda: http_status(hp, "bob", "b-pw", False) == 200, 5))

# the key of the wrong type: the fetch fails, the logins in use stay
admin.cmd("DEL", "titer:users")
admin.cmd("SET", "titer:users", "carol:c-pw")
admin.cmd("PUBLISH", "titer:reload", "users")
ok = wait_for(lambda: "WRONGTYPE" in logtext(t), 5)
check("proxy_users key of another type (a string): WRONGTYPE logged, the logins in use stay",
      ok and http_status(hp, "carol", "c-pw", False) == 200 and http_status(hp, "bob", "b-pw", False) == 200,
      logtext(t)[-500:])
check("run 1: titer stops (exit 0)", stop(t) == 0, logtext(t)[-300:])
admin.cmd("DEL", "titer:users")
admin.cmd("HSET", "titer:users", "carol", "c-pw")
r = subprocess.run([TITER, "-t", "-c", t[5]], capture_output=True, text=True, timeout=30)
admin.cmd("ACL", "SETUSER", "users", "-hgetall")
r2 = subprocess.run([TITER, "-t", "-c", t[5]], capture_output=True, text=True, timeout=30)
check("titer -t: an ACL user without HGETALL is refused (NOPERM named), with it exit 0",
      r.returncode == 0 and r2.returncode == 1 and "NOPERM" in r2.stderr, (r.stderr, r2.stderr))
admin.cmd("ACL", "SETUSER", "users", "+hgetall")

# ==== run 2: Riak objects, the poll alone (source_interval 1 s) ==============================================
riak_put("users", "# logins\ndave:d-pw\nerin:e-pw\n")
riak_put("feat", "dave:role=browser\nerin:socks\n")
KU, KF = f"riak://127.0.0.1:{KP}/titer/users", f"riak://127.0.0.1:{KP}/titer/feat"
t = start_titer("r2", KU, KF, "source_interval 1s\nsource_timeout 500ms\nproxy_role browser http\n")
check("run 2: titer starts with proxy_users and proxy_user_features from Riak objects", t[6], logtext(t)[-600:])
hp, sp = t[1], t[2]
got = (http_status(hp, "dave", "d-pw", False), http_status(hp, "dave", "d-pw", True), socks_reply(sp, "erin", "e-pw"),
       socks_reply(sp, "erin", "e-pw", 3))
check("Riak: dave (browser role) 200 / CONNECT 403, erin (socks) CONNECT 0 / UDP 2", got == (200, 403, 0, 2), got)
riak_put("feat", "dave:http,connect\nerin:socks\n")
t1 = time.monotonic()
ok = wait_for(lambda: http_status(hp, "dave", "d-pw", True) == 200, 5)
dt = time.monotonic() - t1
check(f"Riak: a changed features object is seen by the poll ({dt:.2f} s, source_interval 1 s)", ok and dt < 3,
      logtext(t)[-400:])
riak_put("users", "dave:d-pw2\n")
ok = wait_for(lambda: http_status(hp, "dave", "d-pw2", False) == 200, 5)
check("Riak: a changed users object: the new password works, the old one and erin (removed) get 407 / a failed login",
      ok and http_status(hp, "dave", "d-pw", False) == 407 and socks_reply(sp, "erin", "e-pw") == -1,
      logtext(t)[-400:])
RIAK_S.pause() if FAKERIAK else docker("pause", RIAK)
try:
    logged = wait_for(lambda: "using the copy fetched last" in logtext(t), 8)   # a poll fails after 500 ms
    ok = logged and http_status(hp, "dave", "d-pw2", True) == 200
finally:
    RIAK_S.unpause() if FAKERIAK else docker("unpause", RIAK)
check("Riak unreachable (paused): the poll fails and is logged, the logins in use stay", ok, logtext(t)[-500:])
req = urllib.request.Request(f"http://127.0.0.1:{KP}/buckets/titer/keys/users", method="DELETE")
urllib.request.urlopen(req, timeout=10).close()
ok = wait_for(lambda: logtext(t).count("no such object; using the copy fetched last") >= 2, 5)
check("Riak: the users object deleted (404, as in an outage): logged at each poll, the logins in use stay",
      ok and http_status(hp, "dave", "d-pw2", False) == 200, logtext(t)[-400:])
riak_put("users", "")
ok = wait_for(lambda: http_status(hp, "dave", "d-pw2", False) == 407, 5)
check("Riak: the users object emptied: no logins at all, the warning logged",
      ok and "no users: every client" in logtext(t), logtext(t)[-400:])
check("run 2: titer stops (exit 0)", stop(t) == 0, logtext(t)[-300:])

# ==== run 3: a refresh that failed is tried again; the rest of the version is not read again ===================
riak_put("users3", "fay:f-pw\ngus:g-pw\n")
FEAT3, ADMU = os.path.join(work, "feat3"), os.path.join(work, "admin_users")
open(FEAT3, "w").write("fay:all\ngus:all\n")
open(ADMU, "w").write("ops:ops-pw\n")
os.chmod(ADMU, 0o600)
AP, CTL3 = free_port(), os.path.join(work, "r3.sock")
t = start_titer("r3", f"riak://127.0.0.1:{KP}/titer/users3", FEAT3,
                f"source_interval 1s\nadmin 127.0.0.1:{AP}\nadmin_users {ADMU}\nadmin_socket {CTL3}\n")
hp = t[1]
check("run 3: titer starts (users from Riak, features from a file, admin_users)", t[6] and
      http_status(hp, "fay", "f-pw", True) == 200, logtext(t)[-400:])
open(FEAT3, "w").write("fay:all\ngus:htp\n")          # a typo, no reload asked for
riak_put("users3", "gus:g-pw\n")                      # fay removed meanwhile
ok = wait_for(lambda: "tried again every source_interval" in logtext(t), 5)
check("a refresh that fails (a typo in the features file): logged, the logins in use stay (fay still 200)",
      ok and http_status(hp, "fay", "f-pw", True) == 200, logtext(t)[-400:])
open(FEAT3, "w").write("fay:all\ngus:all\n")
t1 = time.monotonic()
ok = wait_for(lambda: http_status(hp, "fay", "f-pw", True) == 407, 5)
check(f"the typo fixed: the next poll builds again, fay (removed) gets 407 ({time.monotonic() - t1:.2f} s)",
      ok and http_status(hp, "gus", "g-pw", True) == 200, logtext(t)[-400:])
open(ADMU, "w").write("a line without a colon\n")         # broken: a reload would refuse it
riak_put("users3", "gus:g-pw\nhal:h-pw\n")
ok = wait_for(lambda: http_status(hp, "hal", "h-pw", False) == 403, 5)       # hal: no features line
check("a users change does not read admin_users (and the other files of a reload) again: applied although "
      "admin_users is broken now", ok, logtext(t)[-400:])
r = subprocess.run([TITER, "ctl", "-s", CTL3, "reload"], capture_output=True, text=True, timeout=30)
check("a reload reads them all: refused for the broken admin_users",
      r.returncode != 0 and "expected user:password" in r.stderr + r.stdout, (r.returncode, r.stdout, r.stderr))
open(ADMU, "w").write("ops:ops-pw\n")
conf3 = open(t[5]).read()
open(t[5], "w").write(conf3 + "this is no directive\n")
n0 = logtext(t).count("proxy_users reloaded")
r = subprocess.run([TITER, "ctl", "-s", CTL3, "reload"], capture_output=True, text=True, timeout=30)
time.sleep(2.5)                                       # two polls
check("a refused reload (titer.conf with a mistake): no new version, no 'proxy_users reloaded', no revoke round",
      r.returncode != 0 and logtext(t).count("proxy_users reloaded") == n0 and
      http_status(hp, "gus", "g-pw", True) == 200, (r.returncode, logtext(t)[-400:]))
open(t[5], "w").write(conf3)
# proxy_users_max: 1100 users with the default 1024, then with proxy_users_max 2000 after a reload
riak_put("users3", "gus:g-pw\n" + "".join(f"m{i:04d}:mp{i}\n" for i in range(1099)))
ok = wait_for(lambda: "at most 1024, 76 more" in logtext(t), 5)
check("1100 users with the default limit: 'no more users allowed: at most 1024' (m1098 cannot log in: 407)",
      ok and http_status(hp, "m1098", "mp1098", True) == 407, logtext(t)[-300:])
open(t[5], "w").write(conf3 + "proxy_users_max 2000\n")
r = subprocess.run([TITER, "ctl", "-s", CTL3, "reload"], capture_output=True, text=True, timeout=30)
ok = wait_for(lambda: http_status(hp, "m1098", "mp1098", True) == 403, 5)   # logged in, no features line: 403
check("proxy_users_max 2000 and a reload: all 1100 used (m1098 logs in, 403 for want of a features line)",
      r.returncode == 0 and ok, (r.returncode, r.stderr, logtext(t)[-300:]))
open(t[5], "w").write(conf3.replace(f"riak://127.0.0.1:{KP}/titer/users3", f"riak://127.0.0.1:{KP}/titer/nosuch"))
t1 = time.monotonic()
r = subprocess.run([TITER, "ctl", "-s", CTL3, "reload"], capture_output=True, text=True, timeout=30)
check(f"a reload naming a users source that cannot be fetched: refused at once with the reason "
      f"({time.monotonic() - t1:.2f} s), the logins in use stay",
      r.returncode != 0 and "no such object" in r.stderr + r.stdout and http_status(hp, "gus", "g-pw", True) == 200,
      (r.returncode, r.stdout, r.stderr))
open(t[5], "w").write(conf3)
check("run 3: titer stops (exit 0)", stop(t) == 0, logtext(t)[-300:])

# ==== run 4: a slow server holds up no titerctl command (the fetch runs without the build lock) ===============
class Tarpit(threading.Thread):
    """a Riak stand-in: the users at once until slow is set, then one byte every 0.5 s"""
    daemon = True
    body = b"ida:i-pw\n"
    slow = False

    def run(self):
        while True:
            c, _ = srv.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            c.recv(4096)
            r = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(self.body) + 40, self.body + b"#" * 40)
            if not Tarpit.slow:
                c.sendall(r)
            else:
                for i in range(len(r)):
                    c.sendall(r[i:i + 1])
                    time.sleep(0.5)
        except OSError:
            pass
        finally:
            c.close()


TP = free_port()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", TP))
srv.listen(16)
Tarpit().start()
FEAT4 = os.path.join(work, "feat4")
open(FEAT4, "w").write("ida:all\n")
CTL4 = os.path.join(work, "r4.sock")
t = start_titer("r4", f"riak://127.0.0.1:{TP}/titer/users", FEAT4,
                f"source_interval 1s\nsource_timeout 1s\nadmin_socket {CTL4}\n")
check("run 4: titer starts with the users of the stand-in", t[6] and http_status(t[1], "ida", "i-pw", True) == 200,
      logtext(t)[-300:])
Tarpit.slow = True
time.sleep(1.5)                                       # a poll is in its slow fetch now (up to 10 s)
t1 = time.monotonic()
r = subprocess.run([TITER, "ctl", "-s", CTL4, "rules", "add", "host slow.example -> deny"], capture_output=True,
                   text=True, timeout=30)
dt = time.monotonic() - t1
check(f"titer ctl rules add while proxy_users trickles in: answered at once ({dt:.2f} s)",
      r.returncode == 0 and dt < 1.0, (r.returncode, r.stdout, r.stderr, dt))
t[0].send_signal(signal.SIGHUP)                       # a reload (titerctl reload would hold the control socket)
time.sleep(0.5)                                       # the reload fetches from the slow stand-in now
t1 = time.monotonic()
r = subprocess.run([TITER, "ctl", "-s", CTL4, "rules", "add", "host slow2.example -> deny"], capture_output=True,
                   text=True, timeout=30)
dt = time.monotonic() - t1
check(f"titer ctl rules add during a reload that fetches from the slow server: answered at once ({dt:.2f} s)",
      r.returncode == 0 and dt < 1.0, (r.returncode, r.stdout, r.stderr, dt))
rl = subprocess.Popen([TITER, "ctl", "-s", CTL4, "reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)                                       # a reload is under way, in its slow fetch
t1 = time.monotonic()
rc = stop(t)                                          # (before: the cut reload went on and crashed the stop)
rl.wait(30)
dt = time.monotonic() - t1
check(f"run 4: titer stops at once although a reload's fetch trickles (exit {rc}, {dt:.2f} s; not applied)",
      rc == 0 and dt < 2 and "applied" not in logtext(t).split("stopped")[-1],
      logtext(t)[-300:])

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
