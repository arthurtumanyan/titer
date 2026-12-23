#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The password of a redis:// URL read from a file (?password_file=PATH, titer.conf(5) SOURCES) against a real
Redis (redis:7.4.12-alpine in a Docker container on Linux, the system's redis-server on FreeBSD and OpenBSD:
tests/integ/redisrun.py) with its port on the loopback address: the default user
off, an ACL user titer whose password is only in a file of mode 0600 that titer reads.

Every Redis use with USER@ and password_file: rules (GET), a list (SMEMBERS), proxy_users (HGETALL), redis_channel
(SUBSCRIBE), events (PUBLISH), account_redis (HINCRBY).
The password changed on the server (ACL SETUSER) and not in the file: the fetches of a reload fail and the
copies in use stay; the file changed too: the reload uses the new password, also for new connections. A file of
mode 0644 refused by titer -t and by a reload (the configuration in use stays), with the file and chmod 600 named;
a file of another user refused as root without 'user' (a user namespace); an inline password with password_file
refused. The password is in no log line, in no titer -t output and in no titerctl status.

usage: tests/integ/test_redis_pwfile.py [path/to/titer]     (exit 77 = skipped)
proves: F-REDIS-PWFILE
"""
import atexit, base64, http.client, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
from ports import free_port                     # tests/integ/ports.py
import redisrun                                 # tests/integ/redisrun.py: the container, or redis-server on the BSDs

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
REDIS_IMAGE = "redis:7.4.12-alpine"
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"netsrc", "lists", "events", "account", "httpproxy"} <= set(FEATURES):
    print("SKIP: titer was built without netsrc, lists, events, account or httpproxy")
    sys.exit(77)
_ok, _why = redisrun.available(REDIS_IMAGE)
if not _ok:
    print(f"SKIP: {_why}")
    sys.exit(77)

work = tempfile.mkdtemp(prefix="titer-pwfile-", dir=os.environ.get("TITER_TEST_TMP") or None)
os.chmod(work, 0o755)
os.environ["STATE_DIRECTORY"] = os.path.join(work, "state")      # as systemd sets it: the config versions beneath
os.mkdir(os.environ["STATE_DIRECTORY"], 0o750)
passed = failed = 0
_t = [time.monotonic()]
TAG = f"titer-pwfile-{os.getpid()}"
containers, procs = [], []


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t[0] = now - _t[0], now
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


def cleanup():
    for p in procs:
        if p.poll() is None:
            p.kill()
    for c in containers:
        c.stop()
    shutil.rmtree(work, ignore_errors=True)


atexit.register(cleanup)

# ---- Redis: the default user off, titer's ACL user with the first password -------------------------------------
PW1, PW2, ADMIN = "first-Pw-0f-titer", "second-Pw-0f-titer", "redis-admin-pw"
RP = free_port()
NAME = f"{TAG}-redis"
TLS_ARGS, TLS_RUN = [], {}
NSUB = 1                                        # the subscriptions to redis_channel: one per Redis server named
containers.append(redisrun.Redis(NAME, REDIS_IMAGE, {6379: RP, **TLS_RUN},
                                 ["--save", "", "--appendonly", "no", *TLS_ARGS, "--user", "default", "off",
                                  "--user", "admin", "on", f">{ADMIN}", "~*", "&*", "+@all",
                                  "--user", "titer", "on", f">{PW1}", "~*", "&*", "+@all"],
                                 mounts={TLS: "/tls"} if TLS_RUN else None))


class Resp:
    """a RESP client of the admin user"""

    def __init__(self, user="admin", pw=ADMIN):
        self.s = socket.create_connection(("127.0.0.1", RP), timeout=5)
        self.f = self.s.makefile("rb")
        r = self.cmd("AUTH", user, pw)
        if r != "OK":
            raise ConnectionError(str(r))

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
        raise ConnectionError(f"RESP {l!r}")

    def send(self, *args):
        out = b"*%d\r\n" % len(args)
        for a in args:
            a = a if isinstance(a, bytes) else str(a).encode()
            out += b"$%d\r\n%s\r\n" % (len(a), a)
        self.s.sendall(out)

    def cmd(self, *args):
        self.send(*args)
        return self.reply()


def up():
    try:
        return Resp().cmd("PING") == "PONG"
    except (OSError, ConnectionError):
        return False


check("Redis with the default user off and an ACL user titer is up", wait_for(up, 30, 0.25))
r = Resp()
r.cmd("SET", "titer:rules", "host blocked.example -> deny\nhostlist ads -> deny\n")
r.cmd("SADD", "titer:ads", "ads.example")
r.cmd("HSET", "titer:users", "alice", "a-pw")
try:
    Resp("titer", "wrong")
    check("Redis refuses titer's user with another password", False)
except ConnectionError as e:
    check("Redis refuses titer's user with another password", "WRONGPASS" in str(e), e)


def put(path, text, mode=0o600):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


PWF = os.path.join(work, "redis.pw")
put(PWF, PW1 + "\n")
U = f"redis://titer@127.0.0.1:{RP}/0"
Q = f"?password_file={PWF}"

LP, HP, AP = free_port(), free_port(), free_port()
CTL = os.path.join(work, "titer.sock")
RULES = os.path.join(work, "local.rules")
EXTRA_RULES = EXTRA_CONF = ""
put(RULES, EXTRA_RULES + "* -> allow\n", 0o644)
BASE = (f"listen 127.0.0.1:{HP} proxy name=hp\n"
        f"rules {U}/titer:rules{Q}\nrules {RULES}\nlist ads {U}/titer:ads{Q}\n"
        f"proxy_users {U}/titer:users{Q}\nredis_channel titer:reload\n"
        f"events {U}/titer:events{Q}\naccount_redis {U}/titer:acct{Q}\naccount_interval 1s\n"
        f"admin_socket {CTL}\nsource_interval 30s\nhealth_check off\ndrain_timeout 1s\n" + EXTRA_CONF)


def conf(name, text):
    p = os.path.join(work, name)
    put(p, text, 0o640)
    return p


def t_check(text):
    p = subprocess.run([TITER, "-t", "-c", conf("t.conf", text)], capture_output=True, text=True, timeout=30)
    return p.returncode, p.stdout + p.stderr


outputs = []
rc, out = t_check(BASE)
outputs.append(out)
check("titer -t: every source fetched with USER@ and the password of the 0600 file", rc == 0 and "is valid" in out, out)
rc, out = t_check(BASE.replace(Q, "", 1))
outputs.append(out)
check("titer -t: USER@ without password_file refused (credentials)", rc == 1 and "credentials" in out, out)
rc, out = t_check(BASE.replace(f"redis://titer@127.0.0.1:{RP}/0/titer:rules{Q}",
                               f"redis://titer:{PW1}@127.0.0.1:{RP}/0/titer:rules{Q}"))
outputs.append(out)
check("titer -t: an inline password and password_file together refused, the URL not shown",
      rc == 1 and "credentials, not shown" in out, out)
os.chmod(PWF, 0o644)
rc, out = t_check(BASE)
outputs.append(out)
check("titer -t: a password file of mode 0644 refused, naming the file and chmod 600",
      rc == 1 and f"password_file {PWF}: readable or writable by others than its owner (chmod 600" in out, out)
os.chmod(PWF, 0o600)
put(PWF + ".two", PW1 + "\nsecond line\n")
rc, out = t_check(BASE.replace(PWF, PWF + ".two"))
outputs.append(out)
check("titer -t: a password file of two lines refused", rc == 1 and "expected one line" in out, out)

# a file of another user: titer as root without 'user' trusts only root's files (a user namespace maps uid 1)
OTHER = os.path.join(work, "other.pw")
put(OTHER, PW1 + "\n")
if shutil.which("unshare"):
    p = subprocess.run(["unshare", "--user", "--map-root-user", "--map-users=auto", "--map-groups=auto", "sh", "-c",
                        'chown 1 "$1" && exec "$2" -t -c "$3"', "sh", OTHER, TITER,
                        conf("other.conf", BASE.replace(PWF, OTHER))], capture_output=True, text=True, timeout=30)
elif os.geteuid() == 0:                         # the BSDs, run as root: uid 1 (daemon) owns the file
    os.chown(OTHER, 1, -1)
    p = subprocess.run([TITER, "-t", "-c", conf("other.conf", BASE.replace(PWF, OTHER))], capture_output=True, text=True,
                       timeout=30)
else:
    p = subprocess.CompletedProcess([], 1, "", "unshare: none here (the BSDs: run the test as root for this check)")
outputs.append(p.stdout + p.stderr)
if "chown" in p.stderr and "invalid" in p.stderr.lower() or "unshare:" in p.stderr:
    print(f"skip a file of another user: no subordinate uids here ({p.stderr.strip()[:200]})")
else:
    check("titer -t as root without 'user': a password file of another user refused",
          p.returncode == 1 and f"password_file {OTHER}: owned by another user than root or titer's" in p.stderr,
          (p.returncode, p.stderr))

# ---- titer -------------------------------------------------------------------------------------------------------
log = open(os.path.join(work, "titer.log"), "w+")
t = subprocess.Popen([TITER, "-c", conf("titer.conf", BASE)], stdout=log, stderr=subprocess.STDOUT)
procs.append(t)


def logtext():
    log.flush()
    return open(log.name).read()


def proxy(host, user="alice", pw="a-pw"):
    try:
        s = socket.create_connection(("127.0.0.1", HP), timeout=5)
    except OSError:
        return 0
    a = base64.b64encode(f"{user}:{pw}".encode()).decode()
    s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {a}\r\n\r\n".encode())
    d = s.recv(64)
    s.close()
    try:
        return int(d.split(b" ")[1])
    except (IndexError, ValueError):
        return 0


def reload():
    p = subprocess.run([TITER, "ctl", "-s", CTL, "reload"], capture_output=True, text=True, timeout=30)
    outputs.append(p.stdout + p.stderr)
    return p.returncode, p.stdout + p.stderr


check("titer starts with every Redis use authenticated from the file (seccomp and Landlock on)",
      wait_for(lambda: proxy("example.org", "alice", "x") == 407, 15) and t.poll() is None, logtext()[-600:])
check("rules and list (GET, SMEMBERS): blocked.example and ads.example denied; alice's login (HGETALL) works",
      proxy("blocked.example") == 403 and proxy("ads.example") == 403, logtext()[-400:])
check("redis_channel: titer subscribed to titer:reload as titer",
      wait_for(lambda: r.cmd("PUBSUB", "NUMSUB", "titer:reload")[1] == NSUB, 5))
sub = Resp()
sub.s.settimeout(None)                                  # a subscription waits as long as it must
sub.send("SUBSCRIBE", "titer:events")
sub.reply()
got = []


def listen():
    while True:
        try:
            m = sub.reply()
        except (OSError, ValueError, ConnectionError):
            return
        if isinstance(m, list) and m and m[0] == b"message":
            got.append(json.loads(m[2]))


threading.Thread(target=listen, daemon=True).start()
r.cmd("SET", "titer:rules", "host blocked.example -> deny\nhost pushed.example -> deny\nhostlist ads -> deny\n")
r.cmd("PUBLISH", "titer:reload", "x")
check("PUBLISH on titer:reload: the new rule fetched with the file's password at once",
      wait_for(lambda: proxy("pushed.example") == 403, 5), logtext()[-400:])
check("events: a denied connection PUBLISHed on titer:events",
      wait_for(lambda: any(e.get("host") == "pushed.example" for e in got), 5), got[-3:])
check("account_redis: the counters HINCRBYed into titer:acct:*",
      wait_for(lambda: any(k.startswith(b"titer:acct:host:") for k in r.cmd("KEYS", "titer:acct:*")), 5),
      r.cmd("KEYS", "titer:acct:*"))

# ---- the password changes ------------------------------------------------------------------------------------------
r.cmd("ACL", "SETUSER", "titer", "resetpass", f">{PW2}")
r.cmd("SET", "titer:rules", "host blocked.example -> deny\nhost changed.example -> deny\nhostlist ads -> deny\n")
rc, out = reload()
check("the password changed on Redis, not in the file: the fetches of the reload fail (WRONGPASS logged), the "
      "copies fetched last stay in use", "WRONGPASS" in logtext() and "using the copy fetched last" in logtext() and
      proxy("pushed.example") == 403 and proxy("changed.example") != 403, (rc, out, logtext()[-300:]))
put(PWF, PW2 + "\n")
rc, out = reload()
check("the file changed too: the reload reads it and fetches with the new password",
      rc == 0 and wait_for(lambda: proxy("changed.example") == 403, 5), (rc, out, logtext()[-300:]))
before = r.cmd("PUBSUB", "NUMSUB", "titer:events")
r.cmd("CLIENT", "KILL", "USER", "titer")                 # every connection of titer's user ends: new ones AUTH again
r.cmd("SET", "titer:rules", "host blocked.example -> deny\nhost again.example -> deny\nhostlist ads -> deny\n")
check("after the reload, a new subscription authenticates with the new password (PUBLISH seen)",
      wait_for(lambda: r.cmd("PUBSUB", "NUMSUB", "titer:reload")[1] == NSUB and
               (r.cmd("PUBLISH", "titer:reload", "x") or True) and proxy("again.example") == 403, 15, 0.5),
      logtext()[-400:])
n0 = len(got)
proxy("again.example")
check("events after the reload: sent on a new connection with the new password",
      wait_for(lambda: len(got) > n0, 5), (n0, len(got), [l for l in logtext().splitlines() if "events" in l]))
os.chmod(PWF, 0o644)
rc, out = reload()
check("a reload with the password file made readable by others: refused with the file named, the configuration in "
      "use stays", rc != 0 and f"password_file {PWF}" in out and "chmod 600" in out and
      proxy("again.example") == 403 and t.poll() is None, (rc, out))
os.chmod(PWF, 0o600)
rc, out = reload()
check("the mode set back to 0600: the reload is accepted", rc == 0, out)

st = subprocess.run([TITER, "ctl", "-s", CTL, "status"], capture_output=True, text=True, timeout=10)
outputs.append(st.stdout + st.stderr)
check("titerctl status works and shows no password", st.returncode == 0 and PW1 not in st.stdout + st.stderr and
      PW2 not in st.stdout + st.stderr, st.stdout[-300:])

t.terminate()
try:
    t.wait(10)
except subprocess.TimeoutExpired:
    t.kill()
everything = logtext() + "".join(outputs)
check("the password (old or new) is in no log line, no titer -t output, no titerctl answer",
      PW1 not in everything and PW2 not in everything, "")
print(f"{passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
