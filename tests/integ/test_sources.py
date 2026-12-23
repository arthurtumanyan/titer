#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Rules and host lists from Redis and Riak, end to end in unprivileged network namespaces.

tests/integ/fakeredis.py (RESP2, with a password) and tests/integ/fakeriak.py (Riak's HTTP API
with ETags) run in the server namespace; the test changes their data directly, and reads the
effect from which HTTP requests through titer are refused (the Host header decides). A source that
sends its answer a byte at a time is cut off at the deadline of a whole fetch, and `titerctl reload`
does not wait for it longer than 10 s.

usage: tests/integ/test_sources.py [path/to/titer]     (exit 77 = skipped)
proves: F-SRC-URL F-SRC-REDIS F-SRC-RIAK F-SRC-PUSH F-SRC-POLL F-SRC-OUTAGE F-SRC-SECRET
"""
import atexit, http.client, json, os, re, select, shutil, signal, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
_t_last = [time.monotonic()]


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t_last[0] = now - _t_last[0], now
    if ok:
        passed += 1
        print(f"ok   {name} [{dt:.1f}s]", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} [{dt:.1f}s] {detail}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            print(f"{os.path.relpath(__file__)}: stopped at the first failure (TITER_FAIL_FAST)")
            sys.exit(1)


PW = "s3cr3t-pw"
cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
lab = netlab.Lab("")
srvlog, rlog, klog = os.path.join(work, "server.log"), os.path.join(work, "redis.log"), os.path.join(work, "riak.log")
rlog2 = os.path.join(work, "redis2.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"


def start_redis(port=6379, log=None):
    p = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "fakeredis.py"), "10.2.0.2", str(port), PW,
                  log or rlog, stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    return p


riak = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "fakeriak.py"), "10.2.0.3", "8098", klog,
                 stdout=subprocess.PIPE, text=True)
assert riak.stdout.readline().strip() == "ready"


def redis(*cmd, port=6379):
    """One command to a fake Redis (database 1), from this process; the reply's first line."""
    s = socket.create_connection(("10.2.0.2", port), timeout=5)
    out = b""
    for c in (("AUTH", PW), ("SELECT", "1"), cmd):
        out += b"*%d\r\n" % len(c) + b"".join(b"$%d\r\n%s\r\n" % (len(a.encode()), a.encode()) for a in c)
    s.sendall(out)
    data = b""
    while data.count(b"\r\n") < 3:
        d = s.recv(4096)
        if not d:
            break
        data += d
    s.close()
    return data.split(b"\r\n")[2].decode()


def riak_put(path, body, siblings=False):
    c = http.client.HTTPConnection("10.2.0.3", 8098, timeout=5)
    c.request("PUT", path, body=body.encode(), headers={"X-Test-Siblings": "1"} if siblings else {})
    st = c.getresponse().status
    c.close()
    return st


drv = lab.start(lab.client, sys.executable, "-I", os.path.join(HERE, "driver.py"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
_buf = [b""]


def call(cmd, timeout=30):
    drv.stdin.write((json.dumps(cmd) + "\n").encode())
    drv.stdin.flush()
    end = time.monotonic() + timeout
    while b"\n" not in _buf[0]:
        r, _, _ = select.select([drv.stdout], [], [], max(end - time.monotonic(), 0))
        if not r:
            print(f"FAIL driver: no answer to {cmd['op']} within {timeout}s")
            sys.exit(1)
        d = os.read(drv.stdout.fileno(), 65536)
        if not d:
            print("FAIL driver: exited")
            sys.exit(1)
        _buf[0] += d
    line, _buf[0] = _buf[0].split(b"\n", 1)
    return json.loads(line)


def get(host):
    return call(dict(op="http", addr="10.1.0.1", port=9510, host=host))["status"]


BLOCKED, OK = None, "HTTP/1.1 200 OK"
ERR = os.path.join(work, "titer.err")


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def wait_for(fn, want, timeout=4.0):
    t0 = time.monotonic()
    v = fn()
    while v != want and time.monotonic() - t0 < timeout:
        time.sleep(0.05)
        v = fn()
    return time.monotonic() - t0, v


def stop(p):
    p.terminate()
    try:
        rc = p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        rc = -999
    if rc != 0:
        check("SIGTERM: titer stops with exit status 0 within 5 s", False, f"exit {rc}")
    return rc


RURL = f"redis://:{PW}@10.2.0.2:6379/1/titer:rules"
CONF = ("listen 10.1.0.1:9510 reverse name=h\n"
        f"list rads redis://:{PW}@10.2.0.2:6379/1/titer:ads format plain\n"
        "list kads riak://10.2.0.3:8098/titer/ads\n"
        f"list r2 redis://:{PW}@10.2.0.2:6380/1/titer:ads2 format plain\n"
        f"rules {RURL}\n"
        "rules riak://10.2.0.3:8098/types/conf/buckets/titer/keys/rules\n"
        "source_interval 1s\nsource_timeout 500ms\nworkers 2\nhello_timeout 250ms\nhealth_check off\n")
open(os.path.join(work, "titer.conf"), "w").write(CONF)


def start_titer():
    if os.path.exists(ERR):
        os.unlink(ERR)
    p = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "a"))
    return p


# ---- start without the sources -------------------------------------------------------
t = start_titer()
try:
    rc = t.wait(10)
except subprocess.TimeoutExpired:
    rc = None
    t.kill()
check("Redis unreachable at start: titer refuses to start and names the source",
      rc == 1 and "list rads: redis://10.2.0.2:6379/1/titer:ads: 10.2.0.2:6379: Connection refused" in err_text(),
      (rc, err_text()[-300:]))
check("the password never appears in messages", PW not in err_text(), err_text()[-300:])

rd = start_redis()
rd2 = start_redis(6380, rlog2)                    # a second Redis server on the same host
redis("SET", "titer:rules", "listener h hostlist rads,kads -> deny\n")
redis("SADD", "titer:ads", "ads.example", ".track.example")
t = start_titer()
try:
    rc = t.wait(10)
except subprocess.TimeoutExpired:
    rc = None
check("Riak object missing at start: titer refuses to start",
      rc == 1 and "list kads: riak://10.2.0.3:8098/buckets/titer/keys/ads: no such object" in err_text(),
      (rc, err_text()[-300:]))

riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n")
riak_put("/types/conf/buckets/titer/keys/rules", "listener h -> upstream 10.2.0.2:80\n")
t = start_titer()
netlab.wait_port(None, "10.1.0.1", 9510)
check("rules from Redis (GET) and Riak (types path), lists from a Redis set and a Riak object",
      get("ads.example") is BLOCKED and get("x.track.example") is BLOCKED and get("riak-ad.example") is BLOCKED and
      get("fine.example") == OK, (get("ads.example"), get("fine.example")))
rl = [json.loads(l) for l in open(rlog)]
check("Redis was asked with SELECT 1, GET for rules and SMEMBERS for the list, and titer subscribed",
      any(r["cmd"] == ["GET", "titer:rules"] and r["db"] == 1 for r in rl) and
      any(r["cmd"] == ["SMEMBERS", "titer:ads"] and r["db"] == 1 for r in rl) and
      any(r["cmd"] == ["SUBSCRIBE", "titer:reload"] for r in rl), rl[-6:])
time.sleep(0.3)
check("the subscription is logged", "redis 10.2.0.2:6379: subscribed to titer:reload" in err_text(), err_text()[-300:])
rl = [json.loads(l) for l in open(rlog)]
rl2 = [json.loads(l) for l in open(rlog2)]
check("one subscription per Redis server (two sources on the first, one on a second server on the same host), "
      "none to Riak, and no rebuild just for subscribing",
      sum(1 for r in rl if r["cmd"][0] == "SUBSCRIBE") == 1 and sum(1 for r in rl2 if r["cmd"][0] == "SUBSCRIBE") == 1 and
      "redis 10.2.0.2:6380: subscribed to titer:reload" in err_text() and "10.2.0.3" not in err_text() and
      "rules reloaded" not in err_text(), ([r for r in rl if r["cmd"][0] == "SUBSCRIBE"], err_text()[-300:]))

# ---- push: SADD + PUBLISH ---------------------------------------------------------------
def polls():
    return sum(1 for l in open(rlog) if '"SMEMBERS"' in l)


# the time of one rebuild here (a SIGHUP reload: the sources fetched, the licence checked; 0.7 s on a router of two
# slow cores), which the push takes too before the change is used
n_hup = err_text().count("rules reloaded (SIGHUP)")
h0 = time.monotonic()
t.send_signal(signal.SIGHUP)
wait_for(lambda: err_text().count("rules reloaded (SIGHUP)") > n_hup, True)
REBUILD = time.monotonic() - h0
# right after a poll, so that the next poll is a whole interval (1 s) away: only the push can
# make the change visible sooner
n = polls()
end = time.monotonic() + 3
while polls() == n and time.monotonic() < end:
    time.sleep(0.01)
redis("SADD", "titer:ads", "pushed.example")
redis("PUBLISH", "titer:reload", "1")
dt, got = wait_for(lambda: get("pushed.example"), BLOCKED)
check(f"PUBLISH titer:reload: the change is used at once ({dt:.2f} s, a rebuild {REBUILD:.2f} s; sent just after a "
      "poll; the next poll is 1 s later)", got is BLOCKED and dt < 0.5 + REBUILD, got)

# ---- poll: changes without PUBLISH ---------------------------------------------------------
def ads_asked():
    return sum(1 for l in open(rlog) if json.loads(l)["cmd"] == ["SMEMBERS", "titer:ads"])


n = polls()
end = time.monotonic() + 3
while polls() == n and time.monotonic() < end:     # just after a poll: the next one is 1 s away
    time.sleep(0.01)
n_ads = ads_asked()
redis("SREM", "titer:ads", "ads.example")
dt, got = wait_for(lambda: get("ads.example"), OK)
check(f"a change without PUBLISH is seen by the poll within source_interval ({dt:.2f} s)", got == OK and dt < 2.5, got)
check("... the rules are built from the copies that poll fetched (each source asked once, not again for the rebuild)",
      ads_asked() - n_ads == 1, ads_asked() - n_ads)
riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n0.0.0.0 riak-new.example\n")
dt, got = wait_for(lambda: get("riak-new.example"), BLOCKED)
check(f"a changed Riak object is seen by the poll ({dt:.2f} s)", got is BLOCKED and dt < 2.5, got)
time.sleep(1.5)
kl = [json.loads(l) for l in open(klog)]
check("unchanged Riak objects are asked with If-None-Match and answered 304 Not Modified",
      sum(1 for k in kl if k["status"] == 304 and k["inm"]) >= 2, kl[-4:])
n_reload = err_text().count("rules reloaded")
time.sleep(2.2)
check("while nothing changes, polling does not rebuild the rules", err_text().count("rules reloaded") == n_reload,
      err_text()[-300:])

# ---- bad data and outages -------------------------------------------------------------------
redis("SET", "titer:rules", "listener h hostlist rads -> bogus\n")
redis("PUBLISH", "titer:reload", "1")
wait_for(lambda: "unknown action 'bogus'" in err_text(), True)
check("bad rules in Redis are not loaded; the error names the source and line, without the password",
      get("pushed.example") is BLOCKED and "redis://10.2.0.2:6379/1/titer:rules:1: unknown action 'bogus'" in err_text()
      and PW not in err_text(), err_text()[-400:])
redis("SET", "titer:rules", "listener h hostlist rads,kads -> deny\n")
riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n", siblings=True)
wait_for(lambda: "using the copy fetched last" in err_text(), True)     # at the next poll (every 1 s)
check("a Riak object with siblings is not used; the copy fetched last stays (with a warning)",
      "siblings" in err_text() and "using the copy fetched last" in err_text() and get("riak-new.example") is BLOCKED,
      err_text()[-400:])
riak_put("/buckets/titer/keys/ads", "0.0.0.0 riak-ad.example\n")
wait_for(lambda: get("riak-new.example"), OK)          # that change is in use before Redis goes down

n_warn0 = err_text().count("no reload notifications")   # before the kill: titer warns at once
n_reload0 = err_text().count("rules reloaded")
rd.kill()
rd.wait()
time.sleep(2.5)                                          # several reconnection attempts (every 1 s here)
check("Redis down: titer keeps its rules and lists, warns once (not at every retry), and keeps serving",
      get("pushed.example") is BLOCKED and get("fine.example") == OK and
      err_text().count("no reload notifications") == n_warn0 + 1, err_text()[-400:])
check("a lost subscription is not a change: no reload", err_text().count("rules reloaded") == n_reload0,
      err_text()[-400:])
n_hup = err_text().count("rules reloaded (SIGHUP)")
t.send_signal(signal.SIGHUP)
dt, got = wait_for(lambda: err_text().count("rules reloaded (SIGHUP)") > n_hup, True)
check("SIGHUP while Redis is down: reloads with the copies fetched last",
      got and get("pushed.example") is BLOCKED, err_text()[-400:])
# a reload naming another source that cannot be fetched is refused; the copy of the source in use
# must survive it, for the next reload during the outage
open(os.path.join(work, "titer.conf"), "w").write(CONF.replace("10.2.0.2:6379/1/titer:ads", "10.2.0.2:6390/1/titer:ads"))
n_refused = err_text().count("not reloaded")
t.send_signal(signal.SIGHUP)
dt, got = wait_for(lambda: err_text().count("not reloaded"), n_refused + 1)
check("SIGHUP naming another list source that cannot be fetched: refused, the rules in use stay",
      got == n_refused + 1 and "6390" in err_text() and get("pushed.example") is BLOCKED, err_text()[-400:])
open(os.path.join(work, "titer.conf"), "w").write(CONF)
n_ok = err_text().count("rules reloaded (SIGHUP)")
t.send_signal(signal.SIGHUP)
dt, got = wait_for(lambda: err_text().count("rules reloaded (SIGHUP)") + err_text().count("not reloaded"),
                   n_ok + n_refused + 2)
check("... then SIGHUP with the source in use (still down): reloads with its copy fetched last",
      err_text().count("rules reloaded (SIGHUP)") == n_ok + 1 and err_text().count("not reloaded") == n_refused + 1 and
      get("pushed.example") is BLOCKED, err_text()[-400:])
rd = start_redis()                       # comes back empty
redis("SET", "titer:rules", "listener h hostlist rads,kads -> deny\n")
redis("SADD", "titer:ads", "after-outage.example")
time.sleep(2.5)                          # reconnect (at most 1 s here) and the next poll
dt, got = wait_for(lambda: get("after-outage.example"), BLOCKED)
check(f"Redis back: titer subscribes again and uses the new data ({dt:.2f} s)",
      got is BLOCKED and err_text().count("subscribed to titer:reload") >= 2 and get("pushed.example") == OK,
      err_text()[-400:])
check("the password never appears in any message", PW not in err_text(), "")
check("SIGTERM: exit 0", stop(t) == 0)

# ---- only a list from the network (the rules from a file): it is polled -------------------
LDIR = os.path.join(work, "local")                     # nothing else is written here: no other file event
os.makedirs(LDIR)
LOCAL_RULES, LOCAL_LIST = os.path.join(LDIR, "local.conf"), os.path.join(LDIR, "local.txt")
open(LOCAL_RULES, "w").write("listener h hostlist l1,l2 -> deny\nlistener h -> upstream 10.2.0.2:80\n")
open(LOCAL_LIST, "w").write("local.example\n")
redis("SADD", "titer:l1", "l1.example")
CONF2 = ("listen 10.1.0.1:9510 reverse name=h\n"
         f"list l1 redis://:{PW}@10.2.0.2:6379/1/titer:l1 format plain\nlist l2 {LOCAL_LIST} format plain\n"
         f"rules {LOCAL_RULES}\nsource_timeout 500ms\nworkers 2\nhello_timeout 250ms\nhealth_check off\n")
open(os.path.join(work, "titer.conf"), "w").write(CONF2 + "source_interval 1s\n")
t = start_titer()
netlab.wait_port(None, "10.1.0.1", 9510)
redis("SADD", "titer:l1", "polled.example")            # no PUBLISH: only a poll finds it
dt, got = wait_for(lambda: get("polled.example"), BLOCKED)
check(f"rules from a file and only a list from Redis: the list is polled ({dt:.2f} s, source_interval 1 s)",
      got is BLOCKED and dt < 2.5 and get("local.example") is BLOCKED and get("fine.example") == OK, got)
wait_for(lambda: "subscribed to titer:reload" in err_text(), True)
n_reload0 = err_text().count("rules reloaded")
redis("RESETSUBS")                                     # the subscription connection is reset
dt, got = wait_for(lambda: err_text().count("subscribed to titer:reload") >= 2, True)
check(f"a reset subscription is logged and opened again ({dt:.2f} s, retried after 1 s here), without a reload",
      got and "no reload notifications (Connection reset by peer)" in err_text() and
      err_text().count("rules reloaded") == n_reload0, err_text()[-400:])
check("SIGTERM: exit 0", stop(t) == 0)

# ---- a long source_interval: after an outage the subscription is retried every 5 s ---------
open(os.path.join(work, "titer.conf"), "w").write(CONF2 + "source_interval 9s\n")
t = start_titer()
netlab.wait_port(None, "10.1.0.1", 9510)
wait_for(lambda: "subscribed to titer:reload" in err_text(), True)
rd.kill()                                             # the next poll is about 9 s after the start
rd.wait()
t_kill = time.monotonic()
time.sleep(0.3)                                       # titer has seen the subscription close
open(LOCAL_LIST, "w").write("local.example\nlocal2.example\n")
dt, got = wait_for(lambda: get("local2.example"), BLOCKED)
check(f"while a subscription waits for its retry, a changed list file is still used at once ({dt:.2f} s)",
      got is BLOCKED and dt < 1.0, got)
rd = start_redis()
dt, got = wait_for(lambda: err_text().count("subscribed to titer:reload") >= 2, True, timeout=7.5)
dt = time.monotonic() - t_kill
check(f"Redis back, source_interval 9 s: subscribed again by the 5 s retry ({dt:.2f} s after the outage), "
      "not at the next poll", got and 4.5 <= dt < 7.0, (dt, err_text()[-300:]))
check("SIGTERM: exit 0", stop(t) == 0)

# ---- redis_channel off: lists from Redis are polled, nothing is subscribed ----------------
n_sub = sum(1 for l in open(rlog) if '"SUBSCRIBE"' in l)
redis("SADD", "titer:l1", "l1.example")              # Redis was restarted (empty) above
open(os.path.join(work, "titer.conf"), "w").write(CONF2 + "source_interval 1s\nredis_channel off\n")
t = start_titer()
netlab.wait_port(None, "10.1.0.1", 9510)
time.sleep(1.2)                                       # past the first poll
check("redis_channel off: no SUBSCRIBE is sent, the list is still read",
      sum(1 for l in open(rlog) if '"SUBSCRIBE"' in l) == n_sub and "subscribed" not in err_text() and
      get("l1.example") is BLOCKED, err_text()[-300:])
check("SIGTERM: exit 0", stop(t) == 0)

# ---- wrong password -----------------------------------------------------------------------
open(os.path.join(work, "titer.conf"), "w").write(CONF.replace(PW, "wrong"))
t = start_titer()
try:
    rc = t.wait(10)
except subprocess.TimeoutExpired:
    rc = None
check("a wrong Redis password: titer refuses to start with Redis's answer",
      rc == 1 and "WRONGPASS" in err_text() and "wrong" not in err_text().replace("WRONGPASS", ""), err_text()[-300:])

# ---- a source that trickles its answer: the whole fetch has a deadline (10 times source_timeout), and
# titerctl reload answers after 10 s that the reload still runs ---------------------------------------
TRICKLE = r"""
import socket, threading, time
def h(c):
    try:
        c.recv(4096)
        c.sendall(b"$1000\r\n")
        for _ in range(120):                    # a byte every 0.5 s: each read well within source_timeout
            time.sleep(0.5)
            c.sendall(b"x")
    except OSError:
        pass
    c.close()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 6390))
s.listen(8)
while True:
    threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
"""
lab.start(lab.server, sys.executable, "-I", "-c", TRICKLE)
netlab.wait_port(lab.server, "10.2.0.2", 6390)
LOCAL = os.path.join(work, "local.rules")
open(LOCAL, "w").write("listener h -> upstream 10.2.0.2:80\n")
CTL = os.path.join(work, "ctl.sock")
TCONF = f"listen 10.1.0.1:9510 reverse name=h\nadmin_socket {CTL}\nsource_timeout 1500ms\nworkers 2\nhealth_check off\n"
open(os.path.join(work, "titer.conf"), "w").write(TCONF + f"rules {LOCAL}\n")
t = start_titer()
netlab.wait_port(None, "10.1.0.1", 9510)
open(os.path.join(work, "titer.conf"), "w").write(TCONF + "rules redis://10.2.0.2:6390/titer:rules\n")
titerctl = os.path.join(work, "titerctl")
if not os.path.exists(titerctl):
    os.symlink(TITER, titerctl)
t0 = time.monotonic()
try:
    r = subprocess.run([titerctl, "-s", CTL, "reload"], capture_output=True, text=True, timeout=20)
except subprocess.TimeoutExpired:                 # a wait without a bound
    r = subprocess.CompletedProcess([], None, "", "no answer within 20 s")
dt = time.monotonic() - t0
check(f"titerctl reload while a source trickles its answer: answers after {dt:.1f} s (at most 10 s of waiting) that "
      "the reload still runs", r.returncode == 1 and 9.5 <= dt < 11.5 and
      "the reload is still running after 10 s (network sources); its result goes to titer's log" in r.stderr,
      (r.returncode, dt, r.stderr))
try:
    r2 = subprocess.run([titerctl, "-s", CTL, "stats", "0"], capture_output=True, text=True, timeout=5)
except subprocess.TimeoutExpired:                 # the admin thread still waiting
    r2 = subprocess.CompletedProcess([], None, "", "no answer within 5 s")
check("... the admin socket answers at once meanwhile", r2.returncode == 0, (r2.returncode, r2.stderr))
want = "not complete within 10 times source_timeout (the deadline of a whole fetch)"
_, got = wait_for(lambda: want in err_text(), True, timeout=8)
dt = time.monotonic() - t0
check(f"... the fetch is cut off at the deadline of the whole fetch, 10 times the 1.5 s source_timeout ({dt:.1f} s), "
      "not after the 60 s the server goes on; the rules in use stay",
      got and 14.5 <= dt < 17.5 and "not reloaded (titerctl reload)" in err_text() and get("x.example") == OK,
      (dt, err_text()[-400:]))
check("SIGTERM: exit 0", stop(t) == 0)

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
