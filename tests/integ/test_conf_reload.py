#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Reloads of titer.conf (SIGHUP, titerctl reload), end to end in unprivileged network namespaces:
the settings a reload applies take effect for new connections while open ones keep theirs
(hello_timeout, idle_timeout), the per-client limit is changed in place (connections counted
before stay counted), log_level, the access log (reopened after a rotation, another file),
rule sources named in titer.conf (and their inotify watches), the proxy_users file and health
checks turned on; the settings only a new process applies are named and kept; a bad titer.conf
changes nothing, not even the rules.

Upstreams are tests/integ/server.py's "who am I" servers (port 8006 on 10.2.0.2 and 10.2.0.3):
they send their address at once, so a client that sends nothing measures hello_timeout.

usage: tests/integ/test_conf_reload.py [path/to/titer]     (exit 77 = skipped)
proves: F-RELOAD-CONF F-RELOAD-CONF-FIXED F-RELOAD-CONF-BAD F-RELOAD-ACCESS-LOG
"""
import atexit, base64, json, os, re, select, shutil, signal, subprocess, sys, tempfile, time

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


cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
lab = netlab.Lab("")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key,
                os.path.join(work, "server.log"), stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
netlab.wait_port(lab.server, "10.2.0.2", 8006)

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


def who(port=9600, send="x", hold=None):
    return call(dict(op="who", addr="10.1.0.1", port=port, send=send, hold=hold))


def closed(hid):
    return call(dict(op="peek", id=hid))["closed"]


def release(hid):
    call(dict(op="close", id=hid))


A, B = "10.2.0.2:8006", "10.2.0.3:8006"
CONF, ERR = os.path.join(work, "titer.conf"), os.path.join(work, "titer.err")
CTL, USERS = os.path.join(work, "ctl.sock"), os.path.join(work, "users")
ACC, ACC2 = os.path.join(work, "access.log"), os.path.join(work, "logs", "other.log")
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
KEPT = "titerctl upgrade or a restart" if "upgrade" in FEATURES else "a restart"     # what applies them
R1, R2 = os.path.join(work, "r1.rules"), os.path.join(work, "r2.d", "r2.rules")
os.makedirs(os.path.dirname(R2))
HC = "listener hc -> upstream 10.2.0.2:8099,10.2.0.2:8006 lb rr\n"


def write(path, text):
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(text)
    os.rename(tmp, path)


def conf(**kw):
    s = dict(hello_timeout="300ms", idle_timeout="1500ms", max_connections_per_client="0", log_level="info",
             access_log=ACC, rules=R1, health_check="off", workers="1", extra="")
    s.update(kw)
    write(CONF, "listen 10.1.0.1:9600 reverse name=r\nlisten 10.1.0.1:9601 proxy name=px\n"
                "listen 10.1.0.1:9602 reverse name=hc\n"
                f"proxy_users {USERS}\nadmin_socket {CTL}\nhealth_interval 300ms\nhealth_timeout 300ms\n"
                + "".join(f"{k} {v}\n" for k, v in s.items() if k != "extra") + s["extra"])


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def wait_for(fn, timeout=3.0):
    """Call fn until it is true (each call once: fn may open a connection) or timeout has passed."""
    t0 = time.monotonic()
    while not (v := fn()) and time.monotonic() - t0 < timeout:
        time.sleep(0.02)
    return v


def n_reloads():
    """Reloads logged so far, successful or not (also the ones after a rule-file change)."""
    return len(re.findall(r"rules reloaded \(|not reloaded \(", err_text()))


def hup():
    """SIGHUP, and wait until its reload is logged."""
    k = n_reloads()
    t.send_signal(signal.SIGHUP)
    return wait_for(lambda: n_reloads() > k)


titerctl = os.path.join(work, "titerctl")
os.symlink(TITER, titerctl)


def ctl(*a):
    r = subprocess.run([titerctl, "-s", CTL] + list(a), capture_output=True, text=True, timeout=10)
    return r.returncode, r.stdout + r.stderr


def connect_px(user, pw):
    auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
    r = who(9601, f"CONNECT {A} HTTP/1.1\r\nHost: {A}\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
    return (r["who"] or "").split(" ")[1] if r["who"] else None


write(USERS, "alice:one\n")
os.chmod(USERS, 0o600)                            # logins: readable by titer only (a warning otherwise)
write(R1, f"listener r -> upstream {A}\n" + HC)
write(R2, f"listener r -> upstream {B}\n" + HC)
conf()
t = lab.start(None, TITER, "-c", CONF, stderr=open(ERR, "a"), cwd=work)
netlab.wait_port(None, "10.1.0.1", 9602)

# ---- hello_timeout and idle_timeout: new connections take the new values, open ones keep theirs
r = who(send="")
check(f"before: a client that sends nothing is decided after hello_timeout 300ms ({r['ms']} ms)",
      r["who"] == A and 250 <= r["ms"] < 1500, r)
check("before: a held connection is open", who(hold="old")["who"] == A and not closed("old"))
conf(hello_timeout="900ms", idle_timeout="60s")
check("SIGHUP: logged as a reload of the configuration and the rules, titer keeps running",
      hup() and t.poll() is None and "configuration and rules reloaded (SIGHUP)" in err_text(), err_text()[-400:])
r = who(send="")
check(f"after: a new connection waits the new hello_timeout 900ms ({r['ms']} ms)", r["who"] == A and r["ms"] >= 850,
      r)
check("after: a new held connection", who(hold="new")["who"] == A)
# one worker: it has taken the new version with these connections, and still holds "old" with its own
wait_for(lambda: closed("old"), 4)
check("the connection opened before the reload keeps idle_timeout 1500ms: closed when idle",
      closed("old"), err_text()[-300:])
check("the connection opened after it has idle_timeout 60s: still open", not closed("new"))
release("old")
release("new")
conf()
hup()

# ---- max_connections_per_client in place
for i in range(3):
    who(hold=f"c{i}")
conf(max_connections_per_client="2")
hup()
got = [who(hold=f"d{i}")["who"] for i in range(3)]
check("a limit turned on by a reload: connections open before it are not counted, the new ones are (2 of 3 pass)",
      got == [A, A, None], got)
conf(max_connections_per_client="3")
hup()
check("a higher limit: one more passes, the next is refused (the two counted before stay counted)",
      who(hold="d2")["who"] == A and who(hold="d3")["who"] is None)
release("d0")
check("a counted connection that ends makes room", wait_for(lambda: who(hold="d4")["who"] == A, 2))
conf(max_connections_per_client="0")
hup()
check("turned off: no limit", [who(hold=f"e{i}")["who"] for i in range(4)] == [A] * 4)
for h in ["c0", "c1", "c2", "d1", "d2", "d4", "e0", "e1", "e2", "e3"]:
    release(h)
conf(max_connections_per_client="2")
hup()
check("on again: the connections released while it was off are not counted (2 pass)",
      [who(hold=f"f{i}")["who"] for i in range(3)] == [A, A, None])
release("f0")
release("f1")
conf()
hup()

# ---- log_level
who(9600, "x")                                             # every decision gives a debug message
check("log_level info: no debug messages", "[debug]" not in err_text(), err_text()[-300:])
conf(log_level="debug")
hup()
who(9600, "x")
check("log_level debug after a reload: debug messages", wait_for(lambda: "[debug]" in err_text(), 2),
      err_text()[-300:])
conf()
hup()
k = err_text().count("[debug]")
who(9600, "\x16\x03\x01\x00\x05hel")
time.sleep(0.4)
check("log_level info again: no more debug messages", err_text().count("[debug]") == k, err_text()[-300:])

# ---- the access log: logrotate moves it away, SIGHUP reopens it; another file by a reload
os.rename(ACC, ACC + ".1")
who()
time.sleep(0.2)
before = open(ACC + ".1").read().count("\n")
hup()
who()
check("after a rotation and SIGHUP the access log is written to a new file at the path",
      wait_for(lambda: os.path.exists(ACC) and open(ACC).read().count("\n") >= 1, 2) and
      open(ACC + ".1").read().count("\n") == before, (os.path.exists(ACC), before))
conf(access_log=f"{ACC2} json")
hup()
who()
check("access_log names another file (directory created, json): the lines go there",
      wait_for(lambda: os.path.exists(ACC2) and open(ACC2).read().startswith("{"), 2),
      open(ACC2).read()[:200] if os.path.exists(ACC2) else "missing")
conf(access_log="syslog")
hup()
check("from a file to syslog is kept until a new process: named in the log",
      "access_log changed; kept as they are until " + KEPT in err_text(), err_text()[-300:])
n_acc2 = open(ACC2).read().count("\n")
who()
check("... and the file goes on", wait_for(lambda: open(ACC2).read().count("\n") > n_acc2, 2))
conf()
hup()

# ---- rule sources named in titer.conf
conf(rules=R2)
hup()
check("rules naming another file: its rules decide", who()["who"] == B)
write(R2, f"listener r -> upstream {A}\n" + HC)
check("the new file is watched (inotify): a change is loaded without a signal", wait_for(lambda: who()["who"] == A, 3))
k = len(re.findall(r"rules reloaded", err_text()))
write(R1, f"listener r -> upstream {B}\n" + HC)
time.sleep(0.6)
check("the file no longer named is not watched", len(re.findall(r"rules reloaded", err_text())) == k and
      who()["who"] == A, err_text()[-300:])
conf()
hup()
check("back to the first file", who()["who"] == B)
write(R1, f"listener r -> upstream {A}\n" + HC)
wait_for(lambda: who()["who"] == A)

# ---- the proxy_users file
check("proxy login alice:one works", connect_px("alice", "one") == "200")
write(USERS, "bob:two\n")
os.chmod(USERS, 0o600)
time.sleep(0.3)
check("a changed users file is not read without a reload", connect_px("alice", "one") == "200")
hup()
check("after SIGHUP: the new login works, the old one is refused (407)",
      connect_px("bob", "two") == "200" and connect_px("alice", "one") == "407")
os.rename(USERS, USERS + ".away")
r = hup()
check("a missing users file: not reloaded, the logins in use stay",
      r and "not reloaded (SIGHUP), the configuration and rules in use stay" in err_text() and
      connect_px("bob", "two") == "200", err_text()[-300:])
os.rename(USERS + ".away", USERS)

# ---- health checks turned on by a reload
check("health_check off: the dead upstream is not checked", "upstream 10.2.0.2:8099 is down" not in err_text())
conf(health_check="tcp")
hup()
check("health_check tcp after a reload: the dead upstream is found",
      wait_for(lambda: "upstream 10.2.0.2:8099 is down: Connection refused" in err_text(), 5), err_text()[-300:])

# ---- settings only a new process applies
conf(health_check="tcp", workers="3", extra="listen 10.1.0.1:9609 reverse\n")
rc, out = ctl("reload")
check("titerctl reload: done, and the reply names what is kept until a new process",
      rc == 0 and out == "reloaded; changed but kept until titerctl upgrade: workers, listen\n", (rc, out))
check("the log names them too", f"{CONF}: workers, listen changed; kept as they are until {KEPT}"
      in err_text(), err_text()[-300:])
r = call(dict(op="who", addr="10.1.0.1", port=9609, send="x", timeout=2))
check("the new listener is not opened; the others serve", r["who"] is None and who()["who"] == A, r)
conf(health_check="tcp")
rc, out = ctl("reload")
check("titerctl reload with nothing kept: 'reloaded'", (rc, out) == (0, "reloaded\n"), (rc, out))

# ---- a rule this version cannot run is refused on SIGHUP too
k = n_reloads()
write(R1, "listener r -> bind classifier\n" + HC)         # no classifier is configured
wait_for(lambda: n_reloads() > k)                        # the file change is refused by itself first
r = hup()
check("SIGHUP with a rule this version cannot run: not reloaded, the rules in use stay",
      r and re.search(r"not reloaded \(SIGHUP\), the configuration and rules in use stay: .*'bind classifier' "
                      r"needs a classifier", err_text()) is not None and who()["who"] == A,
      err_text()[-400:])
write(R1, f"listener r -> upstream {A}\n" + HC)
wait_for(lambda: "rules reloaded (a source changed)" in err_text().splitlines()[-1])

# ---- a bad titer.conf changes nothing, not even the rule sources named in it
write(R2, f"listener r -> upstream {B}\n" + HC)
conf(rules=R2, idle_timeout="5s", extra="bogus_directive 1\n")
r = hup()
check("SIGHUP with an error in titer.conf: not reloaded, the error names file and line",
      r and re.search(rf"not reloaded \(SIGHUP\), the configuration and rules in use stay: {re.escape(CONF)}:\d+: ",
                      err_text()) is not None, err_text()[-400:])
check("... and the rules file named in it is not used", who()["who"] == A)
rc, out = ctl("reload")
check("titerctl reload says the same and exits 1", rc == 1 and out.startswith(
    "titerctl: not reloaded, the configuration and rules in use stay: ") and CONF in out, (rc, out))
conf(rules=R2)
hup()
check("fixed: reloaded", who()["who"] == B and t.poll() is None)

# (lines with a timestamp first where the environment names no systemd unit, as in the BSD lab)
warns = [l for l in err_text().splitlines() if re.match(r"(\S+ )?titer\[warn\]:", l) and not netlab.host_warning(l)]
check("every warning is one the test caused (kept settings, the dead upstream): a reload that worked warns of nothing",
      warns and all("changed; kept as they are until " in l or "upstream 10.2.0.2:8099 is down" in l
                    for l in warns), warns)
t.terminate()
try:
    rc = t.wait(10)
except subprocess.TimeoutExpired:
    t.kill()
    t.wait()
    rc = "still running after 10 s"
check("SIGTERM: exit 0", rc == 0, rc)
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
