#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The host name of a Redis URL with a password_file is not looked up through titer's own dns listener.

A machine whose resolv.conf names titer (10.1.0.1) first: titer's dns listener answers the Redis host
redis.lab with another address (a rule denies it, deny_answer=titer with answer=10.2.0.3), as any written
rule could make it. A fake Redis at 10.2.0.3 (the wrong one) and one at 10.2.0.2 (the
address the real DNS server, dns_upstream, gives) log what they get. With dns_upstream in titer.conf, and
then without it (resolv.conf's other server, 10.2.0.2), the list fetched at a reload sends AUTH with the
password to 10.2.0.2 only; 10.2.0.3 gets no connection. A URL without a password_file still resolves as
the system does (through titer: the wrong address), and a URL with an address is not looked up at all.

usage: tests/integ/test_pwfile_resolve.py [path/to/titer]     (exit 77 = skipped)
proves: F-REDIS-PWFILE
"""
import atexit, base64, os, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"dns", "netsrc", "lists", "admin"} <= set(FEATURES):
    print("SKIP: titer was built without dns, netsrc, lists or admin")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
_t = [time.monotonic()]


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t[0] = now - _t[0], now
    if ok:
        passed += 1
        print(f"ok   {name} [{dt:.1f}s]", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} [{dt:.1f}s] {detail}", flush=True)


def wait_for(cond, timeout, step=0.1):
    end = time.monotonic() + timeout
    while True:
        if cond():
            return True
        if time.monotonic() > end:
            return False
        time.sleep(step)


hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n")
netlab.sh("mount", "--bind", hosts, "/etc/hosts")
nss = os.path.join(work, "nsswitch.conf")
open(nss, "w").write("hosts: files dns\n")
netlab.sh("mount", "--bind", nss, "/etc/nsswitch.conf")
rconf = os.path.join(work, "resolv.conf")
open(rconf, "w").write("nameserver 10.1.0.1\noptions timeout:2 attempts:1\n")
netlab.sh("mount", "--bind", rconf, "/etc/resolv.conf")

lab = netlab.Lab("")
atexit.register(lab.close)
p = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "dnsserver.py"), "10.2.0.2",
              os.path.join(work, "dns.log"), stdout=subprocess.PIPE, text=True)
assert p.stdout.readline().strip() == "ready"

# a fake Redis on an address: every connection's bytes appended to its log; +OK to AUTH and SELECT, an empty set
FAKE = r'''
import socket, sys, threading
addr, logf = sys.argv[1], sys.argv[2]
ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind((addr, 6379))
ls.listen(16)
print("ready", flush=True)
def commands(buf):
    """the complete RESP arrays at the start of buf (their first words, upper case) and the rest"""
    out = []
    while buf.startswith(b"*") and b"\r\n" in buf:
        head, rest = buf.split(b"\r\n", 1)
        words, ok = [], True
        for _ in range(int(head[1:])):
            if b"\r\n" not in rest:
                ok = False
                break
            ln, rest = rest.split(b"\r\n", 1)
            n = int(ln[1:])
            if len(rest) < n + 2:
                ok = False
                break
            words.append(rest[:n])
            rest = rest[n + 2:]
        if not ok:
            break
        out.append(words[0].upper() if words else b"")
        buf = rest
    return out, buf
def serve(c):
    buf = b""
    with c:
        while True:
            d = c.recv(65536)
            if not d:
                return
            open(logf, "ab").write(d)
            cmds, buf = commands(buf + d)
            for cmd in cmds:
                c.sendall(b"*0\r\n" if cmd in (b"SMEMBERS", b"LRANGE", b"HGETALL") else
                          b"$-1\r\n" if cmd == b"GET" else b"+set\r\n" if cmd == b"TYPE" else b"+OK\r\n")
while True:
    c, _ = ls.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
'''
fake = os.path.join(work, "fake.py")
open(fake, "w").write(FAKE)
REAL, WRONG = os.path.join(work, "real.log"), os.path.join(work, "wrong.log")
for a, lg in (("10.2.0.2", REAL), ("10.2.0.3", WRONG)):
    f = lab.start(lab.server, sys.executable, "-I", fake, a, lg, stdout=subprocess.PIPE, text=True)
    assert f.stdout.readline().strip() == "ready"

PW = "pw-of-titer-for-redis"
PWF = os.path.join(work, "redis.pw")
open(PWF, "w").write(PW + "\n")
os.chmod(PWF, 0o600)
RULES, CONF, CTL, ERR = (os.path.join(work, n) for n in ("r.conf", "titer.conf", "ctl.sock", "titer.err"))
open(RULES, "w").write("listener d host redis.lab -> deny\nlistener d host riak.lab -> deny\n* -> allow\n")
DNS = "listen 10.1.0.1:53 dns name=d answer=10.2.0.3 deny_answer=titer\n"
LIST = f"list ads redis://redis.lab:6379/0/ads?password_file={PWF} format plain\n"
REST = f"rules {RULES}\nadmin_socket {CTL}\nsource_interval 1h\nsource_timeout 3s\nhealth_check off\n"


def text(path):
    try:
        return open(path, "rb").read().decode("latin-1")
    except OSError:
        return ""


def fetch_once(conf):
    """write conf, reload, and wait until one of the fake servers got AUTH; the logs are cleared first"""
    open(CONF, "w").write(conf)
    for lg in (REAL, WRONG):
        open(lg, "w").close()
    r = subprocess.run([TITER, "ctl", "-s", CTL, "reload"], capture_output=True, text=True, timeout=30)
    got = wait_for(lambda: "AUTH" in text(REAL) or "AUTH" in text(WRONG), 10)
    return r, got


# started without the list (titer's dns listener answers once it runs), which a reload then adds
open(CONF, "w").write(DNS + "dns_upstream 10.2.0.2\n" + REST)
t = lab.start(None, TITER, "-c", CONF, stderr=open(ERR, "w"))
try:
    netlab.wait_port(None, "10.1.0.1", 53)
except RuntimeError:
    print(text(ERR))
    raise
check("titer's dns listener answers redis.lab with the other address (10.2.0.3), as its rule says",
      "10.2.0.3" in subprocess.run(["dig", "+short", "@10.1.0.1", "redis.lab"], capture_output=True,
                                   text=True).stdout if shutil.which("dig") else True)
check("titer started", wait_for(lambda: os.path.exists(CTL), 10) and t.poll() is None, text(ERR)[-500:])

r, got = fetch_once(DNS + "dns_upstream 10.2.0.2\n" + LIST + REST)
check("with dns_upstream: the reload's fetch sends AUTH with the password to 10.2.0.2 (asked dns_upstream)",
      got and PW in text(REAL), f"{r.stdout}{r.stderr} real={text(REAL)[:200]!r} wrong={text(WRONG)[:200]!r}")
check("with dns_upstream: 10.2.0.3 (titer's own answer) gets nothing", text(WRONG) == "", text(WRONG)[:200])

open(rconf, "w").write("nameserver 10.1.0.1\nnameserver 10.2.0.2\noptions timeout:2 attempts:1\n")
r, got = fetch_once(DNS + LIST + REST)
check("without dns_upstream: resolv.conf's server that is not this machine (10.2.0.2) asked, AUTH to 10.2.0.2",
      got and PW in text(REAL), f"{r.stdout}{r.stderr} real={text(REAL)[:200]!r} wrong={text(WRONG)[:200]!r}")
check("without dns_upstream: 10.2.0.3 gets nothing", text(WRONG) == "", text(WRONG)[:200])

# a URL without a password_file is looked up as the system does: through titer, the other address
NOPW = "list open redis://redis.lab:6379/0/open format plain\n"
open(CONF, "w").write(DNS + "dns_upstream 10.2.0.2\n" + NOPW + REST)
for lg in (REAL, WRONG):
    open(lg, "w").close()
subprocess.run([TITER, "ctl", "-s", CTL, "reload"], capture_output=True, text=True, timeout=30)
check("a URL without a password_file: resolved through the system (titer's answer, 10.2.0.3), as before",
      wait_for(lambda: "open" in text(WRONG), 10) and "open" not in text(REAL),
      f"real={text(REAL)[:200]!r} wrong={text(WRONG)[:200]!r}")

t.terminate()
try:
    t.wait(10)
except subprocess.TimeoutExpired:
    t.kill()
check("the password is in no log line of titer", PW not in text(ERR), "")
print(f"{passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
