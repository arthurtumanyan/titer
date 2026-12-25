#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Rule reloads, end to end in unprivileged network namespaces: changed rule files take effect
for new connections, connections in flight keep their rules, a bad change keeps the rules in
use, SIGHUP reloads, and a reload under load drops nothing.

Which rule decided is read from which "who am I" server answered (tests/integ/server.py ports
8006 and 8007 on 10.2.0.2 and 10.2.0.3); transfers are checked by SHA-256 at the server.

usage: tests/integ/test_reload.py [path/to/titer]     (exit 77 = skipped)
proves: F-RELOAD-LINK F-RELOAD-FILE F-RELOAD-BAD F-RELOAD-SIGHUP F-RELOAD-INFLIGHT F-RELOAD-LOAD F-LIST-RELOAD F-LIST-RULES F-LANDLOCK
"""
import atexit, errno, hashlib, json, os, re, select, shutil, signal, subprocess, sys, tempfile, time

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
srvlog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
netlab.wait_port(lab.server, "10.2.0.2", 8006)

drv = lab.start(lab.client, sys.executable, "-I", os.path.join(HERE, "driver.py"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
_buf = [b""]


def call(cmd, timeout=60):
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


def who(port=9500):
    return call(dict(op="who", addr="10.1.0.1", port=port))["who"]


A, B, C = "10.2.0.2:8006", "10.2.0.3:8006", "10.2.0.2:8007"
RDIR, RDIR2 = os.path.join(work, "rules"), os.path.join(work, "more")
os.makedirs(RDIR)
os.makedirs(RDIR2)
RULES, RULES2 = os.path.join(RDIR, "r.conf"), os.path.join(RDIR2, "s.conf")
ERR, ACCESS = os.path.join(work, "titer.err"), os.path.join(work, "access.log")
FIXED = ("listener h hostlist blk,dir -> deny\n"
         "listener h -> upstream 10.2.0.2:80\n"
         "listener long -> upstream 10.2.0.2:8000 ratelimit 2MB\n"
         "listener load -> upstream 10.2.0.2:80 ratelimit 1MB\n")


def write_in_place(path, text):
    with open(path, "w") as f:                    # truncate and write: one close at the end
        f.write(text)


def write_by_rename(path, text):
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(text)
    os.rename(tmp, path)


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def reloads():
    return len(re.findall(r"rules reloaded", err_text()))


def wait_for(fn, want, timeout=3.0):
    """Ask until fn() == want; returns (seconds it took, last value)."""
    t0 = time.monotonic()
    v = fn()
    while v != want and time.monotonic() - t0 < timeout:
        time.sleep(0.02)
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


BLK, LDIR = os.path.join(work, "blk.txt"), os.path.join(work, "lists.d")
os.makedirs(LDIR)
write_in_place(BLK, "blocked.example\n")
write_in_place(os.path.join(LDIR, "a.txt"), "||dir-a.example^\n")
write_in_place(RULES, f"listener r -> upstream {A}\n" + FIXED)
write_in_place(RULES2, f"listener r2 -> upstream {C}\nlistener r -> upstream {C}\n")
# a rules file as Kubernetes mounts a ConfigMap: cm/r.conf -> ..data/r.conf, ..data -> ..v1 (a directory);
# an update writes ..v2 and renames a new ..data link over the old one
CM = os.path.join(work, "cm")
os.makedirs(os.path.join(CM, "..v1"))
write_in_place(os.path.join(CM, "..v1", "r.conf"), f"listener cm -> upstream {A}\n")
os.symlink("..v1", os.path.join(CM, "..data"))
os.symlink("..data/r.conf", os.path.join(CM, "r.conf"))
RULES3 = os.path.join(CM, "r.conf")
# a rules file that is a link to a file in another directory (absolute target)
REAL = os.path.join(work, "real")
os.makedirs(REAL)
write_in_place(os.path.join(REAL, "t.conf"), f"listener ln -> upstream {A}\n")
RULES4 = os.path.join(RDIR2, "link.conf")
os.symlink(os.path.join(REAL, "t.conf"), RULES4)


def configmap_update(version, text):
    os.makedirs(os.path.join(CM, version))
    write_in_place(os.path.join(CM, version, "r.conf"), text)
    os.symlink(version, os.path.join(CM, "..data_tmp"))
    os.rename(os.path.join(CM, "..data_tmp"), os.path.join(CM, "..data"))


open(os.path.join(work, "titer.conf"), "w").write(
    "listen 10.1.0.1:9500 reverse name=r\nlisten 10.1.0.1:9501 reverse name=r2\n"
    "listen 10.1.0.1:9502 reverse name=long\nlisten 10.1.0.1:9503 reverse name=load\n"
    "listen 10.1.0.1:9504 reverse name=h\nlisten 10.1.0.1:9505 reverse name=cm\nlisten 10.1.0.1:9506 reverse name=ln\n"
    f"list blk {BLK} format plain\nlist dir {LDIR}\n"
    f"workers 4\nhello_timeout 250ms\nhealth_check off\nrules {RULES}\nrules {RULES2}\nrules {RULES3}\nrules {RULES4}\naccess_log {ACCESS}\n")
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "a"), cwd=RDIR)
netlab.wait_port(None, "10.1.0.1", 9503)

check("before any change: the first rules file decides (its rule comes first)", who() == A)

# a long transfer through a rule that stays, while the rules are reloaded several times
call(dict(op="bg", id="long", cmd=dict(op="upload", addr="10.1.0.1", port=9502, n=6 << 20)))
time.sleep(0.3)

n0 = reloads()
write_in_place(RULES, f"listener r -> upstream {B}\n" + FIXED)
dt, got = wait_for(who, B)
check(f"a rules file written in place takes effect for new connections ({dt:.2f} s)", got == B and dt < 1.5, got)
# what a change takes on this machine, write to effect: the 200 ms settle and the reload (0.5 s and more on a
# slower CPU). The waits below that expect a reload, or that none follows, are this long at least.
RELOAD = max(dt, 0.25)
PAUSE = max(0.6, RELOAD + 0.35)


def settled(timeout=10.0):
    """until no reload has come for PAUSE (a change still settling or reloading is done)"""
    end = time.monotonic() + timeout
    n, quiet = reloads(), time.monotonic()
    while time.monotonic() < end and time.monotonic() - quiet < PAUSE:
        time.sleep(0.05)
        if reloads() != n:
            n, quiet = reloads(), time.monotonic()


def logged(text, timeout=3.0):
    return wait_for(lambda: text in err_text(), True, timeout)[1]


time.sleep(0.4)
check("one write gives one reload", reloads() == n0 + 1, err_text()[-400:])

write_by_rename(RULES, f"listener r -> upstream {C}\n" + FIXED)
dt, got = wait_for(who, C)
check(f"a rules file replaced by rename (as editors save) takes effect ({dt:.2f} s)", got == C and dt < 1.5, got)

write_in_place(RULES, "listener r -> bogus\n" + FIXED)
logged(f"{RULES}:1: unknown action 'bogus'")
check("a bad rules file is not loaded: the error names file and line, the rules in use stay",
      who() == C and f"{RULES}:1: unknown action 'bogus'" in err_text() and
      "the previous rules stay in use" in err_text(), err_text()[-400:])

write_in_place(RULES, "listener r -> bind classifier\n" + FIXED)       # no classifier is configured
logged("'bind classifier' needs a classifier")
check("a rule this titer cannot run ('bind classifier' without a classifier) is not loaded; the rules in use stay",
      who() == C and "'bind classifier' needs a classifier" in err_text(), err_text()[-400:])

write_in_place(RULES, f"listener r -> upstream {A}\n" + FIXED)
dt, got = wait_for(who, A)
check("after the file is fixed it is loaded", got == A, got)

n_err = err_text().count("No such file")
os.unlink(RULES)
wait_for(lambda: err_text().count("No such file") > n_err, True)
check("a deleted rules file: not loaded, the rules in use stay", who() == A and "No such file" in err_text(),
      err_text()[-300:])
write_by_rename(RULES, f"listener r -> upstream {B}\n" + FIXED)
dt, got = wait_for(who, B)
check("recreated: loaded again", got == B, got)

write_in_place(RULES2, f"listener r2 -> upstream {A}\nlistener r -> upstream {C}\n")
dt, got = wait_for(lambda: who(9501), A)
check("a second rules file in another directory is watched too; order is kept (the first file still decides for r)",
      got == A and who() == B, got)

configmap_update("..v2", f"listener cm -> upstream {B}\n")
dt, got = wait_for(lambda: who(9505), B)
check(f"a rules file mounted like a Kubernetes ConfigMap: the swap of its ..data link is seen ({dt:.2f} s)",
      got == B and dt < 1.5, got)
configmap_update("..v3", f"listener cm -> upstream {C}\n")
dt, got = wait_for(lambda: who(9505), C)
check(f"... and the next swap too (the watches follow the new target) ({dt:.2f} s)", got == C and dt < 1.5, got)
write_by_rename(os.path.join(REAL, "t.conf"), f"listener ln -> upstream {B}\n")
dt, got = wait_for(lambda: who(9506), B)
check(f"a rules file that links to another directory: a change of the target is seen ({dt:.2f} s)",
      got == B and dt < 1.5, got)

settled()
n0 = reloads()
t.send_signal(signal.SIGHUP)
logged("rules reloaded (SIGHUP)")
time.sleep(0.1)
check("SIGHUP reloads at once and does not stop titer", t.poll() is None and "rules reloaded (SIGHUP)" in err_text() and
      reloads() == n0 + 1, err_text()[-300:])

# writes closer together than the 200 ms settle time are one change
n0 = reloads()
for i in range(3):
    write_in_place(RULES, f"# burst {i}\nlistener r -> upstream {A}\n" + FIXED)
    time.sleep(0.06)
time.sleep(PAUSE)
check("three writes 60 ms apart give one reload (changes settle for 200 ms)", reloads() == n0 + 1,
      (reloads() - n0, err_text()[-300:]))

# another file next to the rules file (in titer's working directory, too) is not a change
n0 = reloads()
write_in_place(os.path.join(RDIR, "notes.txt"), "not a rules file\n")
time.sleep(PAUSE)
check("another file in the rules file's directory causes no reload", reloads() == n0, err_text()[-300:])

# a stream of writes every 100 ms for 3 s: settling would wait for ever, the cap makes it reload
n0 = reloads()
t0 = time.monotonic()
first_seen = None
for i in range(30):
    write_in_place(RULES, f"# {i}\nlistener r -> upstream {A if i % 2 else B}\n" + FIXED)
    if first_seen is None and reloads() > n0:
        first_seen = time.monotonic() - t0
    time.sleep(0.1)
check(f"changes that never stop still reload within the 2 s cap (first after {first_seen or 0:.2f} s)",
      first_seen is not None and first_seen < 2.35 + RELOAD, err_text()[-300:])
settled()

# the long transfer started before all this
res = call(dict(op="wait", id="long", timeout=30), timeout=40)["result"]
want = f"{6 << 20} {hashlib.sha256(b'z' * (6 << 20)).hexdigest()}"
check(f"a connection opened before the reloads finished unchanged ({reloads()} reloads during it)",
      res.get("reply") == want, res)

# ---- host lists ---------------------------------------------------------------------------
def http(host):
    return call(dict(op="http", addr="10.1.0.1", port=9504, host=host))["status"]


check("hostlist: a name in the list is refused, others pass",
      http("blocked.example") is None and http("ok.example") == "HTTP/1.1 200 OK" and
      http("x.dir-a.example") is None, (http("blocked.example"), http("ok.example")))
write_in_place(BLK, "blocked.example\nnewly.example\n")
dt, got = wait_for(lambda: http("newly.example"), None)
check(f"a name added to a list file is refused after the reload ({dt:.2f} s)", got is None and dt < 1.5, got)
write_by_rename(os.path.join(LDIR, "b.txt"), "0.0.0.0 dir-b.example\n")
dt, got = wait_for(lambda: http("dir-b.example"), None)
check(f"a file added to a list directory is read ({dt:.2f} s)", got is None and http("x.dir-b.example") == "HTTP/1.1 200 OK",
      got)
os.unlink(os.path.join(LDIR, "a.txt"))
dt, got = wait_for(lambda: http("x.dir-a.example"), "HTTP/1.1 200 OK")
check(f"a file removed from a list directory: its names pass again ({dt:.2f} s)", got == "HTTP/1.1 200 OK", got)
n0 = reloads()
write_in_place(os.path.join(LDIR, ".hidden"), "hidden.example\n")     # written directly: a temporary
write_in_place(os.path.join(LDIR, "c.txt~"), "backup.example\n")      # name would be a visible file
time.sleep(PAUSE)
t.send_signal(signal.SIGHUP)
wait_for(lambda: reloads() > n0, True)
time.sleep(PAUSE)
check("hidden files and editor backups in a list directory are not read, and do not cause reloads",
      reloads() == n0 + 1 and http("hidden.example") == "HTTP/1.1 200 OK" and http("backup.example") == "HTTP/1.1 200 OK",
      (reloads() - n0, err_text()[-300:]))
os.unlink(BLK)
logged(f"{BLK}: No such file")
check("a deleted list file: the rules are not reloaded (the error names it), the list in use stays",
      http("blocked.example") is None and f"{BLK}: No such file" in err_text(), err_text()[-300:])
os.symlink("/dev/null", BLK + ".new")
os.rename(BLK + ".new", BLK)
time.sleep(PAUSE)
# a device is no list ("not a regular file": tests/unit/test_files.c); /dev/null is outside titer's
# Landlock rules (titer.conf(5) landlock), so here it is not even opened
# (FreeBSD: the rules of the sandbox helper, EACCES as under Landlock; OpenBSD: unveil(2), which answers ENOENT)
check("a list path that becomes a link to /dev/null: not opened (Landlock), the rules are not reloaded, the list "
      "in use stays", http("blocked.example") is None and
      f"{BLK}: {os.strerror(errno.ENOENT if sys.platform.startswith('openbsd') else errno.EACCES)} "
      "(titer.conf(5) landlock: outside the file system rules; a directory new since "
      "the start needs a restart)" in err_text(), err_text()[-300:])
os.unlink(BLK)
n1 = reloads()
write_in_place(BLK, "blocked.example\nnewly.example\n")
wait_for(lambda: reloads() > n1, True)                     # recreated: loaded again
big = "".join(f"host{i}.big-list.example\n" for i in range(200000))
t0 = time.monotonic()
write_by_rename(BLK, "blocked.example\n" + big)
dt, got = wait_for(lambda: http("host199999.big-list.example"), None, timeout=10)
check(f"a list of 200000 names is read and used ({dt:.2f} s from the rename)",
      got is None and dt < 5 and "list blk: 200001 name(s) from 1 file(s)" in err_text() and
      http("host200000.big-list.example") == "HTTP/1.1 200 OK", (got, err_text()[-300:]))
# back to a small list: the checks below measure reloads under load, not rebuilding 200000 names
# (under ASan and 12 tests at once that takes long enough to merge the changes)
write_by_rename(BLK, "blocked.example\n")
wait_for(lambda: http("host1.big-list.example"), "HTTP/1.1 200 OK")

# swap under load: 40 transfers of ~4 s each (1 MiB/s per connection) while the rules file is
# rewritten 12 times, 0.25 s apart (longer than the 200 ms settle time, so each is its own reload,
# all within the transfers), and a new connection during every swap. Each swap waits for the reload of the one
# before (under this load a reload takes longer than at rest); where a reload takes longer than 0.3 s (RELOAD), the
# transfers are as much longer.
MIB = 4 if RELOAD <= 0.3 else int(12 * (2 * RELOAD + 0.1) + 2)
settled()
jobs = [dict(op="download", addr="10.1.0.1", port=9503, n=MIB << 20, skip=0) for _ in range(40)]
n0 = reloads()
call(dict(op="bg", id="load", cmd=dict(op="par", jobs=jobs)))
answers = []
for i in range(12):
    write_by_rename(RULES, f"# swap {i}\nlistener r -> upstream {A}\n" + FIXED)
    answers.append(who())
    wait_for(lambda: reloads() > n0 + i, True, 5)
    time.sleep(0.05)
n_during = reloads() - n0
rs = call(dict(op="wait", id="load", timeout=60), timeout=70)["result"].get("results", [])
ok = [r for r in rs if r.get("n") == MIB << 20]
span = min((r["t_end"] - r["t0"] for r in ok), default=0)
check(f"40 transfers of {span:.1f}+ s each, {n_during} reloads while they ran: all complete",
      len(ok) == 40 and n_during >= 10 and span >= 3.0, ([r for r in rs if r.get("n") != MIB << 20][:3], n_during, span))
check("a new connection during every swap was served by the rules", answers == [A] * 12, answers)
check("no errors except the deliberate bad files",
      len(re.findall(r"\[error\]", err_text())) == len(re.findall(r"rules not reloaded", err_text())), err_text()[-600:])
settled()
n0 = reloads()
check("SIGTERM: exit 0", stop(t) == 0)
check("stopping does not reload the rules", reloads() == n0, err_text()[-300:])
check("no Redis source: nothing about Redis is logged", "redis" not in err_text().lower(), err_text()[-300:])

# ---- the memory of the rule sets replaced ----------------------------------
# 400000 names: each rule set holds some 20 MB; glibc keeps what is freed until it is told to give it back. Other C
# libraries give a freed list back themselves (docs/DEVELOPER.md): the check is glibc's. malloc_trim leaves the free
# block at the end of a thread's arena alone: at most the largest block of the list (16 MB here) may stay, once.
def glibc():
    maps = open(f"/proc/{os.getpid()}/maps").read() if sys.platform == "linux" else ""
    exe = subprocess.run(["ldd", TITER], capture_output=True, text=True).stdout if maps else ""
    return "libc.so.6" in exe and "libasan" not in exe


if glibc():
    STAYS = 24                                    # MB: that block and what titer itself grew
    BIG, ERR = os.path.join(work, "big.txt"), os.path.join(work, "mem.err")
    write_in_place(BIG, "".join(f"n{i}.some-listed-name.example\n" for i in range(400000)))
    write_in_place(RULES, f"listener m hostlist big -> deny\nlistener m -> upstream {A}\n")
    write_in_place(os.path.join(work, "mem.conf"), f"listen 10.1.0.1:9502 reverse name=m\nlist big {BIG} format plain\n"
                   f"workers 4\nhello_timeout 250ms\nhealth_check off\nrules {RULES}\n")
    t = lab.start(None, TITER, "-c", os.path.join(work, "mem.conf"), stderr=open(ERR, "a"), cwd=RDIR)
    netlab.wait_port(None, "10.1.0.1", 9502)

    def rss():
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{t.pid}/status").read()).group(1)) // 1024

    def hup():
        n = reloads()
        t.send_signal(signal.SIGHUP)
        wait_for(lambda: reloads() > n, True, 20)

    def below(mb):
        """the memory once it is under mb (a worker lets go of the old rules at its next event: who() is one)"""
        end = time.monotonic() + 5
        while rss() > mb and time.monotonic() < end:
            who(9502)
            time.sleep(0.05)
        return rss()

    who(9502)
    first = rss()
    for _ in range(8):
        hup()
        who(9502)
    after = below(first + STAYS)
    check(f"8 reloads of a list of 400000 names: {after} MB resident, {first} MB after the start", after <= first + STAYS,
          (first, after))
    # connections keep the rules they were decided by: the worker that ends the last one lets go of them
    call(dict(op="hold_many", addr="10.1.0.1", port=9502, n=8, name="old"))
    hup()
    who(9502)
    kept = rss()
    call(dict(op="close_many", name="old", over=0))
    after = below(first + STAYS)
    check(f"... and after connections that held replaced rules have ended: {after} MB, {kept} MB before", after <= first + STAYS <
          kept, (first, kept, after))
    check("SIGTERM after these reloads: exit 0", stop(t) == 0)

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
