#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Where titer logs: access_log to a file in directories that do not exist yet, access_log syslog
(text and json), error_log syslog and stderr. A unix datagram socket of this test stands in for the
syslog daemon at /dev/log (bind-mounted in a private mount namespace), so the datagrams titer sends
are read exactly: priority, tag, one line each, no newline. Also: a syslog daemon that restarts, one
that is gone for several lines, error_log and access_log on syslog together, a syslog socket that is
full (lines are dropped, connections are not held up) and a missing /dev/log; the JSON line of a dns query.

On OpenBSD (as root, netlab's routing domains) titer logs by sendsyslog(2), which the kernel hands to the socket the
syslog daemon registered on /dev/klog (LIOCSFD): netlab stops syslogd(8) for the run and the test registers a socket
of its own there, as syslogd does, so the datagrams are read as titer sends them (no time stamp there: syslogd adds
it). A restarted daemon is a new registration; the kernel counts the lines it could not hand over and reports their
number with the next one that reaches a daemon.

usage: tests/integ/test_logging.py [path/to/titer]     (exit 77 = skipped)
proves: F-LOG-FILE F-LOG-SYSLOG F-LOG-ERRORLOG F-DNS-LOG
"""
import atexit, http.server, json, os, re, resource, shutil, signal, socket, struct, subprocess, sys, tempfile, threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace(devlog=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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


netlab.lo_up()

OBSD = netlab.OPENBSD
# /dev/log: titer connects to whatever the path resolves to; the directory holding the socket is
# replaced by one of this test, so the "syslog daemon" can be stopped and started again.
if not OBSD and not os.path.exists("/dev/log") and not os.path.islink("/dev/log"):
    print("SKIP: no /dev/log to stand in for")
    sys.exit(77)
real = os.path.realpath("/dev/log")
logdir = os.path.join(work, "logdir")
os.mkdir(logdir)
if OBSD:                                     # sendsyslog(2): the socket registered on /dev/klog (Syslogd)
    sockpath, restartable = None, True
elif netlab.FREEBSD:
    # no mount namespace: /dev/log leads to this socket path until the lab ends (netlab, devlog)
    sockpath = os.environ[netlab.DEVLOG]
    restartable = True
elif real == "/dev/log":                     # a socket directly in /dev: cover the socket itself
    sockpath = os.path.join(logdir, "log")
    socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).bind(sockpath)
    netlab.sh("mount", "--bind", sockpath, "/dev/log")
    restartable = False
else:
    netlab.sh("mount", "--bind", logdir, os.path.dirname(real))
    sockpath = os.path.join(logdir, os.path.basename(real))
    restartable = True


LIOCSFD = 0x80046c7f                         # OpenBSD: _IOW('l', 127, int), <sys/syslog.h>


class Syslogd:
    def __init__(self, rcvbuf=0):
        if OBSD:
            # as syslogd(8) does: one end of a datagram socket pair given to the kernel for sendsyslog(2), the other
            # read here; closing /dev/klog takes the registration back
            import fcntl
            self.k = os.open("/dev/klog", os.O_RDONLY)
            self.s, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            if rcvbuf:
                self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            fcntl.ioctl(self.k, LIOCSFD, struct.pack("i", theirs.fileno()))
            theirs.close()
            # and its /dev/log, which titer reaches at its start to know that a daemon runs (titer.conf(5))
            if os.path.exists("/dev/log"):
                os.unlink("/dev/log")
            self.devlog = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.devlog.bind("/dev/log")
            return
        if restartable and os.path.exists(sockpath):
            os.unlink(sockpath)
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        if rcvbuf:
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        if restartable:
            self.s.bind(sockpath)
        else:
            raise RuntimeError("restartable syslog socket needed")

    def read(self, want=1, timeout=3):
        """Datagrams until `want` arrived or `timeout` passed."""
        got, end = [], time.time() + timeout
        while len(got) < want and time.time() < end:
            self.s.settimeout(max(0.01, end - time.time()))
            try:
                got += self._own(self.s.recv(65536).decode())
            except socket.timeout:
                break
        return got

    def until(self, text, timeout=5):
        """Datagrams until one contains `text` (or `timeout` passed)."""
        got, end = [], time.time() + timeout
        while time.time() < end and not any(text in g for g in got):
            got += self.read(1, max(0.01, end - time.time()))
        return got

    def drain(self):
        self.s.setblocking(False)
        got = []
        try:
            while True:
                got += self._own(self.s.recv(65536).decode())
        except BlockingIOError:
            pass
        self.s.setblocking(True)
        return got

    @staticmethod
    def _own(g):
        """OpenBSD: the kernel hands every process's sendsyslog(2) lines to the registered socket (sshd's of a login
        among them): titer's are kept; elsewhere the test's socket at /dev/log is titer's alone"""
        return [g] if not OBSD or re.match(r"<\d+>titer\[\d+\]: ", g) else []

    def close(self):
        self.s.close()
        if OBSD:
            os.close(self.k)
            self.devlog.close()
            os.unlink("/dev/log")


if not restartable:
    print("SKIP: /dev/log is not a symbolic link; this test replaces the directory of the socket")
    sys.exit(77)

PORT = 18443
SYSLOG = re.compile(r"^<(\d+)>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d titer\[(\d+)\]: (.*)$", re.S)
if OBSD:                                     # no time: syslogd stamps the line (titer.conf(5) error_log)
    SYSLOG = re.compile(r"^<(\d+)>titer\[(\d+)\]: (.*)$", re.S)


def start(conf, nofile=None):
    path = os.path.join(work, "titer.conf")
    open(path, "w").write(f"listen 127.0.0.1:{PORT} reverse name=rv\n" + conf)
    err = open(os.path.join(work, "titer.err"), "w+")
    lim = (lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))) if nofile else None
    p = subprocess.Popen([TITER, "-c", path], stderr=err, preexec_fn=lim)
    netlab.wait_port(None, "127.0.0.1", PORT)
    p.err = err
    return p


def stop(p):
    p.terminate()
    try:
        rc = p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = p.wait()
    p.err.seek(0)
    return rc, p.err.read()


def conn():
    """One connection that titer closes at once: a reverse listener with no upstream."""
    s = socket.create_connection(("127.0.0.1", PORT), 2)
    port = s.getsockname()[1]
    s.settimeout(2)
    try:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        while s.recv(4096):
            pass
    except OSError:
        pass
    s.close()
    return port


# --- access_log FILE: missing directories are created
alog = os.path.join(work, "var", "log", "titer", "access.log")
os.umask(0o022)
t = start(f"access_log {alog}\n")
conn()
rc, err = stop(t)
modes = [oct(os.stat(d).st_mode & 0o777) for d in (os.path.join(work, "var"), os.path.dirname(alog))]
lines = open(alog).read().splitlines() if os.path.exists(alog) else []
check("access_log FILE: missing directories are created with mode 0750, the file with 0640",
      modes == ["0o750", "0o750"] and oct(os.stat(alog).st_mode & 0o777) == "0o640", (modes, err))
check("access_log FILE: the connection is logged in one line",
      len(lines) == 1 and re.search(r" rv 127\.0\.0\.1:\d+ .* no-upstream ", lines[0]), lines)
check("a stopped titer exits 0", rc == 0, rc)
alog2 = os.path.join(os.path.dirname(alog), "second.log")
t = start(f"access_log {alog2}\n")
stop(t)
check("access_log FILE: a new file in an existing directory has mode 0640",
      os.path.exists(alog2) and oct(os.stat(alog2).st_mode & 0o777) == "0o640")


# --- access_log syslog: one datagram per connection, facility daemon, severity info, tag titer[pid]
d = Syslogd()
t = start("access_log syslog\n")
conn()
got = d.read()
got += d.read(1, 0.5)                 # a second datagram for the same line would arrive at once
m = SYSLOG.match(got[0]) if got else None
check("access_log syslog: one datagram per connection, <30> (daemon.info), titer[pid], the text line without newline",
      len(got) == 1 and m and m.group(1) == "30" and int(m.group(2)) == t.pid
      and re.match(r"^\S+Z rv 127\.0\.0\.1:\d+ .* no-upstream ", m.group(3)) and "\n" not in got[0], got)

# the syslog daemon restarts: a new socket at the same path; the next line reaches it
d.close()
d = Syslogd()
conn()
got = d.read()
check("access_log syslog: after the syslog daemon restarts, the next line reaches the new socket",
      len(got) == 1 and SYSLOG.match(got[0]) and " no-upstream " in got[0], got)

# the syslog daemon is gone for a while: the first line meets the closed socket (ECONNREFUSED), the
# next ones a socket that is no longer connected (ENOTCONN); titer connects again when it is back
d.close()
if restartable and not OBSD:
    os.unlink(sockpath)
away = [conn(), conn()]
d = Syslogd()
back = [conn() for _ in range(6)]     # errno is left at ENOTCONN by the reconnect: still one datagram a line
got = d.read(6 + (2 if OBSD else 0))
got += d.read(1, 0.5)
ports = [int(m.group(1)) for g in got for m in [re.search(r" rv 127\.0\.0\.1:(\d+) .* no-upstream ", g)] if m]
# OpenBSD: the kernel keeps the lines it could not hand to a daemon that was there a moment ago and gives them to the
# next one (measured: none of those sent while no daemon had registered since the boot): at most once each there
check("access_log syslog: a syslog daemon gone for several lines: " +
      ("the lines meanwhile kept by the kernel or lost" if OBSD else "lines are lost meanwhile") +
      ", once it is back each line arrives once",
      len(ports) == len(got) and all(SYSLOG.match(g) for g in got) and all(ports.count(p) == 1 for p in back) and
      all(ports.count(p) <= (1 if OBSD else 0) for p in away) and len(ports) == len(set(ports)), (away, back, got))

# a full syslog socket: lines are dropped, connections go on without waiting
d.close()
d = Syslogd(rcvbuf=4096)
t0 = time.time()
# FreeBSD queues a connected sender's datagrams in its own send buffer (titer's: 256 KiB), not the receiver's: lines
# enough to fill it there (about 130 bytes each)
N = 2500 if netlab.FREEBSD else 600
for i in range(N):
    conn()
    if time.time() - t0 > 20:            # a titer that waits for the syslog socket: fail, do not hang
        break
dt = time.time() - t0
got = d.drain()
check(f"access_log syslog: a syslog socket nobody reads drops lines; {N} connections are not held up",
      dt < 20 and i == N - 1 and 0 < len(got) < N, (dt, i, len(got)))
# OpenBSD: the kernel keeps what the full socket did not take and gives it to the next daemon with the next line sent
# (measured): the checks below take the datagrams of their own titer by its pid
rc, err = stop(t)
check("access_log syslog: titer's own messages still go to stderr (error_log stderr is the default)",
      rc == 0 and re.search(r"titer\[info\]: started \d+ worker", err) and "stopped" in err, (rc, err))

d.close()
d = Syslogd()
t = start("access_log syslog json\n")
conn()
got = [g for g in d.until(f"titer[{t.pid}]: ") if f"titer[{t.pid}]: " in g]
m = SYSLOG.match(got[0]) if got else None
try:
    rec = json.loads(m.group(3)) if m else None
except ValueError:
    rec = None
check("access_log syslog json: the message is one JSON object",
      rec and rec.get("listener") == "rv" and rec.get("result") == "no-upstream", got)
stop(t)

# --- the queries of a dns listener in the access log, as JSON: one object per query
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "dns" in FEATURES:
    jlog, drules = os.path.join(work, "dns.json.log"), os.path.join(work, "dns.rules")
    open(drules, "w").write("listener dn host a.test -> allow\n* -> allow\n")
    t = start(f"listen 127.0.0.1:{PORT + 1} dns name=dn\ndns_upstream 127.0.0.1:9\nrules {drules}\n"
              f"access_log {jlog} json\n")

    def ask(label_bytes, qid):
        q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + label_bytes + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(q, ("127.0.0.1", PORT + 1))
        try:
            return s.recv(512)
        except socket.timeout:
            return None
        finally:
            s.close()

    replies = [ask(b"\x01a\x04test\x00", 1), ask(b"\x01b\x04test\x00", 2), ask(b'\x06x"y\\\n{\x04test\x00', 3)]
    end, recs = time.monotonic() + 3, []
    while time.monotonic() < end and len(recs) < 3:          # each line is written just after its answer
        recs = open(jlog).read().splitlines() if os.path.exists(jlog) else []
        time.sleep(0.02)
    rc, err = stop(t)
    try:
        recs = [json.loads(r) for r in recs]
    except ValueError:
        recs = ["not JSON"] + recs
    keys = ["time", "listener", "client", "name", "qtype", "proto", "rule", "answer", "rcode", "ms"]
    check("access_log json, a dns query: one object with time, listener, client, name, qtype, proto dns, rule, "
          "answer, rcode, ms", all(replies) and len(recs) == 3 and all(isinstance(r, dict) for r in recs)
          and list(recs[0]) == keys and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", recs[0]["time"])
          and re.fullmatch(r"127\.0\.0\.1:\d+", recs[0]["client"]) and isinstance(recs[0]["ms"], int)
          and {k: recs[0][k] for k in keys[1:] if k not in ("client", "ms")} ==
          {"listener": "dn", "name": "a.test", "qtype": "A", "proto": "dns", "rule": 1, "answer": "answered",
           "rcode": "NOERROR"}, (replies, recs, err))
    check("access_log json, a dns query no server answers: 'servfail', SERVFAIL, rule 0",
          len(recs) == 3 and isinstance(recs[1], dict) and (recs[1]["name"], recs[1]["answer"], recs[1]["rcode"],
                                                            recs[1]["rule"]) == ("b.test", "servfail", "SERVFAIL", 0), recs)
    check("access_log json, a name with a quote, backslash, newline: still one object, the name left out",
          len(recs) == 3 and isinstance(recs[2], dict) and recs[2]["name"] == "" and recs[2]["qtype"] == "A", recs)
else:
    print("SKIP dns access log: titer was built without dns")

# --- access_log_format: the fields of the line, their order, nothing else
def fmt_line(fmt):
    f = os.path.join(work, "fmt.log")
    if os.path.exists(f):
        os.unlink(f)
    t = start(f"access_log {f}\naccess_log_format {fmt}\n")
    conn()
    stop(t)
    return open(f).read().splitlines() if os.path.exists(f) else []


lines = fmt_line("listener client host result")
check("access_log_format: only the named fields, in the named order (no time, rule or byte counts)",
      len(lines) == 1 and re.fullmatch(r"rv 127\.0\.0\.1:\d+ x\.test no-upstream", lines[0]), lines)
lines = fmt_line("result host listener")
check("access_log_format: another order of the fields gives the other line",
      len(lines) == 1 and lines[0] == "no-upstream x.test rv", lines)
lines = fmt_line("time listener result")
check("access_log_format: time is the one field added, and it comes first",
      len(lines) == 1 and re.fullmatch(r"\S+ rv no-upstream", lines[0]) and lines[0].split()[0] != "rv", lines)
# --- log_level: debug adds the rule decision of a connection, which info leaves out
DEBUG_LINE = "[debug]: rv host=x.test proto=http -> allow"
t = start("")
conn()
rc, err_info = stop(t)
t = start("log_level debug\n")
conn()
rc, err_debug = stop(t)
check("log_level info (the default): a connection logs no debug line", "[debug]" not in err_info and
      "no upstream for a connection" in err_info, err_info)
check("log_level debug: the rule decision of the connection is logged as a debug line, beside the info lines",
      DEBUG_LINE in err_debug and "no upstream for a connection" in err_debug, err_debug)
# --- error_log syslog: titer's own messages with their severity, nothing on stderr
rules = os.path.join(work, "rules.conf")
open(rules, "w").write("* -> allow\n")
d.drain()
t = start(f"error_log syslog\naccess_log syslog\nrules {rules}\nmax_connections 100000\n",
          nofile=256)
got = d.until(": started ")
conn()
got += d.until(" no-upstream ")
open(rules, "w").write("* -> frobnicate\n")
t.send_signal(signal.SIGHUP)
got += d.until("rules not reloaded")
rc, err = stop(t)
got += d.drain()                      # titer has exited: everything it sent is queued
msgs = [(SYSLOG.match(g).group(1), SYSLOG.match(g).group(3)) for g in got
        if SYSLOG.match(g) and int(SYSLOG.match(g).group(2)) == t.pid]
# the limit titer ends with: 256 where it may not raise the hard limit (Linux: no CAP_SYS_RESOURCE in the lab's
# namespace); on FreeBSD root raises it, up to the cap of the system (kern.maxfilesperproc), still short of 600576
fdlim = "256"
if sys.platform.startswith("freebsd") and os.geteuid() == 0:
    fdlim = subprocess.run(["sysctl", "-n", "kern.maxfilesperproc"], capture_output=True, text=True).stdout.strip()
if OBSD and os.geteuid() == 0:               # root raises it up to the file table of the whole system
    fdlim = subprocess.run(["sysctl", "-n", "kern.maxfiles"], capture_output=True, text=True).stdout.strip()
check("error_log syslog: warn as <28>, info as <30>, error as <27>, then 'stopped'; stderr stays empty",
      any(p == "28" and m.startswith(f"open-file limit {fdlim} is low") for p, m in msgs) and
      any(p == "30" and m.startswith("started ") for p, m in msgs) and
      any(p == "27" and m.startswith("rules not reloaded") for p, m in msgs) and
      any(p == "30" and m == "stopped" for p, m in msgs) and err == "" and rc == 0, (msgs, err))
check("error_log syslog and access_log syslog together: both use the one socket, the access line arrives once",
      sum(1 for p, m in msgs if p == "30" and " no-upstream " in m) == 1, msgs)

# --- log_level: the levels at and above the one set are written, those below it are not (stderr: warn is the open-file
# limit's warning of a start under a low limit, info is 'started', error is a rules file a reload refuses)
for level, want in (("error", {"error"}), ("warn", {"warn", "error"}), ("info", {"info", "warn", "error"}),
                    ("debug", {"info", "warn", "error"})):
    open(rules, "w").write("* -> allow\n")
    t = start(f"log_level {level}\nrules {rules}\n", nofile=256)
    open(rules, "w").write("* -> frobnicate\n")
    t.send_signal(signal.SIGHUP)
    t.err.seek(0)
    end = time.monotonic() + 5
    while "rules not reloaded" not in t.err.read() and time.monotonic() < end:
        time.sleep(0.05)
        t.err.seek(0)
    rc, err = stop(t)
    seen = set(re.findall(r"titer\[(warn|info|error)\]", err))
    check(f"log_level {level}: {', '.join(sorted(want))} lines written, none below it", seen == want and rc == 0,
          (sorted(seen), err[-400:]))

# --- no syslog daemon: titer refuses to start rather than log nowhere
d.close()
if not OBSD:
    os.unlink(sockpath)
for conf, what in (("access_log syslog\n", "access_log"), ("error_log syslog\n", "error_log")):
    open(os.path.join(work, "n.conf"), "w").write(f"listen 127.0.0.1:{PORT} reverse\n" + conf)
    try:
        r = subprocess.run([TITER, "-c", os.path.join(work, "n.conf")], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired as e:  # a titer that started all the same (killed by run)
        r = subprocess.CompletedProcess(e.cmd, None, "", (e.stderr or b"").decode(errors="replace"))
    check(f"{what} syslog without a syslog daemon: exit 1 with /dev/log named",
          r.returncode == 1 and f"titer: {what} syslog: /dev/log: No such file or directory" in r.stderr,
          (r.returncode, r.stderr))

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
