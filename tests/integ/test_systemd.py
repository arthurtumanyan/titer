#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The shipped systemd units (packaging/systemd) with the real service manager: the user's own
systemd (systemctl --user), so that no root is needed. The units are those files with the paths of
this test, under a unique name in $XDG_RUNTIME_DIR/systemd/user (titer@.service as NAME-i@.service) (removed at the end; no daemon-reload,
so that runs in parallel do not disturb each other). What a user
manager cannot do is left out or changed, and only that: User=, Group=, AmbientCapabilities=,
CapabilityBoundingSet= and the lines run as root ("+": titer system apply and undo) are removed; a drop-in makes the test's directory readable
(BindReadOnlyPaths=, since PrivateTmp= hides /tmp), sets ProtectHome=read-only (=yes would hide
/run/user, where the user manager keeps its notify socket and the runtime directory), and a short
WatchdogSec=; under ASan, leak checking is off (LeakSanitizer needs ptrace, which the sandbox
forbids), and a TSan build gets LockPersonality=no (TSan re-executes itself with another personality). Every other sandbox setting applies as shipped, the system call filter among them.

usage: tests/integ/test_systemd.py [path/to/titer]     (exit 77 = skipped: no user systemd)
proves: F-SD-UNIT F-SD-WATCHDOG F-SD-SOCKET F-UPGRADE-SD F-SD-TEMPLATE
"""
import atexit, os, re, shutil, socket, subprocess, sys, tempfile, threading, time
from ports import free_port                     # tests/integ/ports.py

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
UNITS = os.path.join(os.environ.get("XDG_RUNTIME_DIR", ""), "systemd", "user")
STATE = os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state"))
if not os.environ.get("XDG_RUNTIME_DIR") or not shutil.which("systemctl") or subprocess.run(
        ["systemctl", "--user", "show", "-p", "Version"], capture_output=True, timeout=10).returncode != 0:
    print("SKIP: no systemd user manager (systemctl --user)")
    sys.exit(77)

NAME = f"titer-test-{os.getpid()}"
TPL = f"{NAME}-i@"                             # the template titer@.service; instances NAME-i@a, NAME-i@b
work = tempfile.mkdtemp(prefix="titer-sd-", dir="/tmp")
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
            sys.exit(1)


def sctl(*a, timeout=30):
    return subprocess.run(["systemctl", "--user", *a], capture_output=True, text=True, timeout=timeout)


def prop(unit, p):
    return sctl("show", "-P", p, unit).stdout.strip()


def journal():
    return subprocess.run(["journalctl", "--user", "-u", f"{NAME}.service", "-o", "cat", "--no-pager",
                           "--since", f"@{T0}"], capture_output=True, text=True, timeout=30).stdout


def logged(text, timeout=5):
    """text in titer's journal within timeout: journald writes what it receives later, under load seconds later"""
    return bool(wait_for(lambda: text in journal(), timeout))


def wait_for(fn, timeout):
    end = time.monotonic() + timeout
    while not (v := fn()) and time.monotonic() < end:
        time.sleep(0.05)
    return v


def cleanup():
    sctl("stop", f"{NAME}.socket", f"{NAME}.service", f"{TPL}a.service", f"{TPL}b.service")
    for f in (f"{NAME}.service", f"{NAME}.socket", f"{TPL}.service"):
        try:
            os.unlink(os.path.join(UNITS, f))
        except FileNotFoundError:
            pass
    shutil.rmtree(os.path.join(UNITS, f"{NAME}.service.d"), ignore_errors=True)
    sctl("reset-failed", f"{NAME}.service", f"{NAME}.socket", f"{TPL}a.service", f"{TPL}b.service")
    for d in (work, os.path.join(STATE, NAME), os.path.join(STATE, "log", NAME)):   # StateDirectory, LogsDirectory
        shutil.rmtree(d, ignore_errors=True)


atexit.register(cleanup)

# the upstream: one line, then it reads until the client closes
up = socket.socket()
up.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
up.bind(("127.0.0.1", 0))
up.listen(64)
UP = up.getsockname()[1]


def serve(c):
    with c:
        c.sendall(b"upstream\n")
        while c.recv(4096):
            pass


threading.Thread(target=lambda: [threading.Thread(target=serve, args=(up.accept()[0],), daemon=True).start()
                                 for _ in iter(int, 1)], daemon=True).start()


def who(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as k:
            k.sendall(b"x")
            return k.makefile().readline().strip() or None
    except OSError as e:
        return f"{type(e).__name__}: {e}"


P, PS = free_port(), free_port()               # titer's own listener, the one systemd opens
RUN = os.path.join(os.environ["XDG_RUNTIME_DIR"], NAME)
ACCESS = os.path.join(STATE, "log", NAME, "access.log")
BIN, CONF, RULES = os.path.join(work, "titer"), os.path.join(work, "titer.conf"), os.path.join(work, "rules.conf")
shutil.copy(TITER, BIN)
open(CONF, "w").write(f"listen 127.0.0.1:{P} reverse name=r\nlisten 127.0.0.1:{PS} reverse name=s\nrules {RULES}\n"
                      f"health_check off\nworkers 2\npid_file {RUN}/titer.pid\nadmin_socket {RUN}/titer.sock\n"
                      f"access_log {ACCESS}\n")
open(RULES, "w").write(f"* -> upstream 127.0.0.1:{UP}\n")
for f in (work, BIN, CONF, RULES):
    os.chmod(f, 0o755 if f in (work, BIN) else 0o644)

src = open(os.path.join(ROOT, "packaging", "systemd", "titer.service")).read()
unit = re.sub(r"(?m)^(User|Group|AmbientCapabilities|CapabilityBoundingSet)=.*\n|^Exec[A-Za-z]+=\+.*\n", "", src)
unit = unit.replace("/usr/sbin/titer", BIN).replace("/etc/titer/titer.conf", CONF)
unit = re.sub(r"(?m)^(RuntimeDirectory|StateDirectory|LogsDirectory)=titer$", rf"\1={NAME}", unit)
check("the shipped unit: Type=notify, the watchdog, Restart=always and the sandbox are in it",
      all(k in src for k in ("Type=notify\n", "WatchdogSec=", "Restart=always\n", "ProtectSystem=strict\n",
                              "SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self seccomp\n", "NoNewPrivileges=yes\n", "User=titer\n")))
os.makedirs(UNITS, exist_ok=True)
open(os.path.join(UNITS, f"{NAME}.service"), "w").write(unit)
os.makedirs(os.path.join(UNITS, f"{NAME}.service.d"), exist_ok=True)
open(os.path.join(UNITS, f"{NAME}.service.d", "test.conf"), "w").write(
    f"[Service]\nBindReadOnlyPaths={work}\nProtectHome=read-only\nWatchdogSec=2s\n"
    "Environment=ASAN_OPTIONS=detect_leaks=0\n"      # LeakSanitizer needs ptrace, which the sandbox forbids
    + ("LockPersonality=no\n" if b"__tsan_init" in open(BIN, "rb").read() else ""))   # TSan re-executes itself
                                                                                     # with another personality
sock = open(os.path.join(ROOT, "packaging", "systemd", "titer.socket")).read()
# the shipped socket's first ListenStream= becomes the test's address; the others (the packaged titer.conf's
# other listeners) are left out, the test's configuration has one listener
sock = re.sub(r"(?m)^ListenStream=.*$", f"ListenStream=127.0.0.1:{PS}", sock, count=1)
sock = re.sub(r"(?m)^ListenStream=(?!127\.0\.0\.1:%d$).*\n" % PS, "", sock)
open(os.path.join(UNITS, f"{NAME}.socket"), "w").write(sock)
# no daemon-reload: units never loaded before (a new name each run) are read from disk when first named, and a
# daemon-reload would disturb the jobs of other runs of this test in parallel
# system mode: "verify --user" starts a manager of its own on the user manager's private socket, and runs of this
# test in parallel would take that socket from the real one
v = subprocess.run(["systemd-analyze", "verify", "--man=no", os.path.join(UNITS, f"{NAME}.service"),
                    os.path.join(UNITS, f"{NAME}.socket")], capture_output=True, text=True, timeout=60)
out = [ln for ln in (v.stdout + v.stderr).splitlines() if ln.strip()]
check("systemd-analyze verify finds nothing wrong in the units", v.returncode == 0 and out == [], out)

T0 = int(time.time())
# ---- the service ----------------------------------------------------------------------------------
r = sctl("start", f"{NAME}.service")
pid = prop(f"{NAME}.service", "MainPID")
first = who(P)
check("systemctl start returns once titer said READY=1, and connections are served right then",
      r.returncode == 0 and prop(f"{NAME}.service", "ActiveState") == "active" and first == "upstream",
      (first, r.stderr, journal()[-500:]))
if pid == "0":
    print(f"{os.path.relpath(__file__)}: titer did not start; the other checks need it")
    sys.exit(1)
st = {k: v.strip() for k, _, v in (ln.partition(":") for ln in open(f"/proc/{pid}/status"))}
check("... titer runs in the sandbox: no new privileges, a seccomp filter (SystemCallFilter=)",
      st.get("NoNewPrivs") == "1" and st.get("Seccomp") == "2", (st.get("NoNewPrivs"), st.get("Seccomp")))
check("... systemd's filter lets titer set its Landlock rules (the calls named): no 'refuses Landlock' warning",
      logged("landlock: file system access restricted") and not logged("refuses Landlock"), journal()[-500:])
check("... and titer adds its own filter to systemd's (seccomp yes)",
      logged("seccomp: system call filter in place (seccomp yes") and int(st.get("Seccomp_filters", "0")) >= 2,
      (st.get("Seccomp_filters"), journal()[-500:]))
check("... the pid file and the admin socket are in its RuntimeDirectory, the access log in its LogsDirectory",
      open(f"{RUN}/titer.pid").read().strip() == pid and os.path.exists(f"{RUN}/titer.sock") and
      wait_for(lambda: os.path.exists(ACCESS) and f" r 127.0.0.1:" in open(ACCESS).read(), 2))
ctl = os.path.join(work, "titerctl")
os.symlink(BIN, ctl)
r = subprocess.run([ctl, "-s", f"{RUN}/titer.sock", "stats", "0"], capture_output=True, text=True, timeout=10)
check("... titerctl works through the admin socket", r.returncode == 0, r.stderr)
r = sctl("reload", f"{NAME}.service")
check("systemctl reload: titerctl reload reloads titer.conf and the rules (readable in the sandbox)",
      r.returncode == 0 and logged("titer[info]: configuration and rules reloaded (titerctl reload)"),
      (r.stderr, journal()[-500:]))
# ExecReload= waits for the reload: what systemctl reload returns is the reload's result, applied by then
open(RULES, "w").write("* -> deny\n")
r = sctl("reload", f"{NAME}.service")
check("... systemctl reload returns once the changed rules are in use: the next connection is denied at once",
      r.returncode == 0 and who(P) != "upstream", (r.stderr, journal()[-500:]))
open(RULES, "w").write("* -> no_such_action\n")
r = sctl("reload", f"{NAME}.service")
check("... a reload titer refuses makes systemctl reload fail (the check of ExecReload= refuses the rules first); "
      "the rules in use stay, the same process serves",
      r.returncode != 0 and who(P) != "upstream" and prop(f"{NAME}.service", "MainPID") == pid and
      prop(f"{NAME}.service", "ActiveState") == "active" and logged("unknown action 'no_such_action'"),
      (r.returncode, r.stderr, journal()[-500:]))
open(RULES, "w").write(f"* -> upstream 127.0.0.1:{UP}\n")
conf = open(CONF).read()
open(CONF, "w").write(conf.replace(f"admin_socket {RUN}/titer.sock\n", ""))
r = sctl("reload", f"{NAME}.service")
check("... titer.conf without admin_socket: titerctl says so (exit status 3), and ExecReload= sends SIGHUP",
      r.returncode == 0 and wait_for(lambda: who(P) == "upstream", 5) and
      logged("titer[info]: configuration and rules reloaded (SIGHUP)"), (r.stderr, journal()[-500:]))
open(CONF, "w").write(conf)
r = sctl("reload", f"{NAME}.service")
check("... with admin_socket again: systemctl reload waits again", r.returncode == 0 and who(P) == "upstream",
      (r.stderr, journal()[-500:]))
held = socket.create_connection(("127.0.0.1", P), timeout=10)
held.sendall(b"x")
held.makefile().readline()
r = sctl("kill", "--kill-whom=main", "--signal=SIGUSR2", f"{NAME}.service")
newpid = wait_for(lambda: (q := prop(f"{NAME}.service", "MainPID")) not in ("0", pid) and q, 10)
check("binary upgrade (systemctl kill --kill-whom=main -s SIGUSR2): the new titer is the main process, the service "
      "stays active, no restart", r.returncode == 0 and newpid and prop(f"{NAME}.service", "ActiveState") == "active" and
      prop(f"{NAME}.service", "NRestarts") == "0" and who(P) == "upstream" and
      open(f"{RUN}/titer.pid").read().strip() == newpid, (r.stderr, journal()[-600:]))
check("... the old one runs on while its connection lasts, then ends; the service stays active",
      os.path.exists(f"/proc/{pid}") and (held.close() or True) and
      wait_for(lambda: not os.path.exists(f"/proc/{pid}"), 5) and prop(f"{NAME}.service", "ActiveState") == "active",
      journal()[-300:])
pid = newpid
time.sleep(2.5)
check("WatchdogSec=2s: the new titer is still running after 2.5 s (its WATCHDOG=1 reaches systemd)",
      prop(f"{NAME}.service", "MainPID") == pid and prop(f"{NAME}.service", "NRestarts") == "0")
for _ in range(8):                            # none lives the 1 s after which a started titer sends its first WATCHDOG=1
    before = pid
    sctl("kill", "--kill-whom=main", "--signal=SIGUSR2", f"{NAME}.service")
    pid = wait_for(lambda: (q := prop(f"{NAME}.service", "MainPID")) not in ("0", before) and q, 5) or pid
    time.sleep(0.4)
check("eight binary upgrades in a row, each process replaced before its first WATCHDOG=1 is due: no watchdog restart",
      pid != before and prop(f"{NAME}.service", "NRestarts") == "0" and not logged("Watchdog timeout"), journal()[-600:])
os.kill(int(pid), 19)                         # SIGSTOP: nothing answers any more
new = wait_for(lambda: (q := prop(f"{NAME}.service", "MainPID")) not in ("0", pid) and
               prop(f"{NAME}.service", "ActiveState") == "active" and q, 10)
check("a titer that stops answering is killed by the watchdog and started again (Restart=always)",
      new and logged("Watchdog timeout") and prop(f"{NAME}.service", "NRestarts") == "1" and
      who(P) == "upstream", journal()[-600:])
r = subprocess.run([ctl, "-s", f"{RUN}/titer.sock", "drain"], capture_output=True, text=True, timeout=10)
again = wait_for(lambda: (q := prop(f"{NAME}.service", "MainPID")) not in ("0", new) and
                 prop(f"{NAME}.service", "ActiveState") == "active" and q, 10)
check("titerctl drain: titer exits with status 0 and systemd starts it again",
      again and prop(f"{NAME}.service", "NRestarts") == "2" and who(P) == "upstream", journal()[-600:])
# the package's upgrade step (debian/titer.postinst titer_upgrade, the rpm scriptlet alike) against this unit: quiet
# when the new process takes over; when it refuses, the refusal and the way on are printed (apt said nothing before)
pi = open(os.path.join(ROOT, "debian", "titer.postinst")).read()
fn = pi[pi.index("titer_upgrade() {"):pi.index("\n}\n", pi.index("titer_upgrade() {")) + 3]
fn = fn.replace("systemctl ", "systemctl --user ").replace("journalctl ", "journalctl --user ")
def pkg_upgrade():
    t = time.monotonic()
    r = subprocess.run(["sh", "-c", fn + 'titer_upgrade "$1"', "sh", f"{NAME}.service"], capture_output=True, text=True,
                       timeout=60)
    return r, time.monotonic() - t
before = prop(f"{NAME}.service", "MainPID")
r, dt = pkg_upgrade()
check("package upgrade step: the new titer takes over, nothing printed", r.returncode == 0 and r.stderr == "" and
      prop(f"{NAME}.service", "MainPID") not in ("0", before) and who(P) == "upstream", (r.stderr, dt))
before = prop(f"{NAME}.service", "MainPID")
open(CONF, "w").write(conf + "bogus_directive 1\n")
r, dt = pkg_upgrade()
open(CONF, "w").write(conf)
if os.environ.get("TITER_SHOW_UPGRADE"):        # the lines the package prints, for the handbook's sample
    print(r.stderr, end="")
check("package upgrade step, the new titer refuses: its reason and the way on printed, the old one serves on, "
      "within the bound", "still runs the binary before this upgrade" in r.stderr and "bogus_directive" in r.stderr and
      f"systemctl --user restart {NAME}.service" in r.stderr and prop(f"{NAME}.service", "MainPID") == before and
      who(P) == "upstream" and dt < 21 and r.stderr.count("upgrade: starting") == 1, (r.stderr, dt))
sctl("stop", f"{NAME}.service")
check("systemctl stop: titer stops cleanly", prop(f"{NAME}.service", "ActiveState") == "inactive" and
      prop(f"{NAME}.service", "Result") == "success" and logged("titer[info]: stopped"), journal()[-300:])

# ---- the socket unit ------------------------------------------------------------------------------
T0 = int(time.time())
sctl("reset-failed", f"{NAME}.service")
r = sctl("start", f"{NAME}.socket")
check("socket unit: systemd listens, titer is not running yet", r.returncode == 0 and
      prop(f"{NAME}.service", "ActiveState") == "inactive", r.stderr)
check("... the first connection starts titer, which serves it with the socket from systemd",
      who(PS) == "upstream" and
      # active once its ExecStartPost= (the record of the unit files, packaging/systemd) has run, after READY=1
      wait_for(lambda: prop(f"{NAME}.service", "ActiveState") == "active", 5) and
      logged(f"titer[info]: listen 127.0.0.1:{PS}: the socket from systemd"), journal()[-500:])
check("... titer opens the listener the socket unit does not have itself", who(P) == "upstream")
old = prop(f"{NAME}.service", "MainPID")
sctl("kill", "--kill-whom=main", "--signal=SIGUSR2", f"{NAME}.service")
pid = wait_for(lambda: (q := prop(f"{NAME}.service", "MainPID")) not in ("0", old) and q, 10)
check("... a binary upgrade passes the socket from systemd on (one socket, shared by the workers)",
      pid and who(PS) == "upstream" and logged(f"titer[info]: listen 127.0.0.1:{PS}: 1 socket(s) from the previous titer"),
      journal()[-500:])
held = socket.create_connection(("127.0.0.1", PS), timeout=10)
held.sendall(b"x")
held.makefile().readline()
subprocess.run([ctl, "-s", f"{RUN}/titer.sock", "drain"], capture_output=True, text=True, timeout=10)
time.sleep(0.2)
queued = socket.create_connection(("127.0.0.1", PS), timeout=10)  # titer drains: the socket stays with systemd
queued.sendall(b"x")
held.close()
queued.settimeout(10)
try:
    line = queued.makefile().readline().strip()
except OSError as e:
    line = str(e)
check("drain and restart with the socket unit: a connection made meanwhile is served by the next titer",
      line == "upstream" and prop(f"{NAME}.service", "MainPID") not in ("0", pid), (line, journal()[-500:]))
queued.close()


# ---- the template titer@.service: several instances ----------------------------------------------
tsrc = open(os.path.join(ROOT, "packaging", "systemd", "titer@.service")).read()
same = [(a, b) for a, b in (("Description=titer proxy\n", "Description=titer proxy %i\n"),
                            ("titer-system.service\n", "titer-system@%i.service\n"),
                            ("/etc/titer/titer.conf", "/etc/titer/%i.conf"),
                            ("RuntimeDirectory=titer\n", "RuntimeDirectory=titer-%i\n"),
                            ("StateDirectory=titer\n", "StateDirectory=titer/%i\n"),
                            ("LogsDirectory=titer\n", "LogsDirectory=titer/%i\n"))]


def settings(text):
    return [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]


exp = src
for a, b in same:
    exp = exp.replace(a, b)
check("titer@.service is titer.service but for the instance's configuration, description and directories",
      settings(tsrc) == settings(exp), sorted(set(settings(tsrc)) ^ set(settings(exp))))
# the units that take the system changes back (titer-system.service, titer-system@.service): one but for the instance
csrc = open(os.path.join(ROOT, "packaging", "systemd", "titer-system.service")).read()
ctpl = open(os.path.join(ROOT, "packaging", "systemd", "titer-system@.service")).read()
cexp = csrc
for a, b in (("Description=titer system changes\n", "Description=titer system changes %i\n"),
             ("PartOf=titer.service\n", "PartOf=titer@%i.service\n"), ("After=titer.service\n", "After=titer@%i.service\n"),
             ("/etc/titer/titer.conf", "/etc/titer/%i.conf")):
    cexp = cexp.replace(a, b)
check("titer-system@.service is titer-system.service but for the instance (PartOf=, configuration, description)",
      settings(ctpl) == settings(cexp), sorted(set(settings(ctpl)) ^ set(settings(cexp))))
check("titer.service pulls titer-system.service in, which stops with it and before it (Wants=; PartOf=, After=)",
      "Wants=titer-system.service" in settings(src) and "PartOf=titer.service" in settings(csrc) and
      "After=titer.service" in settings(csrc) and not re.search(r"(?m)^ExecStopPost=", src), settings(src))
tunit = re.sub(r"(?m)^(User|Group|AmbientCapabilities|CapabilityBoundingSet)=.*\n|^Exec[A-Za-z]+=\+.*\n", "", tsrc)
tunit = tunit.replace("/usr/sbin/titer", BIN).replace("/etc/titer/%i.conf", f"{work}/%i.conf")
tunit = tunit.replace("RuntimeDirectory=titer-%i\n", f"RuntimeDirectory={NAME}-%i\n")
tunit = re.sub(r"(?m)^(StateDirectory|LogsDirectory)=titer/%i$", rf"\1={NAME}/%i", tunit)
open(os.path.join(UNITS, f"{TPL}.service"), "w").write(tunit)
os.makedirs(os.path.join(UNITS, f"{TPL}.service.d"), exist_ok=True)
shutil.copy(os.path.join(UNITS, f"{NAME}.service.d", "test.conf"), os.path.join(UNITS, f"{TPL}.service.d"))
atexit.register(shutil.rmtree, os.path.join(UNITS, f"{TPL}.service.d"), True)
v = subprocess.run(["systemd-analyze", "verify", "--man=no", os.path.join(UNITS, f"{TPL}a.service")],
                   capture_output=True, text=True, timeout=60)
out = [ln for ln in (v.stdout + v.stderr).splitlines() if ln.strip()]
check("systemd-analyze verify finds nothing wrong in an instance of the template", v.returncode == 0 and out == [],
      out)
T0 = int(time.time())
inst = {}
for i in ("a", "b"):
    port, run = free_port(), os.path.join(os.environ["XDG_RUNTIME_DIR"], f"{NAME}-{i}")
    log = os.path.join(STATE, "log", NAME, i, "access.log")
    open(os.path.join(work, f"{i}.conf"), "w").write(
        f"listen 127.0.0.1:{port} reverse name={i}\nrules {RULES}\nhealth_check off\nworkers 1\n"
        f"pid_file {run}/titer.pid\nadmin_socket {run}/titer.sock\naccess_log {log}\n")
    os.chmod(os.path.join(work, f"{i}.conf"), 0o644)
    inst[i] = (port, run, log)
r = sctl("start", f"{TPL}a.service", f"{TPL}b.service")
pids = {i: prop(f"{TPL}{i}.service", "MainPID") for i in inst}
check("two instances start, each with its own configuration /etc/titer/NAME.conf, and serve their listeners",
      r.returncode == 0 and all(prop(f"{TPL}{i}.service", "ActiveState") == "active" and who(inst[i][0]) == "upstream"
                                for i in inst) and pids["a"] != pids["b"], (r.stderr, pids))
check("... each with its own runtime directory (pid file, admin socket) and log directory",
      all(open(f"{run}/titer.pid").read().strip() == pids[i] and os.path.exists(f"{run}/titer.sock") and
          wait_for(lambda log=log, i=i: os.path.exists(log) and f" {i} 127.0.0.1:" in open(log).read(), 2)
          for i, (port, run, log) in inst.items()))
r = subprocess.run([ctl, "-s", f"{inst['b'][1]}/titer.sock", "stats", "0"], capture_output=True, text=True,
                   timeout=10)
check("... titerctl reaches an instance through its own admin socket", r.returncode == 0, r.stderr)
r = sctl("reload", f"{TPL}a.service")
check("... systemctl reload reloads only that instance",
      r.returncode == 0 and wait_for(lambda: "configuration and rules reloaded (titerctl reload)" in subprocess.run(
          ["journalctl", "--user", "-u", f"{TPL}a.service", "-o", "cat", "--no-pager", "--since", f"@{T0}"],
          capture_output=True, text=True, timeout=30).stdout, 5) and
      "reloaded" not in subprocess.run(["journalctl", "--user", "-u", f"{TPL}b.service", "-o", "cat", "--no-pager",
                                        "--since", f"@{T0}"], capture_output=True, text=True, timeout=30).stdout)
sctl("stop", f"{TPL}a.service")
check("stopping one instance leaves the other running, its runtime directory removed and the other's kept",
      prop(f"{TPL}a.service", "ActiveState") == "inactive" and prop(f"{TPL}a.service", "Result") == "success" and
      not os.path.exists(inst["a"][1]) and who(inst["a"][0]) != "upstream" and
      prop(f"{TPL}b.service", "MainPID") == pids["b"] and who(inst["b"][0]) == "upstream" and
      os.path.exists(f"{inst['b'][1]}/titer.sock"))
sctl("stop", f"{TPL}b.service")

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
