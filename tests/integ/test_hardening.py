#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Hardening, end to end in unprivileged network namespaces: the switch to an unprivileged user
(titer.conf(5) user) with only the capabilities the configuration needs, the system call filter
(titer.conf(5) seccomp) on every thread and across binary upgrades, the file system rules (titer.conf(5)
landlock) on reloads, log rotation and binary upgrades, and on a kernel without Landlock, and the service
manager interface
(titer(8) systemd): notifications and socket activation, with the test in the role of systemd (a
notify socket, listening sockets handed over as descriptors 3 and up).

The test's users exist only in its own mount namespace: /etc/passwd and /etc/group are replaced
there by files that name "titer" (uid 1000, groups 1000 and 1001), "other" (uid 1001) and
"unmapped" (uid and gid 4000000, ids the user namespace does not map).
Running a process as another user needs a second uid in the user namespace (newuidmap and an
/etc/subuid range); without it only the checks that need no second user run.

dns and quic sockets: a dns listener on port 53 with user titer (sockets opened before the switch,
UDP and TCP queries answered after it, no capability kept); with socket activation a dns listener
opens its own sockets next to the ones from systemd, and a UDP or TCP socket from systemd at a dns
or quic listener's address is refused with the reason.

FreeBSD (as root): the users of the test exist in a jail of their own (netlab.user_jail: a child of the router's jail with
the host's system, /tmp and a copy of /etc whose passwd, group and password databases are the test's), in which every
titer of the test runs; the host's /etc is not touched. Capability mode (Capsicum, titer.conf(5) seccomp) is read from
procstat(1), the no-new-privileges flag from procctl(2), the sandbox helper's file rules (landlock) from titer's log
and by what a reload may read; what only Linux has (capabilities, a seccomp filter, Landlock ENOSYS, abstract
sockets, ptrace of single threads) is skipped by name.

OpenBSD (as root): there are no jails and no user namespaces: the test's users "titer" and "other" and the groups
"titer" and "extra" (titer in both) are made on the host for the run, with ids that are free there (netlab.standin_users:
useradd(8) and groupadd(8); a name or id that is taken ends the run with exit status 77), and removed at its exit, or
by the next lab after a run that was killed. The ids of a process are read from ps(1) (uid, ruid, svuid, gid, rgid,
svgid, supgid), pledge(2) (titer.conf(5) seccomp) from the pledge column of ps(1): the promises of every thread, none
with seccomp no, the promise error with seccomp log; unveil(2) (titer.conf(5) landlock) from titer's log and by what a
reload may read (a path outside the unveiled ones does not exist for it). Binary upgrades run under titer-supervise,
as on FreeBSD. What only Linux has (capabilities, a seccomp filter, Landlock ENOSYS, abstract sockets, dual-stack
sockets, ptrace of single threads) is skipped by name.

usage: tests/integ/test_hardening.py [path/to/titer]     (exit 77 = skipped)
proves: F-USER F-USER-CAPS F-USER-RELOAD F-SECCOMP-RUN F-LANDLOCK F-LANDLOCK-UPGRADE F-SD-NOTIFY F-SD-WATCHDOG F-SD-SOCKET F-SD-SOCKET-CHECK
"""
import atexit, ctypes, types, json, os, pwd, re, select, shutil, signal, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace(more_ids=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
MORE = bool(os.environ.get("TITER_MORE_IDS"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir="/tmp")    # reachable for uid 1000
atexit.register(shutil.rmtree, work, ignore_errors=True)
atexit.register(lambda: netlab.reap(work))   # runs first: no titer started from work outlives the test
os.chmod(work, 0o755)
passed = failed = skipped = 0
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


def skip(name, why):
    global skipped
    skipped += 1
    print(f"skip {name}: {why}", flush=True)


FREEBSD = netlab.FREEBSD
OPENBSD = netlab.OPENBSD
BSD = FREEBSD or OPENBSD
JX = []          # FreeBSD: the prefix (jexec) that runs a command in the jail with the test's users
TUID, XUID = 1000, 1001      # the ids of the user titer (and its group) and of the user other (and the group extra)
if OPENBSD:
    # the test's own users, on the host for this run (free ids: the host's own users keep theirs); removed at the exit
    TUID = netlab.standin_ids(2)
    XUID = TUID + 1
    netlab.standin_users([("titer", TUID, TUID), ("other", XUID, XUID)],
                         [("titer", TUID, []), ("extra", XUID, ["titer"])])
elif FREEBSD:
    # the test's own users, in a jail of their own: the host's /etc stays as it is
    JX = netlab.user_jail([("titer", 1000, 1000), ("other", 1001, 1001), ("unmapped", 4000000, 4000000)],
                          [("titer", 1000, []), ("extra", 1001, ["titer"])], work)
    atexit.register(netlab.user_jail_end)      # runs before the removal of work, and ends what is left in the jail
else:
    # the test's own users, in this mount namespace only
    for name, text in (("passwd", "root:x:0:0::/root:/bin/sh\ntiter:x:1000:1000::/:/bin/false\n"
                                  "other:x:1001:1001::/:/bin/false\nunmapped:x:4000000:4000000::/:/bin/false\n"),
                       ("group", "root:x:0:\ntiter:x:1000:\nextra:x:1001:titer\n")):
        path = os.path.join(work, name)
        open(path, "w").write(text)
        os.chmod(path, 0o644)
        netlab.sh("mount", "--bind", path, f"/etc/{name}")

cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh(netlab.OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
lab = netlab.Lab("", routing=True)
if OPENBSD and "quic" in FEATURES:
    # the reply sockets of a quic listener's flows come from titer-opener, the root daemon rc.d starts; it serves root
    # and the user titer, for the UDP ports of the quic listeners of this test
    netlab.opener(lab, TITER, work, (4433, 4435, 9444, 9445), user="titer")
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


def who(port):
    return call(dict(op="who", addr="10.1.0.1", port=port))["who"]


A = "10.2.0.2:8006"
ERR, RULES, CONF = os.path.join(work, "titer.err"), os.path.join(work, "r.conf"), os.path.join(work, "titer.conf")
CTL = os.path.join(work, "ctl.sock")


def err_text():
    try:
        text = open(ERR).read()
    except FileNotFoundError:
        return ""
    return "".join(l for l in text.splitlines(True) if not netlab.host_warning(l))    # what the host's limits cause


def wait_for(fn, want, timeout=3.0):
    t0 = time.monotonic()
    v = fn()
    while v != want and time.monotonic() - t0 < timeout:
        time.sleep(0.02)
        v = fn()
    return v


def no_new_privs(pid):
    """FreeBSD: whether the process has the no-new-privileges flag (procctl(2) PROC_NO_NEW_PRIVS_STATUS)"""
    x = ctypes.c_int(0)
    if ctypes.CDLL(None, use_errno=True).procctl(0, ctypes.c_int64(pid), 20, ctypes.byref(x)) != 0:
        raise OSError(ctypes.get_errno(), f"procctl PROC_NO_NEW_PRIVS_STATUS {pid}: {os.strerror(ctypes.get_errno())}")
    return int(x.value == 1)


def status(p):
    """Uid, Gid, Groups and the capability sets of process p, from /proc. FreeBSD (procstat -s, procctl): Uid and Gid
    (real, effective, saved), Groups, Capmode (capability mode, Capsicum) and NoNewPrivs; there is no CapEff and no
    other capability set. OpenBSD (ps -o): Uid and Gid (real, effective, saved), Groups (the effective group first) and
    Pledge, the promises of pledge(2), empty without one."""
    if FREEBSD:
        f = netlab.procstat("-s", p.pid, check=True).stdout.splitlines()[-1].split()
        ids = f[-9:-3]                                      # EUID RUID SVUID EGID RGID SVGID
        return {"Uid": [ids[1], ids[0], ids[2]], "Gid": [ids[4], ids[3], ids[5]], "Groups": f[-1].split(","),
                "Capmode": int("C" in f[-2]), "NoNewPrivs": no_new_privs(p.pid)}
    if OPENBSD:
        f = netlab.sh("ps", "-o", "ruid=,uid=,svuid=,rgid=,gid=,svgid=,supgid=,pledge=", "-p", str(p.pid)).stdout.split()
        return {"Uid": f[0:3], "Gid": f[3:6], "Groups": f[6].split(","), "Pledge": set(f[7].split(",")) if len(f) > 7 else set()}
    out = {}
    for line in open(f"/proc/{p.pid}/status"):
        k, _, v = line.partition(":")
        if k in ("Uid", "Gid", "Groups", "CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd", "NoNewPrivs"):
            out[k] = v.split() if k in ("Uid", "Gid", "Groups") else int(v, 16)
    return out


def listens(port):
    """Whether a socket listens on port (TCP) in the router's network"""
    if BSD:
        return netlab.listening(None, port)
    return netlab.sh("ss", "-Hltn", "src", f"10.1.0.1:{port}", check=False).stdout.strip() != ""


def run_titer(conf, rules, *pre, jail=True, sup=False):
    """Starts titer with this configuration; returns the process once its last listener is up,
    or (None, exit status) when it stopped."""
    open(RULES, "w").write(rules)
    os.chmod(RULES, 0o644)
    open(CONF, "w").write(conf + f"rules {RULES}\nhealth_check off\nworkers 2\n")
    os.chmod(CONF, 0o644)
    open(ERR, "w").close()
    env = os.environ
    if "user " in conf and not pre:                # LeakSanitizer cannot stop a process that switched its
        env = dict(env, ASAN_OPTIONS=env.get("ASAN_OPTIONS", "") + ":detect_leaks=0")   # uid (not dumpable)
    if sup:                  # FreeBSD and OpenBSD: under titer-supervise, which starts the new titer of a binary upgrade
        p = netlab.Supervised(lab.start(None, *(JX if jail else []), *pre, *netlab.supervisor(TITER, work), "-c", CONF,
                                        stderr=open(ERR, "a"), env=env))
    else:
        p = lab.start(None, *(JX if jail else []), *pre, TITER, "-c", CONF, stderr=open(ERR, "a"), env=env)
    end = time.monotonic() + 5
    while p.poll() is None and time.monotonic() < end and not listens(9500):
        time.sleep(0.02)
    if p.poll() is not None:
        return None, p.returncode
    return p, None


def ended(p, timeout=5):
    """OpenBSD: a titer that fails at the user switch has opened its listeners already (run_titer returns it by then):
    its exit status once it ends by itself within timeout, else None"""
    try:
        return p.wait(timeout)
    except subprocess.TimeoutExpired:
        return None


def stop(p):
    if isinstance(p, netlab.Supervised):             # titer-supervise ends its titers and itself (exit status 0)
        p.sup.terminate()
        try:
            return p.sup.wait(10)
        except subprocess.TimeoutExpired:
            p.sup.kill()
            p.sup.wait()
            return -999
    p.terminate()
    try:
        return p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        return -999


CAP_NET_ADMIN, CAP_NET_RAW = 1 << 12, 1 << 13
IDS = 3 if BSD else 4        # real, effective, saved (and, on Linux, file-system) ids
UID1000 = str(TUID)
BASE = "listen 10.1.0.1:9500 reverse name=r\n"

# ---- configuration errors: before anything starts ------------------------------------------------
open(CONF, "w").write(BASE + "user nosuch\n")
r = subprocess.run(JX + [TITER, "-t", "-c", CONF], capture_output=True, text=True, timeout=10)
check("titer -t: a user that does not exist is a configuration error",
      r.returncode == 1 and r.stderr == "titer: user nosuch does not exist\n", (r.returncode, r.stderr))
r = subprocess.run(JX + [TITER, "-c", CONF], capture_output=True, text=True, timeout=10)
check("... and stops the start before anything listens", r.returncode == 1 and
      r.stderr == "titer: user nosuch does not exist\n", (r.returncode, r.stderr))
open(CONF, "w").write(BASE + "user titer\n")
r = subprocess.run(JX + [TITER, "-t", "-c", CONF], capture_output=True, text=True, timeout=10)
check("titer -t: an existing user is accepted", r.returncode == 0, (r.returncode, r.stderr))
# root without 'user' trusts only root's files; a file of the service's user is refused with how to check it as
# that user (the packaged unit runs as titer and has no 'user' line)
page = os.path.join(work, "deny.html")
open(page, "w").write("<p>denied</p>\n")
os.chown(page, TUID, TUID)
os.chmod(page, 0o644)
open(CONF, "w").write(BASE + f"deny_page {page}\n")
r = subprocess.run(JX + [TITER, "-t", "-c", CONF], capture_output=True, text=True, timeout=10)
# how the system's own tools run a command as that user
RUN_AS = ("su -m titer -c 'titer -t'" if FREEBSD else "su -s /bin/sh titer -c 'titer -t'" if OPENBSD
          else "runuser -u titer -- titer -t")
check(f"titer -t as root without 'user': a deny_page of user titer is refused, naming '{RUN_AS}'",
      r.returncode == 1 and "owned by another user than root or titer's (titer runs as root without 'user' here; a "
      f"configuration for a service that runs as titer is checked as it: {RUN_AS}, or with "
      "'user titer')" in r.stderr, (r.returncode, r.stderr))
r = subprocess.run(JX + netlab.as_user(TUID) + [TITER, "-t", "-c", CONF],
                   capture_output=True, text=True, timeout=10)
check("... checked as titer, as the hint says, it is accepted", r.returncode == 0, (r.returncode, r.stderr))
os.unlink(page)

if MORE:
    shutil.copy(TITER, os.path.join(work, "titer-bin"))
    TITER = os.path.join(work, "titer-bin")
    os.chmod(TITER, 0o755)
    open(CONF, "w").write(BASE + "user other\n")
    r = subprocess.run(JX + netlab.as_user(TUID) + [TITER, "-t", "-c", CONF],
                       capture_output=True, text=True, timeout=10)
    check("titer running as a user other than root cannot switch to another user",
          r.returncode == 1 and r.stderr == f"titer: user other: titer runs as uid {TUID} and can switch to another "
          "user only as root\n", (r.returncode, r.stderr))

    # a step of the switch that fails stops the start, with the step and the reason (here: ids the
    # user namespace does not map)
    if BSD:
        # no user namespace: every id is mappable and initgroups, setresgid and setresuid cannot fail for root. The
        # step that can: the admin socket handed to the user by name, only in a directory that no other user may change
        HANDD = os.path.join(work, "handdir")
        os.makedirs(HANDD, exist_ok=True)
        os.chown(HANDD, XUID, XUID)
        os.chmod(HANDD, 0o755)
        hs = os.path.join(HANDD, "ctl.sock")
        p, rc = run_titer(BASE + f"user titer\nadmin_socket {hs}\n", f"listener r -> upstream {A}\n")
        if p:
            rc = ended(p) if OPENBSD else rc
            stop(p)
        check("a failed switch stops the start: cannot hand the admin socket over (a directory another user may change)",
              rc == 1 and err_text() == f"titer: user titer: cannot hand the admin socket over: users other than root "
              f"may change the directory of {hs}; put the socket in a directory of root's (/var/run) or of titer alone "
              "(/var/run/titer of rc.d)\n", (rc, err_text()))
        skip("a failed switch stops the start: cannot set its groups",
             "initgroups, setresgid and setresuid cannot fail for root on " + ("FreeBSD" if FREEBSD else "OpenBSD") +
             ": there is no user namespace that leaves ids unmapped")
    else:
        for conf, why in ((f"admin_socket {CTL}\n", "cannot hand the admin socket over"), ("", "cannot set its groups")):
            p, rc = run_titer(BASE + "user unmapped\n" + conf, f"listener r -> upstream {A}\n")
            if p:
                stop(p)
            check(f"a failed switch stops the start: {why}",
                  rc == 1 and err_text() == f"titer: user unmapped: {why}: Invalid argument\n", (rc, err_text()))

    # ---- root -> titer: uids, groups, no capabilities ---------------------------------------------
    p, rc = run_titer(BASE + "listen 10.1.0.1:443 reverse name=low\nuser titer\n"
                      f"admin_socket {CTL}\n", f"listener r -> upstream {A}\nlistener low -> upstream {A}\n")
    if p:
        st = status(p)
        check("user titer: real, effective, saved" + ("" if BSD else " and file-system") + f" uid and gid are {TUID} "
              "(no way back to root)", st["Uid"] == [UID1000] * IDS and st["Gid"] == [UID1000] * IDS, st)
        check(f"... its supplementary groups come from /etc/group ({TUID} and {XUID}), root's are gone",
              sorted(set(st["Groups"])) == sorted([str(TUID), str(XUID)]), st)
        if FREEBSD:
            check("... no program it starts gains privileges from a set-user-ID bit: the no-new-privileges flag "
                  "(procctl) is set", st["NoNewPrivs"] == 1, st)
            skip("... and with no tproxy keep_client_ip, mark or dev it keeps no capability",
                 "FreeBSD has no capabilities (capability sets, a bounding set): root's privileges are all or none")
        elif OPENBSD:
            check("... no program it starts gains privileges from a set-user-ID bit: pledge(2) holds no promise exec "
                  "(or proc), titer starts no program", st["Pledge"] >= {"stdio", "inet"} and
                  not st["Pledge"] & {"exec", "proc"}, st)
            skip("... and with no tproxy keep_client_ip, mark or dev it keeps no capability",
                 "OpenBSD has no capabilities (capability sets, a bounding set): root's privileges are all or none")
        else:
            check("... and with no tproxy keep_client_ip, mark or dev it keeps no capability",
                  st["CapEff"] == st["CapPrm"] == st["CapAmb"] == 0, st)
            check("... its bounding set is empty and no_new_privs is set: no program it starts gains a capability",
                  st["CapBnd"] == 0 and st["NoNewPrivs"] == 1, st)
        check("the start is logged with the user and ids",
              f"titer[info]: running as user titer (uid {TUID}, gid {TUID})\n" in err_text(), err_text()[-300:])
        check("connections are served after the switch, also on a port below 1024 opened before it",
              who(9500) == A and who(443) == A)
        o = os.stat(CTL)
        check("the admin socket is handed over to the user (owner 1000:1000, mode 0600)",
              (o.st_uid, o.st_gid, o.st_mode & 0o777) == (TUID, TUID, 0o600), (o.st_uid, o.st_gid, oct(o.st_mode)))
        ctl = os.path.join(work, "titerctl")
        if not os.path.exists(ctl):
            os.symlink(TITER, ctl)
        r = subprocess.run(JX + netlab.as_user(TUID) + [ctl, "-s", CTL, "stats", "0"],
                           capture_output=True, text=True, timeout=10)
        check("titerctl as the user may use the admin socket", r.returncode == 0, (r.returncode, r.stderr))
        r = subprocess.run(JX + [ctl, "-s", CTL, "stats", "0"], capture_output=True, text=True, timeout=10)
        check("... and root too", r.returncode == 0, (r.returncode, r.stderr))
        r = subprocess.run(JX + netlab.as_user(XUID) + [ctl, "-s", CTL, "stats", "0"],
                           capture_output=True, text=True, timeout=10)
        check("... another user may not", r.returncode != 0, (r.returncode, r.stderr))

        # reloads run as the user: a mark rule needs CAP_NET_ADMIN, which titer gave up (FreeBSD: the mark is the
        # connection's FIB, SO_SETFIB, which every user may set: the rule is accepted and used)
        open(RULES, "w").write(f"listener r -> upstream {A} mark 2\n")
        if FREEBSD:
            got = wait_for(lambda: "rules reloaded" in err_text(), True)
            check("a reload that brings a mark rule is accepted: the user needs no privilege for a FIB (SO_SETFIB)",
                  got and "rules not reloaded" not in err_text(), err_text()[-400:])
            check("... and connections are served by it", who(9500) == A)
            open(RULES, "w").write(f"listener r -> upstream {A}\n")
            wait_for(lambda: err_text().count("rules reloaded") >= 2, True)
        elif OPENBSD:
            # a mark is the connection's routing table (SO_RTABLE): the promise wroute of pledge(2), which titer keeps
            # only when the rules it starts with use a mark, is not there to set it
            got = wait_for(lambda: "rules not reloaded" in err_text(), True)
            check("a reload that brings a mark rule is refused: pledge(2) holds no promise wroute for a table",
                  got and re.search(r"rules not reloaded \(.*\), the previous rules stay in use: " + re.escape(RULES) +
                                    r":1: 'mark' needs the pledge promise \"wroute\", which titer keeps only when the "
                                    r"rules it starts with use a mark", err_text()), err_text()[-400:])
            check("... the rules in use stay", who(9500) == A)
        else:
            got = wait_for(lambda: "rules not reloaded" in err_text(), True)
            check("a reload that brings a mark rule is refused: the user has no CAP_NET_ADMIN",
                  got and re.search(r"rules not reloaded \(.*\), the previous rules stay in use: " +
                                    re.escape(RULES) + r":1: 'mark' needs CAP_NET_ADMIN, which titer does not have",
                                    err_text()), err_text()[-400:])
            check("... the rules in use stay", who(9500) == A)
        n0 = err_text().count("rules not reloaded")
        open(RULES, "w").write(f"listener r -> upstream {A}\n")
        os.chmod(RULES, 0o600)                    # root's file now: the user cannot read it
        got = wait_for(lambda: err_text().count("rules not reloaded") > n0, True)
        check("a rules file only root may read is not reloaded (titer reads it as its user)",
              got and "Permission denied" in err_text().split("rules not reloaded")[-1], err_text()[-400:])
        # titer.conf is read again on SIGHUP, as the user too
        os.chmod(RULES, 0o644)
        p.send_signal(signal.SIGHUP)
        got = wait_for(lambda: "configuration and rules reloaded (SIGHUP)" in err_text(), True)
        check("SIGHUP as the user: titer.conf and the rules are read again", got, err_text()[-400:])
        os.chmod(CONF, 0o600)
        p.send_signal(signal.SIGHUP)
        got = wait_for(lambda: "not reloaded (SIGHUP)" in err_text(), True)
        check("a titer.conf only root may read: not reloaded, the reason is logged",
              got and re.search(r"not reloaded \(SIGHUP\), the configuration and rules in use stay: .*"
                                + re.escape(CONF) + r".*Permission denied", err_text()), err_text()[-400:])
        os.chmod(CONF, 0o644)
        check("SIGTERM: titer stops with exit status 0", stop(p) == 0, err_text()[-300:])
    else:
        check("titer starts with user titer", False, (rc, err_text()))

    # ---- the capabilities a configuration needs are kept, and only those ---------------------------
    if FREEBSD:
        # no capabilities to keep: a mark (FIB) and a dev (the FIB of the interface) need no privilege, and what
        # needs root's (the client's address, IP_BINDANY) is refused together with 'user'
        for name, conf, rules in (
                ("a rule with a mark", BASE + "user titer\n", f"listener r -> upstream {A} mark 2\n"),
                ("a rule with a dev", BASE + "user nobody\n", f"listener r -> upstream {A} dev s0\n")) + ((
                ("a quic listener", BASE + "listen 0.0.0.0:4433 quic\nuser titer\n", f"listener r -> upstream {A}\n"),)
                if "quic" in FEATURES else ()):
            # dev: the route of the interface's FIB is asked of the kernel, which a jail that shares the router's
            # network stack without being a vnet of its own refuses: user nobody, on the host
            dev = " dev " in rules
            p, rc = run_titer(conf, rules, jail=not dev)
            if not p:
                check(f"{name}: titer starts", False, (rc, err_text()))
                continue
            st = status(p)
            uid = str(pwd.getpwnam("nobody").pw_uid) if dev else UID1000
            check(f"{name}: titer runs as user {'nobody' if dev else 'titer'}, in capability mode, and serves",
                  st["Uid"] == [uid] * IDS and st["Gid"] == [str(pwd.getpwnam("nobody").pw_gid) if dev else UID1000] * IDS
                  and st["Capmode"] == 1 and who(9500) == A, (st, err_text()[-300:]))
            if "mark" in rules:
                open(RULES, "w").write(f"listener r -> upstream {A} mark 2\n# another file\n")
                check("... and a reload with a mark rule is accepted (no capability to lose)",
                      wait_for(lambda: "rules reloaded" in err_text(), True) and "rules not reloaded" not in err_text()
                      and who(9500) == A, err_text()[-300:])
            stop(p)
        for name, conf in (("a tproxy listener", BASE + "listen 0.0.0.0:9443 tproxy keep_client_ip\nuser titer\n"),
                           ("a quic listener", BASE + "listen 0.0.0.0:4433 quic keep_client_ip\nuser titer\n")):
            if "quic" in name and "quic" not in FEATURES:
                continue
            p, rc = run_titer(conf, f"listener r -> upstream {A}\n")
            if p:
                stop(p)
            check(f"{name} with keep_client_ip and user titer: refused, only root may bind the client's address "
                  "(IP_BINDANY)", rc == 1 and err_text().endswith(
                      "titer: user titer: keep_client_ip binds to the client's address (IP_BINDANY), which only root may "
                      "do here: leave 'user' out (capability mode restricts titer as root too)\n"), (rc, err_text()))
    if OPENBSD:
        # no capabilities to keep: what titer keeps for a rule is a promise of pledge(2), kept only when the rules it
        # starts with need it: wroute (the routing table of a mark, SO_RTABLE), and route with it for a dev (the route to
        # the destination, read from the routing table); what needs root's (the client's address, SO_BINDANY) is
        # refused together with 'user'
        DEV = netlab.IF["s0"]
        # a mark of another routing domain than the process's own may be set by root only (the kernel's rule for a
        # process outside the routing domain 0, which a lab's router is): the mark of a user titer here is the table of
        # the router's own domain, which names no other path and is set with the same call and promise
        MARK = netlab.router_rdomain()
        for name, conf, rules, has, hasnt in (
                ("a rule with no mark and no dev", BASE + "user titer\n", f"listener r -> upstream {A}\n",
                 set(), {"wroute", "route"}),
                ("a rule with a mark", BASE + "user titer\n", f"listener r -> upstream {A} mark {MARK}\n", {"wroute"},
                 {"route"}),
                ("a rule with a dev", BASE + "user titer\n", f"listener r -> upstream {A} dev {DEV}\n",
                 {"wroute", "route"}, set())) + ((
                ("a quic listener", BASE + "listen 0.0.0.0:4433 quic\nuser titer\n", f"listener r -> upstream {A}\n",
                 {"recvfd"}, {"wroute", "route"}),) if "quic" in FEATURES else ()):
            p, rc = run_titer(conf, rules)
            if not p:
                check(f"{name}: titer starts", False, (rc, err_text()))
                continue
            st = status(p)
            check(f"{name}: titer runs as user titer under pledge(2), keeping " + (", ".join(sorted(has)) or "no promise "
                  "beyond the common ones") + (", and not " + " or ".join(sorted(hasnt)) if hasnt else ""),
                  st["Uid"] == [UID1000] * IDS and st["Gid"] == [UID1000] * IDS and has <= st["Pledge"] and
                  not hasnt & st["Pledge"] and st["Pledge"] >= {"stdio", "rpath", "inet"}, st)
            check(f"{name}: connections are served", who(9500) == A, err_text()[-300:])
            if "mark" in rules:
                open(RULES, "w").write(f"listener r -> upstream {A} mark {MARK}\n# another file\n")
                check("... and a reload with a mark rule is accepted (the promise is there)",
                      wait_for(lambda: "rules reloaded" in err_text(), True) and "rules not reloaded" not in err_text()
                      and who(9500) == A, err_text()[-300:])
            stop(p)
        for name, conf, want in (
                ("a tproxy listener", BASE + "listen 0.0.0.0:9443 tproxy keep_client_ip\nuser titer\n",
                 "titer: user titer: keep_client_ip binds to the client's address (SO_BINDANY), which only root may do "
                 "here: leave 'user' out (pledge and unveil restrict titer as root too)\n"),
                ("a quic listener", BASE + "listen 0.0.0.0:4433 quic keep_client_ip\nuser titer\n",
                 "titer: keep_client_ip on a quic listener: not on OpenBSD (pf sends no UDP answer to the client's "
                 "address back to titer)\n")):
            if "quic" in name and "quic" not in FEATURES:
                continue
            p, rc = run_titer(conf, f"listener r -> upstream {A}\n")
            if p:
                stop(p)
            check(f"{name} with keep_client_ip and user titer: refused" + (", only root may bind the client's address "
                  "(SO_BINDANY)" if "tproxy" in name else " (OpenBSD has no way back for a UDP answer from the client's "
                  "address)"), rc == 1 and err_text().endswith(want), (rc, err_text()))
    for name, conf, rules, want in (() if BSD else (
            ("a rule with a mark", BASE + "user titer\n", f"listener r -> upstream {A} mark 2\n", CAP_NET_ADMIN),
            ("a rule with a dev", BASE + "user titer\n", f"listener r -> upstream {A} dev s0\n", CAP_NET_RAW),
            ("a tproxy listener with keep_client_ip", BASE + "listen 0.0.0.0:9443 tproxy keep_client_ip\nuser titer\n",
             f"listener r -> upstream {A}\n", CAP_NET_ADMIN)) + ((
            ("a quic listener", BASE + "listen 0.0.0.0:4433 quic\nuser titer\n", f"listener r -> upstream {A}\n",
             CAP_NET_ADMIN),) if "quic" in FEATURES else ())):
        p, rc = run_titer(conf, rules)
        if not p:
            check(f"{name}: titer starts", False, (rc, err_text()))
            continue
        st = status(p)
        check(f"{name}: titer keeps only {'CAP_NET_ADMIN' if want == CAP_NET_ADMIN else 'CAP_NET_RAW'}, "
              "effective, permitted and ambient (a binary upgrade keeps it)",
              st["CapEff"] == st["CapPrm"] == st["CapAmb"] == st["CapInh"] == want and st["Uid"] == [UID1000] * IDS, st)
        check(f"{name}: the bounding set holds that capability only", st["CapBnd"] == want, st)
        check(f"{name}: connections are served", who(9500) == A)
        if want == CAP_NET_ADMIN and "mark" in rules:
            check("... the keeping is logged", "running as user titer (uid 1000, gid 1000), keeping CAP_NET_ADMIN\n"
                  in err_text(), err_text()[-300:])
            open(RULES, "w").write(f"listener r -> upstream {A} mark 3\n")
            check("... and a reload with another mark rule is accepted",
                  wait_for(lambda: "rules reloaded" in err_text(), True) and "rules not reloaded" not in err_text(),
                  err_text()[-300:])
        stop(p)

    # ---- keep_client_ip on a quic listener: accepted, CAP_NET_ADMIN kept (the flow sockets bind the
    # client's address with IP_TRANSPARENT) ------------------------------------------------------------
    if "quic" in FEATURES and not BSD:
        p, rc = run_titer(BASE + "listen 0.0.0.0:4434 quic keep_client_ip\nuser titer\n", f"listener r -> upstream {A}\n")
        if p:
            st = status(p)
            check("a quic listener with keep_client_ip: titer starts and keeps CAP_NET_ADMIN, effective, permitted "
                  "and ambient", st["CapEff"] == st["CapPrm"] == st["CapAmb"] == CAP_NET_ADMIN and
                  st["Uid"] == [UID1000] * IDS, st)
            stop(p)
        else:
            check("a quic listener with keep_client_ip: titer starts", False, (rc, err_text()))

    # ---- already that user: nothing to switch ------------------------------------------------------
    p, rc = run_titer(BASE + "user titer\n", f"listener r -> upstream {A}\n",
                      *netlab.as_user(TUID))
    if p:
        check("titer started as the user itself runs as it, and says so (no switch)",
              status(p)["Uid"] == [UID1000] * IDS and who(9500) == A and
              f"titer[info]: running as user titer (uid {TUID}, gid {TUID}), started as that user: nothing to switch\n"
              in err_text(), err_text()[-300:])
        stop(p)
    else:
        check("titer started as user titer with user titer", False, (rc, err_text()))

    # ---- a pid_file whose directory titer's user does not own: Landlock lets titer write there ----------
    piddir = os.path.join(work, "piddir")
    os.makedirs(piddir, exist_ok=True)
    os.chmod(piddir, 0o777)
    pid_conf = BASE + f"user titer\npid_file {piddir}/titer.pid\n"
    want = (f"titer[warn]: pid_file {piddir}/titer.pid: its directory {piddir} is owned by uid 0, not by uid {TUID} "
            "that titer runs as")
    p, rc = run_titer(pid_conf, f"listener r -> upstream {A}\n")
    if p:
        check("user titer, pid_file in a directory of root's: the start warns, naming the directory and its owner",
              want in err_text(), err_text()[-400:])
        wait_for(lambda: "started " in err_text(), True)     # the SIGHUP handler is in place
        p.send_signal(signal.SIGHUP)
        check("... and so does a reload", wait_for(lambda: err_text().count(want) == 2 and
                                                   "configuration and rules reloaded" in err_text(), True),
              err_text()[-400:])
        stop(p)
    else:
        check("titer starts with a pid_file in a directory of root's", False, (rc, err_text()))
    os.chown(piddir, TUID, TUID)
    p, rc = run_titer(pid_conf, f"listener r -> upstream {A}\n")
    if p:
        check("... in a directory the user owns: no warning", os.path.exists(f"{piddir}/titer.pid") and
              "pid_file" not in err_text(), err_text()[-400:])
        stop(p)
    else:
        check("titer starts with a pid_file in a directory of its user's", False, (rc, err_text()))

    # ---- files opened as root before the switch (logs, pid_file): a link someone else planted is not
    # followed, an existing file must have one name and belong to root or titer's user; what titer makes
    # as root is its user's, so that the user reopens it after a rotation -----
    LINKS = os.path.join(work, "links")                 # a directory of titer's user, as the packages make
    os.makedirs(LINKS, exist_ok=True)
    os.chown(LINKS, TUID, TUID)
    os.chmod(LINKS, 0o750)
    ROOTD = os.path.join(work, "rootdir")               # root's
    os.makedirs(ROOTD, exist_ok=True)
    os.chmod(ROOTD, 0o755)
    ROOTF = os.path.join(work, "rootfile")

    def root_file():
        open(ROOTF, "w").write("root:secret\n")
        os.chown(ROOTF, 0, 0)
        os.chmod(ROOTF, 0o600)

    def root_file_same():
        st = os.stat(ROOTF)
        return open(ROOTF).read() == "root:secret\n" and (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (0, 0, 0o600)

    def plant(name, target, uid=TUID):
        """A link at LINKS/name made by uid (titer's user: after a compromise, or any process of it)."""
        path = os.path.join(LINKS, name)
        if os.path.lexists(path):
            os.unlink(path)
        subprocess.run(JX + netlab.as_user(uid) + ["ln", "-s", target, path], check=True)
        return path

    NOFOLLOW = " is a link titer does not follow as uid 0 (only links of root's in directories only root may change)"
    planted = [("access_log", "access.log"), ("pid_file", "titer.pid")]
    for opt, name in planted:
        root_file()
        path = plant(name, ROOTF)
        p, rc = run_titer(BASE + f"user titer\n{opt} {path}\n", f"listener r -> upstream {A}\n")
        if p:
            stop(p)
        check(f"{opt}: a link titer's user planted in its directory is not followed as root: the start is "
              "refused with the reason, the file of root's it names is unchanged",
              rc == 1 and f"titer: {opt} {path}: {path}{NOFOLLOW}\n" in err_text() and root_file_same(),
              (rc, err_text()[-300:]))
    gone = os.path.join(ROOTD, "made.log")
    path = plant("access.log", gone)
    p, rc = run_titer(BASE + f"user titer\naccess_log {path}\n", f"listener r -> upstream {A}\n")
    if p:
        stop(p)
    check("access_log: a link to a file that does not exist: refused, nothing is made in root's directory",
          rc == 1 and NOFOLLOW in err_text() and not os.path.lexists(gone), (rc, err_text()[-300:]))
    os.unlink(path)
    sub = plant("sub", ROOTD)
    p, rc = run_titer(BASE + f"user titer\naccess_log {sub}/a.log\n", f"listener r -> upstream {A}\n")
    if p:
        stop(p)
    check("access_log: a link in place of a directory on the path: refused, nothing is made where it points",
          rc == 1 and f"titer: access_log {sub}/a.log: {sub}{NOFOLLOW}\n" in err_text() and
          not os.path.lexists(os.path.join(ROOTD, "a.log")), (rc, err_text()[-300:]))
    os.unlink(sub)
    root_file()
    hard = os.path.join(LINKS, "hard.log")
    os.link(ROOTF, hard)                                # a system without fs.protected_hardlinks
    p, rc = run_titer(BASE + f"user titer\naccess_log {hard}\n", f"listener r -> upstream {A}\n")
    if p:
        stop(p)
    check("access_log: a second name of a file of root's (a hard link): refused, the file unchanged",
          rc == 1 and f"titer: access_log {hard}: a file of uid 0 with 2 name(s)" in err_text() and root_file_same(),
          (rc, err_text()[-300:]))
    os.unlink(hard)
    OTHERD = os.path.join(work, "otherdir")
    os.makedirs(OTHERD, exist_ok=True)
    os.chown(OTHERD, XUID, XUID)
    olog = os.path.join(OTHERD, "a.log")
    open(olog, "w").close()
    os.chown(olog, XUID, XUID)
    p, rc = run_titer(BASE + f"user titer\naccess_log {olog}\n", f"listener r -> upstream {A}\n")
    if p:
        stop(p)
    check("access_log: a file of another user's: refused (titer writes only to files of root's or its user's)",
          rc == 1 and f"titer: access_log {olog}: a file of uid {XUID} with 1 name(s)" in err_text(),
          (rc, err_text()[-300:]))
    # a link root made in a directory of root's is followed (/var/run -> /run, /dev/stdout)
    RLD = os.path.join(work, "rootlinks")
    os.makedirs(RLD, exist_ok=True)
    os.chmod(RLD, 0o755)
    rtarget = os.path.join(ROOTD, "via-link.log")
    rlink = os.path.join(RLD, "a.log")
    if os.path.lexists(rlink):
        os.unlink(rlink)
    os.symlink(rtarget, rlink)
    p, rc = run_titer(BASE + f"user titer\naccess_log {rlink}\n", f"listener r -> upstream {A}\n")
    if p:
        check("access_log: a link of root's in a directory of root's is followed",
              who(9500) == A and wait_for(lambda: os.path.exists(rtarget) and A in open(rtarget).read(), True),
              err_text()[-300:])
        stop(p)
    else:
        check("access_log: a link of root's in a directory of root's is followed", False, (rc, err_text()[-300:]))

    # missing directories and the file made as root belong to titer's user: rotation and SIGHUP work
    MADE = os.path.join(work, "made")
    mlog = os.path.join(MADE, "sub", "access.log")
    p, rc = run_titer(BASE + f"user titer\naccess_log {mlog}\n", f"listener r -> upstream {A}\n")
    if p:
        owners = [(os.stat(x).st_uid, os.stat(x).st_mode & 0o777) for x in (MADE, os.path.dirname(mlog), mlog)]
        check("access_log in directories that do not exist: titer makes them and the file as root, for its user "
              "(owner 1000; modes 0750, 0750, 0640 less the umask)", [o for o, _ in owners] == [TUID] * 3 and
              owners[2][1] & ~0o640 == 0 and owners[0][1] & ~0o750 == 0, owners)
        wait_for(lambda: "started " in err_text(), True)     # the SIGHUP handler is in place
        os.rename(mlog, mlog + ".1")                       # logrotate
        p.send_signal(signal.SIGHUP)
        got = wait_for(lambda: "configuration and rules reloaded (SIGHUP)" in err_text(), True)
        check("... after a rotation SIGHUP makes the file again, as the user, and it is written",
              got and "access_log" not in err_text() and who(9500) == A and
              wait_for(lambda: os.path.exists(mlog) and A in open(mlog).read(), True) and
              os.stat(mlog).st_uid == TUID, err_text()[-400:])
        stop(p)
    else:
        check("titer starts with an access_log in directories that do not exist", False, (rc, err_text()[-300:]))
    # a file only root may write: the reopen as the user fails by the file's mode, not by landlock
    rlog = os.path.join(LINKS, "root.log")
    open(rlog, "w").close()
    os.chown(rlog, 0, 0)
    os.chmod(rlog, 0o640)
    p, rc = run_titer(BASE + f"user titer\naccess_log {rlog}\n", f"listener r -> upstream {A}\n")
    if p:
        wait_for(lambda: "started " in err_text(), True)
        p.send_signal(signal.SIGHUP)
        got = wait_for(lambda: "reloaded (SIGHUP)" in err_text(), True)
        check("an access_log file of root's (mode 0640) reopened as the user at SIGHUP: the reason is the file's "
              "mode, without the landlock hint", got and f"access_log {rlog}: no access for uid {TUID} by the mode "
              f"of {rlog} (owner uid 0, mode 0640)" in err_text() and "landlock: outside" not in err_text(),
              err_text()[-400:])
        stop(p)
    else:
        check("titer starts with an access_log file of root's", False, (rc, err_text()[-300:]))
    # a rules file only root may read (mode 0600), read again as the user at SIGHUP: refused for the file's mode,
    # and the message does not blame Landlock (the file lies inside its rules)
    p, rc = run_titer(BASE + "user titer\n", f"listener r -> upstream {A}\n")
    if p:
        wait_for(lambda: "started " in err_text(), True)
        os.chown(RULES, 0, 0)
        os.chmod(RULES, 0o600)
        p.send_signal(signal.SIGHUP)
        got = wait_for(lambda: "not reloaded (SIGHUP)" in err_text(), True)
        check("a rules file of root's (mode 0600) read as the user at SIGHUP: refused with Permission denied, "
              "without the landlock hint (the permissions refuse it, not the file system rules)",
              got and f"{RULES}: Permission denied" in err_text() and "landlock: outside" not in err_text()
              and who(9500) == A, err_text()[-400:])
        stop(p)
    else:
        check("titer starts with user titer", False, (rc, err_text()[-300:]))

    # the admin socket is handed to the user on its own descriptor: a link put in its place between the
    # bind and the switch (here by a library of the test's that wraps bind) is not followed
    SWAP_SRC = os.path.join(work, "swap.c")
    open(SWAP_SRC, "w").write(r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int bind(int fd, const struct sockaddr *a, socklen_t l)
{
    int (*real)(int, const struct sockaddr *, socklen_t) = (int (*)(int, const struct sockaddr *, socklen_t))
        dlsym(RTLD_NEXT, "bind");
    int r = real(fd, a, l);
    const char *t = getenv("SWAP_TARGET"), *mark = getenv("SWAP_MARK");
    const struct sockaddr_un *u = (const void *)a;
    if (r == 0 && t && mark && a->sa_family == AF_UNIX && u->sun_path[0]) {
        char m[200];
        snprintf(m, sizeof m, "%s.moved", u->sun_path);
        if (rename(u->sun_path, m) == 0 && symlink(t, u->sun_path) == 0)
            close(open(mark, O_WRONLY | O_CREAT, 0600));
    }
    return r;
}
""".replace("#include <unistd.h>", "#include <fcntl.h>\n#include <unistd.h>"))
    SWAP = os.path.join(work, "swap.so")
    cc4 = subprocess.run([os.environ.get("CC", "cc"), "-O1", "-shared", "-fPIC", "-o", SWAP, SWAP_SRC, *(["-ldl"] if sys.platform.startswith("linux") else [])],
                         capture_output=True, text=True)
    if cc4.returncode != 0:
        skip("admin socket swapped for a link", f"no C compiler for the helper ({cc4.stderr.strip()[:80]})")
    else:
        root_file()
        mark = os.path.join(work, "swapped")
        if os.path.exists(mark):
            os.unlink(mark)
        # FreeBSD and OpenBSD hand a socket over by name only in a directory that no other user may change (in one the user may
        # write it binds the socket as the user, and nothing is left to swap): root's directory, where the library, in
        # titer's own process as root, makes the swap
        sock = os.path.join(ROOTD if BSD else LINKS, "ctl.sock")
        for x in (sock, sock + ".moved"):
            if os.path.lexists(x):
                os.unlink(x)
        env = dict(os.environ, LD_PRELOAD=SWAP, SWAP_TARGET=ROOTF, SWAP_MARK=mark,
                   ASAN_OPTIONS=os.environ.get("ASAN_OPTIONS", "") + ":verify_asan_link_order=0")
        p, rc = run_titer(BASE + f"user titer\nadmin_socket {sock}\n", f"listener r -> upstream {A}\n",
                          "env", *[f"{k}={env[k]}" for k in ("LD_PRELOAD", "SWAP_TARGET", "SWAP_MARK",
                                                              "ASAN_OPTIONS")])
        if p:
            rc = ended(p) if OPENBSD else rc
            stop(p)
        if not os.path.exists(mark):
            skip("admin socket swapped for a link", "the bind wrapper did not run (a static titer?)")
        else:
            check("admin_socket replaced by a link before the switch: the start is refused, the file of root's it "
                  "names keeps its owner", rc == 1 and f"cannot hand the admin socket over: {sock} is not the "
                  "socket titer made" in err_text() and root_file_same(), (rc, err_text()[-300:]))
        for x in (sock, sock + ".moved"):
            if os.path.lexists(x):
                os.unlink(x)
else:
    skip("switching to another user", "no newuidmap or /etc/subuid range for a second user")

# ---- a proxy_users file readable by its group or others: a warning at the start and every reload -------
if "httpproxy" in FEATURES:
    users = os.path.join(work, "users")
    open(users, "w").write("u:p\n")
    os.chmod(users, 0o644)
    p, rc = run_titer(BASE + f"listen 10.1.0.1:3911 proxy\nproxy_users {users}\n", f"listener r -> upstream {A}\n")
    if p:
        wu = f"titer[warn]: proxy_users {users}: the logins are readable by "
        check("proxy_users readable by group and others (0644): the start warns",
              wu + "group and others (mode 0644)" in err_text(), err_text()[-400:])
        os.chmod(users, 0o600)
        wait_for(lambda: "started " in err_text(), True)     # the SIGHUP handler is in place
        p.send_signal(signal.SIGHUP)
        check("... mode 0600 and a reload: no new warning",
              wait_for(lambda: err_text().count("configuration and rules reloaded"), 1) == 1 and
              err_text().count(wu) == 1, err_text()[-400:])
        os.chmod(users, 0o640)
        p.send_signal(signal.SIGHUP)
        check("... mode 0640 and a reload: readable by its group",
              wait_for(lambda: err_text().count("configuration and rules reloaded"), 2) == 2 and
              wu + "its group (mode 0640)" in err_text(), err_text()[-400:])
        stop(p)
    else:
        check("titer starts with a proxy listener and proxy_users", False, (rc, err_text()))


# ---- dns sockets: opened before the user switch, not taken from socket activation ------------------
import struct  # noqa: E402

DNS = "dns" in FEATURES
DNS_LISTEN = "listen 10.1.0.1:53 dns name=dn\n"
DNS_RULE = "listener dn host web.test -> allow\n"


def dns_ask(proto, addr="10.1.0.1", port=53, qid=0x5151):
    """A query for web.test (A) from this namespace over udp or tcp: the address of the answer, or
    what came instead (the dns listener answers that name with the address the query came to)."""
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"\x03web\x04test\x00" + struct.pack(">HH", 1, 1)
    try:
        if proto == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k:
                k.settimeout(2)
                k.sendto(q, (addr, port))
                m = k.recv(65535)
        else:
            with socket.create_connection((addr, port), timeout=2) as k:
                k.settimeout(2)
                k.sendall(struct.pack(">H", len(q)) + q)
                f = k.makefile("rb")
                n = f.read(2)
                m = f.read(struct.unpack(">H", n)[0]) if len(n) == 2 else b""
    except OSError as e:
        return f"{type(e).__name__}: {e}"
    if len(m) < len(q) + 16:
        return m.hex()
    i, fl, _, an = struct.unpack(">HHHH", m[:8])
    if i != qid or not fl & 0x8000 or fl & 0x000f or an != 1:     # a reply, NOERROR, one answer
        return m.hex()
    return socket.inet_ntoa(m[-4:])


if DNS and MORE:
    p, rc = run_titer(BASE + DNS_LISTEN + "user titer\n", f"listener r -> upstream {A}\n" + DNS_RULE)
    if p:
        got = (wait_for(lambda: dns_ask("udp"), "10.1.0.1"), dns_ask("tcp"))
        st = status(p)
        check("user titer with a dns listener on port 53 (sockets opened before the switch): UDP and TCP queries "
              "are answered after it", got == ("10.1.0.1", "10.1.0.1") and st["Uid"] == [UID1000] * IDS,
              (got, st, err_text()[-300:]))
        if FREEBSD:
            check("... and it holds no privilege to bind a port below 1024 (not root: the sockets were opened before)",
                  st["Uid"] == [UID1000] * IDS and st["NoNewPrivs"] == 1, st)
        elif OPENBSD:
            check("... and it holds no privilege to bind a port below 1024 (not root: the sockets were opened before; "
                  "pledge(2) is in place)", st["Uid"] == [UID1000] * IDS and "inet" in st["Pledge"], st)
        else:
            check("... and no capability is kept (no CAP_NET_BIND_SERVICE)",
                  st["CapEff"] == st["CapPrm"] == st["CapAmb"] == st["CapInh"] == 0, st)
        check("... SIGTERM: exit 0", stop(p) == 0, err_text()[-300:])
    else:
        check("titer starts with user titer and a dns listener on port 53", False, (rc, err_text()))
elif DNS:
    skip("a dns listener with user titer", "no newuidmap or /etc/subuid range for a second user")


# ---- seccomp: the system call filter ----------------------------------------------------------------
def bsd_lwps(pid):
    """FreeBSD: the thread ids of process pid"""
    return [int(x) for x in netlab.sh("ps", "-H", "-p", str(pid), "-o", "lwp=", check=False).stdout.split()]


def threads_status(pid):
    """Linux: Seccomp, Seccomp_filters and NoNewPrivs of every thread of pid. FreeBSD: capability mode ("C", or "-") and
    the no-new-privileges flag (procctl) of the process, which hold for every thread of it. OpenBSD: the pledge column
    of ps -H for every thread: "P" when they all hold the promises titer keeps and neither exec nor proc, "-" when none
    holds a pledge (the promises themselves otherwise)."""
    if OPENBSD:
        rows = [l.split(None, 1) for l in netlab.sh("ps", "-H", "-p", str(pid), "-o", "tid=,pledge=",
                                                    check=False).stdout.splitlines()]
        sets = {frozenset(r[1].split(",")) if len(r) > 1 else frozenset() for r in rows}
        one = next(iter(sets)) if len(sets) == 1 else None
        return {"P" if one and one >= PLEDGE_BASE and not one & {"exec", "proc"} else "-" if one == frozenset() else
                tuple(sorted(map(sorted, sets)))}, len(rows)
    if FREEBSD:
        return {("C" if status(types.SimpleNamespace(pid=pid))["Capmode"] else "-", str(no_new_privs(pid)))}, \
            len(bsd_lwps(pid))
    out = set()
    for t in os.listdir(f"/proc/{pid}/task"):
        st = dict(line.split(":", 1) for line in open(f"/proc/{pid}/task/{t}/status") if ":" in line)
        out.add(tuple(st.get(k, "").strip() for k in ("Seccomp", "Seccomp_filters", "NoNewPrivs")))
    return out, len(os.listdir(f"/proc/{pid}/task"))


PLEDGE_BASE = frozenset(("stdio", "rpath", "wpath", "cpath", "inet", "dns", "unix"))
SC_FILTER, SC_NONE = (("C", "1"), ("-", "1")) if FREEBSD else ("P", "-") if OPENBSD else (("2", "1", "1"), ("0", "0", "1"))
p, rc = run_titer(BASE, f"listener r -> upstream {A}\n")
if p:
    st, n = threads_status(p.pid)
    check(f"seccomp (default yes): all {n} threads run " + ("in capability mode (Capsicum), with no new privileges"
          if FREEBSD else "under the pledge(2) promises of titer, with no exec and no proc" if OPENBSD else
          "under one filter, with no new privileges"), st == {SC_FILTER} and n >= 4, st)
    check("... the filter is logged", re.search(
        r"titer\[info\]: seccomp: capability mode \(Capsicum\); paths and connects through the sandbox helper, pid \d+\n"
        if FREEBSD else r'titer\[info\]: seccomp: system calls restricted by pledge\("stdio rpath wpath cpath inet dns '
        r'unix( sendfd recvfd)?"\)\n' if OPENBSD else
        r"titer\[info\]: seccomp: system call filter in place \(seccomp yes, \d+ instructions\)\n",
        err_text()), err_text()[-300:])
    if OPENBSD:
        logged = re.search(r'restricted by pledge\("([^"]*)"\)', err_text())
        check("... and they are the promises the kernel holds for the process (ps -o pledge), none of them error",
              logged and set(logged.group(1).split()) == status(p)["Pledge"] and "error" not in status(p)["Pledge"],
              (logged and logged.group(1), status(p)["Pledge"]))
    check("... connections are served", who(9500) == A)
    check("... SIGTERM: exit 0, nothing refused", stop(p) == 0 and "not allowed" not in err_text(), err_text()[-300:])
else:
    check("titer starts with the seccomp filter", False, (rc, err_text()))


# the signals sent to the process go to the main thread (every other thread blocks them, the dns and
# quic threads too), but SIGSYS reaches every thread: blocked, a refused call kills titer without the
# line that names it
def sig_masks(pid):
    """SigBlk of every thread of pid: {tid: mask}. FreeBSD: the first word of the blocked signals (ps -H); OpenBSD: its
    sigmask (ps -H), the main thread first."""
    out = {}
    if BSD:
        for line in netlab.sh("ps", "-H", "-p", str(pid), "-o", "lwp=" if FREEBSD else "tid=",
                              "-o", "blocked=" if FREEBSD else "sigmask=", check=False).stdout.splitlines():
            t, v = line.split()
            out[int(t)] = int(v, 16)
        return out
    for t in os.listdir(f"/proc/{pid}/task"):
        for line in open(f"/proc/{pid}/task/{t}/status"):
            if line.startswith("SigBlk:"):
                out[int(t)] = int(line.split()[1], 16)
    return out


def sig_bit(s):
    return 1 << (s - 1)


STOPS = sig_bit(signal.SIGTERM) | sig_bit(signal.SIGINT) | sig_bit(signal.SIGHUP) | sig_bit(signal.SIGUSR2)


def masks_right(pid):
    m = sig_masks(pid)
    if OPENBSD:
        # ps -H lists the threads in no order that names the main one: the only thread that takes the stop signals
        return len(m) > 1 and sum(1 for v in m.values() if v & STOPS != STOPS) == 1
    main = int(netlab.sh("ps", "-p", str(pid), "-o", "lwp=").stdout) if FREEBSD else pid   # ps names the first thread
    # the BSDs raise no SIGSYS for a refused call (FreeBSD's capability mode: ECAPMODE; OpenBSD's pledge: SIGABRT, which
    # a mask does not hold back): no thread's SIGSYS matters there
    return all((BSD or not v & sig_bit(signal.SIGSYS)) and (t == main or v & STOPS == STOPS) for t, v in m.items())


QUIC_LISTEN = "listen 10.1.0.1:4435 quic\n" if "quic" in FEATURES else ""
p, rc = run_titer(BASE + (DNS_LISTEN if DNS else "") + QUIC_LISTEN + "admin 127.0.0.1:9510\nadmin_users none\n",
                  f"listener r -> upstream {A}\n" + (DNS_RULE if DNS else ""))
if p:
    ok = wait_for(lambda: masks_right(p.pid), True)
    m = sig_masks(p.pid)
    check(f"signals: the {len(m) - 1} other threads (workers, admin" + (", dns" if DNS else "") +
          (", quic" if QUIC_LISTEN else "") + ") block SIGTERM, SIGINT, SIGHUP and SIGUSR2" +
          ("" if BSD else ", no thread blocks SIGSYS"),
          ok and len(m) >= 5 + bool(DNS) + bool(QUIC_LISTEN), {t: hex(v) for t, v in m.items()})
    check("... SIGTERM: exit 0", stop(p) == 0, err_text()[-300:])
else:
    check("titer starts with dns and quic listeners", False, (rc, err_text()))
for mode, want in (("log", {SC_FILTER if not FREEBSD else SC_NONE}), ("no", {SC_NONE})):
    # landlock sets no-new-privileges as well: off here, so that seccomp no shows titer's own (FreeBSD: titer sets
    # it with or without the sandbox; seccomp log does not enter capability mode)
    p, rc = run_titer(BASE + f"seccomp {mode}\n" + ("landlock no\n" if mode == "no" else ""),
                      f"listener r -> upstream {A}\n")
    if p:
        st, n = threads_status(p.pid)
        check(f"seccomp {mode}: " + (("no capability mode, no-new-privileges set" if FREEBSD else
                                      "pledge(2) with the promise error on every thread" if OPENBSD else
                                      "a filter on every thread")
                                     if mode == "log" else
                                     "landlock no: no pledge on any thread" if OPENBSD else
                                     "landlock no: no filter, but no-new-privileges on every thread all the same"),
              st == want and who(9500) == A and (not OPENBSD or mode != "log" or "error" in status(p)["Pledge"]), st)
        check("... SIGTERM: exit 0", stop(p) == 0, err_text()[-300:])
    else:
        check(f"titer starts with seccomp {mode}", False, (rc, err_text()))
if MORE:
    p, rc = run_titer(BASE + "user titer\n", f"listener r -> upstream {A} mark {netlab.router_rdomain() if OPENBSD else 2}\n")
    if p:
        st, _ = threads_status(p.pid)
        check("user titer with a mark rule: " + ("capability mode comes after the switch, a mark needs no capability"
              if FREEBSD else "pledge(2) comes after the switch and keeps the promise wroute for the mark" if OPENBSD
              else "the filter comes after the switch, CAP_NET_ADMIN is still there"),
              st == {SC_FILTER} and (FREEBSD or (OPENBSD and "wroute" in status(p)["Pledge"]) or
                                     status(p)["CapEff"] == CAP_NET_ADMIN) and
              status(p)["Uid"] == [UID1000] * IDS and who(9500) == A, (st, status(p)))
        stop(p)
    else:
        check("titer starts with user titer and the filter", False, (rc, err_text()))

# a binary upgrade into a program of the test's (in the place of the titer binary) that makes an
# allowed call (it writes a file) and then a refused one (unshare): the kernel stops it, since the
# filter goes with the upgrade; with seccomp no the same program ends normally
HELPER_SRC = os.path.join(work, "refused.c")
open(HELPER_SRC, "w").write(r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    char path[512];
    snprintf(path, sizeof path, "%s.ran", argv[argc - 1]);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (write(fd, "ran\n", 4) != 4) return 4;
    close(fd);
    syscall(SYS_unshare, 0);
    return 3;
}
'''.replace("#include <string.h>", "#include <stdio.h>\n#include <string.h>"))
HELPER = os.path.join(work, "refused")
cc = None if BSD else subprocess.run([os.environ.get("CC", "cc"), "-O1", "-o", HELPER, HELPER_SRC],
                                         capture_output=True, text=True)
SCBIN = os.path.join(work, "titer-sc")
PIDF = os.path.join(work, "titer.pid")
UPCONF = BASE + f"pid_file {PIDF}\nadmin_socket {CTL}\n"


def pid_after(old, timeout=10.0):
    """The pid in the pid file once it is another than old (the new titer of an upgrade), or None."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            v = int(open(PIDF).read().strip() or 0)
        except (FileNotFoundError, ValueError):
            v = 0
        if v and v != old:
            return v
        time.sleep(0.02)
    return None



def install(src):
    """src in the binary's place, as a package update does (a running binary is not written)."""
    shutil.copy(src, SCBIN + ".new")
    os.replace(SCBIN + ".new", SCBIN)


if "upgrade" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split():
    skip("seccomp across a binary upgrade", "this titer was built without upgrade")
elif BSD:
    # the upgrade is made through titer-supervise, whose launcher starts the new titer outside capability mode (a process
    # in it may start no program): the new titer enters capability mode itself, as at a start. What a program in the
    # titer's place would inherit (the Linux check) does not arise. OpenBSD: the supervisor starts the new titer as it
    # did the first one, and the new titer pledges itself (a pledge is not inherited through exec either).
    install(TITER)
    real, TITER = TITER, SCBIN
    p, rc = run_titer(UPCONF, f"listener r -> upstream {A}\n", sup=True)
    if p:
        p.send_signal(signal.SIGUSR2)
        new = pid_after(p.pid)
        got = new and wait_for(lambda: p.poll() is not None, True, 10)
        st, _ = threads_status(new) if new else (set(), 0)
        check("binary upgrade: the new titer, started " + ("outside capability mode by titer-supervise, is in capability "
              "mode with no new privileges (one process of its own), and serves" if FREEBSD else "by titer-supervise, "
              "is under the pledge(2) promises of titer, with no exec and no proc (one process of its own), and serves"),
              got and st == {SC_FILTER} and who(9500) == A, (new, st, err_text()[-400:]))
        check("... it " + ("enters capability mode" if FREEBSD else "pledges") + " itself: the log names it once for each "
              "titer", err_text().count("seccomp: capability mode (Capsicum)" if FREEBSD else
                                        "seccomp: system calls restricted by pledge") == 2, err_text()[-400:])
        if new:
            os.kill(new, signal.SIGTERM)
            check("... SIGTERM: the new titer stops within 10 s", wait_for(lambda: netlab.alive(new), False, 10) is False)
            if netlab.alive(new):
                os.kill(new, signal.SIGKILL)
        stop(p)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    skip("seccomp yes: a program started by an upgrade runs under the filter and is stopped by the refused call",
         ("the new titer is started by titer-supervise's launcher outside capability mode, not by exec of the old one: "
          "no program inherits the mode (the check above shows the new titer entering it)") if FREEBSD else
         "the new titer is started by titer-supervise, not by exec of the old one: no program inherits the pledge "
         "(the check above shows the new titer pledging itself)")
    skip("seccomp no: a program started by an upgrade makes the same call and ends normally",
         "the same: nothing is inherited by the new titer")
    TITER = real
elif cc.returncode != 0:
    skip("seccomp across a binary upgrade", f"no C compiler for the helper ({cc.stderr.strip()[:80]})")
else:
    install(TITER)
    real = TITER
    TITER = SCBIN
    # a real upgrade first: the new titer finds the filter and adds none
    p, rc = run_titer(UPCONF, f"listener r -> upstream {A}\n")
    if p:
        p.send_signal(signal.SIGUSR2)
        new = pid_after(p.pid)
        got = new and wait_for(lambda: p.poll() is not None, True, 10)
        st, _ = threads_status(new) if new else (set(), 0)
        check("binary upgrade: the new titer runs under the filter it inherited and adds none (one filter)",
              got and st == {SC_FILTER} and who(9500) == A, (new, st, err_text()[-400:]))
        check("... it installs no second one", "filter in place" not in err_text().split("upgrade: starting")[-1],
              err_text()[-400:])
        if new:
            os.kill(new, signal.SIGTERM)
            check("... SIGTERM: the new titer stops within 10 s",
                  wait_for(lambda: os.path.exists(f"/proc/{new}"), False, 10) is False)
            if os.path.exists(f"/proc/{new}"):
                os.kill(new, signal.SIGKILL)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    for mode in ("yes", "no"):
        install(real)
        p, rc = run_titer(UPCONF + f"seccomp {mode}\n", f"listener r -> upstream {A}\n")
        if not p:
            check(f"seccomp {mode}: titer starts", False, (rc, err_text()))
            continue
        ran = CONF + ".ran"
        if os.path.exists(ran):
            os.unlink(ran)
        install(HELPER)
        p.send_signal(signal.SIGUSR2)
        want = ("upgrade: the new titer was killed by signal 31; this titer goes on" if mode == "yes" else
                "upgrade: the new titer exited with status 3 (its messages are above); this titer goes on")
        got = wait_for(lambda: want in err_text(), True, 10)
        check(f"seccomp {mode}: a program started by an upgrade " +
              ("runs under the filter (its file is written) and is stopped by the refused call (SIGSYS)"
               if mode == "yes" else "makes the same call and ends normally (no filter)"),
              got and os.path.exists(ran), err_text()[-400:])
        check("... the old titer goes on serving", p.poll() is None and who(9500) == A)
        stop(p)
    TITER = real

# ---- landlock: the file system rules -------------------------------------------------------------
# a directory titer.conf does not name: outside the rules (/tmp itself is not in them either)
OUT = tempfile.mkdtemp(prefix="titer-integ-out-", dir="/tmp")
atexit.register(shutil.rmtree, OUT, ignore_errors=True)
os.chmod(OUT, 0o755)
OUT_RULES = os.path.join(OUT, "more.rules")
open(OUT_RULES, "w").write(f"listener r client 10.9.9.9 -> upstream {A}\n")
os.chmod(OUT_RULES, 0o644)
ALOG = os.path.join(work, "log", "access.log")
os.makedirs(os.path.dirname(ALOG), exist_ok=True)
os.chmod(os.path.dirname(ALOG), 0o777)
LL_LINE = re.compile(r"titer\[info\]: landlock: file system access restricted to (\d+) paths "
                     r"\(capability mode, the sandbox helper\)\n" if FREEBSD else
                     r"titer\[info\]: landlock: file system access restricted to (\d+) paths \(unveil\)\n" if OPENBSD
                     else
                     r"titer\[info\]: landlock: file system access restricted to (\d+) directories "
                     r"\(Landlock ABI (\d+)\)\n")


def reload_with(conf_extra):
    """titer.conf with one more rules file, then SIGHUP; the reload's message."""
    open(CONF, "a").write(conf_extra)
    n = err_text().count("reloaded (SIGHUP)")
    t.send_signal(signal.SIGHUP)
    wait_for(lambda: err_text().count("reloaded (SIGHUP)") > n, True, 5)
    return err_text().split("\n")[-2] if err_text().count("reloaded (SIGHUP)") > n else ""


for mode in ("yes", "no"):
    t, rc = run_titer(BASE + f"landlock {mode}\naccess_log {ALOG}\n", f"listener r -> upstream {A}\n")
    if not t:
        check(f"landlock {mode}: titer starts", False, (rc, err_text()))
        continue
    m = LL_LINE.search(err_text())
    if mode == "yes":
        check("landlock (default yes): the rules are logged with " + ("the sandbox helper's paths" if FREEBSD else
                                                                      "the unveiled paths" if OPENBSD else
                                                                      "the kernel's ABI"),
              m and int(m.group(1)) >= 5 and (BSD or int(m.group(2)) >= 1), err_text()[-300:])
        os.rename(ALOG, ALOG + ".1")                # logrotate: the old file moves, SIGHUP opens a new one
        t.send_signal(signal.SIGHUP)
        wait_for(lambda: os.path.exists(ALOG), True, 5)
        check("... a rotated access log is opened again in its directory and written",
              who(9500) == A and wait_for(lambda: os.path.exists(ALOG) and A in open(ALOG).read(), True, 5),
              err_text()[-300:])
        msg = reload_with(f"rules {OUT_RULES}\n")   # last: from now on every reload is refused
        if OPENBSD:
            # unveil(2) answers ENOENT for a path outside its paths: the file does not exist for titer (titer.conf(5)
            # landlock adds the hint for a link, whose target is what lies outside: checked below)
            check("... a rules file in a directory new since the start is refused (unveil: the path is not there), "
                  "with the reason", "not reloaded (SIGHUP), the configuration and rules in use stay: " in msg and
                  f"{OUT_RULES}: No such file or directory" in msg, msg)
        else:
            check("... a rules file in a directory new since the start is refused (EACCES), with the reason",
                  "not reloaded (SIGHUP), the configuration and rules in use stay: " in msg and
                  f"{OUT_RULES}: Permission denied (titer.conf(5) landlock: outside the file system rules; a "
                  "directory new since the start needs a restart)" in msg, msg)
        check("... the rules in use stay and serve", who(9500) == A)
    else:
        check("landlock no: no rules", not m and ("every path allowed (landlock no)" in err_text() if FREEBSD else
                                                  "landlock" not in err_text()), err_text()[-300:])
        msg = reload_with(f"rules {OUT_RULES}\n")
        check("... the same rules file is read: reloaded", "configuration and rules reloaded (SIGHUP)" in msg, msg)
    check("... SIGTERM: exit 0", stop(t) == 0, err_text()[-300:])

if OPENBSD:
    # a link inside the unveiled paths to a file outside them: the target does not exist for titer, and the message says
    # where the reason is
    t, rc = run_titer(BASE + "landlock yes\n", f"listener r -> upstream {A}\n")
    if t:
        LINK = os.path.join(work, "more.rules.link")
        os.symlink(OUT_RULES, LINK)
        msg = reload_with(f"rules {LINK}\n")
        check("landlock yes: a rules file that is a link to a path outside the unveiled ones is refused, with the reason "
              "and the hint that the file system rules hide the target",
              "not reloaded (SIGHUP), the configuration and rules in use stay: " in msg and
              f"{LINK}: No such file or directory (titer.conf(5) landlock: outside the file system rules; a "
              "directory new since the start needs a restart)" in msg, msg)
        check("... the rules in use stay and serve", who(9500) == A)
        check("... SIGTERM: exit 0", stop(t) == 0, err_text()[-300:])
    else:
        check("titer starts with landlock yes", False, (rc, err_text()))

# a kernel without Landlock: a seccomp filter of the test's answers its first call with ENOSYS
NOLL_SRC = os.path.join(work, "noll.c")
open(NOLL_SRC, "w").write(r"""
#include <errno.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
int main(int argc, char **argv)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_landlock_create_ruleset, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ERRNO),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = 4, .filter = f };
    if (argc < 2 || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
        return 125;
    execv(argv[1], argv + 1);
    return 126;
}
""")
NOLL = os.path.join(work, "noll")
NOLL_PERM = os.path.join(work, "noll-perm")      # the same with EPERM: a service manager's filter (SystemCallFilter=)
cc2 = None if BSD else subprocess.run([os.environ.get("CC", "cc"), "-O1", "-DERRNO=ENOSYS", "-o", NOLL, NOLL_SRC],
                                          capture_output=True, text=True)
cc3 = None if BSD else subprocess.run([os.environ.get("CC", "cc"), "-O1", "-DERRNO=EPERM", "-o", NOLL_PERM, NOLL_SRC],
                                          capture_output=True, text=True)
if OPENBSD:
    skip("a kernel without Landlock (ENOSYS)", "unveil(2) and pledge(2) are in every OpenBSD kernel and there is no system "
         "call filter to hide them with: no titer runs on an OpenBSD kernel that lacks the sandbox the check imitates")
    skip("Landlock's calls refused by a filter (EPERM)", "OpenBSD has no service-manager system call filter, and the "
         "sandbox is not asked of the kernel by a call that a filter could refuse")
elif FREEBSD:
    skip("a kernel without Landlock (ENOSYS)", "Capsicum is in the kernel (GENERIC has it) and there is no system call "
         "filter to hide it with: no titer runs on a FreeBSD kernel that lacks the sandbox the check imitates")
    skip("Landlock's calls refused by a filter (EPERM)", "FreeBSD has no service-manager system call filter, and the "
         "sandbox is not asked of the kernel by a call that a filter could refuse")
elif cc2.returncode != 0:
    skip("a kernel without Landlock", f"no C compiler for the helper ({cc2.stderr.strip()[:80]})")
else:
    t, rc = run_titer(BASE, f"listener r -> upstream {A}\n", NOLL)
    if t:
        check("a kernel without Landlock (ENOSYS): titer warns and runs without rules",
              "titer[warn]: landlock: this kernel has no Landlock (Linux 5.13 or later, lsm=landlock): "
              "Function not implemented; titer runs without file system rules" in err_text()
              and not LL_LINE.search(err_text()) and who(9500) == A, err_text()[-300:])
        msg = reload_with(f"rules {OUT_RULES}\n")
        check("... nothing is restricted: the rules file outside is read", "rules reloaded (SIGHUP)" in msg, msg)
        check("... SIGTERM: exit 0", stop(t) == 0, err_text()[-300:])
    else:
        check("titer starts on a kernel without Landlock", False, (rc, err_text()))
    t, rc = run_titer(BASE, f"listener r -> upstream {A}\n", NOLL_PERM) if cc3.returncode == 0 else (None, -1)
    if t:
        check("Landlock's calls refused by a filter (EPERM): the warning names the filter, not the kernel",
              "titer[warn]: landlock: a system call filter refuses Landlock's calls (Operation not permitted), as "
              "systemd's SystemCallFilter= without landlock_create_ruleset does (systemd before 254 ignores the group "
              "@sandbox); titer runs without file system rules" in err_text()
              and "this kernel has no Landlock" not in err_text() and who(9500) == A, err_text()[-300:])
        check("... SIGTERM: exit 0", stop(t) == 0, err_text()[-300:])
    else:
        check("titer starts under a filter that refuses Landlock", False, (rc, err_text()))

# a binary upgrade: the new process starts under the old one's rules. The program of the test's in
# the binary's place tries to read a file outside them, writes what happened, and ends (status 3).
READER_SRC = os.path.join(work, "reader.c")
SECRET = os.path.join(OUT, "secret")
open(SECRET, "w").write("secret\n")
os.chmod(SECRET, 0o644)
open(READER_SRC, "w").write(r"""
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    char path[512];
    snprintf(path, sizeof path, "%s.ran", argv[argc - 1]);
    int s = open("SECRET", O_RDONLY), e = errno;
    char range[64] = "";
    FILE *r = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
    int er = errno;
    if (r && !fgets(range, sizeof range, r))
        range[0] = 0;
    FILE *f = fopen(path, "w");
    if (!f) return 4;
    fprintf(f, "%s\n%s", s >= 0 ? "read" : strerror(e), r ? range : strerror(er));
    fclose(f);
    return 3;
}
""".replace("SECRET", SECRET))
READER = os.path.join(work, "reader")
cc3 = None if BSD else subprocess.run([os.environ.get("CC", "cc"), "-O1", "-o", READER, READER_SRC],
                                          capture_output=True, text=True)
if "upgrade" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split():
    skip("landlock across a binary upgrade", "this titer was built without upgrade")
elif BSD:
    real, TITER = TITER, SCBIN
    install(real)
    t, rc = run_titer(UPCONF + f"access_log {ALOG}\n", f"listener r -> upstream {A}\n", sup=True)
    if t:
        t.send_signal(signal.SIGUSR2)
        new = pid_after(t.pid)
        gone = new and wait_for(lambda: t.poll() is not None, True, 10)
        after = err_text().split("upgrade: starting")[-1]
        check("binary upgrade: the new titer makes the rules of its own " + ("sandbox helper" if FREEBSD else "unveil") +
              " (a line for each titer) and serves",
              gone and len(LL_LINE.findall(err_text())) == 2 and who(9500) == A, (new, err_text()[-400:]))
        if new:
            os.kill(new, signal.SIGTERM)
            check("... SIGTERM: the new titer stops within 10 s", wait_for(lambda: netlab.alive(new), False, 10) is False)
            if netlab.alive(new):
                os.kill(new, signal.SIGKILL)
        stop(t)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    # a new configuration whose admin socket is outside the old rules: the new titer makes its own rules (nothing is
    # inherited, as on Linux where it stops with the reason)
    t, rc = run_titer(UPCONF, f"listener r -> upstream {A}\n", sup=True)
    if t:
        text = open(CONF).read().replace(f"admin_socket {CTL}", f"admin_socket {OUT}/ctl.sock")
        open(CONF, "w").write(text)
        t.send_signal(signal.SIGUSR2)
        new = pid_after(t.pid)
        gone = new and wait_for(lambda: t.poll() is not None, True, 10)
        check("binary upgrade to an admin_socket outside the old rules: the new titer, with no rules inherited, makes "
              "the socket and serves, the old one ends", gone and os.path.exists(f"{OUT}/ctl.sock") and who(9500) == A,
              (new, err_text()[-400:]))
        if new:
            os.kill(new, signal.SIGTERM)
            wait_for(lambda: netlab.alive(new), False, 10)
            if netlab.alive(new):
                os.kill(new, signal.SIGKILL)
        stop(t)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    skip("landlock yes/no across an upgrade: a program started by an upgrade reads a file outside the rules or not",
         "no program inherits the sandbox through the upgrade: the supervisor starts the new titer outside capability "
         "mode (the rules of landlock are the sandbox helper's, made by each titer for itself)" if FREEBSD else
         "no program inherits the sandbox through the upgrade: the supervisor starts the new titer, which unveils for "
         "itself (the unveiled paths are not inherited through exec)")
    TITER = real
elif cc3.returncode != 0:
    skip("landlock across a binary upgrade", f"no C compiler for the helper ({cc3.stderr.strip()[:80]})")
else:
    real = TITER
    TITER = SCBIN
    shutil.copy(real, SCBIN + ".new")
    os.replace(SCBIN + ".new", SCBIN)
    t, rc = run_titer(UPCONF + f"access_log {ALOG}\n", f"listener r -> upstream {A}\n")
    if t:
        t.send_signal(signal.SIGUSR2)
        new = pid_after(t.pid)
        gone = new and wait_for(lambda: t.poll() is not None, True, 10)
        after = err_text().split("upgrade: starting")[-1]
        check("binary upgrade: the new titer adds its own rules to the inherited ones and serves",
              gone and len(LL_LINE.findall(err_text())) == 2 and LL_LINE.search(after) and who(9500) == A,
              err_text()[-400:])
        if new:
            os.kill(new, signal.SIGTERM)
            check("... SIGTERM: the new titer stops within 10 s",
                  wait_for(lambda: os.path.exists(f"/proc/{new}"), False, 10) is False)
            if os.path.exists(f"/proc/{new}"):
                os.kill(new, signal.SIGKILL)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    # a new configuration whose admin socket is outside the rules: the new titer cannot create it
    t, rc = run_titer(UPCONF, f"listener r -> upstream {A}\n")
    if t:
        text = open(CONF).read().replace(f"admin_socket {CTL}", f"admin_socket {OUT}/ctl.sock")
        open(CONF, "w").write(text)
        t.send_signal(signal.SIGUSR2)
        want = "upgrade: the new titer exited with status 1 (its messages are above); this titer goes on"
        got = wait_for(lambda: want in err_text(), True, 10)
        check("binary upgrade to an admin_socket outside the rules: the new titer stops with the reason, the old "
              "one goes on serving", got and f"admin_socket {OUT}/ctl.sock: Permission denied (titer.conf(5) "
              "landlock: outside the file system rules" in err_text() and t.poll() is None and who(9500) == A,
              err_text()[-400:])
        stop(t)
    else:
        check("titer starts for an upgrade", False, (rc, err_text()))
    for mode in ("yes", "no"):
        shutil.copy(real, SCBIN + ".new")
        os.replace(SCBIN + ".new", SCBIN)
        t, rc = run_titer(UPCONF + f"landlock {mode}\n", f"listener r -> upstream {A}\n")
        if not t:
            check(f"landlock {mode}: titer starts", False, (rc, err_text()))
            continue
        ran = CONF + ".ran"
        if os.path.exists(ran):
            os.unlink(ran)
        shutil.copy(READER, SCBIN + ".new")
        os.replace(SCBIN + ".new", SCBIN)
        t.send_signal(signal.SIGUSR2)
        want = "upgrade: the new titer exited with status 3 (its messages are above); this titer goes on"
        got = wait_for(lambda: want in err_text(), True, 10)
        res = open(ran).read().strip().split("\n") if os.path.exists(ran) else [None, None]
        check(f"landlock {mode}: a program started by an upgrade " +
              ("cannot read a file outside the rules (EACCES)" if mode == "yes" else "reads the same file"),
              got and res[0] == ("Permission denied" if mode == "yes" else "read"), (res, err_text()[-400:]))
        check("... it reads the local port range, which the new titer splits among its workers",
              len(res) == 2 and re.fullmatch(r"\d+\s+\d+", res[1] or "") is not None, res)
        check("... the old titer goes on serving", t.poll() is None and who(9500) == A)
        stop(t)
    TITER = real

# ---- systemd: the test is the service manager ---------------------------------------------------
NOTIFY = os.path.join(work, "notify.sock")
nsock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
nsock.bind(NOTIFY)
os.chmod(NOTIFY, 0o600)                         # root's: a switched titer reaches it only if connected before


def notes(seconds):
    """The notifications that arrive within seconds."""
    out, end = [], time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if select.select([nsock], [], [], left)[0]:
            out.append(nsock.recv(4096).decode())
    return out


def note(want, timeout=5.0):
    """Waits for the notification want; returns those before it, or None if it did not come."""
    seen, end = [], time.monotonic() + timeout
    while (left := end - time.monotonic()) > 0:
        if not select.select([nsock], [], [], left)[0]:
            break
        m = nsock.recv(4096).decode()
        if m == want:
            return seen
        seen.append(m)
    return None


def listening(addr, port, kind=socket.SOCK_STREAM, listen=True, opts=()):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for level, name, v in opts:
        s.setsockopt(level, name, v)
    s.bind((addr, port))
    if listen:
        s.listen(64)
    return s


SD_EXEC = r"""
import os, sys
pid, n, high = sys.argv[1], sys.argv[2], [int(x) for x in sys.argv[3].split(",") if x]
for i, h in enumerate(high):                  # the sockets as descriptors 3 and up
    os.dup2(h, 3 + i)
for h in high:
    os.close(h)
if n != "-":
    os.environ.update(LISTEN_PID=str(os.getpid()) if pid == "$$" else pid, LISTEN_FDS=n, LISTEN_FDNAMES="x")
os.execvp(sys.argv[4], sys.argv[4:])
"""


def run_sd(conf, rules, socks=(), env=None, pid="$$", fds=None):
    """Starts titer as systemd would: the sockets as descriptors 3 and up, LISTEN_PID (its pid
    unless pid is given) and LISTEN_FDS; returns the process (it may have stopped already)."""
    open(RULES, "w").write(rules)
    open(CONF, "w").write(conf + f"rules {RULES}\nhealth_check off\nworkers 2\n")
    open(ERR, "w").close()
    high = []
    for i, k in enumerate(socks):                   # out of the way of 3, 4, ... in this process
        os.dup2(k.fileno(), 200 + i)
        high.append(200 + i)
    redir = " ".join(f"{3 + i}<&{h} {h}<&-" for i, h in enumerate(high))
    script = (f"export LISTEN_PID={pid} LISTEN_FDS={len(socks) if fds is None else fds} LISTEN_FDNAMES=x; "
              if socks or fds is not None else "") + f'exec "$@" {redir}'
    while select.select([nsock], [], [], 0)[0]:     # nothing left from an earlier titer
        nsock.recv(4096)
    if BSD:        # the shell of the BSDs takes no descriptor number above 9 in a redirection: a launcher of its own
        launch = [*JX, sys.executable, "-I", "-c", SD_EXEC, pid, "-" if not (socks or fds is not None) else
                  str(len(socks) if fds is None else fds), ",".join(map(str, high)), TITER, "-c", CONF]
    else:
        launch = ["bash", "-c", script, "bash", TITER, "-c", CONF]
    p = lab.start(None, *launch, stderr=open(ERR, "a"), pass_fds=high,
                  env={**os.environ, "NOTIFY_SOCKET": NOTIFY, **(env or {})})
    for h in high:
        os.close(h)
    return p


def local_who(port, addr="10.1.0.1"):
    """Who answers a connection to titer from this namespace (the server's "who am I" line)."""
    try:
        with socket.create_connection((addr, port), timeout=10) as k:
            k.sendall(b"x")
            return k.makefile().readline().strip() or None
    except OSError as e:
        return f"{type(e).__name__}: {e}"


def bound_sockets():
    """The listening TCP sockets of the router's network that are bound to 10.1.0.1, one per line, as "10.1.0.1:PORT "
    (ss's own text on Linux; netstat on FreeBSD and OpenBSD)"""
    if BSD:
        out = netlab.sh("netstat", "-an", "-p", "tcp").stdout
        return "".join(f"{l.split()[3].rsplit('.', 1)[0]}:{l.split()[3].rsplit('.', 1)[1]} \n"
                       for l in out.splitlines() if l.startswith("tcp") and "LISTEN" in l and
                       l.split()[3].startswith("10.1.0.1."))
    return netlab.sh("ss", "-Hltn", "src", "10.1.0.1", check=False).stdout


def socket_copies(pid, k):
    """How many descriptors of process pid are the socket k."""
    if OPENBSD:                                   # fstat -p: USER CMD PID FD internet stream tcp 0xPCB LOCAL [rtable N]
        a, port = k.getsockname()
        n = 0
        for l in netlab.sh("fstat", "-p", str(pid)).stdout.splitlines()[1:]:
            f = l.split()
            n += len(f) >= 9 and f[3].rstrip("*").isdigit() and f[4:7] == ["internet", "stream", "tcp"] and \
                f[8] == f"{a}:{port}" and f[9:10] in ([], ["rtable"])    # a listening socket: no peer after its address
        return n
    if FREEBSD:                                   # procstat -f: PID COMM FD T V FLAGS REF OFFSET PRO NAME
        a, port = k.getsockname()
        n = 0
        for l in netlab.procstat("-f", pid, check=True).stdout.splitlines():
            f = l.split()
            n += len(f) > 11 and f[3] == "s" and f[8] == "TCP" and f[11] == f"{a}:{port}"      # NAME: QUEUES LOCAL FOREIGN
        return n
    want = f"socket:[{os.fstat(k.fileno()).st_ino}]"
    n = 0
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            n += os.readlink(f"/proc/{pid}/fd/{fd}") == want
        except OSError:
            pass
    return n


libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
PTRACE_DETACH, PTRACE_SEIZE, PTRACE_INTERRUPT, WALL = 17, 0x4206, 0x4207, 0x40000000


PT_ATTACH, PT_DETACH = 10, 11            # FreeBSD
PTRACE_ERRNO = [0]


def freeze_threads(pid):
    """Stops every thread of pid but the main one (ptrace); returns them, or None if ptrace fails. FreeBSD: titer turns
    tracing of itself off (procctl(2) PROC_TRACE_CTL, which a root in a jail cannot pass over), so the attach to it fails:
    PTRACE_ERRNO holds why; an attach that succeeds is undone and counts as no refusal."""
    if FREEBSD:
        libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        if libc.ptrace(PT_ATTACH, pid, None, 0) == 0:
            os.waitpid(pid, os.WUNTRACED)
            libc.ptrace(PT_DETACH, pid, None, 0)
            PTRACE_ERRNO[0] = 0
        else:
            PTRACE_ERRNO[0] = ctypes.get_errno()
        return None
    tids = [int(t) for t in os.listdir(f"/proc/{pid}/task") if int(t) != pid]
    for t in tids:
        if libc.ptrace(PTRACE_SEIZE, t, None, None) != 0 or libc.ptrace(PTRACE_INTERRUPT, t, None, None) != 0:
            return None
        os.waitpid(t, WALL)
    return tids


def thaw_threads(tids):
    for t in tids:
        libc.ptrace(PTRACE_DETACH, t, None, None)


R = f"listener r -> upstream {A}\n"
# ---- notifications ---------------------------------------------------------------------------------
p = run_sd(BASE, R, env=dict(WATCHDOG_USEC="400000"))
before = note("READY=1")
check("READY=1 is the first notification", before == [], (before, err_text()[-300:]))
check("... and connections are served as soon as it came", local_who(9500) == A)
got = notes(1.0)
check("WATCHDOG_USEC=400000: WATCHDOG=1 about every 200 ms (3 to 7 in 1 s), nothing else",
      3 <= len(got) <= 7 and set(got) == {"WATCHDOG=1"}, got)
tids = None if OPENBSD else freeze_threads(p.pid)
if OPENBSD:
    skip("the watchdog stops while a worker is stuck", "OpenBSD stops a whole process, not one thread of it (ptrace(2) "
         "PT_ATTACH, SIGSTOP): the main thread, which sends the pings, would stop too, and the check would pass whether "
         "or not the workers' progress counts")
elif tids is None and FREEBSD:
    import errno
    check("a thread of titer cannot be stopped from outside: ptrace of it is refused (tracing turned off, "
          "PROC_TRACE_CTL)", PTRACE_ERRNO[0] == errno.EPERM, PTRACE_ERRNO)
    skip("the watchdog stops while a worker is stuck", "no worker can be stopped from outside: the check before shows "
         "titer refusing every ptrace attach (FreeBSD has no other way to stop one thread of a process)")
elif tids is None:
    skip("the watchdog stops while a worker is stuck", f"ptrace: {os.strerror(ctypes.get_errno())}")
else:
    notes(0.3)                                  # a ping answered just before the freeze
    got = notes(0.8)
    thaw_threads(tids)
    check("while the workers are stopped (ptrace), no WATCHDOG=1 for 0.8 s: systemd would restart titer",
          got == [], got)
    check("... once they run again, WATCHDOG=1 comes again", note("WATCHDOG=1", 2.0) is not None)
p.send_signal(signal.SIGTERM)
check("SIGTERM: STOPPING=1, then titer stops with exit status 0",
      note("STOPPING=1") is not None and p.wait(5) == 0, err_text()[-300:])

for name, env in (("WATCHDOG_PID of another process", dict(WATCHDOG_USEC="400000", WATCHDOG_PID="1")),
                  ("no WATCHDOG_USEC", {}), ("WATCHDOG_USEC=0", dict(WATCHDOG_USEC="0"))):
    p = run_sd(BASE, R, env=env)
    ok = note("READY=1") == []
    got = notes(0.6)
    check(f"{name}: READY=1 and no WATCHDOG=1", ok and got == [], (got, err_text()[-300:]))
    stop(p)

ABSTRACT = f"titer-test-{os.getpid()}"
if BSD:
    # no abstract unix sockets: a name that starts with @ is no address, and titer says so
    p = run_sd(BASE, R, env=dict(NOTIFY_SOCKET="@" + ABSTRACT))
    check("a NOTIFY_SOCKET @name is no socket on " + ("FreeBSD" if FREEBSD else "OpenBSD") + " (no abstract unix "
          "sockets): logged, and titer runs without notifications", wait_for(lambda: local_who(9500), A) == A and
          f"titer[warn]: NOTIFY_SOCKET @{ABSTRACT}: " in err_text() and
          "systemd gets no notifications\n" in err_text(), err_text()[-300:])
    stop(p)
else:
    asock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    asock.bind("\0" + ABSTRACT)
    p = run_sd(BASE, R, env=dict(NOTIFY_SOCKET="@" + ABSTRACT))
    r = select.select([asock], [], [], 5)[0]
    check("an abstract NOTIFY_SOCKET (@name) gets READY=1", r and asock.recv(4096) == b"READY=1")
    stop(p)
    asock.close()

p = run_sd(BASE, R, env=dict(NOTIFY_SOCKET=os.path.join(work, "nosuch.sock")))
check("an unreachable NOTIFY_SOCKET is logged and titer runs without notifications",
      wait_for(lambda: local_who(9500), A) == A and f"titer[warn]: NOTIFY_SOCKET {work}/nosuch.sock: No such file "
      "or directory; systemd gets no notifications\n" in err_text(), err_text()[-300:])
stop(p)

SUN_PATH = 104 if OPENBSD else 108            # the size of sun_path of struct sockaddr_un
for name, path in (("a relative NOTIFY_SOCKET", "notify.sock"),
                   (f"a NOTIFY_SOCKET of {SUN_PATH} bytes (no room for the 0 of a path)", "/" + "x" * (SUN_PATH - 1))):
    p = run_sd(BASE, R, env=dict(NOTIFY_SOCKET=path))
    check(f"{name} is logged as no socket path, and titer runs", wait_for(lambda: local_who(9500), A) == A and
          f"titer[warn]: NOTIFY_SOCKET {path}: not a socket path; systemd gets no notifications\n" in err_text() and
          err_text().count("NOTIFY_SOCKET") == 1,
          err_text()[-300:])
    stop(p)

p = run_sd(BASE + f"admin_socket {CTL}\n", R)
note("READY=1")
ctl = os.path.join(work, "titerctl")
if not os.path.exists(ctl):
    os.symlink(TITER, ctl)
subprocess.run(JX + [ctl, "-s", CTL, "drain"], capture_output=True, timeout=10)
check("titerctl drain: STOPPING=1, and titer exits with status 0 (Restart=always starts it again)",
      note("STOPPING=1") is not None and p.wait(5) == 0, err_text()[-300:])

if MORE:
    p = run_sd(BASE + "user titer\n", R, env=dict(WATCHDOG_USEC="400000",
                                                  ASAN_OPTIONS=os.environ.get("ASAN_OPTIONS", "") + ":detect_leaks=0"))
    ok = note("READY=1") == []
    check("user titer: READY=1 and WATCHDOG=1 reach a socket only root may use (connected before the switch)",
          ok and "WATCHDOG=1" in notes(0.5) and status(p)["Uid"] == [UID1000] * IDS, err_text()[-300:])
    stop(p)

# ---- socket activation -----------------------------------------------------------------------------
s1 = listening("10.1.0.1", 9500)
TWO = BASE + "listen 10.1.0.1:9501 reverse name=r2\n"
R2 = R + f"listener r2 -> upstream {A}\n"
p = run_sd(TWO, R2, [s1])
ok = note("READY=1") == []
check("socket activation: titer starts with the socket for one listener and opens the other itself",
      ok and local_who(9500) == A and local_who(9501) == A, err_text()[-300:])
check("... the handed over socket is logged",
      "titer[info]: listen 10.1.0.1:9500: the socket from systemd\n" in err_text(), err_text()[-300:])
ss = bound_sockets()
if OPENBSD:
    # SO_REUSEPORT does not spread connections over sockets of a port there: every listener has one socket, which every
    # worker waits on (copies of its descriptor)
    check("... both workers share it (one listening socket on 9500), the other listener's one socket is shared too "
          "(no SO_REUSEPORT split)", ss.count("10.1.0.1:9500 ") == 1 and ss.count("10.1.0.1:9501 ") == 1, ss)
else:
    check("... both workers share it (one listening socket on 9500), the other listener has one per worker",
          ss.count("10.1.0.1:9500 ") == 1 and ss.count("10.1.0.1:9501 ") == 2, ss)
check("... titer holds one copy per worker and has closed the one it got", socket_copies(p.pid, s1) == 2,
      socket_copies(p.pid, s1))
answers = [local_who(9500) for _ in range(20)]
check("... 20 connections in a row on the shared socket are all served", answers == [A] * 20, answers)
stop(p)

# drain: the workers stop accepting, the socket stays with systemd, a connection made meanwhile
# waits in its queue and is served by the next titer
p = run_sd(TWO + f"admin_socket {CTL}\n", R2, [s1])
note("READY=1")
held = socket.create_connection(("10.1.0.1", 9500), timeout=10)
held.sendall(b"x")
check("drain with a socket from systemd: an open connection keeps titer running", held.makefile().readline().strip() == A)
subprocess.run(JX + [ctl, "-s", CTL, "drain"], capture_output=True, timeout=10)
note("STOPPING=1")
queued = socket.create_connection(("10.1.0.1", 9500), timeout=10)
queued.sendall(b"x")
queued.settimeout(10)
time.sleep(0.3)                                 # a worker that still watched the socket would spin now
check("... a connection made while titer drains waits in the socket's queue; no worker accepts it",
      p.poll() is None and "accept:" not in err_text() and select.select([queued], [], [], 0)[0] == [],
      err_text()[-300:])
held.close()
check("... titer exits with status 0 when the open connection has ended", p.wait(5) == 0, err_text()[-300:])
p = run_sd(TWO, R2, [s1])
note("READY=1")
check("... and the next titer serves the queued connection: none is refused during the restart",
      queued.makefile().readline().strip() == A)
queued.close()
stop(p)

# what a socket from systemd must be
u = listening("10.1.0.1", 9500, socket.SOCK_DGRAM, listen=False)
t = listening("10.1.0.1", 9502, listen=False)
s9 = listening("10.1.0.1", 9599)
try:
    d6 = listening("::", 9503, opts=[(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)])
except OSError as e:
    if not OPENBSD:
        raise
    d6 = None                                    # OpenBSD: every IPv6 socket is IPv6-only, none can be dual-stack
    D6_WHY = f"OpenBSD has no dual-stack socket: IPV6_V6ONLY 0 is refused ({e.strerror})"
o6 = listening("::", 9504, opts=[(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)])
tp0 = listening("0.0.0.0", 9443)
IP_TRANSPARENT = 19
# FreeBSD and OpenBSD have no transparent sockets (pf's rdr-to and divert-to deliver to a plain one): the socket for a
# tproxy listener is plain
tp1 = listening("0.0.0.0", 9444, opts=[] if BSD else [(socket.SOL_IP, IP_TRANSPARENT, 1)])
other4 = listening("10.2.0.10", 9500)            # the port of a listener, another address
other6 = listening("fd01::1", 9506)
port6 = listening("::", 9505, opts=[(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)])
ux = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ux.bind(os.path.join(work, "stream.sock"))
ux.listen(4)
for name, conf, socks, want, extra in (
        ("a datagram socket", BASE, [u], "socket 3 from systemd is not a listening TCP socket", {}),
        ("a TCP socket that does not listen", BASE + "listen 10.1.0.1:9502 reverse\n", [s1, t],
         "socket 4 from systemd is not a listening TCP socket", {}),
        ("a listening unix socket", BASE, [ux], "socket 3 from systemd is not a listening TCP socket", {}),
        ("a socket on the address of a listener, another port", BASE, [s9],
         "socket 10.1.0.1:9599 from systemd matches no listen directive", {}),
        ("a socket on the port of a listener, another address", BASE, [other4],
         "socket 10.2.0.10:9500 from systemd matches no listen directive", {}),
        ("an IPv6 socket on the port of a listener, another address", BASE + "listen [::]:9506 reverse\n",
         [other6], "socket [fd01::1]:9506 from systemd matches no listen directive", {}),
        ("an IPv6 socket on the address of a listener, another port", BASE + "listen [::]:9504 reverse\n",
         [port6], "socket [::]:9505 from systemd matches no listen directive", {}),
        ("the same address twice", BASE, [s1, s1], "socket 10.1.0.1:9500 from systemd matches no listen directive",
         {}),
        ("an IPv6-only socket for *:PORT", BASE + "listen *:9504 reverse\n", [o6],
         "socket [::]:9504 from systemd: it is IPv6-only, the listener is for IPv4 and IPv6 (BindIPv6Only=both)", {}),
        *(() if d6 is None else (
         ("an IPv4 and IPv6 socket for [::]:PORT", BASE + "listen [::]:9503 reverse\n", [d6],
          "socket [::]:9503 from systemd: it is for IPv4 and IPv6, the listener is IPv6-only "
          "(BindIPv6Only=ipv6-only)", {}),)),
        *(() if BSD else (
         ("a socket that is not transparent for a tproxy listener", BASE + "listen 0.0.0.0:9443 tproxy\n", [tp0],
          "socket 0.0.0.0:9443 from systemd: a tproxy listener needs a transparent socket (Transparent=yes)", {}),)),
        ("LISTEN_FDS that is not a number", BASE, [s1], "LISTEN_FDS=x2 from systemd is not a number of sockets",
         dict(fds="x2"))):
    p = run_sd(conf, R, socks, **extra)
    rc = p.wait(10)
    check(f"socket activation refuses {name}", rc == 1 and err_text().endswith(f"\ntiter: {want}\n" if len(socks) > 1
          else f"titer: {want}\n") and err_text().count("\n") == len(socks), (rc, err_text()))
if d6 is None:
    skip("socket activation refuses an IPv4 and IPv6 socket for [::]:PORT", D6_WHY)
    skip("socket activation takes a dual-stack socket for *:PORT", D6_WHY)
for name, conf, socks, port, addr in (
        *(() if d6 is None else (
         ("a dual-stack socket for *:PORT", BASE + "listen *:9503 reverse name=d\n", [d6], 9503, "10.1.0.1"),)),
        ("an IPv6-only socket for [::]:PORT", BASE + "listen [::]:9504 reverse name=d\n", [o6], 9504, "fd01::1"),
        ("a " + ("plain" if BSD else "transparent") + " socket for a tproxy listener",
         BASE + "listen 0.0.0.0:9444 tproxy\n", [tp1], None, None)) + ((
        ("a socket for a tproxy listener with a quic listener (UDP) on the same address before it",
         BASE + "listen 0.0.0.0:9444 quic\nlisten 0.0.0.0:9444 tproxy\n", [tp1], None, None),)
        if "quic" in FEATURES else ()):
    p = run_sd(conf, R + f"listener d -> upstream {A}\n", [s1] + socks)
    ok = note("READY=1") == []
    check(f"socket activation takes {name}", ok and (port is None or local_who(port, addr) == A), err_text()[-300:])
    stop(p)
s1.close()
MANY = BASE + "".join(f"listen 10.1.0.1:{9600 + i} reverse\n" for i in range(31))   # 32, the most there may be
last = listening("10.1.0.1", 9630)
p = run_sd(MANY, R + f"* -> upstream {A}\n", [last])
check("the most listeners (32), the last one from systemd: titer starts and serves both kinds",
      note("READY=1") == [] and local_who(9630) == A and local_who(9600) == A, err_text()[-300:])
stop(p)
last.close()
p = run_sd(BASE, R, [s9], pid="1")
check("sockets for another process (LISTEN_PID) are ignored: titer opens its own",
      note("READY=1") == [] and local_who(9500) == A and "from systemd" not in err_text(), err_text()[-300:])
stop(p)
for k in (u, t, s9, d6, o6, tp0, tp1, other4, other6, port6, ux):
    if k:
        k.close()

# ---- socket activation with dns and quic listeners: they open their own sockets ---------------------
if DNS:
    sa = listening("10.1.0.1", 9500)
    p = run_sd(BASE + DNS_LISTEN, R + DNS_RULE, [sa])
    ok = note("READY=1") == []
    got = (local_who(9500), dns_ask("udp"), dns_ask("tcp"))
    check("socket activation with a dns listener in titer.conf: the reverse listener takes the socket from systemd, "
          "the dns listener opens its own UDP and TCP sockets and answers",
          ok and got == (A, "10.1.0.1", "10.1.0.1") and err_text().count("from systemd") == 1 and
          "titer[info]: listen 10.1.0.1:9500: the socket from systemd\n" in err_text(), (got, err_text()[-300:]))
    stop(p)
    sa.close()
    du = listening("10.1.0.1", 53, socket.SOCK_DGRAM, listen=False)
    dt = listening("10.1.0.1", 53)
    cases = [("a UDP socket at a dns listener's address", BASE + DNS_LISTEN, R + DNS_RULE, [du],
              "socket 3 from systemd is not a listening TCP socket"),
             ("a TCP socket at a dns listener's address", BASE + DNS_LISTEN, R + DNS_RULE, [dt],
              "socket 10.1.0.1:53 from systemd: a dns listener opens its own sockets (dns and quic listeners take "
              "none from systemd socket activation)")]
    qt = None
    if "quic" in FEATURES:
        qt = listening("0.0.0.0", 9445)
        cases.append(("a TCP socket at a quic listener's address (no tproxy listener there)",
                      BASE + "listen 0.0.0.0:9445 quic\n", R, [qt],
                      "socket 0.0.0.0:9445 from systemd: a quic listener opens its own sockets (dns and quic "
                      "listeners take none from systemd socket activation)"))
    for name, conf, rules, socks, want in cases:
        p = run_sd(conf, rules, socks)
        rc = p.wait(10)
        check(f"socket activation refuses {name}, and says why", rc == 1 and err_text() == f"titer: {want}\n",
              (rc, err_text()))
    for k in (du, dt, qt):
        if k:
            k.close()

lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
