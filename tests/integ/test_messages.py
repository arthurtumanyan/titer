#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Messages the handbook quotes, made for real and compared with the chapter's words:
titerctl's error for a socket it may not use, titer's for a control socket on a read-only file
system, the access log's `unknown` protocol, curl's errors for a 407 to CONNECT and a SOCKS listener with logins, the
open-proxy refusal of `titer -t`, the line of a reload by a changed rules file. Each check needs the quoted words in
the chapter and in the run's output (paths of the run put back to the chapter's). On loopback, one titer at a time.

usage: tests/integ/test_messages.py [path/to/titer]
proves: F-HANDBOOK
"""
import os, re, socket, subprocess, sys, tempfile, time
from ports import free_port                     # tests/integ/ports.py

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
HB = os.path.join(ROOT, "docs", "handbook")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-1500:]}", flush=True)


def chapter(n):
    return next(open(os.path.join(HB, f)).read() for f in os.listdir(HB) if f.startswith(n + "-"))


def claim(ch, words, out, what):
    check(f"chapter {ch}: {what}: {words!r}", words in chapter(ch) and words in out, (words in chapter(ch), out[-800:]))


def sh(*cmd, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=30, **kw)


W = tempfile.mkdtemp(prefix="titer-messages-")
procs = []


def start(conf, name="t"):
    open(f"{W}/{name}.conf", "w").write(conf)
    p = subprocess.Popen([TITER, "-c", f"{W}/{name}.conf"], stderr=open(f"{W}/{name}.err", "w"))
    procs.append(p)
    end = time.time() + 10
    while "started" not in open(f"{W}/{name}.err").read() and time.time() < end and p.poll() is None:
        time.sleep(0.05)
    return p


try:
    # titerctl: a socket it may not use (a socket of mode 000), the path put back to the chapter's
    os.makedirs(f"{W}/run")
    PA = free_port()
    p = start(f"listen 127.0.0.1:{PA} proxy\ndefault allow\nadmin_socket {W}/run/titer.sock\naccess_log {W}/access.log\n")
    os.chmod(f"{W}/run/titer.sock", 0)
    r = subprocess.run(["titerctl", "-s", f"{W}/run/titer.sock", "stats"], executable=TITER, capture_output=True,
                       text=True, timeout=30)          # titerctl is titer under that name
    out = r.stderr.replace(f"{W}/run/titer.sock", "/run/titer/titer.sock")
    claim("27", "titerctl: /run/titer/titer.sock: Permission denied (is titer running with admin_socket /run/titer/titer.sock?)",
          out, "titerctl without the right to the socket")
    os.chmod(f"{W}/run/titer.sock", 0o600)
    # the access log's protocol of a connection without a hello titer knows: unknown
    with socket.create_connection(("127.0.0.1", PA)) as c:
        c.sendall(b"\x00\x01\x02\x03 not a request\r\n\r\n")
        c.settimeout(5)
        try:
            c.recv(4096)
        except OSError:
            pass
    time.sleep(0.5)
    log = open(f"{W}/access.log").read() if os.path.exists(f"{W}/access.log") else ""
    check("chapter 3: the access log's protocol: `tls`, `http` or `unknown` (a connection that is neither)",
          "| protocol | `tls`, `http` or `unknown` |" in chapter("03") and re.search(r" - unknown rule=0 ", log) is not None, log)
    # curl and a 407 to CONNECT; a SOCKS listener with logins
    p.kill()
    open(f"{W}/users", "w").write("alice:alice-secret-1\n")
    os.chmod(f"{W}/users", 0o600)
    PS = free_port()
    start(f"listen 127.0.0.1:{PA} proxy\nlisten 127.0.0.1:{PS} socks\nproxy_users {W}/users\ndefault allow\n", "u")
    r = sh("curl", "-sS", "-o", "/dev/null", "-x", f"http://127.0.0.1:{PA}", "https://www.example.com/")
    # curl names a refused CONNECT 56 before and 7 in newer versions (8.24): the one printed, named in the chapter
    claim("04", "(7) CONNECT tunnel failed, response 407" if "(7) CONNECT" in r.stderr else
          "(56) CONNECT tunnel failed, response 407", r.stderr, "curl without a login")
    r = sh("curl", "-sS", "-o", "/dev/null", "-x", f"socks5h://127.0.0.1:{PS}", "http://www.example.com/")
    claim("05", "(97) No authentication method was acceptable.", r.stderr, "curl against a socks listener with logins")
    # titer -t: a proxy listener on all addresses without logins
    open(f"{W}/open.conf", "w").write(f"listen 0.0.0.0:{free_port()} proxy\ndefault allow\n")
    r = sh(TITER, "-t", "-c", f"{W}/open.conf")
    claim("04", "a proxy or socks listener on a public address (or all addresses) without proxy_users would be an open proxy",
          r.stdout + r.stderr, "titer -t refuses an open proxy")
    # admin_socket on a read-only file system (the emptyDir missing under readOnlyRootFilesystem)
    os.makedirs(f"{W}/ro")
    open(f"{W}/ro.conf", "w").write(f"listen 127.0.0.1:{free_port()} proxy\ndefault allow\nadmin_socket {W}/ro/titer.sock\n")
    if sys.platform.startswith("linux"):
        r = sh("unshare", "-rm", "sh", "-c", f'mount --bind "{W}/ro" "{W}/ro" && mount -o remount,bind,ro "{W}/ro" && '
               f'exec "{TITER}" -c "{W}/ro.conf"')
    elif sys.platform.startswith("freebsd") and (os.geteuid() == 0 or
                                                 sh("sysctl", "-n", "vfs.usermount").stdout.strip() == "1"):
        # FreeBSD: an empty directory mounted read-only on it (nullfs; a user may mount on a directory of its own with
        # vfs.usermount 1; a directory over itself is refused), taken away again
        os.makedirs(f"{W}/ro-src")
        m = sh("mount_nullfs", "-o", "ro", f"{W}/ro-src", f"{W}/ro")
        try:
            r = sh(TITER, "-c", f"{W}/ro.conf") if m.returncode == 0 else None
        finally:
            if m.returncode == 0:
                sh("umount", f"{W}/ro")
        if r is None:
            check("chapter 19: a read-only directory for the admin socket (mount_nullfs)", False, m.stderr)
    else:
        r = None
        print("skip 28: a read-only directory of the admin socket needs a mount namespace (Linux) or nullfs (FreeBSD: "
              "root, or vfs.usermount 1)")
    if r is not None:
        claim("28", "titer: admin_socket /run/titer/titer.sock: Read-only file system",
              r.stderr.replace(f"{W}/ro/titer.sock", "/run/titer/titer.sock"), "titer's start with a read-only /run/titer")
    # a reload by a changed rules file: the line with the rules and the lists
    open(f"{W}/rules.conf", "w").write("* -> allow\n")
    start(f"listen 127.0.0.1:{free_port()} proxy\nrules {W}/rules.conf\ndefault allow\n", "r")
    open(f"{W}/rules.conf", "w").write("host a.example -> deny\n* -> allow\n")
    end, err = time.time() + 10, ""
    while time.time() < end and "rules reloaded" not in err:
        err = open(f"{W}/r.err").read()
        time.sleep(0.1)
    m = re.search(r"titer\[info\]: rules reloaded \(a source changed\): \d+ rule\(s\), \d+ list\(s\) with \d+ name\(s\)", err)
    check("chapter 13: the reload line's words: `rules reloaded (a source changed): N rule(s), N list(s) with N name(s)`",
          m is not None and re.search(r"rules reloaded \(a source changed\): \d+ rule\(s\), \d+ list\(s\) with \d+ name\(s\)",
                                      chapter("13")) is not None, err[-600:])
finally:
    for p in procs:
        p.kill()

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
