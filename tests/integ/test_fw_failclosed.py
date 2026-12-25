#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The start of a service whose configuration holds another error, with `firewall yes`: fail closed.

The ExecStartPre= lines of packaging/systemd/titer.service run as systemd runs them, in the order of the unit, each
until one fails, as root in unprivileged network namespaces (tests/sysroot.sh's tmpfs for the trust of titer.conf)
with a router between a client and a server (netlab.py). The configuration holds a transparent listener on port 299
with `firewall yes` and a list whose file does not exist: titer system apply --start accepts it (the firewall
directives are consistent), titer -t refuses it. Checked, by what the client and the server observe:
  - the apply runs before the check and loads the redirect of ports 80 and 443 to port 299;
  - the check fails, the start ends there, titer does not run, nothing listens on port 299;
  - a client's connection to port 80 of the server is refused at once and the server sees no connection: the
    traffic is refused, never passed around titer;
  - titer system undo takes the table back, and the same connection then reaches the server (the refusal was the
    redirect's, not a server that was down).
The unit file is read from packaging/systemd/titer.service (TITER_UNIT names another one, for the unit of an earlier
release, which ran the check first and loaded no firewall for such a configuration).

usage: tests/integ/test_fw_failclosed.py [path/to/titer]     (exit 77 = skipped; Linux only)
proves: F-SYSCHANGE
"""
import atexit, os, re, shlex, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

if not netlab.LINUX:
    print("SKIP: Linux only (the start order of the BSD rc scripts is tests/openbsd and tests/freebsd)")
    sys.exit(77)
netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
args = sys.argv[1:]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
UNIT = os.environ.get("TITER_UNIT") or os.path.join(ROOT, "packaging", "systemd", "titer.service")
if " firewall" not in subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout:
    print("SKIP: titer without the feature firewall")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-fwc-", dir=os.environ.get("TITER_TEST_TMP"))
sysroot = work + ".root"
os.mkdir(sysroot)
atexit.register(lambda: (subprocess.run(["umount", "-R", sysroot], capture_output=True),
                         shutil.rmtree(sysroot, ignore_errors=True), shutil.rmtree(work, ignore_errors=True)))
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)


def wait_for(cond, bound, step=0.05):
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() > end:
            return v
        time.sleep(step)


lab = netlab.Lab("")
SERVER = r'''
import socket, sys
log = open(sys.argv[1], "a", buffering=1)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.2.0.2", 80))
s.listen(16)
print("ready", flush=True)
while True:
    c, peer = s.accept()
    log.write(f"conn {peer[0]}\n")
    c.recv(4096)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n")
    c.close()
'''
GET = r'''
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], 80), timeout=5)
    s.sendall(b"GET / HTTP/1.1\r\nHost: start.test\r\n\r\n")
    b = b""
    while True:
        d = s.recv(4096)
        if not d:
            break
        b += d
    print("answered " + b.decode(errors="replace").split("\r\n\r\n", 1)[-1].strip(), flush=True)
except ConnectionRefusedError:
    print("refused", flush=True)
except ConnectionResetError:
    print("reset", flush=True)
except OSError as e:
    print("error " + type(e).__name__, flush=True)
'''
slog = os.path.join(work, "server.log")
srv = lab.start(lab.server, sys.executable, "-I", "-c", SERVER, slog, stdout=subprocess.PIPE, text=True)
check("the server is ready", srv.stdout.readline().strip() == "ready")


def server_conns():
    try:
        with open(slog) as fh:
            return fh.read().count("conn ")
    except FileNotFoundError:
        return 0


def client_get():
    return lab.client.run(sys.executable, "-I", "-c", GET, "10.2.0.2", check=False, timeout=30).stdout.strip()


os.mkdir(os.path.join(work, "state"), 0o755)
shutil.copy(TITER, os.path.join(work, "titer"))
conf = os.path.join(work, "titer.conf")
with open(conf, "w") as fh:
    fh.write("listen 0.0.0.0:299 transparent name=lan\n"
             "admin 127.0.0.1:9681\nadmin_users none\n"
             "firewall yes\nfirewall_interfaces c0\nfirewall_ports 80 443\n"
             "list nowhere " + os.path.join(work, "no-such-list.txt") + "\n"
             "user root\ndefault allow\n")
os.chmod(conf, 0o644)
env = dict(os.environ, TITER_JOURNAL=os.path.join(work, "state", "changes.json"))


def root_run(*argv):
    """argv as root, chrooted into a tmpfs whose directories down to the work directory are root's"""
    return subprocess.run(["unshare", "--mount", "--propagation", "private", "sh", "-c",
                           'sh "$1/tests/sysroot.sh" "$2" "$3" && shift 3 && exec chroot "$R" "$@"', "sh",
                           ROOT, sysroot, work] + list(argv), env=dict(env, R=sysroot), capture_output=True,
                          text=True, timeout=60)


def table():
    r = subprocess.run(["nft", "list", "table", "inet", "titer"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


# the ExecStartPre= lines of the unit, in its order
pre = []
with open(UNIT) as fh:
    for line in fh:
        m = re.match(r"ExecStartPre=[-+!@:]*(\S.*)$", line.rstrip())
        if m:
            pre.append(shlex.split(m.group(1).replace("/usr/sbin/titer", os.path.join(work, "titer"))
                                   .replace("/etc/titer/titer.conf", conf)))
check("the unit has ExecStartPre= lines, the apply among them and a check", len(pre) >= 2 and
      any(a[1:3] == ["system", "apply"] for a in pre) and any(a[1:2] == ["-t"] for a in pre), pre)

# without the firewall the connection reaches the server (the control the refusal below is measured against)
res = client_get()
check("before the start a client's connection reaches the server", res == "answered hello" and
      wait_for(lambda: server_conns() == 1, 3), (res, server_conns()))

ran, failed_at = [], None
for argv in pre:
    r = root_run(*argv)
    kind = "apply" if argv[1:3] == ["system", "apply"] else "check" if argv[1:2] == ["-t"] else argv[1]
    ran.append((kind, r.returncode, r.stdout + r.stderr))
    if r.returncode:
        failed_at = kind
        break
kinds = [k for k, _, _ in ran]
check("the apply runs before the check, as the unit orders them", kinds[:2] == ["apply", "check"], kinds)
check("the apply (--start) succeeds although the configuration has another error", ran and ran[0][:2] == ("apply", 0),
      ran[:1])
rules = table()
check("... it loaded the redirect of ports 80 and 443 to the listener's port 299",
      re.search(r"tcp dport \{ 80, 443 \} redirect to :299", rules) is not None, rules)
check("the check fails, naming the list, and the start ends there", failed_at == "check" and
      "no-such-list.txt" in ran[-1][2], ran)
check("titer does not run: nothing listens on port 299", not netlab.listening(None, 299), subprocess.run(
    ["ss", "-ltn"], capture_output=True, text=True).stdout)
before = server_conns()
res = client_get()
check("a client's connection to port 80 of the server is refused, not answered", res in ("refused", "reset"), res)
check("... and the server saw no connection: the traffic is refused, never passed around titer",
      server_conns() == before, (before, server_conns()))
r = root_run(os.path.join(work, "titer"), "system", "undo")
check("titer system undo takes the table back", r.returncode == 0 and not table(), r.stdout + r.stderr)
res = client_get()
check("afterwards the same connection reaches the server again", res == "answered hello" and
      wait_for(lambda: server_conns() == before + 1, 3), (res, server_conns()))

print(f"test_fw_failclosed: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
