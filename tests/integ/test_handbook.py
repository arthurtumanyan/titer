#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The handbook's chapters, run as they are written, in unprivileged network namespaces (the recipes of the former
docs/COOKBOOK.md are chapters 2 to 10 now).

Documents: the chapters docs/handbook/NN-*.md in their order (TITER_HANDBOOK=04,14 runs only the chapters whose
file name starts with one of the words given). Every
`sh lab router|client|local` block of a chapter is run in file order:
  router  as root on the titer machine (the lab's router namespace),
  client  on a client of the LAN (the client namespace),
  local   as an ordinary user (uid 1) on the titer machine (needs subordinate uids; else skipped).
A plain block right after one is its expected output, compared exactly (router blocks are retried
for up to 5 s, since the access log is written when a connection ends). Each document starts from a clean
machine: titer stopped, the nftables rules, policy routes and the files of the lab's /etc/titer, /run/titer,
/var/log/titer, systemd and sysctl directories removed, so that a chapter works from its own text alone.

Where the namespace maps subordinate uids, /etc/passwd and /etc/group of the lab's mount namespace name a user titer
(a system uid this machine does not use), and blocks marked needs=user run (chapter 15: titer started as root with
`user titer`); without them such blocks are skipped. The processes of the binary under test are ended with each
document, also the new process of a binary upgrade (chapter 16), which the emulated service follows through the
chapter's pid file; `local` blocks find titer and titerctl first in their PATH, as installed.

Before the documents, the runner proves its own comparison on tests/integ/handbook-fixture.md (an HTTP proxy
set up and checked from the client): the fixture as written passes, and the same fixture with one character of its
documented output changed fails.

Only these are changed for the lab: the example addresses and the interface name (the table SUBST),
the paths under /etc/titer, /etc/systemd/system, /etc/sysctl.d, /run/titer, /var/log/titer, /var/www/titer (a
temporary directory), /usr/local/sbin (the router's) and /usr/local/bin (the client's, first in its PATH), and
`systemctl`, which does what titer.service does: its drop-ins' `ExecStartPre=+` and `ExecStopPost=+` commands (as
root), `titer -t`, `titer system apply` (as root, with the journal in the lab's /var/lib/titer, chrooted so that
every directory on the way to titer.conf is root's: tests/sysroot.sh), then titer, and
`titer system undo --stop` after its stop; for an instance titer@NAME what titer@.service does (`titer -t`, then titer with
/etc/titer/NAME.conf). With subordinate uids, `titer -t`, titer and the reload run as the unit runs them: as the user
titer (unless a drop-in says `User=root`), with the unit's and the drop-ins' capabilities, UMask=0027, the unit's
directories owned by titer, and the lab's tree read-only but for those directories and the drop-ins'
`ReadWritePaths=` (ProtectSystem=strict): a file only a root titer could read, or a write the unit forbids, fails
here as under the packaged unit. Helpers a block starts in the background are ended with the document (those
started from the lab's bin directory, and every process whose working directory lies in the lab's tree). The names the
recipes use resolve to the lab's server (an /etc/hosts bind-mounted in the lab's mount namespace),
which answers every HTTPS and HTTP request with 200, with a certificate of a lab CA the clients trust
(CURL_CA_BUNDLE); its path /ip answers with the client address it sees, /headers with the request head as it
arrived (a proxy judge), and 10.2.0.2/10.2.0.3 ports 8081 (HTTP) and 8443 (TLS) expect a PROXY protocol header
and answer with the client it names. A word `chrome` or `firefox` among the needs runs a block only when that
browser is there (Google Chrome not as a snap; Firefox from Mozilla's tarball in ~/.cache/titer/firefox-esr, or
TITER_FIREFOX): a wrapper first in the client's PATH runs it with a profile of its own, trusting the lab CA. A block marked `needs=FEATURE[,...]` runs only when the titer tested has those features;
a word `py:MODULE` among them runs it only when
the venv's python has that module, and its python3 comes first in PATH for that block.

An NDJSON collector answers at 10.2.0.6:8686 (10.2.0.7 has none). The example addresses 10.0.0.11, 10.0.0.12,
10.0.0.5 and 10.0.0.8 of
the chapters are 10.2.0.2, 10.2.0.3, 10.2.0.6 and 10.2.0.7; the client 192.168.1.20 is 10.1.0.2, and the client
namespace has a second address 10.1.0.130 (192.168.1.130, another team's network); the router has 10.1.0.10 as the
public address 203.0.113.10 of chapter 8. An HTTP/3 server on aioquic (h3peer.py, ~/.cache/titer/venv, needs
py:aioquic) answers QUIC on 10.2.0.2 and 10.2.0.3 port 443 for chapter 7.

usage: tests/integ/test_handbook.py [path/to/titer]    (exit 77 = skipped)
proves: F-COOKBOOK F-HANDBOOK
"""
import atexit, glob, os, re, shutil, signal, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

if not netlab.LINUX:
    # the runner and many chapters are Linux's (mount namespaces, /proc, nftables, ip, systemd units, setpriv); pf,
    # the rc.d scripts and titer system apply are tested by tests/freebsd and tests/openbsd
    print("SKIP: the handbook runner has no FreeBSD/OpenBSD form yet (mount namespaces, /proc, nftables, systemd)")
    sys.exit(77)

netlab.reexec_in_namespace(more_ids=True)
os.umask(0o022)         # as root's: titer refuses CA and trust files (and directories) others may write

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
AIOQUIC_PY = os.environ.get("TITER_AIOQUIC_PYTHON") or os.path.expanduser("~/.cache/titer/venv/bin/python")
MORE_IDS = os.environ.get("TITER_MORE_IDS") == "1"
W = tempfile.mkdtemp(prefix="titer-handbook-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name}\n{detail}")


SUBST = [
    ("/etc/systemd/system", f"{W}/systemd"), ("/etc/sysctl.d", f"{W}/sysctl.d"),
    ("/etc/titer-secrets", f"{W}/secrets"), ("/etc/titer", f"{W}/etc"),
    ("/run/titer", f"{W}/run"), ("/var/log/titer", f"{W}/log"),
    ("/var/lib/titer", f"{W}/lib"), ("/usr/local/sbin", f"{W}/bin"), ("/var/www/titer", f"{W}/www"),
    ("/usr/local/bin", f"{W}/clientbin"),                 # chapter 5: a check program on a client
    ("/usr/share/doc/titer/examples", os.path.join(ROOT, "examples")),   # the examples the packages install
    ("192.168.1.0/25", "10.1.0.0/25"), ("192.168.1.0/24", "10.1.0.0/24"), ("192.168.1.20", "10.1.0.2"), ("192.168.1.1", "10.1.0.1"), ("203.0.113.10", "10.1.0.10"),
    ("10.0.0.11", "10.2.0.2"), ("10.0.0.12", "10.2.0.3"), ("10.0.0.5", "10.2.0.6"), ("10.0.0.8", "10.2.0.7"), ("9.9.9.9", "10.2.0.2"),
    ('"eth1"', '"c0"'), ("-i eth1 ", "-i c0 "), ("firewall_interfaces eth1", "firewall_interfaces c0"),
    # chapter 14: the second uplink and the addresses the servers see
    ("wan2", "s2"), ("100.64.0.1", "10.3.0.2"), ("100.64.0.2", "10.3.0.1"), ("198.51.100.7", "10.2.0.1"),
    ("/tmp/big.out", f"{W}/big.out"),
    # chapter 4: the internal networks a proxy must not reach; in the lab the LAN (10.1.0.0/24) stands for
    # 192.168.0.0/16, and 10.0.0.0/8 shrinks to 10.0.0.0/16, which leaves out the lab's "internet" (10.2.0.0/24)
    ("192.168.0.0/16", "10.1.0.0/16"), ("10.0.0.0/8", "10.0.0.0/16"),
]


if not MORE_IDS:              # no user titer in the lab: titer runs as root, the browser user is uid 1
    SUBST += [("chown titer: ", ": chown titer: "), ("chown root:titer ", ": chown root:titer "),
              ('meta skuid != "titer"', "meta skuid != 0"), ("--uid-owner titer ", "--uid-owner 0 "),
              ("-o titer ", ""), ("-g titer ", ""),
              ("runuser -u titer -- ", "")]


def subst(text):
    for a, b in SUBST:
        text = text.replace(a, b)
    return text


STATE = ("etc", "secrets", "systemd", "sysctl.d", "run", "log", "lib", "www")     # what a document may change, emptied before the next
for d in STATE + ("bin",):
    os.makedirs(os.path.join(W, d))
# copies, as installed: titer runs as the user titer (as titer.service runs it), which may not reach the build's
# directory (a home directory of mode 0750: "runuser: failed to execute titer: Permission denied", and an upgrade's
# new process could not start)
shutil.copy2(TITER, os.path.join(W, "bin", "titer"))
os.symlink("titer", os.path.join(W, "bin", "titerctl"))
TITER = os.path.join(W, "bin", "titer")
os.chmod(W, 0o755)                        # the uid-1 user of the "local" blocks reads nothing here, but cds through


def kill_titer():
    # and what a chapter started from the lab's bin directory (chapter 14: the classifier service), and the
    # instances of titer@.service (chapter 10)
    subprocess.run(["pkill", "-f", f"{W}/bin/"], capture_output=True)
    for pid in os.listdir("/proc"):       # helpers a chapter started in the lab's directories (chapter 4: a web server)
        if pid.isdigit() and int(pid) != os.getpid():
            try:
                if os.readlink(f"/proc/{pid}/cwd").startswith(W + "/"):
                    os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    real = os.path.realpath(TITER)
    for pid in os.listdir("/proc"):       # every titer of the binary under test: a binary upgrade (chapter 16) made
        if pid.isdigit() and int(pid) != os.getpid():   # a new process the pid files of the emulation do not name
            try:
                if os.path.realpath(f"/proc/{pid}/exe") == real:
                    os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    for f in [os.path.join(W, "titer.pid")] + glob.glob(os.path.join(W, "titer@*.pid")):
        try:
            os.kill(int(open(f).read()), signal.SIGKILL)
        except (OSError, ValueError):
            pass
        if "@" in f:
            os.remove(f)


atexit.register(kill_titer)

# ---- names, certificate, origin server, DNS server -----------------------------------
NAMES = {"www.example.com": "10.2.0.2", "example.com": "10.2.0.2", "blog.example.com": "10.2.0.3",
         "other.example": "10.2.0.2", "www.tiktok.com": "10.2.0.3",
         # Part III: names of host lists, a service that answers with the address it sees (/ip)
         "ads.example": "10.2.0.3", "pixel.tracker.example": "10.2.0.3", "tracker.example": "10.2.0.3",
         "malware.example": "10.2.0.3", "cdn.malware.example": "10.2.0.3", "news.example": "10.2.0.2",
         "ifconfig.me": "10.2.0.2", "www.netflix.com": "10.2.0.2", "git.corp.example": "10.2.0.3",
         "api.partner.example": "10.2.0.2", "shop.example.com": "10.2.0.2",
         # the feeds chapter 12 fetches: the origin answers their paths with a list of the feed's format
         "adguardteam.github.io": "10.2.0.2", "malware-filter.gitlab.io": "10.2.0.2"}
hosts = os.path.join(W, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n" + "".join(f"{a} {n}\n" for n, a in NAMES.items()))
netlab.etc_file(hosts, "/etc/hosts")
rconf = os.path.join(W, "resolv.conf")
open(rconf, "w").write("nameserver 10.2.0.2\n")      # the lab's DNS server, never the real one
netlab.etc_file(rconf, "/etc/resolv.conf")
# chapter 15: titer's own user, as the packages make it (a system uid that neither /etc/passwd nor /etc/group of this
# machine has); only where the namespace maps more uids than root. The entries titer of a machine that has titer
# installed are left out of the lab's copies: the name would resolve to the machine's uid (the first entry), which
# the namespace maps to another user, and the lab's titer could not write what the lab gives to its uid
TITER_UID = ""
if MORE_IDS:
    used = {l.split(":")[2] for f in ("/etc/passwd", "/etc/group") for l in open(f) if l.count(":") >= 3}
    TITER_UID = next(u for u in range(999, 100, -1) if str(u) not in used)
    for name, line in (("passwd", f"titer:x:{TITER_UID}:{TITER_UID}:titer proxy:/nonexistent:/usr/sbin/nologin\n"),
                       ("group", f"titer:x:{TITER_UID}:\n")):
        f = os.path.join(W, name)
        open(f, "w").write("".join(l for l in open(f"/etc/{name}") if not l.startswith("titer:")) + line)
        os.chmod(f, 0o644)
        netlab.sh("mount", "--bind", f, f"/etc/{name}")
nss = os.path.join(W, "nsswitch.conf")
open(nss, "w").write("hosts: files dns\n")
netlab.etc_file(nss, "/etc/nsswitch.conf")
# root's titer system apply trusts titer.conf only when every directory on its way is root's; in this
# namespace / and the directories above W belong to an unmapped uid, so apply runs chrooted into SYSROOT, a tmpfs of
# the namespace's root with the system's programs (and the files bound over /etc above) and W bound in
SYSROOT = W + ".sysroot"
os.mkdir(SYSROOT, 0o755)
netlab.sh("sh", os.path.join(ROOT, "tests", "sysroot.sh"), SYSROOT, W)

# the lab's servers: a CA of the lab (cacert) and one server certificate for every name, signed by it; srv.crt holds
# the server certificate and the CA, so that it serves both as the servers' chain and as the clients' trust bundle
# (Firefox refuses a CA certificate used as a server's own: MOZILLA_PKIX_ERROR_CA_CERT_USED_AS_END_ENTITY)
cert, key = os.path.join(W, "srv.crt"), os.path.join(W, "srv.key")
cacert, cakey = os.path.join(W, "ca.crt"), os.path.join(W, "ca.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", cakey, "-out", cacert, "-days", "2", "-subj", "/CN=titer handbook lab CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
netlab.sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert + ".csr", "-subj", "/CN=www.example.com")
with open(os.path.join(W, "srv.ext"), "w") as fh:
    fh.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
             "subjectAltName=" + ",".join(f"DNS:{n}" for n in NAMES) + "\n")
netlab.sh("openssl", "x509", "-req", "-sha256", "-in", cert + ".csr", "-CA", cacert, "-CAkey", cakey, "-CAcreateserial",
          "-days", "2", "-extfile", os.path.join(W, "srv.ext"), "-out", cert + ".leaf")
with open(cert, "w") as fh:
    fh.write(open(cert + ".leaf").read() + open(cacert).read())
os.chmod(cert, 0o644)
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()

ORIGIN = r'''
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
def proxy_header(c):
    """the PROXY protocol header (v1 or v2) a server such as nginx with `listen ... proxy_protocol` expects: the
    client address it names"""
    c.settimeout(10)
    head = c.recv(16, socket.MSG_PEEK | socket.MSG_WAITALL)
    if head.startswith(b"PROXY "):
        line = b""
        while not line.endswith(b"\r\n"):
            line += c.recv(1)
        f = line.split()
        return f"{f[2].decode()}:{f[4].decode()} (v1)" if f[1] != b"UNKNOWN" else "unknown (v1)"
    if head[:12] == b"\r\n\r\n\x00\r\nQUIT\n":
        h = c.recv(16, socket.MSG_WAITALL)
        rest = c.recv(int.from_bytes(h[14:16], "big"), socket.MSG_WAITALL)
        if h[13] >> 4 == 1:
            return f"{socket.inet_ntop(socket.AF_INET, rest[0:4])}:{int.from_bytes(rest[8:10], 'big')} (v2)"
        if h[13] >> 4 == 2:
            return f"[{socket.inet_ntop(socket.AF_INET6, rest[0:16])}]:{int.from_bytes(rest[32:34], 'big')} (v2)"
        return "unspec (v2)"
    raise OSError("no PROXY protocol header")
def serve(c, tls, pp=False):
    try:
        client = proxy_header(c) if pp else None
        if tls:
            c = ctx.wrap_socket(c, server_side=True)
        c.settimeout(10); d = b""
        while b"\r\n\r\n" not in d:
            x = c.recv(4096)
            if not x: return
            d += x
        path = d.split(b" ", 2)[1] if d.count(b" ") >= 2 else b"/"
        if client:                              # a server behind the PROXY protocol: the client the header names
            body = b"hello from " + c.getsockname()[0].encode() + b", client " + client.encode() + b"\n"
        elif path.endswith(b"/ip"):             # as ifconfig.me/ip: the address the request came from
            body = c.getpeername()[0].encode() + b"\n"
        elif path.endswith(b"/headers"):        # a proxy judge: the request head as it arrived
            body = d.split(b"\r\n\r\n", 1)[0] + b"\r\n"
        elif path.endswith(b"/filter.txt"):     # a filter list feed (the DNS filter list of the handbook)
            body = b"! Title: AdGuard DNS filter (excerpt)\n||ads.example^\n||tracker.example^\n@@||cdn.tracker.example^\n"
        elif path.endswith(b"/urlhaus-filter-hosts.txt"):   # a hosts feed (URLhaus, malware-filter)
            body = b"# abuse.ch URLhaus Host file (excerpt)\n127.0.0.1 localhost\n0.0.0.0 malware.example\n"
        elif path.endswith(b"/big"):            # a large download (32 MB: more than the sockets' buffers hold)
            body = b"x" * 32000000
        else:
            body = b"hello from " + c.getsockname()[0].encode() + b"\n"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    except (OSError, ssl.SSLError):
        pass
    finally:
        c.close()
def listen(addr, port, pp=False):
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if ":" in addr:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port)); s.listen(128)
    while True:
        c, _ = s.accept(); threading.Thread(target=serve, args=(c, port in (443, 8443), pp), daemon=True).start()
# its own addresses only
for a in ("::", "10.2.0.2", "10.2.0.3"):
    for p in (80, 443):
        threading.Thread(target=listen, args=(a, p), daemon=True).start()
# chapter 8: backends that expect the PROXY protocol header (nginx `listen 8443 ssl proxy_protocol`, plain on 8081)
for a in ("10.2.0.2", "10.2.0.3"):
    for p in (8081, 8443):
        threading.Thread(target=listen, args=(a, p, True), daemon=True).start()
print("ready", flush=True); threading.Event().wait()
'''
origin_py = os.path.join(W, "origin.py")
open(origin_py, "w").write(ORIGIN)

lab = netlab.Lab("")
lab.client.run("ip", "addr", "add", "10.1.0.130/24", "dev", "c1")     # a second client (192.168.1.130): teams by network
netlab.sh("ip", "addr", "add", "10.1.0.10/24", "dev", "c0")       # chapter 8: the reverse proxy's public address 203.0.113.10
# chapter 14: a second uplink wan2 (router s2 10.3.0.1, its gateway s3 10.3.0.2 in the server namespace), no routes
# over it until a chapter adds them
netlab.sh("ip", "link", "add", "s2", "type", "veth", "peer", "name", "s3", "netns", str(lab.server.pid))
netlab.sh("ip", "addr", "add", "10.3.0.1/24", "dev", "s2")
netlab.sh("ip", "link", "set", "s2", "up")
lab.server.run("ip", "addr", "add", "10.3.0.2/24", "dev", "s3")
lab.server.run("ip", "link", "set", "s3", "up")

for a in ("10.2.0.6", "10.2.0.7"):
    lab.server.run("ip", "addr", "add", f"{a}/24", "dev", "s1")
srv = lab.start(lab.server, sys.executable, "-I", origin_py, cert, key, stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

PY = AIOQUIC_PY if os.path.exists(AIOQUIC_PY) else None          # the venv: the modules of py:MODULE
PYBIN = os.path.join(W, "pybin")                                # its python3 first in PATH for blocks needing py:MODULE
PY_MODULES = set()
if PY:
    probe = subprocess.run([PY, "-c", "import importlib.util as u\nfor m in ('requests','aioquic','httpx'):\n"
                            "    try:\n        print(m) if u.find_spec(m) else None\n    except ImportError:\n        pass"],
                           capture_output=True, text=True)
    PY_MODULES = set(probe.stdout.split())


def ready(p, what):
    line = p.stdout.readline().strip()
    if line != "ready":
        raise RuntimeError(f"{what} did not start: {line!r}")


# a collector of NDJSON POSTs at 10.2.0.6:8686 (10.0.0.5 of the examples: the deny events of the monitoring
# chapter), every body appended to collector.ndjson; 10.2.0.7 (10.0.0.8) has no collector
COLLECTOR = r'''
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with open(sys.argv[2], "ab") as f:
            f.write(body)
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def do_OPTIONS(self):
        self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers()
s = ThreadingHTTPServer((sys.argv[1], 8686), H)
print("ready", flush=True); s.serve_forever()
'''
collector_py = os.path.join(W, "collector.py")
open(collector_py, "w").write(COLLECTOR)
ready(lab.start(lab.server, sys.executable, "-I", collector_py, "10.2.0.6", os.path.join(W, "collector.ndjson"),
                stdout=subprocess.PIPE, text=True), "collector 10.2.0.6:8686")
lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "dnsserver.py"), "10.2.0.2", os.path.join(W, "dns.log"),
          stdout=subprocess.DEVNULL)
# chapter 12: a real Redis (7.4.12, the files of the docker image redis:7.4.12-alpine, kept in
# ~/.cache/titer/rootfs and run chrooted in the server namespace) at 10.2.0.6:6379 (10.0.0.5 of the chapter); the
# chapter's redis-cli is that image's, run on the titer machine. Blocks that need it say needs=redis.
REDIS_IMAGE = "redis:7.4.12-alpine"
REDIS_ROOT = os.path.expanduser(os.environ.get("TITER_REDIS_ROOT") or "~/.cache/titer/rootfs/redis-7.4.12")
if not os.path.exists(os.path.join(REDIS_ROOT, "usr/local/bin/redis-server")) and shutil.which("docker"):
    made = subprocess.run(["docker", "create", REDIS_IMAGE], capture_output=True, text=True)
    if made.returncode == 0:
        os.makedirs(REDIS_ROOT, exist_ok=True)
        subprocess.run(f"docker export {made.stdout.strip()} | tar -C '{REDIS_ROOT}' -xf -", shell=True)
        subprocess.run(["docker", "rm", made.stdout.strip()], capture_output=True)
REDIS = os.path.exists(os.path.join(REDIS_ROOT, "usr/local/bin/redis-server"))
if REDIS:
    lab.start(lab.server, "chroot", REDIS_ROOT, "/usr/local/bin/redis-server", "--bind", "10.2.0.6", "--port", "6379",
              "--save", "", "--appendonly", "no", stdout=subprocess.DEVNULL)
    with open(os.path.join(W, "bin", "redis-cli"), "w") as fh:
        fh.write(f'#!/bin/sh\nexec chroot "{REDIS_ROOT}" /usr/local/bin/redis-cli "$@"\n')
    os.chmod(os.path.join(W, "bin", "redis-cli"), 0o755)
    deadline = time.time() + 10
    while subprocess.run(["chroot", REDIS_ROOT, "/usr/local/bin/redis-cli", "-h", "10.2.0.6", "ping"],
                         capture_output=True, text=True).stdout.strip() != "PONG":
        if time.time() > deadline:
            raise RuntimeError("Redis did not answer at 10.2.0.6:6379")
        time.sleep(0.05)
QUIC = os.path.exists(AIOQUIC_PY)
if QUIC:
    h3 = lab.start(lab.server, AIOQUIC_PY, os.path.join(HERE, "h3peer.py"), "server", cert, key, "10.2.0.2:443",
                   "10.2.0.3:443", stdout=subprocess.PIPE, text=True)
    QUIC = h3.stdout.readline().strip() == "ready"

# ---- what systemctl does in the lab: titer.service with its drop-ins ------------------
PRELUDE = f'''
umask 022                      # as root's: files titer reads must not be writable by group or others
W={W}; TITER={TITER}; SYSROOT={SYSROOT}; export PATH="$W/bin:$PATH" CURL_CA_BUNDLE={cert}   # the feeds of chapter 12 over HTTPS
export TITER_JOURNAL="$W/lib-system/changes.json"   # the journal of titer system (/var/lib/titer-system/changes.json)
# the drop-ins' ExecStartPre=+ (up) or ExecStopPost=+ (down) commands, as root (the "+")
_fw() {{
  k=ExecStartPre; [ "$1" = up ] || k=ExecStopPost
  _unitval titer.service.d "$k" | sed -n 's/^+//p' | while read -r cmd; do $cmd; done
}}
_stop() {{
  if [ -s "$W/run/titer.pid" ] && kill -0 "$(cat "$W/run/titer.pid")" 2>/dev/null; then   # after an upgrade:
    cat "$W/run/titer.pid" > "$W/titer.pid"                                                # the new main process
  fi
  if [ -s "$W/titer.pid" ]; then
    p=$(cat "$W/titer.pid"); kill -TERM "$p" 2>/dev/null || true
    for i in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
    rm -f "$W/titer.pid"
  fi
  # the ExecStop= of titer-system.service (PartOf=titer.service): a stop takes the redirects back, a restart ($1) keeps them
  [ "${{1:-}}" = restart ] || "$TITER" system undo --stop -c "$W/etc/titer.conf" >/dev/null
  _fw down
  _rtgone titer.service.d "$W/run"
}}
# RuntimeDirectory= of a unit that stopped: removed, as systemd removes it (also at a restart), unless the unit or
# a drop-in says RuntimeDirectoryPreserve=yes (or restart, for a restart: $3)
_rtgone() {{
  pre=$( (cat "$W/systemd/${{4:-/dev/null}}" 2>/dev/null; _dropins "$1") | sed -n 's/^RuntimeDirectoryPreserve=//p' | tail -n 1)
  case "$pre" in yes|true|on|1) return 0 ;; restart) [ "${{3:-}}" = restart ] && return 0 ;; esac
  rm -rf "$2"
}}
# titer as the unit runs it: User=titer with the unit's capabilities (and those of its drop-ins), UMask=0027,
# ProtectSystem=strict (the lab's tree read-only but for the unit's directories and the drop-ins' ReadWritePaths=);
# without subordinate uids (TUID empty) as root
TUID={TITER_UID}
_dropins() {{ for d in $1; do cat "$W/systemd/$d"/*.conf 2>/dev/null || true; done; }}
_unitval() {{ _dropins "$1" | sed -n "s/^$2=//p"; }}
# UCMD: the command prefix that runs a program as the unit would ($1: its drop-in directories, $2: its directories)
_unitcmd() {{
  u=$(_unitval "$1" User | tail -n 1); u=${{u:-titer}}
  if [ -z "$TUID" ] || [ "$u" = root ]; then UCMD=(sh -c 'umask 027; exec "$@"' sh); return; fi
  caps=$(echo "CAP_NET_BIND_SERVICE $(_unitval "$1" AmbientCapabilities)" | tr ' ' '\n' | sed -n 's/^CAP_//p' |
         tr 'A-Z' 'a-z' | sort -u | sed 's/^/+/' | paste -sd, -)
  UCMD=(unshare --mount --propagation private sh -c '
    w=$1 rw=$2 caps=$3; shift 3
    mount --bind "$w" "$w"
    for d in $rw; do if [ -d "$d" ]; then mount --bind "$d" "$d"; fi; done
    mount -o remount,bind,ro "$w"
    umask 027
    exec setpriv --reuid=titer --regid=titer --clear-groups --no-new-privs --inh-caps=-all,"$caps" \
         --ambient-caps=-all,"$caps" --bounding-set=-all,"$caps" "$@"' sh "$W" "$2 $(_unitval "$1" ReadWritePaths)" "$caps")
}}
# the unit's directories, as systemd makes them before a start: owned by titer, the runtime directory 0750; as
# systemd's path_chown_recursive, a directory already titer's is not descended into (root's journal in the state
# directory, kept across a restart, stays root's)
_unitdirs() {{
  mkdir -p "$@"
  if [ -n "$TUID" ]; then
    for d in "$@"; do [ "$(stat -c %U:%G "$d")" = titer:titer ] || chown -R titer:titer "$d"; done
  fi
  chmod 0750 "$1"
}}
_start() {{
  _fw up
  _unitdirs "$W/run" "$W/log" "$W/lib"
  _unitcmd titer.service.d "$W/run $W/log $W/lib"
  "${{UCMD[@]}}" "$TITER" -t -c "$W/etc/titer.conf" >/dev/null
  chroot "$SYSROOT" "$TITER" system apply -c "$W/etc/titer.conf" >/dev/null || return 1      # the unit's ExecStartPre=+, as root
  : > "$W/titer.err"
  timeout 900 "${{UCMD[@]}}" "$TITER" -c "$W/etc/titer.conf" >/dev/null 2>>"$W/titer.err" </dev/null & echo $! > "$W/titer.pid"
  for i in $(seq 200); do
    grep -q 'started .* worker' "$W/titer.err" && return 0
    kill -0 "$(cat "$W/titer.pid")" 2>/dev/null || break; sleep 0.05
  done
  echo "titer did not start:" >&2; cat "$W/titer.err" >&2; return 1
}}
_istop() {{                       # an instance of titer@.service: titer -c /etc/titer/NAME.conf
  if [ -s "$W/titer@$1.pid" ]; then
    p=$(cat "$W/titer@$1.pid"); kill -TERM "$p" 2>/dev/null || true
    for i in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
    rm -f "$W/titer@$1.pid"
  fi
  "$TITER" system undo --stop -c "$W/etc/$1.conf" >/dev/null
  _rtgone "titer@.service.d titer@$1.service.d" "$W/run-$1"
}}
_istart() {{
  _unitdirs "$W/run-$1" "$W/log/$1" "$W/lib/$1"
  _unitcmd "titer@.service.d titer@$1.service.d" "$W/run-$1 $W/log/$1 $W/lib/$1"
  "${{UCMD[@]}}" "$TITER" -t -c "$W/etc/$1.conf" >/dev/null
  chroot "$SYSROOT" "$TITER" system apply -c "$W/etc/$1.conf" >/dev/null || return 1
  : > "$W/titer@$1.err"
  timeout 900 "${{UCMD[@]}}" "$TITER" -c "$W/etc/$1.conf" >/dev/null 2>>"$W/titer@$1.err" </dev/null & echo $! > "$W/titer@$1.pid"
  for i in $(seq 200); do
    grep -q 'started .* worker' "$W/titer@$1.err" && return 0
    kill -0 "$(cat "$W/titer@$1.pid")" 2>/dev/null || break; sleep 0.05
  done
  echo "titer@$1 did not start:" >&2; cat "$W/titer@$1.err" >&2; return 1
}}
# a unit of the chapter's own, $W/systemd/NAME.service: its key ($2) as the file says (the last one)
_ukey() {{ sed -n "s/^$2=//p" "$W/systemd/$1.service" | tail -n 1; }}
# the lab's path of /run/NAME (titer*: as SUBST maps /run/titer)
_rtpath() {{ case "$1" in titer*) echo "$W/run${{1#titer}}" ;; *) echo "RuntimeDirectory=$1: not emulated by the test" >&2; return 1 ;; esac; }}
_gstop() {{
  f="$W/unit-$1.pid"
  if [ -s "$f" ]; then
    p=$(cat "$f"); kill -TERM "$p" 2>/dev/null || true
    for i in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.05; done
    rm -f "$f"
  fi
  rt=$(_ukey "$1" RuntimeDirectory)
  if [ -n "$rt" ]; then _rtgone "$1.service.d" "$(_rtpath "$rt")" "${{2:-}}" "$1.service"; fi
}}
_gstart() {{
  [ -f "$W/systemd/$1.service" ] || {{ echo "Unit $1.service not found." >&2; return 5; }}
  cmd=$(_ukey "$1" ExecStart); u=$(_ukey "$1" User); dyn=$(_ukey "$1" DynamicUser); rt=$(_ukey "$1" RuntimeDirectory)
  run=(sh -c 'exec "$@"' sh)
  if [ -n "$TUID" ] && [ -n "$u" ] && [ "$u" != root ]; then
    run=(setpriv --reuid="$u" --regid="$u" --clear-groups --no-new-privs)
  elif [ -n "$TUID" ] && [ "$dyn" = yes ]; then          # DynamicUser=yes: a uid of its own (here: uid 1)
    run=(setpriv --reuid=1 --regid=1 --clear-groups --no-new-privs)
  fi
  if [ -n "$rt" ]; then
    d=$(_rtpath "$rt"); mkdir -p "$d"; chmod "$(_ukey "$1" RuntimeDirectoryMode | grep . || echo 0755)" "$d"
    if [ -n "$TUID" ] && [ -n "$u" ]; then chown "$u:$u" "$d"; fi
  fi
  if [ "$(_ukey "$1" Type)" = oneshot ]; then
    "${{run[@]}}" $cmd
    return
  fi
  timeout 900 "${{run[@]}}" $cmd >/dev/null 2>>"$W/unit-$1.err" </dev/null & echo $! > "$W/unit-$1.pid"
  sleep 0.2; kill -0 "$(cat "$W/unit-$1.pid")" 2>/dev/null || {{ echo "$1.service failed:" >&2; cat "$W/unit-$1.err" >&2; return 1; }}
}}
_gunit() {{                           # $1: the verb, $2: the unit as named
  n=${{2%.service}}
  case "$n" in
    *.timer)                          # a timer: enabled or not; the service it starts is run by `systemctl start`
      [ -f "$W/systemd/$n" ] || {{ echo "Unit $n not found." >&2; return 5; }}
      case "$1" in enable|start) touch "$W/unit-$n.on" ;; disable|stop) rm -f "$W/unit-$n.on" ;; esac
      return 0 ;;
  esac
  case "$1" in
    start|enable) _gstart "$n" ;;
    restart) _gstop "$n" restart; _gstart "$n" ;;
    stop|disable) _gstop "$n" ;;
    *) echo "systemctl $1 $n: not emulated by the test" >&2; return 1 ;;
  esac
}}
systemctl() {{
  # units a chapter wrote itself (not titer, not titer@): titer-pac, titer-classifier, titer-fetch-lists...
  a=("$@"); verb=${{a[0]}}; rest=("${{a[@]:1}}"); now=; [ "${{rest[0]:-}}" = --now ] && {{ now=1; rest=("${{rest[@]:1}}"); }}
  if [ "${{#rest[@]}}" -ge 1 ] && [ "${{rest[0]}}" != titer ] && [ "${{rest[0]}}" != titer.service ] &&
     [ "${{rest[0]#titer@}}" = "${{rest[0]}}" ]; then
    case "$verb" in enable|disable) [ -n "$now" ] || return 0 ;; esac
    for un in "${{rest[@]}}"; do
      case "$un" in titer|titer.service) systemctl "$verb" ${{now:+--now}} titer || return ;; *) _gunit "$verb" "$un" || return ;; esac
    done
    return 0
  fi
  case "$*" in
    *titer@*)
      a="$*"; i=${{a##*titer@}}; i=${{i%% *}}; i=${{i%.service}}
      case "$*" in
        *restart*|*"enable --now"*|*start*) _istop "$i"; _istart "$i" ;;
        *stop*|*disable*) _istop "$i" ;;
        *) echo "systemctl $*: not emulated by the test" >&2; return 1 ;;
      esac ;;
    *"restart titer"*) _stop restart; _start ;;
    *"enable --now titer"*|*"start titer"*) _stop; _start ;;
    *"stop titer"*|*"disable --now titer"*) _stop ;;
    *"reload titer"*)            # as ExecReload= of titer.service: titer system apply (as root), then titerctl reload,
      chroot "$SYSROOT" "$TITER" system apply -c "$W/etc/titer.conf" >/dev/null || return 1     # which waits and fails on a refusal
      _unitcmd titer.service.d "$W/run $W/log $W/lib"
      "${{UCMD[@]}}" "$W/bin/titerctl" -c "$W/etc/titer.conf" reload > /dev/null && r=0 || r=$?
      if [ "$r" -eq 3 ]; then kill -HUP "$(cat "$W/titer.pid")"; else return "$r"; fi ;;
    *daemon-reload*) ;;
    *) echo "systemctl $*: not emulated by the test" >&2; return 1 ;;
  esac
}}
journalctl() {{ case "$*" in *"-u titer-"*) a="$*"; u=${{a##*-u }}; u=${{u%% *}}; cat "$W/unit-${{u%.service}}.err" ;; *titer@*) a="$*"; i=${{a##*titer@}}; i=${{i%% *}}; cat "$W/titer@${{i%.service}}.err" ;; *) cat "$W/titer.err" ;; esac; }}
titerctl() {{ command titerctl -s "$W/run/titer.sock" "$@"; }}     # titerctl's default socket is /run/titer/titer.sock
cd "$W"
'''


if PY:
    os.makedirs(PYBIN)
    with open(os.path.join(PYBIN, "python3"), "w") as fh:     # not a link: python finds its venv by the path
        fh.write(f'#!/bin/sh\nexec "{PY}" "$@"\n')
    os.chmod(os.path.join(PYBIN, "python3"), 0o755)


# the browsers of Part II's client checks: Google Chrome (not a snap: a snap cannot run in the lab) and a Firefox
# from Mozilla's tarball (~/.cache/titer/firefox-esr, TITER_FIREFOX), each run by a wrapper first in the client's PATH
# that trusts the lab's certificate as a real system trusts a public CA: Chrome by the certificate's key
# (--ignore-certificate-errors-spki-list), Firefox by an enterprise policy (Certificates.Install) in its
# distribution directory, bind-mounted in the lab's mount namespace only. Each run gets a profile of its own
# (Chrome: --user-data-dir; Firefox: the --profile the block names) and HOME in a temporary directory.
CLIENTBIN = os.path.join(W, "clientbin")
os.makedirs(CLIENTBIN)
BROWSERS = set()
CHROME = next((c for c in ("google-chrome", "chromium-browser", "chromium") if shutil.which(c) and
               not os.path.realpath(shutil.which(c)).startswith("/snap/")), None)
if CHROME:
    spki = subprocess.run(f"openssl x509 -in {cert} -pubkey -noout | openssl pkey -pubin -outform der | "
                          "openssl dgst -sha256 -binary | base64", shell=True, capture_output=True, text=True).stdout.strip()
    with open(os.path.join(CLIENTBIN, "google-chrome"), "w") as fh:
        fh.write(f'#!/bin/sh\nd=$(mktemp -d "{W}/chrome.XXXXXX")\nexport HOME="$d"\n'
                 f'exec {shutil.which(CHROME)} --no-sandbox --disable-gpu --no-first-run --disable-dev-shm-usage '
                 f'--disable-background-networking --disable-component-update --disable-sync --disable-domain-reliability '
                 f'--user-data-dir="$d" --ignore-certificate-errors-spki-list={spki} "$@"\n')
    os.chmod(os.path.join(CLIENTBIN, "google-chrome"), 0o755)
    BROWSERS.add("chrome")
FIREFOX = os.path.expanduser(os.environ.get("TITER_FIREFOX") or "~/.cache/titer/firefox-esr/firefox/firefox")
if os.access(FIREFOX, os.X_OK):
    dist = os.path.join(W, "firefox-distribution")
    os.makedirs(dist)
    with open(os.path.join(dist, "policies.json"), "w") as fh:
        fh.write('{"policies": {"Certificates": {"Install": ["%s"]}, "DisableAppUpdate": true, '
                 '"DisableTelemetry": true, "DisableFirefoxStudies": true, "DontCheckDefaultBrowser": true}}\n' % cacert)
    target = os.path.join(os.path.dirname(FIREFOX), "distribution")
    os.makedirs(target, exist_ok=True)
    # a policies.json of the host in /etc/firefox/policies (the CA helper's --system part, a site's own policy)
    # takes precedence over the distribution directory: the lab's policy is bind-mounted over it too, or the lab
    # certificate is not trusted and `--screenshot` never ends
    host_policies = "/etc/firefox/policies"
    if os.path.isdir(host_policies) and netlab.sh("mount", "--bind", dist, host_policies, check=False).returncode:
        sys.exit(f"the lab's Firefox policy could not be mounted over {host_policies}")
    if netlab.sh("mount", "--bind", dist, target, check=False).returncode == 0:
        with open(os.path.join(CLIENTBIN, "firefox"), "w") as fh:
            fh.write(f'#!/bin/sh\nexport HOME="$(mktemp -d "{W}/firefox.XXXXXX")"\nexec {FIREFOX} --no-remote "$@"\n')
        os.chmod(os.path.join(CLIENTBIN, "firefox"), 0o755)
        # Firefox driven through its remote protocol (marionette.py): the code of an error page, or a result of
        # Firefox's own modules (chapter 9: its DNS-over-HTTPS canary check)
        with open(os.path.join(CLIENTBIN, "firefox-remote"), "w") as fh:
            fh.write(f'#!/bin/sh\nexport TITER_FIREFOX="{FIREFOX}"\nexec {sys.executable} -I {HERE}/marionette.py "$@"\n')
        os.chmod(os.path.join(CLIENTBIN, "firefox-remote"), 0o755)
        BROWSERS.add("firefox")


def run_block(where, text, python=False):
    body = subst(text)
    if where == "router":                           # python: the venv's python3 after the lab's bin directory
        env = dict(os.environ, PATH=PYBIN + ":" + os.environ["PATH"]) if python else dict(os.environ)
        return subprocess.run(["bash", "-e", "-c", PRELUDE + body], capture_output=True, text=True, timeout=120, env=env)
    env = dict(os.environ, CURL_CA_BUNDLE=cert)
    if python:                                      # python3 is the venv's, as after pip install
        env["PATH"] = PYBIN + ":" + env["PATH"]
    if where == "client":
        env["PATH"] = CLIENTBIN + ":" + env["PATH"]
        return lab.client.run("bash", "-e", "-c", body, check=False, timeout=120, env=env)
    env["PATH"] = os.path.join(W, "bin") + ":" + env["PATH"]       # titer and titerctl, as installed
    return subprocess.run(["setpriv", "--reuid", "1", "--regid", "1", "--clear-groups", "bash", "-e", "-c", body],
                          capture_output=True, text=True, timeout=120, env=env, cwd="/")


def reset():
    """a clean machine for the next document: titer stopped, firewall, policy routes and the lab's files gone"""
    subprocess.run(["bash", "-c", PRELUDE + "_stop"], capture_output=True, text=True, timeout=30)
    kill_titer()
    subprocess.run(["nft", "flush", "ruleset"], capture_output=True)
    for fam in ("-4", "-6"):                    # a default route a chapter added (chapter 14: over wan2)
        subprocess.run(["ip", fam, "route", "flush", "exact", "default"], capture_output=True)
    for fam in ("-4", "-6"):
        rules = subprocess.run(["ip", fam, "rule", "show"], capture_output=True, text=True).stdout
        for prio in re.findall(r"^(\d+):", rules, re.M):
            if prio not in ("0", "32766", "32767"):
                subprocess.run(["ip", fam, "rule", "del", "priority", prio], capture_output=True)
        for table in re.findall(r"\btable (\d+)", subprocess.run(["ip", fam, "route", "show", "table", "all"],
                                                                 capture_output=True, text=True).stdout):
            if table not in ("102",):           # 102: the lab's own (none here; kept for a routing lab)
                subprocess.run(["ip", fam, "route", "flush", "table", table], capture_output=True)
    if REDIS:                                   # Redis as new: no keys, no users but default
        subprocess.run(["chroot", REDIS_ROOT, "/usr/local/bin/redis-cli", "-h", "10.2.0.6", "eval",
                        "for _, u in ipairs(redis.call('acl', 'users')) do if u ~= 'default' then "
                        "redis.call('acl', 'deluser', u) end end redis.call('flushall') return 1", "0"],
                       capture_output=True, text=True)
    for d in STATE:
        shutil.rmtree(os.path.join(W, d), ignore_errors=True)
        os.makedirs(os.path.join(W, d))
    for d in glob.glob(os.path.join(W, "run-*")):     # the runtime directories of titer@NAME instances
        shutil.rmtree(d, ignore_errors=True)
    for f in glob.glob(os.path.join(W, "unit-*")):      # the chapter's own units: pid files, logs, timers
        try:
            os.kill(int(open(f).read()), signal.SIGKILL) if f.endswith(".pid") else None
        except (OSError, ValueError):
            pass
        os.remove(f)
    for f in ("titer.pid", "titer.err"):
        try:
            os.remove(os.path.join(W, f))
        except FileNotFoundError:
            pass


BLOCK = re.compile(r"sh lab (router|client|local)(?: needs=(\S+))?")


def run_document(path, doc, report=True):
    """every lab block of one document in order; the number of failed checks"""
    rel = os.path.relpath(path, ROOT)
    bad = 0
    blocks = list(re.finditer(r"^```([^\n]*)\n(.*?)^```\s*$", doc, re.M | re.S))
    for i, m in enumerate(blocks):
        info, body = m.group(1).strip(), m.group(2)
        line = doc.count("\n", 0, m.start()) + 1
        heads = re.findall(r"^## (.+)$", doc[:m.start()], re.M)
        label = f'"{heads[-1]}"' if heads else "top"
        w = BLOCK.fullmatch(info)
        if not w:
            continue
        where = w.group(1)
        name = f"{rel}:{line} {label} ({where})"
        needs = w.group(2).split(",") if w.group(2) else []
        feats = [n for n in needs if not n.startswith("py:")]
        mods = [n[3:] for n in needs if n.startswith("py:")]
        if "redis" in feats and not REDIS:
            print(f"SKIP {name}: needs the files of the docker image {REDIS_IMAGE} ({REDIS_ROOT})")
            continue
        if [b for b in feats if b in ("chrome", "firefox") and b not in BROWSERS]:
            print(f"SKIP {name}: needs {' and '.join(b for b in feats if b in ('chrome', 'firefox'))} (Google Chrome "
                  f"not as a snap; Firefox at {FIREFOX})")
            continue
        if "user" in feats and not MORE_IDS:
            print(f"SKIP {name}: needs the user titer (no subordinate uids for the lab)")
            continue
        feats = [f for f in feats if f not in ("redis", "chrome", "firefox", "user")]
        if [f for f in feats if f not in FEATURES]:
            print(f"SKIP {name}: needs a titer built with {','.join(f for f in feats if f not in FEATURES)}")
            continue
        if [m for m in mods if m not in PY_MODULES]:
            print(f"SKIP {name}: needs the python modules {','.join(mods)} ({AIOQUIC_PY})")
            continue
        nxt = blocks[i + 1] if i + 1 < len(blocks) else None
        want = None
        if nxt and nxt.group(1).strip() == "" and doc[m.end():nxt.start()].strip() == "":
            want = subst(nxt.group(2))
        if where == "local" and not MORE_IDS:
            print(f"SKIP {name}: no subordinate uids for a second user")
            continue
        deadline = time.time() + (5 if where == "router" and want is not None else 0)
        first = None
        while True:
            r = run_block(where, body, python=bool(mods))
            ok = r.returncode == 0 and (want is None or r.stdout == want)
            first = first or r
            if ok or time.time() >= deadline:
                break
            time.sleep(0.2)
        detail = f"exit {r.returncode}\n--- expected\n{want}--- stdout\n{r.stdout}--- stderr\n{r.stderr}"
        if not ok and first is not r:           # a retried block: its first try may say more (files it removed)
            detail += f"--- the first try: exit {first.returncode}\n--- stdout\n{first.stdout}--- stderr\n{first.stderr}"
        if report:
            check(name, ok, detail)
        bad += not ok
    return bad


# the runner's own comparison: the fixture passes as written and fails with its documented output changed
FIXTURE = os.path.join(HERE, "handbook-fixture.md")
fx = open(FIXTURE).read()
check("harness: the fixture chapter passes as written", run_document(FIXTURE, fx, report=False) == 0)
reset()
fx_out = re.search(r"^```sh lab client\n.*?^```\n```\n(.*?)^```", fx, re.M | re.S)
changed = fx[:fx_out.start(1)] + fx_out.group(1).replace("200", "201", 1) + fx[fx_out.end(1):]
check("harness: the fixture with one character of its documented output changed fails",
      fx_out is not None and "200" in fx_out.group(1) and run_document(FIXTURE, changed, report=False) == 1)
reset()

# the emulated unit runs titer as the packaged one does: as titer, with CAP_NET_BIND_SERVICE alone, the lab's files
# read-only but for its directories; a root-owned secret of mode 0600 (the mistake the lab is to catch) stops it
if MORE_IDS:
    UNIT_FX = """```sh lab router
mkdir -p /etc/titer
printf 'listen 192.168.1.1:3910 proxy\\ndefault allow\\nadmin_socket /run/titer/titer.sock\\n' > /etc/titer/titer.conf
systemctl restart titer
q=$(pgrep -P "$(cat titer.pid)")
ps -o user= -p "$q"
grep '^CapEff' /proc/$q/status
nsenter -t "$q" -m touch /etc/titer/x 2>&1 | grep -o 'Read-only file system' || true
nsenter -t "$q" -m touch /run/titer/x && echo "/run/titer writable"
```
```
titer
CapEff:\t0000000000000400
Read-only file system
/run/titer writable
```
"""
    check("harness: the emulated unit runs titer as titer, CAP_NET_BIND_SERVICE only, its tree read-only",
          run_document("unit-fixture.md", UNIT_FX, report=False) == 0)
    reset()
    SECRET_FX = """```sh lab router
mkdir -p /etc/titer
printf 'alice:secret-password-1\\n' > /etc/titer/users
chmod 600 /etc/titer/users
printf 'listen 192.168.1.1:3910 proxy\\nproxy_users users\\ndefault allow\\n' > /etc/titer/titer.conf
systemctl restart titer
```
"""
    check("harness: a root-owned secret of mode 0600 stops the emulated unit's start, as it stops the packaged one",
          run_document("secret-fixture.md", SECRET_FX, report=False) == 1)
    reset()

docs = sorted(glob.glob(os.path.join(ROOT, "docs", "handbook", "[0-9][0-9]-*.md")))
only = [w for w in os.environ.get("TITER_HANDBOOK", "").split(",") if w]
for path in docs:
    if only and not any(os.path.basename(path).lower().startswith(w.lower()) for w in only):
        continue
    run_document(path, open(path).read())
    reset()

kill_titer()
print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
