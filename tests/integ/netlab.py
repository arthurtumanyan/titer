# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A small network lab for titer's integration tests.

    client               router (titer)                  server
    c1 10.1.0.2   <-->   c0 10.1.0.1 | s0 10.2.0.1  <-->  s1 10.2.0.2, 10.2.0.3
       fd01::2              fd01::1  |  fd02::1              fd02::2, fd02::3

Linux: the calling process re-executes itself inside `unshare --user --map-root-user --net
--mount` and becomes the router. Client and server are child network namespaces held
open by a sleeping process each; commands run in them through nsenter. No root, no
changes to the host network.

FreeBSD (as root): the router is a vnet jail whose two child vnet jails are client and server, joined by epair(4)
interfaces renamed c0/c1 and s0/s1; the calling process re-executes itself inside the router jail and runs commands
in the others with jexec. Removing the jails at the end ends every process of the lab; the epairs are destroyed.

OpenBSD (as root): router, client and server are three unused routing domains (rdomain(4)) joined by pair(4)
interfaces, which cannot be renamed: IF maps c0, c1, s0 and s1 to them. The calling process re-executes itself in
the router's domain; commands run in the others with `route -T N exec`. At the end the processes of the three
domains are ended (pkill -T), the interfaces destroyed; the empty routing tables stay until the next boot.
Kernel forwarding is a setting of the whole host there: the lab leaves it as it is.

The BSDs have no mount view of one process: etc_file() replaces the host's own /etc/hosts, /etc/resolv.conf or
/etc/nsswitch.conf for the test (so the host resolves names as the test says meanwhile); the test's own file becomes a
link to it. The outer process copies them first (FILE.titer-netlab), puts them back at the end
however the test ends, and at its start puts back a copy a killed run left; a lock keeps lab runs one at a time.
"""
import atexit, fcntl, json, os, re, resource, shutil, signal, socket, subprocess, sys, tempfile, threading, time

INNER = "TITER_NETLAB_INNER"
BRIDGES = "TITER_NETLAB_BRIDGES"
HOSTQ = "TITER_NETLAB_HOSTQ"          # FreeBSD: the descriptor of the channel to the outer process (host_cmd())
LABENV = "TITER_NETLAB_BSD"          # the BSD lab made by the outer process: {"kind", "router", "client", "server", "if"}
LINUX = sys.platform.startswith("linux")
FREEBSD = sys.platform.startswith("freebsd")
OPENBSD = sys.platform.startswith("openbsd")
# the openssl the tests' s_client checks read: OpenSSL's. OpenBSD's own is LibreSSL's (no -brief, other alert texts);
# the package openssl installs OpenSSL as eopenssl35 (pkg_add openssl)
OPENSSL = next((x for x in ("eopenssl35", "eopenssl33", "eopenssl30") if shutil.which(x)), "openssl") if OPENBSD \
    else "openssl"
_BSD = json.loads(os.environ.get(LABENV, "{}"))
IF = dict(_BSD.get("if") or {n: n for n in ("c0", "c1", "s0", "s1")})   # the lab's names of its interfaces


def _pump(a, b):
    """bytes from a to b until either ends; both closed then"""
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _join(a, b, done=None):
    """a and b pumped both ways; both sockets closed once the two pumps have ended, then done(a, b) (a lab
    of many short connections kept every descriptor otherwise: OpenBSD's file table is system-wide and small)"""
    left, lock = [2], threading.Lock()

    def run(x, y):
        _pump(x, y)
        with lock:
            left[0] -= 1
            last = left[0] == 0
        if last:
            for s in (a, b):
                s.close()
            if done:
                done(a, b)
    threading.Thread(target=run, args=(a, b), daemon=True).start()
    threading.Thread(target=run, args=(b, a), daemon=True).start()


def _serve_host(lsock, host, port):
    """outside the namespace: each unix connection joined to a new TCP connection to host:port"""
    while True:
        try:
            u, _ = lsock.accept()
        except OSError:
            return
        try:
            t = socket.create_connection((host, port), 5)
        except OSError:
            u.close()
            continue
        _join(u, t)


class Bridge:
    """Inside the namespace: 127.0.0.1:port joined to a TCP service of the host (reexec_in_namespace's
    bridges). close() makes the service unreachable (connections refused, those open cut), open() again."""

    def __init__(self, name, port):
        self.path = json.loads(os.environ.get(BRIDGES, "{}")).get(name)
        if not self.path:
            raise RuntimeError(f"no bridge {name}")
        self.port, self.ls, self.conns = port, None, []
        self.lock = threading.Lock()
        self.open()

    def open(self):
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", self.port))
        ls.listen(64)
        self.ls = ls
        threading.Thread(target=self._serve, args=(ls,), daemon=True).start()

    def _serve(self, ls):
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            u = socket.socket(socket.AF_UNIX)
            try:
                u.connect(self.path)
            except OSError:
                c.close()
                continue
            with self.lock:
                self.conns += [c, u]
            _join(c, u, self._done)

    def _done(self, c, u):
        with self.lock:
            self.conns = [x for x in self.conns if x is not c and x is not u]

    def close(self):
        if self.ls:
            try:
                self.ls.shutdown(socket.SHUT_RDWR)  # wakes the accept() of _serve (close alone does not)
            except OSError:
                pass
            self.ls.close()
            self.ls = None
        with self.lock:
            for c in self.conns:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                c.close()
            self.conns = []


def more_ids_possible():
    """Can a user namespace map more than one uid here (newuidmap and a /etc/subuid range)?"""
    try:
        user = os.environ.get("USER") or __import__("pwd").getpwuid(os.getuid()).pw_name
        ranges = [l.split(":")[0] for l in open("/etc/subuid")]
    except OSError:
        return False
    return bool(shutil.which("newuidmap") and shutil.which("newgidmap") and (user in ranges or str(os.getuid()) in ranges))


def reexec_in_namespace(more_ids=False, bridges=None, devlog=False):
    """Call first in a test script: re-runs the script inside a fresh user+net+mount namespace.
    more_ids: also map the user's subordinate uids (when possible), so that the test can run a
    process as another user (TITER_MORE_IDS=1 tells it that it can). bridges: {name: (host, port)}, TCP
    services of the host the test reaches inside through Bridge(name, port) (a unix socket each, served
    by this outer process while the test runs). devlog (FreeBSD): /dev/log leads to the socket path DEVLOG names in
    the test's environment until the lab ends (devfs's link, which a jail may not change: made out here)."""
    if os.environ.get(INNER):
        return
    if not LINUX:
        return _bsd_reexec(bridges, devlog)
    if not all(shutil.which(t) for t in ("unshare", "nsenter", "nft", "setpriv", "ip", "ss")):
        print("SKIP: unshare, nsenter, setpriv, nft, ip and ss are needed for the integration tests")
        sys.exit(77)
    # counted out here: inside the namespace the user's other processes' descriptors cannot be read
    env = dict(os.environ, **{INNER: "1", "TITER_INOTIFY_AT_START": "%d %d" % inotify_headroom()})
    ids = []
    if more_ids and more_ids_possible():
        ids = ["--map-users=auto", "--map-groups=auto"]
        env["TITER_MORE_IDS"] = "1"
    paths = {}
    if bridges:
        d = tempfile.mkdtemp(prefix="titer-bridge-")
        atexit.register(shutil.rmtree, d, ignore_errors=True)
        for name, (host, port) in bridges.items():
            p = os.path.join(d, name)
            ls = socket.socket(socket.AF_UNIX)
            ls.bind(p)
            ls.listen(64)
            threading.Thread(target=_serve_host, args=(ls, host, port), daemon=True).start()
            paths[name] = p
        env[BRIDGES] = json.dumps(paths)
    r = subprocess.run(["unshare", "--user", "--map-root-user"] + ids + ["--net", "--mount", "--propagation", "private",
                        sys.executable, "-I"] + sys.argv, env=env)
    sys.exit(r.returncode)


def _bridges_env(bridges, env):
    if not bridges:
        return
    d = tempfile.mkdtemp(prefix="titer-bridge-")
    os.chmod(d, 0o755)
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    paths = {}
    for name, (host, port) in bridges.items():
        p = os.path.join(d, name)
        ls = socket.socket(socket.AF_UNIX)
        ls.bind(p)
        ls.listen(64)
        threading.Thread(target=_serve_host, args=(ls, host, port), daemon=True).start()
        paths[name] = p
    env[BRIDGES] = json.dumps(paths)


LINKS = (("client", "c0", "c1", "10.1.0", "fd01:", []), ("server", "s0", "s1", "10.2.0", "fd02:", ["3"]))
# 127.0.0.0/8 on Linux is the host's own as a whole; the BSDs own only the addresses given to the loopback
# interface. The tests bind and listen on 127.0.0.2 to 127.0.0.255 too, and on a few addresses of other /24s of
# 127/8 (limits counted per /24): the router of the lab gets them.
LOOP_MORE = ("127.0.1.61", "127.0.2.62", "127.0.4.64", "127.0.5.1", "127.0.5.2", "127.0.5.3", "127.0.5.65",
             "127.0.6.1", "127.0.7.1", "127.0.8.1", "127.0.9.5", "127.9.9.9")
LOOP_ALIASES = ("i=2; while [ $i -le 255 ]; do ifconfig %s inet 127.0.0.$i/32 alias || exit 1; i=$((i+1)); done; "
                "for a in " + " ".join(LOOP_MORE) + "; do ifconfig %s inet $a/32 alias || exit 1; done")

# an address of the server network that never answers: on Linux a neighbour that never replies, so a connect waits
# for titer's connect timeout. In the OpenBSD lab such a connect ended before titer's timeout, and on FreeBSD a
# blackhole route ends it with an error; on the BSDs the server has the address, and a filter on the server's side
# drops what is sent to it.
SILENT = ("fd02::77",)


def _freebsd_build(undo):
    j = "nl%d" % os.getpid()
    sh("kldload", "-n", "if_epair", check=False)
    sh("jail", "-c", f"name={j}", "persist", "vnet", "children.max=3", "path=/", f"host.hostname={j}")   # a test's third (bsd_ns)
    first = lambda: sh("jail", "-r", j, check=False)                    # noqa: E731
    undo.append(first)
    eps = []
    for child, here, there, net4, net6, extra in LINKS:
        sh("jail", "-c", f"name={j}.{child}", "persist", "vnet", "path=/", f"host.hostname={child}")
        a = sh("ifconfig", "epair", "create").stdout.strip()
        b = a[:-1] + "b"
        eps.append((a, here, there))
        sh("ifconfig", a, "vnet", j)
        sh("ifconfig", b, "vnet", f"{j}.{child}")
        R = ("jexec", j)
        C = ("jexec", f"{j}.{child}")
        for x in (R, C):                          # no duplicate address detection (the addresses are the lab's)
            sh(*x, "sysctl", "-q", "net.inet6.ip6.dad_count=0")
            sh(*x, "ifconfig", "lo0", "inet", "127.0.0.1/8", "up")
            sh(*x, "ifconfig", "lo0", "inet6", "::1/128")
        if child == "client":
            sh(*R, "sh", "-c", LOOP_ALIASES % ("lo0", "lo0"))
        sh(*R, "ifconfig", a, "name", here)
        sh(*C, "ifconfig", b, "name", there)
        sh(*R, "ifconfig", here, "inet", f"{net4}.1/24", "up")
        sh(*R, "ifconfig", here, "inet6", "-ifdisabled", f"{net6}:1/64")
        sh(*C, "ifconfig", there, "inet", f"{net4}.2/24", "up")
        sh(*C, "ifconfig", there, "inet6", "-ifdisabled", f"{net6}:2/64")
        for x in extra:
            sh(*C, "ifconfig", there, "inet", f"{net4}.{x}/24", "alias")
            sh(*C, "ifconfig", there, "inet6", f"{net6}:{x}/64", "alias")
        sh(*C, "route", "-q", "add", "default", f"{net4}.1")
        sh(*C, "route", "-q", "add", "-inet6", "default", f"{net6}:1")
    sh("jexec", j, "sysctl", "-q", "net.inet.ip.forwarding=1", "net.inet6.ip6.forwarding=1")
    sh("kldload", "-n", "pf", check=False)
    # ipfw beside pf, accepting by default (keep_client_ip: titer's rules take the servers' answers to the client's
    # address to titer, `titer system show`); loaded before the lab's jails and taken out after, when the lab loaded it
    if sh("kldstat", "-q", "-m", "ipfw", check=False).returncode:
        sh("kenv", "-q", "net.inet.ip.fw.default_to_accept=1")
        sh("kldload", "ipfw")
        undo.insert(0, lambda: sh("kldunload", "ipfw", check=False))
    S = ("jexec", f"{j}.server")
    for a in SILENT:
        sh(*S, "ifconfig", "s1", "inet6" if ":" in a else "inet", a + ("/128" if ":" in a else "/32"), "alias")
    sh(*S, "pfctl", "-q", "-f", "-", input="pass all no state\n" + "".join(
        f"block drop quick {'inet6' if ':' in a else 'inet'} to {a}\n" for a in SILENT))
    sh(*S, "pfctl", "-q", "-e", check=False)

    def gone():                                   # the epairs back on the host under their own names
        for a, here, _ in eps:
            sh("jexec", j, "ifconfig", here, "name", a, check=False)
        # a TCP connection of the lab's in TIME_WAIT holds its jail after jail -r, and the jail's vnet ends later,
        # from prison_deref, giving its interfaces back then; FreeBSD 15.2's pf can be left with a freed kif of
        # such an interface (a kernel panic at the next interface made: H1039). The jails' connections are dropped
        # first, so that each vnet ends with jail -r, and the epairs are destroyed once both their ends are back
        for x in (f"{j}.client", f"{j}.server", j):
            sh("jexec", x, "tcpdrop", "-a", check=False)
        for child in ("client", "server"):
            sh("jail", "-r", f"{j}.{child}", check=False)
        sh("jail", "-r", j, check=False)
        for a, _, there in eps:
            end = time.monotonic() + 30           # back under the names they had in the jails
            while time.monotonic() < end:
                names = sh("ifconfig", "-l").stdout.split()
                if a in names and there in names:
                    break
                time.sleep(0.1)
            r = sh("ifconfig", a, "destroy", check=False)
            if r.returncode:
                print(f"netlab: {a} not destroyed: {r.stderr.strip()}", file=sys.stderr)
    undo[undo.index(first)] = gone
    return {"kind": "freebsd", "router": j, "client": "client", "server": "server",
            "if": {n: n for n in ("c0", "c1", "s0", "s1")}}, ["jexec", "-d", os.getcwd(), j]


def _openbsd_free_domains(n):
    """n routing domains nothing uses: no interface, no route, no process (ids from 200)"""
    used = set()
    for line in sh("ps", "-axo", "rtable=").stdout.split():
        used.add(int(line))
    found = []
    for t in range(200, 256):
        if t in used or sh("ifconfig", f"lo{t}", check=False).returncode == 0:
            continue
        r = sh("route", "-T", str(t), "-n", "show", check=False)
        if r.returncode == 0 and any(l[:1].isdigit() or l[:2] == "fd" for l in r.stdout.splitlines()):
            continue
        found.append(t)
        if len(found) == n:
            return found
    raise RuntimeError("no three unused routing domains among 200-255")


def _openbsd_build(undo):
    R, C, S = _openbsd_free_domains(3)
    made = []

    def gone():
        for t in (C, S, R):
            sh("pkill", "-KILL", "-T", str(t), check=False)
        time.sleep(0.2)
        for i in made:
            sh("ifconfig", i, "destroy", check=False)
        for t in (C, S, R):
            sh("ifconfig", f"lo{t}", "destroy", check=False)
    undo.append(gone)
    ifs = {}
    unit = R * 10
    for (child, here, there, net4, net6, extra), dom in zip(LINKS, (C, S)):
        a, b = f"pair{unit}", f"pair{unit + 1}"
        unit += 2
        for i, d in ((a, R), (b, dom)):
            sh("ifconfig", i, "create")
            made.append(i)
            sh("ifconfig", i, "rdomain", str(d))
        sh("ifconfig", a, "patch", b)
        ifs[here], ifs[there] = a, b
        sh("ifconfig", a, "inet", f"{net4}.1/24", "up")
        sh("ifconfig", a, "inet6", f"{net6}:1/64")
        sh("ifconfig", b, "inet", f"{net4}.2/24", "up")
        sh("ifconfig", b, "inet6", f"{net6}:2/64")
        for x in extra:
            sh("ifconfig", b, "inet", f"{net4}.{x}/24", "alias")
            sh("ifconfig", b, "inet6", f"{net6}:{x}/64", "alias")
        sh("route", "-T", str(dom), "-qn", "add", "default", f"{net4}.1")
        sh("route", "-T", str(dom), "-qn", "add", "-inet6", "default", f"{net6}:1")
    for t in (R, C, S):
        sh("ifconfig", f"lo{t}", "inet", "127.0.0.1/8", "up")
        sh("ifconfig", f"lo{t}", "inet6", "::1/128")
    sh("sh", "-c", LOOP_ALIASES % (f"lo{R}", f"lo{R}"))
    for a in SILENT:
        sh("ifconfig", ifs["s1"], "inet6" if ":" in a else "inet", a + ("/128" if ":" in a else "/32"), "alias")
    pf_anchor("".join(f"block drop quick on {ifs['s1']} {'inet6' if ':' in a else 'inet'} to {a}\n" for a in SILENT))
    time.sleep(1)                                 # the IPv6 addresses past duplicate address detection
    return {"kind": "openbsd", "router": R, "client": C, "server": S, "if": ifs}, ["route", "-T", str(R), "exec"]


ETC_SWAPPED = ("/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf")
# OpenBSD: pf is one ruleset for the host and every routing domain. A test's rules go into the anchor titer-test,
# which the main ruleset references only while a lab needs it: /etc/pf.conf with that one line added and without its
# "load anchor" lines (the rules of other anchors are not loaded again; the file is not changed; pf keeps its
# states). Undone by loading the main ruleset of /etc/pf.conf, again without its "load anchor" lines (PF_MARK.conf),
# and flushing titer-test: by the lab's end, by the next lab's start, or by a timer after PF_ROLLBACK_S should the
# lab be killed (PF_MARK names its pid).
PF_MARK, PF_ANCHOR, PF_ROLLBACK_S = "/var/run/titer-netlab.pf", "titer-test", 1800


def _pf_restore():
    if not OPENBSD or not os.path.exists(PF_MARK):
        return
    try:
        os.killpg(int(open(PF_MARK).read().strip() or 0), signal.SIGKILL)     # the timer and its sleep
    except (OSError, ValueError):
        pass
    sh("pfctl", "-q", "-f", PF_MARK + ".conf")
    sh("pfctl", "-q", "-a", PF_ANCHOR, "-F", "rules", check=False)
    for f in (PF_MARK, PF_MARK + ".rules", PF_MARK + ".conf"):
        if os.path.exists(f):
            os.unlink(f)


def pf_anchor(rules):
    """OpenBSD: add rules (pf.conf(5) text, every rule quick) to the anchor titer-test, the main ruleset made to
    reference it at its end (its rules are quick: the main ruleset has no quick rule; see above)."""
    if not os.path.exists(PF_MARK):
        conf = "".join(l for l in open("/etc/pf.conf").read().splitlines(True) if l.split()[:1] != ["load"])
        with open(PF_MARK + ".conf", "w") as f:
            f.write(conf)
        timer = subprocess.Popen(["sh", "-c", f"sleep {PF_ROLLBACK_S}; pfctl -q -f {PF_MARK}.conf; "
                                  f"pfctl -q -a {PF_ANCHOR} -F rules; rm -f {PF_MARK} {PF_MARK}.rules {PF_MARK}.conf"],
                                 start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open(PF_MARK, "w").write(str(timer.pid))
        sh("pfctl", "-q", "-f", "-", input=conf + f'\nanchor "{PF_ANCHOR}"\n')
    with open(PF_MARK + ".rules", "a") as f:     # the rules of this lab so far, its outer and inner process
        f.write(rules)
    sh("pfctl", "-q", "-a", PF_ANCHOR, "-f", PF_MARK + ".rules")
LOCK = "/var/run/titer-netlab.lock"

# curl's exit status when a proxy answers CONNECT with an error status (403, 407, 502): 56 up to curl 8.5 at least, 7
# with curl 8.23 and 8.24 (measured: the same 403 answer, curl 8.5.0 exits 56, 8.23.0 and 8.24.0 exit 7); the checks
# look at curl's message ("CONNECT tunnel failed, response N") too
CURL_TUNNEL_REFUSED = (56, 7)


def _etc_restore():
    for f in ETC_SWAPPED:
        b = f + ".titer-netlab"
        if os.path.exists(b):
            shutil.copy2(b, f)
            os.unlink(b)


def _etc_save():
    _etc_restore()                                # a copy left by a run that was killed goes back first
    _pf_restore()
    for f in ETC_SWAPPED:
        if os.path.exists(f):
            shutil.copy2(f, f + ".titer-netlab")


def etc_file(src, dst):
    """The test sees src as dst (/etc/hosts, /etc/resolv.conf, /etc/nsswitch.conf). Linux: a bind mount in the
    test's own mount namespace; FreeBSD and OpenBSD: the host's file replaced until the lab ends (see above)."""
    if LINUX:
        return sh("mount", "--bind", src, dst)
    if OPENBSD and dst == "/etc/nsswitch.conf":
        # no nsswitch there: the lookup line of resolv.conf orders the sources, and without one the resolver asks
        # DNS first. The lab gives it the order of the tests' nsswitch.conf ("files dns"): the hosts file first.
        return _openbsd_lookup()
    if dst not in ETC_SWAPPED or not os.path.exists(dst + ".titer-netlab"):
        raise RuntimeError(f"etc_file: {dst} is not a file the lab keeps a copy of")
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:                     # in place: the mode and owner stay; titer and the resolver read a
        f.write(data)                              # plain file
    os.unlink(src)                                 # src becomes a link to dst: what the test writes to src later
    os.symlink(dst, src)                           # lands in dst, as through the bind mount
    if OPENBSD:                                    # also for /etc/hosts alone: its order of families
        _openbsd_lookup()


def _openbsd_lookup():
    """OpenBSD's resolver: the hosts file before DNS (its default is DNS first), and a name's IPv6 addresses before
    its IPv4 ones (its default is IPv4 first), as the tests order the addresses of their names (resolv.conf(5)). The
    root domain unless the test names one: without a domain line the domain is that of the host's name (openbsd.lan),
    and a name whose lookup fails would be looked up again in it, which the tests' resolver configurations exclude"""
    with open("/etc/resolv.conf") as f:
        lines = [l for l in f.read().splitlines() if l.split()[:1] not in (["lookup"], ["family"])]
    if not any(l.split()[:1] in (["domain"], ["search"]) for l in lines):
        lines.append("domain .")
    with open("/etc/resolv.conf", "w") as f:
        f.write("\n".join(lines + ["lookup file bind", "family inet6 inet4"]) + "\n")


DEVLOG = "TITER_TEST_DEVLOG"


def _devlog(env, undo):
    """FreeBSD: /dev/log (devfs's link to syslogd's /var/run/log) to a socket path of the test's, back after the lab;
    syslogd and syslog(3) use /var/run/log, which stays as it is. No mount namespace there, and a nullfs mount on
    /var/run would hide syslogd's socket and every pid file from the whole host."""
    was = os.readlink("/dev/log")
    d = tempfile.mkdtemp(prefix="titer-devlog-")
    os.chmod(d, 0o755)
    env[DEVLOG] = os.path.join(d, "log")
    sh("ln", "-sfh", env[DEVLOG], "/dev/log")
    undo.append(lambda: (sh("ln", "-sfh", was, "/dev/log", check=False), shutil.rmtree(d, ignore_errors=True)))


def _bsd_reexec(bridges, devlog=False):
    """FreeBSD and OpenBSD: build the lab as root, re-run the test in the router, take the lab down after."""
    if os.geteuid() != 0:
        print("SKIP: the network lab needs root on %s (vnet jails / routing domains): run the test with doas"
              % ("FreeBSD" if FREEBSD else "OpenBSD"))
        sys.exit(77)
    env = dict(os.environ, **{INNER: "1", "TITER_MORE_IDS": "1"})
    _bridges_env(bridges, env)
    # root's login class may hold the descriptors low (OpenBSD: 128, hard 1024); the Linux lab inherits the user's
    import resource
    want = 65536
    if OPENBSD:
        # the file table is one for the whole system: the lab's two processes together take at most half of it
        want = min(want, int(sh("sysctl", "-n", "kern.maxfiles").stdout) // 4)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, want))
    elif soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("FAIL: another network lab runs (%s)" % LOCK)
        sys.exit(1)
    undo = [_etc_restore, _pf_restore]
    rc = 1
    try:
        if OPENBSD:
            _resolvd_pause(undo)
        _etc_save()
        if devlog and FREEBSD:
            _devlog(env, undo)
        lab, pre = (_freebsd_build if FREEBSD else _openbsd_build)(undo)
        env[LABENV] = json.dumps(lab)
        keep = ()
        if FREEBSD:
            mine, theirs = socket.socketpair()
            threading.Thread(target=_host_serve, args=(mine,), daemon=True).start()
            env[HOSTQ], keep = str(theirs.fileno()), (theirs.fileno(),)
        rc = subprocess.run(pre + [sys.executable, "-I"] + sys.argv, env=env, cwd=os.getcwd(), pass_fds=keep).returncode
    finally:
        for f in reversed(undo):
            f()
    sys.exit(rc)


PROCSTAT_FLAGS = ("-e", "-f", "-l", "-r", "-s", "-t")


def _host_cmd_ok(cmd):
    """the commands the outer process runs for the test in the jail (host_cmd): procstat FLAG PID of PROCSTAT_FLAGS,
    and limits -P PID -S|-H -n N"""
    num = (lambda x: isinstance(x, str) and x.isdigit() and int(x) > 0)
    if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
        return False
    if len(cmd) == 3 and cmd[0] == "procstat" and cmd[1] in PROCSTAT_FLAGS and num(cmd[2]):
        return True
    return len(cmd) == 6 and cmd[:2] == ["limits", "-P"] and num(cmd[2]) and cmd[3] in ("-S", "-H") and \
        cmd[4] == "-n" and num(cmd[5])


def _host_serve(sock):
    """FreeBSD, the outer process on the host: the commands of _host_cmd_ok for the test in the router's jail
    (host_cmd), one request per line, a JSON list; the answer a JSON line [exit status, output, errors]"""
    f = sock.makefile("rw")
    for line in f:
        try:
            cmd = json.loads(line)
        except ValueError:
            cmd = None
        r = subprocess.run(cmd, capture_output=True, text=True) if _host_cmd_ok(cmd) else None
        f.write(json.dumps([r.returncode, r.stdout, r.stderr] if r else [2, "", "refused"]) + "\n")
        f.flush()


_HOSTQ = []
_HOSTQ_LOCK = threading.Lock()


def host_cmd(*cmd, check=True):
    """FreeBSD: cmd (procstat or limits -P, _host_cmd_ok) as root of the host. A process may turn tracing of itself
    off (procctl(2) PROC_TRACE_CTL), which root may pass over but root in a jail may not: the descriptors and
    environment of a process are read, and its limits set, as a tracer does it. In the router's jail of the lab the outer
    process runs cmd (_host_serve); elsewhere this process. A CompletedProcess, as sh()."""
    cmd = [str(x) for x in cmd]
    fd = os.environ.get(HOSTQ)
    if not fd or not os.environ.get(INNER):
        return sh(*cmd, check=check)
    with _HOSTQ_LOCK:
        if not _HOSTQ:
            _HOSTQ.append(socket.socket(fileno=int(fd)).makefile("rw"))
        _HOSTQ[0].write(json.dumps(cmd) + "\n")
        _HOSTQ[0].flush()
        rc, out, err = json.loads(_HOSTQ[0].readline() or '[2, "", "no answer"]')
    if check and rc:
        raise RuntimeError(f"{' '.join(cmd)}: exit {rc}\n{out}{err}")
    return subprocess.CompletedProcess(cmd, rc, out, err)


def procstat(flag, pid, check=False):
    """procstat FLAG PID through host_cmd (FreeBSD)"""
    return host_cmd("procstat", flag, pid, check=check)


def _resolvd_pause(undo):
    """OpenBSD: resolvd(8) rewrites /etc/resolv.conf whenever it is edited, the nameservers it learned (dhcpleased(8)
    on the host's own interfaces) put before the lines of the file: the lab's resolv.conf would name the host's servers
    first, which no routing domain of the lab reaches. Stopped while the lab has the file, started after the file is
    back (it builds it anew) when it is enabled: also after a lab that was killed before its end."""
    if "resolvd" not in sh("rcctl", "ls", "on", check=False).stdout.split():
        return
    sh("rcctl", "stop", "resolvd", check=False)
    undo.insert(0, lambda: sh("rcctl", "start", "resolvd", check=False))    # the undo runs last to first


def sh(*cmd, check=True, **kw):
    r = subprocess.run(list(cmd), capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: exit {r.returncode}\n{r.stdout}{r.stderr}")
    return r


class BsdNs:
    """FreeBSD: a child jail of the router's; OpenBSD: a routing domain (made by _bsd_reexec)."""

    def __init__(self, name):
        self.name = name
        self.where = _BSD[name]
        self.pid = None

    def argv(self, *cmd):
        if FREEBSD:
            return ["jexec", "-d", os.getcwd(), self.where] + list(cmd)
        return ["route", "-T", str(self.where), "exec"] + list(cmd)

    def run(self, *cmd, check=True, timeout=60, **kw):
        return sh(*self.argv(*cmd), check=check, timeout=timeout, **kw)

    def popen(self, *cmd, **kw):
        return subprocess.Popen(self.argv(*cmd), **kw)

    def close(self):
        pass


class Netns:
    """A child network namespace held open by `sleep`."""

    def __init__(self, name):
        self.name = name
        # no inherited stdio, and the holder dies with this process: nothing leaks after a crash
        self.holder = subprocess.Popen(["unshare", "--net", "setpriv", "--pdeathsig", "KILL", "sleep", "infinity"],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, close_fds=True)
        for _ in range(100):                      # wait until the holder is in its own namespace
            try:
                if os.readlink(f"/proc/{self.holder.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                    break
            except OSError:
                pass
            time.sleep(0.01)
        self.pid = self.holder.pid

    def argv(self, *cmd):
        return ["nsenter", "-t", str(self.pid), "-n", "--"] + list(cmd)

    def run(self, *cmd, check=True, timeout=60, **kw):
        return sh(*self.argv(*cmd), check=check, timeout=timeout, **kw)

    def popen(self, *cmd, **kw):
        return subprocess.Popen(self.argv(*cmd), **kw)

    def close(self):
        self.holder.kill()
        self.holder.wait()


class Lab:
    def __init__(self, nft_rules, routing=False):
        """routing=True adds a second router-server link (router s2 10.3.0.1 / fd03::1, server s3
        10.3.0.2 / fd03::2) reachable for the server networks only through a higher-metric route,
        an extra router address 10.2.0.10 / fd02::10, and policy routing: firewall mark 2 sends
        traffic over the second link (table 102)."""
        self.procs = []
        self.client = self.server = None
        atexit.register(self.close)       # also on an early exit (failure, exception, fail-fast)
        self.s2 = None
        if not LINUX:
            if nft_rules.strip():
                print("SKIP: this test's firewall rules or policy routing have no %s form in the lab yet"
                      % ("FreeBSD" if FREEBSD else "OpenBSD"))
                sys.exit(77)
            self.client, self.server = BsdNs("client"), BsdNs("server")
            if routing:
                (self._freebsd_routing if FREEBSD else self._openbsd_routing)()
            return
        try:
            self._setup(nft_rules)
            if routing:
                self._routing()
        except BaseException:
            self.close()
            raise

    def _routing(self):
        # the server answers ARP for 10.2.0.2 on s3 (another interface of the server) and takes the asymmetric
        # replies, whatever the host's defaults: a new namespace inherits the host's IPv4 settings
        # (net.core.devconf_inherit_init_net 0), and a host with arp_ignore 1 left the second link unanswered
        for ns in (None, self.server):
            cmd = ("sh", "-c", "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 2 > $f; done; "
                   "for f in /proc/sys/net/ipv4/conf/*/arp_ignore; do echo 0 > $f; done")
            (ns.run(*cmd) if ns else sh(*cmd))
        sh("ip", "link", "add", "s2", "type", "veth", "peer", "name", "s3", "netns", str(self.server.pid))
        sh("ip", "addr", "add", "10.3.0.1/24", "dev", "s2")
        sh("ip", "-6", "addr", "add", "fd03::1/64", "dev", "s2", "nodad")
        sh("ip", "link", "set", "s2", "up")
        self.server.run("ip", "addr", "add", "10.3.0.2/24", "dev", "s3")
        self.server.run("ip", "-6", "addr", "add", "fd03::2/64", "dev", "s3", "nodad")
        self.server.run("ip", "link", "set", "s3", "up")
        sh("ip", "addr", "add", "10.2.0.10/24", "dev", "s0")
        sh("ip", "-6", "addr", "add", "fd02::10/64", "dev", "s0", "nodad")
        # the server networks over the second link too, but only as a fallback: a metric above
        # the connected routes (IPv4: 0, IPv6: 256), so that normal traffic keeps using s0
        sh("ip", "route", "add", "10.2.0.0/24", "dev", "s2", "metric", "1024")
        sh("ip", "-6", "route", "add", "fd02::/64", "dev", "s2", "metric", "1024")
        for fam in ("-4", "-6"):
            sh("ip", fam, "rule", "add", "fwmark", "2", "lookup", "102")
        sh("ip", "route", "add", "10.2.0.0/24", "dev", "s2", "table", "102")
        sh("ip", "-6", "route", "add", "fd02::/64", "dev", "s2", "table", "102")
        # the TPROXY routing (mark 1 -> table 100) is set up by the tests from handbook chapter 7

    def _freebsd_routing(self):
        """FreeBSD: a mark is the connection's FIB (SO_SETFIB). The router's vnet gets FIB 2 (net.fibs is the vnet's
        own), which reaches the server networks over a second epair (s2, s3) only: what Linux's mark 2 -> table 102
        does. FreeBSD answers ARP only for the receiving interface's own addresses, so FIB 2 routes them through
        the server's s3 address, not over the link as Linux's table 102 does; a FIB has no metrics, so the main
        table keeps no fallback over s2."""
        sh("sysctl", "-q", "net.fibs=3")
        a = sh("ifconfig", "epair", "create").stdout.strip()
        sh("ifconfig", a, "name", "s2")
        self.s2 = "s2"
        sh("ifconfig", a[:-1] + "b", "vnet", self.server.where)
        self.server.run("ifconfig", a[:-1] + "b", "name", "s3")
        sh("ifconfig", "s2", "inet", "10.3.0.1/24", "up")
        sh("ifconfig", "s2", "inet6", "-ifdisabled", "fd03::1/64")
        self.server.run("ifconfig", "s3", "inet", "10.3.0.2/24", "up")
        self.server.run("ifconfig", "s3", "inet6", "-ifdisabled", "fd03::2/64")
        addr_add(None, "s0", "10.2.0.10/24")
        addr_add(None, "s0", "fd02::10/64")
        # FIB 2: the second link (net.add_addr_allfibs 0 puts its connected route in FIB 0 only), and the server
        # networks through it
        sh("setfib", "2", "route", "-q", "add", "-net", "10.3.0.0/24", "-interface", "s2")
        sh("setfib", "2", "route", "-q", "add", "-inet6", "-net", "fd03::/64", "-interface", "s2")
        sh("setfib", "2", "route", "-q", "add", "-net", "10.2.0.0/24", "10.3.0.2")
        sh("setfib", "2", "route", "-q", "add", "-inet6", "-net", "fd02::/64", "fd03::2")

    def _openbsd_routing(self):
        """OpenBSD: a mark is the connection's routing table (SO_RTABLE), and a table other than a domain's own
        belongs to routing domain 0 (the host's), so mark 2 is routing domain 2 here: the router's end of the second
        link (s2) is in it, with the server networks through the server's s3, what Linux's mark 2 -> table 102 does.
        Only a titer as root sets a table other than its process's. Taken only when nothing uses domain 2."""
        # a routing table stays once made (OpenBSD removes none): in use is an interface, a process or a route in it
        routes = sh("route", "-T", "2", "-n", "show", check=False)
        if (re.search(r"\brdomain 2\b", sh("ifconfig").stdout) or
                any(int(x) == 2 for x in sh("ps", "-axo", "rtable=").stdout.split()) or
                (routes.returncode == 0 and re.search(r"^[0-9a-f:.]+(/\d+)?\s|^default\s", routes.stdout, re.M))):
            print("SKIP: routing domain 2 (the lab's mark 2) is in use on this host")
            sys.exit(77)
        unit = int(_BSD["router"]) * 10 + 8
        a, b = f"pair{unit}", f"pair{unit + 1}"
        self.s2 = (a, b, "lo2")
        for i, d in ((a, 2), (b, self.server.where)):
            sh("ifconfig", i, "create")
            sh("ifconfig", i, "rdomain", str(d))
        sh("ifconfig", a, "patch", b)
        IF["s2"], IF["s3"] = a, b
        sh("ifconfig", "lo2", "inet", "127.0.0.1/8", "up")
        sh("ifconfig", a, "inet", "10.3.0.1/24", "up")
        sh("ifconfig", a, "inet6", "fd03::1/64")
        sh("ifconfig", b, "inet", "10.3.0.2/24", "up")
        sh("ifconfig", b, "inet6", "fd03::2/64")
        addr_add(None, "s0", "10.2.0.10/24")
        addr_add(None, "s0", "fd02::10/64")
        time.sleep(1)                             # the IPv6 addresses past duplicate address detection
        sh("route", "-T", "2", "-qn", "add", "-net", "10.2.0.0/24", "10.3.0.2")
        sh("route", "-T", "2", "-qn", "add", "-inet6", "fd02::/64", "fd03::2")

    def _setup(self, nft_rules):
        sh("ip", "link", "set", "lo", "up")
        self.client = Netns("client")
        self.server = Netns("server")
        for ns, here, there, net4, net6, extra in (
                (self.client, "c0", "c1", "10.1.0", "fd01:", []),
                (self.server, "s0", "s1", "10.2.0", "fd02:", ["3"])):
            sh("ip", "link", "add", here, "type", "veth", "peer", "name", there, "netns", str(ns.pid))
            sh("ip", "addr", "add", f"{net4}.1/24", "dev", here)
            sh("ip", "-6", "addr", "add", f"{net6}:1/64", "dev", here, "nodad")
            sh("ip", "link", "set", here, "up")
            ns.run("ip", "link", "set", "lo", "up")
            ns.run("ip", "addr", "add", f"{net4}.2/24", "dev", there)
            ns.run("ip", "-6", "addr", "add", f"{net6}:2/64", "dev", there, "nodad")
            for x in extra:
                ns.run("ip", "addr", "add", f"{net4}.{x}/24", "dev", there)
                ns.run("ip", "-6", "addr", "add", f"{net6}:{x}/64", "dev", there, "nodad")
            ns.run("ip", "link", "set", there, "up")
            ns.run("ip", "route", "add", "default", "via", f"{net4}.1")
            ns.run("ip", "-6", "route", "add", "default", "via", f"{net6}:1")
        for f in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
            with open(f, "w") as fh:
                fh.write("1")
        r = subprocess.run(["nft", "-f", "-"], input=nft_rules, text=True, capture_output=True)
        if r.returncode:
            raise RuntimeError("nft: " + r.stderr)

    def start(self, ns, *cmd, **kw):
        # killed by the kernel when this test process ends, however it ends (also SIGKILL); on the BSDs the lab's
        # end does it (the jails removed, the routing domains' processes ended)
        if LINUX:
            cmd = ("setpriv", "--pdeathsig", "KILL") + tuple(cmd)
        kw.setdefault("stdin", subprocess.DEVNULL)       # as a service runs: nothing on stdin
        p = (ns.popen(*cmd, **kw) if ns else subprocess.Popen(list(cmd), **kw))
        self.procs.append(p)
        return p

    def close(self):
        for p in self.procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        self.procs = []
        if self.s2:                       # FreeBSD: destroyed from the router, its pair in the server jail with it
            for i in ([self.s2] if FREEBSD else self.s2):
                sh("ifconfig", i, "destroy", check=False)
            self.s2 = None
        for ns in (self.client, self.server):
            if ns:
                ns.close()
        self.client = self.server = None


def divert_listeners(conf):
    """A titer.conf for the lab's redirect (redirect()): OpenBSD's divert-to delivers a connection only to a socket
    bound to the address the rule names (pf answers a reset otherwise; titer.conf(5), titer -t warns), so a transparent
    or tproxy listener on any address is bound to the router's address of its family on the client side (10.1.0.1,
    fd01::1, the redirect's target; "*:PORT" to 10.1.0.1); elsewhere (nftables, pf rdr-to) the text is returned unchanged."""
    if not OPENBSD:
        return conf
    out = []
    for line in conf.splitlines(True):
        w = line.split()
        if len(w) >= 3 and w[0] == "listen" and w[2] in ("transparent", "tproxy"):
            line = line.replace("listen 0.0.0.0:", "listen 10.1.0.1:", 1).replace("listen [::]:", "listen [fd01::1]:", 1)
            line = line.replace("listen *:", "listen 10.1.0.1:", 1)     # "*:PORT": the IPv4 side, the lab's redirect
        out.append(line)
    return "".join(out)


def wait_port(ns, host, port, timeout=10):
    """Wait until something listens on host:port inside ns."""
    t = time.time() + timeout
    while time.time() < t:
        if listening(ns, port):
            return
        time.sleep(0.05)
    raise RuntimeError(f"nothing listens on {host}:{port}")


def listening(ns, port, proto="tcp"):
    """Whether a socket of ns listens on port (TCP; proto "udp": is bound to it)."""
    run = ns.run if ns else (lambda *c, **k: sh(*c, **k))
    if LINUX:
        return bool(run("ss", "-Hl" + ("tn" if proto == "tcp" else "un"), f"sport = :{port}", check=False).stdout.strip())
    if FREEBSD:                                   # inside a jail sockstat lists the jail's sockets only
        out = run("sockstat", "-l" if proto == "tcp" else "", "-P", proto, "-p", str(port), "-q", check=False).stdout
        return any(l.split()[4:5] for l in out.splitlines())
    # OpenBSD: netstat lists every routing domain's sockets; the lab's addresses are its own
    out = run("netstat", "-an", "-p", proto, check=False).stdout
    return any(l.split()[3].endswith(f".{port}") and (proto != "tcp" or "LISTEN" in l)
               for l in out.splitlines() if len(l.split()) > 3 and l.split()[0].startswith(proto))


def addr_add(ns, ifname, cidr):
    """Add an address (a.b.c.d/n or x::y/n) to the lab's interface ifname (c0, c1, s0, s1) of ns."""
    run = ns.run if ns else (lambda *c, **k: sh(*c, **k))
    if LINUX:
        return run("ip", *(["-6"] if ":" in cidr else []), "addr", "add", cidr, "dev", ifname,
                   *(["nodad"] if ":" in cidr else []))
    fam = "inet6" if ":" in cidr else "inet"
    r = run("ifconfig", IF[ifname], fam, cidr, "alias", check=False)
    if r.returncode:                  # a second address of a network the interface has: a host mask on the BSDs
        r = run("ifconfig", IF[ifname], fam, cidr.split("/")[0] + ("/128" if ":" in cidr else "/32"), "alias")
    return r


_ROUTER_PF = []


def redirect(ifname, dst, port, to, to_port, to6=None, proto="tcp"):
    """In the router: TCP arriving on the lab interface ifname for dst:port goes to the transparent listener
    to:to_port. dst None: any destination, IPv4 to `to` and IPv6 to `to6` (when given); port: one or a list.
    Linux: an nftables redirect; FreeBSD: pf rdr of the router's own vnet (titer reads the original destination
    from pf's state); OpenBSD: pf divert-to in the anchor titer-test. proto "udp" (a quic listener): FreeBSD's pf rdr
    and OpenBSD's divert-to as `titer system apply` loads them (Linux takes QUIC by TPROXY, handbook chapter 7); on
    OpenBSD the listener is bound to `to` (divert-to reaches only a socket bound to the address its rule names)."""
    if proto != "tcp" and LINUX:
        raise RuntimeError("netlab.redirect: udp is the BSDs' form; Linux uses the TPROXY blocks of chapter 7")
    ports = [port] if isinstance(port, int) else list(port)
    pl = ", ".join(map(str, ports))
    pf_ports = f"{{ {pl} }}" if len(ports) > 1 else pl
    targets = [(":" in dst, dst, to)] if dst else [(False, "any", to)] + ([(True, "any", to6)] if to6 else [])
    if LINUX:
        name = "titer_rdr%d" % len(_ROUTER_PF)
        _ROUTER_PF.append(name)
        match = "" if not dst else f"{'ip6' if ':' in dst else 'ip'} daddr {dst} "
        return sh("nft", "-f", "-", input=f"table inet {name} {{\n chain p {{\n  type nat hook prerouting priority dstnat;"
                  f"\n  iifname {ifname} {match}tcp dport {{ {pl} }} redirect to :{to_port}\n }}\n}}\n")
    rules = [("inet6" if v6 else "inet", d, t) for v6, d, t in targets]
    if FREEBSD:
        sh("kldload", "-n", "pf", check=False)
        _ROUTER_PF.extend(f"rdr pass on {ifname} {fam} proto {proto} to {d} port {pf_ports} -> {t} port {to_port}\n"
                          for fam, d, t in rules)
        sh("pfctl", "-q", "-f", "-", input="".join(_ROUTER_PF) + "pass all\n")
        return sh("pfctl", "-q", "-e", check=False)
    return pf_anchor("".join(f"pass in quick on {IF[ifname]} {fam} proto {proto} to {d} port {pf_ports} divert-to {t} "
                             f"port {to_port}\n" for fam, d, t in rules))


def redirect_clear():
    """The router's redirects of redirect() taken away again (FreeBSD: pf of the router's vnet passes all; OpenBSD:
    the anchor titer-test emptied); Linux: the tables redirect() made deleted."""
    if LINUX:
        for name in _ROUTER_PF:
            sh("nft", "delete", "table", "inet", name, check=False)
    elif FREEBSD:
        sh("pfctl", "-q", "-f", "-", input="pass all\n", check=False)
        sh("pfctl", "-q", "-F", "states", check=False)
    else:
        pf_anchor("")
    _ROUTER_PF.clear()


def bsd_ns(name, net4):
    """FreeBSD: one more child jail of the router's, NAME, joined to it by an epair: the router's end h0-like NAME0
    with NET4.1/24, the jail's NAME1 with NET4.2/24 and its default route through the router; a BsdNs of it. Taken
    down at the exit: its connections dropped, the epair destroyed from the router, the jail removed."""
    sh("jail", "-c", f"name={name}", "persist", "vnet", "path=/", f"host.hostname={name}")
    a = sh("ifconfig", "epair", "create").stdout.strip()
    sh("ifconfig", a, "name", f"{name}0")
    sh("ifconfig", a[:-1] + "b", "vnet", name)
    J = ("jexec", name)
    sh(*J, "ifconfig", a[:-1] + "b", "name", f"{name}1")
    sh(*J, "ifconfig", "lo0", "inet", "127.0.0.1/8", "up")
    sh("ifconfig", f"{name}0", "inet", f"{net4}.1/24", "up")
    sh(*J, "ifconfig", f"{name}1", "inet", f"{net4}.2/24", "up")
    sh(*J, "route", "-q", "add", "default", f"{net4}.1")

    def down():
        sh(*J, "tcpdrop", "-a", check=False)
        sh("ifconfig", f"{name}0", "destroy", check=False)
        sh("jail", "-r", name, check=False)
    import atexit
    atexit.register(down)
    _BSD[name] = name
    return BsdNs(name)


_DROPPED = {}


def drop_port(ns, ports):
    """Drop every TCP segment from and to the port (or ports) in ns, as a pulled cable (the kernel of ns no longer
    answers). Linux: an nftables table of ns; FreeBSD: pf of ns's own vnet; OpenBSD: the anchor titer-test (pf_anchor)
    on ns's interface. Calls add to the ports dropped before."""
    ports = [ports] if isinstance(ports, int) else list(ports)
    if LINUX:
        n = len(_DROPPED.setdefault(ns.name, []))
        _DROPPED[ns.name].extend(ports)
        p = ", ".join(map(str, ports))
        return ns.run("nft", "-f", "-", input=f"table inet vanish{n} {{\n chain o {{ type filter hook output priority 0; "
                      f"tcp sport {{ {p} }} drop; }}\n chain i {{ type filter hook input priority 0; tcp dport {{ {p} }} "
                      "drop; }\n}\n")
    rules = "".join(f"block drop quick proto tcp from any port {p}\nblock drop quick proto tcp to any port {p}\n"
                    for p in ports)
    if FREEBSD:
        # the rest passes without state, and the states made before go (pf looks a packet up in the states before
        # the rules: a connection of the port opened earlier, through the server's SILENT filter, would go on)
        _DROPPED[ns.name] = _DROPPED.get(ns.name, "") + rules
        sh("kldload", "-n", "pf", check=False)
        ns.run("pfctl", "-q", "-f", "-", input=_DROPPED[ns.name] + "pass all no state\n")
        ns.run("pfctl", "-q", "-F", "states", check=False)
        return ns.run("pfctl", "-q", "-e", check=False)
    i = IF["c1" if ns.name == "client" else "s1"]
    # dropped on ns's interface; elsewhere (the router's side) passed without state: the host's own rules would
    # answer a packet of a connection without state with a reset (block return), which no pulled cable gives
    r = pf_anchor(rules.replace("block drop quick ", f"block drop quick on {i} ") +
                  "".join(f"pass quick proto tcp from any port {p} no state\npass quick proto tcp to any port {p} no state\n"
                          for p in ports))
    # pf looks a packet up in the states before the rules: the states of the port's connections, made by the host's
    # own rules, are killed one by one by their ids (pfctl -ss -vv, pfctl -k id), so that their next packets meet the
    # block ("all tcp (RDOMAIN) ADDR:PORT -> (RDOMAIN) ADDR:PORT STATE", then "id: ID creatorid: ..." below it)
    hit = False
    for line in sh("pfctl", "-ss", "-vv").stdout.splitlines():
        m = re.match(r"\S+ tcp (?:\(\d+\) )?\S+?(?::|\[)(\d+)\]? (?:<-|->) (?:\(\d+\) )?\S+?(?::|\[)(\d+)\]? ", line)
        if m or not line.startswith(" "):
            hit = bool(m) and any(int(q) in ports for q in m.groups())
        elif hit and (i := re.match(r"\s+id: ([0-9a-f]+) ", line)):
            sh("pfctl", "-q", "-k", "id", "-k", i.group(1), check=False)
            hit = False
    return r


def local_addr(ns, addr):
    """Give the lab host ns one more address of its own (a /32 or /128): on a dummy interface on Linux, on lo0 of the
    jail on FreeBSD, on its end of the link to the router on OpenBSD. OpenBSD takes a packet for an address of
    another interface than the one it came in on only while forwarding is on (the strong host model: the IPv6
    one, net.inet6.ip6.forwarding 0, dropped the router's packets to an address on the domain's loopback, counted
    by netstat -s -p ip6 as received on wrong interface)."""
    v6 = ":" in addr
    if LINUX:
        if ns.run("ip", "link", "show", "md0", check=False).returncode:
            ns.run("ip", "link", "add", "md0", "type", "dummy")
            ns.run("ip", "link", "set", "md0", "up")
        return ns.run("ip", "addr", "add", addr + ("/128" if v6 else "/32"), "dev", "md0", *(["nodad"] if v6 else []))
    i = "lo0" if FREEBSD else IF["c1" if ns.name == "client" else "s1"]
    r = ns.run("ifconfig", i, "inet6" if v6 else "inet", addr + ("/128" if v6 else "/32"), "alias")
    if v6 and OPENBSD:
        time.sleep(1)                             # past duplicate address detection, as the lab's own addresses
    return r


def lo_up():
    """The loopback interface of the test's network up: Linux's new network namespace starts with lo down; the BSD
    lab's router (a vnet jail, a routing domain) has its loopback up with its addresses from the start."""
    if LINUX:
        sh("ip", "link", "set", "lo", "up")


def open_fds(pid):
    """The descriptors process pid holds: /proc/PID/fd on Linux, procstat -f on FreeBSD, fstat -p on OpenBSD (the
    numbered ones: not the text, working directory and root entries)."""
    if LINUX:
        return len(os.listdir(f"/proc/{pid}/fd"))
    if FREEBSD:
        out = procstat("-f", pid, check=True).stdout.splitlines()[1:]
        return sum(1 for l in out if len(l.split()) > 2 and l.split()[2].isdigit())
    out = sh("fstat", "-p", str(pid)).stdout.splitlines()[1:]
    return sum(1 for l in out if len(l.split()) > 3 and l.split()[3].rstrip("*").isdigit())


def many_connections(lab):
    """The lab made ready for tens of thousands of short TCP connections in a minute, the side that closes first
    keeping each port in TIME_WAIT: on Linux the namespaces' ports 10000-65000 and tcp_tw_reuse; on FreeBSD the same
    ports and an MSL of 1 s in the router's and the client's vnet (their own values: the host's stay); on OpenBSD,
    where both are the host's own, the lab's traffic is passed without state in the anchor titer-test, so that it
    does not fill the host's state table (100000 by default; a full one drops a connection's packets, and its
    connect(2) fails with EACCES)."""
    if LINUX:
        for f, v in (("ip_local_port_range", "10000 65000"), ("tcp_tw_reuse", "1")):
            open(f"/proc/sys/net/ipv4/{f}", "w").write(v)
            lab.client.run("sh", "-c", f"echo {v} > /proc/sys/net/ipv4/{f}")
    elif FREEBSD:
        vals = ("net.inet.ip.portrange.first=10000", "net.inet.ip.portrange.last=65000", "net.inet.tcp.msl=1000")
        sh("sysctl", "-q", *vals)
        lab.client.run("sysctl", "-q", *vals)
    else:
        pf_anchor("".join(f"pass quick on rdomain {_BSD[n]} no state\n" for n in ("router", "client", "server")))


def fd_kinds(pid):
    """The kinds of the descriptors pid holds, counted: on Linux the target of /proc/PID/fd/N (a path, socket, pipe,
    anon_inode:[eventpoll], ...); on FreeBSD (procstat -f) a path, or the type: vnode, socket, pipe, kqueue, shm;
    on OpenBSD (fstat -p, which names no path) MOUNT:INUM for a file (MOUNT:unlinked for one without a name), or
    socket, pipe, kqueue. A channel of FreeBSD's to the process's own sandbox helper is sandbox-helper. The numbered
    descriptors only."""
    out = {}
    if LINUX:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                t = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            t = re.sub(r":\[\d+\]$", "", t)
            out[t] = out.get(t, 0) + 1
        return out
    if FREEBSD:
        types = {"v": "vnode", "s": "socket", "p": "pipe", "k": "kqueue", "h": "shm"}
        # a channel to the process's own sandbox helper (Capsicum, src/capsicum.c): a seqpacket socket to a child
        kids = set(child_pids(pid))
        helper = set()
        for l in sh("sockstat", check=False).stdout.splitlines():
            f = l.split()
            m = re.search(r"-> \[(\d+) \d+\]", l)
            if len(f) > 4 and f[2] == str(pid) and f[4] == "seqpack" and m and int(m.group(1)) in kids:
                helper.add(f[3])
        for l in procstat("-f", pid).stdout.splitlines()[1:]:
            f = l.split()
            if len(f) < 4 or not f[2].isdigit():
                continue
            t = f[-1] if f[3] == "v" and f[-1].startswith("/") else types.get(f[3], f[3])
            if f[2] in helper:
                t = "sandbox-helper"
            out[t] = out.get(t, 0) + 1
        return out
    for l in sh("fstat", "-p", str(pid), check=False).stdout.splitlines()[1:]:
        f = l.split()
        if len(f) < 5 or not f[3].rstrip("*").isdigit():
            continue
        t = {"internet": "socket", "internet6": "socket", "unix": "socket"}.get(f[4], f[4])
        if f[4].startswith("/"):                    # INUM* : a file without a name (unlinked), one kind of its own
            t = f"{f[4]}:unlinked" if f[5].endswith("*") else f"{f[4]}:{f[5]}"
        out[t] = out.get(t, 0) + 1
    return out


def fd_kind_of(path):
    """The kind fd_kinds gives a descriptor of the file or directory path"""
    if not OPENBSD:
        return path
    st = os.stat(path)
    mounts = {}
    for l in sh("mount").stdout.splitlines():           # DEVICE on MOUNT type ...
        f = l.split()
        if len(f) > 2 and f[1] == "on":
            try:
                mounts[os.stat(f[2]).st_dev] = f[2]
            except OSError:
                pass
    return f"{mounts.get(st.st_dev, '?')}:{st.st_ino}"


def listen_sockets(addr, port):
    """How many TCP sockets listen at addr:port in the router's network (ss on Linux, netstat on the BSDs: one row
    per socket, also one that two processes hold)"""
    if LINUX:
        return len(sh("ss", "-Hltn", "src", f"{addr}:{port}").stdout.splitlines())
    rows = sh("netstat", "-an", "-p", "tcp").stdout.splitlines()
    return sum(1 for l in rows if l.split()[-1:] == ["LISTEN"] and f" {addr}.{port} " in f" {l} ")


def thread_count(pid):
    """The threads of the process pid (/proc/PID/task, procstat -t, ps -H)"""
    if LINUX:
        return len(os.listdir(f"/proc/{pid}/task"))
    if FREEBSD:
        return max(len(procstat("-t", pid).stdout.splitlines()) - 1, 0)
    return len(sh("ps", "-H", "-o", "tid=", "-p", str(pid), check=False).stdout.split())


def alive(pid):
    """whether the process pid exists and is not a zombie"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if LINUX:
        try:
            return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False
    st = sh("ps", "-o", "stat=", "-p", str(pid), check=False).stdout.strip()
    return bool(st) and not st.startswith("Z")


def child_pids(ppid):
    """pids of the processes whose parent is ppid"""
    rows = (l.split() for l in sh("ps", "-axo", "pid=", "-o", "ppid=").stdout.splitlines())
    return [int(r[0]) for r in rows if len(r) == 2 and r[1] == str(ppid)]


def set_nofile(pid, soft, hard):
    """The open-file limit of the running process pid: prlimit(2) on Linux, limits -P on FreeBSD (sysctl
    kern.proc.rlimit). False on OpenBSD, where no process may change another's limits."""
    if LINUX:
        resource.prlimit(pid, resource.RLIMIT_NOFILE, (soft, hard))
        return True
    if FREEBSD:
        # the soft limit never above the hard one in between: lowered first, raised after the hard one
        host_cmd("limits", "-P", pid, "-S", "-n", soft, check=False)
        host_cmd("limits", "-P", pid, "-H", "-n", hard)
        host_cmd("limits", "-P", pid, "-S", "-n", soft)
        return True
    return False


def host_route(addr, via):
    """A route to the single address addr via the gateway via, in the router (where the test runs)."""
    if LINUX:
        return sh("ip", "route", "add", addr, "via", via)
    return sh("route", "-qn", "add", "-inet6" if ":" in addr else "-inet", "-host", addr, via)


def host_warning(line):
    """a warning of titer's that the host causes, not the test: the open-file limit below what max_connections
    needs (FreeBSD caps every process at kern.maxfilesperproc, OpenBSD at kern.maxfiles)"""
    return "open-file limit " in line and " is low for max_connections " in line


def as_user(uid, gid=None):
    """argv prefix that runs a command as uid (and gid, default uid) with no supplementary groups."""
    gid = uid if gid is None else gid
    if LINUX:
        return ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups"]
    return [sys.executable, "-I", "-c", "import os, sys; os.setgroups([]); os.setgid(%d); os.setuid(%d); "
            "os.execvp(sys.argv[1], sys.argv[1:])" % (gid, uid)]


def cpu_seconds(pid):
    """CPU time (user + system, seconds) the process pid has used so far"""
    if LINUX:
        f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    t = sh("ps", "-o", "cputime=", "-p", str(pid)).stdout.strip()       # [D-]H:MM:SS.ss or M:SS.ss
    days, _, t = t.rpartition("-")
    secs = 0.0
    for part in t.split(":"):
        secs = secs * 60 + float(part)
    return secs + (int(days) * 86400 if days else 0)


def supervisor(titer, work):
    """The command that starts titer as the system's service does where a binary upgrade needs it: on OpenBSD and
    FreeBSD under titer-supervise (src/supervise/titer-supervise.c, built in work with TITER_BIN titer), which starts
    the new titer of an upgrade and keeps the old one and the new one as its children; titer refuses SIGUSR2 without
    it there. Elsewhere titer itself (on Linux the test is the subreaper of the upgrade's titer)."""
    if LINUX:
        return [titer]
    sup = os.path.join(work, "titer-supervise")
    if not os.path.exists(sup):
        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "supervise",
                           "titer-supervise.c")
        subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Werror", f'-DTITER_BIN="{os.path.abspath(titer)}"', "-o",
                        sup, src], check=True)
    return [sup]


class Supervised:
    """FreeBSD, OpenBSD: the titer child of titer-supervise (p: its Popen, supervisor()), which makes the upgrade;
    its pid, its signals, its end (poll: 0 once it is gone)"""

    def __init__(self, p):
        self.sup = p
        self.pid = None
        end = time.monotonic() + 10
        while self.pid is None and time.monotonic() < end and p.poll() is None:
            self.pid = (supervised_pids(p.pid) or [None])[0]
            if self.pid is None:
                time.sleep(0.05)

    def send_signal(self, sig):
        os.kill(self.pid, sig)

    def poll(self):
        return None if self.pid and alive(self.pid) else 0

    @property
    def returncode(self):
        """0 once the titer is gone, None while it runs: its exit status is its supervisor's (titer-supervise reports
        it in syslog), not the test's"""
        return self.poll()

    def wait(self, timeout):
        end = time.monotonic() + timeout
        while self.poll() is None:
            if time.monotonic() >= end:
                raise subprocess.TimeoutExpired("titer", timeout)
            time.sleep(0.1)


def supervised(p, titer):
    """the titers the supervisor p (supervisor()) keeps, as pids"""
    return supervised_pids(p.pid, os.path.basename(titer))


def supervised_pids(sup, comm=None):
    """pids of the processes titer-supervise sup (a pid) keeps (BSDs): its children; on FreeBSD the children of its
    launcher instead (its child of its own name, which starts the titers out of capability mode); with comm only
    those named so"""
    rows = (l.split(None, 2) for l in sh("ps", "-axo", "pid=", "-o", "ppid=", "-o", "comm=").stdout.splitlines())
    rows = [(int(r[0]), int(r[1]), r[2]) for r in rows if len(r) == 3]
    own = next((r[2] for r in rows if r[0] == sup), None)
    kids = [r for r in rows if r[1] == sup]
    launchers = {r[0] for r in kids if r[2] == own}
    out = [r for r in kids if r[0] not in launchers] + [r for r in rows if r[1] in launchers]
    return [r[0] for r in out if comm is None or r[2] == comm]


def children(ppid, comm):
    """pids of the processes named comm whose parent is ppid"""
    if LINUX:
        out = []
        for d in os.listdir("/proc"):
            try:
                st = open(f"/proc/{d}/stat").read()
            except (OSError, ValueError):
                continue
            if d.isdigit() and st.split(") ", 1)[1].split()[1] == str(ppid) and f"({comm})" in st:
                out.append(int(d))
        return out
    rows = (l.split(None, 2) for l in sh("ps", "-axo", "pid=", "-o", "ppid=", "-o", "comm=").stdout.splitlines())
    return [int(r[0]) for r in rows if len(r) == 3 and r[1] == str(ppid) and r[2] == comm]


def stopped(pid):
    """whether the process pid (every thread of it) is stopped (SIGSTOP)"""
    if LINUX:
        return all(open(f"/proc/{pid}/task/{k}/stat").read().rsplit(")", 1)[1].split()[0] in "tT"
                   for k in os.listdir(f"/proc/{pid}/task"))
    return sh("ps", "-o", "state=", "-p", str(pid), check=False).stdout.strip()[:1] == "T"


def tcp_sockets(ns=None):
    """the TCP sockets of ns (None: the router) as dicts: state (Linux names: ESTAB, CLOSE-WAIT, LISTEN, ...),
    recvq (bytes not read yet), sendq (not acknowledged yet), lport, fport (ports, ints)"""
    run = ns.run if ns else (lambda *c, **k: sh(*c, **k))
    out = []
    if LINUX:
        for l in run("ss", "-Htna").stdout.splitlines():
            x = l.split()
            if len(x) >= 5:
                out.append({"state": x[0], "recvq": int(x[1]), "sendq": int(x[2]), "lport": int(x[3].rsplit(":", 1)[1]),
                            "fport": int(x[4].rsplit(":", 1)[1]) if x[4][-1] != "*" else 0})
        return out
    names = {"ESTABLISHED": "ESTAB", "CLOSE_WAIT": "CLOSE-WAIT", "TIME_WAIT": "TIME-WAIT", "FIN_WAIT_1": "FIN-WAIT-1",
             "FIN_WAIT_2": "FIN-WAIT-2", "SYN_SENT": "SYN-SENT", "SYN_RCVD": "SYN-RECV", "LAST_ACK": "LAST-ACK"}
    for l in run("netstat", "-an", "-p", "tcp").stdout.splitlines():
        x = l.split()
        if len(x) >= 6 and x[0].startswith("tcp"):
            port = lambda a: 0 if a.endswith("*") else int(a.rsplit(".", 1)[1])     # noqa: E731
            out.append({"state": names.get(x[5], x[5]), "recvq": int(x[1]), "sendq": int(x[2]), "lport": port(x[3]),
                        "fport": port(x[4])})
    return out


def reap(tree):
    """Kill every process whose program or command line lies under tree (a test's private
    copy of the source): nothing a test started may outlive it."""
    if not LINUX:
        return _reap_ps(tree)
    spare, pid = set(), os.getpid()           # this process and its ancestors are never touched
    while pid > 1 and pid not in spare:
        spare.add(pid)
        try:
            pid = int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    n = 0
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) in spare:
            continue
        try:
            cmd = open(f"/proc/{d}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            exe = os.readlink(f"/proc/{d}/exe") if os.path.exists(f"/proc/{d}/exe") else ""
        except OSError:
            continue
        if tree in cmd or exe.startswith(tree):
            try:
                os.kill(int(d), signal.SIGKILL)
                n += 1
            except OSError:
                pass
    return n


def _reap_ps(tree):
    rows = {}
    for l in sh("ps", "-axwwo", "pid=,ppid=,command=").stdout.splitlines():
        f = l.split(None, 2)
        if len(f) >= 2:
            rows[int(f[0])] = (int(f[1]), f[2] if len(f) > 2 else "")
    spare, pid = set(), os.getpid()
    while pid > 1 and pid not in spare and pid in rows:
        spare.add(pid)
        pid = rows[pid][0]
    n = 0
    for p, (_, cmd) in rows.items():
        if p not in spare and tree in cmd:
            try:
                os.kill(p, signal.SIGKILL)
                n += 1
            except OSError:
                pass
    return n


OUTPUT_KEEP = 1 << 20      # bytes kept of each end of a captured output (run_bounded)


def read_bounded(path, keep=OUTPUT_KEEP):
    """The text of path, or its first and last keep bytes around a marker when it is longer: a mutant
    that makes a test print without end writes gigabytes, and several of them read whole take all of the
    mutation runner's memory."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size <= 2 * keep:
            return f.read().decode(errors="replace")
        head = f.read(keep)
        f.seek(size - keep)
        tail = f.read(keep)
    return (head.decode(errors="replace") + f"\n[... {size - 2 * keep} bytes left out ...]\n"
            + tail.decode(errors="replace"))


def run_bounded(cmd, cwd, timeout, tree, env=None, capture=True):
    """Run cmd in its own session; on timeout kill the whole session. Afterwards kill anything
    left that belongs to tree, a private temporary copy (never the real source tree).
    Output goes to files, not pipes: a process that escaped the session could keep a pipe open
    and make reading it wait forever. Returns (returncode or None on timeout, stdout, stderr)."""
    tree = os.path.abspath(tree)
    if not os.path.basename(tree).startswith("titer-"):
        raise ValueError(f"refusing to reap processes of {tree}: not a titer temporary tree")
    outp, errp = os.path.join(tree, ".run_bounded.out"), os.path.join(tree, ".run_bounded.err")
    with open(outp, "w") as fo, open(errp, "w") as fe:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=fo if capture else subprocess.DEVNULL, stderr=fe if capture else subprocess.DEVNULL)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = None
        finally:
            reap(tree)
    out, err = read_bounded(outp), read_bounded(errp)
    os.unlink(outp)
    os.unlink(errp)
    return rc, out, err


# inotify instances one run of `make integ-quick` holds at its peak (every titer's rule-file watcher
# takes one, test_upgrade runs an old and a new process side by side; measured: 6)
INOTIFY_PER_RUN = 6
INOTIFY_LIMIT = "/proc/sys/user/max_inotify_instances"


def inotify_headroom():
    """(limit, instances in use by this uid): the limit is per user, and titer's rule-file watcher
    falls back to SIGHUP-only reloads when inotify_init1 fails (EMFILE), which tests then see."""
    if not LINUX:
        return 0, 0                               # kqueue watches: no per-user instance limit to count
    limit, used, uid = int(open(INOTIFY_LIMIT).read()), 0, os.getuid()
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if os.stat(f"/proc/{d}").st_uid != uid:
                continue
            for fd in os.listdir(f"/proc/{d}/fd"):
                used += os.readlink(f"/proc/{d}/fd/{fd}") == "anon_inode:inotify"
        except OSError:
            continue
    return limit, used


def require_inotify(parallel):
    """Stop at once, naming the cause, when parallel runs would exhaust the inotify limit."""
    if not LINUX:
        return
    limit, used = inotify_headroom()
    need = parallel * INOTIFY_PER_RUN
    if limit - used < need:
        sys.exit(f"fs.inotify.max_user_instances is {limit}, {used} in use by this user: {parallel} parallel "
                 f"runs need about {need} more; raise it (sysctl -w fs.inotify.max_user_instances="
                 f"{max(512, used + need)}; persistent: a line in /etc/sysctl.d/)")
