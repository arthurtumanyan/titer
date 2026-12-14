# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A small network lab in unprivileged Linux namespaces, for titer's integration tests.

    client ns            router ns (titer)               server ns
    c1 10.1.0.2   <-->   c0 10.1.0.1 | s0 10.2.0.1  <-->  s1 10.2.0.2, 10.2.0.3
       fd01::2              fd01::1  |  fd02::1              fd02::2, fd02::3

The calling process re-executes itself inside `unshare --user --map-root-user --net
--mount` and becomes the router. Client and server are child network namespaces held
open by a sleeping process each; commands run in them through nsenter. No root, no
changes to the host network.
"""
import atexit, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

INNER = "TITER_NETLAB_INNER"
BRIDGES = "TITER_NETLAB_BRIDGES"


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
        threading.Thread(target=_pump, args=(u, t), daemon=True).start()
        threading.Thread(target=_pump, args=(t, u), daemon=True).start()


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
            threading.Thread(target=_pump, args=(c, u), daemon=True).start()
            threading.Thread(target=_pump, args=(u, c), daemon=True).start()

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


def reexec_in_namespace(more_ids=False, bridges=None):
    """Call first in a test script: re-runs the script inside a fresh user+net+mount namespace.
    more_ids: also map the user's subordinate uids (when possible), so that the test can run a
    process as another user (TITER_MORE_IDS=1 tells it that it can). bridges: {name: (host, port)}, TCP
    services of the host the test reaches inside through Bridge(name, port) (a unix socket each, served
    by this outer process while the test runs)."""
    if os.environ.get(INNER):
        return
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


def sh(*cmd, check=True, **kw):
    r = subprocess.run(list(cmd), capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: exit {r.returncode}\n{r.stdout}{r.stderr}")
    return r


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
        try:
            self._setup(nft_rules)
            if routing:
                self._routing()
        except BaseException:
            self.close()
            raise

    def _routing(self):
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
        # killed by the kernel when this test process ends, however it ends (also SIGKILL)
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
        for ns in (self.client, self.server):
            if ns:
                ns.close()
        self.client = self.server = None


def wait_port(ns, host, port, timeout=10):
    """Wait until something listens on host:port inside ns."""
    t = time.time() + timeout
    while time.time() < t:
        r = (ns.run if ns else lambda *c, **k: sh(*c, **k))("ss", "-Hltn", f"sport = :{port}", check=False)
        if r.stdout.strip():
            return
        time.sleep(0.05)
    raise RuntimeError(f"nothing listens on {host}:{port}")


def reap(tree):
    """Kill every process whose program or command line lies under tree (a test's private
    copy of the source): nothing a test started may outlive it."""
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
    limit, used = inotify_headroom()
    need = parallel * INOTIFY_PER_RUN
    if limit - used < need:
        sys.exit(f"fs.inotify.max_user_instances is {limit}, {used} in use by this user: {parallel} parallel "
                 f"runs need about {need} more; raise it (sysctl -w fs.inotify.max_user_instances="
                 f"{max(512, used + need)}; persistent: a line in /etc/sysctl.d/)")
