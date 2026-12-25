#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Run the examples in the documentation, so the docs cannot drift from the code.

Fenced code blocks in README.md, docs/*.md and the handbook's chapters docs/handbook/*.md are checked by their
info string:
  ```titer-conf      a complete titer.conf; validated with `titer -t`. If it names
                     `rules rules.conf`, the latest titer-rules block before it in
                     the same file is provided as rules.conf.
  ```titer-rules     a rules file; validated with `titer -t` inside a minimal config.
  ```titer-conf-part directives of titer.conf shown alone (the lines an administrator adds); validated
                     with `titer -t` after a listener and `rules rules.conf` (the latest titer-rules block
                     before it, or "* -> allow"), with the same substitutions as a titer-conf block.
  ```titer-conf needs=FEATURE, ```titer-conf-part needs=FEATURE, ```titer-rules needs=FEATURE,
  ```titer-check needs=FEATURE,
  ```sh doctest needs=FEATURE
                     the same, skipped (and counted as skipped) where titer was built without
                     FEATURE, a build feature the Makefile names.
  ```sh doctest      shell commands run with bash -e from the repository root, with
                     the freshly built titer first in PATH; must exit 0. If the next
                     block is a plain ``` block, it must equal the command's stdout.
  ```sh doctest needs=PROG
                     the same, skipped (and counted as skipped) where PROG is not installed
                     (systemd-analyze on Alpine) or cannot run (systemd-analyze in a package build root
                     whose build user cannot create /run/systemd: a minimal valid unit is verified first).
  ```sh doctest needs=python-MODULE
                     the same, skipped (and counted as skipped) where the python module MODULE is not installed
                     (needs=python-yaml: PyYAML, py3-yaml on OpenBSD, python3-yaml on Debian).
  ```titer-check     lines "FACTS => N" (or "=> default", or "=> forwarded" for a dns listener of the
                     latest titer-conf block, which the check's configuration has too): with the latest titer-rules
                     block, `titer --match FACTS` must report rule N of that block.
  ```titer-list NAME the contents of host list NAME (an example feed). Rules and checks that
                     use `hostlist NAME` get it as a file, and `list NAME PATH` lines of
                     titer-conf blocks are pointed at it (an empty list if no block gives it).
                     A proxy_users or admin_users file named by a titer-conf block is provided (one login),
                     a template of deny_page, error_page, auth_page or limit_page (one line with placeholders),
                     and so is a client_address key file; `user` names the user running the test.
                     Network rule sources in titer-conf blocks are replaced by the latest
                     titer-rules block, so examples never reach out to the network.
On FreeBSD, as root, the run goes on in a vnet jail of its own whose net.fibs covers the examples' marks. An example
of a form FreeBSD or OpenBSD refuses (a transparent listener on loopback with `firewall yes`; on OpenBSD also one on
any address with it, and a mark that names a routing table the system does not have) passes there only as that
refusal with the rest valid (BSD_REFUSALS).
usage: tests/doctest.py [--needs-only] [path/to/titer]
  --needs-only       only the blocks with needs=FEATURE (for a build with more features, whose -V and -t
                     output differ from the documented default build's); the other titer-rules and titer-conf
                     blocks are not run but still give the rules and listeners of the checks after them
proves: F-EXAMPLES F-MON-FILES
"""
import glob, importlib.util, os, pwd, re, shutil, subprocess, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
needs_only = "--needs-only" in sys.argv[1:]
argv = [a for a in sys.argv[1:] if a != "--needs-only"]
titer = os.path.abspath(argv[0] if argv else os.path.join(root, "titer"))
files = [os.path.join(root, "README.md")] + sorted(glob.glob(os.path.join(root, "docs", "*.md"))) + \
        sorted(glob.glob(os.path.join(root, "docs", "handbook", "*.md")))
block_re = re.compile(r"^```([^\n]*)\n(.*?)^```\s*$", re.M | re.S)
passed = failed = skipped = 0
freebsd = sys.platform.startswith("freebsd")
platform = "freebsd" if freebsd else "openbsd" if sys.platform.startswith("openbsd") else "other"


def fibs_needed():
    """FreeBSD: a rule's mark is the connection's routing table (FIB), refused by titer at or past net.fibs; the
    count of FIBs the examples' marks need (the highest mark of a rule example plus one)"""
    top = 0
    for p in files:
        for m in block_re.finditer(open(p).read()):
            if m.group(1).split(" ", 1)[0] in ("titer-rules", "titer-conf", "titer-conf-part"):
                for x in re.findall(r"->.*?\bmark\s+(0x[0-9a-fA-F]+|[0-9]+)\b", m.group(2)):
                    top = max(top, int(x, 0))
    return top + 1


# FreeBSD: net.fibs is a boot-time tunable that can be raised at run time but lowered only by a reboot, and it is
# per vnet. Started as root on a system with fewer FIBs than the examples need, the run goes on in a vnet jail of
# its own (the same file system, path /) whose net.fibs is raised: the host's count is left as it was, and the jail
# with its FIBs is removed at the end. The examples run there as the user who called doas or sudo (else as root).
if freebsd and not os.environ.get("TITER_DOCTEST_JAIL"):
    have = int(subprocess.run(["sysctl", "-n", "net.fibs"], capture_output=True, text=True).stdout.strip() or "1")
    want = fibs_needed()
    if have < want and os.geteuid() == 0:
        jname = f"titer-doctest-{os.getpid()}"
        user = os.environ.get("DOAS_USER") or os.environ.get("SUDO_USER") or "root"
        subprocess.run(["jail", "-c", f"name={jname}", "path=/", "vnet", "persist", f"host.hostname={jname}"],
                       check=True)
        try:
            subprocess.run(["jexec", jname, "sysctl", "-q", f"net.fibs={want}"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["jexec", jname, "ifconfig", "lo0", "inet", "127.0.0.1/8", "up"], check=True)
            r = subprocess.run(["jexec", "-U", user, jname, "env", "TITER_DOCTEST_JAIL=" + jname,
                                "HOME=" + pwd.getpwnam(user).pw_dir, "USER=" + user, "LOGNAME=" + user,
                                sys.executable, os.path.abspath(__file__)] + (["--needs-only"] if needs_only else []) +
                               [titer], cwd=root)
        finally:
            subprocess.run(["jail", "-r", jname], stdout=subprocess.DEVNULL)
        sys.exit(r.returncode)
    if have < want:
        print(f"tests/doctest.py: the examples' marks need net.fibs {want} on FreeBSD and this system has {have}: "
              "the examples with a mark past it fail here (started as root, the run goes on in a vnet jail of its "
              "own with net.fibs raised there)")
built = subprocess.run([titer, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
features = set()                                    # every build feature the Makefile knows
for m in re.finditer(r"^FULL_FEATURES := ((?:.*\\\n)*.*)$", open(os.path.join(root, "Makefile")).read(), re.M):
    features |= set(m.group(1).replace("\\", " ").split())

probed = {}


def can_run(prog):
    """whether PROG works in this environment: systemd-analyze is installed in package build roots whose build
    user cannot create /run/systemd, so it verifies a minimal valid unit first; other programs are only looked up"""
    if prog not in probed:
        probed[prog] = True
        if prog == "systemd-analyze":
            with tempfile.TemporaryDirectory(prefix="titer-probe-") as d:
                unit = os.path.join(d, "titer-probe.service")
                open(unit, "w").write("[Unit]\nDescription=probe\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n")
                try:
                    r = subprocess.run([prog, "verify", "--man=no", unit], capture_output=True, text=True, timeout=60)
                    probed[prog] = r.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    probed[prog] = False
    return probed[prog]


def list_lines(d, rules_text, lists, conf=""):
    """Write the host lists the rules use into d (not those the configuration conf defines); return the titer.conf
    lines for them."""
    have = set(re.findall(r"^list\s+(\S+)", conf or "", re.M))
    names = []
    for m in re.finditer(r"\bhostlist\s+(\S+)", rules_text):
        names += [n for n in m.group(1).split(",") if n not in names and n not in have]
    out = ""
    for n in names:
        open(os.path.join(d, f"list-{n}.txt"), "w").write(lists.get(n, ""))
        out += f"list {n} list-{n}.txt\n"
    return out


def conf_lists(d, conf, lists):
    """Point the list lines of a titer.conf example at files in d."""
    def repl(m):
        open(os.path.join(d, f"list-{m.group(1)}.txt"), "w").write(lists.get(m.group(1), ""))
        return f"list {m.group(1)} list-{m.group(1)}.txt{m.group(3) or ''}"
    conf = re.sub(r"^list\s+(\S+)\s+(\S+)(\s+format\s+\S+)?[ \t]*$", repl, conf, flags=re.M)
    # a proxy_users file of the example: one login in d (titer -t reads it)
    for key in ("proxy_users", "admin_users"):
        if re.search(rf"^{key}\s", conf, re.M):
            open(os.path.join(d, key), "w").write("user:password\n")
            conf = re.sub(rf"^{key}\s+\S+[ \t]*$", f"{key} {os.path.join(d, key)}", conf, flags=re.M)
    # the page templates of the example (deny_page, error_page, auth_page, limit_page): a small page in d each
    # (titer -t reads and checks them)
    for k in ("deny_page", "error_page", "auth_page", "limit_page"):
        if re.search(rf"^{k}\s", conf, re.M):
            dp = os.path.join(d, k + ".html")
            with open(dp, "w") as f:
                f.write("<h1>{{host}} is blocked</h1><p>rule {{rule}}, request {{id}}</p>\n")
            os.chmod(dp, 0o644)
            conf = re.sub(rf"^{k}\s+\S+[ \t]*$", f"{k} {dp}", conf, flags=re.M)
    # the example's user need not exist here: the user running the test stands in (titer -t looks it up)
    conf = re.sub(r"^user\s+\S+[ \t]*$", "user " + pwd.getpwuid(os.getuid()).pw_name, conf, flags=re.M)
    # a client_address key file of the example: 16 bytes in d (titer -t reads it)
    if re.search(r"^client_address\s+hash\s+\S+[ \t]*$", conf, re.M):
        open(os.path.join(d, "client.key"), "w").write("00112233445566778899aabbccddeeff\n")
        os.chmod(os.path.join(d, "client.key"), 0o600)     # a secret: readable by its owner only
        conf = re.sub(r"^client_address\s+hash\s+\S+[ \t]*$", f"client_address hash {os.path.join(d, 'client.key')}",
                      conf, flags=re.M)
    # network rule sources (redis://, riak://) are checked for their syntax by titer when it reads
    # the configuration; the example is run with the latest rules block instead of fetching them
    return re.sub(r"^rules\s+(redis|riak)s?://\S+[ \t]*$", "rules rules.conf", conf, flags=re.M)


def run(cmd, cwd, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env, timeout=120)


# FreeBSD and OpenBSD: what titer refuses there by design or for a system without it (titer.conf(5), "FreeBSD",
# "OpenBSD"), as the refusal of `titer -t` and the edit of the files that takes the refusal's lines out. An example of
# the Linux form passes there only when titer refuses it with exactly that reason and the example without those lines
# is valid; any other error fails it as on Linux. Each entry: the platforms, the refusal, the edit of a file (given
# the match of the refusal).
def _no_loopback_listener(c, m):
    return re.sub(r"^listen\s+(?:127\.\S+|\[::1\]\S*)\s+(?:transparent|tproxy|quic)\b.*\n", "", c, flags=re.M)


def _lan_address(c, m):
    """the listener m names (by name, or by its any address when it has none) given an address of a LAN"""
    n = m.group(1)
    any_addr = r"(?:0\.0\.0\.0|\[::\])"
    if n in ("0.0.0.0", "[::]"):
        pat = r"^(listen\s+)(" + re.escape(n) + r")(?=[:\s])"
    else:
        pat = r"^(listen\s+)" + any_addr + r"(?=:\d+\b[^\n]*\bname=" + re.escape(n) + r"\b)"
    return re.sub(pat, lambda x: x.group(1) + ("[2001:db8::1]" if "[" in x.group(0) else "192.0.2.1"), c, flags=re.M)


def _no_mark(c, m):
    """the rules of c without the marks that name routing table N (a rule left without anything after -> is allow)"""
    n = int(m.group(1))
    out = []
    for ln in c.splitlines(True):
        if "->" in ln:
            ln = re.sub(r"\s+mark\s+(0x[0-9a-fA-F]+|[0-9]+)\b",
                        lambda x: "" if int(x.group(1), 0) == n else x.group(0), ln)
            if re.search(r"->\s*$", ln):
                ln = ln.rstrip("\n") + " allow\n"
        out.append(ln)
    return "".join(out)


BSD_REFUSALS = [
    (("freebsd", "openbsd"), r"^titer: \S+: firewall: the transparent listener \S+ is on a loopback address",
     _no_loopback_listener),
    (("openbsd",), r"^titer: \S+: firewall yes with the listener (\S+) on any address: pf's divert-to", _lan_address),
    (("openbsd",), r"^titer: \S+: mark (\d+): on OpenBSD mark is the routing table of the connection, and this system "
     r"has no table \d+", _no_mark),
]
BSD_NAME = {"freebsd": "FreeBSD", "openbsd": "OpenBSD"}


def bsd_refused(d, where, r):
    """the result of the example in d once every refusal of this system titer gave is taken out (see BSD_REFUSALS)"""
    files = [os.path.join(d, f) for f in ("titer.conf", "rules.conf") if os.path.exists(os.path.join(d, f))]
    mine = [(pat, cut) for plats, pat, cut in BSD_REFUSALS if platform in plats]
    for _ in range(16):                     # one refusal at a time, as titer names the first it finds
        out = r.stdout + r.stderr
        hit = next(((re.search(pat, out, re.M), cut) for pat, cut in mine if re.search(pat, out, re.M)), None)
        if r.returncode == 0 or not hit:
            return r
        changed = False
        for f in files:
            text = open(f).read()
            rest = hit[1](text, hit[0])
            if rest != text:
                open(f, "w").write(rest)
                changed = True
        if not changed:                     # the refusal names nothing of the example: an error as on Linux
            return r
        print(f"{platform} {where}: refused as titer.conf(5) states for {BSD_NAME[platform]} "
              f"({out.strip().splitlines()[0]}); checked without those lines")
        r = run([titer, "-t", "-c", os.path.join(d, "titer.conf")], d)
    return r


gmake_dir = None
if freebsd and shutil.which("gmake"):
    gmake_dir = tempfile.mkdtemp(prefix="titer-doctest-make-")
    os.symlink(shutil.which("gmake"), os.path.join(gmake_dir, "make"))

for path in files:
    text = open(path).read()
    rel = os.path.relpath(path, root)
    last_rules = None
    dns_names = []                                  # dns listeners of the latest titer-conf block
    lists = {}
    blocks = list(block_re.finditer(text))
    for bi, m in enumerate(blocks):
        info, body = m.group(1).strip(), m.group(2)
        line = text.count("\n", 0, m.start()) + 1
        where = f"{rel}:{line}"
        need = re.fullmatch(r"(titer-conf|titer-conf-part|titer-rules|titer-check|sh doctest) needs=(\S+)", info)
        feat = need.group(2) if need and need.group(2) in features else None
        if needs_only and not feat and info.startswith(("titer-conf", "titer-rules", "titer-check", "sh doctest")):
            if info.split()[0] == "titer-rules":    # the context of the checks after it
                last_rules = body
            elif info.split()[0] == "titer-conf":
                dns_names = re.findall(r"^listen\s+\S+\s+dns\b.*?\bname=([A-Za-z0-9_-]+)", body, re.M)
            continue
        if feat:
            info = need.group(1)
            if feat not in built:
                skipped += 1
                print(f"skip {where}: titer was built without {feat}")
                continue
        if info.startswith("titer-list "):
            lists[info.split(None, 1)[1]] = body
            continue
        if info == "titer-check":
            if last_rules is None:
                failed += 1
                print(f"FAIL {where}: titer-check without a preceding titer-rules block")
                continue
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d, "rules.conf"), "w").write(last_rules)
                dns = "".join(f"listen 127.0.0.1:{2 + i} dns name={n}\n" for i, n in enumerate(dns_names))
                open(os.path.join(d, "titer.conf"), "w").write("listen 127.0.0.1:1 transparent\nrules rules.conf\n" + dns +
                                                               ("dns_upstream 127.0.0.1:1\n" if dns else "") +
                                                               list_lines(d, last_rules, lists))
                for ln, l in enumerate(body.splitlines()):
                    if not l.strip():
                        continue
                    facts, _, want = l.partition("=>")
                    want = want.strip()
                    r = run([titer, "-c", os.path.join(d, "titer.conf"), "--match", facts.strip()], d)
                    got = r.stdout.strip()
                    ok = r.returncode == 0 and (
                        got.startswith("no rule matched") if want == "default" else
                        got.startswith("no rule of dns listener") if want == "forwarded" else got.startswith(f"rule {want} ("))
                    if ok:
                        passed += 1
                    else:
                        failed += 1
                        print(f"FAIL {rel}:{line + 1 + ln}: --match '{facts.strip()}' want {want}, "
                              f"got exit {r.returncode}: {got} {r.stderr.strip()}")
            continue
        with tempfile.TemporaryDirectory() as d:
            if info == "titer-rules":
                last_rules = body
                open(os.path.join(d, "rules.conf"), "w").write(body)
                open(os.path.join(d, "titer.conf"), "w").write("listen 127.0.0.1:1 transparent\nrules rules.conf\n" +
                                                                       list_lines(d, body, lists))
                r = run([titer, "-t", "-c", os.path.join(d, "titer.conf")], d)
            elif info == "titer-conf":
                dns_names = re.findall(r"^listen\s+\S+\s+dns\b.*?\bname=([A-Za-z0-9_-]+)", body, re.M)
                crules = last_rules if "rules rules.conf" in body else None
                open(os.path.join(d, "titer.conf"), "w").write(conf_lists(d, body, lists))
                if last_rules is not None:
                    open(os.path.join(d, "rules.conf"), "w").write(last_rules)
                r = run([titer, "-t", "-c", os.path.join(d, "titer.conf")], d)
            elif info == "titer-conf-part":
                rules = last_rules if last_rules is not None else "* -> allow\n"
                open(os.path.join(d, "rules.conf"), "w").write(rules)
                conf = "listen 127.0.0.1:1 transparent\n" + ("" if re.search(r"^rules\s", body, re.M) else "rules rules.conf\n")
                open(os.path.join(d, "titer.conf"), "w").write(conf_lists(d, conf + body, lists) +
                                                                       list_lines(d, rules, lists))
                r = run([titer, "-t", "-c", os.path.join(d, "titer.conf")], d)
            elif info == "sh doctest" or info.startswith("sh doctest needs="):
                need = info.partition("needs=")[2]
                if need.startswith("python-") and importlib.util.find_spec(need[7:]) is None:
                    skipped += 1
                    print(f"skip {where}: the python module {need[7:]} is not installed")
                    continue
                if need and not need.startswith("python-") and not shutil.which(need):
                    skipped += 1
                    print(f"skip {where}: {need} is not installed")
                    continue
                if need and not need.startswith("python-") and not can_run(need):
                    skipped += 1
                    print(f"skip {where}: {need} is installed but cannot run here")
                    continue
                env = dict(os.environ, PATH=os.path.dirname(titer) + os.pathsep + os.environ["PATH"])
                if gmake_dir:                       # the examples' make is GNU make, gmake on FreeBSD
                    env["PATH"] = gmake_dir + os.pathsep + env["PATH"]
                r = run(["bash", "-e", "-c", body], root, env)
                nxt = blocks[bi + 1] if bi + 1 < len(blocks) else None
                between = text[m.end():nxt.start()] if nxt else ""
                if r.returncode == 0 and nxt and nxt.group(1).strip() == "" and between.strip() == "":
                    if r.stdout != nxt.group(2):
                        failed += 1
                        print(f"FAIL {where}: output differs from the documented output\n"
                              f"--- documented\n{nxt.group(2)}--- actual\n{r.stdout}")
                        continue
            else:
                continue
            if platform != "other" and r.returncode != 0 and info in ("titer-conf", "titer-conf-part", "titer-rules"):
                r = bsd_refused(d, where, r)
        if r.returncode == 0:
            passed += 1
        else:
            failed += 1
            print(f"FAIL {where} ({info}): exit {r.returncode}\n{r.stdout}{r.stderr}")
print(f"tests/doctest.py: {passed}/{passed + failed} documentation examples passed" +
      (f", {skipped} skipped (program or feature not there)" if skipped else ""))
if gmake_dir:
    shutil.rmtree(gmake_dir)
sys.exit(1 if failed else 0)
