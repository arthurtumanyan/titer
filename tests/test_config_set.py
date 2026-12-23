#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The configuration set the packages install into /etc/titer, checked on this machine:

- make install-config (the rule every package format uses) puts the default titer.conf and rules.conf and the
  example configurations of examples/ into DESTDIR/etc/titer and DESTDIR/etc/titer/examples, the files mode 0644,
  the directories 0755; an existing file is kept; make config-tarball packs the same files, owned by root;
- the example set of each build (make list-examples FEATURES=...) is exactly the examples that build accepts:
  each example is installed for the builds full, forward and minimal, and titer -t of each build on each
  installed copy says "this titer was built without" exactly for the examples left out; every relative file an
  installed example names is installed with it;
- every configuration file of examples/ is in the set of the default build, and the OpenWrt package lists the set
  of each of its variants (TITER_EXAMPLES_full, _forward, _mini).
The builds forward and minimal are made in build/x-forward and build/x-minimal (kept for the
next run). Exit status 0 when every check passes.

proves: F-CONFIG-SET
"""
import os, re, shutil, subprocess, sys, tempfile

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

fails, passed = [], 0


def check(name, cond, detail=""):
    global passed
    if cond:
        passed += 1
    else:
        fails.append(f"{name}: {detail}")


def make(*args, **kw):
    return subprocess.run(["make", "-s", "--no-print-directory", "-C", ROOT, *args], capture_output=True, text=True,
                          timeout=kw.get("timeout", 120))


def example_set(features, linux=False):
    # (linux: the set of a Linux host, which keeps the systemd units that the BSD sets leave out: the whole of
    # examples/ and the OpenWrt package's lists are held against it)
    r = make("list-examples", f"FEATURES={features}", *(["UNAME_S=Linux"] if linux else []))
    if r.returncode:
        sys.exit(f"make list-examples FEATURES={features} failed: {r.stderr}")
    return r.stdout.split()


# the binaries of the three builds (the default one is ./titer, made by make check before this test)
BINS = {"full": os.path.join(ROOT, "titer")}
for name in ("forward", "minimal"):
    d = os.path.join("build", f"x-{name}")
    r = make("-j4", f"FEATURES={name}", f"OBJDIR={d}/obj", f"BIN={d}/titer", f"{d}/titer", timeout=900)
    if r.returncode:
        sys.exit(f"build of FEATURES={name} failed: {r.stderr[-2000:]}")
    BINS[name] = os.path.join(ROOT, d, "titer")
if not os.access(BINS["full"], os.X_OK):
    sys.exit("./titer is missing (make titer)")

VERSION = re.search(r'TITER_VERSION "([^"]+)"', open(os.path.join(ROOT, "src", "titer.h")).read()).group(1)

# the configurations of the list EXAMPLES of the Makefile (NAME=FEATURES): NAME.conf
r = make("--eval", "print-examples: ; @echo $(EXAMPLES)", "print-examples")
CONFS = sorted(e.split("=")[0] + ".conf" for e in r.stdout.split())
if r.returncode or len(CONFS) < 10:
    sys.exit(f"the Makefile's EXAMPLES list: {r.stdout} {r.stderr}")

# titer -t without a network (the sources of sources.conf fail at once instead of after a connect timeout, and no
# packet leaves this machine), where unprivileged user namespaces exist
NS = ["unshare", "-rn"] if shutil.which("unshare") and subprocess.run(
    ["unshare", "-rn", "true"], capture_output=True).returncode == 0 else []
if not NS:
    print("skip: titer -t without a network (no unshare or no user namespaces on this system)")

W = tempfile.mkdtemp(prefix="titer-confset-", dir=os.path.join(ROOT, "build"))
try:
    # ---- the default build's set as make install-config writes it
    stage = os.path.join(W, "full")
    r = make("install-config", f"DESTDIR={stage}", "SYSCONFDIR=/etc")
    check("make install-config runs", r.returncode == 0, r.stderr)
    etc = os.path.join(stage, "etc", "titer")
    got = sorted(os.path.relpath(os.path.join(dp, f), etc) for dp, _, fs in os.walk(etc) for f in fs)
    want = sorted(["titer.conf", "rules.conf"] + [f"examples/{f}" for f in example_set("full")])
    check("install-config: titer.conf, rules.conf and the examples of the build, nothing else", got == want,
          f"{got} != {want}")
    check("install-config: the default titer.conf and rules.conf are packaging/etc's",
          open(os.path.join(etc, "titer.conf")).read() == open(os.path.join(ROOT, "packaging/etc/titer.conf")).read()
          and open(os.path.join(etc, "rules.conf")).read() == open(os.path.join(ROOT, "packaging/etc/rules.conf")).read())
    check("the default titer.conf names itself the default one and the examples directory",
          re.search(r"^# .*the default one", open(os.path.join(etc, "titer.conf")).read(), re.M) and
          "/etc/titer/examples" in open(os.path.join(etc, "titer.conf")).read())
    modes = {os.path.relpath(os.path.join(dp, x), etc): os.stat(os.path.join(dp, x)).st_mode & 0o7777
             for dp, ds, fs in os.walk(etc) for x in ds + fs}
    bad = {k: oct(v) for k, v in modes.items() if v != (0o755 if os.path.isdir(os.path.join(etc, k)) else 0o644)}
    check("install-config: files 0644, directories 0755", not bad, bad)
    with open(os.path.join(etc, "examples", "forward.conf"), "a") as f:
        f.write("# changed\n")
    r = make("install-config", f"DESTDIR={stage}", "SYSCONFDIR=/etc")
    check("install-config again: a changed example is kept", r.returncode == 0 and
          open(os.path.join(etc, "examples", "forward.conf")).read().endswith("# changed\n"), r.stderr)

    # ---- the configuration set of the static binaries: the files of install-config, owned by root
    r = make("config-tarball")
    tarball = os.path.join(ROOT, "build", "release", f"titer-{VERSION}-etc.tar.gz")
    check("make config-tarball runs", r.returncode == 0 and os.path.exists(tarball), r.stderr)
    if os.path.exists(tarball):
        import tarfile
        with tarfile.open(tarball) as tf:
            members = tf.getmembers()
        files = sorted(m.name for m in members if m.isfile())
        want_t = sorted(["etc/logrotate.d/titer"] + [f"etc/titer/{f}" for f in want])
        check("config-tarball: etc/titer as install-config writes it and etc/logrotate.d/titer", files == want_t,
              f"{files} != {want_t}")
        check("config-tarball: every entry owned by root", all(m.uid == 0 and m.gid == 0 for m in members),
              [m.name for m in members if m.uid or m.gid][:5])

    # ---- each build: its set is what titer -t of that build accepts
    for build, binary in BINS.items():
        mine = set(example_set(build))
        d = os.path.join(W, build)
        if build != "full":
            r = make("install-examples", f"DESTDIR={d}", "SYSCONFDIR=/etc", f"FEATURES={build}")
            check(f"{build}: make install-examples runs", r.returncode == 0, r.stderr)
        ex = os.path.join(d, "etc", "titer", "examples")
        inst = sorted(os.path.relpath(os.path.join(dp, f), ex) for dp, _, fs in os.walk(ex) for f in fs) \
            if os.path.isdir(ex) else []
        check(f"{build}: install-examples installs the set of list-examples", set(inst) == mine, f"{inst} != {sorted(mine)}")
        for conf in CONFS:
            installed = conf in mine
            path = os.path.join(ex, conf) if installed else os.path.join(W, "src", conf)
            if not installed:      # a copy beside its files, so that only the build's refusal can stop it
                if not os.path.isdir(os.path.join(W, "src")):
                    shutil.copytree(os.path.join(ROOT, "examples"), os.path.join(W, "src"))
                    for dp, ds, fs in os.walk(os.path.join(W, "src")):
                        for x in ds + fs:
                            os.chmod(os.path.join(dp, x), 0o755 if x in ds else 0o644)
            r = subprocess.run(NS + [binary, "-t", "-c", path], capture_output=True, text=True, timeout=30)
            out = r.stdout + r.stderr
            refused = "this titer was built without" in out
            check(f"{build}: {conf} {'installed and accepted' if installed else 'left out and refused'} by titer -t",
                  refused != installed, out.strip()[-300:])
            if installed and r.returncode:
                # what stops it lies outside the example set (a CA file, a source on the network), never in it
                check(f"{build}: {conf} fails only for something outside /etc/titer/examples", ex not in out,
                      out.strip()[-300:])
            if installed:
                text = open(path).read()
                for m in re.finditer(r"^(?:rules|list \S+|proxy_users|deny_page|error_page) (\S+)", text, re.M):
                    v = m.group(1)
                    if "://" in v or v.startswith("/"):
                        continue
                    check(f"{build}: {conf} names {v}, installed with it", os.path.exists(os.path.join(ex, v)), v)

    # ---- every configuration file of examples/ is in the widest set
    allset = set(example_set("full", linux=True))
    src = []
    for dp, ds, fs in os.walk(os.path.join(ROOT, "examples")):
        src += [os.path.relpath(os.path.join(dp, f), os.path.join(ROOT, "examples")) for f in fs]
    src = sorted(f for f in src if f != "README.md" and not f.startswith("."))
    check("every configuration file of examples/ is in the set of the default build", set(src) <= allset,
          sorted(set(src) - allset))
    check("the set of the default build holds only files of examples/", allset <= set(src), sorted(allset - set(src)))

    # ---- the OpenWrt package's lists are make list-examples of its variants
    mk = open(os.path.join(ROOT, "packaging/openwrt/net/titer/Makefile")).read().replace("\\\n", " ")
    for variant, features in (("full", "full"), ("forward", "forward"), ("mini", "minimal")):
        m = re.search(rf"^TITER_EXAMPLES_{variant}:=(.*)$", mk, re.M)
        check(f"OpenWrt {variant}: TITER_EXAMPLES_{variant} is make list-examples FEATURES={features}",
              m and m.group(1).split() == example_set(features, linux=True), m and m.group(1))

finally:
    shutil.rmtree(W, ignore_errors=True)

for f in fails:
    print(f"FAIL {f}")
print(f"test_config_set: {passed} passed, {len(fails)} failed")
sys.exit(1 if fails else 0)
