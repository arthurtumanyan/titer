#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""tests/doctest.py itself, on documents made for the test.

A copy of tests/doctest.py runs in a scratch tree whose README.md and docs/handbook/01-x.md hold the blocks of each
case, and its verdict is read: a chapter of docs/handbook is checked like the other documents (a wrong rules block
there fails).
usage: tests/test_doctest.py [path/to/titer]
proves: F-EXAMPLES F-HANDBOOK
"""
import os, re, shutil, subprocess, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
titer = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "titer"))
fails = 0


def check(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def run(chapter, readme="", env=None):
    """the output and exit code of a copy of tests/doctest.py on a tree with these two documents"""
    with tempfile.TemporaryDirectory(prefix="titer-doctest-") as t:
        os.chmod(t, 0o755)                  # FreeBSD as root: read by the user of doas in the run's jail
        os.makedirs(os.path.join(t, "tests"))
        os.makedirs(os.path.join(t, "docs", "handbook"))
        shutil.copy(os.path.join(root, "tests", "doctest.py"), os.path.join(t, "tests", "doctest.py"))
        shutil.copy(os.path.join(root, "Makefile"), os.path.join(t, "Makefile"))
        open(os.path.join(t, "README.md"), "w").write(readme)
        open(os.path.join(t, "docs", "handbook", "01-x.md"), "w").write(chapter)
        r = subprocess.run([sys.executable, os.path.join(t, "tests", "doctest.py"), titer], capture_output=True,
                           text=True, timeout=120, env=env)
        return r.stdout + r.stderr, r.returncode


def counts(out):
    m = re.search(r"(\d+)/(\d+) documentation examples passed(?:, (\d+) skipped)?", out)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


out, rc = run("```titer-rules\nhost a.example -> allow\n```\n")
check(rc == 0 and counts(out) == (1, 1, 0), f"a rules block of a handbook chapter is run ({out.strip()})")
out, rc = run("```titer-rules\nhost a.example -> alow\n```\n")
check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out, f"a wrong rules block of a handbook chapter fails ({out.strip()})")

# a needs=systemd-analyze block where systemd-analyze is installed but cannot run (a package build root whose
# build user cannot create /run/systemd) is skipped; where it runs, the block is run
SD = "```sh doctest needs=systemd-analyze\nsystemd-analyze verify --man=no x.service\n```\n"
with tempfile.TemporaryDirectory(prefix="titer-fakebin-") as fb:
    fake = os.path.join(fb, "systemd-analyze")
    open(fake, "w").write("#!/bin/sh\necho \"Failed to create directory '/run/systemd/': Permission denied\" >&2\nexit 1\n")
    os.chmod(fake, 0o755)
    env = dict(os.environ, PATH=fb + os.pathsep + os.environ["PATH"])
    out, rc = run(SD, env=env)
    check(rc == 0 and counts(out) == (0, 0, 1) and "cannot run here" in out,
          f"a systemd-analyze block is skipped where systemd-analyze cannot run ({out.strip()})")
    open(fake, "w").write("#!/bin/sh\nexit 0\n")
    out, rc = run(SD, env=env)
    check(rc == 0 and counts(out) == (1, 1, 0), f"a systemd-analyze block is run where systemd-analyze runs ({out.strip()})")

# a needs=python-MODULE block is skipped and counted where the python module is not installed (PyYAML on OpenBSD),
# and run where it is
PY = "```sh doctest needs=python-%s\npython3 -c 'import %s'\n```\n"
out, rc = run(PY % ("titer_no_such_module", "titer_no_such_module"))
check(rc == 0 and counts(out) == (0, 0, 1) and "the python module titer_no_such_module is not installed" in out,
      f"a block that needs a python module not installed is skipped and counted ({out.strip()})")
out, rc = run(PY % ("json", "json"))
check(rc == 0 and counts(out) == (1, 1, 0), f"a block that needs an installed python module is run ({out.strip()})")
out, rc = run(PY % ("json", "titer_no_such_module"))
check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out, f"a block that needs a python module fails when its commands fail ({out.strip()[-300:]})")

# what FreeBSD and OpenBSD refuse (a transparent listener on loopback with the firewall; on OpenBSD one on any
# address with it and a mark that names a routing table the system does not have) passes there only as that refusal
# with the rest of the example valid; any other error fails as on Linux, where the examples are valid as they are.
# keep_client_ip (IP_BINDANY on FreeBSD, refused there only together with user) is valid as it is on every system: it
# passes without any refusal being taken out of it
freebsd = sys.platform.startswith("freebsd")
openbsd = sys.platform.startswith("openbsd")
bsd = "freebsd" if freebsd else "openbsd" if openbsd else ""
KEEP = "```titer-conf\nlisten 0.0.0.0:9443 tproxy keep_client_ip name=guests\n```\n"
LOOP = "```titer-conf\nlisten 0.0.0.0:299 transparent name=lan\nlisten 127.0.0.1:298 transparent name=local\nfirewall yes\nfirewall_interfaces eth1\n```\n"
ANY = "```titer-conf\nlisten [::]:299 transparent name=lan6\nfirewall yes\nfirewall_interfaces eth1\n```\n"
for doc, what, refused in ((KEEP, "keep_client_ip", False),
                           (LOOP, "a transparent listener on loopback with the firewall", bool(bsd)),
                           (ANY, "a transparent listener on any address with the firewall", openbsd)):
    out, rc = run(doc)
    check(rc == 0 and counts(out) == (1, 1, 0) and ((f"{bsd} docs/handbook/01-x.md:1: refused as" in out) == refused),
          f"an example with {what} passes{f' as the refusal of {bsd}' if refused else ''} ({out.strip()[-300:]})")
    out, rc = run(doc[:-len("```\n")] + "colour blue\n```\n")
    check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out and "colour" in out,
          f"an example with {what} and an unknown directive fails ({out.strip()[-300:]})")
if openbsd:
    # a mark of a routing table the system does not have (the last one, unless it exists): the example passes as the
    # refusal with the mark taken out (a rule left with nothing after -> is allow); another error beside it, or a
    # mark above the last table, fails
    with tempfile.TemporaryDirectory(prefix="titer-mark-") as t:
        open(os.path.join(t, "rules.conf"), "w").write("host a.example -> mark 255\n")
        open(os.path.join(t, "titer.conf"), "w").write("listen 127.0.0.1:1 transparent\nrules rules.conf\n")
        probe = subprocess.run([titer, "-t", "-c", os.path.join(t, "titer.conf")], capture_output=True, text=True)
    missing = "has no table 255" in probe.stdout + probe.stderr
    OB = "```titer-rules\nhost a.example -> mark 0xff\nhost b.example -> bind 192.0.2.1 mark 0xff\n```\n\n" \
         "```titer-check\nhost a.example => 1\n```\n"
    out, rc = run(OB)
    check(rc == 0 and counts(out) == (2, 2, 0) and (("openbsd docs/handbook/01-x.md:1: refused as" in out) == missing),
          f"rules with a mark of table 255 pass{' as the refusal of OpenBSD' if missing else ''} ({out.strip()[-300:]})")
    out, rc = run(OB.replace("-> bind", "-> alow bind"))
    check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out, f"rules with that mark and another error fail ({out.strip()[-300:]})")
    out, rc = run(OB.replace("0xff\nhost b", "0x100\nhost b"))
    check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out and "0 to 255" in out,
          f"rules with a mark above the last routing table fail ({out.strip()[-300:]})")
# a rule's mark past the FIBs of FreeBSD (net.fibs): as root the examples run in a vnet jail of their own with
# net.fibs raised there, the host's left as it was; as another user with fewer FIBs they fail with the reason
MARK = "```titer-rules\nhost a.example -> mark 0x5\n```\n\n```titer-check\nhost a.example => 1\n```\n"
fibs = lambda: subprocess.run(["sysctl", "-n", "net.fibs"], capture_output=True, text=True).stdout.strip()
before = fibs() if freebsd else ""
out, rc = run(MARK)
if not freebsd or os.geteuid() == 0 or int(before) >= 6:
    check(rc == 0 and counts(out) == (2, 2, 0), f"rules with mark 5 and their check pass ({out.strip()[-300:]})")
else:
    check(rc == 1 and counts(out) == (0, 2, 0) and "need net.fibs 6 on FreeBSD" in out and "(net.fibs; 0 to" in out,
          f"as a user, rules with a mark past net.fibs fail with the reason ({out.strip()[-300:]})")
if freebsd:
    left = subprocess.run(["jls", "name"], capture_output=True, text=True).stdout.split()
    check(fibs() == before and not [j for j in left if j.startswith("titer-doctest-")],
          f"the host's net.fibs is left at {before} and no jail of the run is left ({fibs()}, {left})")

print(f"test_doctest: {'all passed' if not fails else f'{fails} failed'}")
sys.exit(1 if fails else 0)
