#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""firewall_forward deny under the shipped titer.service and a real systemd: the NFLOG group of the drops is bound
inside the unit's sandbox (RestrictAddressFamilies= lets AF_NETLINK through), so the drops are counted and every
refused flow is logged. A container of titer-unitcheck:ubuntu-24.04 (systemd, the C library of the build host; the
image tests/cli/test_unit_distros.sh builds) with nftables and iproute2 added once (titer-unitnl:ubuntu-24.04, built
and reused) boots systemd as PID 1 (--privileged, its own network namespace, no network); the container is the
router, two network namespaces in it the client (10.77.0.2 behind c0) and the server (10.78.0.2 behind s0).
titer.service and titer-system.service as `make install-systemd` installs them, a drop-in with CAP_NET_ADMIN (a quic
listener keeps it, chapter 15) and a configuration with firewall_forward deny: `titer system apply` of the unit
(ExecStartPre=+) makes the firewall; the test then requires /stats forward_drops.reason "counting" (bound true), a
TCP connection of the client to the server's port 9 refused (a reset of forward_deny) and its access log line
`firewall 10.77.0.2 10.78.0.2:9 - tcp rule=0 forward-denied`. Under the unit of revision 42 and earlier
(RestrictAddressFamilies= without AF_NETLINK) the reason was "error", nothing was logged. A drop-in that narrows
the families again then gives the reason "sandbox" and a journal line naming RestrictAddressFamilies=.
The kernel module nfnetlink_log is used, never loaded: exit 77 when /sys/module/nfnetlink_log is absent on the host.
Exit 77 as well without docker, or when the image could not be built (named in the output).

usage: tests/integ/test_unit_nflog.py [path/to/titer]
proves: F-FWLOG-FLOWS F-SD-UNIT
"""
import json, os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
BASE, IMG = "titer-unitcheck:ubuntu-24.04", "titer-unitnl:ubuntu-24.04"
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-2500:]}", flush=True)


def sh(*cmd, timeout=120, **kw):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "(timed out)")


def wait_for(cond, bound):
    end = time.monotonic() + bound
    while True:
        v = cond()
        if v or time.monotonic() >= end:
            return v
        time.sleep(0.1)


if not os.path.exists("/sys/module/nfnetlink_log"):
    print("SKIP: the kernel module nfnetlink_log is not loaded on this host (modprobe nfnetlink_log as root first; "
          "the test does not load modules)")
    sys.exit(77)
if not shutil.which("docker") or sh("docker", "info").returncode:
    print("SKIP: docker is needed")
    sys.exit(77)
if not re.search(r"^features:.* firewall", sh(TITER, "-V").stdout, re.M):
    print("SKIP: titer without the feature firewall")
    sys.exit(77)
if sh("docker", "image", "inspect", IMG).returncode:
    if sh("docker", "image", "inspect", BASE).returncode:
        r = sh("docker", "build", "-q", "--memory", "1g", "-t", BASE, "-", timeout=600,
               input="FROM ubuntu:24.04\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends "
                     "systemd && rm -rf /var/lib/apt/lists/*\n")
    r = sh("docker", "build", "-q", "--memory", "1g", "-t", IMG, "-", timeout=600,
           input=f"FROM {BASE}\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends nftables "
                 "iproute2 && rm -rf /var/lib/apt/lists/*\n")
    if r.returncode:
        print(f"SKIP: the image {IMG} could not be built: {(r.stderr or r.stdout).strip()[-300:]}")
        sys.exit(77)

W = tempfile.mkdtemp(prefix="titer-unitnl-")
os.chmod(W, 0o755)
NAME = f"titer-unitnl-{os.getpid()}"
r = sh("make", "-s", "-C", ROOT, "install-systemd", f"DESTDIR={W}/root", "PREFIX=/usr")
check("make install-systemd PREFIX=/usr", r.returncode == 0, r.stderr)
shutil.copy(TITER, f"{W}/titer")
os.chmod(f"{W}/titer", 0o755)

SETUP = r"""set -eu
install -m 755 /w/titer /usr/sbin/titer && ln -sf titer /usr/sbin/titerctl
cp -r /w/root/usr/lib/systemd /usr/lib/ && cp /w/root/usr/lib/sysusers.d/titer.conf /usr/lib/sysusers.d/
systemd-sysusers
ip netns add cl && ip netns add sv
ip link add c0 type veth peer name c0p && ip link set c0p netns cl
ip link add s0 type veth peer name s0p && ip link set s0p netns sv
ip addr add 10.77.0.1/24 dev c0 && ip link set c0 up && ip addr add 10.78.0.1/24 dev s0 && ip link set s0 up
ip -n cl addr add 10.77.0.2/24 dev c0p && ip -n cl link set c0p up && ip -n cl link set lo up
ip -n cl route add default via 10.77.0.1
ip -n sv addr add 10.78.0.2/24 dev s0p && ip -n sv link set s0p up && ip -n sv link set lo up
ip -n sv route add default via 10.78.0.1
sysctl -qw net.ipv4.ip_forward=1
mkdir -p /etc/titer /etc/systemd/system/titer.service.d
cat > /etc/titer/titer.conf << 'C'
listen *:8443 transparent name=lan
listen 0.0.0.0:4433 quic name=quic
admin 127.0.0.1:9681
admin_users none
access_log /var/log/titer/access.log
firewall yes
firewall_interfaces c0
firewall_ports 80 443
firewall_quic_ports 443
firewall_forward deny
default allow
C
printf '[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n' \
    > /etc/systemd/system/titer.service.d/quic.conf
systemctl daemon-reload
systemctl start titer && systemctl is-active titer
systemctl show -p RestrictAddressFamilies titer
"""
STATS = r"""exec 3<> /dev/tcp/127.0.0.1/9681 && printf 'GET /stats HTTP/1.0\r\nHost: x\r\n\r\n' >&3 && cat <&3"""
FLOW = r"""ip netns exec cl bash -c 'exec 3<> /dev/tcp/10.78.0.2/9' 2>&1; echo "rc=$?" """

try:
    boot = sh("docker", "run", "-d", "--rm", "--name", NAME, "--label", "titer-test", "--privileged",
              "--cgroupns=private", "--network", "none", "--memory", "768m", "--memory-swap", "768m",
              "--pids-limit", "1024", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp",
              "-v", "/dev/null:/etc/systemd/system/systemd-binfmt.service:ro",
              "-v", "/dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.automount:ro",
              "-v", "/dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.mount:ro",
              "-v", f"{W}:/w:ro", "--entrypoint", "/lib/systemd/systemd", IMG)
    up = boot.returncode == 0 and wait_for(lambda: sh("docker", "exec", NAME, "systemctl", "is-system-running",
                                                     timeout=10).stdout.strip() in ("running", "degraded"), 60)
    check("the container boots systemd as PID 1", up, boot.stderr)
    if not up:
        sys.exit(1)
    r = sh("docker", "exec", NAME, "bash", "-c", SETUP, timeout=120)
    check("titer.service as shipped starts with firewall_forward deny (titer system apply of the unit)",
          "\nactive\n" in "\n" + r.stdout, r.stdout + r.stderr)
    check("... the unit lets netlink sockets through (RestrictAddressFamilies= names AF_NETLINK)",
          re.search(r"^RestrictAddressFamilies=.*AF_NETLINK", r.stdout, re.M) is not None, r.stdout)

    raw = [""]

    def drops():
        o = raw[0] = sh("docker", "exec", NAME, "bash", "-c", STATS, timeout=10).stdout
        try:
            return json.loads(o[o.index("\n{"):])["forward_drops"]   # text mode: the CRLFs read as LF
        except (IndexError, ValueError, KeyError):
            return None
    fd = wait_for(lambda: (lambda d: d if d and d.get("reason") != "off" else None)(drops()), 10)
    jr = sh("docker", "exec", NAME, "journalctl", "-u", "titer", "-o", "cat", "--no-pager").stdout
    check("/stats forward_drops: bound true, reason counting (the NFLOG group bound under the unit's sandbox)",
          fd is not None and fd.get("bound") is True and fd.get("reason") == "counting", f"{fd}\n{raw[0][:600]}\n{jr[-1500:]}")
    check("... the journal says the drops are counted, no 'not counted'",
          "the drops are counted (NFLOG group 29801)" in jr and "not counted" not in jr, jr[-1500:])
    r = sh("docker", "exec", NAME, "bash", "-c", FLOW, timeout=20)
    check("a forwarded TCP connection of the client to the server's port 9 is refused (forward_deny resets it)",
          "rc=1" in r.stdout and "refused" in r.stdout, r.stdout + r.stderr)
    line = wait_for(lambda: next((l for l in sh("docker", "exec", NAME, "cat", "/var/log/titer/access.log",
                                                timeout=10).stdout.splitlines() if "forward-denied" in l), None), 5)
    check("... its access log line: firewall 10.77.0.2 10.78.0.2:9 - tcp rule=0 forward-denied",
          line is not None and re.search(r" firewall 10\.77\.0\.2 10\.78\.0\.2:9 - tcp rule=0 forward-denied", line),
          f"{line}\n{drops()}")
    # a drop-in of one's own that narrows the families again (as the units of revision 42 and earlier did): the
    # reason names the sandbox, the journal the unit's setting
    r = sh("docker", "exec", NAME, "bash", "-c", "printf '[Service]\\nRestrictAddressFamilies=\\n"
           "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\\n' > /etc/systemd/system/titer.service.d/nonl.conf && "
           "systemctl daemon-reload && systemctl restart titer && systemctl is-active titer", timeout=60)
    fd = wait_for(lambda: (lambda d: d if d and d.get("reason") not in ("off", "counting") else None)(drops()), 10)
    jr = sh("docker", "exec", NAME, "journalctl", "-u", "titer", "-o", "cat", "--no-pager").stdout
    check("a drop-in without AF_NETLINK: /stats forward_drops reason sandbox (not error), bound false",
          fd is not None and fd.get("bound") is False and fd.get("reason") == "sandbox", f"{r.stdout}{r.stderr}\n{fd}")
    check("... the journal names the sandbox and the unit's RestrictAddressFamilies=",
          "a sandbox refuses netlink sockets" in jr and "RestrictAddressFamilies= of the unit needs AF_NETLINK" in jr,
          jr[-1500:])
    check("... and that a service running since before a unit change keeps its sandbox: systemctl restart titer",
          "keeps the sandbox of its start (a binary upgrade does not apply it): systemctl restart titer" in jr, jr[-1500:])
finally:
    sh("docker", "kill", NAME)
    shutil.rmtree(W, ignore_errors=True)

print(f"test_unit_nflog: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
