#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Handbook chapter 9's DHCP settings, run for real: dnsmasq with `dhcp-option=6,192.168.1.1` and `port=0`, and ISC
Kea with `"option-data": [{"name": "domain-name-servers", "data": "192.168.1.1"}]` in its subnet, each in a container
of its own on a docker network, and a DHCP client (busybox udhcpc in alpine:latest) on the same network: the lease
names 192.168.1.1 as the DNS server; dnsmasq with `port=0` answers no DNS query.

The servers are installed from the network at the start (debian:13: dnsmasq, kea-dhcp4-server).

On FreeBSD, as root, the servers are the packages (pkg install dnsmasq kea), run in the router jail of the network lab
(tests/integ/netlab.py) on its LAN interface c0, with the router's address 10.1.0.1 in the chapter's place of
192.168.1.1, and the client is the base system's dhclient(8) in the client jail (its script only records the lease:
the jails share the host's /etc).
On OpenBSD, as root, the same in the router's and the client's routing domains of the lab: the packages dnsmasq 2.93
and kea 3.2.1 on the router's LAN interface, and the ISC DHCP client of the package isc-dhcp-client (dhclient 4.4.3;
the base system has no dhclient(8) any more: its dhcpleased(8) is one daemon of the host and runs no script) with the same recording script, dig(1) of the base system.

usage: tests/integ/test_dhcp.py [path/to/titer]     (exit 77: no docker or an image missing; FreeBSD and OpenBSD:
       not root, or a package or dig missing)
proves: F-HANDBOOK
"""
import os, re, shutil, signal, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FREEBSD = sys.platform.startswith("freebsd")
OPENBSD = sys.platform.startswith("openbsd")
if FREEBSD or OPENBSD:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import netlab                               # noqa: E402  the test goes on as root in the lab's router jail
    netlab.reexec_in_namespace()
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-2000:]}", flush=True)


def sh(*cmd, timeout=600):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "(timed out)")


def wait_for(cond, bound):
    end = time.time() + bound
    while not cond():
        if time.time() > end:
            return False
        time.sleep(0.1)
    return True


def bsd():
    """the FreeBSD and OpenBSD form of the test (the module's docstring)"""
    titer = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
    need = [p for p, f in (("dnsmasq", "/usr/local/sbin/dnsmasq"), ("kea", "/usr/local/sbin/kea-dhcp4"),
                           ("bind-tools", "/usr/local/bin/dig")) if not os.access(f, os.X_OK)] if FREEBSD else \
        [p for p, f in (("dnsmasq", "/usr/local/sbin/dnsmasq"), ("kea", "/usr/local/sbin/kea-dhcp4"),
                        ("isc-dhcp-client", "/usr/local/sbin/dhclient"), ("dig (base system)", "/usr/bin/dig"))
         if not os.access(f, os.X_OK)]
    if need:
        print(f"SKIP: packages not installed ({', '.join(need)})")
        sys.exit(77)
    router = "10.1.0.1"
    c0, c1 = netlab.IF["c0"], netlab.IF["c1"]       # the lab's names of the router's and the client's LAN interfaces
    W = tempfile.mkdtemp(prefix="titer-dhcp-")
    os.chmod(W, 0o755)
    chapter = open(os.path.join(ROOT, "docs", "handbook", "09-dns.md")).read()
    for words in ("`dhcp-option=6,192.168.1.1`", "`port=0`",
                  '`"option-data": [{"name": "domain-name-servers", "data": "192.168.1.1"}]`'):
        check(f"chapter 9 says {words}", words in chapter)
    lab = netlab.Lab("")
    lease = f"{W}/lease"
    open(f"{W}/dhclient.sh", "w").write(f'#!/bin/sh\ncase "$reason" in BOUND|RENEW|REBIND|REBOOT) '
                                        f'echo "dns=$new_domain_name_servers ip=$new_ip_address" >> {lease};; esac\n'
                                        'exit 0\n')
    os.chmod(f"{W}/dhclient.sh", 0o755)
    open(f"{W}/dhclient.conf", "w").write(f'script "{W}/dhclient.sh";\n')
    open(f"{W}/kea.json", "w").write(
        '{"Dhcp4": {"interfaces-config": {"interfaces": ["%s"]}, "lease-database": {"type": "memfile", '
        '"persist": false}, "subnet4": [{"id": 1, "subnet": "10.1.0.0/24", "pools": [{"pool": '
        '"10.1.0.160 - 10.1.0.200"}], "option-data": [{"name": "domain-name-servers", "data": "%s"}]}]}}' % (c0, router))
    servers = (("dnsmasq", ["/usr/local/sbin/dnsmasq", "-d", "--conf-file=/dev/null", f"--interface={c0}",
                            "--dhcp-range=10.1.0.100,10.1.0.150,1h", f"--dhcp-option=6,{router}", "--port=0",
                            f"--dhcp-leasefile={W}/dnsmasq.leases"], {}),
               ("kea", ["/usr/local/sbin/kea-dhcp4", "-c", f"{W}/kea.json"],
                {"KEA_LOCKFILE_DIR": W, "KEA_PIDFILE_DIR": W}))
    dns = None
    try:
        for server, argv, env in servers:
            v = sh(argv[0], "-v" if server == "dnsmasq" else "-V").stdout.strip().splitlines()
            print(f"info: {server}: {v[0] if v else '?'}")
            srv = lab.start(None, *argv, stdout=open(f"{W}/{server}.log", "w"), stderr=subprocess.STDOUT,
                            env=dict(os.environ, **env))
            ready = "DHCP, IP range 10.1.0.100" if server == "dnsmasq" else "DHCP4_STARTED"     # its started line
            up = wait_for(lambda: ready in open(f"{W}/{server}.log").read() or srv.poll() is not None, 30)
            check(f"{server} serves DHCP on the router's LAN interface", up and srv.poll() is None,
                  open(f"{W}/{server}.log").read()[-800:])
            if os.path.exists(lease):
                os.unlink(lease)
            cl = lab.start(lab.client, *(("dhclient", "-d", "-c", f"{W}/dhclient.conf", "-l", f"{W}/{server}.dhclient",
                                         "-p", f"{W}/{server}.dhclient.pid", c1) if FREEBSD else
                                        ("/usr/local/sbin/dhclient", "-d", "-cf", f"{W}/dhclient.conf", "-lf",
                                         f"{W}/{server}.dhclient", "-pf", f"{W}/{server}.dhclient.pid", c1)),
                           stdout=open(f"{W}/{server}.client", "w"), stderr=subprocess.STDOUT)
            wait_for(lambda: os.path.exists(lease) and "dns=" in open(lease).read(), 60)
            got = open(lease).read() if os.path.exists(lease) else ""
            check(f"{server}: the lease names the router's address {router} (the chapter's 192.168.1.1) as the DNS "
                  "server", f"dns={router} " in got,
                  got + open(f"{W}/{server}.client").read()[-600:] + open(f"{W}/{server}.log").read()[-600:])
            m = re.search(r"dns=(\S+)", got)
            dns = m.group(1) if m else dns
            cl.terminate()
            cl.wait(10)
            if server == "dnsmasq":
                q = sh("dig", "+tries=1", "+time=2", "@127.0.0.1", "example.com")
                check("dnsmasq with port=0 answers no DNS query", "no servers could be reached" in q.stdout or
                      "connection refused" in q.stdout.lower() or q.returncode == 9, q.stdout + q.stderr)
            srv.terminate()
            try:
                srv.wait(10)
            except subprocess.TimeoutExpired:   # OpenBSD: Kea 3.2.1 logs DHCP4_SHUTDOWN on SIGTERM and then sleeps on
                if not OPENBSD:                 # (not titer's: a second signal, SIGINT, ends it); a cleanup, no check
                    raise
                print(f"info: {server}: still running 10 s after SIGTERM (DHCP4_SHUTDOWN logged): SIGINT")
                srv.send_signal(signal.SIGINT)
                srv.wait(10)
    finally:
        lab.close()
        shutil.rmtree(W, ignore_errors=True)
    print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
    sys.exit(1 if failed else 0)


if FREEBSD or OPENBSD:
    bsd()
if not shutil.which("docker") or any(sh("docker", "image", "inspect", i).returncode for i in ("debian:13", "alpine:latest")):
    print("SKIP: docker and the images debian:13, alpine:latest are needed")
    sys.exit(77)
W = tempfile.mkdtemp(prefix="titer-dhcp-")
os.chmod(W, 0o755)
tag = f"titer-dhcp-{os.getpid()}"
net = f"{tag}-net"
names = []
CHAPTER = open(os.path.join(ROOT, "docs", "handbook", "09-dns.md")).read()
for words in ("`dhcp-option=6,192.168.1.1`", "`port=0`", '`"option-data": [{"name": "domain-name-servers", "data": "192.168.1.1"}]`'):
    check(f"chapter 9 says {words}", words in CHAPTER)
open(f"{W}/udhcpc.sh", "w").write('#!/bin/sh\n[ "$1" = bound ] && echo "dns=$dns ip=$ip"\nexit 0\n')
os.chmod(f"{W}/udhcpc.sh", 0o755)
try:
    sh("docker", "network", "create", "--subnet", "172.31.77.0/24", net)
    dnsmasq = ("apt-get -qq update > /dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y dnsmasq dnsutils "
               "> /dev/null && echo installed && exec dnsmasq -d --conf-file=/dev/null --interface=eth0 "
               "--dhcp-range=172.31.77.100,172.31.77.150,1h --dhcp-option=6,192.168.1.1 --port=0")
    kea_conf = ('{"Dhcp4": {"interfaces-config": {"interfaces": ["eth0"]}, "lease-database": {"type": "memfile", '
                '"persist": false}, "subnet4": [{"id": 1, "subnet": "172.31.77.0/24", "pools": [{"pool": '
                '"172.31.77.160 - 172.31.77.200"}], "option-data": [{"name": "domain-name-servers", "data": '
                '"192.168.1.1"}]}]}}')
    open(f"{W}/kea.json", "w").write(kea_conf)
    kea = ("apt-get -qq update > /dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y kea-dhcp4-server "
           "> /dev/null && echo installed && mkdir -p /run/kea /var/lib/kea && exec kea-dhcp4 -c /w/kea.json")
    for server, script in (("dnsmasq", dnsmasq), ("kea", kea)):
        n = f"{tag}-{server}"
        names.append(n)
        sh("docker", "run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--name", n, "--network", net, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
           "-v", f"{W}:/w:ro", "debian:13", "sh", "-c", script)
        end = time.time() + 400
        while time.time() < end and "installed" not in sh("docker", "logs", n).stdout:
            time.sleep(2)
        time.sleep(3)
        r = sh("docker", "run", "--rm", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--network", net, "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "-v",
               f"{W}:/w:ro", "alpine:latest", "udhcpc", "-i", "eth0", "-n", "-q", "-f", "-t", "5", "-s", "/w/udhcpc.sh",
               timeout=120)
        check(f"{server}: the lease names 192.168.1.1 as the DNS server", "dns=192.168.1.1" in r.stdout,
              r.stdout + r.stderr + sh("docker", "logs", n).stderr[-800:])
        v = sh("docker", "exec", n, "sh", "-c", "dnsmasq -v 2>/dev/null | head -n 1 || kea-dhcp4 -V | head -n 1")
        print(f"info: {server}: {v.stdout.strip()}")
        if server == "dnsmasq":
            q = sh("docker", "exec", n, "dig", "+tries=1", "+time=2", "@127.0.0.1", "example.com")
            check("dnsmasq with port=0 answers no DNS query", "no servers could be reached" in q.stdout or
                  "connection refused" in q.stdout.lower() or q.returncode == 9, q.stdout + q.stderr)
        sh("docker", "rm", "-f", n)
finally:
    for n in names:
        sh("docker", "rm", "-f", n)
    sh("docker", "network", "rm", net)
    shutil.rmtree(W, ignore_errors=True)

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
