#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Handbook chapter 9's DHCP settings, run for real: dnsmasq with `dhcp-option=6,192.168.1.1` and `port=0`, and ISC
Kea with `"option-data": [{"name": "domain-name-servers", "data": "192.168.1.1"}]` in its subnet, each in a container
of its own on a docker network, and a DHCP client (busybox udhcpc in alpine:latest) on the same network: the lease
names 192.168.1.1 as the DNS server; dnsmasq with `port=0` answers no DNS query.

The servers are installed from the network at the start (debian:13: dnsmasq, kea-dhcp4-server).

usage: tests/integ/test_dhcp.py      (exit 77: no docker or an image missing)
proves: F-HANDBOOK
"""
import os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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
