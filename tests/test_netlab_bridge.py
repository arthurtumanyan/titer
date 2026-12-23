#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The lab's bridges to services of the host close the sockets of every connection that has ended: a suite
of many short connections (10,100 writes to a store, then as many deletes) kept two descriptors per
connection inside the lab, which on OpenBSD, whose file table is one for the whole system,
used up the table of the host. usage: tests/test_netlab_bridge.py"""
import json, os, socket, sys, tempfile, threading, time

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(root, "tests", "integ"))
import netlab  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def nfds():
    return len(os.listdir("/dev/fd"))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# the service of the host: an echo server
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(64)


def echo():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        with c:
            d = c.recv(64)
            if d:
                c.sendall(d)


threading.Thread(target=echo, daemon=True).start()

d = tempfile.mkdtemp(prefix="titer-bridge-")
path = os.path.join(d, "svc")
ls = socket.socket(socket.AF_UNIX)
ls.bind(path)
ls.listen(64)
threading.Thread(target=netlab._serve_host, args=(ls, "127.0.0.1", srv.getsockname()[1]), daemon=True).start()
os.environ[netlab.BRIDGES] = json.dumps({"svc": path})
port = free_port()
br = netlab.Bridge("svc", port)


def one():
    with socket.create_connection(("127.0.0.1", port), 5) as c:
        c.sendall(b"ping")
        return c.recv(64) == b"ping"


ok = one()
time.sleep(0.2)
base = nfds()
N = 400
ok = all(one() for _ in range(N)) and ok
left = None
for _ in range(50):              # the pumps end a moment after each connection: a bounded wait for them
    left = nfds() - base
    if left < 20:
        break
    time.sleep(0.1)
check(ok, f"{N} connections through the bridge answered")
check(left < 20, f"{N} ended connections leave no descriptors open (left: {left}; before the fix about {2 * N})")
check(len(br.conns) < 10, f"the bridge forgets ended connections (held: {len(br.conns)})")

# close() still cuts the bridge: a connection is refused
br.close()
try:
    socket.create_connection(("127.0.0.1", port), 2).close()
    refused = False
except OSError:
    refused = True
check(refused, "a closed bridge refuses connections")

ls.close()
srv.close()
os.unlink(path)
os.rmdir(d)
print(f"test_netlab_bridge: {'FAILED ' + str(fails) if fails else 'all passed'}")
sys.exit(1 if fails else 0)
