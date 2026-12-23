#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""titer's own sockets are no destination: clients of the HTTP proxy (plain requests and CONNECT),
of the socks listener (TCP and UDP ASSOCIATE) and of a transparent listener asking for the admin
endpoint or a dns listener of the same titer are refused as a loop, for every spelling of a local address
(127.0.0.1, localhost, 127.1, 2130706433, 0x7f.0.0.1,
::ffff:127.0.0.1, the router's interface addresses with the admin endpoint on all addresses).
Without the refusal the proxy hands every client /stats and /metrics from
titer's own address.

usage: tests/integ/test_ownsockets.py [path/to/titer]     (exit 77 = skipped)
proves: F-PROXY-LOOP
"""
import atexit, json, os, re, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
for need in ("httpproxy", "socks", "admin", "dns"):
    if need not in FEATURES:
        print(f"SKIP: titer was built without {need}")
        sys.exit(77)
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {detail}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            sys.exit(1)


# the transparent listener gets the client's connections to the router's admin port
# the tproxy listener gets the client's connections to the router's other address (10.2.0.1, local: no policy
# route needed)
NFT = """table ip titer_own {
    chain pre { type nat hook prerouting priority -100; iifname "c0" ip daddr 10.1.0.1 tcp dport 9180 redirect to :3129; }
    chain mangle { type filter hook prerouting priority -150;
        iifname "c0" ip daddr 10.2.0.1 tcp dport 9180 tproxy to 10.1.0.1:3130 meta mark set 1 accept; }
}
"""
if netlab.LINUX:
    lab = netlab.Lab(NFT)
else:       # a tproxy listener of the BSDs is the socket pf sends the connections to (rdr-to, divert-to)
    lab = netlab.Lab("")
    netlab.redirect("c0", "10.1.0.1", 9180, "10.1.0.1", 3129)
    netlab.redirect("c0", "10.2.0.1", 9180, "10.1.0.1", 3130)
ACCESS, ERR = os.path.join(work, "access.log"), os.path.join(work, "titer.err")
ADMIN_USERS = os.path.join(work, "admin_users")
open(ADMIN_USERS, "w").write("ops:pw\n")
os.chmod(ADMIN_USERS, 0o600)
# a rule that denies (plain, and deny close) decides before any connection: such a destination is denied, never
# connected to; the own-socket check applies to what the rules let through (result loop)
open(os.path.join(work, "r.conf"), "w").write("dst 127.0.0.2/32 -> deny\ndst 127.0.0.3/32 -> deny close\n"
                                             "* -> allow log\n")
conf = (f"listen 10.1.0.1:3910 proxy name=px\nlisten 10.1.0.1:1080 socks name=sk\n"
        f"listen 10.1.0.1:3129 transparent name=tr\nlisten 10.1.0.1:3130 tproxy name=tp\nlisten 127.0.0.1:5353 dns name=dn\ndns_upstream 10.2.0.2:53\n"
        f"admin 0.0.0.0:9180\nadmin_users {ADMIN_USERS}\nrules {os.path.join(work, 'r.conf')}\n"
        f"access_log {ACCESS}\nworkers 2\nconnect_timeout 2s\n")
open(os.path.join(work, "titer.conf"), "w").write(conf)
t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(ERR, "w"))
for port in (3910, 1080, 3129, 3130, 9180):
    netlab.wait_port(None, "10.1.0.1", port)


def curl(*a, timeout=5):
    """status code curl got ("000": none), its stderr"""
    r = lab.client.run("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", str(timeout), *a,
                       check=False, timeout=timeout + 5)
    return r.stdout.strip(), r.stderr


def loops(n0, want, bound=3.0):
    """the access log has want lines with the result loop more than n0, within bound seconds"""
    end = time.monotonic() + bound
    while True:
        n = len(re.findall(r" loop( |$)", open(ACCESS).read(), re.M)) if os.path.exists(ACCESS) else 0
        if n >= n0 + want or time.monotonic() > end:
            return n - n0
        time.sleep(0.05)


def nloops():
    return loops(0, 0, 0)


PX = "http://10.1.0.1:3910"
SPELLINGS = ["127.0.0.1", "localhost", "127.1", "2130706433", "0x7f.0.0.1", "[::ffff:127.0.0.1]", "10.1.0.1",
             "10.2.0.1"]
for host in SPELLINGS:
    n0 = nloops()
    code, _ = curl("-x", PX, "-u", "ops:pw", f"http://{host}:9180/stats")
    check(f"proxy GET http://{host}:9180/stats (admin endpoint): not answered ({code}), logged as loop",
          code not in ("200", "401", "000") and loops(n0, 1) == 1, (code, loops(n0, 1, 0)))
    n0 = nloops()
    code, _ = curl("-p", "-x", PX, "-u", "ops:pw", f"http://{host}:9180/metrics")
    check(f"proxy CONNECT {host}:9180 (admin endpoint): no tunnel ({code}), logged as loop",
          code != "200" and code != "401" and loops(n0, 1) == 1, (code, loops(n0, 1, 0)))

for scheme, host in (("socks5", "127.0.0.1"), ("socks5h", "localhost"), ("socks5", "10.2.0.1")):
    n0 = nloops()
    code, _ = curl("-x", f"{scheme}://10.1.0.1:1080", "-u", "ops:pw", f"http://{host}:9180/stats")
    check(f"{scheme} to {host}:9180 (admin endpoint): refused ({code}), logged as loop",
          code not in ("200", "401") and loops(n0, 1) == 1, (code, loops(n0, 1, 0)))

# tproxy: the same through a TPROXY listener (the original destination from the socket); a plain HTTP request
# there is answered as a loop is (502, proxy_loop_detected)
n0 = nloops()
code, _ = curl("-u", "ops:pw", "http://10.2.0.1:9180/stats")
check(f"tproxy: a connection to the router's admin port through the TPROXY listener is not passed on ({code}), loop",
      code == "502" and loops(n0, 1) == 1, (code, loops(n0, 1, 0)))

# precedence: a deny rule (plain or close) on the destination decides first, nothing is connected to; the rest
# (allowed) is refused as loop
def results(pat):
    return [l for l in open(ACCESS).read().splitlines() if re.search(pat, l)] if os.path.exists(ACCESS) else []


for host, how, word in (("127.0.0.2", "deny", "403"), ("127.0.0.3", "deny close", None)):
    n0 = nloops()
    code, _ = curl("-x", PX, "-u", "ops:pw", f"http://{host}:9180/stats")
    end = time.monotonic() + 3
    while not results(rf" {re.escape(host)}:9180 .* denied") and time.monotonic() < end:
        time.sleep(0.05)
    got = results(rf" {re.escape(host)}:9180 ")
    check(f"proxy GET {host}:9180 under '{how}': the rule decides (denied, {code}), no connection, no loop",
          (code == word if word else code not in ("200", "401")) and len(got) == 1 and " denied" in got[0] and
          " ok " not in got[0] and loops(n0, 0, 0) == 0, (code, got))
    code, _ = curl("-p", "-x", PX, "-u", "ops:pw", f"http://{host}:9180/stats")
    check(f"... and CONNECT {host}:9180: no tunnel ({code})", code not in ("200", "401"), code)

# transparent: the client's connection to the router's admin port is redirected to titer, whose
# connection to that original destination would reach the admin endpoint
n0 = nloops()
code, _ = curl("-u", "ops:pw", "http://10.1.0.1:9180/stats")
check(f"transparent: a redirected connection to the router's admin port is not passed on ({code}), loop",
      code == "502" and loops(n0, 1) == 1, (code, loops(n0, 1, 0)))

# socks UDP ASSOCIATE: a datagram for titer's own dns listener is refused
UDPC = r"""
import socket, sys
t = socket.create_connection(("10.1.0.1", 1080), timeout=5)
t.sendall(b"\x05\x01\x00")
assert t.recv(2) == b"\x05\x00"
t.sendall(b"\x05\x03\x00\x01" + bytes(6))
r = t.recv(10)
relay = (socket.inet_ntoa(r[4:8]), int.from_bytes(r[8:10], "big"))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
q = bytes.fromhex("12340100000100000000000001610474657374000001" "0001")
u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + (5353).to_bytes(2, "big") + q, relay)
u.settimeout(1)
try:
    print("answer", len(u.recv(600)))
except socket.timeout:
    print("none")
"""
r = lab.client.run(sys.executable, "-I", "-c", UDPC, check=False, timeout=15)
end = time.monotonic() + 3
while "127.0.0.1:5353 -> " not in open(ERR).read() and time.monotonic() < end:
    time.sleep(0.05)
line = [l for l in open(ERR).read().splitlines() if "socks udp" in l and "127.0.0.1:5353 -> " in l]
check("socks UDP to titer's own dns listener (127.0.0.1:5353): refused as titer itself",
      r.stdout.strip() == "none" and line and "refused: that is titer itself" in line[-1], (r.stdout, r.stderr, line))

err = open(ERR).read()
check("each refusal named the admin endpoint in titer's log", "(its admin endpoint, not reached through a listener)" in err,
      err[-400:])
check("titer still runs", t.poll() is None)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
