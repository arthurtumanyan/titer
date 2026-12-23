#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The cloud metadata addresses of handbook chapters 3, 15 and 19 behind titer, in unprivileged network namespaces
(tests/integ/netlab.py) instead of a cloud: the server namespace carries the metadata addresses of AWS
(169.254.169.254, over IPv6 fd00:ec2::254) and Alibaba Cloud (100.100.100.200) on a dummy interface, the router
(titer) has routes to them, and a small HTTP server answers on each with the address it was reached at. A client
asks for each through titer's HTTP proxy and socks listener:
- without any rule (default allow): every address is reached (titer itself denies no destination);
- with the rule of chapters 3 to 5 and 15 (`dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny`):
  169.254.169.254 is denied (the 403 page of plain HTTP through the HTTP proxy, SOCKS5 reply 2 before any tunnel
  through the socks listener), while fd00:ec2::254 and 100.100.100.200 are reached:
  they lie outside that list, as chapter 15 says, and are added to the rule where they exist;
- with them added to the rule: all three denied, also when the client names an address by a host name.

usage: tests/integ/test_cloud_metadata.py [path/to/titer]     (exit 77 = skipped)
proves: F-RULE-DST F-HTTPPROXY F-SOCKS
"""
import os, re, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"httpproxy", "socks"} <= set(FEATURES):
    print("SKIP: titer was built without httpproxy or socks")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
passed = failed = 0
META = {"aws": "169.254.169.254", "aws6": "fd00:ec2::254", "alibaba": "100.100.100.200"}


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} {str(detail)[:800]}", flush=True)


lab = netlab.Lab("")
try:
    # the metadata addresses on the server (a dummy or loopback interface), routed to from titer's namespace
    for a in META.values():
        netlab.local_addr(lab.server, a)
        netlab.host_route(a, "fd02::2" if ":" in a else "10.2.0.2")
    hosts = os.path.join(work, "hosts")
    open(hosts, "w").write("127.0.0.1 localhost\n169.254.169.254 instance-data.test\n100.100.100.200 meta.alibaba.test\n"
                           "fd00:ec2::254 instance-data6.test\n")
    netlab.etc_file(hosts, "/etc/hosts")
    SRV = r"""
import http.server, socket, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = ("metadata at %s\n" % self.connection.getsockname()[0]).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a):
        pass
class S6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
srv = []
for a in sys.argv[1:]:
    srv.append((S6 if ":" in a else http.server.ThreadingHTTPServer)((a, 80), H))
import threading
for s in srv:
    threading.Thread(target=s.serve_forever, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""
    srv = lab.start(lab.server, sys.executable, "-I", "-c", SRV, *META.values(), stdout=subprocess.PIPE, text=True)
    check("the metadata server answers on the three addresses", srv.stdout.readline().strip() == "ready")
    ACCESS, RULES = os.path.join(work, "access.log"), os.path.join(work, "rules.conf")
    open(os.path.join(work, "titer.conf"), "w").write(
        f"listen 10.1.0.1:3910 proxy name=http\nlisten 10.1.0.1:1080 socks name=socks\nrules {RULES}\ndefault allow\n"
        f"access_log {ACCESS}\nworkers 2\nconnect_timeout 2s\n")

    def url(a):
        return f"http://[{a}]/latest/meta-data/" if ":" in a else f"http://{a}/latest/meta-data/"

    def through(a, via):
        proxy = ["-x", "http://10.1.0.1:3910"] if via == "http" else ["--socks5-hostname", "10.1.0.1:1080"]
        r = lab.client.run("curl", "-sS", "--max-time", "5", "-w", "\n%{http_code}", *proxy, url(a), check=False, timeout=15)
        body, _, code = r.stdout.rpartition("\n")
        return code, body.strip(), r

    def refused(via, code, body, r):
        """a denial as each listener answers it: the 403 page of plain HTTP (proxy), SOCKS5 reply 2, connection not
        allowed by ruleset, before any tunnel (socks; curl exit 97, CURLE_PROXY)"""
        if "metadata" in body:
            return False
        if via == "http":
            return code == "403"
        return code == "000" and r.returncode == 97 and re.search(r"SOCKS5 connection to \S+\. \(2\)", r.stderr) is not None

    def titer(rules):
        open(RULES, "w").write(rules)
        t = lab.start(None, TITER, "-c", os.path.join(work, "titer.conf"), stderr=open(os.path.join(work, "titer.err"), "a"))
        netlab.wait_port(None, "10.1.0.1", 3910)
        netlab.wait_port(None, "10.1.0.1", 1080)
        return t

    def stop(t):
        t.terminate()
        t.wait(5)

    # ---- no rule: titer denies no destination of its own ---------------------------------------------
    t = titer("")
    for name, a in META.items():
        for via in ("http", "socks"):
            code, body, _ = through(a, via)
            check(f"no rule, {via}: {a} ({name}) reached", code == "200" and body == f"metadata at {a}", (code, body))
    stop(t)

    # ---- the rule of chapters 3-5 and 15 ---------------------------------------------------------------
    CH24 = "dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny\n* -> allow\n"
    for ch in ("03-first-proxy.md", "15-service.md"):
        text = open(os.path.join(ROOT, "docs", "handbook", ch)).read()
        check(f"chapter {ch[:2]} has the rule run here", re.search(r"^dst 127\.0\.0\.0/8,::1/128,169\.254\.0\.0/16,fe80::/10 +-> deny$",
                                                                 text, re.M), ch)
    t = titer(CH24)
    for via in ("http", "socks"):
        n0 = len(open(ACCESS).read().splitlines()) if os.path.exists(ACCESS) else 0
        code, body, r = through(META["aws"], via)
        time.sleep(0.2)
        new = open(ACCESS).read().splitlines()[n0:]
        check(f"chapter 15's rule, {via}: 169.254.169.254 (AWS) denied by rule 1 (the 403 page of plain HTTP or "
              "SOCKS5 reply 2), the server never reached",
              refused(via, code, body, r) and any(" rule=1 denied " in l for l in new), (code, body, r.stderr, new))
        for name in ("aws6", "alibaba"):
            code, body, _ = through(META[name], via)
            check(f"chapter 15's rule, {via}: {META[name]} ({name}) is outside the list and reached",
                  code == "200" and body == f"metadata at {META[name]}", (code, body))
    stop(t)

    # ---- the site's list with the other providers' addresses added ------------------------------------
    t = titer("dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10,fd00:ec2::254/128,100.100.100.200/32 -> deny\n"
              "* -> allow\n")
    for name, a in META.items():
        for via in ("http", "socks"):
            code, body, r = through(a, via)
            check(f"the addresses added, {via}: {a} ({name}) denied", refused(via, code, body, r),
                  (code, body, r.stderr))
    for host, a in (("instance-data.test", "169.254.169.254"), ("meta.alibaba.test", "100.100.100.200"),
                    ("instance-data6.test", "fd00:ec2::254")):
        r = lab.client.run("curl", "-s", "--max-time", "5", "-w", "\n%{http_code}", "-x", "http://10.1.0.1:3910",
                           f"http://{host}/latest/meta-data/", check=False, timeout=15)
        check(f"the addresses added: the name {host} ({a}) denied by its address", r.stdout.endswith("\n403")
              and "metadata" not in r.stdout, r.stdout[-200:])
    stop(t)
finally:
    lab.close()
    shutil.rmtree(work, ignore_errors=True)
print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
