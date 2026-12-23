#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The PROXY protocol v2 header as an AWS Network Load Balancer sends it, from an independent sender instead of an
AWS account (handbook chapters 8 and 19): HAProxy 3.0 (haproxy:3.0-alpine, in a capped container on the host's
network) with `send-proxy-v2`, the TLVs of `proxy-v2-options authority,crc32c,unique-id` and AWS's own TLV
0xEA (subtype 0x01, the VPC endpoint id, as AWS documents it for endpoint services) through
`set-proxy-v2-tlv-fmt(0xEA)`. The same HAProxy backend options point once at a recorder, which proves the bytes
the header carried (signature, PROXY over TCP/IPv4, the client address, every TLV with its type and value), and
once at a titer listener with `proxy_protocol`: titer accepts the header, skips the TLVs and its access log names
the client behind the balancer (127.0.0.55). A header whose TLVs reach titer's limit of 1024 bytes after the
fixed part is accepted, one byte more is refused (bad-proxy-header).

usage: tests/integ/test_aws_proxyv2.py [path/to/titer]   (exit 77: no docker or the image missing)
proves: F-PP-IN
"""
import os, shutil, socket, struct, subprocess, sys, tempfile, threading, time
from ports import free_port                     # tests/integ/ports.py

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
IMAGE = "haproxy:3.0-alpine"
CLIENT = "127.0.0.55"
VPCE = "vpce-08d2bf15fac5001c9"
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-2000:]}", flush=True)


def sh(*cmd, timeout=120):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "(timed out)")


if not shutil.which("docker") or sh("docker", "info").returncode:
    print("SKIP: docker is not usable")
    sys.exit(77)
if sh("docker", "image", "inspect", IMAGE).returncode:
    print(f"SKIP: image {IMAGE} not present")
    sys.exit(77)


def wait_port(port, bound=30):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.05)
    return False


def wait_for(cond, bound):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def talk(port, data, bound=5):
    """from 127.0.0.55 to the port: data sent, what came back until the close"""
    s = socket.socket()
    s.bind((CLIENT, 0))
    s.settimeout(bound)
    s.connect(("127.0.0.1", port))
    got = b""
    try:
        s.sendall(data)
        while True:
            x = s.recv(4096)
            if not x:
                break
            got += x
    except OSError:
        pass
    s.close()
    return got


def tlvs(b):
    """the TLVs after the v2 header's addresses: [(type, value)]"""
    alen = struct.unpack(">H", b[14:16])[0]
    fam = b[13]
    t, end = 16 + (12 if fam == 0x11 else 36 if fam == 0x21 else 0), 16 + alen
    out = []
    while t + 3 <= end:
        typ, ln = b[t], struct.unpack(">H", b[t + 1:t + 3])[0]
        out.append((typ, b[t + 3:t + 3 + ln]))
        t += 3 + ln
    return out


W = tempfile.mkdtemp(prefix="titer-awspp-", dir=os.environ.get("TITER_TEST_TMP") or None)
os.chmod(W, 0o755)
name = f"titer-awspp-{os.getpid()}"
procs = []
P = {k: free_port() for k in ("lb_rec", "lb_titer", "rec", "titer", "web")}
try:
    # the recorder: the first bytes of each connection, then a short HTTP answer
    got = []
    rec = socket.socket()
    rec.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rec.bind(("127.0.0.1", P["rec"]))
    rec.listen(8)

    def record():
        while True:
            try:
                c, _ = rec.accept()
            except OSError:
                return
            c.settimeout(5)
            buf = b""
            try:
                while b"\r\n\r\n" not in buf[16:] and len(buf) < 65536:
                    x = c.recv(4096)
                    if not x:
                        break
                    buf += x
                got.append(buf)
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nrec")
            except OSError:
                pass
            c.close()
    threading.Thread(target=record, daemon=True).start()
    # the web server behind titer
    web = subprocess.Popen([sys.executable, "-I", "-m", "http.server", "--bind", "127.0.0.1", str(P["web"]),
                            "--directory", W], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(web)
    open(f"{W}/index.html", "w").write("behind titer\n")
    opts = (f"send-proxy-v2 proxy-v2-options authority,crc32c,unique-id "
            f"set-proxy-v2-tlv-fmt(0xEA) %[str(\\x01{VPCE})]")
    open(f"{W}/haproxy.cfg", "w").write(f"""global
  log stdout format raw local0
defaults
  mode tcp
  log global
  timeout client 10s
  timeout server 10s
  timeout connect 5s
frontend rec
  bind 127.0.0.1:{P['lb_rec']}
  unique-id-format awsnlb-%[uuid]
  default_backend rec
frontend titer
  bind 127.0.0.1:{P['lb_titer']}
  unique-id-format awsnlb-%[uuid]
  default_backend titer
backend rec
  server rec 127.0.0.1:{P['rec']} {opts}
backend titer
  server titer 127.0.0.1:{P['titer']} {opts}
""")
    r = sh("docker", "run", "-d", "--rm", "--name", name, "--label", "titer-test", "--network", "host",
           "--memory=256m", "--memory-swap=256m", "--pids-limit=128", "--read-only", "--tmpfs", "/tmp:size=16m",
           "-v", f"{W}/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro", IMAGE)
    check("HAProxy 3.0 starts with the AWS TLVs in its server options", r.returncode == 0 and wait_port(P["lb_rec"]),
          (r.stderr, sh("docker", "logs", name).stderr[-800:]))
    open(f"{W}/rules.conf", "w").write(f"listener behind -> upstream 127.0.0.1:{P['web']}\n")
    open(f"{W}/titer.conf", "w").write(f"listen 127.0.0.1:{P['titer']} reverse proxy_protocol name=behind\n"
                                       f"rules {W}/rules.conf\nhello_timeout 2s\naccess_log {W}/access.log\n")
    procs.append(subprocess.Popen([TITER, "-c", f"{W}/titer.conf"], stderr=open(f"{W}/titer.err", "w")))
    wait_port(P["titer"])
    HTTP = b"GET /index.html HTTP/1.0\r\nHost: web.test\r\n\r\n"

    # ---- what the header carries ---------------------------------------------------------------------
    wait_for(lambda: got, 3)                      # the probe of wait_port, from 127.0.0.1: not the client's
    got.clear()
    out = talk(P["lb_rec"], HTTP)
    wait_for(lambda: got, 3)
    h = got[0] if got else b""
    tl = dict(tlvs(h)) if h.startswith(SIG) else {}
    check("the recorder: a v2 header (signature, PROXY, TCP over IPv4) with the client 127.0.0.55",
          h.startswith(SIG) and h[12] == 0x21 and h[13] == 0x11 and socket.inet_ntoa(h[16:20]) == CLIENT, h[:40])
    check(f"the header's TLVs: 0xEA = 01 {VPCE} (AWS's VPC endpoint id), 0x03 CRC32C, 0x05 unique id",
          tl.get(0xEA) == b"\x01" + VPCE.encode() and len(tl.get(0x03, b"")) == 4 and
          tl.get(0x05, b"").startswith(b"awsnlb-"), sorted((hex(k), v[:40]) for k, v in tl.items()))
    check("the recorder answered through HAProxy", out.endswith(b"rec"), out[-60:])

    # ---- titer behind the same sender ----------------------------------------------------------------
    out = talk(P["lb_titer"], HTTP)
    # The readiness probe can already have logged a bad header from loopback.
    def client_logged():
        if not os.path.exists(f"{W}/access.log"):
            return False
        with open(f"{W}/access.log") as log:
            for line in log:
                fields = line.split()
                if len(fields) > 7 and fields[1] == "behind" and fields[2].startswith(CLIENT + ":") and fields[7] == "ok":
                    return True
        return False

    logged = wait_for(client_logged, 3)
    lines = open(f"{W}/access.log").read().splitlines() if os.path.exists(f"{W}/access.log") else []
    check("titer accepts the header with AWS's TLVs: the page, and the access log names the client behind HAProxy",
          out.endswith(b"behind titer\n") and logged, (out[-80:], lines))

    # ---- the TLV area at titer's limit ---------------------------------------------------------------
    def header(tlv_len):
        addrs = socket.inet_aton("198.51.100.7") + socket.inet_aton("127.0.0.1") + struct.pack(">HH", 40000, P["titer"])
        v = b"\x01" + VPCE.encode()
        pad = tlv_len - (3 + len(v)) - 3             # 0xEA first, then a NOOP TLV (0x04) that fills the rest
        body = addrs + bytes([0xEA]) + struct.pack(">H", len(v)) + v + bytes([0x04]) + struct.pack(">H", pad) + bytes(pad)
        return SIG + b"\x21\x11" + struct.pack(">H", len(body)) + body

    for extra, ok in ((1024 - 12, True), (1024 - 12 + 1, False)):
        n0 = len(open(f"{W}/access.log").read().splitlines())
        s = socket.create_connection(("127.0.0.1", P["titer"]))
        s.settimeout(5)
        s.sendall(header(extra) + HTTP)
        ans = b""
        try:
            while True:
                x = s.recv(4096)
                if not x:
                    break
                ans += x
        except OSError:
            pass
        s.close()
        wait_for(lambda: len(open(f"{W}/access.log").read().splitlines()) > n0, 3)
        new = open(f"{W}/access.log").read().splitlines()[n0:]
        if ok:
            check("addresses and TLVs of 1024 bytes (titer's limit): accepted, the client 198.51.100.7 logged",
                  ans.endswith(b"behind titer\n") and any(" 198.51.100.7:40000 " in l for l in new), (ans[-60:], new))
        else:
            check("one byte more: refused as bad-proxy-header", b"behind titer" not in ans and
                  any(" bad-proxy-header" in l for l in new), (ans[-60:], new))
finally:
    sh("docker", "rm", "-f", name)
    for p in procs:
        p.kill()
    try:
        rec.close()
    except NameError:
        pass
    print("--- titer\n" + open(f"{W}/titer.err").read()[-600:] if os.path.exists(f"{W}/titer.err") else "")
    shutil.rmtree(W, ignore_errors=True)

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
