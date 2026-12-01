#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The TLS facts of a ClientHello decide rules with real connections: `alpn`, `ech`, `tls_min`, `tls_max` and
`ja4`. Hand-made ClientHellos (their versions, ALPN list and ECH extension chosen, so the JA4 is known) go to an
sni listener on loopback; each rule has a hello that matches it and one that does not. What counts is what the
upstream received (the hello relayed, or nothing) and the access-log line (rule= and the result).

usage: tests/integ/test_tlsfacts.py [path/to/titer]
proves: F-RULE-ALPN F-RULE-ECH F-RULE-TLSVER F-RULE-JA4 F-TLS-SNI F-TLS-ALPN F-TLS-VERSION F-TLS-ECH F-JA4
"""
import os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-tlsfacts-")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    passed += bool(ok)
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" {detail}"), flush=True)


def ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


def hello(name, versions=(0x0304, 0x0303), alpn=(), ech=False):
    """a ClientHello record: SNI, supported_versions, ALPN and ECH as asked; three cipher suites"""
    n = name.encode()
    exts = ext(0, struct.pack(">HBH", len(n) + 3, 0, len(n)) + n)
    exts += ext(10, b"\x00\x02\x00\x1d") + ext(13, b"\x00\x02\x04\x03")
    if alpn:
        lst = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
        exts += ext(16, struct.pack(">H", len(lst)) + lst)
    if versions:
        vs = b"".join(struct.pack(">H", v) for v in versions)
        exts += ext(43, bytes([len(vs)]) + vs)
    if ech:
        exts += ext(0xFE0D, b"\x00\x00\x01\x00\x01\x07\x00\x20" + b"\x11" * 32 + b"\x00\x10" + b"\x22" * 16)
    body = struct.pack(">H", 0x0303) + b"\x5a" * 32 + b"\x00" + b"\x00\x06\x13\x01\x13\x02\xc0\x2f" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


# the upstream: counts what each connection sent
got = []
up = socket.socket()
up.bind(("127.0.0.1", 0))
up.listen(64)
UP = up.getsockname()[1]


def serve():
    while True:
        try:
            c, _ = up.accept()
        except OSError:
            return
        c.settimeout(2)
        data = b""
        try:
            while True:
                b = c.recv(65536)
                if not b:
                    break
                data += b
        except OSError:
            pass
        got.append(data)
        c.close()


threading.Thread(target=serve, daemon=True).start()
s = socket.socket()
s.bind(("127.0.0.1", 0))
PORT = s.getsockname()[1]
s.close()
open(os.path.join(work, "rules.conf"), "w").write(
    "host a.test alpn h2 -> deny\n"
    "host b.test ech yes -> deny\n"
    "host c.test tls_max 1.2 -> deny\n"
    "host d.test tls_min 1.3 -> deny\n"
    "host e.test ja4 t12d0304* -> deny\n"
    f"* -> upstream 127.0.0.1:{UP}\n")
open(os.path.join(work, "titer.conf"), "w").write(
    f"listen 127.0.0.1:{PORT} sni\nrules rules.conf\naccess_log {work}/access.log\n"
    f"pid_file {work}/titer.pid\nadmin_socket {work}/ctl.sock\n")
p = subprocess.Popen([TITER, "-c", os.path.join(work, "titer.conf")], cwd=work)
try:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and p.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.05)

    def lines():
        try:
            return open(os.path.join(work, "access.log")).read().splitlines()
        except OSError:
            return []

    def send(h):
        """the hello through titer: (the access-log line, whether the upstream got the hello)"""
        n0, g0 = len(lines()), len(got)
        c = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        c.sendall(h)
        c.shutdown(socket.SHUT_WR)
        try:
            while c.recv(65536):
                pass
        except OSError:
            pass
        c.close()
        end = time.monotonic() + 5
        while time.monotonic() < end and len(lines()) == n0:
            time.sleep(0.02)
        time.sleep(0.05)
        ln = lines()[n0] if len(lines()) > n0 else ""
        return ln, any(h in d for d in got[g0:])

    def case(what, h, rule, denied):
        ln, relayed = send(h)
        m = re.search(r" rule=(\d+) (\S+) ", ln)
        ok = m and int(m.group(1)) == rule and (m.group(2) == "denied") == denied and relayed == (not denied)
        check(f"{what}: rule {rule}, {'denied' if denied else 'relayed'}", ok, f"line [{ln}] relayed {relayed}")

    while time.monotonic() < deadline and not lines():      # the readiness probe's line, before any case
        time.sleep(0.02)
    case("alpn h2 offered (h2 among others)", hello("a.test", alpn=("http/1.1", "h2")), 1, True)
    case("alpn h2 not offered", hello("a.test", alpn=("http/1.1",)), 6, False)
    case("alpn: no ALPN at all", hello("a.test"), 6, False)
    case("ech extension present", hello("b.test", ech=True), 2, True)
    case("no ech extension", hello("b.test"), 6, False)
    case("tls_max 1.2: a 1.2-only hello", hello("c.test", versions=(0x0303,)), 3, True)
    case("tls_max 1.2: a hello without supported_versions (legacy 1.2)", hello("c.test", versions=()), 3, True)
    case("tls_max 1.2: a 1.3 hello", hello("c.test"), 6, False)
    case("tls_min 1.3: a 1.3 hello", hello("d.test"), 4, True)
    case("tls_min 1.3: a 1.2-only hello", hello("d.test", versions=(0x0303,)), 6, False)
    # JA4 t12d0304: TCP, TLS 1.2, a name, 3 ciphers, 4 extensions (SNI, groups, sig algs, versions)
    case("ja4 t12d0304*: its hello", hello("e.test", versions=(0x0303,)), 5, True)
    case("ja4 t12d0304*: TLS 1.3 (t13...)", hello("e.test"), 6, False)
    case("ja4 t12d0304*: one more extension (t12d0305...)", hello("e.test", versions=(0x0303,), alpn=("h2",)), 6, False)
    # the facts the record shows for the hello the rules saw
    open(os.path.join(work, "titer.conf"), "a").write(
        "access_log_format time host proto rule result tls alpn ech ja4\n")
    p.send_signal(1)
    time.sleep(0.5)
    ln, _ = send(hello("z.test", versions=(0x0303, 0x0304), alpn=("h2", "http/1.1"), ech=True))
    check("the record names the facts: tls=1.3 alpn=h2,http/1.1 ech=yes ja4=t13d0306h2_",
          " tls=1.3 " in ln and " alpn=h2,http/1.1 " in ln and " ech=yes " in ln and " ja4=t13d0306h2_" in ln, ln)
finally:
    p.terminate()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
    up.close()
    shutil.rmtree(work, ignore_errors=True)
print(f"tests/integ/test_tlsfacts.py: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
