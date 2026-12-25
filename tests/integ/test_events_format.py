#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""events_format end to end in unprivileged network namespaces: the fields and the order of the deny events titer
sends to a unix datagram socket.

One connection is denied again and again: a SOCKS5 client with a login (alice) opens a tunnel to 10.2.0.3:443 and
sends a TLS hello for b.origin.test with ALPN h2 and http/1.1, which a rule denies by the name. Every titer started
for it names its own events_format, and the event that arrives is read as the JSON object it is:

- without events_format: the documented fields, in the documented order, each with the value of this connection (the
  values are compared with what the client knows: its address and port, the login, the destination, the name, the
  protocol, the rule's position, the SOCKS version, the TLS version, the ALPN list)
- each value-bearing field alone: an object with that key only (client_ip and client_port the parts of client)
- every field of the build together, then a list in another order, then the privacy example of the handbook
  (time listener host proto rule result: no address of the client anywhere in the event)
- a reload that changes events_format: the next event has the new fields, a reload that removes it brings the
  default back

usage: tests/integ/test_events_format.py [path/to/titer]     (exit 77 = skipped)
proves: F-LOGFMT
"""
import atexit, json, os, re, shutil, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace()

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if not {"events", "socks"} <= set(FEATURES):
    print("SKIP: titer was built without events or socks")
    sys.exit(77)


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


def wait_for(cond, timeout, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return bool(cond())


hosts = os.path.join(work, "hosts")
open(hosts, "w").write("127.0.0.1 localhost\n10.2.0.3 b.origin.test\n")
netlab.etc_file(hosts, "/etc/hosts")
cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test",
          "-addext", "subjectAltName=DNS:origin.test,DNS:*.origin.test")
lab = netlab.Lab("")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key,
                os.path.join(work, "server.log"), stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"

EVSOCK = os.path.join(work, "ev.sock")
evs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
evs.bind(EVSOCK)
evs.settimeout(0.2)
USERS, RULES, ERR = os.path.join(work, "users"), os.path.join(work, "rules"), os.path.join(work, "titer.err")
open(USERS, "w").write("alice:s3cret\n")
open(RULES, "w").write("host b.origin.test -> deny\n* -> allow\n")
CONF = os.path.join(work, "titer.conf")


def write_conf(fmt=None):
    open(CONF, "w").write(f"listen 10.1.0.1:1080 socks name=sk\nproxy_users {USERS}\nrules {RULES}\nevents unix:{EVSOCK}\n"
                          "workers 1\nhello_timeout 2s\nconnect_timeout 1s\n" + (f"events_format {fmt}\n" if fmt else ""))


def start():
    p = lab.start(None, TITER, "-c", CONF, stderr=open(ERR, "a"))
    netlab.wait_port(None, "10.1.0.1", 1080)
    return p


def stop(p):
    p.terminate()
    p.wait(10)


def drain():
    while True:
        try:
            evs.recv(65536)
        except OSError:
            return


# the client: SOCKS5 with a login, CONNECT to 10.2.0.3:443, then a hello for b.origin.test (ALPN h2, http/1.1); it
# prints its own address and port and what titer answered after the hello
CLIENT = r"""
import json, socket, ssl, sys
s = socket.create_connection(("10.1.0.1", 1080), timeout=5)
s.sendall(b"\x05\x01\x02")
assert s.recv(2) == b"\x05\x02"
s.sendall(b"\x01\x05alice\x06s3cret")
assert s.recv(2) == b"\x01\x00"
s.sendall(b"\x05\x01\x00\x01" + bytes([10, 2, 0, 3]) + (443).to_bytes(2, "big"))
reply = s.recv(10)
ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2", "http/1.1"])
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(inc, out, server_hostname="b.origin.test")
try:
    obj.do_handshake()
except ssl.SSLWantReadError:
    pass
s.sendall(out.read())
s.settimeout(3)
try:
    got = s.recv(4096)
except OSError:
    got = b""
print(json.dumps({"local": list(s.getsockname()), "reply": reply.hex(), "answer_len": len(got)}))
"""


def _recv(got):
    try:
        got.append(evs.recv(65536).decode())
    except OSError:
        pass
    return bool(got)


def event():
    drain()
    r = lab.client.run(sys.executable, "-I", "-c", CLIENT, check=False, timeout=20)
    facts = json.loads(r.stdout) if r.stdout.strip() else {"error": r.stderr[-300:]}
    got = []
    wait_for(lambda: _recv(got), 4)
    return facts, (got[0] if got else None)


def run_format(fmt):
    """titer started with events_format fmt (None: the default), one denied connection: (client facts, event text,
    the event's keys in the order sent, the event as a dict)"""
    write_conf(fmt)
    p = start()
    try:
        facts, text = event()
    finally:
        stop(p)
    keys, obj = None, None
    if text is not None:
        try:
            pairs = json.JSONDecoder(object_pairs_hook=list).decode(text)
            keys, obj = [k for k, _ in pairs], dict(pairs)
        except ValueError:
            pass
    return facts, text, keys, obj


# ---- the default: the documented fields in the documented order, each with this connection's value -------------
DEFAULT = ["time", "listener", "client", "dst", "host", "proto", "rule", "result", "up", "down", "ms", "conn", "user",
           "alpn", "ja4", "tls", "ech"] + ["socks"]
facts, text, keys, obj = run_format(None)
check("the client's tunnel was made and its hello sent", facts.get("reply", "")[:4] == "0500", facts)
check("no events_format: the datagram is one JSON object without a newline", obj is not None and text and
      not text.endswith("\n"), text)
check("no events_format: the documented fields, in the documented order (the fields without a value left out)",
      keys == DEFAULT, keys)
port = facts.get("local", [0, 0])[1]
VALUES = {"listener": "sk", "client": f"10.1.0.2:{port}", "client_ip": "10.1.0.2", "client_port": port,
          "dst": "10.2.0.3:443", "host": "b.origin.test", "proto": "tls", "rule": 1, "result": "denied", "user": "alice",
          "alpn": "h2,http/1.1", "ech": False, "socks": "5"}
check("no events_format: the values of the connection (listener, client with its port, dst, host, proto, the rule's "
      "position, result, login, ALPN, ech, SOCKS version)",
      obj is not None and all(obj.get(k) == v for k, v in VALUES.items() if k not in ("client_ip", "client_port")),
      {k: (obj or {}).get(k) for k in VALUES})
check("no events_format: time is UTC to the second, up and down are 0 (denied before any byte moved), conn a positive "
      "id, tls the version of the hello, ja4 the fingerprint of it",
      obj is not None and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", obj.get("time", "")) and obj.get("up") == 0
      and obj.get("down") == 0 and isinstance(obj.get("conn"), int) and obj["conn"] > 0 and obj.get("tls") in ("1.2", "1.3")
      and re.fullmatch(r"t1[23]d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}", obj.get("ja4", "")) and isinstance(obj.get("ms"), int),
      obj)

# ---- each field alone ------------------------------------------------------------------------------------------
for f in ("time", "conn", "listener", "client", "client_ip", "client_port", "dst", "host", "proto", "rule", "result",
          "up", "down", "ms", "user", "alpn", "ja4", "tls", "ech", "socks"):
    facts, text, keys, obj = run_format(f)
    port = facts.get("local", [0, 0])[1]
    want = dict(VALUES, client=f"10.1.0.2:{port}", client_port=port)
    ok = keys == [f] and obj is not None
    if ok and f in want:
        ok = obj[f] == want[f]
    elif ok and f == "time":
        ok = bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", obj[f]))
    elif ok and f in ("up", "down"):
        ok = obj[f] == 0
    elif ok and f in ("conn", "ms"):
        ok = isinstance(obj[f], int) and (obj[f] > 0 or f == "ms")
    elif ok and f == "tls":
        ok = obj[f] in ("1.2", "1.3")
    elif ok and f == "ja4":
        ok = bool(re.fullmatch(r"t1[23]d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}", obj[f]))
    check(f"events_format {f}: an event with that field only ({(obj or {}).get(f)!r})", ok, (keys, text))

# ---- another order, the privacy example, a long list ------------------------------------------------------------
facts, text, keys, obj = run_format("result rule host time")
check("events_format result rule host time: those four, in that order", keys == ["result", "rule", "host", "time"], keys)
facts, text, keys, obj = run_format("time listener host proto rule result")
check("events_format time listener host proto rule result (the handbook's privacy example): those fields, and no "
      "address or port of the client, no login, anywhere in the event",
      keys == ["time", "listener", "host", "proto", "rule", "result"] and "10.1.0.2" not in (text or "") and
      str(facts.get("local", [0, 0])[1]) not in (text or "") and "alice" not in (text or ""), (keys, text))
ALL = ["user", "socks", "ech", "tls", "ja4", "alpn", "ms", "down", "up", "result", "rule", "proto", "host", "dst",
       "client_port", "client_ip", "client", "listener", "conn", "time"]
facts, text, keys, obj = run_format(" ".join(ALL))
check("events_format with twenty fields in the reverse of the default: every one, in the order given (client_ip and "
      "client_port as well as client)", keys == ALL, keys)

# ---- a reload ----------------------------------------------------------------------------------------------------
write_conf("host result")
p = start()
try:
    facts, text = event()
    keys0 = list(json.loads(text)) if text else None
    write_conf("proto rule")
    p.send_signal(1)                                    # SIGHUP
    ok = wait_for(lambda: "reload" in open(ERR).read().lower(), 5)
    facts, text = event()
    keys1 = list(json.loads(text)) if text else None
    write_conf()
    p.send_signal(1)
    time.sleep(0.5)
    facts, text = event()
    keys2 = list(json.loads(text)) if text else None
finally:
    stop(p)
check("a reload changes events_format for the next event: host result, then proto rule, then (the line removed) the "
      "default again", keys0 == ["host", "result"] and keys1 == ["proto", "rule"] and keys2 == DEFAULT,
      (keys0, keys1, keys2))

print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed", flush=True)
sys.exit(1 if failed else 0)
