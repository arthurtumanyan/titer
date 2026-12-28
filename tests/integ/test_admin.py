#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The admin side, end to end in unprivileged network namespaces: accounting read through
GET /metrics (checked against the Prometheus text format), GET /stats and titerctl; deny events
in fake Redis, a unix datagram socket and an HTTP webhook (and a webhook that is down); the
counters added to Redis hashes; titerctl conns, kill, reload, rules add/show/del, the control
socket's permissions and audit log, and drain with and without a deadline. titer's own records
with client_address truncate and hash, and with account_clients no: no record names the client.
The HTTP endpoint's login (admin_users, reloaded), its limits (connections, request rate, the
backoff after a failed login, the clamp of top), its cache (one render a second), and titerctl
served while slow HTTP clients hold the endpoint. titerctl lists, list add and list del on a
list read from a file and one read from a Redis set. Every key of a real /stats answer against the field
table of docs/MONITORING.md.

usage: tests/integ/test_admin.py [path/to/titer]     (exit 77 = skipped)
proves: F-ADMIN F-METRICS F-ACCOUNT F-ACCOUNT-REDIS F-EVENTS F-CTL F-CTL-RULES F-DRAIN F-PRIV-CLIENT
proves: F-PRIV-ACCOUNT F-CTL-QUIC F-ADMIN-LOGIN F-ADMIN-LIMITS F-STATS-DOC F-CTL-LISTS
"""
import atexit, base64, http.server, json, os, re, select, shutil, signal, socket, subprocess, sys, tempfile, threading, time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402

netlab.reexec_in_namespace(more_ids=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
os.chmod(work, 0o711)                   # the test's other user runs titerctl (a link in it) too
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = skipped = 0
_t_last = [time.monotonic()]


def check(name, ok, detail=""):
    global passed, failed
    now = time.monotonic()
    dt, _t_last[0] = now - _t_last[0], now
    if ok:
        passed += 1
        print(f"ok   {name} [{dt:.1f}s]", flush=True)
    else:
        failed += 1
        print(f"FAIL {name} [{dt:.1f}s] {detail}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            print(f"{os.path.relpath(__file__)}: stopped at the first failure (TITER_FAIL_FAST)")
            sys.exit(1)


def skip(name, why):
    global skipped
    skipped += 1
    print(f"SKIP {name}: {why}", flush=True)


PW = "s3cr3t-pw"
cert, key = os.path.join(work, "srv.crt"), os.path.join(work, "srv.key")
netlab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
          "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=origin.test")
lab = netlab.Lab("")
srvlog, rlog = os.path.join(work, "server.log"), os.path.join(work, "redis.log")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), cert, key, srvlog,
                stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"


def start_redis():
    p = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "fakeredis.py"), "10.2.0.2", "6379", PW, rlog,
                  stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    return p


def redis(*cmd, db=2):
    """One command to the fake Redis; the whole reply as bytes."""
    s = socket.create_connection(("10.2.0.2", 6379), timeout=5)
    out = b""
    for c in (("AUTH", PW), ("SELECT", str(db)), cmd):
        out += b"*%d\r\n" % len(c) + b"".join(b"$%d\r\n%s\r\n" % (len(a.encode()), a.encode()) for a in c)
    s.sendall(out)
    s.shutdown(socket.SHUT_WR)
    data = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        data += d
    s.close()
    return data.split(b"\r\n", 2)[2]                 # past +OK +OK


def hgetall(key):
    parts = redis("HGETALL", key).split(b"\r\n")
    vals = [p.decode() for p in parts if p and not p.startswith((b"*", b"$"))]
    return dict(zip(vals[::2], (int(v) for v in vals[1::2])))


rd = start_redis()
drv = lab.start(lab.client, sys.executable, "-I", os.path.join(HERE, "driver.py"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
_buf = [b""]


def call(cmd, timeout=30):
    drv.stdin.write((json.dumps(cmd) + "\n").encode())
    drv.stdin.flush()
    end = time.monotonic() + timeout
    while b"\n" not in _buf[0]:
        r, _, _ = select.select([drv.stdout], [], [], max(end - time.monotonic(), 0))
        if not r:
            print(f"FAIL driver: no answer to {cmd['op']} within {timeout}s")
            sys.exit(1)
        d = os.read(drv.stdout.fileno(), 65536)
        if not d:
            print("FAIL driver: exited")
            sys.exit(1)
        _buf[0] += d
    line, _buf[0] = _buf[0].split(b"\n", 1)
    return json.loads(line)


def get(host, port=9600):
    return call(dict(op="http", addr="10.1.0.1", port=port, host=host))["status"]


def wait_for(fn, want, timeout=4.0):
    t0 = time.monotonic()
    v = fn()
    while v != want and time.monotonic() - t0 < timeout:
        time.sleep(0.05)
        v = fn()
    return time.monotonic() - t0, v


# ---- event receivers: a unix datagram socket and an HTTP webhook, in this process ----------
# the control socket lives in a directory of its own that another user can reach: the work directory may be inside
# one that only this user can enter (the mutation and stability runners make such directories)
CTLDIR = tempfile.mkdtemp(prefix="titer-ctl-", dir="/tmp")
atexit.register(shutil.rmtree, CTLDIR, ignore_errors=True)
os.chmod(CTLDIR, 0o755)
EVSOCK = os.path.join(work, "ev.sock")
ev_unix = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
ev_unix.bind(EVSOCK)
ev_unix.settimeout(0.05)
unix_events, hook_events, hook_posts, unix_raw = [], [], [], []


class Webhook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/webhook":
            hook_events.extend(body)
            hook_posts.append(len(body))
            if not getattr(Webhook, "slowed", False) and any(re.match(r"h\d+\.b\.example$", e["host"]) for e in body):
                Webhook.slowed = True                    # once: the rest of the burst queues up meanwhile
                time.sleep(0.35)                  # (under source_timeout 500ms: not a failure)
        self.send_response({"/s299": 299, "/s500": 500}.get(self.path, 200))
        self.end_headers()

    def log_message(self, *a):
        pass


webhook = http.server.ThreadingHTTPServer(("127.0.0.1", 9681), Webhook)
threading.Thread(target=webhook.serve_forever, daemon=True).start()
closer = socket.socket()                              # an HTTP server that closes without answering
closer.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
closer.bind(("127.0.0.1", 9683))
closer.listen(16)


def close_all():
    while True:
        c, _ = closer.accept()
        c.recv(65536)
        c.close()


threading.Thread(target=close_all, daemon=True).start()


def cpu_s(pid):
    return netlab.cpu_seconds(pid)


def idle_cpu(pid, secs=1.0):
    c0 = cpu_s(pid)
    time.sleep(secs)
    return cpu_s(pid) - c0


def drain_unix():
    while True:
        try:
            d = ev_unix.recv(4096)
            unix_raw.append(d)
            unix_events.append(json.loads(d))
        except (socket.timeout, BlockingIOError):
            return


RULES, ERR, ACCESS = os.path.join(work, "r.conf"), os.path.join(work, "titer.err"), os.path.join(work, "access.log")
CTL = os.path.join(CTLDIR, "ctl.sock")
GOOD_RULES = ("host b.example,*.b.example -> deny\n"
              "listener long -> upstream 10.2.0.2:8000 ratelimit 1MB\n"
              "* -> upstream 10.2.0.2:80\n")
open(RULES, "w").write(GOOD_RULES)
CONF = ("listen 10.1.0.1:9600 reverse name=h\nlisten 10.1.0.1:9601 reverse name=long\n"
        "admin 127.0.0.1:9680\n"
        f"admin_socket {CTL}\nrules {RULES}\naccess_log {ACCESS} json\nworkers 2\nhello_timeout 500ms\n"
        "health_check off\nsource_timeout 500ms\n"
        f"events redis://:{PW}@10.2.0.2:6379/2/titer:events\nevents unix:{EVSOCK}\n"
        "events http://127.0.0.1:9681/webhook\nevents http://127.0.0.1:9682/down\n"
        f"account_redis redis://:{PW}@10.2.0.2:6379/2/titer:acct\naccount_interval 1s\n")
open(os.path.join(work, "titer.conf"), "w").write(CONF)


def err_text():
    try:
        return open(ERR).read()
    except FileNotFoundError:
        return ""


def start_titer(conf="titer.conf"):
    p = lab.start(None, TITER, "-c", os.path.join(work, conf), stderr=open(ERR, "a"))
    netlab.wait_port(None, "10.1.0.1", 9600)
    seen_renders.update(metrics=0, stats=0)          # a new titer counts from 0
    return p


def stop(p):
    p.terminate()
    try:
        return p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        return -999


titerctl = os.path.join(work, "titerctl")
os.symlink(TITER, titerctl)


def ctl(*a, user=None, timeout=10):
    cmd = [titerctl, "-s", CTL] + list(a)
    if user:
        cmd = netlab.as_user(user) + cmd
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


seen_renders = {"metrics": 0, "stats": 0}


def renders_of(kind, body):
    """the render count a body carries (it counts itself), None when it carries none"""
    try:
        if kind == "metrics":
            return int(re.search(r'^titer_admin_renders_total\{body="metrics"\} (\d+)$', body, re.M).group(1))
        return json.loads(body)["admin"]["renders"]["stats"]
    except (AttributeError, ValueError, KeyError, TypeError):
        return None


def http_get(path, fresh=True):
    """GET path; fresh: a body rendered after every one this test has seen of its kind (the endpoint
    renders a body at most once a second and serves it from its cache in between), within 3 s"""
    kind = "metrics" if path.startswith("/metrics") else "stats"
    t0 = time.monotonic()
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:9680{path}", timeout=5) as r:
                st, ctype, body = r.status, r.headers.get("Content-Type"), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, None, ""
        n = renders_of(kind, body)
        if not fresh or n is None or n > seen_renders[kind] or time.monotonic() - t0 > 3:
            break
        time.sleep(0.15)
    if n is not None:
        seen_renders[kind] = max(seen_renders[kind], n)
    return st, ctype, body


def prom(text):
    """Parse the Prometheus text format strictly: each family's TYPE once and its samples together."""
    fams, samples, cur, hist = [], {}, None, False
    for line in text.splitlines():
        if line.startswith("# HELP "):
            continue
        m = re.match(r"# TYPE (\w+) (counter|gauge|histogram)$", line)
        if m:
            assert m.group(1) not in fams, f"TYPE {m.group(1)} twice"
            fams.append(m.group(1))
            cur, hist = m.group(1), m.group(2) == "histogram"
            continue
        m = re.match(r'(\w+)(\{(\w+="(?:[^"\\]|\\.)*"(?:,\w+="(?:[^"\\]|\\.)*")*)\})? (\d+(?:\.\d+)?)$', line)
        assert m, f"bad line {line!r}"
        fam = m.group(1)
        if hist and fam in (cur + "_bucket", cur + "_sum", cur + "_count"):     # a histogram's series
            fam = cur
        assert fam == cur, f"sample {line!r} outside its family {cur}"
        v = m.group(4)
        samples[m.group(1) + (m.group(2) or "")] = float(v) if "." in v else int(v)
    return samples


# ---- run 1 -----------------------------------------------------------------------------------
t = start_titer()
check("titerctl conns with no connection: exit 0 and nothing else", ctl("conns") == (0, "", ""), ctl("conns"))


# titerctl status: the version of this binary
ver = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("\n")
st = ctl("status")
lines = st[1].split("\n")
# the build line of titer -V ("build: 1.0.0-56, commit c") as status writes it, none for a build without one
build = ["build        " + l[len("build: "):] for l in ver if l.startswith("build: ")]
check("titerctl status: the version and the build of the binary, and nothing more", st[0] == 0 and
      lines == ["version      " + ver[0]] + build + [""], st)


def titer_ctl(*a):
    r = subprocess.run([TITER, "ctl", "-s", CTL] + list(a), capture_output=True, text=True, timeout=10)
    return r.returncode, r.stdout, r.stderr


check("titer ctl: the same answer as titerctl (status, rules show, a refused kill)",
      all(titer_ctl(*c) == ctl(*c) for c in (("conns",), ("rules", "show"), ("kill", "999999"))) and
      titer_ctl("rules", "show")[0] == 0 and titer_ctl("kill", "999999")[0] == 1,
      [(titer_ctl(*c), ctl(*c)) for c in (("rules", "show"), ("kill", "999999"))])
r = subprocess.run([TITER, "ctl"], capture_output=True, text=True, timeout=10)
check("titer ctl without a command: exit 2 and the titerctl usage", r.returncode == 2 and
      r.stderr.startswith("usage: titerctl") and "titer ctl [-s SOCKET" in r.stderr, (r.returncode, r.stderr[:200]))
r = subprocess.run([TITER, "-h"], capture_output=True, text=True, timeout=10)
check("titer -h names titer ctl", r.returncode == 0 and " ctl [-s SOCKET | -c CONFIG] COMMAND" in r.stdout, r.stdout)
cpu = idle_cpu(t.pid)
check(f"idle: titer uses no CPU ({cpu:.2f} s in 1 s, with events and account_redis configured)", cpu < 0.05)
st, ctype, body = http_get("/metrics")
try:
    m = prom(body)
    perr = ""
except AssertionError as e:
    m, perr = {}, str(e)
check("GET /metrics: the Prometheus text format (each family declared once, its samples together)",
      st == 200 and ctype == "text/plain; version=0.0.4" and not perr and any(k.startswith('titer_build_info{version="1.1.1",commit="') and v == 1 for k, v in m.items()),
      (st, ctype, perr))
REQ = lambda h: len(f"GET /hello HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")
oks = [get("a.example") for _ in range(5)]
dens = [get("b.example") for _ in range(3)]
time.sleep(0.2)
m = prom(http_get("/metrics")[2])
check("per-host counters after 5 allowed and 3 denied connections (up bytes: what the client sent)",
      oks == ["HTTP/1.1 200 OK"] * 5 and dens == [None] * 3 and
      m.get('titer_host_connections_total{host="a.example"}') == 5 and
      m.get('titer_host_connections_total{host="b.example"}') == 3 and
      m.get('titer_host_denied_total{host="b.example"}') == 3 and   # only hosts with a denial
      'titer_host_denied_total{host="a.example"}' not in m and
      m.get('titer_host_up_bytes_total{host="a.example"}') == 5 * REQ("a.example") and
      m.get("titer_connections_denied_total") == 3 and m.get("titer_connections_closed_total") == 8,
      {k: v for k, v in m.items() if "host" in k or "denied" in k})
rc, out, er = ctl("metrics")
mbody = http_get("/metrics")[2]
try:
    cm, cerr = prom(out), ""
except AssertionError as e:
    cm, cerr = {}, str(e)
check("titerctl metrics: the Prometheus text of GET /metrics, its families and the per-host counters the same",
      rc == 0 and not cerr and set(re.findall(r"^# TYPE (\w+)", out, re.M)) == set(re.findall(r"^# TYPE (\w+)", mbody, re.M)) and
      all(cm.get(k) == m.get(k) for k in m if "host=" in k and "bytes" not in k), (rc, er, cerr))
acc = [json.loads(l) for l in open(ACCESS)]
check("the down bytes per host are those of the access log (the same connections)",
      m.get('titer_host_down_bytes_total{host="a.example"}') == sum(a["down"] for a in acc if a["host"] == "a.example") > 0)
st, ctype, body = http_get("/stats?top=1")
js = json.loads(body)
check("GET /stats?top=1: JSON with the counters and only the largest host and client",
      st == 200 and ctype == "application/json" and js["connections"]["accepted"] == 8 and
      [h["host"] for h in js["hosts"]] == ["a.example"] and js["clients"][0]["client"] == "10.1.0.2" and
      js["clients"][0]["conns"] == 8 and len(js["clients"]) == 1 and js["rules"] == 3, js)
check("/stats names the instance: a random proxy_name, and its listen modes once each (two reverse listeners)",
      re.fullmatch(r"titer-[0-9a-f]{8}", js.get("proxy_name", "")) is not None and js.get("roles") == ["reverse"],
      (js.get("proxy_name"), js.get("roles")))
rc, out, er = ctl("top", "conns")
lines = out.splitlines()
check("titerctl top conns: a table, the host with most connections first",
      rc == 0 and lines[0].split()[0] == "HOST" and lines[1].split()[:3] == ["a.example", "5", "0"] and
      lines[2].split()[:3] == ["b.example", "3", "3"], (rc, out, er))
check("titerctl stats: the same JSON as /stats", ctl("stats", "1")[0] == 0 and
      json.loads(ctl("stats", "1")[1])["hosts"] == js["hosts"])

# deny events, in every sink
d, _ = wait_for(lambda: (drain_unix(), len(unix_events) >= 3 and len(hook_events) >= 3)[1], True)
pubs = [json.loads(l) for l in open(rlog)]
pubs = [json.loads(r["cmd"][2]) for r in pubs if r["cmd"][0] == "PUBLISH" and r["cmd"][1] == "titer:events"]
ok_ev = lambda evs: len(evs) == 3 and all(e["host"] == "b.example" and e["result"] == "denied" and
                                          e["client"].startswith("10.1.0.2:") and e["listener"] == "h" for e in evs)
check("an event is exactly one JSON object: no newline in the datagram",
      unix_raw and all(d.startswith(b"{") and d.endswith(b"}") for d in unix_raw), unix_raw[:2])
check("a deny event per denied connection: Redis PUBLISH, unix datagram and HTTP webhook (JSON array)",
      ok_ev(pubs) and ok_ev(unix_events) and ok_ev(hook_events), (pubs, unix_events, hook_events))
time.sleep(0.3)
m = prom(http_get("/metrics")[2])
check("events counted: 3 queued, 9 deliveries sent, 3 failed (the webhook that is down), none dropped",
      m.get('titer_events_total{result="queued"}') == 3 and m.get('titer_events_total{result="sent"}') == 9 and
      m.get('titer_events_total{result="failed"}') == 3 and m.get('titer_events_total{result="dropped"}') == 0,
      {k: v for k, v in m.items() if "events" in k})
check("a sink that fails is logged once, without credentials",
      err_text().count("events http://127.0.0.1:9682/down: 127.0.0.1:9682: Connection refused; failing") == 1 and
      PW not in err_text(), err_text()[-400:])


# a burst of 150 denied connections, while the webhook is slow once: batches of at most 100
names = [f"h{i}.b.example" for i in range(150)]
call(dict(op="par", jobs=[dict(op="http", addr="10.1.0.1", port=9600, host=h) for h in names]), timeout=60)
want = set(names)
seen = lambda: (drain_unix(), {e["host"] for e in unix_events} >= want and {e["host"] for e in hook_events} >= want)[1]
d, _ = wait_for(seen, True, timeout=6)
pubs = {json.loads(json.loads(l)["cmd"][2])["host"] for l in open(rlog) if '"PUBLISH"' in l}
burst = [n for n in hook_posts if n]
check(f"150 deny events with 150 different hosts reach every sink, each once; the webhook got them in posts of "
      f"at most 100 ({burst[-4:]})",
      pubs >= want and sorted(e["host"] for e in unix_events if e["host"] in want) == sorted(names) and
      sorted(e["host"] for e in hook_events if e["host"] in want) == sorted(names) and max(burst) <= 100 and
      max(burst) > 3, (len(pubs & want), len({e["host"] for e in unix_events} & want), burst))

# the counters in Redis: added every second, only what is new
d, got = wait_for(lambda: (hgetall("titer:acct:host:a.example").get("conns"),
                           hgetall("titer:acct:client:10.1.0.2").get("conns")), (5, 158), timeout=3)
h = hgetall("titer:acct:host:a.example")
check(f"account_redis: the counters reach Redis hashes ({d:.2f} s, account_interval 1s)",
      h == {"conns": 5, "up": 5 * REQ("a.example"), "down": m.get('titer_host_down_bytes_total{host="a.example"}')} and
      hgetall("titer:acct:host:b.example") == {"conns": 3, "denied": 3} and      # denied: nothing went up
      hgetall("titer:acct:client:10.1.0.2").get("conns") == 158, (h, hgetall("titer:acct:client:10.1.0.2")))
get("a.example")
get("a.example")
d, got = wait_for(lambda: hgetall("titer:acct:host:a.example").get("conns"), 7, timeout=3)
time.sleep(1.2)                                       # one more push without new traffic: nothing added
check("only the change is added at each push (7 after 2 more, and stays 7)",
      hgetall("titer:acct:host:a.example").get("conns") == 7, hgetall("titer:acct:host:a.example"))
check("after several pushes and event batches, nothing that works is reported: no loopback warning, no 'working again', no lost counters, no unix sink warning",
      not any(x in err_text() for x in ("is not a loopback address", "working again", "are lost", "events unix:")),
      [l for l in err_text().splitlines() if any(x in l for x in ("loopback", "working again", "are lost", "events unix:"))])


# titerctl conns and kill, on a slow transfer (1 MB/s)
call(dict(op="bg", id="k", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=4 << 20)))
d, out = wait_for(lambda: " relay " in ctl("conns")[1], True)
rc, out, er = ctl("conns")
line = [l for l in out.splitlines() if " long " in l]
cid = line[0].split()[0] if line else "0"
check("titerctl conns: the open transfer, with its id, listener, client, destination, state and bytes",
      rc == 0 and len(line) == 1 and re.match(r"\d+ long 10\.1\.0\.2:\d+ 10\.2\.0\.2:8000 - relay up=\d+ down=0 age=\d+s$",
                                              line[0]), out)
rc, out, er = ctl("kill", cid)
res = call(dict(op="wait", id="k", timeout=10), timeout=15)["result"]
time.sleep(0.2)
check("titerctl kill ID: the transfer is cut (reset), logged as killed",
      rc == 0 and out == f"connection {cid} closed\n" and "reply" not in res and
      any(a["result"] == "killed" for a in map(json.loads, open(ACCESS))), (rc, out, res))
rc, out, er = ctl("kill", cid)
check("titerctl kill of a connection that is gone: exit 1 and why", rc == 1 and er == f"titerctl: no connection {cid}\n",
      (rc, er))

# rules added and removed at run time
rc, out, er = ctl("rules", "add", "host", "c.example", "->", "deny")
check("titerctl rules add: used at once", rc == 0 and out == "rule added\n" and get("c.example") is None, (rc, out, er))
rc, out, er = ctl("rules", "show")
check("titerctl rules show: every rule as written, with its origin, the added one first",
      rc == 0 and out.splitlines() == ["1 titerctl:1: host c.example -> deny", f"2 {RULES}:1: host b.example,*.b.example -> deny",
                                       f"3 {RULES}:2: listener long -> upstream 10.2.0.2:8000 ratelimit 1MB",
                                       f"4 {RULES}:3: * -> upstream 10.2.0.2:80"], out)
n_hup = err_text().count("rules reloaded (SIGHUP)")
t.send_signal(signal.SIGHUP)
wait_for(lambda: err_text().count("rules reloaded (SIGHUP)") > n_hup, True)   # a reload takes 0.7 s on a slow router
check("an added rule stays across a reload of the files", get("c.example") is None and
      "rules reloaded (SIGHUP): 4 rule(s)" in err_text(), err_text()[-300:])
rc, out, er = ctl("rules", "add", "host d.example deny")
check("a rule that does not parse is refused (exit 1, the reason), the rules stay",
      rc == 1 and "titerctl: rule not added: titerctl:2: missing '->'" in er and get("c.example") is None and
      ctl("rules", "show")[1].count("\n") == 4, (rc, er))
rc, out, er = ctl("rules", "del", "1")
check("titerctl rules del: the rule is gone at once", rc == 0 and get("c.example") == "HTTP/1.1 200 OK" and
      "titerctl:" not in ctl("rules", "show")[1], (rc, out, er))
rc, out, er = ctl("rules", "del", "1")
check("titerctl rules del of a rule that is not there: exit 1",
      rc == 1 and er == "titerctl: rule not removed: no rule 1 added with titerctl (there are 0)\n", (rc, er))
ctl("rules", "add", "host c.example -> deny")
ctl("rules", "add", "host e.example -> deny")
r0 = ctl("rules", "del", "0")
r3 = ctl("rules", "del", "3")
r2 = ctl("rules", "del", "2")                         # the last one
shown = ctl("rules", "show")[1]
check("rules del counts from 1 to the number added: 0 and 3 refused, 2 removes the second",
      r0[0] == 1 and "no rule 0 added with titerctl (there are 2)" in r0[2] and r3[0] == 1 and
      "(there are 2)" in r3[2] and r2[0] == 0 and get("e.example") == "HTTP/1.1 200 OK" and get("c.example") is None and
      shown.startswith("1 titerctl:1: host c.example -> deny\n") and "e.example" not in shown, (r0, r3, r2, shown))
rc, out, er = ctl("rules", "add", "# only a comment")
check("rules add of a comment or a blank line is refused", rc == 1 and "expected one rule line" in er and
      ctl("rules", "add", "   ")[0] == 1, (rc, er))


def raw_ctl(line):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(CTL)
    s.sendall(line.encode() + b"\n")
    data = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        data += d
    s.close()
    return data.decode()


answers = [raw_ctl(f"rules add host n{i}.example -> deny") for i in range(999)]     # 1 + 999 = 1000
last = raw_ctl("rules add host n999.example -> deny")
check("at most 1000 rules are added with titerctl; the 1001st is refused",
      answers == ["OK\nrule added\n"] * 999 and last == "ERR rule not added: already 1000 rules added with titerctl\n" and
      get("n998.example") is None and get("n999.example") == "HTTP/1.1 200 OK", (set(answers), last))
for i in range(1000, 0, -1):                          # all removed again, last first
    raw_ctl(f"rules del {i}")
check("and all removed again", "titerctl:" not in ctl("rules", "show")[1] and get("c.example") == "HTTP/1.1 200 OK")

# reload
open(RULES, "w").write("host b.example -> deny\n* -> nonsense\n")
rc, out, er = ctl("reload")
check("titerctl reload of a broken file: exit 1 with file and line; the rules in use stay",
      rc == 1 and f"not reloaded, the configuration and rules in use stay: {RULES}:2: unknown action 'nonsense'" in er and get("a.example") == "HTTP/1.1 200 OK",
      (rc, er))
open(RULES, "w").write(GOOD_RULES)
rc, out, er = ctl("reload")
check("titerctl reload: done when it returns", rc == 0 and out == "reloaded\n", (rc, out, er))
check("changes made with titerctl are logged with who asked; reading commands are not",
      re.search(r"titerctl \(uid 0, pid \d+\): rules add host c\.example -> deny: done", err_text()) and
      re.search(r"titerctl \(uid 0, pid \d+\): rules add host d\.example deny: refused: rule not added", err_text()) and
      re.search(r"titerctl \(uid 0, pid \d+\): kill \d+: done", err_text()) and "): conns" not in err_text() and
      "): top" not in err_text(), err_text()[-600:])

# the control socket: only root and titer's own user
mode = os.stat(CTL).st_mode & 0o777
check("the control socket is created with mode 0600", mode == 0o600, oct(mode))
if os.environ.get("TITER_MORE_IDS"):
    reach = subprocess.run(netlab.as_user(1000) + ["test", "-x", CTLDIR],
                           timeout=10).returncode == 0
    check("(the test's other user can reach the control socket's directory)", reach)
    if reach:
        rc, out, er = ctl("stats", user=1000)
        check("another user cannot connect to it (file permissions)", rc == 2 and "Permission denied" in er, (rc, er))
        os.chmod(CTL, 0o666)                          # a mistake by the administrator ...
        rc, out, er = ctl("stats", user=1000)
        check("... and if it could, titer refuses it (peer credentials) and logs the attempt",
              rc == 1 and er == "titerctl: permission denied: only root and titer's user may use this socket\n" and
              "admin_socket: uid 1000 (pid " in err_text(), (rc, er))
        slow = ("import socket, sys, time\ns = socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[1])\n"
                "time.sleep(0.3)\ntry:\n    s.sendall(b'stats\\n')\n    print(s.makefile('rb').read().decode())\n"
                "except OSError as e:\n    print(type(e).__name__)\n")
        r = subprocess.run(netlab.as_user(1000) + [sys.executable, "-I", "-c",
                            slow, CTL], capture_output=True, text=True, timeout=10)
        check("a refused client that writes its command only later still gets the refusal (titer reads the "
              "request before it answers)", r.stdout.startswith("ERR permission denied"), (r.stdout, r.stderr))
        os.chmod(CTL, 0o600)
else:
    skip("another user cannot use the control socket", "no newuidmap or /etc/subuid range for a second user")

# the control socket's own limits: a client that sends nothing more, one that leaves, one that sends too much
def raw_req(data, close=False, timeout=5):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(CTL)
    s.sendall(data)
    if close:
        s.close()
        return None
    out = b""
    while True:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        out += d
    s.close()
    return out


ERRLINE = b"ERR no complete request line within 2 s (at most 8191 bytes)\n"
raw_req(b"sta", close=True)                           # leaves without a whole line
t0 = time.monotonic()
rc, out, er = ctl("stats", "0")
check(f"a client that leaves in the middle of a line does not hold the socket ({time.monotonic() - t0:.2f} s)",
      rc == 0 and time.monotonic() - t0 < 0.5, (rc, er))
t0 = time.monotonic()
got = raw_req(b"sta")                                 # stays without finishing its line
dt = time.monotonic() - t0
check(f"a client that does not finish its line gets an error after 2 s ({dt:.2f} s); the socket works again",
      got == ERRLINE and 1.9 <= dt < 3 and ctl("conns")[0] == 0, (got, dt))
s_tr = socket.socket(socket.AF_UNIX)                  # a byte every millisecond, never a newline: data keeps
s_tr.settimeout(6)                                    # arriving across the 2 s limit (and stays under 8191 bytes)
s_tr.connect(CTL)
stop_tr = threading.Event()


def trickle():
    try:
        while not stop_tr.is_set():
            s_tr.send(b"s")
            time.sleep(0.001)
    except OSError:
        pass


th_tr = threading.Thread(target=trickle, daemon=True)
t0 = time.monotonic()
th_tr.start()
got = b""
try:
    got = s_tr.recv(4096)                             # the answer, or nothing until the timeout
except OSError:
    pass
dt = time.monotonic() - t0
stop_tr.set()
th_tr.join()
s_tr.close()
check(f"a client that trickles bytes is cut off at the 2 s limit too ({dt:.2f} s)", got == ERRLINE and dt < 2.7, (got, dt))
s_j = socket.socket(socket.AF_UNIX)                   # sends without end: titer reads a bounded amount and closes
s_j.connect(CTL)
s_j.settimeout(5)
t0, sent_b = time.monotonic(), 0
try:
    while time.monotonic() - t0 < 3:
        sent_b += s_j.send(b"j" * 65536)
except OSError:
    pass
dt = time.monotonic() - t0
s_j.close()
check(f"a client that never stops sending is closed after 8191 + 64 KiB of reading ({sent_b} bytes taken, {dt:.2f} s)",
      dt < 1.5 and sent_b < 1 << 20 and ctl("conns")[0] == 0, (sent_b, dt))
t0 = time.monotonic()
got = raw_req(b"x" * 9000)
check("a line longer than 8191 bytes is refused at once", got == ERRLINE and time.monotonic() - t0 < 1, got)
rc, out, er = ctl("statsx")
check("an unknown command is refused and, like changes, logged with who asked",
      rc == 1 and re.search(r"titerctl \(uid 0, pid \d+\): statsx: refused", err_text()), (rc, er))


def raw_http(total):
    head = "GET /stats?top=0 HTTP/1.1\r\nX: "
    data = (head + "p" * (total - len(head) - 4) + "\r\n\r\n").encode()
    s = socket.create_connection(("127.0.0.1", 9680), timeout=5)
    s.sendall(data)
    out = b""
    while True:
        try:
            d = s.recv(65536)
        except OSError:
            break
        if not d:
            break
        out += d
    s.close()
    return out


check("an HTTP head of 8192 bytes is read; one of 8193 bytes gets no answer",
      raw_http(8192).startswith(b"HTTP/1.0 200 OK") and raw_http(8193) == b"")

# an answer larger than the socket buffer arrives whole (100 rules of 16 long names: ~320 KB)
long_rules = [",".join(f"l{i}x{j}." + "a" * 60 + "." + "b" * 60 + "." + "c" * 50 + ".example" for j in range(16))
              for i in range(100)]
added = [raw_ctl(f"rules add host {r} -> deny") for r in long_rules]
rc, out, er = ctl("rules", "show")
raw = raw_ctl("rules show")
lines = out.splitlines()
check(f"a large answer ({len(out)} bytes) arrives whole and the same through titerctl and the socket",
      added == ["OK\nrule added\n"] * 100 and rc == 0 and len(out) > 300000 and raw == "OK\n" + out and
      len(lines) == 103 and lines[99] == "100 titerctl:100: host " + long_rules[99] + " -> deny" and
      lines[-1] == f"103 {RULES}:3: * -> upstream 10.2.0.2:80", (rc, len(out), len(raw), len(lines)))
for i in range(100, 0, -1):
    raw_ctl(f"rules del {i}")

# events: Redis down: dropped nothing, failed counted; the counters' push fails and says so
m0 = prom(http_get("/metrics")[2])
rd.kill()
rd.wait()
get("b.example")
time.sleep(0.5)
get("b.example")                                      # this one has to open a new connection, and cannot
time.sleep(1.5)
m = prom(http_get("/metrics")[2])
delta = lambda k: m.get(k, 0) - m0.get(k, 0)
check("Redis down: its event delivery and the counter push fail, are counted and logged",
      delta('titer_events_total{result="queued"}') == 2 and delta('titer_events_total{result="sent"}') == 4 and
      delta('titer_events_total{result="failed"}') == 4 and delta('titer_account_pushes_total{result="failed"}') >= 1 and
      "counter update(s) of this interval are lost" in err_text() and
      "events redis://10.2.0.2:6379/2/titer:events:" in err_text(), {k: v for k, v in m.items() if "result" in k})
rd = start_redis()

# drain: the open connection finishes, new ones are refused, titer exits 0
call(dict(op="bg", id="d", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=1500 << 10)))
wait_for(lambda: " relay " in ctl("conns")[1], True)
rc, out, er = ctl("drain")
t0 = time.monotonic()
time.sleep(0.2)                                       # every worker has seen the drain
t_ref = time.monotonic()
refused = get("a.example") is None and time.monotonic() - t_ref < 0.5     # refused, not left waiting
t_c = time.monotonic()
crc, cout, _ = ctl("conns", timeout=5)                # one worker has exited, the other still relays
check(f"while draining, titerctl conns still answers ({time.monotonic() - t_c:.2f} s) and shows the transfer",
      crc == 0 and " long " in cout and time.monotonic() - t_c < 1, (crc, cout))
res = call(dict(op="wait", id="d", timeout=10), timeout=15)["result"]
try:
    code = t.wait(5)
except subprocess.TimeoutExpired:
    code = None
dt = time.monotonic() - t0
check(f"titerctl drain: new connections refused at once, the open transfer completes, then exit 0 ({dt:.1f} s)",
      rc == 0 and out == "draining\n" and refused and res.get("reply", "").startswith(f"{1500 << 10} ") and code == 0,
      (rc, refused, res, code))
check("after the exit the control socket is removed", not os.path.exists(CTL))
if t.poll() is None:
    stop(t)

# ---- run 2: drain with a deadline; an admin address that is not loopback ----------------------
conf2 = "".join(l + "\n" for l in CONF.splitlines() if not l.startswith("events "))   # counters only, no events
open(os.path.join(work, "t2.conf"), "w").write(
    conf2.replace("admin 127.0.0.1:9680", "admin 10.1.0.1:9680").replace("account_interval 1s", "account_interval 1h"))
rd.kill()
rd.wait()
rd = start_redis()                                    # empty: only run 2 counts below
t = start_titer("t2.conf")
check("an admin address that is not loopback is warned about, and without admin_users the login is suggested",
      "admin 10.1.0.1:9680 has no admin_users: everyone who can reach it can read the statistics (host names, "
      "client addresses); set admin_users to require a login" in err_text(), err_text()[-300:])
check("the HTTP endpoint's socket is made non-blocking without a warning",
      "cannot make the socket non-blocking" not in err_text(), err_text()[-300:])
get("a.example")
call(dict(op="bg", id="e", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=8 << 20)))
wait_for(lambda: " relay " in ctl("conns")[1], True)
rc, out, er = ctl("drain", "1s")
t0 = time.monotonic()
try:
    code = t.wait(5)
except subprocess.TimeoutExpired:
    code = None
dt = time.monotonic() - t0
res = call(dict(op="wait", id="e", timeout=10), timeout=15)["result"]
check(f"titerctl drain 1s: what is still open after 1 s is closed, then exit 0 ({dt:.2f} s)",
      rc == 0 and code == 0 and 0.9 <= dt < 2.0 and "reply" not in res, (rc, code, dt, res))
check("on the way out the counters are pushed once more (account_interval 1h, account_redis without events)",
      hgetall("titer:acct:host:a.example").get("conns") == 1 and hgetall("titer:acct:host:(none)").get("conns") == 1,
      (hgetall("titer:acct:host:a.example"), hgetall("titer:acct:host:(none)")))
if t.poll() is None:
    stop(t)

# ---- run 4: events without account_redis; webhooks that answer 299, 500 or nothing; a unix receiver
# that is missing at first, then there, then gone, then there again ------------------------------------
rd.kill()
rd.wait()
rd = start_redis()
EV2 = os.path.join(work, "ev2.sock")
open(os.path.join(work, "t4.conf"), "w").write(
    "listen 10.1.0.1:9600 reverse name=h\nlisten 10.1.0.1:9601 reverse name=long\nadmin 127.0.0.1:9680\n"
    f"admin_socket {CTL}\nrules {RULES}\nworkers 2\nhealth_check off\nsource_timeout 500ms\n"
    f"events unix:{EV2}\nevents http://127.0.0.1:9681/s299\nevents http://127.0.0.1:9681/s500\n"
    "events http://127.0.0.1:9683/closes\n")
n_err0 = len(err_text())
t = start_titer("t4.conf")
cpu = idle_cpu(t.pid)
call(dict(op="bg", id="f", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=100 << 20)))
wait_for(lambda: " relay " in ctl("conns")[1], True)
first = ctl("conns")[1]
check("connection ids start at 1 (the first connection of a fresh titer), and kill 1 closes it",
      first.startswith("1 long ") and ctl("kill", "1")[0] == 0, first)
call(dict(op="wait", id="f", timeout=10), timeout=15)
log4 = lambda: err_text()[n_err0:]


def receiver():
    r = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    r.bind(EV2)
    r.settimeout(3)
    return r


def deny_and_wait(host):
    get(host)
    time.sleep(0.6)                                   # 500 ms: the slowest sink's time limit


deny_and_wait("x1.b.example")
check(f"each failing sink is logged at its first failure (unix receiver missing, HTTP 500, no answer); "
      f"idle CPU {cpu:.2f} s in 1 s",
      cpu < 0.05 and f"events unix:{EV2}: No such file or directory; failing" in log4() and
      "events http://127.0.0.1:9681/s500: HTTP status 500; failing" in log4() and
      "events http://127.0.0.1:9683/closes: the server closed the connection before the end of the head; failing" in log4(),
      log4()[-600:])
r = receiver()
deny_and_wait("x2.b.example")
got = json.loads(r.recv(4096))
check("the unix receiver appears: the next event reaches it, and that is logged", got["host"] == "x2.b.example" and
      f"events unix:{EV2}: working again" in log4(), (got, log4()[-300:]))
r.close()
os.unlink(EV2)
deny_and_wait("x3.b.example")
r = receiver()
deny_and_wait("x4.b.example")
got = json.loads(r.recv(4096))
r.close()
m = prom(http_get("/metrics")[2])
check("the receiver gone and back: the event in between fails (the others still go out), the next one arrives",
      got["host"] == "x4.b.example" and log4().count(f"events unix:{EV2}:") == 4 and
      m.get('titer_events_total{result="sent"}') == 6 and m.get('titer_events_total{result="failed"}') == 10,
      (got, {k: v for k, v in m.items() if "events" in k}, log4()[-600:]))
check("a 299 answer is success; 500 and a closed connection stay failures, logged once each",
      "s299" not in log4() and log4().count("s500: HTTP status 500; failing") == 1 and
      log4().count("9683/closes: the server closed") == 1, log4()[-600:])
check("no account_redis: nothing is pushed", m.get('titer_account_pushes_total{result="ok"}') == 0 and
      m.get('titer_account_pushes_total{result="failed"}') == 0)
stop(t)
check("... also not when titer stops; nothing about it is logged", "account_redis" not in log4(), log4()[-300:])

# ---- run 5: titer's own records without the client's address ---------------------------------------
M = (1 << 64) - 1


def siphash24(key, data):
    """SipHash-2-4, written from the paper (independent of titer's C code)."""
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & M
    k0, k1 = int.from_bytes(key[:8], "little"), int.from_bytes(key[8:], "little")
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rnd():
        v[0] = (v[0] + v[1]) & M; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
        v[2] = (v[2] + v[3]) & M; v[3] = rotl(v[3], 16) ^ v[2]
        v[0] = (v[0] + v[3]) & M; v[3] = rotl(v[3], 21) ^ v[0]
        v[2] = (v[2] + v[1]) & M; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)
    n = len(data) - len(data) % 8
    blocks = [int.from_bytes(data[i:i + 8], "little") for i in range(0, n, 8)]
    blocks.append(int.from_bytes(data[n:], "little") | ((len(data) & 0xff) << 56))
    for m in blocks:
        v[3] ^= m; rnd(); rnd(); v[0] ^= m
    v[2] ^= 0xff
    for _ in range(4):
        rnd()
    return v[0] ^ v[1] ^ v[2] ^ v[3]


assert siphash24(bytes(range(16)), bytes(range(15))) == 0xa129ca6149be45e5     # the paper's vector
CLIENT = "10.1.0.2"
rd.kill()
rd.wait()
rd = start_redis()
ACC5, rl0, n_err0 = os.path.join(work, "access5.log"), os.path.getsize(rlog), len(err_text())
base5 = ("listen 10.1.0.1:9600 reverse name=h\nlisten 10.1.0.1:9601 reverse name=long\nadmin 127.0.0.1:9680\n"
         f"admin_socket {CTL}\nrules {RULES}\nworkers 2\nhealth_check off\nsource_timeout 500ms\n"
         f"events unix:{EVSOCK}\naccount_redis redis://:{PW}@10.2.0.2:6379/2/titer:acct5\naccount_interval 1s\n")
open(os.path.join(work, "t5.conf"), "w").write(base5 + f"access_log {ACC5}\nclient_address truncate 8\n")
drain_unix()
unix_events.clear()
t = start_titer("t5.conf")
oks = [get("a.example") for _ in range(2)]
dens = [get("b.example")]
call(dict(op="bg", id="p", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=100 << 20)))
wait_for(lambda: " relay " in ctl("conns")[1], True)
conns = ctl("conns")[1].split()
ctl("kill", conns[0] if conns else "0")
call(dict(op="wait", id="p", timeout=10), timeout=15)
d, _ = wait_for(lambda: (drain_unix(), len(unix_events) >= 1)[1], True)
d, got = wait_for(lambda: hgetall("titer:acct5:client:10.0.0.0/8").get("conns"), 4, timeout=3)
js = json.loads(http_get("/stats")[2])
stop(t)
acc = open(ACC5).read().splitlines()
pushed = open(rlog).read()[rl0:]
check("client_address truncate 8: the access log names the client 10.0.0.0/8, without a port, on every line",
      oks == ["HTTP/1.1 200 OK"] * 2 and len(acc) == 4 and all(l.split()[2] == "10.0.0.0/8" for l in acc) and
      CLIENT not in "".join(acc), acc)
check("... and so do the deny event, titerctl conns, /stats and the counters in Redis; the address is nowhere",
      [e["client"] for e in unix_events] == ["10.0.0.0/8"] and conns[2:3] == ["10.0.0.0/8"] and
      [(c["client"], c["conns"]) for c in js["clients"]] == [("10.0.0.0/8", 4)] and CLIENT not in json.dumps(js) and
      got == 4 and CLIENT not in pushed and CLIENT not in err_text()[n_err0:],
      (unix_events, conns, js["clients"], got, [l for l in pushed.splitlines() if CLIENT in l][:2]))

KEY = bytes(range(0xa0, 0xb0))
keyfile = os.path.join(work, "client.key")
open(keyfile, "w").write(KEY.hex() + "\n")
os.chmod(keyfile, 0o644)
open(os.path.join(work, "t6.conf"), "w").write(base5 + f"client_address hash {keyfile}\n")
r = subprocess.run([TITER, "-t", "-c", os.path.join(work, "t6.conf")], capture_output=True, text=True, timeout=10)
check("client_address hash KEYFILE: a key file others may read is refused by titer -t (the reason named, not the key)",
      r.returncode == 1 and "readable or writable by others" in r.stderr and keyfile in r.stderr and
      KEY.hex() not in r.stderr, (r.returncode, r.stderr))
os.chmod(keyfile, 0o600)
want = "h:%016x" % siphash24(KEY, bytes(10) + b"\xff\xff" + socket.inet_aton(CLIENT))
open(os.path.join(work, "t6.conf"), "w").write(
    base5.replace("titer:acct5", "titer:acct6") + f"access_log {ACC5} json\nclient_address hash {keyfile}\n"
    "account_clients no\n")
os.unlink(ACC5)
rl0, n_err0 = os.path.getsize(rlog), len(err_text())
unix_events.clear()
t = start_titer("t6.conf")
oks = [get("a.example") for _ in range(2)]
dens = [get("b.example")]
d, _ = wait_for(lambda: (drain_unix(), len(unix_events) >= 1)[1], True)
d, got = wait_for(lambda: hgetall("titer:acct6:host:a.example").get("conns"), 2, timeout=3)
time.sleep(1.2)                                       # one more push: still no client row
js = json.loads(http_get("/stats")[2])
top = ctl("top", "clients")
stop(t)
acc = [json.loads(l) for l in open(ACC5)]
pushed = open(rlog).read()[rl0:]
check(f"client_address hash KEYFILE: the access log and the deny event name the client {want} "
      "(SipHash-2-4 of its 16-byte form under the key)",
      oks == ["HTTP/1.1 200 OK"] * 2 and [a["client"] for a in acc] == [want] * 3 and
      [e["client"] for e in unix_events] == [want], (want, acc, unix_events))
check("account_clients no: hosts are counted (also in Redis), clients nowhere: /stats, titerctl top clients, Redis",
      js["accounting"] is True and js["account_clients"] is False and js["clients"] == [] and
      [h["host"] for h in js["hosts"]] == ["a.example", "b.example"] and got == 2 and
      top == (0, "accounting per client is off (account_clients no)\n", "") and
      ":client:" not in pushed and CLIENT not in pushed and want not in pushed and CLIENT not in err_text()[n_err0:],
      (js, top, [l for l in pushed.splitlines() if "client" in l][:2]))
open(keyfile, "w").write(KEY.hex()[:30] + "\n")
r = subprocess.run([TITER, "-t", "-c", os.path.join(work, "t6.conf")], capture_output=True, text=True, timeout=10)
check("titer -t reads the key file: 15 bytes of key are refused (exit 1, the file named)",
      r.returncode == 1 and r.stderr == f"titer: client_address hash: {keyfile}: expected 32 hex digits (16 random bytes)\n",
      (r.returncode, r.stderr))

def stats_paths(v, p=""):
    """The key paths of a /stats answer: a.b for nested objects, a[].b inside lists of objects."""
    if isinstance(v, dict):
        return set().union(*(stats_paths(x, f"{p}.{k}" if p else k) for k, x in v.items())) if v else {p}
    if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
        return set().union(*(stats_paths(x, p + "[]") for x in v))
    return {p}


def documented_stats_keys():
    """The keys in the first column of the field table under "## /stats" in docs/MONITORING.md;
    a.{x,y} stands for a.x and a.y; several such groups stand for every combination."""
    text = open(os.path.join(ROOT, "docs", "MONITORING.md")).read()
    sec = re.search(r"^## /stats.*?$(.*?)(?=^## )", text, re.M | re.S)
    keys = set()
    for m in re.finditer(r"^\| `([^`]+)` \|", sec.group(1) if sec else "", re.M):
        todo = [m.group(1)]
        while todo:
            k = todo.pop()
            b = re.fullmatch(r"([^{]*)\{([^}]*)\}(.*)", k)
            if b:
                todo += [b.group(1) + x + b.group(3) for x in b.group(2).split(",")]
            else:
                keys.add(k)
    return keys


# ---- run 6: the flows of a quic listener in titerctl conns and kill, and in the metrics ---------------
FEATURES6 = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
if "quic" in FEATURES6:
    ACC6, RULES6, CTL6 = os.path.join(work, "access6.log"), os.path.join(work, "r6.conf"), os.path.join(work, "ctl6.sock")
    # an upstream list, so that /stats has backends for the key check below
    open(RULES6, "w").write("listener qa -> upstream 10.2.0.2:9\nhost lb.example -> upstream 10.2.0.2:80,10.2.0.2:8000\n" +
                            GOOD_RULES)
    open(os.path.join(work, "t7.conf"), "w").write(
        "listen 10.1.0.1:9600 reverse name=h\nlisten 10.1.0.1:9601 reverse name=long\nlisten 10.1.0.1:9610 quic name=qa\n"
        f"admin 127.0.0.1:9680\nadmin_socket {CTL6}\nrules {RULES6}\naccess_log {ACC6} json\nworkers 2\n"
        "health_check tcp\nidle_timeout 20s\n")      # health checks: the upstream list is in /stats
    n6 = len(err_text())
    t = start_titer("t7.conf")

    def ctl6(*a):
        r = subprocess.run([titerctl, "-s", CTL6] + list(a), capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout, r.stderr

    def flow6(port):
        lab.client.run(sys.executable, "-I", "-c", "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                       f"s.bind(('10.1.0.2',{port}))\ns.sendto(b'hello quic',('10.1.0.1',9610))\n", check=False)

    def acc6():
        return [json.loads(l) for l in open(ACC6)] if os.path.exists(ACC6) else []

    # a plain UDP flow sent to titer's own address (relayed to the rule's upstream), a TCP transfer, a second flow
    flow6(40600)
    d, out = wait_for(lambda: " proto=udp" in ctl6("conns")[1], True)
    call(dict(op="bg", id="q6", cmd=dict(op="upload", addr="10.1.0.1", port=9601, n=4 << 20)))
    wait_for(lambda: " relay " in ctl6("conns")[1], True)
    flow6(40601)
    d, out = wait_for(lambda: ctl6("conns")[1].count(" proto=udp") == 2, True)
    rc, out, er = ctl6("conns")
    flows = {l.split()[2]: l for l in out.splitlines() if l.endswith(" proto=udp")}    # by client address
    tcp = [l for l in out.splitlines() if " relay " in l]
    ids = [int(l.split()[0]) for l in out.splitlines()]
    f1 = flows.get("10.1.0.2:40600", "0").split()[0]
    check("titerctl conns lists the UDP flows with the connections: id, listener, client, destination, state flow, bytes, "
          "age and proto", rc == 0 and len(flows) == 2 and len(tcp) == 1 and
          re.match(r"\d+ qa 10\.1\.0\.2:40600 10\.2\.0\.2:9 - flow up=10 down=0 age=\d+s proto=udp$", flows.get("10.1.0.2:40600", "")) and
          re.match(r"\d+ qa 10\.1\.0\.2:40601 10\.2\.0\.2:9 - flow up=10 down=0 age=\d+s proto=udp$", flows.get("10.1.0.2:40601", "")), out)
    check("flows and connections take their ids from one counter: three distinct ids, the later flow's above the "
          "transfer's, the transfer's above the first flow's", len(set(ids)) == 3 and len(tcp) == 1 and
          int(flows.get("10.1.0.2:40601", "0").split()[0]) > int(tcp[0].split()[0]) > int(f1), ids)
    st, ctype, body = http_get("/metrics")
    try:
        m = prom(body)
        perr = ""
    except AssertionError as e:
        m, perr = {}, str(e)
    check("GET /metrics with flows open: still the Prometheus text format; titer_quic_flows_active per listener, "
          "titer_quic_flows_total per listener and result, the open flows' bytes in titer_bytes_total by proto as they "
          "move, the samples without proto kept", st == 200 and not perr and
          m.get('titer_quic_flows_active{listener="qa"}') == 2 and
          m.get('titer_quic_flows_total{listener="qa",result="closed"}') == 0 and
          m.get('titer_quic_flows_total{listener="qa",result="killed"}') == 0 and
          m.get('titer_bytes_total{direction="up",proto="udp"}') == 20 and
          m.get('titer_bytes_total{direction="down",proto="quic"}') == 0 and
          'titer_bytes_total{direction="up"}' in m and 'titer_bytes_total{direction="down"}' in m, (perr, m))
    rc, out, er = ctl6("kill", f1)
    wait_for(lambda: len([a for a in acc6() if a["result"] == "killed"]), 1)
    got = [a for a in acc6() if a["result"] == "killed"]
    m = prom(http_get("/metrics")[2])
    js = json.loads(http_get("/stats")[2])
    check("titerctl kill ID ends a flow: logged as killed with its bytes (proto udp), the audit line, counted in the "
          "metrics and in /stats, the bytes under proto udp (both flows': the other one is open)",
          rc == 0 and out == f"connection {f1} closed\n" and len(got) == 1 and got[0]["proto"] == "udp" and
          got[0]["up"] == 10 and got[0]["client"] == "10.1.0.2:40600" and
          re.search(rf"titerctl \(uid 0, pid \d+\): kill {f1}: done", err_text()[n6:]) and
          m.get('titer_quic_flows_total{listener="qa",result="killed"}') == 1 and
          m.get('titer_quic_flows_active{listener="qa"}') == 1 and m.get('titer_bytes_total{direction="up",proto="udp"}') == 20 and
          js["quic"]["flows"] == [{"listener": "qa", "active": 1, "total": {"closed": 0, "denied": 0, "refused": 0, "loop": 0,
                                   "no-destination": 0, "bad-hello": 0, "hello-timeout": 0, "resolve-failed": 0,
                                   "resolve-timeout": 0, "drained": 0, "stopped": 0, "killed": 1}}] and js["quic"]["bytes"] == {"quic": {"up": 0, "down": 0}, "udp": {"up": 20, "down": 0}},
          (rc, out, er, got, {k: v for k, v in m.items() if "quic" in k or "bytes" in k}, js.get("quic")))
    paths, doc = stats_paths(js), documented_stats_keys()
    # the forward drops with the feature firewall; their list is empty without firewall_forward deny. No listener here has
    # the option handover (its keys: test_handover.py)
    doc = {k for k in doc if not k.startswith("handover.")}
    doc = {k for k in doc if not k.startswith("forward_drops.") or ("firewall" in FEATURES6 and
                                                                     ("[]" not in k or k in paths))}
    paths -= {"forward_drops.dropped", "forward_drops.top"}     # empty lists without refusals
    check("every key of a /stats answer (quic flows, upstreams, accounting rows) is in the table of "
          "docs/MONITORING.md, and every key of the table is in the answer",
          js["quic"]["flows"] and js["backends"] and js["hosts"] and js["clients"] and paths == doc,
          {"undocumented": sorted(paths - doc), "not in the answer": sorted(doc - paths)})
    rc, out, er = ctl6("kill", f1)
    conns = ctl6("conns")[1]
    check("a killed flow is gone: kill again exits 1, conns lists the other flow and the transfer",
          rc == 1 and er == f"titerctl: no connection {f1}\n" and conns.count(" proto=udp") == 1 and " relay " in conns and
          f"\n{f1} " not in "\n" + conns, (rc, er, conns))
    call(dict(op="wait", id="q6", timeout=10), timeout=15)
    # an upstream list taken out by a reload: its addresses leave /stats and /metrics (their slots of state stay), the
    # addresses still named stay
    def reload6(text):
        open(RULES6, "w").write(text)
        n = err_text().count("rules reloaded (SIGHUP)")
        t.send_signal(signal.SIGHUP)
        wait_for(lambda: err_text().count("rules reloaded (SIGHUP)") > n, True)

    def addrs6():
        return sorted(b["addr"] for b in json.loads(http_get("/stats")[2])["backends"])
    reload6("listener qa -> upstream 10.2.0.2:9\nhost lb2.example -> upstream 10.2.0.2:81,10.2.0.2:82\n" + GOOD_RULES)
    with_list = wait_for(lambda: {"10.2.0.2:81", "10.2.0.2:82"} <= set(addrs6()), True)[1]
    reload6("listener qa -> upstream 10.2.0.2:9\n" + GOOD_RULES)
    after = wait_for(lambda: any(a in addrs6() for a in ("10.2.0.2:81", "10.2.0.2:82")), False)[1]
    bes = addrs6()
    met = [l for l in http_get("/metrics")[2].splitlines() if l.startswith("titer_backend_up{")]
    check("upstreams a reload took out leave GET /stats backends and titer_backend_up; those still named stay",
          with_list and not after and "10.2.0.2:80" in bes and not any(":81\"" in l or ":82\"" in l for l in met) and
          any('"10.2.0.2:80"' in l for l in met), (with_list, bes, met))
    stop(t)
    stopped = [a for a in acc6() if a["result"] == "stopped"]
    check("the other flow ends with titer, logged as stopped", len(stopped) == 1 and stopped[0]["client"] == "10.1.0.2:40601",
          acc6())
else:
    skip("QUIC flows in titerctl conns, kill and the metrics", "titer was built without quic")

# ---- run 8: the HTTP endpoint's limits and cache; titerctl beside slow HTTP clients ----------------
def hconn(src, data=None, timeout=5):
    """a connection to the admin endpoint from src (an address of 127.0.0.0/8), data sent at once"""
    s = socket.socket()
    s.settimeout(timeout)
    s.bind((src, 0))
    s.connect(("127.0.0.1", 9680))
    if data:
        s.sendall(data)
    return s


def answer(s):
    """(status, headers, body) of what arrives until the close; status 0 for none (closed or reset)"""
    data = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            data += d
    except OSError:
        pass
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    mt = re.match(r"HTTP/1\.0 (\d{3}) ", lines[0])
    hdrs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    return (int(mt.group(1)) if mt else 0), hdrs, body


def hreq(path="/metrics", src="127.0.0.1", auth=None):
    h = f"GET {path} HTTP/1.1\r\nHost: x\r\n"
    if auth is not None:
        h += "Authorization: Basic " + base64.b64encode(auth.encode()).decode() + "\r\n"
    r = answer(hconn(src, (h + "\r\n").encode()))
    kind = "metrics" if path.startswith("/metrics") else "stats"
    n = renders_of(kind, r[2].decode()) if r[0] == 200 else None
    seen_renders[kind] = max(seen_renders[kind], n or 0)     # a body seen here is not fresh for fresh_metrics
    return r


def fresh_metrics(src, auth=None):
    """a /metrics body rendered after every one seen so far: (text, its render count, when it came)"""
    t0 = time.monotonic()
    while time.monotonic() - t0 < 3:
        last = seen_renders["metrics"]
        st, _, body = hreq("/metrics", src, auth)
        n = renders_of("metrics", body.decode())
        if st == 200 and n is not None and n > last:
            return body.decode(), n, time.monotonic()
        time.sleep(0.05)
    return "", None, time.monotonic()


def refused(reason, src="127.0.0.9", auth=None):
    mr = re.search(rf'^titer_admin_refused_total\{{reason="{reason}"\}} (\d+)$', fresh_metrics(src, auth)[0], re.M)
    return int(mr.group(1)) if mr else None


open(os.path.join(work, "t8.conf"), "w").write(
    "listen 10.1.0.1:9600 reverse name=h\nadmin 127.0.0.1:9680\n"
    f"admin_socket {CTL}\nrules {RULES}\nworkers 2\nhealth_check off\nsource_timeout 500ms\naccount_max 2000\n")
t = start_titer("t8.conf")
slow = [hconn("127.0.0.2", b"GET /metrics HTTP/1.1\r\n") for _ in range(6)]    # never end their heads
t_slow = time.monotonic()
t0 = time.monotonic()
rc, out, er = ctl("stats", "0")
d_ctl = time.monotonic() - t0
t0 = time.monotonic()
st, _, body = hreq("/stats?top=0", "127.0.0.3")
d_http = time.monotonic() - t0
check(f"titerctl answers at once while 6 slow HTTP clients hold the endpoint ({d_ctl:.2f} s), and so does another "
      f"HTTP client ({d_http:.2f} s)", rc == 0 and d_ctl < 1 and st == 200 and d_http < 1, (rc, er, d_ctl, st, d_http))
ends = []
for s_ in slow:
    st_, _, _ = answer(s_)
    ends.append((st_, round(time.monotonic() - t_slow, 2)))
check(f"the slow clients are closed without an answer at their 2 s limit, all at once ({ends[-1][1]} s)",
      all(e[0] == 0 for e in ends) and 1.8 <= ends[0][1] and ends[-1][1] < 3, ends)

# connections: 8 per client address, 64 in all; more are refused at once and counted
held = [hconn("127.0.0.20") for _ in range(8)]
t0 = time.monotonic()
st9 = answer(hconn("127.0.0.20"))
d9 = time.monotonic() - t0
held += [hconn(f"127.0.0.{21 + i // 8}") for i in range(56)]            # 7 addresses more: 64 in all
t0 = time.monotonic()
st65 = answer(hconn("127.0.0.30"))
d65 = time.monotonic() - t0
for s_ in held:
    s_.close()
wait_for(lambda: [s for s in netlab.tcp_sockets() if s["state"] == "ESTAB" and s["lport"] == 9680], [])  # titer has
                                                                                                    # closed them too
n_limit = refused("limit")
check(f"a 9th connection from one address is refused at once with 429 ({d9:.2f} s), a 65th in all with 503 "
      f"({d65:.2f} s); both counted (reason limit)",
      st9[0] == 429 and st9[1].get("retry-after") == "1" and d9 < 0.5 and st65[0] == 503 and d65 < 0.5 and n_limit == 2,
      (st9[0], d9, st65[0], d65, n_limit))

# the request rate per client address: 20 at once, then 10 a second
res = []
t0 = time.monotonic()
for _ in range(40):
    res.append(hreq("/stats?top=0", "127.0.0.40")[0])
dt = time.monotonic() - t0
n_ok = res.count(200)
n_rate = refused("rate")
check(f"40 requests in a row from one address ({dt:.2f} s): {n_ok} answered, the others refused (429) and counted "
      f"(reason rate: {n_rate})", 20 <= n_ok <= 21 + 10 * dt and set(res) <= {200, 429, 0} and
      n_rate == len(res) - n_ok, res)
st, _, _ = hreq("/stats?top=0", "127.0.0.41")
check("another address is not limited by it", st == 200)

# /stats?top=N: N above 1000 is clamped (it was up to 100000 rows per list for anyone)
for k in range(10):
    call(dict(op="par", jobs=[dict(op="http", addr="10.1.0.1", port=9600, host=f"t{k}x{i}.b.example")
                              for i in range(101)]), timeout=60)
st, _, body = hreq("/stats?top=100001", "127.0.0.42")
js = json.loads(body) if st == 200 else {}
rc, out, er = ctl("stats", "5000")
check("/stats?top=100001 with 1010 hosts counted: 200 and the largest 1000 hosts; titerctl stats is not clamped",
      st == 200 and len(js.get("hosts", [])) == 1000 and rc == 0 and len(json.loads(out)["hosts"]) >= 1010,
      (st, len(js.get("hosts", [])), rc))

# the cache: within a second every request gets the same body, rendered once
for _ in range(3):
    b1, n1, t1 = fresh_metrics("127.0.0.43")
    again = [hreq("/metrics", f"127.0.0.{44 + i}")[2].decode() for i in range(5)]
    if time.monotonic() - t1 < 0.8:
        break
b3, n3, t3 = fresh_metrics("127.0.0.43")
check(f"/metrics: 5 requests within a second of a render get its body, byte for byte; the next render comes "
      f"{t3 - t1:.2f} s after it and is the next one (no render in between)",
      n1 is not None and all(a == b1 for a in again) and n3 == n1 + 1 and t3 - t1 >= 0.9, (n1, n3, t3 - t1))
s1 = hreq("/stats?top=7", "127.0.0.50")[2].decode()
s2 = hreq("/stats?top=7", "127.0.0.51")[2].decode()
s3 = hreq("/stats?top=8", "127.0.0.52")[2].decode()
check("/stats: the same per value of top; another top is a variant of its own, rendered for it",
      renders_of("stats", s1) is not None and s1 == s2 and renders_of("stats", s3) == renders_of("stats", s1) + 1 and
      len(json.loads(s3)["hosts"]) == 8, (renders_of("stats", s1), renders_of("stats", s2), renders_of("stats", s3)))
stop(t)

# ---- run 9: admin_users: a login on every request of the HTTP endpoint ---------------------------
USERS = os.path.join(work, "admin.users")
open(USERS, "w").write("# admin endpoint\nprom:scrape-pw\n")
os.chmod(USERS, 0o644)
open(os.path.join(work, "t9.conf"), "w").write(
    "listen 10.1.0.1:9600 reverse name=h\nadmin 127.0.0.1:9680\n"
    f"admin_socket {CTL}\nadmin_users {USERS}\nrules {RULES}\nworkers 2\nhealth_check off\nsource_timeout 500ms\n")
n_err0 = len(err_text())
try:
    t = start_titer("t9.conf")
except RuntimeError:
    t = None
check("titer starts with admin_users; a users file that others can read is warned about",
      t is not None and f"admin_users {USERS}: the logins are readable by group and others (mode 0644)" in err_text()[n_err0:],
      err_text()[n_err0:][-400:])
if t is not None:
    st, h, body = hreq("/metrics", "127.0.0.60")
    check('without a login: 401 with WWW-Authenticate: Basic realm="titer", and nothing of the metrics',
          st == 401 and h.get("www-authenticate") == 'Basic realm="titer"' and b"titer_" not in body, (st, h, body))
    st_w = hreq("/metrics", "127.0.1.61", auth="prom:wrong")[0]
    st_u = hreq("/stats", "127.0.2.62", auth="nobody:scrape-pw")[0]
    check("a wrong password or an unknown user: 401", st_w == 401 and st_u == 401, (st_w, st_u))
    st, _, body = hreq("/metrics", "127.0.0.63", auth="prom:scrape-pw")
    st2, _, body2 = hreq("/stats?top=1", "127.0.0.63", auth="prom:scrape-pw")
    st3 = hreq("/stats?top=1", "127.0.0.63")[0]
    check("the right login: /metrics and /stats; the next request without it gets 401 again (checked on every request)",
          st == 200 and b"titer_build_info" in body and st2 == 200 and b'"admin":' in body2 and st3 == 401, (st, st2, st3))
    # the backoff after a failed login: that address only (in networks of their own: the failures of
    # 127.0.1.61 and 127.0.2.62 above count for their /24s)
    st_f, _, body_f = hreq("/metrics", "127.0.4.64", auth="prom:bad")
    tf = time.monotonic()
    st_blk, h_blk, body_blk = hreq("/metrics", "127.0.4.64", auth="prom:scrape-pw")
    t0 = time.monotonic()
    st_other = hreq("/metrics", "127.0.5.65", auth="prom:scrape-pw")[0]
    d_other = time.monotonic() - t0

    def until_checked(src, auth):
        """the first answer that is not the backoff's refusal, and when it came"""
        while time.monotonic() - t0 < 4:
            r, _, b = hreq("/metrics", src, auth)
            if b"login refused" not in b:
                return r, time.monotonic()
            time.sleep(0.15)        # below the 10 requests a second per address (else 429, reason rate)
        return 0, time.monotonic()
    st_2, t2 = until_checked("127.0.4.64", "prom:bad")
    st_3, t3 = until_checked("127.0.4.64", "prom:scrape-pw")
    check(f"after a failed login ('login failed') that address's logins are refused for 250 ms ({t2 - tf:.2f} s), "
          f"after the next failure for 500 ms ({t3 - t2:.2f} s), with 401, WWW-Authenticate, Retry-After and the reason; "
          f"an address of another network is not delayed ({d_other:.2f} s)",
          st_f == 401 and body_f == b"login failed\n" and st_blk == 401 and
          h_blk.get("www-authenticate") == 'Basic realm="titer"' and h_blk.get("retry-after") == "1" and
          body_blk.startswith(b"login refused: too many failed logins") and st_other == 200 and d_other < 0.5 and
          st_2 == 401 and 0.2 <= t2 - tf < 1.0 and st_3 == 200 and 0.45 <= t3 - t2 < 1.5,
          (st_f, body_f, st_blk, h_blk, body_blk, st_other, st_2, st_3))
    # a browser: its first request has no login (and the favicon's neither); the login typed then is
    # answered at once, also right after a failed one's backoff ended
    st_n1 = hreq("/stats", "127.0.0.67")[0]
    st_n2 = hreq("/favicon.ico", "127.0.0.67")[0]
    st_ok = hreq("/stats", "127.0.0.67", auth="prom:scrape-pw")[0]
    check("requests without a login (a browser's first ones) start no backoff: the login right after them is answered",
          st_n1 == 401 and st_n2 == 401 and st_ok == 200, (st_n1, st_n2, st_ok))
    n_auth, n_back = refused("auth", "127.0.0.66", "prom:scrape-pw"), refused("backoff", "127.0.0.66", "prom:scrape-pw")
    check(f"failed logins and refusals in a backoff are counted (auth {n_auth}, backoff {n_back})",
          n_auth == 8 and n_back is not None and n_back >= 2, (n_auth, n_back))
    rc, out, er = ctl("stats", "0")
    check("titerctl needs no password (the control socket keeps its peer check)", rc == 0 and json.loads(out)["version"])
    # reload: the users file is read again; a broken one is refused and the logins in use stay
    open(USERS, "w").write("prom:new-pw\n")
    rc = ctl("reload")[0]
    st_old = hreq("/metrics", "127.0.0.67", auth="prom:scrape-pw")[0]
    st_new = hreq("/metrics", "127.0.0.68", auth="prom:new-pw")[0]
    check("a reload reads admin_users again: the old password gets 401, the new one the metrics",
          rc == 0 and st_old == 401 and st_new == 200, (rc, st_old, st_new))
    open(USERS, "w").write("no colon here\n")
    rc, out, er = ctl("reload")
    st_new = hreq("/metrics", "127.0.0.69", auth="prom:new-pw")[0]
    check("a reload with a broken admin_users is refused with file and line; the logins in use stay",
          rc == 1 and f"{USERS}:1: expected user:password" in er and st_new == 200, (rc, er, st_new))
    stop(t)
    open(USERS, "w").write("prom:new-pw\n")
    open(os.path.join(work, "t11.conf"), "w").write(
        open(os.path.join(work, "t9.conf")).read().replace("admin 127.0.0.1:9680", "admin 10.1.0.1:9680"))
    n_err0 = len(err_text())
    t = start_titer("t11.conf")
    stop(t)
    check("admin_users on an address that is not loopback: warned that logins and statistics cross the network "
          "unencrypted", "admin 10.1.0.1:9680 is not a loopback address: logins and statistics cross the network "
          "unencrypted (HTTP)" in err_text()[n_err0:], err_text()[n_err0:][-300:])
open(os.path.join(work, "t10.conf"), "w").write(f"listen 10.1.0.1:9600 reverse name=h\nadmin_users {USERS}\nrules {RULES}\n")
r = subprocess.run([TITER, "-t", "-c", os.path.join(work, "t10.conf")], capture_output=True, text=True, timeout=10)
check("admin_users without admin is refused (titer -t)",
      r.returncode != 0 and "admin_users without admin: no HTTP endpoint to log in to" in r.stderr, (r.returncode, r.stderr))

# ---- run 4: titerctl lists, list add and list del: host patterns added at run time to the lists of titer.conf ----
LISTF, LRULES = os.path.join(work, "blocked.list"), os.path.join(work, "lists.rules")
open(LISTF, "w").write("own.example\n")
redis("SADD", "titer:rads", "rset.example")
open(LRULES, "w").write("hostlist blocked -> deny\nhostlist rads -> deny\n* -> upstream 10.2.0.2:80\n")
open(os.path.join(work, "t12.conf"), "w").write(
    f"listen 10.1.0.1:9600 reverse name=h\nadmin_socket {CTL}\nrules {LRULES}\nlist blocked {LISTF} format plain\n"
    f"list rads redis://:{PW}@10.2.0.2:6379/2/titer:rads format plain\nworkers 2\nhealth_check off\n"
    "source_timeout 500ms\n")
t = start_titer("t12.conf")
before = [get(h) for h in ("own.example", "rset.example", "a.l.example", "l.example")]
rc, out, er = ctl("list", "add", "blocked", "*.l.example")
check("titerctl list add: a pattern added to a list of titer.conf is used at once (a.l.example denied, l.example "
      "and the other hosts as before)",
      before == [None, None, "HTTP/1.1 200 OK", "HTTP/1.1 200 OK"] and (rc, out) == (0, "added\n") and
      get("a.l.example") is None and get("l.example") == "HTTP/1.1 200 OK", (before, rc, out, er))
r_none = ctl("list", "add", "nope", "x.example")
r_bad = ctl("list", "add", "blocked", "a/b")
r_twice = ctl("list", "add", "blocked", "*.l.example")
check("list add to a list titer.conf does not name, of a pattern that is not one, or of one added already: refused "
      "(exit 1, the reason)",
      r_none[0] == 1 and "no list of that name" in r_none[2] and r_bad[0] == 1 and "not added" in r_bad[2] and
      r_twice[0] == 1 and "not added" in r_twice[2], (r_none, r_bad, r_twice))
rc, out, er = ctl("list", "add", "rads", "radd.example")
rc2, shown, er2 = ctl("lists")
check("titerctl lists: each list's source (the Redis URL without its password), its format and the entries added",
      rc == 0 and rc2 == 0 and f"list blocked {LISTF} format plain: 1 entry added with list add\n  *.l.example\n" in shown
      and "list rads redis://10.2.0.2:6379/2/titer:rads format plain: 1 entry added with list add\n  radd.example\n"
      in shown and PW not in shown, (rc, er, shown, er2))
open(LISTF + ".new", "w").write("own.example\nown2.example\n")
os.rename(LISTF + ".new", LISTF)
d1, v1 = wait_for(lambda: get("own2.example"), None)
redis("SADD", "titer:rads", "rset2.example")
rc, out, er = ctl("reload")
check("added entries stay when the list's own file and Redis set change and titer reloads",
      v1 is None and rc == 0 and get("rset2.example") is None and get("a.l.example") is None and
      get("radd.example") is None and "*.l.example" in ctl("lists")[1], (d1, v1, rc, er, ctl("lists")[1]))
r_own = ctl("list", "del", "blocked", "own.example")
rc, out, er = ctl("list", "del", "blocked", "*.l.example")
check("titerctl list del: only an added entry is removed (an entry of the list's own file refused); the host is "
      "allowed again at once",
      r_own[0] == 1 and "not removed" in r_own[2] and get("own.example") is None and (rc, out) == (0, "removed\n") and
      get("a.l.example") == "HTTP/1.1 200 OK" and "*.l.example" not in ctl("lists")[1], (r_own, rc, out, er))
stop(t)

# ---- run 3: titer as an unprivileged user: root and that user may use the socket, others not ---------
if os.environ.get("TITER_MORE_IDS"):
    d3 = tempfile.mkdtemp(prefix="titer-user-", dir="/tmp")
    atexit.register(shutil.rmtree, d3, ignore_errors=True)
    os.chmod(d3, 0o755)
    shutil.copy(TITER, os.path.join(d3, "titer"))
    sock3 = os.path.join(d3, "ctl.sock")
    open(os.path.join(d3, "t3.conf"), "w").write(f"listen 10.1.0.1:9602 reverse name=u\nadmin_socket {sock3}\n")
    os.chown(d3, 1000, 1000)
    t3 = lab.start(None, *netlab.as_user(1000), os.path.join(d3, "titer"),
                   "-c", os.path.join(d3, "t3.conf"), stderr=open(ERR, "a"))
    wait_for(lambda: os.path.exists(sock3), True)

    def ctl3(user):
        cmd = [titerctl, "-s", sock3, "stats", "0"]
        if user:
            cmd = netlab.as_user(user) + cmd
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).returncode
    os.chmod(sock3, 0o666)                            # only the peer check decides here
    check("titer running as uid 1000: root and uid 1000 may use the control socket, uid 1001 may not",
          ctl3(None) == 0 and ctl3(1000) == 0 and ctl3(1001) == 1, (ctl3(None), ctl3(1000), ctl3(1001)))
    stop(t3)
else:
    skip("titer as an unprivileged user and the control socket", "no newuidmap or /etc/subuid range for a second user")
lab.close()
print(f"{os.path.relpath(__file__)}: {passed}/{passed + failed} checks passed" + (f", {skipped} skipped" if skipped else ""))
sys.exit(1 if failed else 0)
