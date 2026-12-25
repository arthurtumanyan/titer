#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The Grafana dashboard end to end: titer (built with the features the dashboard shows) in unprivileged network namespaces,
Prometheus scraping its admin endpoint every second with a login, Grafana provisioned with the files of
packaging/monitoring (the data source pointed at this Prometheus), and traffic of every kind the dashboard
shows: HTTP proxy requests, denied hosts (some denied once before the dashboard's range begins), a
refused loop, an upstream list with an address that is down, QUIC datagrams, DNS queries (blocked and
forwarded to a server that is not there), deny events, accounting pushes to Redis, a failed admin login and
forwarded traffic past titer dropped by firewall_forward deny (drop messages lost while titer is stopped).

Every panel of the dashboard is then read through Grafana's query API (/api/ds/query, as the browser
does) for the time since the traffic began, and compared with titer's own /metrics:
- counters (per-second panels): the series Grafana shows above zero are exactly those whose counter grew
  in titer, by the panel's legend;
- gauges and stats: Grafana's last value is titer's value;
- the host bar charts (table queries, a row per host): each host with what it gained in the range (a host first counted inside the range
  with its whole count), as titer counted it.
A panel this test has no check for fails the test, and so does a panel that shows nothing where titer
counted something (in the "Top denied hosts" panel: a host denied earlier than an hour ago, a host first
denied inside the range).

Prometheus and Grafana: the binaries of the images packaging/monitoring uses, extracted once into
~/.cache/titer/monitoring by `make monitoring-tools` (TITER_MONITORING_DIR); skipped (77) without them.
usage: tests/integ/test_dashboard.py [path/to/titer]     (exit 77 = skipped)
proves: F-DASHBOARD F-LOG-METRICS
"""
import atexit, base64, json, math, os, re, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402
from quicinit import HELLO, crypto, initial  # noqa: E402

netlab.reexec_in_namespace()
os.umask(0o022)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if a != "--quick"]
TITER = os.path.abspath(args[0] if args else os.path.join(ROOT, "titer"))
MON = os.environ.get("TITER_MONITORING_DIR") or os.path.expanduser("~/.cache/titer/monitoring")
PROM, GRAFANA = os.path.join(MON, "prometheus"), os.path.join(MON, "grafana")
FEATURES = subprocess.run([TITER, "-V"], capture_output=True, text=True).stdout.split("features:", 1)[-1].split()
NEED = ("dns", "quic", "httpproxy", "socks", "balance", "account", "events", "admin", "firewall")
if any(f not in FEATURES for f in NEED):
    print("SKIP: titer was built without " + ", ".join(f for f in NEED if f not in FEATURES))
    sys.exit(77)
if not (os.access(PROM, os.X_OK) and os.access(os.path.join(GRAFANA, "bin", "grafana"), os.X_OK)):
    print(f"SKIP: no Prometheus and Grafana in {MON} (make monitoring-tools)")
    sys.exit(77)
work = tempfile.mkdtemp(prefix="titer-integ-", dir=os.environ.get("TITER_TEST_TMP") or None)
atexit.register(shutil.rmtree, work, ignore_errors=True)
passed = failed = 0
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
        print(f"FAIL {name} [{dt:.1f}s] {str(detail)[:1500]}", flush=True)
        if os.environ.get("TITER_FAIL_FAST"):
            sys.exit(1)


def wait_for(cond, bound, step=0.1):
    end = time.monotonic() + bound
    while not (v := cond()):
        if time.monotonic() > end:
            return v
        time.sleep(step)
    return v


def P(name):
    return os.path.join(work, name)


# ---- certificates --------------------------------------------------------------------------------
def ossl(*a):
    netlab.sh("openssl", *a, cwd=work)


def make_ca(name, cn):
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key")
    os.chmod(P(f"{name}.key"), 0o600)
    ossl("req", "-new", "-x509", "-key", f"{name}.key", "-out", f"{name}.pem", "-days", "3", "-subj", f"/CN={cn}",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")


make_ca("oca", "titer test origin CA")
ossl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "origin.key",
     "-out", "origin.csr", "-subj", "/CN=origin.test")
open(P("origin.ext"), "w").write("subjectAltName=DNS:origin.test,DNS:www.youtube.com\nbasicConstraints=CA:FALSE\n")
ossl("x509", "-req", "-sha256", "-in", "origin.csr", "-CA", "oca.pem", "-CAkey", "oca.key", "-CAcreateserial", "-days", "2",
     "-extfile", "origin.ext", "-out", "origin.crt")

# ---- servers -----------------------------------------------------------------------------------------
lab = netlab.Lab("")
srv = lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "server.py"), P("origin.crt"), P("origin.key"),
                P("server.log"), stdout=subprocess.PIPE, text=True)
assert srv.stdout.readline().strip() == "ready"
RPW = "redis-pw"
lab.start(lab.server, sys.executable, "-I", os.path.join(HERE, "fakeredis.py"), "10.2.0.2", "6379", RPW,
          P("redis.log"))
netlab.wait_port(lab.server, "10.2.0.2", 6379)
lab.start(lab.server, sys.executable, "-I", "-c", "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
          "s.bind(('10.2.0.2',5300))\nwhile True:\n d,a=s.recvfrom(65536)\n s.sendto(b'echo:'+d,a)")

# ---- titer -------------------------------------------------------------------------------------------
EVSOCK = P("ev.sock")
evs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
evs.bind(EVSOCK)
evs.settimeout(0.2)
APW = "prom-pw-1234567890"
open(P("admin.users"), "w").write(f"prometheus:{APW}\n")
open(P("proxy.users"), "w").write("dash:pw-dash-1\n")         # a login: the per-login panels
os.chmod(P("proxy.users"), 0o600)
os.chmod(P("admin.users"), 0o600)
RULES = ("host denied.test,denied2.test -> deny\n"
         "listener lb -> upstream 10.2.0.2:80,10.2.0.3:81 lb rr\n"
         "listener q -> upstream 10.2.0.2:5300\n")
open(P("rules.conf"), "w").write(RULES)
open(P("titer.conf"), "w").write(
    f"listen 10.1.0.1:3910 proxy name=px\nproxy_users {P('proxy.users')}\nlisten 10.1.0.1:8080 reverse name=lb\n"
    "listen 10.1.0.1:299 quic name=q\nlisten 10.1.0.1:5353 dns name=dns\ndns_upstream 10.2.0.2:5399\n"
    "listen 10.1.0.1:1080 socks name=sk\n"
    f"rules {P('rules.conf')}\ndefault allow\naccess_log {P('access.log')}\nworkers 2\n"
    f"admin 127.0.0.1:9681\nadmin_users {P('admin.users')}\naccount_max 1000\n"
    f"account_redis redis://:{RPW}@10.2.0.2:6379/2/titer:acct\naccount_interval 1s\nevents unix:{EVSOCK}\n"
    "hello_timeout 1s\n")
# firewall_forward deny: forwarded traffic of the client that titer does not take is dropped and counted (the panel
# "Forwarded traffic dropped"); the client sends nothing else past the router
open(P("titer.conf"), "a").write("firewall yes\nfirewall_forward deny\nfirewall_interfaces c0\n")
r = subprocess.run([TITER, "-t", "-c", P("titer.conf")], capture_output=True, text=True)
check("the test's configuration passes titer -t", r.returncode == 0, r.stdout + r.stderr)
# the table titer system show prints for it, loaded as it stands (titer system apply itself, with its routes and
# its journal: tests/integ/test_fw_forward.py)
r = subprocess.run([TITER, "system", "show", "-c", P("titer.conf")], capture_output=True, text=True)
_m = re.search(r"^nft -f - <<'EOF'\n(.*?)^EOF$", r.stdout, re.S | re.M)
_n = subprocess.run(["nft", "-f", "-"], input=_m.group(1), capture_output=True, text=True) if _m else None
check("the table of firewall_forward deny (titer system show) is loaded", _n is not None and _n.returncode == 0,
      (r.stdout + r.stderr)[-1500:] + (_n.stderr if _n else ""))
titer = lab.start(None, TITER, "-c", P("titer.conf"), stderr=open(P("titer.err"), "w"))
try:
    netlab.wait_port(None, "10.1.0.1", 3910)
except RuntimeError:
    check("titer starts", False, open(P("titer.err"), errors="replace").read()[-2000:])
    raise
AUTH = "Basic " + base64.b64encode(f"prometheus:{APW}".encode()).decode()
check("titer binds the NFLOG group of the drops of firewall_forward deny",
      wait_for(lambda: "the drops are counted" in open(P("titer.err"), errors="replace").read(), 10),
      open(P("titer.err"), errors="replace").read()[-1500:])


def titer_metrics():
    """titer's /metrics as {family: [(labels, value)]}; None while the endpoint refuses (429)"""
    try:
        req = urllib.request.Request("http://127.0.0.1:9681/metrics", headers={"Authorization": AUTH})
        text = urllib.request.urlopen(req, timeout=5).read().decode()
    except urllib.error.HTTPError:
        return None
    fams = {}
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        m = re.match(r'^([a-z_0-9]+)(?:\{(.*)\})? (\S+)$', line)
        labels = dict(re.findall(r'([a-z_]+)="((?:[^"\\]|\\.)*)"', m.group(2) or ""))
        labels.update(instance="lab", job="titer")      # as Prometheus labels the samples
        fams.setdefault(m.group(1), []).append((labels, float(m.group(3))))
    return fams


def metrics_settled():
    """two reads of /metrics a render apart (it is rendered at most once a second)"""
    time.sleep(1.1)
    return wait_for(titer_metrics, 10, 0.3)


# ---- Prometheus and Grafana --------------------------------------------------------------------------
open(P("prom.pw"), "w").write(APW)
open(P("prometheus.yml"), "w").write(
    "global:\n  scrape_interval: 1s\nscrape_configs:\n  - job_name: titer\n    static_configs:\n"
    "      - targets: ['127.0.0.1:9681']\n        labels:\n          instance: lab\n"
    f"    basic_auth:\n      username: prometheus\n      password_file: {P('prom.pw')}\n")
lab.start(None, PROM, f"--config.file={P('prometheus.yml')}", f"--storage.tsdb.path={P('tsdb')}",
          "--web.listen-address=127.0.0.1:9690", stdout=subprocess.DEVNULL, stderr=open(P("prom.log"), "w"))
os.makedirs(P("gprov/datasources"))
os.makedirs(P("gprov/dashboards"))
ds = open(os.path.join(ROOT, "packaging/monitoring/grafana/provisioning/datasources/prometheus.yml")).read()
check("the provisioned data source is the Prometheus of packaging/monitoring", "url: http://127.0.0.1:9090" in ds, ds)
open(P("gprov/datasources/prometheus.yml"), "w").write(ds.replace("127.0.0.1:9090", "127.0.0.1:9690"))
dp = open(os.path.join(ROOT, "packaging/monitoring/grafana/provisioning/dashboards/titer.yml")).read()
# titer.json alone, as a package installs it: the directory of the tree also holds titer-free.json with the same
# uid, and Grafana took either of the two (the free one on some checkouts: its panels only were checked)
os.makedirs(P("dashboards"))
shutil.copyfile(os.path.join(ROOT, "packaging/monitoring/grafana/dashboards/titer.json"), P("dashboards/titer.json"))
open(P("gprov/dashboards/titer.yml"), "w").write(dp.replace("/var/lib/grafana/dashboards", P("dashboards")))
GPW = "grafana-pw"
genv = dict(os.environ, GF_PATHS_DATA=P("gdata"), GF_PATHS_PROVISIONING=P("gprov"), GF_PATHS_LOGS=work,
            GF_SERVER_HTTP_ADDR="127.0.0.1", GF_SERVER_HTTP_PORT="3690", GF_SECURITY_ADMIN_PASSWORD=GPW,
            GF_ANALYTICS_REPORTING_ENABLED="false", GF_ANALYTICS_CHECK_FOR_UPDATES="false",
            GF_PLUGINS_PREINSTALL_DISABLED="true", GF_NEWS_NEWS_FEED_ENABLED="false")
lab.start(None, os.path.join(GRAFANA, "bin", "grafana"), "server", f"--homepath={GRAFANA}", env=genv,
          stdout=open(P("grafana.out"), "w"), stderr=subprocess.STDOUT)
GAUTH = "Basic " + base64.b64encode(f"admin:{GPW}".encode()).decode()


def grafana(path, body=None):
    req = urllib.request.Request("http://127.0.0.1:3690" + path, json.dumps(body).encode() if body else None,
                                 {"Authorization": GAUTH, "Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=20))
    except (urllib.error.URLError, ConnectionError, ValueError):
        return None


def prom(expr):
    u = "http://127.0.0.1:9690/api/v1/query?" + urllib.parse.urlencode({"query": expr})
    try:
        return json.load(urllib.request.urlopen(u, timeout=5))["data"]["result"]
    except (urllib.error.URLError, ConnectionError, ValueError, KeyError):
        return None


dash = wait_for(lambda: grafana("/api/dashboards/uid/titer"), 90, 0.5)
WANT_PANELS = len(json.load(open(P("dashboards/titer.json")))["panels"])
check("Grafana provisions the titer dashboard from packaging/monitoring (titer.json, all %d panels)" % WANT_PANELS,
      dash and dash["dashboard"]["uid"] == "titer" and len(dash["dashboard"]["panels"]) == WANT_PANELS,
      open(P("grafana.out")).read()[-2000:])
check("Prometheus scrapes titer's /metrics with the login", wait_for(lambda: prom('up{job="titer"} == 1'), 30),
      open(P("prom.log")).read()[-1500:])


def fam_of(expr):
    m = re.search(r"\b(titer_[a-z0-9_]+)(\{[^}]*\})?", expr)
    return m.group(1), dict((k, (op, v)) for k, op, v in re.findall(r'([a-z_]+)(!?=)"([^"]*)"', m.group(2) or ""))


def legend_of(legend, labels):
    return re.sub(r"\{\{\s*([a-z_]+)\s*\}\}", lambda m: labels.get(m.group(1), ""), legend).strip()


def by_legend(snap, fam, sel, legend):
    out = {}
    for labels, v in (snap or {}).get(fam, []):
        if all((labels.get(k, "") == val) == (op == "=") for k, (op, val) in sel.items()):
            k = legend_of(legend, labels)
            out[k] = out.get(k, 0) + v
    return out


PXL = "http://dash:pw-dash-1@10.1.0.1:3910"


def curl(*a, timeout=10):
    r = lab.client.run("curl", "-sS", "--max-time", str(timeout), *a, check=False, timeout=timeout + 5)
    return r.returncode, r.stdout, r.stderr


# the per-second panels count a series that began inside their minute only once Prometheus has read titer
# for a minute (else every count since titer started would show as a burst): the traffic waits for that
check("Prometheus has read titer for a minute", wait_for(lambda: prom('up{job="titer"} offset 1m'), 90, 1))
# before the range: one denial of denied.test, so that its series exists when the range begins
curl("-x", PXL, "http://denied.test/")
B = metrics_settled()
wait_for(lambda: prom('titer_host_denied_total{host="denied.test"} == 1'), 20)
time.sleep(2)                                   # Prometheus holds B as the value at the range's start
T0 = time.time()
time.sleep(1)

# ---- traffic -----------------------------------------------------------------------------------------
# past titer (firewall_forward deny): a TCP connection to 10.2.0.2:8081 (reset) and datagrams to 10.2.0.2:9, counted
# per protocol and port; then datagrams of 512 bytes for 15 s while titer is stopped (SIGSTOP): the messages of some
# 16000 drops (the log rule's burst of 1000 and 1000 a second; 128 bytes of each packet copied, the kernel batching
# them) overflow its NFLOG socket (2 MiB, which held 7000 of them in a trial) and the kernel drops the rest, which
# titer counts once it reads again (titer_forward_drop_log_lost_total)
FWD = r'''
import socket, sys, time
try:
    socket.create_connection(("10.2.0.2", 8081), timeout=3).close()
except OSError:
    pass
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.monotonic() + float(sys.argv[1])
n = 0
while n < 3 or time.monotonic() < end:
    try:
        u.sendto(b"past titer".ljust(512, b"."), ("10.2.0.2", 9))
    except OSError:
        pass
    n += 1
    time.sleep(0.0002)
'''
lab.client.run(sys.executable, "-I", "-c", FWD, "0", check=False)
os.kill(titer.pid, signal.SIGSTOP)
try:
    lab.client.run(sys.executable, "-I", "-c", FWD, "15", check=False, timeout=40)
finally:
    os.kill(titer.pid, signal.SIGCONT)


def fw_counted():
    """titer's drops of firewall_forward deny: (tcp/8081, udp/9, lost)"""
    m = titer_metrics() or {}
    n = lambda f, **lb: sum(v for x, v in m.get(f) or [] if all(x.get(k) == y for k, y in lb.items()))  # noqa: E731
    return (n("titer_forward_dropped_total", proto="tcp", port="8081"), n("titer_forward_dropped_total", proto="udp",
            port="9"), n("titer_forward_drop_log_lost_total"))


_fw = wait_for(lambda: (c := fw_counted())[0] >= 1 and c[1] >= 3 and c[2] >= 1 and c, 15, 0.5)
check("drops past titer counted per port (tcp/8081, udp/9) and the messages the kernel dropped while titer was stopped",
      _fw, fw_counted())
for _ in range(3):
    curl("-x", PXL, "http://10.2.0.2/hello")         # allowed, bytes for host 10.2.0.2
curl("-x", PXL, "http://denied.test/")
curl("-x", PXL, "http://denied.test/x")
curl("-x", PXL, "http://denied2.test/")
curl("-x", PXL, "http://10.1.0.1:3910/")             # to titer itself: refused, loop
for _ in range(2):                                   # SOCKS5 with the login: counted as version 5
    curl("-x", "socks5h://dash:pw-dash-1@10.1.0.1:1080", "http://10.2.0.2/hello")
curl("--socks4a", "10.1.0.1:1080", "http://10.2.0.2/hello")   # SOCKS 4 with logins needed: refused, not counted
for _ in range(4):
    curl("http://10.1.0.1:8080/hello")                                  # an upstream list, one address down
# QUIC and plain UDP from the client to the quic listener, relayed to the server's UDP echo; a third flow's
# hello never arrives whole (it ends at hello_timeout)
UDP = """import socket, sys
for i, h in enumerate(sys.argv[1:]):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('10.1.0.2', 41000 + i))
    s.settimeout(2)
    s.sendto(bytes.fromhex(h), ('10.1.0.1', 299))
    try:
        s.recv(65536)
    except OSError:
        pass
"""
lab.client.run(sys.executable, "-I", "-c", UDP, initial(bytes(range(1, 9)), 0, crypto(0, HELLO)).hex(),
               b"plain udp".hex(), initial(bytes(range(9, 17)), 0, crypto(0, HELLO[:100])).hex(), check=False)


def dns_query(name, qid):
    w = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + w + struct.pack(">HH", 1, 1), ("10.1.0.1", 5353))
    try:
        s.recv(512)
    except OSError:
        pass
    s.close()


dns_query("denied.test", 1)                                             # blocked
dns_query("www.example.com", 2)                                         # forwarded to a server that is not there


# a failed admin login, from another loopback address than Prometheus's
s = socket.create_connection(("127.0.0.1", 9681), source_address=("127.0.0.2", 0))
s.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\nAuthorization: Basic " + base64.b64encode(b"prometheus:wrong") +
          b"\r\nConnection: close\r\n\r\n")
s.settimeout(5)
check("a wrong admin login is refused", s.recv(64).startswith(b"HTTP/1.0 401"))
s.close()
# held open while the dashboard is read: a CONNECT tunnel
tun = socket.create_connection(("10.1.0.1", 3910))
tun.sendall(b"CONNECT 10.2.0.2:8000 HTTP/1.1\r\nHost: 10.2.0.2:8000\r\nProxy-Authorization: Basic ZGFzaDpwdy1kYXNoLTE=\r\n\r\n")
tun.settimeout(5)
tun.recv(256)
# bytes count while a connection lasts (they were counted only at its end: a long download showed no
# throughput until it ended)
m0 = metrics_settled()
tun.sendall(b"x" * 262144)
time.sleep(0.5)
m1 = metrics_settled()
grown = by_legend(m1, "titer_bytes_total", {"proto": ("=", "")}, "{{direction}}").get("up", 0) - \
    by_legend(m0, "titer_bytes_total", {"proto": ("=", "")}, "{{direction}}").get("up", 0)
check("titer_bytes_total grows while the connection is open (256 KiB through a CONNECT tunnel not closed)",
      grown >= 262144, grown)
time.sleep(1.2)                                 # accounting takes an open connection's bytes once a second
tun.sendall(b"y")
time.sleep(0.3)
m2 = metrics_settled()
# a CONNECT to an address whose bytes are neither TLS nor HTTP names no host: its row is that address (10.2.0.2),
# while it lasts and when it ends (the row is fixed when the connection first counts)
hb = by_legend(m2, "titer_host_up_bytes_total", {"host": ("=", "10.2.0.2")}, "x").get("x", 0) - \
    by_legend(m0, "titer_host_up_bytes_total", {"host": ("=", "10.2.0.2")}, "x").get("x", 0)
check("the host's bytes are counted while its connection is open (the accounting of an open connection)", hb >= 262144,
      (hb, (m2 or {}).get("titer_host_up_bytes_total")))
events = 0
while True:
    try:
        evs.recv(65536)
        events += 1
    except OSError:
        break
check("deny events reached the unix sink", events >= 1, events)

# ---- the dashboard against titer's counters ----------------------------------------------------------
time.sleep(3)                                   # account pushes, retries, scrapes
A = metrics_settled()
wait_for(lambda: (x := prom("titer_connections_accepted_total")) and
         float(x[0]["value"][1]) >= sum(v for _, v in A["titer_connections_accepted_total"]), 20)
time.sleep(2)
T1 = time.time()


def panel_series(p, start, end):
    """the panel's series as Grafana returns them: {display name: [values]}"""
    qs = [dict(t, datasource={"type": "prometheus", "uid": "prometheus"}, intervalMs=1000, maxDataPoints=2000)
          for t in p["targets"]]
    res = grafana("/api/ds/query", {"from": str(int(start * 1000)), "to": str(int(end * 1000)), "queries": qs})
    out, errors = {}, []
    for ref, rr in (res or {}).get("results", {}).items():
        if rr.get("error"):
            errors.append(rr["error"])
        for f in rr.get("frames", []):
            if not f["data"]["values"]:
                continue
            fields = f["schema"]["fields"]
            labels = [i for i, fl in enumerate(fields[:-1]) if fl.get("type") == "string"]
            if labels:                          # a table (the bar charts): a row per label value, the value last
                for row, v in enumerate(f["data"]["values"][-1]):
                    if v is not None:
                        name = " ".join(str(f["data"]["values"][i][row]) for i in labels)
                        out.setdefault((ref, name), []).append(v)
                continue
            vf = fields[-1]
            name = vf.get("config", {}).get("displayNameFromDS") or vf.get("name")
            out.setdefault((ref, name), []).extend(x for x in f["data"]["values"][-1] if x is not None)
    return out, errors if res else ["no answer"]


def values(series, ref):
    return {n: v for (r, n), v in series.items() if r == ref}


panels = [p for p in dash["dashboard"]["panels"] if p["type"] != "row"]
checked = set()
for p in panels:
    series, errors = panel_series(p, T0, T1)
    problems = list(errors)
    for t in p["targets"]:
        got = values(series, t["refId"])
        e = t["expr"]
        if e.startswith("up{"):
            if [max(v) for v in got.values()] != [1]:
                problems.append(f"{t['refId']}: up is {got}")
            continue
        fam, sel = fam_of(e)
        now = by_legend(A, fam, sel, t["legendFormat"])
        if p["type"] == "barchart":             # what each host gained in the range
            before = by_legend(B, fam, sel, t["legendFormat"])
            if "up_bytes" in fam:
                f2, s2 = fam_of(e.split(" + ", 1)[1])
                now2, before2 = by_legend(A, f2, s2, "{{host}}"), by_legend(B, f2, s2, "{{host}}")
                now = {h: now.get(h, 0) + now2.get(h, 0) for h in set(now) | set(now2)}
                before = {h: before.get(h, 0) + before2.get(h, 0) for h in set(before) | set(before2)}
            want = {h: v - before.get(h, 0) for h, v in now.items() if v - before.get(h, 0) > 0}
            have = {n: round(v[-1]) for n, v in got.items() if v}
            want = {h: round(v) for h, v in want.items()}
            # a series that existed before the range and grew in it is shown as increase(), which Prometheus
            # extrapolates to the range's edges (up to half a scrape interval each, never less than the samples'
            # difference): up to 5 % more, rounded; a series new in the range is shown with its whole value, exactly
            grown = {h for h in want if h in before}
            same = lambda h, v: (want.get(h) == v or (h in grown and want.get(h) is not None and  # noqa: E731
                                                       want[h] <= v <= math.ceil(want[h] * 1.05)))
            k = int(re.match(r"topk\((\d+),", e).group(1)) if e.startswith("topk(") else len(want)
            if len(want) > k:                   # topk: the k largest; of those tied with the k-th any may be shown
                kth = sorted(want.values(), reverse=True)[k - 1]
                ok = (len(have) == k and all(same(h, v) for h, v in have.items())
                      and all(h in have for h, v in want.items() if v > kth))
            else:
                ok = set(have) == set(want) and all(same(h, v) for h, v in have.items())
            if not ok:
                problems.append(f"shown {have}, titer counted {want}")
            if not want:
                problems.append("titer counted nothing for this panel: the test does not exercise it")
        elif fam.endswith("_total"):            # per second: the series above zero, by legend
            before = by_legend(B, fam, sel, t["legendFormat"])
            grew = {k for k, v in now.items() if v > before.get(k, 0)}
            shown = {n for n, v in got.items() if v and max(v) > 0}
            if shown != grew:
                problems.append(f"{t['refId']} {fam}: shown above zero {sorted(shown)}, grew in titer {sorted(grew)}")
            if not grew:
                problems.append(f"{t['refId']} {fam}: nothing grew in titer: the test does not exercise it")
        else:                                   # gauges: the last value
            want = now if "vector(0)" not in e else {t["legendFormat"]: sum(now.values())}
            if e.rstrip().endswith("== 1"):     # a filter: the series that are 1 now
                want = {k: v for k, v in want.items() if v == 1}
                if not want:
                    problems.append(f"{t['refId']} {fam}: no series is 1 in titer")
            have = {n: v[-1] for n, v in got.items() if v}
            tol = 30 if fam == "titer_uptime_seconds" else 0
            if re.match(r"^\(\w+ - time\(\)\) / 86400\b", e):   # days left: the panel's arithmetic, at the range's end
                want = {k: (v - T1) / 86400 for k, v in want.items()}
                tol = 60 / 86400
            if p["type"] == "stat" and fam == "titer_build_info":
                ok = set(have) == set(want)
            else:
                ok = set(have) == set(want) and all(abs(have[k] - want[k]) <= tol for k in want)
            if not ok:
                problems.append(f"{t['refId']} {fam}: shown {have}, titer has {want}")
    if problems and "quic" in e:
        problems.append([l for l in open(P("access.log")).read().splitlines() if " q " in l][-5:])
    check(f"panel '{p['title']}' shows what titer counted", not problems, problems)
    checked.add(p["id"])
check("every panel of the dashboard was checked", checked == {p["id"] for p in panels})

# the gauges seen above are not all zero: the held connections count
check("the held CONNECT tunnel is counted (the gauges are not checked against zeros only)",
      sum(v for _, v in A["titer_connections_active"]) >= 1, A["titer_connections_active"])
tun.close()

# the panel that used to stay empty: denied.test denied before the range and twice inside it
top = [p for p in panels if p["title"] == "Top denied hosts"][0]
s, _ = panel_series(top, T0, T1)
check("Top denied hosts: denied.test with the 2 denials of the range (3 in all), denied2.test with 1",
      {n: round(v[-1]) for (_, n), v in s.items()} == {"denied.test": 2, "denied2.test": 1}, s)
s, _ = panel_series(top, T0 - 3600, T1)
check("Top denied hosts over a range that begins before Prometheus did: the whole counts since titer started",
      {n: round(v[-1]) for (_, n), v in s.items()} == {"denied.test": 3, "denied2.test": 1}, s)

titer.terminate()
titer.wait(10)
evs.close()
print(f"{os.path.basename(__file__)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
