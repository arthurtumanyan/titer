#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The units the handbook writes, run under a real systemd: a debian:13 container with systemd as PID 1
(--privileged, as `make docker-test` runs the packages' units), titer installed from the build given with
`make install-systemd` (titer.service and titer@.service as shipped) and the user of packaging/systemd/titer.sysusers.

From the chapters' own blocks: the classifier service of chapter 14 (its script and its unit as written, the socket in
its own RuntimeDirectory): titer, as titer.service runs it, reaches it before and after `systemctl restart titer`
(a rule `bind classifier` takes the address the classifier names: 127.0.0.2, which a local server reports back);
the PAC service of chapter 4 (DynamicUser=); the fetcher of chapter 12 (its script, service and timer; the feeds'
URLs pointed at a local server): the timer enabled, the service run, a failed download leaving the old file and
the unit failed; the maintenance drain of chapter 16 (its runtime drop-in with Restart=no: titer stays down after
`titerctl drain`, and is started again afterwards); and the Undo blocks of chapters 4, 12 and 14, after which no
unit, file or socket of them is left. `systemctl kill --kill-whom=main` (chapter 16) is tried on this systemd and
on rockylinux:8's (systemd 239, which spells it `--kill-who`).

usage: tests/integ/test_units_systemd.py [path/to/titer]   (exit 77: no docker or image; the packages come from
                                                           the network)
proves: F-HANDBOOK
"""
import os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
HB = os.path.join(ROOT, "docs", "handbook")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-2500:]}", flush=True)


def sh(*cmd, timeout=600, **kw):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "(timed out)")


if not shutil.which("docker") or any(sh("docker", "image", "inspect", i).returncode for i in ("debian:13", "rockylinux:8")):
    print("SKIP: docker and the images debian:13, rockylinux:8 are needed")
    sys.exit(77)


def blocks(ch, pred):
    text = open(os.path.join(HB, ch)).read()
    return [m.group(2) for m in re.finditer(r"^```([^\n]*)\n(.*?)^```", text, re.M | re.S) if pred(m.group(1), m.group(2))]


W = tempfile.mkdtemp(prefix="titer-units-")
os.chmod(W, 0o755)
NAME = f"titer-units-{os.getpid()}"


def boot(name, image, prep):
    sh("docker", "run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--name", name, "--privileged", "--cgroupns=private", "--tmpfs", "/run:size=256m", "--tmpfs",
       "/run/lock:size=16m", "--tmpfs", "/tmp:size=512m", "-e", "container=docker", "-v", f"{ROOT}/packaging/container-init/systemd-masks:/etc/systemd/system.control:ro", "-v", f"{W}:/w:ro", image, "sh", "-c", prep)
    end = time.time() + 300
    while time.time() < end:
        r = sh("docker", "exec", name, "sh", "-c", 'test "$(cat /proc/1/comm)" = systemd && s=$(systemctl '
               'is-system-running); test "$s" = running -o "$s" = degraded', timeout=30)
        if r.returncode == 0:
            return True
        time.sleep(1)
    return False


def x(script, name=NAME, timeout=300):
    open(f"{W}/step.sh", "w").write(script)
    os.chmod(f"{W}/step.sh", 0o644)
    return sh("docker", "exec", name, "bash", "-e", "/w/step.sh", timeout=timeout)


try:
    root = os.path.join(W, "root")
    r = sh("make", "-s", "-C", ROOT, "install-systemd", f"DESTDIR={root}", "PREFIX=/usr", timeout=120)
    check("make install-systemd PREFIX=/usr", r.returncode == 0, r.stderr)
    shutil.copy(TITER, f"{W}/titer")
    prep = ("apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq -y install systemd systemd-sysv curl "
            "python3 socat iproute2 ifupdown systemd-resolved procps > /dev/null && exec /lib/systemd/systemd")
    check("debian:13 boots with systemd", boot(NAME, "debian:13", prep), sh("docker", "logs", NAME).stderr[-800:])
    r = x("""install -m 755 /w/titer /usr/sbin/titer && ln -sf titer /usr/sbin/titerctl
cp -r /w/root/usr/lib/systemd /usr/lib/ && cp /w/root/usr/lib/sysusers.d/titer.conf /usr/lib/sysusers.d/
systemd-sysusers
mkdir -p /etc/titer
printf 'listen 127.0.0.1:3910 proxy\\nrules /etc/titer/rules.conf\\ndefault allow\\nadmin_socket /run/titer/titer.sock\\n' > /etc/titer/titer.conf
printf '* -> allow\\n' > /etc/titer/rules.conf
systemctl daemon-reload
systemctl enable --now titer
systemctl is-active titer
""")
    check("the packaged titer.service starts titer", r.stdout.strip().endswith("active"), r.stdout + r.stderr)

    # ---- chapter 14: the classifier service ----------------------------------------------------------
    script = blocks("14-routing.md", lambda i, b: "cat > /usr/local/sbin/titer-classifier" in b)
    unit = blocks("14-routing.md", lambda i, b: "titer-classifier.service <<" in b)
    check("chapter 14 has the classifier's script and unit", len(script) == 1 and len(unit) == 1)
    # the categories of the script name 100.64.0.2 (uplink 2 of the chapter); here a loopback address that the
    # local server reports back
    sc = script[0].replace('UPLINK2 = "100.64.0.2"', 'UPLINK2 = "127.0.0.2"')
    sc = sc.replace('"partner": ("api.partner.example",)', '"partner": ("api.partner.example", "www.example.com")')
    r = x("mkdir -p /usr/local/sbin\n" + "\n".join(l for l in sc.splitlines() if not l.startswith("mkdir -p /etc/titer /var/log"))
          + "\n" + unit[0])
    check("the chapter's classifier unit starts (systemctl enable --now titer-classifier)", r.returncode == 0,
          r.stdout + r.stderr)
    r = x("""cat > /tmp/echo.py <<'EOF'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = (self.client_address[0] + "\\n").encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 8080), H).serve_forever()
EOF
nohup python3 /tmp/echo.py > /dev/null 2>&1 &
cat >> /etc/titer/titer.conf <<'EOF'
classifier /run/titer-classifier/classifier.sock
classifier_ttl 1s
EOF
printf 'host www.example.com -> upstream 127.0.0.1:8080 bind classifier\\n* -> allow\\n' > /etc/titer/rules.conf
systemctl restart titer
for i in $(seq 50); do curl -s -o /dev/null 127.0.0.1:8080 && break; sleep 0.1; done
curl -s -x http://127.0.0.1:3910 http://www.example.com/ip
systemctl restart titer
sleep 1.2
ls /run/titer-classifier
curl -s -x http://127.0.0.1:3910 http://www.example.com/ip
""")
    out = r.stdout.split()
    check("titer.service reaches the classifier's socket: the source address it names (127.0.0.2)",
          out[:1] == ["127.0.0.2"], r.stdout + r.stderr)
    check("after `systemctl restart titer` the socket is still there, and titer still reaches it",
          out[1:] == ["classifier.sock", "127.0.0.2"], r.stdout + r.stderr)
    # the old text's place, /run/titer (titer.service's RuntimeDirectory): gone at a restart of titer
    r = x("""systemctl stop titer-classifier
sed -i 's|/run/titer-classifier/classifier.sock|/run/titer/classifier.sock|; /RuntimeDirectory/d' /etc/systemd/system/titer-classifier.service
systemctl daemon-reload && systemctl start titer-classifier
for i in $(seq 50); do [ -S /run/titer/classifier.sock ] && break; sleep 0.1; done
ls /run/titer/classifier.sock
systemctl restart titer
ls /run/titer/classifier.sock 2>&1 || true
""")
    check("negative control: a socket in /run/titer (the old text) is gone after `systemctl restart titer`",
          r.stdout.count("/run/titer/classifier.sock") == 2 and "No such file" in r.stdout, r.stdout + r.stderr)
    undo = blocks("14-routing.md", lambda i, b: "systemctl disable --now titer-classifier" in b)
    r = x("""systemctl stop titer-classifier
sed -i 's|/run/titer/classifier.sock|/run/titer-classifier/classifier.sock|' /etc/systemd/system/titer-classifier.service
ip() { :; }   # the routing lines of the Undo block: no second uplink here
mkdir -p /etc/systemd/system/titer.service.d && touch /etc/systemd/system/titer.service.d/capabilities.conf
""" + (undo[0] if undo else "false") + """
systemctl is-active titer-classifier || true
ls /etc/systemd/system/titer-classifier.service /usr/local/sbin/titer-classifier 2>&1 | grep -c 'No such file'
""")
    check("chapter 14's Undo: the classifier unit inactive, its files gone", r.stdout.split()[-2:] == ["inactive", "2"],
          r.stdout + r.stderr)

    # ---- chapter 4: the PAC file's service (DynamicUser=) ----------------------------------------------
    pac = blocks("04-http-proxy.md", lambda i, b: "titer-pac.service <<" in b)
    check("chapter 4 has the PAC service", len(pac) == 1)
    r = x("mkdir -p /var/www/titer && echo 'function FindProxyForURL(u, h) { return \"DIRECT\"; }' > /var/www/titer/proxy.pac\n"
          "ip addr add 192.168.1.1/32 dev lo\n" + pac[0] + """
for i in $(seq 50); do curl -s -o /dev/null http://192.168.1.1:8081/proxy.pac && break; sleep 0.1; done
curl -s http://192.168.1.1:8081/proxy.pac | head -c 24; echo
ps -o user= -p "$(systemctl show -p MainPID --value titer-pac)"
""")
    o = r.stdout.splitlines()
    check("chapter 4's titer-pac.service serves the PAC file, as a dynamic user", len(o) >= 2 and
          o[0].startswith("function FindProxyForURL") and o[1] not in ("root", ""), r.stdout + r.stderr)
    r = x("systemctl disable --now titer-pac\nrm /etc/systemd/system/titer-pac.service\n"
          "curl -s -o /dev/null -w '%{http_code}' http://192.168.1.1:8081/proxy.pac || true")
    check("chapter 4's undo: the PAC service gone", r.stdout.strip() == "000", r.stdout + r.stderr)

    # ---- chapter 12: the fetcher, its service and its timer ------------------------------------------
    fetch = blocks("12-host-lists.md", lambda i, b: "titer-fetch-lists.timer <<" in b)
    check("chapter 12 has the fetcher with its units", len(fetch) == 1)
    fb = fetch[0]
    fb = fb.replace("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", "http://127.0.0.1:8090/filter.txt")
    fb = fb.replace("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "http://127.0.0.1:8090/hostfile")
    # the block's files for the fetcher (its script and the two units), as the block writes them
    keep = [m.group(0) for m in re.finditer(r"^cat > (\S+) <<'EOF'\n.*?^EOF\n", fb, re.M | re.S)
            if m.group(1).startswith(("/usr/local/sbin/titer-fetch-lists", "/etc/systemd/system/titer-fetch"))]
    fb = "mkdir -p /usr/local/sbin\n" + "".join(keep) + "chmod 755 /usr/local/sbin/titer-fetch-lists\n"
    r = x("""mkdir -p /tmp/feeds /var/lib/titer/lists/ads /var/lib/titer/lists/malware
printf '||ads.example^\\n' > /tmp/feeds/filter.txt
printf '0.0.0.0 malware.example\\n' > /tmp/feeds/hostfile
cd /tmp/feeds && (nohup python3 -m http.server 8090 --bind 127.0.0.1 > /dev/null 2>&1 &) && cd /
for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:8090/filter.txt && break; sleep 0.1; done
""" + fb + """
systemctl daemon-reload
systemctl enable --now titer-fetch-lists.timer
systemctl is-enabled titer-fetch-lists.timer
systemctl list-timers titer-fetch-lists.timer --no-legend | grep -c titer-fetch-lists.timer
systemctl start titer-fetch-lists.service
systemctl show -p Result --value titer-fetch-lists.service
cat /var/lib/titer/lists/ads/adguard.txt /var/lib/titer/lists/malware/urlhaus.txt
rm /tmp/feeds/hostfile
systemctl start titer-fetch-lists.service || echo "start failed"
systemctl show -p Result --value titer-fetch-lists.service
cat /var/lib/titer/lists/malware/urlhaus.txt
""")
    o = r.stdout.splitlines()
    check("chapter 12: the timer enabled and listed", o[:2] == ["enabled", "1"], r.stdout + r.stderr)
    check("chapter 12: the service runs the fetcher: both feeds in place", "success" in o[2:3] and
          "||ads.example^" in o and "0.0.0.0 malware.example" in o, r.stdout + r.stderr)
    check("chapter 12: a failed download fails the unit and leaves the old file", "start failed" in o and
          o[-2:] == ["exit-code", "0.0.0.0 malware.example"], r.stdout + r.stderr)
    undo = blocks("12-host-lists.md", lambda i, b: "systemctl disable --now titer-fetch-lists.timer" in b)
    r = x((undo[0] if undo else "false") + "\nsystemctl is-enabled titer-fetch-lists.timer 2>&1 || true\n"
          "ls /var/lib/titer/lists 2>&1 | grep -c 'No such file'")
    check("chapter 12's Undo: timer, units, script and lists gone", r.returncode == 0 and r.stdout.split()[-1] == "1",
          r.stdout + r.stderr)

    # ---- chapter 15: the user by hand, an unknown setting ignored, the watchdog, ausyscall --------------------
    r = x("""useradd --system --no-create-home --shell /usr/sbin/nologin titer2 && getent passwd titer2 | cut -d: -f6,7
mkdir -p /etc/systemd/system/titer.service.d
printf '[Service]\\nTiterNoSuchSetting=yes\\n' > /etc/systemd/system/titer.service.d/unknown.conf
systemctl daemon-reload
systemctl restart titer && systemctl is-active titer
journalctl -b --no-pager | grep -c "Unknown key.*TiterNoSuchSetting" || true
rm /etc/systemd/system/titer.service.d/unknown.conf && systemctl daemon-reload
p=$(systemctl show -p MainPID --value titer)
kill -STOP "$p"
for i in $(seq 400); do journalctl -u titer -b --no-pager | grep -q 'Watchdog timeout' && break; sleep 0.1; done
journalctl -u titer -b --no-pager | grep -o 'Watchdog timeout' | head -n 1
for i in $(seq 100); do q=$(systemctl show -p MainPID --value titer); [ "$q" != "$p" ] && [ "$q" != 0 ] && break; sleep 0.1; done
[ "$q" != "$p" ] && echo restarted
systemctl show -p LimitNOFILE titer
cp /etc/titer/titer.conf /etc/titer/titer.conf.keep
printf '[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW\n' > /etc/systemd/system/titer.service.d/quic.conf
printf 'listen 127.0.0.1:3910 proxy\nlisten 0.0.0.0:4433 quic\nlisten 127.0.0.1:5353 dns answer=10.9.9.9\nworkers 4\nrules /etc/titer/rules.quic\ndefault allow\nadmin_socket /run/titer/titer.sock\n' > /etc/titer/titer.conf
printf '* -> allow\n' > /etc/titer/rules.quic
systemctl daemon-reload
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart titer && systemctl is-active titer > /dev/null && echo quic-active
echo "fdwarn=$(journalctl -u titer --since "$since" --no-pager | grep -c 'open-file limit' || true)"
mv /etc/titer/titer.conf.keep /etc/titer/titer.conf && rm /etc/systemd/system/titer.service.d/quic.conf /etc/titer/rules.quic
# the two starts of this step leave the later chapters systemd's whole start limit (5 in 10 s)
systemctl daemon-reload && systemctl reset-failed titer && systemctl restart titer
DEBIAN_FRONTEND=noninteractive apt-get -qq install -y auditd > /dev/null 2>&1 && ausyscall x86_64 272
""", timeout=400)
    o = r.stdout.split()
    check("chapter 15: `useradd --system --no-create-home --shell /usr/sbin/nologin titer` makes the user",
          "/nonexistent:/usr/sbin/nologin" in r.stdout or ":/usr/sbin/nologin" in r.stdout, r.stdout + r.stderr)
    check("chapter 15: a setting systemd does not know is logged and ignored, the unit starts",
          "active" in o and any(l.strip().isdigit() and int(l) > 0 for l in r.stdout.splitlines()[1:3]), r.stdout + r.stderr)
    check("chapter 15: a stopped worker: `Watchdog timeout` in the journal, titer restarted",
          "Watchdog" in r.stdout and "restarted" in o, r.stdout + r.stderr)
    check("chapter 15: the shipped unit's hard limit of open files: 1048576 (LimitNOFILE=1024:1048576)",
          "LimitNOFILE=1048576" in r.stdout, r.stdout)
    check("chapter 15: the default max_connections with quic and dns listeners (4 workers) starts under the shipped "
          "unit without the open-file warning", "quic-active" in o and "fdwarn=0" in o, r.stdout + r.stderr)
    check("chapter 15: `ausyscall 272` names the call (x86_64: unshare)", r.stdout.strip().endswith("unshare"),
          r.stdout + r.stderr)

    # ---- chapter 14: policy routes kept by the network configuration --------------------------------------
    r = x("""mkdir -p /etc/network/interfaces.d
printf 'iface wan3 inet static\\n    address 100.65.0.2/24\\n    pre-up ip link add wan3 type dummy\\n    post-up ip rule add from 100.65.0.2 lookup 3\\n' > /etc/network/interfaces.d/wan3
ifup -i /etc/network/interfaces.d/wan3 wan3 > /dev/null 2>&1
ip rule show | grep 'lookup 3' | sed 's/^[0-9]*:[[:space:]]*//'
""")
    o = r.stdout.splitlines()
    check("chapter 14: a `post-up` line of /etc/network/interfaces (ifupdown) makes one", "from 100.65.0.2 lookup 3" in o,
          r.stdout + r.stderr)

    # ---- chapter 9: systemd-resolved: resolvectl dns, DNSStubListener=no -----------------------------------
    r = x("""systemctl start systemd-resolved
for i in $(seq 50); do ss -Hlun 'sport = :53' | grep -q . && break; sleep 0.1; done
ss -Hlun 'sport = :53' | grep -c . || true
resolvectl dns eth0 192.168.1.1
resolvectl dns eth0
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\\nDNSStubListener=no\\n' > /etc/systemd/resolved.conf.d/titer.conf
systemctl restart systemd-resolved
sleep 1
ss -Hlun 'sport = :53' | grep -c . || true
""")
    o = r.stdout.split("\n")
    check("chapter 9: `resolvectl dns eth0 192.168.1.1` sets the link's DNS server", "192.168.1.1" in r.stdout and
          "(eth0)" in r.stdout, r.stdout + r.stderr)
    check("chapter 9: `DNSStubListener=no` frees port 53 (systemd-resolved's stub listener gone)",
          o[0].strip() not in ("", "0") and o[-2].strip() == "0", r.stdout + r.stderr)

    # ---- chapter 16: socket activation, the rows of its table -----------------------------------------------
    r = x("""mkdir -p /etc/systemd/system/titer.socket.d /etc/systemd/system/titer.service.d
cat > /etc/systemd/system/titer.socket.d/rows.conf <<'EOF'
[Socket]
ListenStream=
ListenStream=3910
BindIPv6Only=both
EOF
printf 'alice:alice-secret-1\\n' > /etc/titer/users && chown titer: /etc/titer/users && chmod 600 /etc/titer/users
cat > /etc/titer/titer.conf <<'EOF'
listen *:3910 proxy
proxy_users /etc/titer/users
rules /etc/titer/rules.conf
default allow
admin_socket /run/titer/titer.sock
EOF
printf '* -> allow\\n' > /etc/titer/rules.conf
systemctl daemon-reload
systemctl stop titer
systemctl enable --now titer.socket titer.service
for i in $(seq 100); do journalctl -u titer -b --no-pager | grep -q 'the socket from systemd' && break; sleep 0.1; done
journalctl -u titer -b --no-pager | grep -o 'listen [^ ]*3910: the socket from systemd' | tail -n 1
journalctl -u titer -b --no-pager | grep -c 'the socket from systemd' >&2 || journalctl -u titer -b --no-pager | tail -n 5 >&2
curl -s -o /dev/null -w '%{http_code}\\n' -x http://alice:alice-secret-1@127.0.0.1:3910 http://127.0.0.1:8080/
""")
    check("chapter 16: `listen *:3910 proxy` with `ListenStream=3910` and `BindIPv6Only=both`: titer takes the socket "
          "from systemd and serves through it", "from systemd" in r.stdout and r.stdout.strip().endswith("200"),
          r.stdout + r.stderr)
    r = x("""cat > /etc/systemd/system/titer.socket.d/rows.conf <<'EOF'
[Socket]
ListenStream=
ListenStream=0.0.0.0:443
ListenStream=[::]:443
BindIPv6Only=ipv6-only
ListenStream=0.0.0.0:9443
EOF
printf '[Service]\\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\\n' > /etc/systemd/system/titer.service.d/caps.conf
cat > /etc/titer/titer.conf <<'EOF'
listen 0.0.0.0:443 reverse
listen [::]:443 reverse
listen 0.0.0.0:9443 tproxy
rules /etc/titer/rules.conf
default allow
EOF
printf '* -> upstream 127.0.0.1:8080\\n' > /etc/titer/rules.conf
systemctl stop titer.service titer.socket
systemctl daemon-reload
systemctl start titer.socket
systemctl start titer.service || true
sleep 1
journalctl -u titer -b --no-pager | grep -o 'socket 0.0.0.0:9443 from systemd: [^(]*(Transparent=yes)' | tail -n 1
printf 'Transparent=yes\\n' >> /etc/systemd/system/titer.socket.d/rows.conf
systemctl stop titer.service titer.socket
systemctl daemon-reload
systemctl start titer.socket titer.service
for i in $(seq 100); do systemctl is-active -q titer && break; sleep 0.1; done
systemctl is-active titer
curl -s -o /dev/null -w '%{http_code}\\n' http://127.0.0.1:443/ip
curl -s -o /dev/null -w '%{http_code}\\n' 'http://[::1]:443/ip'
""")
    o = r.stdout.splitlines()
    check("chapter 16: a tproxy listener on a socket without Transparent=yes stops the start with the reason",
          any("a tproxy listener needs a transparent socket (Transparent=yes)" in l for l in o), r.stdout + r.stderr)
    check("chapter 16: the rows `ListenStream=0.0.0.0:443`, `[::]:443` with `BindIPv6Only=ipv6-only`, `0.0.0.0:9443` "
          "with `Transparent=yes`: titer starts on them and serves", o[-3:] == ["active", "200", "200"], r.stdout + r.stderr)
    x("systemctl disable --now titer.socket > /dev/null 2>&1; rm -r /etc/systemd/system/titer.socket.d "
      "/etc/systemd/system/titer.service.d/caps.conf; systemctl daemon-reload\n"
      "printf 'listen 127.0.0.1:3910 proxy\\nrules /etc/titer/rules.conf\\ndefault allow\\n"
      "admin_socket /run/titer/titer.sock\\n' > /etc/titer/titer.conf\nprintf '* -> allow\\n' > /etc/titer/rules.conf\n"
      "systemctl reset-failed titer; systemctl restart titer")

    # ---- chapter 16: the maintenance drain with Restart=no, and --kill-whom ------------------------------
    m = blocks("16-upgrades.md", lambda i, b: "maintenance.conf" in b and "Restart=no" in b)
    check("chapter 16 has the maintenance block", len(m) == 1)
    body = m[0].split("# ... once titer has ended")[0].replace("titerctl drain 10m", "titerctl drain 10m > /dev/null")
    after = m[0].split("# ... once titer has ended")[1].split("\n", 1)[1]
    r = x(body + """
for i in $(seq 100); do systemctl is-active -q titer || break; sleep 0.1; done
sleep 3     # three times RestartSec=1s: with Restart=always titer would be back
systemctl is-active titer || true
""" + after + "systemctl is-active titer\n")
    check("chapter 16: after the drain with the runtime drop-in titer stays down, and starts again afterwards",
          r.stdout.split()[-2:] == ["inactive", "active"], r.stdout + r.stderr)
    r = x("""p=$(systemctl show -p MainPID --value titer)
systemctl kill --kill-whom=main -s SIGUSR2 titer
for i in $(seq 100); do q=$(systemctl show -p MainPID --value titer); [ "$q" != "$p" ] && [ "$q" != 0 ] && break; sleep 0.1; done
[ "$q" != "$p" ] && echo upgraded
systemctl --version | head -n 1
""")
    check("chapter 16: `systemctl kill --kill-whom=main -s SIGUSR2 titer` upgrades titer (a new main process)",
          "upgraded" in r.stdout, r.stdout + r.stderr)
    print("info: " + r.stdout.strip().splitlines()[-1])
    r8 = f"{NAME}-r8"
    if boot(r8, "rockylinux:8", "dnf -y -q install systemd procps-ng > /dev/null && exec /usr/lib/systemd/systemd"):
        r = sh("docker", "exec", r8, "sh", "-c", "systemctl --version | head -n 1; "
               "systemctl kill --kill-whom=main -s SIGHUP systemd-journald 2>&1 | head -n 1; "
               "systemctl kill --kill-who=main -s SIGHUP systemd-journald && echo kill-who-ok")
        check("rockylinux:8 (systemd 239) has `--kill-who`, not `--kill-whom`", "kill-who-ok" in r.stdout and
              "unrecognized option" in r.stdout, r.stdout + r.stderr)
        print("info: " + r.stdout.strip().splitlines()[0])
        sh("docker", "rm", "-f", r8)
    else:
        check("rockylinux:8 boots with systemd", False)
finally:
    sh("docker", "rm", "-f", NAME)
    shutil.rmtree(W, ignore_errors=True)

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
