#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The servers of handbook chapter 8's PROXY protocol table behind titer, each in its container with the setting the
chapter gives: nginx (`listen ... proxy_protocol`, `set_real_ip_from`, `real_ip_header proxy_protocol`), Apache httpd
(`RemoteIPProxyProtocol On`), HAProxy (`bind ... accept-proxy`), Postfix (`smtpd_upstream_proxy_protocol =
haproxy`), Dovecot (`haproxy_trusted_networks`, `haproxy = yes`), each with the header of `proxy_protocol v1` and
`v2`. The client connects from 127.0.0.55, titer from 127.0.0.1: a server that names 127.0.0.55 as its client read
the header. The other way round, HAProxy (`server titer ... send-proxy-v2`) and nginx stream (`proxy_protocol on;`)
in front of a titer listener with `proxy_protocol`: titer's access log names the client behind them.

All on the host's loopback (containers with --network host): nginx:1.31.9-alpine, httpd:2.4-alpine,
haproxy:3.0-alpine, debian:13 (Postfix, installed from the network at the start), dovecot/dovecot:2.3.21.

usage: tests/integ/test_proxyproto_servers.py [path/to/titer]   (exit 77: no docker or an image missing)
proves: F-HANDBOOK
"""
import os, re, shutil, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TITER = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "titer"))
IMAGES = ["nginx:1.31.9-alpine", "httpd:2.4-alpine", "haproxy:3.0-alpine", "debian:13", "dovecot/dovecot:2.3.21"]
CLIENT = "127.0.0.55"
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"ok   {name}", flush=True)
    else:
        failed += 1
        print(f"FAIL {name}\n{str(detail)[-2500:]}", flush=True)


def sh(*cmd, timeout=300, **kw):
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "(timed out)")


if not shutil.which("docker") or sh("docker", "info").returncode:
    print("SKIP: docker is not usable")
    sys.exit(77)
missing = [i for i in IMAGES if sh("docker", "image", "inspect", i).returncode]
if missing:
    print(f"SKIP: images not present ({', '.join(missing)})")
    sys.exit(77)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, bound=120):
    end = time.time() + bound
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def talk(port, data=b"", wait_banner=False, bound=10):
    """connect from 127.0.0.55 to titer's port; send data (after the server's banner); what came back"""
    s = socket.socket()
    s.bind((CLIENT, 0))
    s.settimeout(bound)
    s.connect(("127.0.0.1", port))
    got = b""
    try:
        if wait_banner:
            got += s.recv(4096)
        s.sendall(data)
        end = time.time() + bound
        while time.time() < end:
            x = s.recv(4096)
            if not x:
                break
            got += x
    except OSError:
        pass
    s.close()
    return got.decode(errors="replace")


W = tempfile.mkdtemp(prefix="titer-ppsrv-")
os.chmod(W, 0o755)
names, procs = [], []
P = {k: free_port() for k in ("nginx", "httpd", "haproxy", "smtp", "imap", "lb_haproxy", "lb_nginx", "titer_pp")}
FRONT = {k: {v: free_port() for v in ("v1", "v2")} for k in ("nginx", "httpd", "haproxy", "smtp", "imap")}


def run(name, image, *args, files=()):
    n = f"titer-pp-{name}-{os.getpid()}"
    names.append(n)
    vol = []
    for src, dst in files:
        vol += ["-v", f"{src}:{dst}:ro"]
    r = sh("docker", "run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--rm", "--name", n, "--network", "host", *vol, image, *args)
    return n, r


try:
    # ---- the servers, each expecting the header ---------------------------------------------------
    open(f"{W}/nginx.conf", "w").write(f"""events {{}}
http {{
  log_format pp '$proxy_protocol_addr $remote_addr';
  server {{
    listen 127.0.0.1:{P['nginx']} proxy_protocol;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    access_log /dev/stdout pp;
    location / {{ return 200 "nginx client $remote_addr\\n"; }}
  }}
}}
stream {{
  server {{ listen 127.0.0.1:{P['lb_nginx']}; proxy_pass 127.0.0.1:{P['titer_pp']}; proxy_protocol on; }}
}}
""")
    run("nginx", "nginx:1.31.9-alpine", files=[(f"{W}/nginx.conf", "/etc/nginx/nginx.conf")])
    open(f"{W}/httpd.conf", "w").write(f"""ServerRoot /usr/local/apache2
Listen 127.0.0.1:{P['httpd']}
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule log_config_module modules/mod_log_config.so
LoadModule remoteip_module modules/mod_remoteip.so
LoadModule headers_module modules/mod_headers.so
User daemon
Group daemon
ErrorLog /proc/self/fd/2
LogFormat "%a" client
CustomLog /proc/self/fd/1 client
<VirtualHost 127.0.0.1:{P['httpd']}>
  RemoteIPProxyProtocol On
  DocumentRoot /usr/local/apache2/htdocs
</VirtualHost>
""")
    run("httpd", "httpd:2.4-alpine", "httpd-foreground", "-f", "/w/httpd.conf", files=[(W, "/w")])
    open(f"{W}/haproxy.cfg", "w").write(f"""global
  log stdout format raw local0
defaults
  mode http
  log global
  timeout client 10s
  timeout server 10s
  timeout connect 5s
frontend fe
  bind 127.0.0.1:{P['haproxy']} accept-proxy
  http-request return status 200 content-type text/plain lf-string "haproxy client %[src]\\n"
frontend lb
  mode tcp
  bind 127.0.0.1:{P['lb_haproxy']}
  default_backend titer
backend titer
  mode tcp
  server titer 127.0.0.1:{P['titer_pp']} send-proxy-v2
""")
    run("haproxy", "haproxy:3.0-alpine", files=[(f"{W}/haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg")])
    pf = f"""set -e
apt-get -qq update > /dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y postfix > /dev/null
postconf -e 'inet_interfaces = loopback-only' 'mydestination = localhost' 'maillog_file = /dev/stdout'
postconf -e 'smtpd_upstream_proxy_protocol = haproxy'
postconf -M 'smtp/inet=127.0.0.1:{P['smtp']} inet n - y - - smtpd'
sed -i 's/^smtp *inet/#&/' /etc/postfix/master.cf
echo '127.0.0.1:{P['smtp']} inet n - y - - smtpd' >> /etc/postfix/master.cf
echo ready
exec postfix start-fg
"""
    open(f"{W}/postfix.sh", "w").write(pf)
    run("postfix", "debian:13", "bash", "/w/postfix.sh", files=[(W, "/w")])
    open(f"{W}/dovecot.conf", "w").write(f"""protocols = imap
listen = 127.0.0.1
haproxy_trusted_networks = 127.0.0.1
log_path = /dev/stdout
info_log_path = /dev/stdout
login_trusted_networks =
service imap-login {{
  inet_listener imap {{
    port = {P['imap']}
    haproxy = yes
  }}
  inet_listener imaps {{
    port = 0
  }}
}}
ssl = no
auth_mechanisms = plain
passdb {{
  driver = static
  args = nopassword=y
}}
userdb {{
  driver = static
  args = uid=1000 gid=1000 home=/tmp/%u
}}
""")
    run("dovecot", "dovecot/dovecot:2.3.21", "dovecot", "-F", "-c", "/w/dovecot.conf", files=[(W, "/w")])
    for k in ("nginx", "httpd", "haproxy", "smtp", "imap"):
        check(f"{k} listens", wait_port(P[k], 300 if k == "smtp" else 60), sh("docker", "logs", names[-1]).stderr[-500:])

    # ---- titer in front: one reverse listener per server and header version -------------------------
    rules, listen = [], []
    for k, ports in FRONT.items():
        for v, port in ports.items():
            listen.append(f"listen 127.0.0.1:{port} reverse name={k}-{v}")
            rules.append(f"listener {k}-{v} -> upstream 127.0.0.1:{P[k]} proxy_protocol {v}")
    listen.append(f"listen 127.0.0.1:{P['titer_pp']} reverse proxy_protocol name=behind")
    rules.append(f"listener behind -> upstream 127.0.0.1:{P['nginx']} proxy_protocol v2")
    open(f"{W}/rules.conf", "w").write("\n".join(rules) + "\n")
    open(f"{W}/titer.conf", "w").write("\n".join(listen) + f"\nrules {W}/rules.conf\nhello_timeout 2s\n"
                                       f"access_log {W}/access.log\n")
    procs.append(subprocess.Popen([TITER, "-c", f"{W}/titer.conf"], stderr=open(f"{W}/titer.err", "w")))
    wait_port(FRONT["nginx"]["v1"], 10)
    HTTP = b"GET / HTTP/1.0\r\nHost: x\r\n\r\n"
    for v in ("v1", "v2"):
        out = talk(FRONT["nginx"][v], HTTP)
        check(f"nginx `listen ... proxy_protocol` with set_real_ip_from and real_ip_header proxy_protocol, {v}: "
              f"$remote_addr is the client", f"nginx client {CLIENT}" in out, out)
        out = talk(FRONT["haproxy"][v], HTTP)
        check(f"HAProxy `bind ... accept-proxy`, {v}: the client", f"haproxy client {CLIENT}" in out, out)
        n = len(sh("docker", "logs", f"titer-pp-httpd-{os.getpid()}").stdout.splitlines())
        out = talk(FRONT["httpd"][v], HTTP)
        time.sleep(0.3)
        log = sh("docker", "logs", f"titer-pp-httpd-{os.getpid()}").stdout.splitlines()[n:]
        check(f"Apache httpd `RemoteIPProxyProtocol On`, {v}: %a is the client", CLIENT in log, (out[:200], log))
        out = talk(FRONT["smtp"][v], b"QUIT\r\n", wait_banner=True)
        time.sleep(0.5)
        logs = sh("docker", "logs", f"titer-pp-postfix-{os.getpid()}").stdout
        check(f"Postfix `smtpd_upstream_proxy_protocol = haproxy`, {v}: `connect from` the client",
              out.startswith("220") and f"[{CLIENT}]" in logs, (out, logs[-800:]))
        out = talk(FRONT["imap"][v], b"a LOGOUT\r\n", wait_banner=True)
        time.sleep(0.5)
        logs = sh("docker", "logs", f"titer-pp-dovecot-{os.getpid()}").stdout
        check(f"Dovecot `haproxy = yes` with haproxy_trusted_networks, {v}: rip= the client",
              out.startswith("* OK") and f"rip={CLIENT}" in logs, (out, logs[-800:]))
    # ---- load balancers in front of titer's `proxy_protocol` listener -----------------------------
    for lb, what in (("lb_haproxy", "HAProxy `server ... send-proxy-v2`"), ("lb_nginx", "nginx stream `proxy_protocol on;`")):
        n0 = len(open(f"{W}/access.log").read().splitlines()) if os.path.exists(f"{W}/access.log") else 0
        out = talk(P[lb], HTTP)
        time.sleep(0.5)
        l = open(f"{W}/access.log").read().splitlines()[n0:]
        check(f"{what} in front of a titer listener with proxy_protocol: titer's line names the client behind it",
              any(x.split()[1] == "behind" and x.split()[2].startswith(CLIENT + ":") for x in l) and "nginx client" in out,
              (out, l))
finally:
    for n in names:
        sh("docker", "rm", "-f", n)
    for p in procs:
        p.kill()
    print("--- titer\n" + open(f"{W}/titer.err").read()[-600:] if os.path.exists(f"{W}/titer.err") else "")
    shutil.rmtree(W, ignore_errors=True)

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
