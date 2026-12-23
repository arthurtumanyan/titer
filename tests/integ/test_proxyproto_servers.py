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
On FreeBSD, as root, the same servers are the packages (pkg install nginx apache24 haproxy postfix dovecot), each run
in the foreground with its configuration, pid files, queue and logs in the test's directory, in the router jail of
the network lab (a vnet jail of its own: tests/integ/netlab.py), whose loopback has 127.0.0.55; the host's services
and their configuration are not touched. On OpenBSD, as root, the packages are nginx and nginx-stream, apache-httpd
(httpd2, the prefork MPM), haproxy, postfix and dovecot (pkg_add), run the same way in the router's routing domain of
the lab; nginx runs with -u (no chroot to /var/www), and the base system's smtpd keeps its own configuration and
port.

usage: tests/integ/test_proxyproto_servers.py [path/to/titer]   (exit 77: no docker or an image missing; FreeBSD and
       OpenBSD: not root, or a package missing)
proves: F-HANDBOOK
"""
import os, re, shutil, socket, subprocess, sys, tempfile, time
FREEBSD = sys.platform.startswith("freebsd")
OPENBSD = sys.platform.startswith("openbsd")
BSD = FREEBSD or OPENBSD
if BSD:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import netlab                               # noqa: E402  the test goes on as root in the lab's router jail
    netlab.reexec_in_namespace()
from ports import free_port                     # tests/integ/ports.py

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


# BSD: the program of each server and its package
PKGS = {"nginx": "nginx", "httpd": "apache24", "haproxy": "haproxy", "postfix": "postfix", "dovecot": "dovecot"}
BIN = {k: f"/usr/local/sbin/{k}" for k in PKGS}
if OPENBSD:                                     # the packages of OpenBSD: apache-httpd installs httpd2, nginx's stream
    PKGS.update(httpd="apache-httpd", nginx="nginx and nginx-stream")      # module is a package of its own
    BIN["httpd"] = "/usr/local/sbin/httpd2"
NGX_STREAM = "/var/www/modules/ngx_stream_module.so" if OPENBSD else "/usr/local/libexec/nginx/ngx_stream_module.so"
if BSD:
    missing = [p for k, p in PKGS.items() if not os.access(BIN[k], os.X_OK)]
    if OPENBSD and not os.access(NGX_STREAM, os.R_OK):
        missing.append("nginx-stream")
    if missing:
        print(f"SKIP: packages not installed ({', '.join(missing)})")
        sys.exit(77)
elif not shutil.which("docker") or sh("docker", "info").returncode:
    print("SKIP: docker is not usable")
    sys.exit(77)
else:
    missing = [i for i in IMAGES if sh("docker", "image", "inspect", i).returncode]
    if missing:
        print(f"SKIP: images not present ({', '.join(missing)})")
        sys.exit(77)


def wait_for(cond, bound):
    end = time.time() + bound
    while not cond():
        if time.time() > end:
            return False
        time.sleep(0.05)
    return True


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


def run(name, image, *args, files=(), freebsd=()):
    """Linux: the container NAME of IMAGE; FreeBSD and OpenBSD: the program and arguments `freebsd`, in the foreground, its
    standard output and error in W/NAME.log"""
    n = f"titer-pp-{name}-{os.getpid()}"
    names.append(n)
    if BSD:
        procs.append(subprocess.Popen(list(freebsd), stdout=open(f"{W}/{name}.log", "w"), stderr=subprocess.STDOUT,
                                      cwd=W))
        return n, None
    vol = []
    for src, dst in files:
        vol += ["-v", f"{src}:{dst}:ro"]
    r = sh("docker", "run", "-d", "--memory=4g", "--memory-swap=4g", "--pids-limit=2048", "--rm", "--name", n, "--network", "host", *vol, image, *args)
    return n, r


def logs(name):
    """what the server NAME wrote to its standard output so far"""
    if BSD:
        try:
            out = open(f"{W}/{name}.log").read()
        except OSError:
            return ""
        if OPENBSD and name == "postfix":       # its log file is a file of its own (see maillog_file)
            try:
                out += open(f"{W}/postfix.mail").read()
            except OSError:
                pass
        return out
    return sh("docker", "logs", f"titer-pp-{name}-{os.getpid()}").stdout


try:
    # ---- the servers, each expecting the header ---------------------------------------------------
    # BSD: the stream module of the package is loaded by name; its pid and temporary files in W
    ngx_bsd = (f"load_module {NGX_STREAM};\npid {W}/nginx.pid;\n"
               f"error_log {W}/nginx.err;\n") if BSD else ""
    ngx_tmp = "".join(f"  {t}_temp_path {W}/ngx-{t};\n" for t in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) \
        if BSD else ""
    open(f"{W}/nginx.conf", "w").write(ngx_bsd + f"""events {{}}
http {{
{ngx_tmp}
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
    run("nginx", "nginx:1.31.9-alpine", files=[(f"{W}/nginx.conf", "/etc/nginx/nginx.conf")],
        freebsd=("/usr/local/sbin/nginx", "-c", f"{W}/nginx.conf", "-g", "daemon off;") if FREEBSD else
        ("/usr/local/sbin/nginx", "-u", "-c", f"{W}/nginx.conf", "-g", "daemon off;"))
    # BSD: the package's root and modules, its user www, the logs and run-time files in W (no /proc there); FreeBSD's
    # event MPM and accept filter, OpenBSD's prefork MPM (the only one of its package)
    hroot, hmods, huser, hdocs = (("/usr/local", "libexec/apache24", "www", "/usr/local/www/apache24/data") if FREEBSD
                                  else ("/usr/local", "lib/apache2", "www", "/var/www/htdocs") if OPENBSD
                                  else ("/usr/local/apache2", "modules", "daemon", "/usr/local/apache2/htdocs"))
    hbsd = (f"PidFile {W}/httpd.pid\nDefaultRuntimeDir {W}\n" + ("AcceptFilter http none\n" if FREEBSD else "")) if BSD else ""
    hmpm = "prefork" if OPENBSD else "event"
    hout, herr = (f"{W}/httpd.log", f"{W}/httpd.err") if BSD else ("/proc/self/fd/1", "/proc/self/fd/2")
    open(f"{W}/httpd.conf", "w").write(f"""ServerRoot {hroot}
Listen 127.0.0.1:{P['httpd']}
LoadModule mpm_{hmpm}_module {hmods}/mod_mpm_{hmpm}.so
LoadModule authz_core_module {hmods}/mod_authz_core.so
LoadModule unixd_module {hmods}/mod_unixd.so
LoadModule log_config_module {hmods}/mod_log_config.so
LoadModule remoteip_module {hmods}/mod_remoteip.so
LoadModule headers_module {hmods}/mod_headers.so
User {huser}
Group {huser}
{hbsd}ErrorLog {herr}
LogFormat "%a" client
CustomLog {hout} client
<VirtualHost 127.0.0.1:{P['httpd']}>
  RemoteIPProxyProtocol On
  DocumentRoot {hdocs}
</VirtualHost>
""")
    run("httpd", "httpd:2.4-alpine", "httpd-foreground", "-f", "/w/httpd.conf", files=[(W, "/w")],
        freebsd=(BIN["httpd"], "-f", f"{W}/httpd.conf", "-DFOREGROUND"))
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
    run("haproxy", "haproxy:3.0-alpine", files=[(f"{W}/haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg")],
        freebsd=("/usr/local/sbin/haproxy", "-db", "-f", f"{W}/haproxy.cfg"))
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
    if BSD:                                     # the package's files copied to W/pf: its queue and data there too
        pfetc, pfuser, sedi = ("/etc/postfix", "_postfix", "sed -i") if OPENBSD else ("/usr/local/etc/postfix", "postfix",
                                                                                       "sed -i ''")
        # OpenBSD: postfix refuses /dev/stdout as its log file ("file status changed unexpectedly"): a file of its own,
        # in a directory that maillog_file_prefixes allows
        pflog = f"{W}/postfix.mail" if OPENBSD else "/dev/stdout"
        pfpre = f"postconf -c {W}/pf -e 'maillog_file_prefixes = {W}'\n" if OPENBSD else ""
        pf = f"""set -e
mkdir -p {W}/pf {W}/pfq {W}/pfd
cp {pfetc}/main.cf {pfetc}/master.cf {W}/pf/
chown {pfuser} {W}/pfd
postconf -c {W}/pf -e 'alias_maps =' 'alias_database ='
postconf -c {W}/pf -e 'queue_directory = {W}/pfq' 'data_directory = {W}/pfd' 'myhostname = localhost.localdomain'
postconf -c {W}/pf -e 'inet_interfaces = loopback-only' 'mydestination = localhost' 'maillog_file = {pflog}'
{pfpre}postconf -c {W}/pf -e 'smtpd_upstream_proxy_protocol = haproxy'
{sedi} 's/^smtp *inet/#&/' {W}/pf/master.cf
echo '127.0.0.1:{P['smtp']} inet n - n - - smtpd' >> {W}/pf/master.cf
echo ready
exec postfix -c {W}/pf start-fg
"""
    open(f"{W}/postfix.sh", "w").write(pf)
    run("postfix", "debian:13", "bash", "/w/postfix.sh", files=[(W, "/w")], freebsd=("sh", f"{W}/postfix.sh"))
    if BSD:
        os.makedirs(f"{W}/dovecot", 0o755)
    dbsd, duser = (f"base_dir = {W}/dovecot\n", "nobody") if BSD else ("", "1000")
    open(f"{W}/dovecot.conf", "w").write(dbsd + f"""protocols = imap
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
  args = uid={duser} gid={duser} home=/tmp/%u
}}
""")
    run("dovecot", "dovecot/dovecot:2.3.21", "dovecot", "-F", "-c", "/w/dovecot.conf", files=[(W, "/w")],
        freebsd=(BIN["dovecot"], "-F", "-c", f"{W}/dovecot.conf"))
    for k, name in (("nginx", "nginx"), ("httpd", "httpd"), ("haproxy", "haproxy"), ("smtp", "postfix"), ("imap", "dovecot")):
        check(f"{k} listens", wait_port(P[k], 300 if k == "smtp" else 60), logs(name)[-500:])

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
        hlog = lambda: open(hout).read() if BSD else logs("httpd")              # noqa: E731
        n = len(hlog().splitlines())
        out = talk(FRONT["httpd"][v], HTTP)
        wait_for(lambda: len(hlog().splitlines()) > n, 5)
        log = hlog().splitlines()[n:]
        check(f"Apache httpd `RemoteIPProxyProtocol On`, {v}: %a is the client", CLIENT in log, (out[:200], log))
        n = len(logs("postfix"))
        out = talk(FRONT["smtp"][v], b"QUIT\r\n", wait_banner=True)
        wait_for(lambda: "disconnect from" in logs("postfix")[n:], 5)
        got = logs("postfix")[n:]
        check(f"Postfix `smtpd_upstream_proxy_protocol = haproxy`, {v}: `connect from` the client",
              out.startswith("220") and f"[{CLIENT}]" in got, (out, got[-800:]))
        n = len(logs("dovecot"))
        out = talk(FRONT["imap"][v], b"a LOGOUT\r\n", wait_banner=True)
        wait_for(lambda: "rip=" in logs("dovecot")[n:], 5)
        got = logs("dovecot")[n:]
        check(f"Dovecot `haproxy = yes` with haproxy_trusted_networks, {v}: rip= the client",
              out.startswith("* OK") and f"rip={CLIENT}" in got, (out, got[-800:]))
    # ---- load balancers in front of titer's `proxy_protocol` listener -----------------------------
    for lb, what in (("lb_haproxy", "HAProxy `server ... send-proxy-v2`"), ("lb_nginx", "nginx stream `proxy_protocol on;`")):
        n0 = len(open(f"{W}/access.log").read().splitlines()) if os.path.exists(f"{W}/access.log") else 0
        out = talk(P[lb], HTTP)
        alog = lambda: open(f"{W}/access.log").read().splitlines()[n0:] if os.path.exists(f"{W}/access.log") else []  # noqa: E731
        wait_for(lambda: any(" behind " in x for x in alog()), 5)
        l = alog()
        check(f"{what} in front of a titer listener with proxy_protocol: titer's line names the client behind it",
              any(x.split()[1] == "behind" and x.split()[2].startswith(CLIENT + ":") for x in l) and "nginx client" in out,
              (out, l))
finally:
    if not BSD:
        for n in names:
            sh("docker", "rm", "-f", n)
    else:                                       # postfix's master is not the process started: its own stop
        sh("postfix", "-c", f"{W}/pf", "stop", timeout=30)
    for p in procs:
        p.kill()
        p.wait(timeout=30)
    if BSD:                                     # what is left of the servers' children in the jail or domain
        sh("pkill", "-9", "-f", W, timeout=30)
    print("--- titer\n" + open(f"{W}/titer.err").read()[-600:] if os.path.exists(f"{W}/titer.err") else "")
    shutil.rmtree(W, ignore_errors=True)

print(f"{os.path.relpath(__file__, ROOT)}: {passed}/{passed + failed} checks passed")
sys.exit(1 if failed else 0)
