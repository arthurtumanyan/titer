# 3. The first proxy in five minutes

<!-- handbook: part I, kind task -->

This chapter covers an HTTP proxy and a browser pointed at it, reading the access log, `titer -t`, `--match`.

## What it does and when to use it

The quickest way to see titer work: an HTTP proxy on the LAN address of one machine, one rules file that refuses one site and allows the rest, a browser set to use the proxy. titer reads the name of every site the browser opens (in the request, and in the TLS hello inside each `CONNECT` tunnel, so a browser cannot claim one name and visit another), applies the first rule that holds and connects. Nothing is decrypted: the browser receives each site's own certificate.

The same files are the start of every other setup: chapter 4 grows this proxy (logins, a PAC file, programs), chapters 5 to 10 put titer in the path in other ways, Part III writes the rules in depth.

## Diagram

![A browser set to use the proxy 192.168.1.1:3910 sends CONNECT www.example.com:443; titer reads the TLS hello inside the tunnel, rule 3 allows it and the TLS session runs end to end with the server; CONNECT www.tiktok.com:443 matches rule 2 and gets a TLS alert; each connection writes one access-log line](../img/first-proxy.svg)

## What is needed

- titer installed with its service (chapter 2): the package, or `make install install-systemd` in a development build.
- A machine on the LAN with a fixed address (here `192.168.1.1` on `eth1`), and a root shell on it (`sudo -i`).
- A browser on another machine of the LAN, or curl.
- Nothing else: no certificate, no firewall rule, no capability (port 3910 is above 1024).

## Files

The rules: the first one that holds decides, `*` holds for everything. The first rule keeps the proxy's clients away from the titer machine itself (its loopback services, the metrics endpoint below) and from the link-local and cloud metadata addresses; it belongs in every rules file of a proxy. As root on the titer machine:

```sh lab router
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /etc/titer/titer.conf --match "host NAME"
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10    -> deny
host .tiktok.com,.tiktokcdn.com                     -> deny
*                                                   -> allow
EOF
```

The configuration: one proxy listener on the LAN address, the rules, the control socket for `titerctl`, the access log and a metrics endpoint on loopback:

```sh lab router
cat > /etc/titer/titer.conf <<'EOF'
# HTTP proxy for the LAN
listen 192.168.1.1:3910 proxy name=http
rules rules.conf
default allow
connect_timeout 10s
idle_timeout 15m
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl enable --now titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 3 rule(s) from 1 file(s)
```

`titer -t` checks a configuration without starting anything: it prints what it loaded, or the first error with the file and line, and exits with status 1 on an error. The unit runs it before every start as well, so a broken file never replaces a running titer.

titer.conf holds one directive per line, its words separated by spaces or tabs, `#` at the start of a word beginning a comment. A titer.conf line has at most 1023 bytes and 24 words, enough for an `access_log_format` with every field of chapter 23; a longer line is an error (`line longer than 1023 bytes`, `too many words`).

| Value | Meaning | Here |
|---|---|---|
| `192.168.1.1:3910` | the address and port the browsers use; a LAN address, never a public one | the titer machine on `eth1` |
| `name=http` | the listener's name, for the access log and for rules (`listener http`) | |
| `.tiktok.com,.tiktokcdn.com` | the names refused; a leading dot takes the name and every name under it | |
| `default allow` | the verdict when no rule holds (the `*` rule makes it unused here) | |
| `connect_timeout 10s` | how long titer tries to reach a site before giving up (default 5 s, per address) | |
| `idle_timeout 15m` | a connection with no byte either way for this long is closed (default 5 m) | |
| (`keepalive`, not written) | the default `keepalive 60s 10s 3` probes a quiet client after 60 s; a client that vanished without a close (a pulled cable) is gone after about 90 s, before `idle_timeout`, logged as `client-gone`; `keepalive off` turns it off | |
| `admin 127.0.0.1:9180`, `admin_users none` | metrics and statistics on loopback, without logins: every user of this machine reaches it, and without the `dst` rule every client of the proxy as well | |
| `access_log` | one line per connection when it ends | |

titer refuses a proxy listener on a public address (or on all addresses) unless `proxy_users` asks for logins or `open_proxy yes` says it is meant: an open proxy on the internet is found and abused within hours. On a LAN address anyone of that LAN may use it; chapter 4 adds logins.

## Client side

**Firefox**: its connection settings, "Manual proxy configuration": HTTP Proxy `192.168.1.1`, Port `3910`, "Also use this proxy for HTTPS" ticked.

**Chrome, Chromium, Edge** (Linux): a start with `--proxy-server=http://192.168.1.1:3910`, or the desktop's proxy settings, which they read. GNOME Settings (48): Network, Proxy, "Network Proxy" on, Configuration "Manual", under "HTTP Proxy" and under "HTTPS Proxy" URL `192.168.1.1` and Port `3910`, Save. The same in a shell: `gsettings set org.gnome.system.proxy mode manual`, then `host` `192.168.1.1` and `port` `3910` of `org.gnome.system.proxy.http` and of `org.gnome.system.proxy.https` (`gsettings set org.gnome.system.proxy.https host 192.168.1.1`); KDE Plasma: chapter 4. Chrome 158, Chromium 160 and Edge 158 ran both through titer, the GNOME settings in a desktop session of their own; the dialog was clicked through in GNOME Settings 48.4 of Debian 13, and the settings it wrote took the same browsers through titer.

**Windows** (11): Settings, Network & internet, Proxy, under "Manual proxy setup" the row "Use a proxy server": the button "Set up" ("Edit" once it is set); in "Edit proxy server" the switch "Use a proxy server" on, "Proxy IP address" `192.168.1.1`, "Port" `3910`, Save. It writes the user's Internet Settings (`ProxyEnable` 1, `ProxyServer` `192.168.1.1:3910`), which Edge, Chrome and Firefox (with its default, the system's settings) use. The dialog was clicked through in Windows 11 Enterprise (Microsoft's evaluation, OS build 26300.9457), and Edge 157, Chrome 158 and Firefox ESR 153 went through titer with what it wrote; with the port typed wrong (3911) Edge showed `ERR_PROXY_CONNECTION_FAILED`, and the dialog cancelled wrote nothing.

**Command-line programs**: `export https_proxy=http://192.168.1.1:3910 http_proxy=http://192.168.1.1:3910`, or curl's `-x`.

Other programs, the PAC file and logins: chapter 4.

## Checks

From a client: the allowed site answers, the refused one does not. titer decides a CONNECT on the name asked for before it answers it, so the refused name gets 403 from the proxy instead of a tunnel (`%{http_connect}` is the proxy's answer, `%{http_code}` the site's, `000`: none):

```sh lab client
curl -sS -o /dev/null -w '%{http_code} %{http_connect}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code} %{http_connect}\n' -x http://192.168.1.1:3910 https://www.tiktok.com/ || true
```
```
200 200
000 403
```

On the titer machine: one line per connection (`tail -f` follows the file while browsing); the refused CONNECT never carried a TLS hello, so its protocol is `unknown`:

```sh lab router
grep -c 'www.example.com tls rule=3 ok' /var/log/titer/access.log
grep -c 'www.tiktok.com unknown rule=2 denied' /var/log/titer/access.log
```
```
1
1
```

`titer --match` answers "which rule decides this name?" from the files alone, without traffic; it is the way to try a rule before it is written into the file:

```sh lab router
titer -c /etc/titer/titer.conf --match 'host www.tiktok.com' 2> /dev/null
titer -c /etc/titer/titer.conf --match 'host www.example.com' 2> /dev/null
```
```
rule 2 (/etc/titer/rules.conf:3): deny
rule 3 (/etc/titer/rules.conf:4): allow
```

The counters of the metrics endpoint, as Prometheus reads them:

```sh lab router
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_connections_(accepted|closed|denied|ended)_total' | grep -v ' 0$'
```
```
titer_connections_accepted_total 2
titer_connections_closed_total 2
titer_connections_denied_total 1
titer_connections_ended_total{result="ok"} 1
titer_connections_ended_total{result="denied"} 1
```

The endpoint is for this machine only: a client that asks the proxy for it gets the refusal of rule 1 (403), as for any other service on the titer machine's loopback:

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://127.0.0.1:9180/metrics
```
```
403
```

A browser as a check: headless Chrome with the proxy shows the site's page, and for the refused one the error whose code chapter 11 explains (the proxy refused the tunnel with 403; headless Chrome prints it on stderr):

```sh lab client needs=chrome
google-chrome --headless=new --proxy-server=http://192.168.1.1:3910 --dump-dom https://www.example.com/ 2> /dev/null |
  grep -o 'hello from'
google-chrome --headless=new --proxy-server=http://192.168.1.1:3910 --dump-dom https://www.tiktok.com/ 2>&1 |
  grep -o 'ERR_[A-Z_]*' | sort -u
```
```
hello from
ERR_TUNNEL_CONNECTION_FAILED
```

(The lab's sites answer "hello from" and their address; a real site shows its page.)

## Logs and Grafana

An access-log line, field by field:

```
2026-11-20T10:15:02Z http 192.168.1.20:51234 93.184.215.14:443 www.example.com tls rule=3 ok up=517 down=48211 ms=840
```

| Field | Here |
|---|---|
| time (UTC) | `2026-11-20T10:15:02Z`, when the connection ended |
| listener | `http`, its `name=` (`-` without one) |
| client | `192.168.1.20:51234` |
| destination | the address titer connected to (`-` when it did not connect) |
| host | `www.example.com`, the name the rules saw (`-` without one) |
| protocol | `tls`, `http` or `unknown` |
| rule | `rule=3`: the number of the rule that decided (0: `default`) |
| result | `ok`, `denied`, or why it failed (`connect-failed`, `resolve-failed`, `hello-timeout`, ...) |
| `up=`, `down=`, `ms=` | bytes from the client, bytes to it, the duration |

Every field, the JSON form (`access_log FILE json`), syslog and every result: docs/MONITORING.md "Access log". `titerctl conns` lists the connections open now, `titerctl top hosts 20` the busiest names.

| Metric | Shows |
|---|---|
| `titer_connections_accepted_total` | connections taken |
| `titer_connections_closed_total` | connections ended |
| `titer_connections_denied_total` | connections a rule (or `default deny`) refused |
| `titer_connections_ended_total{result}` | ended TCP connections by the result of their access-log line |
| `titer_connections_refused_total{reason}` | connections titer refused whatever the rules say: `limit` (`max_connections`, `max_connections_per_client`; before any rule), `loop` (to titer itself) |
| `titer_connections_active` | connections open now |
| `titer_connection_duration_seconds` | a histogram of the connections' durations (`_bucket`, `_sum`, `_count`) |
| `titer_uptime_seconds` | seconds since titer started (a restart shows as a drop) |
| `titer_build_info{version,commit,package,revision}` | always 1; the version, the commit of the build, the version of its package and its release revision as labels (`commit` and `package` empty when unknown) |

The Grafana dashboard (chapter 17) plots them in its first row; the share of refused connections of the last five minutes, for a panel or an alert:

```promql
sum(rate(titer_connections_denied_total[5m])) / sum(rate(titer_connections_closed_total[5m]))
```

and how long connections last (the 95th percentile, and the mean, of those that ended in the last five minutes):

```promql
histogram_quantile(0.95, sum by (le) (rate(titer_connection_duration_seconds_bucket[5m])))
rate(titer_connection_duration_seconds_sum[5m]) / rate(titer_connection_duration_seconds_count[5m])
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `systemctl start titer` fails | an error in titer.conf or a rules file | `journalctl -u titer -n 20` or `titer -t -c /etc/titer/titer.conf` names the file, the line and the reason |
| `titer -t` says the listener is an open proxy | the address is public, or `0.0.0.0` | a LAN address, or `proxy_users` (chapter 4) |
| the browser says "The proxy server is refusing connections" (Firefox, `proxyConnectFailure`; Chrome `ERR_PROXY_CONNECTION_FAILED`) | titer is not running, or listens on another address | `systemctl status titer`; `ss -ltnp \| grep 3910` |
| every site fails, the access log says `resolve-failed` | the titer machine cannot resolve names | `getent hosts www.example.com` on it; its `/etc/resolv.conf` |
| a refused site shows "The proxy server is refusing connections" (Firefox) or `ERR_TUNNEL_CONNECTION_FAILED` (Chrome) | as meant: the 403 titer answered the `CONNECT` of a denied name with | chapter 11 shows the other ways to refuse (an alert, a page, a reset) |
| no access-log line for a site that loads | the connection is still open (keep-alive) | the line comes when it ends; `titerctl conns` shows it now |

## Undo

As root on the titer machine; afterwards the proxy setting is removed from the browsers:

```sh lab router
systemctl disable --now titer
```

The files under `/etc/titer` stay for the next chapters. Windows: the same dialog, the switch off, Save (after which Edge no longer went through titer).
