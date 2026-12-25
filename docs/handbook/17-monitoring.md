# 17. Monitoring

<!-- handbook: part IV, kind task -->

This chapter covers /metrics, /stats, the Grafana dashboard, alerts.

## What it does and when to use it

titer reports what it does on six channels; each is off until configured, except accounting:

| Channel | What it carries | When | Configured by |
|---|---|---|---|
| `GET /metrics` | counters and gauges in the Prometheus text format | on request | `admin`, `admin_users` |
| `GET /stats` | the same counters as JSON, with the largest hosts and clients and the upstreams | on request | `admin`, `admin_users` |
| `titerctl stats`, `metrics`, `top`, `conns` | the same over the control socket, and the open connections | on request | `admin_socket` |
| access log | one line per finished connection, QUIC flow and answered DNS query, in the fields chosen | as each ends | `access_log`, `access_log_format`, `dns_access_log` |
| deny events | one JSON object per denied connection, to HTTP, a unix socket or Redis | as each is denied | `events`, `events_format` |
| accounting | totals per host and per client: in `/stats`, `titerctl top`, `/metrics`, and added to Redis hashes for a fleet | every `account_interval` and at the stop | `account_max`, `account_clients`, `account_redis`, `account_interval` |

A typical site scrapes `/metrics` with Prometheus every 15 s, shows the packaged Grafana dashboard and loads the packaged alert rules; the access log goes to a file rotated by logrotate or to syslog; deny events go to the SIEM. Every metric, `/stats` key and record field is listed in chapter 23.

## Diagram

![titer serves /metrics and /stats on its admin endpoint with a login, which Prometheus scrapes every 15 s and Grafana's dashboard and the alert rules read; the access log goes to a file or syslog, deny events to a collector, the accounting totals to Redis, and titerctl reads the same counters over the control socket](../img/monitoring-stack.svg)

## What is needed

- Nothing for the counters and the access log (every build). The admin endpoint on loopback or a management address, with a login file for Prometheus.
- Prometheus and Grafana for the packaged files (packaging/monitoring: the scrape configuration, the alert rules, the dashboard; run by tests/integ/test_dashboard.py with Prometheus 2.55.1 and 3.5.0, Grafana 10.4.19 and 12.1.0), Docker for `make monitoring-up`; or the package `titer-monitoring` with the distribution's Prometheus and Grafana (Fedora, the RHEL rebuilds with EPEL, Debian and Ubuntu with Grafana's APT repository, added by `titer-monitoring setup-repo`, Alpine).
- A collector for deny events (an HTTP endpoint that takes POSTed JSON arrays, a unix datagram socket, or Redis), Redis for fleet accounting.

## Files

On the titer machine, as root: an HTTP proxy with the admin endpoint and a login for Prometheus, an access log of chosen fields, deny events to a collector, accounting to Redis every second, and clients named by a keyed hash. The login file and the key are secrets titer reads as its own user: each is made empty, owned by titer's user with mode 0600, before anything is written into it. The first rule keeps the proxy's clients away from the titer machine itself, the admin endpoint included (chapter 4):

```sh lab router needs=redis
mkdir -p /etc/titer /var/log/titer /run/titer
install -m 600 -o titer -g titer /dev/null /etc/titer/admin.users
install -m 600 -o titer -g titer /dev/null /etc/titer/client.key
printf 'prometheus:%s\n' "$(openssl rand -hex 24)" > /etc/titer/admin.users
openssl rand -hex 16 > /etc/titer/client.key
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
admin 127.0.0.1:9180
admin_users /etc/titer/admin.users
admin_socket /run/titer/titer.sock
access_log /var/log/titer/access.log
access_log_format time conn listener client host proto rule result up down ms tls
events http://10.0.0.5:8686/titer/deny
events_format time listener client host proto rule result
account_max 4096
account_clients yes
account_redis redis://10.0.0.5:6379/0/titer:acct
account_interval 1s
client_address hash /etc/titer/client.key
EOF
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
host .ads.example -> deny
*                 -> allow
EOF
runuser -u titer -- titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 3 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `admin 127.0.0.1:9180` | the read-only HTTP endpoint: `/metrics`, `/stats`; loopback or a management address, never one the proxy's clients reach: a proxy reaches its own machine's loopback unless a rule denies it (the `dst` rule, rule 1), and a client guessing passwords there would start the login backoff for 127.0.0.1, the address the local Prometheus scrapes from | loopback, behind rule 1 |
| `admin_users FILE` | the logins, `user:password` per line, owned by titer's user, mode 0600 (`none`: no login, and no warning) | Prometheus's |
| `access_log_format FIELD...` | the fields of each line and their order (chapter 23 lists every field); a field left out is never written | `client` is the keyed hash of `client_address`, never the address |
| `events_format FIELD...` | the fields of an event (as for the access log; by default every field of the JSON line and `conn`, `user`, `alpn`, `ja4`, `tls`, `ech`, `socks`) | no addresses beyond the client's hash |
| `account_max N` | rows per accounting table (hosts, clients; default 1024, 0: off); a full table counts further names as `(other)` | 4096 |
| `account_clients yes\|no` | the per-client table (no: only hosts) | yes |
| `account_redis URL` | the totals added to Redis hashes `PREFIX:host:NAME`, `PREFIX:client:ADDRESS` (fields conns, denied, up, down); a push ends within 10 times `source_timeout`, as a delivery of `events`, since both run in one thread that titer's stop waits for | the fleet's Redis |
| `account_interval DURATION` | how often they are added (default 60 s, 1 s to 1 day) | 1 s, for the check |
| `client_address hash KEYFILE` | every record names a client `h:` and 16 hex digits (SipHash under the key); `truncate` keeps the network, `full` the address; the key file belongs to root or titer's user, mode 0600 (whoever reads it can undo the names), else titer does not start | a key kept for the fleet |
| `events URL` | a destination for deny events: `http://`, `unix:PATH`, `redis://.../CHANNEL`; up to four | an HTTP collector |

The admin endpoint is guarded by limits that keep scrapers and password guessers from loading titer (chapter 23 has the details):

- admin HTTP: 64 connections, 8 per client address, 10 requests a second per address (20 at once), an 8 KiB request head, a body rendered at most once a second (scrapers in between get the same body), backoff after a failed login from 250 ms to 8 s;
- /stats?top=N, /metrics host rows: at most 1000 and 10000 rows, whatever `account_max` is;
- events: 1024 queued, 100 per HTTP request: a slow collector drops events (counted), it never slows a connection.

**Prometheus** reads the password from a file; several titers are several targets of one job:

```yaml
scrape_configs:
  - job_name: titer
    scrape_interval: 15s
    basic_auth:
      username: prometheus
      password_file: /etc/prometheus/titer.password
    static_configs:
      - targets: ['10.0.0.11:9180', '10.0.0.12:9180']
```

The admin endpoint speaks plain HTTP: the Basic login, the counters and the host and client rows of `/stats` cross the network unencrypted, and titer warns about a login on an address that is not loopback. Scraping across a network therefore stays on a management network that only the monitoring hosts reach, or goes through a tunnel (WireGuard, SSH); otherwise a local collector scrapes loopback (below).

With the endpoint on loopback (the packaged titer.conf has `admin` and `admin_users` as commented lines), Prometheus runs on the same machine, or a local collector scrapes it and forwards the samples.

**The packaged stack.** packaging/monitoring holds a Prometheus and Grafana setup for Docker Compose: a scrape configuration, the alert rules below and a provisioned dashboard. Its target is a titer on the same machine with the admin endpoint on 127.0.0.1:9180 and the login `prometheus` in its `admin_users` file:

```
make monitoring-password     # prints the line for titer's admin_users file
make monitoring-password TITER_ADMIN_USERS=/etc/titer/admin.users
make monitoring-up           # Prometheus http://127.0.0.1:9090, Grafana http://127.0.0.1:3000
make monitoring-down
```

`make monitoring-password` writes the password of the `prometheus` login into packaging/monitoring/titer.password (mode 600): with `TITER_ADMIN_USERS` set, it is taken from the `prometheus:` line of that file (no such line is an error); otherwise it is generated once and kept on later runs. Either way, the line `prometheus:PASSWORD` that titer's `admin_users` file needs is printed. `make monitoring-up` runs that step first, generates the Grafana `admin` password once into packaging/monitoring/.env (neither file is committed) and starts both containers on the host's network, listening on 127.0.0.1 only; Prometheus keeps 15 days of data in ~/.local/share/titer-monitoring (`MONITORING_DATA`).

| File | Content |
|---|---|
| `docker-compose.yml` | `prom/prometheus` and `grafana/grafana-oss`, pinned versions |
| `prometheus.yml` | job `titer`, target 127.0.0.1:9180, every 5 s, with the login |
| `alerts.yml` | the alert rules below |
| `grafana/provisioning/` | the Prometheus data source and the dashboard provider |
| `grafana/dashboards/titer.json` | the titer dashboard, Grafana's home page |

The files parse, and where Docker has the image, promtool accepts the scrape configuration with its rules:

```sh doctest needs=python-yaml
cd packaging/monitoring
python3 -c 'import json, sys, yaml
for f in sys.argv[1:]:
    json.load(open(f)) if f.endswith(".json") else yaml.safe_load(open(f))
print("parsed", len(sys.argv) - 1, "files")' docker-compose.yml prometheus.yml alerts.yml \
    grafana/provisioning/datasources/prometheus.yml grafana/provisioning/dashboards/titer.yml grafana/dashboards/titer.json
if docker image inspect prom/prometheus:v3.5.0 >/dev/null 2>&1; then
    pw=$(mktemp); echo test > "$pw"; chmod 644 "$pw"
    docker run --rm --entrypoint promtool -v "$PWD/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
        -v "$PWD/alerts.yml:/etc/prometheus/alerts.yml:ro" -v "$pw:/etc/prometheus/titer.password:ro" \
        prom/prometheus:v3.5.0 check config /etc/prometheus/prometheus.yml >/dev/null; rm -f "$pw"
fi
```
```
parsed 6 files
```

**The titer-monitoring package.** On a machine that runs titer from a package, `titer-monitoring` (docs/INSTALL.md "titer-monitoring", titer-monitoring(8)) holds the same scrape configuration, alert rules and dashboard for the distribution's Prometheus and Grafana, run as two services of its own on loopback (Prometheus 127.0.0.1:9095, Grafana 127.0.0.1:3000) and started only by `titer-monitoring enable`, which also adds the login `prometheus` to titer's `admin_users` file and copies its password for Prometheus. On Debian and Ubuntu, `titer-monitoring setup-repo` adds Grafana's APT repository first (its key checked against a pinned fingerprint) and installs the missing `prometheus` and `grafana`:

```
titer-monitoring setup-repo      # Debian and Ubuntu only
sed -i 's|^#   admin 127.0.0.1:9180$|admin 127.0.0.1:9180|; s|^#   admin_users |admin_users |' /etc/titer/titer.conf
titer-monitoring enable
systemctl restart titer
titer-monitoring status
```

packaging/test-installed-monitoring.sh runs these lines in containers of Fedora, Rocky Linux 9, AlmaLinux 10, Debian 12 and 13, Ubuntu 24.04 and 26.04 (systemd) and Alpine (OpenRC) and checks the target up, the alert rules loaded and the dashboard served by Grafana. The package's files parse, and where Docker has the image, promtool accepts its scrape configuration with the rules at the paths the package installs them to:

```sh doctest needs=python-yaml
cd packaging/monitoring
python3 -c 'import sys, yaml
for f in sys.argv[1:]:
    yaml.safe_load(open(f))
print("parsed", len(sys.argv) - 1, "files")' package/prometheus.yml alerts.yml \
    package/grafana/provisioning/datasources/prometheus.yml package/grafana/provisioning/dashboards/titer.yml
grep -c '^[A-Z_]*=' package/titer-monitoring.conf
if docker image inspect prom/prometheus:v3.5.0 >/dev/null 2>&1; then
    pw=$(mktemp); chmod 644 "$pw"
    docker run --rm --entrypoint promtool -v "$PWD/package/prometheus.yml:/etc/titer-monitoring/prometheus.yml:ro" \
        -v "$PWD/alerts.yml:/etc/titer-monitoring/alerts.yml:ro" -v "$pw:/etc/titer-monitoring/titer.password:ro" \
        prom/prometheus:v3.5.0 check config /etc/titer-monitoring/prometheus.yml >/dev/null; rm -f "$pw"
fi
```
```
parsed 4 files
6
```

**Log rotation.** The packages install /etc/logrotate.d/titer for /var/log/titer/*.log and *.jsonl (and the instances' subdirectories): daily, 14 kept, compressed a day late, `su titer titer`, and a reload afterwards, which makes titer open the file at its path again. Lines written between the move and the reload still go to the moved file. `access_log syslog` (or `syslog json`) sends each line to /dev/log instead (facility daemon, severity info, tag `titer`); a syslog daemon that falls behind loses messages, never holds up a connection.

## Client side

The clients change nothing; Prometheus and Grafana are the monitoring's clients (above), the titerctl commands `stats`, `metrics`, `top` and `conns` read the same counters (chapter 18). A client of the proxy is named in every record as `client_address` says: here by its hash.

## Checks

Traffic from a client: two allowed requests and a denied one:

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://ads.example/
```
```
200
200
403
```

**/metrics** answers only with the login; with it, the counters of the three connections (their access-log lines are written as each ends, so the check waits for them):

```sh lab router
curl -s -o /dev/null -w 'no login: %{http_code}\n' http://127.0.0.1:9180/metrics
n=$(mktemp)
printf 'machine 127.0.0.1 login prometheus password %s\n' "$(cut -d: -f2 /etc/titer/admin.users)" > "$n"
for i in $(seq 50); do curl -s --netrc-file "$n" http://127.0.0.1:9180/metrics | grep -q '^titer_connections_closed_total 3$' && break; sleep 0.2; done
curl -s --netrc-file "$n" http://127.0.0.1:9180/metrics |
    grep -E '^titer_connections_(accepted|closed|denied)_total |^titer_connections_ended_total\{result="(ok|denied)"\}|^titer_deny_answers_total\{answer="page"\}|^titer_host_connections_total\{host="ads.example"\}|^# TYPE titer_connection_duration_seconds '
rm -f "$n"
```
```
no login: 401
titer_connections_accepted_total 3
titer_connections_closed_total 3
titer_connections_denied_total 1
titer_deny_answers_total{answer="page"} 1
titer_connections_ended_total{result="ok"} 2
titer_connections_ended_total{result="denied"} 1
# TYPE titer_connection_duration_seconds histogram
titer_host_connections_total{host="ads.example"} 1
```

(curl reads the login from a file of the netrc format, made by `mktemp` with mode 0600: on its command line the password would be readable by every local user while curl runs.)

**/stats** has the same counters as JSON, with the largest hosts and the clients, named by their hash:

```sh lab router
n=$(mktemp)
printf 'machine 127.0.0.1 login prometheus password %s\n' "$(cut -d: -f2 /etc/titer/admin.users)" > "$n"
curl -s --netrc-file "$n" 'http://127.0.0.1:9180/stats?top=2' | jq -c '.connections, [.hosts[] | {host, conns, denied}], [.clients[] | .client | test("^h:[0-9a-f]{16}$")]'
rm -f "$n"
```
```
{"accepted":3,"active":0,"closed":3,"denied":1,"refused_limit":0,"refused_loop":0}
[{"host":"www.example.com","conns":2,"denied":0},{"host":"ads.example","conns":1,"denied":1}]
[true]
```

**The access log** in the chosen fields, no client address (the hash in its place), and the TLS version of the CONNECT's hello:

```sh lab router
awk '{ print $3, $5, $6, $7, $8 }' /var/log/titer/access.log
grep -c ' tls=1.3' /var/log/titer/access.log
grep -c '10.1.0.2\|192.168.1.20' /var/log/titer/access.log || true
```
```
lan www.example.com tls rule=3 ok
lan www.example.com http rule=3 ok
lan ads.example http rule=2 denied
1
0
```

**Deny events and accounting.** The denial went to the collector, and the totals reached Redis within the second:

```sh lab router needs=redis
for i in $(seq 50); do titerctl metrics | grep -q '^titer_events_total{result="sent"} 1$' && break; sleep 0.1; done
titerctl metrics | grep -E '^titer_events_total\{result="(sent|dropped|failed)"\}'
for i in $(seq 50); do [ "$(redis-cli -h 10.0.0.5 HGET titer:acct:host:www.example.com conns)" = 2 ] && break; sleep 0.1; done
redis-cli -h 10.0.0.5 HGET titer:acct:host:www.example.com conns
redis-cli -h 10.0.0.5 HGET titer:acct:host:ads.example denied
titerctl metrics | grep -c '^titer_account_pushes_total{result="ok"} [1-9]'
```
```
titer_events_total{result="dropped"} 0
titer_events_total{result="sent"} 1
titer_events_total{result="failed"} 0
2
1
1
```

**titerctl top** reads the accounting tables:

```sh lab router
titerctl top hosts 2 conns | awk '{ print $1, $2, $3 }'
```
```
HOST CONNS DENIED
www.example.com 2 0
ads.example 1 1
```

**The alert rules** of packaging/monitoring/alerts.yml (the thresholds are starting points, to be tuned per site):

every rule with its alert name, its expression, the time the expression holds before the alert fires, and its summary.

| Alert | What it means | Where to look |
|---|---|---|
| `TiterDown` | the scrape fails: titer is not running, or the endpoint refuses the login | `systemctl status titer`, the error log, `admin_users` |
| `TiterRefusingByLimit` | clients are turned away before any rule | `max_connections`, `max_connections_per_client`, `titerctl top clients` |
| `TiterLoops` | connections reach titer addressed to titer | the firewall redirect (it must skip titer's own traffic), proxy settings and `via` chains |
| `TiterBackendDown` | an upstream of a list fails its health checks or connections | the upstream itself, `health_*` settings |
| `TiterEventsDropped` | the events queue overflowed | the destination's speed and reachability, a flood of denials |
| `TiterAccountPushFailing` | Redis did not take a push; the totals there fall behind | Redis reachability, the error log's lost-update count |
| `TiterAdminRefusing` | the endpoint refuses requests | a wrong password in Prometheus, too many scrapers, someone guessing logins (`backoff`, `auth-rate`) |

tests/integ/test_dashboard.py runs the real Prometheus and Grafana against a titer with traffic of every kind and compares every panel with titer's own `/metrics`.

## Logs and Grafana

The dashboard (packaging/monitoring/grafana/dashboards/titer.json, which doccheck holds to every metric family of chapter 23) shows, per instance:

| Row | Panels |
|---|---|
| Connections | accepted, closed and denied per second; refusals before any rule by reason; throughput of TCP and of QUIC/UDP; open connections and QUIC flows over time |
| Hosts | the ten hosts with the most bytes, the most connections and the most denials in the time range |
| Upstreams | each address of an upstream list up or down, and its open connections |
| QUIC, DNS, events | QUIC flows ended by result; DNS queries by answer and forwarding failures; deny events and accounting pushes; connections ended by result and by duration; connections and bytes per proxy login; SOCKS requests by version (`4`, `4a`, `5`) |
| Admin endpoint | renders and refusals |
| Overview | up, uptime, open connections, QUIC flows open, rules in use, version |

The host panels count the selected time range, a host first seen in it with its whole count; they need accounting (`account_max` above 0). A panel without a value (a feature not in use, nothing in the range, no host denied) shows `No Data` alone, without an empty chart; the host panels are bar charts, the largest first; the counts of the first row show 0. The panels name no instance: the licence row shows the state alone.

The metrics a site watches most, with a query each:

| Metric | Query | Shows |
|---|---|---|
| `titer_connections_accepted_total` | `rate(titer_connections_accepted_total[5m])` | connections per second |
| `titer_connections_denied_total` | `rate(titer_connections_denied_total[5m])` | denials per second |
| `titer_connections_refused_total{reason}` | `increase(titer_connections_refused_total{reason="limit"}[10m]) > 0` | turned away at the limits, or loops |
| `titer_connection_duration_seconds` | `histogram_quantile(0.95, sum by (le) (rate(titer_connection_duration_seconds_bucket[5m])))` | how long connections last |
| `titer_events_total{result}` | `increase(titer_events_total{result="dropped"}[10m]) > 0` | deny events sent, dropped, failed |
| `titer_account_pushes_total{result}` | `increase(titer_account_pushes_total{result="failed"}[15m]) > 0` | pushes to `account_redis` |
| `titer_admin_refused_total{reason}` | `rate(titer_admin_refused_total[5m]) > 0.2` | admin requests refused: `auth`, `backoff`, `auth-rate`, `limit`, `rate` |
| `titer_admin_renders_total{body}` | `rate(titer_admin_renders_total[5m])` | bodies rendered: heavy scraping shows as requests without renders |

A histogram as /metrics shows it, the buckets in seconds (abridged: /metrics has the buckets 0.01, 0.1, 0.5, 1, 5, 30, 60, 300, 1800 and 3600 seconds and +Inf; the lab block of Checks prints them):

```
# TYPE titer_connection_duration_seconds histogram
titer_connection_duration_seconds_bucket{le="0.01"} 1
titer_connection_duration_seconds_bucket{le="0.1"} 3
titer_connection_duration_seconds_bucket{le="+Inf"} 3
titer_connection_duration_seconds_sum 0.044
titer_connection_duration_seconds_count 3
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Prometheus shows the target down with 401 | a wrong password in `password_file`, or `admin_users` changed | the file's line; `titerctl reload` after editing `admin_users` |
| 429 or 503 from the admin endpoint | more than 10 requests a second from one address, or 64 connections | a scrape interval of 1 s or more; fewer scrapers; `titer_admin_refused_total{reason}` says which |
| `401 login refused ... try again in N s` | a failed login from that address (or its network) started a backoff | the right password, then wait; titerctl needs none |
| `titer -t` warns `admin ADDR has no admin_users: ... can read the statistics ...` | the endpoint is open to every local user | `admin_users FILE`, or `admin_users none` when that is wanted |
| the start fails: `/etc/titer/admin.users: Permission denied` | the login file belongs to root with mode 0600; the unit runs titer as its own user | `chown titer: /etc/titer/admin.users` (the same for the key of `client_address hash`) |
| the start fails: `client_address hash: key file /etc/titer/client.key: readable or writable by others than its owner` | the key file's mode lets its group or others read it (taken before 1.0.0, refused since) | `chmod 600 /etc/titer/client.key`, owner root or titer |
| the host panels are empty | `account_max 0`, or no traffic in the range | `account_max` above 0 |
| `titer_events_total{result="failed"}` grows | the collector answers other than 2xx, or is not reachable | the collector; the error log names it once and again when it works |
| `titer_events_total{result="dropped"}` grows | more than 1024 events wait: a slow collector or a flood of denials | the collector's speed; fewer destinations; the flood itself |
| Redis totals stay behind the access log | pushes failed (`titer_account_pushes_total{result="failed"}`); a failed push is not repeated (it would count twice) | Redis reachability; the totals in Redis are a lower bound by design |
| `titerctl top clients` says accounting per client is off | `account_clients no` | `account_clients yes` (a restart) |
| the access log keeps writing to a rotated file | no reload after the move | the packaged logrotate file (it reloads), or `systemctl reload titer` in `postrotate` |
| `titer-monitoring status` says `titer target down` | the password in /etc/titer-monitoring/titer.password is not that of the login `prometheus` in `admin_users` (the file was edited), or titer has no admin endpoint yet | `titer-monitoring enable` again (it copies the login's password again); after `admin` was added to titer.conf, a restart of titer |
| `titer-monitoring enable` says `no grafana program` | Debian and Ubuntu have no Grafana package | `titer-monitoring setup-repo` (Grafana's APT repository and the package `grafana`; docs/INSTALL.md "titer-monitoring") |
| `setup-repo` says `is not the key` | the key at apt.grafana.com has another fingerprint than `GRAFANA_APT_KEY_FPR` (a replaced key, or not Grafana's) | the fingerprint Grafana Labs publish, compared by hand, as `GRAFANA_APT_KEY_FPR` in /etc/titer-monitoring/titer-monitoring.conf |
| a second Prometheus on port 9090 | Debian and Ubuntu start the service of the package `prometheus` on installation | `systemctl disable --now prometheus`; titer-monitoring runs its own on 9095 |
| a record names a client by `h:...` and the address is needed | `client_address hash` | the key file and an address list: whoever has the key can compute the hash of every address |

## Undo

`admin`, `admin_users`, `events`, `events_format`, `account_redis`, `account_interval` and `client_address` are removed from titer.conf; a reload applies the login file and the access log, a restart the endpoint, the events and the accounting settings. Then the secrets and the fleet's totals go:

```sh lab router needs=redis os=linux
rm -f /etc/titer/admin.users /etc/titer/client.key
redis-cli -h 10.0.0.5 --scan --pattern 'titer:acct:*' | xargs -r redis-cli -h 10.0.0.5 DEL > /dev/null
ls /etc/titer/admin.users /etc/titer/client.key 2>&1 | grep -c 'No such file'
redis-cli -h 10.0.0.5 --scan --pattern 'titer:acct:*' | wc -l
```
```
2
0
```

On OpenBSD and FreeBSD, wc(1) pads its count to eight places:

```sh lab router needs=redis os=openbsd,freebsd
rm -f /etc/titer/admin.users /etc/titer/client.key
redis-cli -h 10.0.0.5 --scan --pattern 'titer:acct:*' | xargs -r redis-cli -h 10.0.0.5 DEL > /dev/null
ls /etc/titer/admin.users /etc/titer/client.key 2>&1 | grep -c 'No such file'
redis-cli -h 10.0.0.5 --scan --pattern 'titer:acct:*' | wc -l
```
```
2
       0
```

(With the key gone, the hashes already written in logs can no longer be linked to addresses.) `titer-monitoring disable` stops the services of the package `titer-monitoring` and leaves them out of the boot; its purge (`apt purge titer-monitoring`) removes its passwords and data; the removal takes the login `prometheus` out of `admin_users` when `enable` added it, a login written by hand leaves when its line is deleted there (a reload applies it). `make monitoring-down` stops the packaged stack; its data stays in ~/.local/share/titer-monitoring, and the generated passwords in packaging/monitoring/titer.password and packaging/monitoring/.env, until removed.
