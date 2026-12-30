# titer monitoring

This document is the reference of everything titer reports about its work: the read-only HTTP endpoint with `/metrics` (Prometheus) and `/stats` (JSON), the reading commands of `titerctl`, the access log, accounting per host and per client, deny events for other systems, and how client addresses appear in all of these records. Its tables are also those of the handbook's chapter 23. Setting it up (a scrape with a login, the packaged Prometheus and Grafana, the alerts) is the handbook's chapter 17; the commands that change titer at run time are chapter 18; the settings named here are in titer.conf(5).

Contents: [What titer reports](#what-titer-reports) · [The admin endpoint](#the-admin-endpoint) · [/metrics](#metrics) · [/stats](#stats) · [titerctl stats, top and conns](#titerctl-stats-top-and-conns) · [Access log](#access-log) · [Accounting](#accounting) · [Deny events](#deny-events) · [Client addresses in titer's own records](#client-addresses-in-titers-own-records) · [Prometheus and Grafana](#prometheus-and-grafana) · [Alerts](#alerts)

## What titer reports

| channel | what it carries | when | configured by |
|---|---|---|---|
| `GET /metrics` | counters and gauges in the Prometheus text format | on request | `admin`, `admin_users` |
| `GET /stats` | the same counters as JSON, with the largest hosts and clients and the upstreams | on request | `admin`, `admin_users` |
| `titerctl stats`, `metrics`, `top`, `conns` | the same over the control socket, and the open connections | on request | `admin_socket` |
| access log | one line per finished connection, QUIC flow and answered DNS query | as each ends | `access_log`, `dns_access_log` |
| error log | titer's own messages; with `log` on a rule, each decision of that rule | as they happen | `error_log`, `log_level` |
| deny events | one JSON object per denied connection, to Redis, a unix socket or HTTP | as each is denied | `events` |
| `account_redis` | the per-host and per-client totals added to Redis hashes | every `account_interval` and at stop | `account_redis`, `account_interval` |

Every counter starts at zero when a titer process starts; a binary upgrade starts a new process, so the counters start again there too (Prometheus' `rate()` and `increase()` take that as a counter reset). Accounting is on by default (1024 rows per table); everything else is off until configured.

```titer-conf
listen 0.0.0.0:443 transparent name=lan
admin 127.0.0.1:9100
admin_users /etc/titer/admin.users
admin_socket /run/titer/titer.sock
access_log /var/log/titer/access.log json
account_max 10000
events unix:/run/siem/titer.sock
events http://10.0.0.20:8080/titer/deny
account_redis redis://:secret@10.0.0.30/3/titer:acct
account_interval 5m
```

## The admin endpoint

`admin ADDRESS:PORT` opens a read-only HTTP endpoint with two paths: `GET /metrics` answers in the Prometheus text format, `GET /stats` (or `/stats?top=N`) in JSON. Other paths get `404`, other methods `405`, a request that cannot be read `400`. Nothing can be changed through this endpoint, but it shows host names and client addresses, so it belongs on loopback or a management network. Without `admin_users` `titer -t` and the start warn, on loopback too (every local user reaches loopback): everyone who can reach it can read the statistics. `admin_users none` says that no login is wanted and keeps the warning away. On an address that is not loopback titer warns at start that logins and statistics cross the network unencrypted (with `admin_users`). titer does not start when the address cannot be bound.

### Logins

`admin_users` names a file of logins in the format of `proxy_users`, one `user:password` per line, readable by titer only (`chmod 600`; titer warns otherwise). With it every request needs HTTP Basic authentication:

```
# /etc/titer/admin.users
prometheus:a-long-random-password
```

| request | answer |
|---|---|
| no `Authorization` header | `401 authorization required` with `WWW-Authenticate: Basic realm="titer"`; no backoff (a browser's first request, its `/favicon.ico` request) |
| a wrong login | `401 login failed`, and the backoff below starts for that client address |
| a login during a backoff (of the address; of its network for an untrusted address beyond the network's two checks of the backoff) | `401 login refused: ... from this address` (or `network`) `, try again in N s` with `Retry-After`; the login is not checked |
| a login of an untrusted address beyond the checked logins (5 a second, 10 at once in all; those of networks with recent failures 3 a second, 6 at once of it) | `429 too many logins to check` with `Retry-After: 1`; the login is not checked |
| a valid login | the answer |

The password is compared in constant time. The file is read again at every reload; a broken file is refused and the logins in use are kept. Basic authentication sends the password in clear text: off loopback, the endpoint belongs on a trusted network. `titerctl` needs no password: the control socket keeps its file mode and peer check.

```
$ curl -s -u prometheus:a-long-random-password 127.0.0.1:9100/stats?top=5 | jq .hosts
$ curl -s -o /dev/null -w '%{http_code}\n' 127.0.0.1:9100/metrics
401
```

### Limits

The endpoint cannot be used to load titer or to keep others out for long. It has a thread of its own (titerctl has another one: HTTP clients cannot delay it), which serves every connection without blocking, one request per connection, within fixed limits:

| limit | value | beyond it |
|---|---|---|
| connections at a time | 64 | 503 at once, counted as `limit` |
| connections at a time per client address (IPv6: per /64) | 8 | 429 at once, `limit` |
| requests per client address | 10 a second, 20 at once | 429 at once, `rate` |
| request head | 8192 bytes, within 2 s | closed without an answer |
| writing the answer | 2 s | closed |
| `/stats?top=N` | N up to 1000 | N counts as 1000 |
| rendering a body (`/metrics`; `/stats` per N) | once a second; the requests in between get the same body | |
| bodies rendered in all | 8 a second | 429, `rate` |
| after a failed login (`admin_users`) | the logins of the client address are not checked for 250 ms, doubled with each further failure up to 8 s; a minute without failure starts again, as does a successful login when every failure of the address since its count began was of the same user (a login of another user clears nothing). Per network (IPv4 /24, IPv6 /48), once two of its addresses failed in a row (an address counted once, and no longer once it cleared its count): each failure steps the network's backoff and holds the failing address as long; in each backoff two logins of its untrusted addresses are checked (a right one served), the others not. Trusted: an address that logged in well in the last day | 401 `login refused` with `Retry-After`, `backoff` |
| logins of untrusted addresses checked | 5 a second, 10 at once in all; of it networks with recent failures (in a side-table slot shared by a collision: addresses with recent failures) 3 a second, 6 at once (trusted addresses not counted) | 429, `auth-rate` |
| client addresses remembered | 256 (the one seen longest ago is replaced) | |

A scrape interval of a second or more never meets these limits. Each refused request is counted in `titer_admin_refused_total{reason}` (`auth` for a missing or wrong login, `backoff` for a login during a backoff, `auth-rate` for a login beyond the rate of checked logins); a new operator address inside a network that someone is guessing from waits out the network's backoff (8 s at most), or uses a trusted address, another network or titerctl on `admin_socket`; `titer_admin_renders_total{body}` counts the bodies rendered, so heavy scraping shows as requests without renders. `/stats` has both under `"admin"`.

The trade-off, plainly: with unlimited addresses an attacker can neither be stopped completely nor made unable to delay others. These limits keep the guesses at most 5 a second in all (10 at once) and two per network and backoff, while a known address always gets in and a new operator address inside an attacked network gets in within one backoff (8 s at most) or at once from another network or through titerctl.

## /metrics

The answer is the Prometheus text format 0.0.4 (`# HELP` and `# TYPE` before each family, each family once). Label values are escaped as the format requires.

| metric | type | meaning |
|---|---|---|
| `titer_build_info{version,commit,package,revision}` | gauge | always 1; the version, the commit of the build, the version of its package and the release revision as labels (`commit` and `package` empty and `revision` 0 when unknown) |
| `titer_uptime_seconds` | gauge | seconds since this process started |
| `titer_connections_accepted_total` | counter | connections accepted |
| `titer_connections_active` | gauge | connections open now |
| `titer_connections_closed_total` | counter | connections finished |
| `titer_connections_denied_total` | counter | denied by a rule or the default |
| `titer_internal_pages_total{page,scheme}` | counter | answers of the router's own host (`pages_host`), before any rule, by page (`index`, `denied`, `sign-in`, `not-found`, `method`, `misdirected`: a request in a tunnel to the host or a TLS session for it that names another host) and scheme (`http`, `https`) |
| `titer_internal_page_failures_total{reason}` | counter | the router's own hosts asked for over TLS without a session of titer's, answered with the alert unrecognized_name: `unable` (the host is served over plain HTTP only there, or a CONNECT or SOCKS request to its port 443 was refused), `limit` (the sessions under way, the share of this client's address or of its IPv6 /64, or the pool of the host's sessions), `refused`, `timeout`, `failed` (the session ended) |
| `titer_connections_ended_total{result}` | counter | finished TCP connections by the result of their access-log line (every result of "Access log" below, `other` for none of them) |
| `titer_connection_duration_seconds`: `titer_connection_duration_seconds_bucket{le}`, `titer_connection_duration_seconds_sum`, `titer_connection_duration_seconds_count` | histogram | how long finished TCP connections lasted (`ms=`): buckets `le` 0.01, 0.1, 0.5, 1.0, 5.0, 30.0, 60.0, 300.0, 1800.0, 3600.0 and +Inf seconds, their sum and number |
| `titer_socks_requests_total{version}` | counter | requests a socks listener served (CONNECT, UDP ASSOCIATE), by the version the client spoke: `4`, `4a` (SOCKS 4 with a host name), `5`; refused requests are not counted (build feature socks) |
| `titer_user_connections_total{user}` | counter | finished connections per proxy login, as `log_user` names it (none with `log_user none`); the first 4096 logins, the rest as `(other)` |
| `titer_user_bytes_total{user,direction}` | counter | their bytes, `up` and `down` |
| `titer_bytes_total{direction}` | counter | bytes relayed by TCP connections, `up` (client to server) and `down`, counted as they move (a connection that lasts hours shows its throughput all along) |
| `titer_bytes_total{direction,proto}` | counter | with a quic listener: the bytes of its flows as they move, `proto` `quic` or `udp`; the samples without `proto` stay the TCP connections' |
| `titer_quic_flows_total{listener,result}` | counter | with a quic listener: flows ended, per listener (its name, or its address) and access-log result (`closed`, `denied`, `refused`, `loop`, `no-destination`, `bad-hello`, `hello-timeout`, `resolve-failed`, `resolve-timeout`, `drained`, `stopped`, `killed`) |
| `titer_quic_flows_active{listener}` | gauge | flows open now, per quic listener |
| `titer_bytes_total{direction,proto="handover"}` | counter | with a listener with `handover`: the bytes of the connections the kernel carries, IP and TCP headers included, as connection tracking counts them (read every 1 to 30 s) |
| `titer_handover_active` | gauge | with a listener with `handover`: connections the kernel carries now |
| `titer_handover_pending` | gauge | with a listener with `handover`: connections not decided yet, or whose first bytes the server has not acknowledged yet; UDP flows whose handshake is under way, or whose datagrams are still dropped after a denial |
| `titer_handover_relayed_total` | counter | with a listener with `handover`: connections left to the listener at their SYN (a rule may need the relay, a drain, or no room) |
| `titer_handover_ended_total{result}` | counter | with a listener with `handover`: handed-over connections ended, per access-log result (the list under "Access log") |
| `titer_forward_dropped_total{proto,port}` | counter | with feature firewall and `firewall_forward deny` (titer.conf(5)): forwarded packets of the clients of `firewall_interfaces` that titer did not take, dropped by the chain `forward_deny`, per protocol (`tcp` or `udp`, and with `firewall_forward deny strict` every other protocol but ICMP and ICMPv6: `gre`, `esp`, `sctp`, `ipv6` for IPv6 in IPv4, ... or the number) and destination port (a later IP fragment counts as port `0`); 128 protocol and port pairs apart, the rest of each protocol as `port="other"`; counted through NFLOG, at most 1000 drops a second (more are dropped but not counted) |
| `titer_forward_drop_log{reason}` | gauge | 1 while titer reads the drops (NFLOG group 29801 bound, `reason="counting"`), 0 when it cannot: `restart_needed` (started without `CAP_NET_ADMIN`, or deny turned on by a reload: the group is bound only at a start, before the user switch, or handed over by a binary upgrade), `busy` (the group held by another process), `module_missing` (the kernel module nfnetlink_log is not loaded: `titer system apply` loads it; a titer that kept `CAP_NET_ADMIN` binds the group within a second, any other at its next restart), `sandbox` (a sandbox refuses netlink sockets: a unit's `RestrictAddressFamilies=` without `AF_NETLINK`), `error`, `off` (deny no longer asked for); present with `firewall yes` and `firewall_forward deny`, or after drops were counted |
| `titer_forward_drop_log_lost_total` | counter | times the kernel discarded drop messages because titer read them too slowly (the drops themselves still happened) |
| `titer_dns_queries_total{listener,answer}` | counter | with a dns listener: queries answered, per listener (its name, or its address) and answer kind (`answered`, `blocked`, `nodata`, `forwarded`, `servfail`, `refused`, `internal`: a name of the router's own (`pages_host`), answered before any rule; see docs/ADMIN.md "Queries in the access log and the metrics") |
| `titer_dns_forward_failures_total` | counter | with a dns listener: tries of forwarded queries that got no usable reply; the next server of `dns_upstream` is asked, SERVFAIL after the last |
| `titer_rules` | gauge | rules in use, `titerctl rules add` included |
| `titer_backend_up{backend}` | gauge | 1 when an upstream of a list is up, 0 while health checks or failed connections mark it down; an upstream a reload took out is no longer listed |
| `titer_backend_active{backend}` | gauge | connections open to that upstream |
| `titer_host_connections_total{host}` | counter | finished connections per host name |
| `titer_host_denied_total{host}` | counter | denied connections per host name: the 10000 hosts with the most denials, hosts without a denial left out (a denied host moves no bytes, so it is chosen apart from the byte families) |
| `titer_host_up_bytes_total{host}`, `titer_host_down_bytes_total{host}` | counter | bytes per host name and direction |
| `titer_events_total{result}` | counter | deny events `queued`, `dropped` (queue full), `sent` and `failed` (per destination) |
| `titer_account_pushes_total{result}` | counter | pushes to `account_redis`, `ok` or `failed` |
| `titer_admin_refused_total{reason}` | counter | requests to the admin endpoint refused: `auth` (401), `limit`, `rate`, `backoff`, `auth-rate` (see [Limits](#limits)) |
| `titer_admin_renders_total{body}` | counter | bodies rendered for the admin endpoint, `metrics` or `stats` (at most once a second each) |
| `titer_error_answers_total{answer}` | counter | connections that failed before anything was relayed, by what the client got: `page` (502, 504 or 508 with the error page or its text: a plain HTTP request, a `CONNECT`), `alert` (the TLS alert unrecognized_name or internal_error), `reply` (a SOCKS reply code); a reset is not counted |
| `titer_deny_answers_total{answer}` | counter | denied connections by what the client got: `page` (the 403 page or text of a plain HTTP request or of a `CONNECT`), `alert` (the TLS alert access_denied), `close`, `reset`, `reply` (a SOCKS reply code: 2, SOCKS 4: 91) |
| `titer_connections_refused_total{reason}` | counter | refused by titer itself, whatever the rules say: `limit` (`max_connections`, `max_connections_per_client`; before any rule) or `loop` (addressed to titer itself: a listener, the admin endpoint, a socks UDP datagram to a dns or quic listener; or its own name in `Via`; the access-log line names the rule that held, `rule=0` for a request refused by its `Via`) |

Which series exist:

- The quic and dns families appear only when titer has a listener of that mode; `titer_quic_flows_total` then has a sample for every listener and result, zeros included, and so has `titer_dns_queries_total` for every listener and answer kind.
- `titer_backend_*` has one series per upstream address of an `upstream` list with more than one entry, from its first health check or the first connection sent to it (with `health_check off`: the first connection).
- The per-host series exist only while accounting is on; there is one per accounting row, up to the 10000 host names with the most bytes (with more rows `/metrics` would be too large to scrape; `/stats` and `titerctl top` show the others). The rows of addresses (connections without a host name), `(none)` (without a destination) and `(other)` (names beyond `account_max`) are series too.
- Per-client totals are not exported as metrics (they can be many, and they are personal data); they are in `/stats` and `titerctl top clients`, named as `client_address` says, or left out with `account_clients no`.

Queries that answer the usual questions:

| question | PromQL |
|---|---|
| connections per second | `rate(titer_connections_accepted_total[5m])` |
| share of connections denied | `rate(titer_connections_denied_total[5m]) / rate(titer_connections_closed_total[5m])` |
| throughput in bytes per second, both ways | `sum by (direction) (rate(titer_bytes_total[5m]))` |
| the ten host names with the most bytes in the last hour | `topk(10, sum by (host) (increase(titer_host_up_bytes_total[1h]) + increase(titer_host_down_bytes_total[1h])))` |
| the ten most denied host names in the last hour, hosts first denied in that hour included | `topk(10, sum by (host) ((increase(titer_host_denied_total[1h]) and titer_host_denied_total offset 1h) or titer_host_denied_total) > 0)` |
| QUIC flows that never got a usable hello | `sum by (listener) (rate(titer_quic_flows_total{result=~"bad-hello\|hello-timeout"}[5m]))` |
| DNS answers that were blocks | `sum by (listener) (rate(titer_dns_queries_total{answer="blocked"}[5m]))` |
| upstreams down | `titer_backend_up == 0` |

## /stats

`GET /stats` answers one JSON object (`Content-Type: application/json`) with the counters of `/metrics`, the `top` largest rows of each accounting table (by bytes, both directions together; default 20, `?top=N` up to 1000, `?top=0` for none) and the upstreams. An answer of a titer with one proxy listener, an upstream list and five connections, one of them denied (`/stats?top=3`):

```
{
 "version": "1.0.0", "commit": "5b4f9591", "package": "1.0.0-54", "revision": 54, "uptime": 2, "rules": 3, "proxy_name": "edge-office", "roles": ["proxy"],
 "connections": {"accepted": 5, "active": 0, "closed": 5, "denied": 1, "refused_limit": 0, "refused_loop": 0},
 "bytes": {"up": 476, "down": 2196},
 "forward_drops": {"bound": false, "reason": "off", "lost": 0, "dropped": [], "flows": 0, "flows_evicted": 0, "unlogged": 0, "top": []},
 "quic": {"bytes": {"quic": {"up": 0, "down": 0}, "udp": {"up": 0, "down": 0}}, "flows": []},
 "accounting": true, "account_clients": true,
 "hosts": [
  {"host": "www.example.com", "conns": 3, "denied": 0, "up": 357, "down": 1647},
  {"host": "127.0.0.1", "conns": 1, "denied": 0, "up": 119, "down": 549},
  {"host": "ads.example", "conns": 1, "denied": 1, "up": 0, "down": 0}
 ],
 "clients": [{"client": "127.0.0.1", "conns": 5, "denied": 1, "up": 476, "down": 2196}],
 "backends": [
  {"addr": "127.0.0.1:18081", "up": true, "active": 0},
  {"addr": "127.0.0.1:18082", "up": true, "active": 0}
 ],
 "events": {"queued": 0, "dropped": 0, "sent": 0, "failed": 0},
 "account_pushes": {"ok": 0, "failed": 0},
 "admin": {"refused": {"auth": 0, "limit": 0, "rate": 0, "backoff": 0, "auth-rate": 0}, "renders": {"metrics": 0, "stats": 1}}
}
```

Every key is always present (lists may be empty); numbers are unsigned integers. `a.b` is key `b` of object `a`, `a[].b` key `b` of each element of list `a`. The test suite compares this table with a real answer key by key.

| key | type | meaning |
|---|---|---|
| `version` | string | titer's version, as `titer -V` prints it |
| `commit` | string | the commit of the build, `""` when unknown |
| `package` | string | the version of the build's package (`1.0.0-56`, `1.0.0p56`), `""` when unknown |
| `revision` | number | the release revision of the package version (`1.0.0-54` and `1.0.0p54` alike: 54), 0 when unknown or another form |
| `uptime` | number | seconds since this process started |
| `rules` | number | rules in use, `titerctl rules add` included |
| `proxy_name` | string | the name titer writes into `Via`: `proxy_name`, or a random `titer-` and 8 hex digits, new at each start |
| `roles` | list of strings | the listen modes of titer.conf, each once, in the order of the first listener of each: `transparent`, `tproxy`, `reverse`, `proxy`, `socks`, `sni`, `dns`, `quic` |
| `connections.accepted` | number | TCP connections accepted (`titer_connections_accepted_total`) |
| `connections.active` | number | TCP connections open now |
| `connections.closed` | number | TCP connections finished |
| `connections.denied` | number | denied by a rule or the default |
| `connections.refused_limit` | number | refused at `max_connections` or `max_connections_per_client` |
| `connections.refused_loop` | number | refused as a loop |
| `bytes.up` | number | bytes relayed client to server by TCP connections |
| `bytes.down` | number | bytes relayed server to client by TCP connections |
| `forward_drops.bound` | boolean | with feature firewall: titer reads the drops of `firewall_forward deny` (`titer_forward_drop_log`) |
| `forward_drops.reason` | string | `counting`, `restart_needed`, `busy`, `module_missing`, `sandbox`, `error` or `off`, as the label of `titer_forward_drop_log` |
| `forward_drops.lost` | number | times drop messages were lost (`titer_forward_drop_log_lost_total`) |
| `forward_drops.dropped[].proto` | string | the protocol of dropped packets, as in `titer_forward_dropped_total` |
| `forward_drops.dropped[].port` | number or string | the destination port (`"other"` for the ports beyond the 128 pairs counted apart) |
| `forward_drops.dropped[].packets` | number | packets dropped since titer started |
| `forward_drops.flows` | number | flows (client, protocol, destination address and port) whose refusals titer keeps for the access log, at most 4096 |
| `forward_drops.flows_evicted` | number | flows dropped from that table to make room (the least recently refused) |
| `forward_drops.unlogged` | number | refusals of flows dropped before a line named them, waiting for their one line of client `-` |
| `forward_drops.top[].client` | string | the 16 flows refused most, most first: the client, as `client_address` writes it |
| `forward_drops.top[].dst` | string | the destination address, with `:PORT` (`[ADDR]:PORT` for IPv6) for TCP, UDP and SCTP |
| `forward_drops.top[].proto` | string | the protocol (`tcp`, `udp`, `gre`, `esp`, `sctp`, `ipv6`, ... or its number) |
| `forward_drops.top[].port` | number | the destination port (TCP, UDP and SCTP only) |
| `forward_drops.top[].packets` | number | refusals of the flow since it was seen first |
| `forward_drops.top[].first` | number | when the flow was refused first (Unix time) |
| `forward_drops.top[].last` | number | when it was refused last (Unix time) |
| `quic.bytes.quic.{up,down}` | number | bytes of quic listeners' flows decided as QUIC, each way (zero without a quic listener) |
| `quic.bytes.udp.{up,down}` | number | bytes of quic listeners' flows decided as plain UDP, each way |
| `quic.flows[].listener` | string | a quic listener: its name, or its address without one |
| `quic.flows[].active` | number | flows of that listener open now |
| `quic.flows[].total.{closed,denied,refused,loop,no-destination,bad-hello,hello-timeout,resolve-failed,resolve-timeout,drained,stopped,killed}` | number | flows of that listener ended, per access-log result |
| `handover` | object or null | the connections of listeners with `handover`; null without one |
| `handover.active` | number | connections the kernel carries now |
| `handover.pending` | number | not decided yet, or not acknowledged by the server yet |
| `handover.relayed` | number | left to the listener at their SYN |
| `handover.{up,down}` | number | their bytes, IP and TCP headers included |
| `handover.total.{ok,client-closed,denied,bad-hello,malformed-http,internal-page,refused,connect-timeout,idle-timeout,hello-stalled,rules-changed,killed,drained,stopped}` | number | ended, per access-log result |
| `accounting` | boolean | accounting is on (`account_max` is not 0) |
| `account_clients` | boolean | the per-client table is kept (`account_clients yes`) |
| `hosts[].host` | string | a host name; for a connection without one its destination's address (or the name its client looked up for that address through a dns listener of this titer), `(none)` without a destination, `(other)` for names beyond `account_max` |
| `hosts[].conns` | number | finished connections of that name, denied ones included |
| `hosts[].denied` | number | denied connections of that name |
| `hosts[].up` | number | bytes client to server |
| `hosts[].down` | number | bytes server to client |
| `clients[].client` | string | a client, named as `client_address` says (`(other)` beyond `account_max`) |
| `clients[].conns` | number | finished connections of that client |
| `clients[].denied` | number | denied connections of that client |
| `clients[].up` | number | bytes client to server |
| `clients[].down` | number | bytes server to client |
| `backends[].addr` | string | an upstream address of an `upstream` list, as address and port (as for `titer_backend_up`, from its first health check or connection); only the addresses the rules in force name: one a reload took out leaves the list |
| `backends[].up` | boolean | it is up (`titer_backend_up`) |
| `backends[].active` | number | connections open to it |
| `events.queued` | number | deny events put in the queue |
| `events.dropped` | number | deny events dropped because the queue was full |
| `events.sent` | number | deliveries that succeeded, per destination |
| `events.failed` | number | deliveries that failed, per destination |
| `account_pushes.ok` | number | pushes to `account_redis` that succeeded |
| `account_pushes.failed` | number | pushes that failed (their updates are lost, see [Accounting](#accounting)) |
| `admin.refused.{auth,limit,rate,backoff,auth-rate}` | number | requests to the admin endpoint refused, per reason (see [Limits](#limits)) |
| `admin.renders.{metrics,stats}` | number | bodies rendered for the admin endpoint |

`hosts` and `clients` are empty when accounting is off; `clients` is empty with `account_clients no`. `/stats` has no dns counters: they are in `/metrics` only.

## titerctl stats, top and conns

The reading commands of `titerctl` serve the same data over the `admin_socket`, without HTTP and without a login (root and titer's own user only):

| command | output |
|---|---|
| `titerctl stats [N]` | the `/stats` object, with the N largest rows of each table (default 20, up to 100000) |
| `titerctl metrics` | the `/metrics` text |
| `titerctl top [hosts\|clients] [N] [bytes\|conns\|denied]` | a table of the N largest rows (default: hosts, 20, by bytes) |
| `titerctl conns` | the open connections and QUIC flows, one per line |

`titerctl top` prints a header and one row per host or client, ordered by bytes (both directions) or by connections, then by name:

```
$ titerctl top clients 3
CLIENT                                          CONNS     DENIED               UP             DOWN
192.168.2.23                                    18211          2         93810004       5512330051
192.168.2.7                                      9102        310          1032441        233019882
192.168.2.40                                      211          0            81022          9210331
```

`titerctl conns` prints one line per open connection, fields separated by one space:

```
$ titerctl conns
41 lan 192.168.2.7:51344 203.0.113.9:443 www.example.com relay up=517 down=48211 age=12s
57 q 192.168.2.7:40112 203.0.113.5:443 www.example.org flow up=2400 down=18102 age=3s proto=quic
```

| field | meaning |
|---|---|
| ID | the number `titerctl kill` takes; connections and flows share one counter, counted from 1 when titer starts, each accepted connection or new flow taking the next, never reused while titer runs; a binary upgrade carries the counter on (the new process starts 2^24 above the old one's last id, so that the ids of both stay apart while the old one drains) |
| listener | the listener's name, `-` without one |
| client | as `client_address` says |
| destination | address and port, `-` while the hello is read |
| host | the host name, `-` without one |
| state | TCP: `hello`, `classify`, `connect`, `via`, `relay`, `request`, `resolve`, `socks`, `closing`, `udp` (a SOCKS5 UDP association); QUIC flows: `hello`, `resolve`, `flow`, `dropped` |
| `up=`, `down=` | bytes so far, each way |
| `age=` | seconds since the connection was accepted |
| `proto=` | QUIC flows only: `quic` or `udp` |

## Access log

With `access_log FILE`, titer writes one line per finished connection:

```
2026-11-05T10:15:02Z lan 10.1.0.2:51234 10.2.0.2:443 www.example.com tls rule=3 ok up=517 down=48211 ms=840
```

| field | text | JSON key | meaning |
|---|---|---|---|
| time | `2026-11-05T10:15:02Z` | `time` | when the connection ended, UTC |
| listener | `lan` | `listener` | the listener's name (`-`; `""` in JSON, without one) |
| client | `10.1.0.2:51234` | `client` | as `client_address` says |
| destination | `10.2.0.2:443` | `dst` | where the client wanted to go, or with `upstream` the upstream that served it; `-` when there was none (denied before a destination was known) |
| host | `www.example.com` | `host` | the host name, `-` (`""`) without one |
| protocol | `tls` | `proto` | `tls`, `http` or `unknown` for TCP; `udp` for a SOCKS5 UDP association; `quic` or `udp` for the flows of quic listeners |
| rule | `rule=3` | `rule` | the deciding rule's position (`titerctl rules show`), 0 for the default |
| result | `ok` | `result` | how the connection ended, below |
| up | `up=517` | `up` | bytes client to server |
| down | `down=48211` | `down` | bytes server to client |
| duration | `ms=840` | `ms` | milliseconds from accept to the end |
| login | `user=alice` | `user` | the proxy login that succeeded (`proxy_users`), as `log_user` says (`full`, `hash`: `h:` and 16 hex digits, `none`); never a name tried with a wrong password; left out without one |

`access_log_format FIELD...` chooses the fields and their order; the default is the line above: `time listener client dst host proto rule result up down ms user`. Fields beyond the default:

| field | text | JSON key | meaning |
|---|---|---|---|
| `client_ip` | `client_ip=10.1.0.2` | `client_ip` | the address alone, as `client_address` says (`10.1.0.0/24` with truncate, `h:...` with hash) |
| `client_port` | `client_port=51234` | `client_port` | the client's port, only with `client_address full` (with truncate or hash it would single the client out again) |
| `alpn` | `alpn=h2,http/1.1` | `alpn` | the protocols the ClientHello offered, joined by `,` |
| `ja4` | `ja4=t13d1516h2_8daaf6152771_02713d6af862` | `ja4` | the ClientHello's JA4 fingerprint |
| `tls` | `tls=1.3` | `tls` | the highest TLS version the ClientHello offered |
| `ech` | `ech=no` | `ech` (true/false) | whether the ClientHello carried Encrypted Client Hello |
| `socks` | `socks=4a` | `socks` | the SOCKS version of a socks listener's request: `4`, `4a` (SOCKS 4 with a name) or `5`; left out for a request that was refused before it was served |
| `conn` | `conn=42` | `conn` | the connection's id, as in `titerctl conns` |

A field left out of the format is never written, which is how an address or a login is kept out of the file; a field without a value on a connection (no login, no TLS hello) is left out of that line, except the positional fields of the text line (`time listener client dst host proto result`, bare values, `-` when empty). Other fields are `NAME=VALUE`; a byte outside `!`..`~`, and `%` itself, is written `%XX`, so no value splits the line. QUIC flows have no login and no TLS facts in this version.

```titer-conf
listen 0.0.0.0:3129 transparent name=lan
access_log /var/log/titer/access.log json
# no client address, the TLS facts kept
access_log_format time conn host proto tls ja4 alpn ech rule result up down ms
```

With `access_log FILE json` the same fields are written as one JSON object per line:

```
{"time":"2026-11-05T10:15:02Z","listener":"lan","client":"10.1.0.2:51234","dst":"10.2.0.2:443","host":"www.example.com","proto":"tls","rule":3,"result":"ok","up":517,"down":48211,"ms":840}
```

Results of TCP connections: `ok`, `denied`, `client-closed`, `client-reset`, `upstream-reset`, `client-gone`, `upstream-gone`, `connect-failed`, `connect-timeout`, `via-failed`, `idle-timeout`, `malformed-http`, `bad-hello`, `bad-proxy-header`, `loop`, `no-destination`, `no-upstream`, `resolve-failed`, `resolve-timeout` (a name titer looks up: sni listeners, names in `upstream` and `via`), `shutdown`, `drained` (still open when a drain ended at `drain_timeout`), `killed` (ended by `titerctl kill`), `error`, and on proxy and socks listeners `bad-request`, `auth-required`, `user-feature` (a login without the feature `proxy_user_features` gives it), `user-revoked` (an open connection ended because its login left `proxy_users` or lost the feature it uses), `client-error` (the client's connection failed while titer read its request or answered it), and for rules with `header` `bad-request` and `bad-response`. `client-reset` and `upstream-reset` mean that side reset the connection or was already gone when titer wrote to it (a browser that closes a tab); `client-gone` and `upstream-gone` mean that side vanished without a close (a pulled cable, a machine switched off): its keepalive probes, or data titer sent to it, stayed unanswered for the time of `keepalive` (default 60 s + 3 x 10 s); `error` is anything else, and its reason is logged (`relay: client side: ...`). On proxy and socks listeners, a client that sends nothing within `hello_timeout` (browsers open spare connections to their proxy ahead of time) ends as `idle-timeout`; a request that is incomplete then is a `bad-request`. A name that resolves to `0.0.0.0` or `::` (the answer of DNS blocklists) ends as `no-destination` without a connection: that address would reach titer's own machine. What the client sees for each refusal is in docs/handbook/11-rule-model.md "deny, and what each client sees" and "Every refusal, and what the client sees"; a client refused at `max_connections_per_client` or `max_connections` gets no line (it is counted in `titer_connections_refused_total{reason="limit"}`; on a proxy listener it gets 429 or 503 with the page of `limit_page`).

Connections refused at `max_connections` or `max_connections_per_client` get no line (they are counted in `titer_connections_refused_total{reason="limit"}`).

Other lines in the same log:

- QUIC flows: the same fields with `quic` or `udp` as protocol and the flow results `closed`, `denied`, `hello-timeout`, `bad-hello`, `refused`, `no-destination`, `resolve-failed`, `resolve-timeout`, `loop`, `drained`, `stopped` and `killed` (handbook chapter 7).
- Connections of a listener with `handover`: the same fields; `up` and `down` are the kernel's counts, IP and TCP headers included. Results: `ok`, `client-closed` (it ended before it was released), `denied`, `bad-hello`, `malformed-http`, `internal-page` (a name of the router's own at another address), `refused` (its rule needs the relay since a reload), `connect-timeout` (the server did not answer the SYN), `idle-timeout`, `hello-stalled` (the client sends its first bytes only as they are acknowledged; its next connections go to the listener), `rules-changed` (cut after a reload), `killed`, `drained` and `stopped`.
- Queries of dns listeners: name and query type where connections have destination and host, `dns` as protocol, the answer kind as result and the rcode (docs/ADMIN.md "Queries in the access log and the metrics"); `dns_access_log no` leaves them out.

### Files, rotation and syslog

Directories of the access-log path that do not exist yet are created (mode 0750), so `/var/log/titer/access.log` works on a fresh system when titer starts as root. Every reload opens the file at the path again, so logrotate can move it away and send SIGHUP:

```
/var/log/titer/access.log {
    daily
    rotate 14
    compress
    delaycompress
    postrotate
        systemctl reload titer
    endscript
}
```

The packages install this as `/etc/logrotate.d/titer`, for `/var/log/titer/*.log`, with `missingok`, `notifempty` and `su titer titer` (the directory belongs to the service user, so logrotate works in it as that user; the reload in `postrotate` still runs as root), and with a `postrotate` that reloads through systemd or, where systemd does not run (Alpine), through `rc-service --ifstarted titer reload`.

Lines written between the move and the reload still go to the moved file (`delaycompress` leaves it uncompressed until the next rotation).

With `access_log syslog` (or `access_log syslog json`) each line becomes one syslog message to `/dev/log`, facility daemon, severity info, tag `titer[PID]`; journald and rsyslog both read that socket:

```titer-conf
listen 0.0.0.0:299 transparent name=lan
access_log syslog json
error_log syslog
```

```
journalctl -t titer -p info
```

A message that the syslog socket cannot take at once (the daemon is behind) is dropped, so a slow syslog daemon never holds up connections; a restarted daemon, or one that was stopped for a while, is found again at the next message (messages while it is away are lost). When `/dev/log` cannot be reached at start, titer exits with `access_log syslog: /dev/log: ...`.

## Accounting

A connection is counted when it ends: in the row of its host name and of its client address. A connection or flow without a host name (plain UDP, TLS without a server name, other TCP) counts in the row of its destination's address (`203.0.113.7`, `2001:db8::7`), or of the name its client looked up for that address through a dns listener of this titer: the A and AAAA records of the answers it relays are kept per client address (at most 1024 entries, about 300 KB made at the first answer, each for its TTL, at least 5 minutes and at most an hour), only the asking client's connections take the name, and a connection keeps the row it took first; only answers to a query over TCP, or over UDP from an address that completed a TCP handshake with titer within the last hour (the full address, whatever `client_address` makes of it in the records; at most 1024 addresses, about 24 KB, kept only while a dns listener runs), give names, so a datagram or a UDP flow with a forged source names nothing for an address that never connected over TCP (one forged as such an address still can: a datagram proves no source), and the entries' places come from a hash keyed anew at each start (SipHash-2-4), so that no entry can be aimed at another's place; `(none)` remains for a connection without a destination (a reverse or sni listener, reached at titer's own address). Denied connections count too, with the bytes that went up (none: a denied connection never reaches a server). QUIC flows count as connections; a SOCKS5 UDP association counts as its TCP connection. When a table has `account_max` rows, further names count under `(other)`; a busy guest network may want a larger table, an embedded router a smaller one, and `account_max 0` turns accounting off. A table takes 144 to 288 bytes per row of `account_max` (its slots, kept at most half full, their number rounded up to a power of two; 240 to 480 bytes with the build feature api) and up to 64 bytes per row for the names, which are written only as rows are used: about 210 KB per table for the default 1024 rows. Totals start at zero with each start of titer. With the build feature api the bytes of an open connection or QUIC flow are added to its rows every 250 ms (each worker keeps a list of the connections that moved bytes since), so a transfer shows in its rows within a quarter of a second after its last byte; each query of a dns listener counts in `dns_queries`, `dns_up` and `dns_down` of its client: in its client row where a connection or a query over TCP made it (a query over TCP also as a connection with its bytes, a UDP query in the DNS counters alone), else, for a UDP query, in a DNS-only table of `account_max` rows with its own `(other)` (the memory of a client table again), never moved into the client table, so that forged datagram sources take no client row; a query never makes a host row.

The totals are read through `/stats`, `titerctl top` and, for hosts, the `titer_host_*` metrics.

### Use case: totals for a fleet in Redis

Moved to the handbook: [chapter 19, "Checks"](handbook/19-containers-fleets.md#checks) (two titers adding to one hash) and [chapter 17](handbook/17-monitoring.md) (`account_redis` with its check).

## Deny events

`events` sends each denied connection, as it happens, to up to four destinations: Redis `PUBLISH` on a channel, a unix datagram socket (one JSON object per datagram), or an HTTP endpoint (a POST with a JSON array of up to 100 events). An event has the fields of `events_format`; by default every field of the JSON access log and `conn`, `user`, `alpn`, `ja4`, `tls`, `ech` and `socks` (those without a value left out):

```
{"time":"2026-11-06T18:25:04Z","listener":"lan","client":"192.168.2.7:51344","dst":"203.0.113.9:443","host":"ads.example.net","proto":"tls","rule":3,"result":"denied","up":0,"down":0,"ms":2,"conn":8812,"alpn":"h2,http/1.1","ja4":"t13d1516h2_8daaf6152771_02713d6af862","tls":"1.3","ech":false}
```

`events_format FIELD...` chooses them as `access_log_format` does for the access log (a SIEM that must not hold addresses gets `events_format time listener host proto rule result`).

Workers never wait for a destination: events go to a queue of 1024 and are sent by a thread of their own. When the queue is full (a destination is very slow or a flood of denied connections), events are dropped and counted. A unix datagram receiver queues only a few datagrams; when it is full, the sending thread waits for room (up to `source_timeout` per event), so a burst reaches a receiver that keeps up. A receiver that is restarted is found again with the next event. A destination that fails is logged once and again when it works. An HTTP endpoint counts as failed unless it answers with a 2xx status.

### Use case: blocked domains into a SIEM

Moved to the handbook: [chapter 17](handbook/17-monitoring.md) (deny events to a collector, `events_format`, the check).

## Client addresses in titer's own records

The access log, deny events, the accounting rows (`/stats`, `titerctl top clients`, `account_redis`), and `titerctl conns` name each client by its address. Where those records need not identify people (a guest network, a shared office, data minimisation under the GDPR), `client_address` changes how every one of them names a client, and `account_clients no` drops the totals per client:

| `client_address` | a client is named by | example |
|---|---|---|
| `full` (the default) | its address, with the port where the record has one (access log, events, `titerctl conns`) | `192.168.2.7:51344` |
| `truncate [V4BITS [V6BITS]]` | its network: the first V4BITS bits of an IPv4 address (1-32, default 24) or V6BITS of an IPv6 address (1-128, default 48), no port | `192.168.2.0/24`, `2001:db8:7::/48` |
| `hash [KEYFILE]` | `h:` and 16 hex digits, SipHash-2-4 of the address (its 16-byte form, IPv4 as IPv4-mapped IPv6) under a 128-bit key, no port | `h:5468a462794bc908` |

With `truncate`, the clients of one network share one accounting row. With `hash`, each client keeps one name that tells its connections apart from those of other clients, and the address cannot be read back without the key. Without KEYFILE the key is random and new at each start: names hold for one run of titer and cannot be traced back once it has stopped. With KEYFILE (32 hex digits, read at start and by `titer -t`) the names stay the same across restarts and across the titer instances of a fleet that share the file, so `account_redis` adds up per client again. Whoever has the key can try every IPv4 address in seconds, so the key file is kept as private as the addresses would be:

```
openssl rand -hex 16 > /etc/titer/client.key
chmod 600 /etc/titer/client.key
```

```titer-conf
listen 0.0.0.0:443 transparent name=guest
access_log /var/log/titer/access.log
client_address hash /etc/titer/client.key
account_clients no
```

`account_clients no` keeps the per-host totals and leaves out the per-client table: `/stats` has `"account_clients":false` and an empty `clients` list, `titerctl top clients` answers `accounting per client is off (account_clients no)`, and nothing goes to `PREFIX:client:...` in Redis. It also saves the memory of that table.

Connections themselves still use the real address: `client` rules, `max_connections_per_client`, `per client` rate limits, the PROXY header titer sends and `keep_client_ip`. That address is held in memory only while the connection (or its limit) lasts. titer's error log names no client address in any mode; a rule with `log` names the client of each decision it logs, as `client_address` says.

## Prometheus and Grafana

Moved to the handbook: [chapter 17](handbook/17-monitoring.md) (the scrape configuration, the packaged stack of packaging/monitoring, `make monitoring-up`, the package `titer-monitoring`, the dashboard's rows, the checks of the files).

## Alerts

Moved to the handbook: [chapter 17, "Checks"](handbook/17-monitoring.md#checks) (the rules of packaging/monitoring/alerts.yml and what each means).
