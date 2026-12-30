# 23. Metrics and record fields

<!-- handbook: part V, kind reference -->

This chapter covers every metric and /stats field, every access-log field.

## What it lists

Every metric of `/metrics` with its type and meaning, the keys of `/stats`, the columns of `titerctl stats`, `top` and `conns`, every field of the access log (the default line, the fields of `access_log_format`, the results, the lines of QUIC flows and DNS queries), the fields of the accounting rows and deny events, the names `client_address` gives clients, and the limits of the admin endpoint. Chapter 17 shows them at work (a scrape, the dashboard, the alerts).

A histogram (`titer_connection_duration_seconds`) is three families on /metrics, the buckets by their bound in seconds, their sum and their count:

```
# TYPE titer_connection_duration_seconds histogram
titer_connection_duration_seconds_bucket{le="0.01"} 1
titer_connection_duration_seconds_bucket{le="+Inf"} 3
titer_connection_duration_seconds_sum 0.044
titer_connection_duration_seconds_count 3
```

## How it is made

The tables are those of docs/MONITORING.md, the reference of titer's records, whose metric table tests/doccheck.py holds to the code (a row for every metric of the sources, none for a metric titer does not have).

## Entries

### What titer reports

From [MONITORING.md "What titer reports"](../MONITORING.md#what-titer-reports):

| channel | what it carries | when | configured by |
|---|---|---|---|
| `GET /metrics` | counters and gauges in the Prometheus text format | on request | `admin`, `admin_users` |
| `GET /stats` | the same counters as JSON, with the largest hosts and clients and the upstreams | on request | `admin`, `admin_users` |
| `titerctl stats`, `metrics`, `top`, `conns` | the same over the control socket, and the open connections | on request | `admin_socket` |
| access log | one line per finished connection, QUIC flow and answered DNS query | as each ends | `access_log`, `dns_access_log` |
| error log | titer's own messages; with `log` on a rule, each decision of that rule | as they happen | `error_log`, `log_level` |
| deny events | one JSON object per denied connection, to Redis, a unix socket or HTTP | as each is denied | `events` |
| `account_redis` | the per-host and per-client totals added to Redis hashes | every `account_interval` and at stop | `account_redis`, `account_interval` |

### /metrics

From [MONITORING.md "/metrics"](../MONITORING.md#metrics):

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
| `titer_admin_refused_total{reason}` | counter | requests to the admin endpoint refused: `auth` (401), `limit`, `rate`, `backoff`, `auth-rate` (see [Limits](../MONITORING.md#limits)) |
| `titer_admin_renders_total{body}` | counter | bodies rendered for the admin endpoint, `metrics` or `stats` (at most once a second each) |
| `titer_error_answers_total{answer}` | counter | connections that failed before anything was relayed, by what the client got: `page` (502, 504 or 508 with the error page or its text: a plain HTTP request, a `CONNECT`), `alert` (the TLS alert unrecognized_name or internal_error), `reply` (a SOCKS reply code); a reset is not counted |
| `titer_deny_answers_total{answer}` | counter | denied connections by what the client got: `page` (the 403 page or text of a plain HTTP request or of a `CONNECT`), `alert` (the TLS alert access_denied), `close`, `reset`, `reply` (a SOCKS reply code: 2, SOCKS 4: 91) |
| `titer_connections_refused_total{reason}` | counter | refused by titer itself, whatever the rules say: `limit` (`max_connections`, `max_connections_per_client`; before any rule) or `loop` (addressed to titer itself: a listener, the admin endpoint, a socks UDP datagram to a dns or quic listener; or its own name in `Via`; the access-log line names the rule that held, `rule=0` for a request refused by its `Via`) |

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

### /stats

From [MONITORING.md "/stats"](../MONITORING.md#stats):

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
| `account_pushes.failed` | number | pushes that failed (their updates are lost, see [Accounting](../MONITORING.md#accounting)) |
| `admin.refused.{auth,limit,rate,backoff,auth-rate}` | number | requests to the admin endpoint refused, per reason (see [Limits](../MONITORING.md#limits)) |
| `admin.renders.{metrics,stats}` | number | bodies rendered for the admin endpoint |

### titerctl stats, top and conns

From [MONITORING.md "titerctl stats, top and conns"](../MONITORING.md#titerctl-stats-top-and-conns):

| command | output |
|---|---|
| `titerctl stats [N]` | the `/stats` object, with the N largest rows of each table (default 20, up to 100000) |
| `titerctl metrics` | the `/metrics` text |
| `titerctl top [hosts\|clients] [N] [bytes\|conns\|denied]` | a table of the N largest rows (default: hosts, 20, by bytes) |
| `titerctl conns` | the open connections and QUIC flows, one per line |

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

### Access log

From [MONITORING.md "Access log"](../MONITORING.md#access-log):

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

### Client addresses in titer's own records

From [MONITORING.md "Client addresses in titer's own records"](../MONITORING.md#client-addresses-in-titers-own-records):

| `client_address` | a client is named by | example |
|---|---|---|
| `full` (the default) | its address, with the port where the record has one (access log, events, `titerctl conns`) | `192.168.2.7:51344` |
| `truncate [V4BITS [V6BITS]]` | its network: the first V4BITS bits of an IPv4 address (1-32, default 24) or V6BITS of an IPv6 address (1-128, default 48), no port | `192.168.2.0/24`, `2001:db8:7::/48` |
| `hash [KEYFILE]` | `h:` and 16 hex digits, SipHash-2-4 of the address (its 16-byte form, IPv4 as IPv4-mapped IPv6) under a 128-bit key, no port | `h:5468a462794bc908` |

### Limits

From [MONITORING.md "Limits"](../MONITORING.md#limits):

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
