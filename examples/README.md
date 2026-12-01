# titer example configurations

Each example is a complete `titer.conf` with its rule file, for one way of running titer. The comments in each file explain every line. The directives are described in titer.conf(5), and the setups around them (nftables rules, systemd, DNS) in docs/ADMIN.md. Each file is checked with:

```sh
titer -t -c examples/gateway.conf
titer -c examples/gateway.conf --match "host ads.example"     # which rule decides, and what it does
```

The packages install these files, as far as the build has the features of each, into `/etc/titer/examples`, none of them active (docs/INSTALL.md "The example configurations"). Every relative path in a configuration is relative to the directory of that file, so the examples can be checked from any directory. A page template (`pages/`) must not be writable by group or others: in a checkout made with umask 002, `chmod go-w examples/pages/*.html` first. `user titer` is commented out because `titer -t` checks that the user exists.

| File | Rules | Setup |
|---|---|---|
| `titer.conf` | `rules.conf` | A short start: transparent and reverse listeners, a few rules of each kind. |
| `gateway.conf` | `gateway.rules`, `lists/` | The gateway of a home or office network. LAN traffic arrives through nftables REDIRECT (`transparent`) and TPROXY (`tproxy keep_client_ip`). |
| `reverse.conf` | `reverse.rules` | A reverse proxy in front of internal HTTPS and HTTP sites, without terminating TLS. A PROXY protocol listener sits behind a load balancer, and an `sni` listener serves internal names. |
| `forward.conf` | `forward.rules`, `users.example`, `pages/` | A proxy that clients are configured to use: `proxy` (HTTP and CONNECT) and `socks` (SOCKS5) listeners, with logins, and the block and error pages of `pages/`. |
| `dns.conf` | `dns.rules`, `lists/ads.hosts` | titer as the network's DNS server. `dns` listeners send chosen names to `sni` listeners, block others, and forward the rest. |
| `quic.conf` | `quic.rules` | HTTP/3 and other UDP traffic through TPROXY (`quic` listeners), with a TCP `tproxy` listener on the same port. |
| `demo/titer.conf` | `demo/rules.conf`, `demo/titer-demo.service` | A desktop demo: this machine's browsers use titer as their proxy (127.0.0.1:3910, SOCKS5 127.0.0.1:1080), Prometheus reads 127.0.0.1:9180. `make demo-install` runs it as a systemd user service; `make monitoring-up` adds Prometheus and Grafana (packaging/monitoring). |
| `sources.conf` | `sources.rules` (stored in Redis) | Several titers sharing rules and lists from Redis and Riak, sending deny events and accounting to central services. `titer -t` fetches the sources, so they must be reachable. The rules are stored with `redis-cli -n 2 -x SET titer:rules < sources.rules`; `redis-cli PUBLISH titer-reload x` makes the titers reload them. |
| `elite.conf` | `elite.rules` | An office proxy whose requests carry no trace of a proxy: `elite` proxy and socks listeners. |
| `chain-edge.conf`, `chain-hq.conf` | `chain-edge.rules`, `chain-hq.rules` | Two titers in a chain: a branch office sends the company's and a partner's names to the head office (`via http://`), which reaches the partner through its SOCKS5 gateway (`via socks5://`); `proxy_name` and loop detection. |
| packaging/openwrt/net/titer/files/`titer.conf`, `titer-forward.conf`, `titer-mini.conf` | `rules.conf` | The configurations the OpenWrt packages install (docs/INSTALL.md "OpenWrt"), with the redirect of the init script (`option redirect '1'`). |

## What each example shows

Listener modes:

| Mode | Example |
|---|---|
| `transparent` | gateway.conf, sources.conf, titer.conf |
| `tproxy` (with `keep_client_ip`) | gateway.conf, quic.conf |
| `reverse` (with `proxy_protocol`, `backlog=`) | reverse.conf, titer.conf |
| `sni` | reverse.conf, dns.conf |
| `proxy` | forward.conf |
| `socks` | forward.conf |
| `dns` (with `answer=`, `ttl=`) | dns.conf |
| `quic` | quic.conf |
| `elite` (proxy and socks) | elite.conf |

Rule conditions:

| Condition | Example |
|---|---|
| `host` | every rule file |
| `hostlist` with `list` (hosts, plain, adblock formats) | gateway.rules, dns.rules, sources.rules |
| `nohost` | gateway.rules |
| `client` | gateway.rules, forward.rules, quic.rules |
| `listener` | reverse.rules, forward.rules, dns.rules, gateway.rules |
| `proto tls,http,quic,udp` | gateway.rules, forward.rules, quic.rules |
| `alpn` | gateway.rules |
| `ja4` (TLS, and QUIC with the `q` prefix) | gateway.rules, quic.rules, rules.conf |
| `connect_mismatch` | gateway.rules |
| `ech` | gateway.rules |
| `tls_max` (and `tls_min` in the same form) | gateway.rules, rules.conf |
| `time` | gateway.rules, rules.conf |

Rule actions:

| Action | Example |
|---|---|
| `allow`, `deny` with `close`, `reset` or `alert` | gateway.rules, reverse.rules |
| `bind IP`, `bind classifier` (with `classifier`) | gateway.rules, gateway.conf |
| `dev` | gateway.rules, rules.conf |
| `mark` | gateway.rules, quic.rules, rules.conf |
| `upstream` with `lb rr`, `weighted` (`@WEIGHT`), `hash`, `leastconn` | reverse.rules |
| `proxy_protocol v1`, `v2` | reverse.rules |
| `via socks5://`, `via http://` | forward.rules, chain-edge.rules, chain-hq.rules |
| `ratelimit` `per conn`, `per client`, `per rule` | reverse.rules, forward.rules, gateway.rules, dns.rules |
| `header anonymous` | forward.rules |
| `log` | gateway.rules |

Other directives: `proxy_name` (elite.conf, chain-edge.conf, chain-hq.conf); health checks (reverse.conf); `deny_page` and `error_page` with the templates `pages/deny.html` and `pages/error.html` (forward.conf; every placeholder, light and dark, phone width, no outside resources); `proxy_users` and `proxy_name` (forward.conf, whose proxy and socks listeners on all addresses need no `open_proxy yes` because every client logs in); `dns_upstream` and `dns_access_log` (dns.conf); network `rules` and `list` sources, `redis_channel`, `events`, `account_redis` (sources.conf); `admin`, `admin_socket`, the access log in text and JSON, `client_address`, connection limits and timeouts (several).

`tests/cli/test_cli.sh` checks that every example is valid and that a rule of each decides as its comment says. sources.conf is checked with local copies of its sources.

