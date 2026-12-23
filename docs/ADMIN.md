# titer administrator guide

The administrator guide is the handbook (docs/HANDBOOK.md): each task is a chapter with the complete files, the client side, the checks with their output, the logs, the troubleshooting and the way back, every block of it run by the test suite; Part V lists every directive, rule word, metric, record field, tool and limit, taken from the sources. Each section of this file names the chapter that describes its subject.

## What titer looks at

In the handbook: [chapter 1, "The bytes titer reads"](handbook/01-what-titer-is.md#the-bytes-titer-reads) (the facts of TLS, HTTP and QUIC, names, what is refused, JA4).

### Hostnames

In the handbook: [chapter 1, "The bytes titer reads"](handbook/01-what-titer-is.md#the-bytes-titer-reads).

### Encrypted Client Hello

In the handbook: [chapter 1, "What never decrypts implies"](handbook/01-what-titer-is.md#what-never-decrypts-implies).

### Plain HTTP requests titer refuses

In the handbook: [chapter 1, "The bytes titer reads"](handbook/01-what-titer-is.md#the-bytes-titer-reads).

### JA4

In the handbook: [chapter 1, "The bytes titer reads"](handbook/01-what-titer-is.md#the-bytes-titer-reads).

## A smaller titer: build-time features

In the handbook: [chapter 2, "Files"](handbook/02-install.md#files) (the feature sets, `SMALL=1`, a directive of a missing feature).

## Configuration

In the handbook: [chapter 3](handbook/03-first-proxy.md) (a first titer.conf, `titer -t`, the access log, `--match`) and [chapter 21](handbook/21-directives.md) (every directive, taken from titer.conf(5)); examples/README.md lists the complete example configurations.

## Rules

In the handbook: [chapter 11](handbook/11-rule-model.md) (a rule, the order, every condition and action with an example, what each client sees for a denial, `titer --match`); the use cases are there and in chapter 14.

### Trying rules without traffic

In the handbook: [chapter 11, "Trying rules without traffic: --match"](handbook/11-rule-model.md#trying-rules-without-traffic---match).

## Changing rules while titer runs

In the handbook: [chapter 13](handbook/13-live-rules.md) (files watched and renamed into place, reloads, `titerctl rules add`, what open connections keep).

## Changing titer.conf while titer runs

In the handbook: [chapter 13, "Files"](handbook/13-live-rules.md#files) (what a reload applies, what needs a new process, `systemctl reload` and its result).

## Host lists (blocklists)

In the handbook: [chapter 12](handbook/12-host-lists.md) (the formats, directories, the packaged fetcher of published feeds `/usr/libexec/titer/titer-fetch-lists` with its sources `/etc/titer/blocklists/sources.conf`, the timer `titer-fetch-lists.timer` installed disabled or a crontab line of titer's user, what is checked and what is not, the checks).

## Rules and lists from Redis or Riak (a fleet)

In the handbook: [chapter 12, "A fleet: rules and lists from Redis"](handbook/12-host-lists.md#a-fleet-rules-and-lists-from-redis) and "Rules and lists from Riak" (the Redis user and its commands, `redis_channel`, failures, `source_timeout`).

## Running titer as a transparent proxy

In the handbook: [chapter 6](handbook/06-transparent.md). The unprivileged user, seccomp, Landlock, systemd, upgrades and the access log are chapters 15 to 17.

### 1. Configuration

In the handbook: [chapter 6](handbook/06-transparent.md) (the listeners, the firewall script run by the unit, the router and this computer, the checks).

### 2. Traffic redirected with nftables

In the handbook: [chapter 6, "Files"](handbook/06-transparent.md#files) (the `nft titer-integ` ruleset, iptables, loops).

### 3. The start and the checks

In the handbook: [chapter 3](handbook/03-first-proxy.md) (`titer -t`, the start, the access log) and [chapter 6, "Checks"](handbook/06-transparent.md#checks).

### Running as an unprivileged user

In the handbook: [chapter 15, "Files"](handbook/15-service.md#files) (`user`, the capabilities kept, the files opened as root, the directories titer's user owns) and "Checks" (what titer kept, a file its user may not read).

### The system call filter (seccomp)

In the handbook: [chapter 15](handbook/15-service.md) (`seccomp yes|log|no`, what a refused call looks like, the audit record, `ausyscall`); the full list of what the filter allows is titer.conf(5) `seccomp` ([chapter 21](handbook/21-directives.md#seccomp)).

### The file system rules (Landlock)

In the handbook: [chapter 15, "Checks"](handbook/15-service.md#checks) (what Landlock refuses, the reload that names it, a restart); the directories are listed at titer.conf(5) `landlock` ([chapter 21](handbook/21-directives.md#landlock)).

### Running under systemd

In the handbook: [chapter 15, "Files"](handbook/15-service.md#files) (the packaged unit's settings, the drop-in for CAP_NET_ADMIN, OpenRC and procd); instances of titer@.service are in [chapter 19](handbook/19-containers-fleets.md) and docs/DEPLOYMENT.md "Several instances".

#### Socket activation

In the handbook: [chapter 16, "Files"](handbook/16-upgrades.md#files) (titer.socket, which `listen` lines match which `ListenStream=`, what is refused).

### Binary upgrade and configuration changes without dropped connections

In the handbook: [chapter 16](handbook/16-upgrades.md) (`titerctl upgrade` and SIGUSR2 with a transfer under way, a setting only a new process applies, a new process that fails, `upgrade_timeout`, `drain_timeout`, `titerctl drain`, package upgrades and rollback).

### What happens to each connection

In the handbook: [chapter 1, "One connection, start to end"](handbook/01-what-titer-is.md#one-connection-start-to-end) and "The bytes titer reads".

### Decisions in titer's log

In the handbook: [chapter 11, "Trying rules without traffic: --match"](handbook/11-rule-model.md#trying-rules-without-traffic---match) (the action `log`).

### Refused connections

In the handbook: [chapter 11, "deny, and what each client sees"](handbook/11-rule-model.md#deny-and-what-each-client-sees) (every `deny` mode per protocol, the browsers' messages, the access-log results); the results of failed connections are in docs/MONITORING.md "Access log".

#### The router's own pages

In the handbook: [chapter 11, "The router's own pages: pages_host"](handbook/11-rule-model.md#the-routers-own-pages-pages_host) (`pages_host`: `/`, `/denied`, `/sign-in`, the DNS answer, the owner's rule of names, the metrics).

#### Block pages

In the handbook: [chapter 11, "deny, and what each client sees"](handbook/11-rule-model.md#deny-and-what-each-client-sees) (the built-in page, `deny_page`); [chapter 11, "Every refusal, and what the client sees"](handbook/11-rule-model.md#every-refusal-and-what-the-client-sees) (the login page of `auth_page`, the limit page of `limit_page`).

### Access log

In the handbook: [chapter 17](handbook/17-monitoring.md) (`access_log_format`, rotation, syslog) and [chapter 23, "Access log"](handbook/23-metrics-fields.md#access-log) (every field and result, from docs/MONITORING.md).

## TPROXY: transparent proxy without address translation

In the handbook: [chapter 7](handbook/07-tproxy-quic.md) (`keep_client_ip`, the nftables rules and policy routing, the capability drop-in, the checks).

## Choosing how to reach the destination

In the handbook: [chapter 14](handbook/14-routing.md) (`mark`, `dev`, `bind` with the policy routing each needs, a second uplink, the checks).

### Use case: an external service picks the uplink per domain (the classifier)

In the handbook: [chapter 14, "Files"](handbook/14-routing.md#files) (`bind classifier`, its protocol and a complete classifier service).

## Reverse proxy

In the handbook: [chapter 8](handbook/08-sni-reverse.md) (several sites by name, upstreams by name, loops).

## The name the client sent: sni listeners

In the handbook: [chapter 8](handbook/08-sni-reverse.md) and [chapter 9](handbook/09-dns.md) (the sni listener, its resolver, `open_proxy`, the loop warning).

## titer as the DNS server: dns listeners

In the handbook: [chapter 9](handbook/09-dns.md) (answers, forwarding, `answer=`, `ttl=`, DHCP, the checks).

### Queries in the access log and the metrics

In the handbook: [chapter 9, "Logs and Grafana"](handbook/09-dns.md#logs-and-grafana).

## QUIC and HTTP/3: quic listeners

In the handbook: [chapter 7](handbook/07-tproxy-quic.md) (the quic listener, its firewall and routing, how a flow is decided, the checks with Chrome over HTTP/3).

### Firewall and routing for QUIC

In the handbook: [chapter 7, "Files"](handbook/07-tproxy-quic.md#files) (the `nft titer-integ-quic` ruleset and its routing).

### How a QUIC flow is decided and relayed

In the handbook: [chapter 7, "Files"](handbook/07-tproxy-quic.md#files).

### The client's address, and flows sent to titer itself

In the handbook: [chapter 7, "Files"](handbook/07-tproxy-quic.md#files).

### QUIC limits and timeouts

In the handbook: [chapter 7, "Files"](handbook/07-tproxy-quic.md#files).

### QUIC in logs, titerctl and upgrades

In the handbook: [chapter 7, "Logs and Grafana"](handbook/07-tproxy-quic.md#logs-and-grafana).

## Several upstreams: load balancing and health checks

In the handbook: [chapter 14](handbook/14-routing.md) (`upstream` lists, `lb`, health checks, failover, the metrics and alerts).

## Through another proxy (`via`)

In the handbook: [chapter 10](handbook/10-elite-chains.md) (`via http://` and `socks5://`, chains, loops, `via-failed`).

### Use case: some domains through an SSH tunnel, the rest directly

In the handbook: [chapter 10, "Files"](handbook/10-elite-chains.md#files).

## Bandwidth limits

In the handbook: [chapter 14, "Files"](handbook/14-routing.md#files) (`ratelimit` per connection, client and rule, a guest network, a measured limit).

## PROXY protocol

In the handbook: [chapter 8](handbook/08-sni-reverse.md) (the header to backends, a listener behind a load balancer, the servers' settings, the checks).

## Header privacy (plain HTTP)

In the handbook: [chapter 10](handbook/10-elite-chains.md) (`header`, `response`, one request per connection, upgrades, a proxy judge).

## Explicit proxy (clients configured to use titer)

In the handbook: [chapter 4](handbook/04-http-proxy.md) (browsers, the PAC file, programs, logins, `dst` rules, `connect_mismatch`, the answers titer gives).

### titer's own name and loops through chains of proxies

In the handbook: [chapter 10](handbook/10-elite-chains.md) (`proxy_name`, `Via`, 508).

### Elite listeners (no proxy trace)

In the handbook: [chapter 10](handbook/10-elite-chains.md).

### SOCKS5

In the handbook: [chapter 5](handbook/05-socks5.md) (logins, the clients, the checks).

#### UDP through SOCKS5

In the handbook: [chapter 5](handbook/05-socks5.md) (UDP ASSOCIATE, `proto udp` rules, a check program).

## Monitoring

In the handbook: [chapter 17](handbook/17-monitoring.md) (the admin endpoint with a login, /metrics, /stats, deny events, accounting, Prometheus, the Grafana dashboard, the alerts) and [chapter 23](handbook/23-metrics-fields.md) (every metric and field, and the limits of the admin endpoint and its logins: docs/MONITORING.md "Logins" and "Limits").

## Control with titerctl

In the handbook: [chapter 18](handbook/18-control.md) (every titerctl command with its output, who may use it).

### Use case: block a domain now, everywhere it matters

In the handbook: [chapter 13, "Checks"](handbook/13-live-rules.md#checks) (`titerctl rules add`, `rules show`, `rules del`).

### Use case: maintenance without cutting transfers

In the handbook: [chapter 16, "Checks"](handbook/16-upgrades.md#checks) (`titerctl drain` with a transfer under way).
