# titer

**titer** (Armenian: butterfly) is a tiny hostname-aware traffic router for TLS, QUIC and HTTP. It never decrypts.

titer reads only what a client announces at the start of a connection: the server name (SNI), the ALPN protocols, the offered TLS version, an Encrypted Client Hello extension, the client's JA4 fingerprint, or the `Host` of a plain HTTP request. From these facts, the client's address, the listener and the time of day, the first matching rule decides what happens to the connection: allow or deny it, which source address, interface, firewall mark, upstream proxy or backend to use, and how much bandwidth to give it. No certificates are needed, and the traffic is relayed as it is. Rules come from files, host lists, Redis or Riak and change while titer runs.

titer links only libc in its default build and runs on Linux and OpenBSD.

## What it is used for

- **Split routing by domain.** Streaming sites leave through one uplink, a company's domains through a WireGuard interface, everything else directly: by `mark`, `dev`, `bind` (source address) or `via` (a SOCKS5 or HTTP proxy).
- **Filtering without MITM.** Guest Wi-Fi, schools and IoT networks block by host name, host list (ads, malware), schedule, old TLS versions or JA4 fingerprints of scanners and bots. Denied TLS clients get a TLS alert or a reset, plain HTTP clients a 403 response.
- **Reverse proxy and L4 load balancer by name.** Several HTTPS sites share one address; titer picks the backend from the SNI and balances it (`rr`, `weighted`, `hash`, `leastconn`) with active and passive health checks. TLS stays end to end.
- **Explicit proxy.** HTTP (with `CONNECT`) and SOCKS5 (with UDP) listeners with logins, SOCKS 4 and 4a on the same socks listener where no login is asked for, the same rules for names inside the tunnel, and header privacy for plain HTTP.
- **DNS and QUIC.** A DNS listener answers chosen names with titer's own address so that their traffic reaches an `sni` listener, refuses or forwards others. A QUIC listener reads the encrypted Initial packets of HTTP/3 clients and applies the same rules to UDP flows.
- **Fleets.** Many titers share rules and host lists from Redis or Riak, send deny events as JSON lines to a collector, and report traffic per host and client to Prometheus (`/metrics`) and Redis.

## What it does not do

- With Encrypted Client Hello only the outer, public name is visible. titer detects ECH (`ech yes` in a rule) and can apply a policy to it, such as a deny.
- Packages exist for Linux; OpenBSD has an rc.d script and a port skeleton (docs/INSTALL.md "OpenBSD"). On OpenBSD titer uses the system's own interfaces: kqueue, `SO_SPLICE` for the zero-copy relay, pf `divert-to` for transparent mode, pledge and unveil in place of seccomp and Landlock. Binary upgrades, quic listeners and the firewall feature (nftables, iptables, TPROXY) are Linux only, and so are the rule words `dev` and `mark`.

## Quick start

Packages for Fedora, RHEL, CentOS Stream, Debian, Ubuntu and Alpine install titer as a service that is an HTTP and SOCKS proxy for the machine itself (`titer-monitoring` adds Prometheus and Grafana with the titer dashboard, started on request), OpenWrt packages (104 to 217 KiB) put it on the router, a container image of under 1 MB runs it in Docker, and static binaries (580 to 760 KB, `make cross`) run on any Linux on x86_64, aarch64, armv7, mipsel and mips (docs/INSTALL.md; its section "Getting the packages" names the files of a release, where they are downloaded and how their signature and checksums are checked). On Fedora and on EL 9 and 10 titer comes from COPR (`dnf copr enable atumanyan/titer`, then `dnf install titer`), for x86-64 and arm64 (docs/INSTALL.md "From COPR"; a PPA for Ubuntu awaits its first build). From the source tree titer is built with `make`; the default build needs gcc or clang and libc. `make FEATURES=minimal` builds the smallest titer, and `titer -V` lists the features a binary has (handbook chapter 2).

```sh doctest
titer -V | head -1
```
```
titer 1.1.1
```

A configuration and its rules are checked without starting anything:

```sh doctest
titer -t -c examples/titer.conf | grep 'is valid'
```
```
titer: configuration examples/titer.conf is valid: 3 listener(s), 9 rule(s) from 1 file(s)
```

`--match` shows which rule decides a connection with given facts, again without traffic:

```sh doctest
titer -c examples/titer.conf --match "host www.netflix.com"
titer -c examples/titer.conf --match "host www.tiktok.com client 192.168.2.7 time tue 09:30"
titer -c examples/titer.conf --match "host www.example.com listener public"
```
```
rule 1 (examples/rules.conf:4): mark 0x2
rule 3 (examples/rules.conf:10): deny
rule 6 (examples/rules.conf:19): upstream 10.0.0.10:443,10.0.0.11:443 lb leastconn
```

A small configuration that routes by name:

```titer-rules
host .netflix.com,.nflxvideo.net                                 -> mark 0x2
host .corp.example                                               -> dev wg0
host .tiktok.com client 192.168.2.0/24 time mon-fri 07:00-15:00 -> deny
tls_max 1.1                                                      -> deny alert
*                                                                -> allow
```

```titer-check
host video.nflxvideo.net => 1
host git.corp.example => 2
host www.tiktok.com client 192.168.2.20 time mon 08:00 => 3
host www.tiktok.com client 192.168.2.20 time sat 08:00 => 5
host old.example tls 1.0 => 4
```

Running it as a transparent proxy takes an nftables `redirect` rule for the clients' TCP port 443 and 80 traffic and `titer -c /etc/titer/titer.conf`. The complete setup, including TPROXY, systemd, privilege drop, seccomp and binary upgrades, is in the handbook (docs/HANDBOOK.md). The `examples/` directory holds a complete, commented configuration for each way of running titer (examples/README.md).

## Documentation

| For | Document |
|---|---|
| Installation | docs/INSTALL.md (packages, the container image, static binaries, OpenWrt, what they install where, upgrades, removal, building and testing them) |
| Developers | docs/DEVELOPER.md (building, code layout, parsers), docs/ARCHITECTURE.md (threads, a connection's life, limits, reloads, upgrades, failure behaviour, security layers) |
| Testing | docs/TESTING.md (the gate, mutation testing), docs/FEATURES.md (each documented behaviour and its tests) |
| Changes | CHANGELOG.md |
| Performance | docs/BENCHMARKS.md (titer next to sniproxy and nginx: connections/s, latency, throughput, memory) |
| Concepts | handbook chapter 1 (what titer decides and from which bytes, the listener modes compared) and chapters 11 and 12 (the rule model, lists and sources) |
| Administrators and users | docs/HANDBOOK.md (the handbook: task chapters, each a complete tested setup), docs/CATALOG.md (every feature: what, why, configuration, command), docs/MONITORING.md (metrics, `/stats`, access log, accounting, alerts, Prometheus and Grafana), man pages titer(8), titer.conf(5), titerctl(8), titer-monitoring(8), examples/ |
| Production | the handbook's chapters on the service, upgrades and containers and fleets (checklist, sizing, several instances, containers, Kubernetes, fleets, upgrades and rollback, several customers) |

Every configuration and command in README.md and docs/ is run by the test suite (`tests/doctest.py`), so that the examples of the documentation are checked against the code.

## Licence

Copyright (c) 2026 Arthur Tumanyan

titer is free software: it can be redistributed and changed under the terms of the GNU Affero General Public License, version 3 only (SPDX identifier AGPL-3.0-only); the text of the licence is the file LICENSE. Under its section 13, the source code of a modified version is offered to every user who interacts with that version over a network. titer is distributed without any warranty. The third-party components that titer contains or is built from, with their licence texts, are listed in THIRD-PARTY-NOTICES. Every package, the container image and the static binaries carry both files, and `titer --licences` prints them (docs/INSTALL.md "Licence"). The name "titer" and the butterfly mark are not licensed by the AGPL-3.0; TRADEMARKS.md describes their use.

The project's site is https://titer.network. Problem reports are issues of the project's repository (CONTRIBUTING.md); other enquiries go to arthurtumanyan@gmail.com.
