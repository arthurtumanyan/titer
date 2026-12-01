# titer benchmarks

This document gives measured performance of titer next to nginx (`stream` with `ssl_preread`), sniproxy and a direct connection, the method behind the numbers, and what limits each number.

Contents: [Results](#results) · [What the numbers mean](#what-the-numbers-mean) · [Method](#method) · [Pitfalls found while measuring](#pitfalls-found-while-measuring) · [Real sites through a desktop titer](#real-sites-through-a-desktop-titer) · [Changes made from these measurements](#changes-made-from-these-measurements)

## Results

2026-11-16, Intel Core i9-12900K, 24 CPUs, Linux 7.0.0-43 (Ubuntu), loopback. Each proxy runs on CPUs 0-7 (titer with 8 workers, nginx with 8 worker processes), the load generator on CPUs 8-15, the servers on CPUs 16-23; 10 s per test after 1 s of warm-up. titer 1.0.0 (default build, `-O2`, with the pipe pool and port shares below), nginx 1.24.0 (Ubuntu package with libnginx-mod-stream), sniproxy 0.6.0 (one process, as packaged).

| measure | direct | titer | nginx | sniproxy |
|---|---|---|---|---|
| connections/s, 1 at a time | 34703 | 6737 | 9949 | 24992 |
| latency p50 / p99 µs, 1 at a time | 15 / 49 | 143 / 240 | 44 / 225 | 29 / 48 |
| connections/s, 64 at a time | 345133 | 161665 | **173039** | 43406 |
| latency p50 / p99 µs, 64 at a time | 142 / 589 | 286 / 1485 | 257 / 1635 | 1441 / 1797 |
| connections/s, 512 at a time | 322722 | 124711 | **149050** | 40329 |
| latency p50 / p99 µs, 512 at a time | 509 / 11764 | **200** / 33695 | 294 / 27159 | 12618 / 14648 |
| Gbit/s to the client, 1 connection | 46.22 | **46.74** | 29.03 | 12.44 |
| Gbit/s to the client, 64 connections | 199.31 | **139.93** | 58.56 | 7.13 |
| CPU ms per 1000 connections | - | 46.1 | **40.9** | 22.8 |
| memory with 10000 connections open, MB | - | **21** | 312 | 91 |
| memory per open connection, bytes | - | **1783** | 13928 | 8894 |
| errors (all tests) | 0 | 0 | 0 | 0 |

A "connection" in the rate tests is a whole short connection: connect, a TLS ClientHello with a server name, the server's first byte back, close. Latency is measured over that whole sequence. Repeated runs vary by about 10% in the rate tests and more in the 64-connection throughput test (titer 70-196 Gbit/s across runs, nginx 58-65): the load generator and the servers share the machine's memory bandwidth with the proxy.

## What the numbers mean

- **Throughput.** titer relays at the speed of a direct connection with one connection, and 2.4 times nginx's rate with 64: the bytes move by `splice(2)` from socket to pipe to socket and never enter titer's memory. nginx and sniproxy copy every byte through their own buffers.
- **Memory.** An open, relayed connection costs titer about 1.8 KB (its state, without the kernel's socket buffers): nginx needs 7.8 times that (its proxy buffers), sniproxy 5 times. 10000 open connections take 21 MB in titer and 312 MB in nginx.
- **New connections per second.** nginx serves 7% more new connections a second than titer at 64 at a time and 20% more at 512, with 11% less CPU per connection; both are 3.7 to 4 times sniproxy, which runs on one CPU. titer keeps the lower median latency at 512 at a time (200 µs against 294 µs). The CPU profile places 93% of titer's time in the kernel (TCP, the upstream connect and its port search) and 4% in titer's own code; the rest of the difference lies in the system calls per connection (epoll updates as the relay changes direction, the seccomp filter that checks every call; nginx runs without one).
- **One connection at a time** measures how fast an idle CPU wakes up more than the proxy. With one worker titer completes 21000 connections a second at a median of 37 µs (sniproxy, one process: 25000 at 29 µs); with 8 workers, successive connections land on different idle CPUs, which first leave their power-saving state, and the median moves between 50 and 170 µs from run to run (nginx with 8 workers: 44-58 µs). It is the case of a lightly loaded proxy, where the latency is small next to the network's.
- **Tail latency** at 512 at a time (p99 34 ms for titer, 27 ms for nginx) comes from bursts of new connections queued on one worker while it serves others.

## Method

The benchmark starts each proxy routing two server names to two local servers, runs a load generator against it, and measures:

| test | what runs |
|---|---|
| rate, C at a time | C client connections, each sending a minimal TLS 1.3 ClientHello for `bench.example`; the server answers one byte after the full record; the client closes and opens the next |
| bulk, C connections | C connections for `stream.example`; that server writes 64 KiB blocks until the client closes; bytes counted after the warm-up |
| hold | 10000 connections opened 500 at a time and kept open; the proxy's resident memory (all its processes) before and with them |
| CPU | the proxy's user and system time during the rate test at 64 at a time, divided by the connections served |

The proxies are configured alike: titer a reverse listener with one rule per name and an upstream, access log and accounting off; sniproxy a `tls` listener and a table, run as an unprivileged user; nginx `ssl_preread` with a `map` and `proxy_pass`, as many worker processes as titer has workers, `worker_connections 32768`. Client sockets are bound to 127.0.0.2-127.0.0.250 in turn so that ports do not run out.

All of it runs in a user and network namespace of its own (`unshare`), with `ip_local_port_range 1024 65535`, `tcp_tw_reuse 1` and `somaxconn 65535` set there; the host is not changed.

## Pitfalls found while measuring

- **Connection tracking.** Run on the host, the benchmark filled the kernel's conntrack table (262144 entries, active because Docker loads it) within seconds; the kernel then dropped new connections on the whole machine (`nf_conntrack: table full, dropping packet`). A fresh network namespace has no connection tracking in use, which is why the benchmark runs in one. A titer host with a firewall and high connection rates needs `nf_conntrack_max` sized for them, or `notrack` rules for the proxied traffic.
- **TIME_WAIT table size.** With `tcp_max_tw_buckets` raised to 4 million, every upstream `connect()` searched a long list of TIME_WAIT sockets (`__inet_hash_connect`, 75% of titer's CPU in the profile) and titer reached only 33000 connections a second. With the kernel's default (131072) it reached 140000. A larger TIME_WAIT table does not help a proxy that opens many short connections to few upstreams.
- **nginx's `worker_connections`** preallocates its connection tables: set to 200000, nginx used 863 MB with 10000 connections open; the benchmark sets 32768, enough for every test.

## Real sites through a desktop titer

A script (aiohttp; read timeout 5 s, total 10 s) fetched pages of 406 public HTTPS sites through a titer on the same desktop (HTTP proxy 127.0.0.1:3910, SOCKS5 127.0.0.1:1080) over one uplink, 1000 requests per level:

| requests at a time | through titer (SOCKS5 / HTTP) | the same sites without a proxy |
|---|---|---|
| 10 | 98.7% / 98.4% answered (60 s limit reached) | |
| 50 | 98.5% / 98.6% answered | 97.5% answered |
| 200 | 17% / 23% answered | 50% answered |

At 50 at a time titer answers as many requests as a direct connection. At 200 the requests time out with and without titer: the sites and the uplink, not titer, set the limit (titer's access log had only `ok`, `client-reset` (the client gave up), `denied` and `upstream-reset`, and its error log no warning). The direct run used a separate script with the same timeouts, so the 200 row compares orders of magnitude only. After the run titer held 135 connections whose clients had gone and whose servers had not yet closed their side; they end with that titer's `idle_timeout` (15 minutes); memory stayed at 27 MB.

A second run, 1000 requests per level over 522 sites, the same timeouts:

| requests at a time | through titer (SOCKS5 / HTTP), answered of those completed |
|---|---|
| 10 | 96.3% / 98.5% (60 s limit reached) |
| 50 | 97.9% / 98.6% |

titer's access log for the run had `ok`, `client-reset`, `no-destination`, `denied`, a few `upstream-reset` (7 SOCKS5, 6 HTTP) and `connect-timeout`, and its error log no warning; the SOCKS5 failures at 10 at a time were the sites' connection resets passed on. Afterwards titer held 9.3 MB resident, its descriptors the workers' pipe pool (1192) and the connections whose clients had gone (closed by `idle_timeout`).

## Changes made from these measurements

The first measurements (titer 142806 connections/s at 64 at a time, 52 µs CPU per connection) led to two changes; each was measured old against new three times in a row, alternating, and is covered by tests/integ/test_resources.py:

| change | effect (mean of 3 runs) |
|---|---|
| a pool of up to 32 empty pipes per worker: a closed connection's pipes are reused (only when empty, checked with `FIONREAD`) instead of two `pipe2` and four `close` calls per connection | connections/s +4% at 64 at a time, +8% at 512; median latency at 64 at a time 320 → 284 µs |
| each worker connects upstream from its own share of `ip_local_port_range` (`IP_LOCAL_PORT_RANGE`), with the whole range as fallback when its share is used up | CPU per connection 55 → 48 µs (lower in each run) |

Not done: registering both sockets of a connection once (edge-triggered) instead of changing their epoll interest as the relay moves data. It would save about two system calls per connection, but changes the relay's backpressure logic, the part of titer most tests depend on.
