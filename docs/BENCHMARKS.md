# titer benchmarks

This document gives measured performance of titer next to nginx (`stream` with `ssl_preread`), sniproxy and a direct connection: on one machine over loopback, and on two ARM boards over a real 1 GbE network; the method behind the numbers, and what limits each number.

Contents: [Results](#results) · [What the numbers mean](#what-the-numbers-mean) · [Cortex-A53 board over 1 GbE](#cortex-a53-board-over-1-gbe) · [Cortex-A72 board over Ethernet](#cortex-a72-board-over-ethernet) · [Strong and weak sides on real hardware](#strong-and-weak-sides-on-real-hardware) · [Method](#method) · [Pitfalls found while measuring](#pitfalls-found-while-measuring) · [Real sites through a desktop titer](#real-sites-through-a-desktop-titer) · [Changes made from these measurements](#changes-made-from-these-measurements)

## Results

2026-12-02, Intel Core i9-12900K, 24 CPUs, Linux 7.0.0-44 (Ubuntu), loopback. Each proxy runs on CPUs 0-7 (titer with 8 workers, nginx with 8 worker processes), the load generator on CPUs 8-15, the servers on CPUs 16-23; 10 s per test after 1 s of warm-up; three runs, the median with the lowest and highest run in parentheses. titer 1.0.0 (the default build of master 2dc4013, `-O2`), nginx 1.24.0 (Ubuntu package with libnginx-mod-stream), sniproxy 0.6.0 (one process, as packaged). The first run started with the machine quiet (load average 0.96, no build running, one idle container); the second started while another job compiled.

| measure | direct | titer | nginx | sniproxy |
|---|---|---|---|---|
| connections/s, 1 at a time | 37441 (36642-37595) | 6883 (6115-11123) | 17877 (7179-20618) | 24385 (23077-24747) |
| latency p50 / p99 µs, 1 at a time | 15 / 32 | 112 / 268 | 35 / 131 | 29 / 51 |
| connections/s, 64 at a time | 342952 (305318-355297) | 145301 (129674-149204) | **158858** (134640-172275) | 42500 (40948-42803) |
| latency p50 / p99 µs, 64 at a time | 140 / 574 | 300 / 1884 | 263 / 2072 | 1462 / 1837 |
| connections/s, 512 at a time | 304927 (298956-325988) | 112103 (93097-112302) | **127984** (120796-132901) | 40714 (39873-41115) |
| latency p50 / p99 µs, 512 at a time | 390 / 12726 | **197** / 38665 | 321 / 31774 | 12419 / 14606 |
| Gbit/s to the client, 1 connection | 45.26 (45.22-45.49) | **45.08** (43.38-46.61) | 33.32 (29.50-34.38) | 12.21 (11.83-12.22) |
| Gbit/s to the client, 64 connections | 197.64 (55.54-198.54) | **55.93** (55.89-61.95) | 50.17 (39.76-51.92) | 6.96 (6.74-7.29) |
| CPU ms per 1000 connections | - | 49.9 (48.7-52.5) | 42.6 (41.6-43.2) | **23.2** (23.1-24.0) |
| memory with 10000 connections open, MB | - | **28** (28-28) | 312 (310-313) | 91 (91-91) |
| memory per open connection, bytes | - | **2465** (2460-2494) | 13903 (13875-13946) | 8902 (8891-8906) |
| errors (all tests, all runs) | 0 | 0 | 0 | 0 |

![New connections per second over loopback](bench/loopback-rate.svg)

![Throughput to the client over loopback](bench/loopback-bulk.svg)

![Memory per open connection over loopback](bench/loopback-memory.svg)

A "connection" in the rate tests is a whole short connection: connect, a TLS ClientHello with a server name, the server's first byte back, close. Latency is measured over that whole sequence. The 64-connection throughput test varies most: the load generator and the servers share the machine's memory bandwidth with the proxy, and the direct connection itself gave 55.54 once and 198 twice. Four more runs of titer alone, the release 1.0.0 and master in turn, gave 108.69 and 54.72 Gbit/s for the release and 184.81 and 53.81 for master, with the rates at 64 and 512 at a time within 6% of each other; the release held an open connection in 2205 bytes (two runs), master in 2464 (ab-titer-*.json).

## What the numbers mean

- **Throughput.** titer relays at the speed of a direct connection with one connection (45.08 against 45.26 Gbit/s; nginx 33.32, sniproxy 12.21), and the most of the three proxies with 64: the bytes move by `splice(2)` from socket to pipe to socket and never enter titer's memory. nginx and sniproxy copy every byte through their own buffers.
- **Memory.** An open, relayed connection costs titer about 2.5 KB (its state, without the kernel's socket buffers): nginx needs 5.6 times that (its proxy buffers), sniproxy 3.6 times. 10000 open connections take 28 MB in titer and 312 MB in nginx.
- **New connections per second.** nginx serves 9% more new connections a second than titer at 64 at a time and 14% more at 512, with 15% less CPU per connection; both are 2.8 to 3.7 times sniproxy, which runs on one CPU. titer keeps the lower median latency at 512 at a time (197 µs against 321 µs). The CPU profile places 93% of titer's time in the kernel (TCP, the upstream connect and its port search) and 4% in titer's own code; the rest of the difference lies in the system calls per connection (epoll updates as the relay changes direction, the seccomp filter that checks every call; nginx runs without one).
- **One connection at a time** measures how fast an idle CPU wakes up more than the proxy. With one worker titer completes 21000 connections a second at a median of 37 µs (sniproxy, one process: 25000 at 29 µs); with 8 workers, successive connections land on different idle CPUs, which first leave their power-saving state, and the median moves from run to run (titer 6115 to 11123 connections a second, nginx with 8 workers 7179 to 20618). It is the case of a lightly loaded proxy, where the latency is small next to the network's.
- **Tail latency** at 512 at a time (p99 39 ms for titer, 32 ms for nginx) comes from bursts of new connections queued on one worker while it serves others.

## Cortex-A53 board over 1 GbE

2026-12-01, a board with an Allwinner H618 (4 Cortex-A53 cores at 1416 MHz, 1 GB), Armbian with Linux 6.12.58, 1 GbE, governor `performance` during the runs (`ondemand` before and after), 54-57 °C. The proxy runs on the board in a container of `debian:13` with the host's network (`--network host`, privileged, 700 MB memory limit); the load generator and the servers run on a desktop (Intel Core i9-12900K, Linux 7.0) on the same switch, so every proxied connection crosses the link twice: desktop to board, board to desktop. The direct column connects to a server on the board itself. titer 1.0.0 (the master build of the arm64 deb, 4 workers), nginx 1.26.3 (4 worker processes), sniproxy 0.6.1, all three Debian 13 packages or builds. Three repeats, each proxy in turn per repeat; 5 s per rate test and 10 s per throughput test after 1 s of warm-up; median, with the lowest and highest of the three in parentheses.

| measure | direct | titer | nginx | sniproxy |
|---|---|---|---|---|
| connections/s, 1 at a time | 3769 (38-3786) | 1698 (1696-1723) | 1814 (1775-1826) | 1861 (1772-1873) |
| latency p50 / p99 µs, 1 at a time | 242 / 319 | 565 / 666 | 534 / 656 | 510 / 671 |
| connections/s, 64 at a time | 2844 (2765-9370) | 4851 (4842-4863) | 4418 (4393-4429) | 4958 (1294-4986) |
| latency p50 / p99 µs, 64 at a time | 22434 / 25932 | 13169 / 14129 | 14484 / 15149 | 12911 / 13531 |
| connections/s, 512 at a time | 8945 (8244-9032) | 4802 (4796-4811) | 4309 (4308-4327) | 5014 (4981-5023) |
| latency p50 / p99 µs, 512 at a time | 26220 / 1072497 | 46942 / 1270530 | 45946 / 1310798 | 102273 / 104677 |
| Gbit/s to the client, 1 connection | 0.81 (0.81-0.82) | 0.58 (0.10-0.58) | 0.58 (0.24-0.58) | 0.57 |
| proxy CPU % of one core at that rate, 1 connection | 5 (4-6) | **9** (9-10) | 35 (24-36) | 62 (60-64) |
| board busy % (all cores, kernel included), 1 connection | 4 (3-8) | 18 (5-18) | 23 (8-23) | 28 (27-30) |
| busiest core busy %, 1 connection | 12 (9-20) | 83 (7-83) | 72 (17-73) | 72 (71-77) |
| Gbit/s to the client, 64 connections | 0.79 | **0.55** (0.30-0.56) | 0.53 (0.15-0.54) | 0.45 (0.44-0.46) |
| proxy CPU % of one core at that rate, 64 connections | 6 (6-7) | **68** (50-71) | 84 (43-88) | 85 (85-98) |
| board busy % (all cores, kernel included), 64 connections | 24 (18-25) | 42 (25-43) | 46 (17-47) | 47 (40-47) |
| busiest core busy %, 64 connections | 98 (95-98) | 98 (53-99) | 98 (35-98) | 98 (98-99) |
| CPU ms per 1000 connections (64 at a time) | - | 331.6 (330.8-337.0) | 319.9 (318.8-320.4) | **198.6** (197.5-225.2) |
| busiest core busy %, 64 at a time | 30 (23-94) | 93 (93-94) | 94 (93-94) | 94 (30-94) |
| connections held open (of the hold target) | - | 10000 | 10000 | 10000 |
| memory with the connections held open, MB | - | **26** (26-26) | 228 (227-228) | 90 (90-90) |
| memory per open connection, bytes | - | **1927** (1792-1941) | 14700 (14692-14729) | 8920 (8918-8921) |
| errors (all tests, all repeats) | 0 | 0 | 0 | 0 |

![New connections per second on the Cortex-A53 board](bench/opi3-rate.svg)

![Proxy CPU while relaying on the Cortex-A53 board](bench/opi3-cpu.svg)

![Memory per open connection on the Cortex-A53 board](bench/opi3-memory.svg)

- **Throughput is bound by one core, not by the link.** No proxy reaches the link's rate: each relays 0.53-0.58 Gbit/s with one connection, where the board alone sends 0.81. The board's busiest core is at 98% in every throughput test with 64 connections (the core that takes the network interface's interrupts and the kernel's TCP work), while the four cores together are 42-47% busy. On a board like this the network stack, not the proxy, sets the ceiling.
- **CPU while relaying** is where titer differs most: at the same 0.58 Gbit/s over one connection titer's process uses 9% of one core, nginx 35% and sniproxy 62%; with 64 connections titer moves the most (0.55 Gbit/s against 0.53 and 0.45) with the least CPU (68% of a core against 84% and 85%). The bytes stay in the kernel (`splice(2)`), so titer leaves the cores to the network stack.
- **Memory.** 10000 open connections take 26 MB in titer, 90 MB in sniproxy and 228 MB in nginx, a quarter of the board's memory; per connection 1.9 KB, 8.9 KB and 14.7 KB.
- **New connections per second** are close: sniproxy (one process) 4958 at 64 at a time, titer 4851, nginx 4418; at 512 at a time 5014, 4802 and 4309. The busiest core is again at 93-94%. titer costs the most CPU per new connection (332 ms per 1000 against 320 for nginx and 199 for sniproxy), and is the slowest of the three one at a time (1698 a second, median 565 µs, against 1814 and 1861).
- **Spread.** Single tests were cut short by stalls of the link or of the board that hit any program in turn (direct 38 connections/s once, titer 0.10 Gbit/s once, nginx 0.15 once, sniproxy 1294 connections/s once); the medians of three repeats leave them out, the ranges show them. The direct rate at 64 at a time varied between 2765 and 9370 a second, so its median is not a ceiling for the proxies.

## Cortex-A72 board over Ethernet

2026-12-02, a board with a Broadcom BCM2711 (4 Cortex-A72 cores at 1800 MHz, 8 GB), Debian 13 with Linux 6.18.50, 1 GbE on the desktop's switch (0.94 Gbit/s measured each way before the runs), governor `performance` during the runs (`ondemand` before and after), 60-75 °C, no throttling before or after (`vcgencmd get_throttled` 0x0). The proxies run on the host: nginx 1.26.3 and sniproxy 0.6.1 as Debian 13 packages, titer as the 1.0.0 package binary of the Cortex-A53 run; the load generator, the servers and the repeats as for the Cortex-A53 board.

| measure | direct | titer | nginx | sniproxy |
|---|---|---|---|---|
| connections/s, 1 at a time | 4482 (4456-4597) | 2205 (2191-2206) | 2199 (2187-2211) | 2196 (1902-2228) |
| latency p50 / p99 µs, 1 at a time | 193 / 242 | 435 / 501 | 430 / 507 | 421 / 533 |
| connections/s, 64 at a time | 22113 (21849-22290) | 10401 (9789-10710) | 9068 (9026-9327) | 10585 (8603-10704) |
| latency p50 / p99 µs, 64 at a time | 2852 / 3433 | 5694 / 14338 | 6614 / 16248 | 6035 / 6371 |
| connections/s, 512 at a time | 21340 (21197-21602) | 9336 (9250-9712) | 8309 (8302-8563) | 10501 (10467-10519) |
| latency p50 / p99 µs, 512 at a time | 10093 / 1022204 | 21594 / 1047974 | 28580 / 1055696 | 48735 / 49262 |
| Gbit/s to the client, 1 connection | 0.94 | 0.93 (0.93-0.94) | 0.94 | 0.76 (0.58-0.94) |
| proxy CPU % of one core at that rate, 1 connection | 6 (6-7) | **14** (13-15) | 21 (20-22) | 76 (49-99) |
| board busy % (all cores, kernel included), 1 connection | 7 (6-8) | 14 (14-16) | 15 (14-16) | 25 (24-25) |
| busiest core busy %, 1 connection | 22 (22-26) | 52 (52-61) | 55 (48-56) | 82 (53-99) |
| Gbit/s to the client, 64 connections | 0.94 | 0.93 | 0.93 | 0.88 (0.88-0.91) |
| proxy CPU % of one core at that rate, 64 connections | 9 (8-9) | 135 (131-137) | 150 (143-151) | 78 (76-78) |
| board busy % (all cores, kernel included), 64 connections | 20 (15-21) | 37 (36-38) | 40 (39-41) | 42 (42-43) |
| busiest core busy %, 64 connections | 68 (62-72) | 97 (97-97) | 98 (97-98) | 98 (98-98) |
| CPU ms per 1000 connections (64 at a time) | - | 172.9 (167.2-185.1) | 178.7 (169.3-180.4) | **100.7** (93.9-126.0) |
| busiest core busy %, 64 at a time | 95 (95-95) | 95 (95-95) | 95 (95-95) | 92 (90-95) |
| connections held open (of the hold target) | - | 10000 | 10000 | 10000 |
| memory with the connections held open, MB | - | **26** (26-26) | 228 (228-229) | 90 (90-90) |
| memory per open connection, bytes | - | **2364** (2346-2377) | 14732 (14684-14786) | 8922 (8894-8930) |
| errors (all tests, all repeats) | 0 | 0 | 0 | 0 |

![New connections per second on the Cortex-A72 board](bench/pi4-rate.svg)

![Proxy CPU while relaying on the Cortex-A72 board](bench/pi4-cpu.svg)

![Memory per open connection on the Cortex-A72 board](bench/pi4-memory.svg)

- The link is full for titer and nginx with one connection and with 64 (0.93 Gbit/s, the direct row 0.94); sniproxy reaches 0.76 with one connection and 0.88 with 64.
- Relaying one connection at the full link costs titer 14% of a core, nginx 21% and sniproxy 76%; with 64 connections titer uses 135% (its relay is spread over the workers), nginx 150%, sniproxy 78% (one process, one core, and the lowest throughput). The order of the Cortex-A53 board holds for one connection.
- New connections: the three are level one at a time (about 2200 a second, half of the direct row: each connection crosses the link twice); with 64 and 512 at a time sniproxy leads (10585 and 10501 a second), titer follows (10401 and 9336), nginx last (9068 and 8309). CPU per new connection: sniproxy 101 ms per 1000, titer 173, nginx 179.
- 10000 connections held open: titer 26 MB (2.4 KB each), sniproxy 90 MB (8.9 KB), nginx 228 MB (14.7 KB).
- No test failed and no connection attempt failed in any repeat. A first run on 2026-12-01 went through a device between the board and the switch that carried only 0.09 Gbit/s with lost connection attempts; its figures are replaced by these.

## Strong and weak sides on real hardware

- titer's strength is what it does not spend: on the Cortex-A53 board it relays 0.58 Gbit/s over one connection with 9% of a core where nginx needs 35% and sniproxy 62%, and holds 10000 connections in 26 MB where nginx needs 228 MB. On a 1 GB board that leaves memory and cores to everything else.
- titer's weakness is the cost of a new connection: on the Cortex-A53 board it uses the most CPU per connection (4% more than nginx and 67% more than sniproxy; on the Cortex-A72 board it is between them, 3% below nginx and 72% above sniproxy), and one at a time its median latency is 31 µs above nginx's and 55 µs above sniproxy's. With four cores this does not lower its rate on the Cortex-A53 board (between sniproxy and nginx), because the busiest core, the network's, is the limit for all.
- On these boards none of the proxies is the bottleneck of throughput: the network stack on one core (Cortex-A53 board) or the 1 GbE link (Cortex-A72 board, which titer and nginx fill) is.

## Method

The benchmark starts each proxy routing two server names to two local servers, runs a load generator against it, and measures:

| test | what runs |
|---|---|
| rate, C at a time | C client connections, each sending a minimal TLS 1.3 ClientHello for `bench.example`; the server answers with a ServerHello after the full record; the client closes and opens the next |
| bulk, C connections | C connections for `stream.example`; that server writes 64 KiB blocks until the client closes; bytes counted after the warm-up |
| hold | 10000 connections opened 500 at a time and kept open; the proxy's resident memory (all its processes) before and with them |
| CPU | the proxy's user and system time during the rate test at 64 at a time, divided by the connections served |

The proxies are configured alike: titer a reverse listener with one rule per name and an upstream, access log and accounting off; sniproxy a `tls` listener and a table, run as an unprivileged user; nginx `ssl_preread` with a `map` and `proxy_pass`, as many worker processes as titer has workers, `worker_connections 32768`. Client sockets are bound to 127.0.0.2-127.0.0.250 in turn so that ports do not run out.

All of it runs in a user and network namespace of its own (`unshare`), with `ip_local_port_range 1024 65535`, `tcp_tw_reuse 1` and `somaxconn 65535` set there, and the listening ports of the proxies and servers reserved (`ip_local_reserved_ports`); the host is not changed.

### Method over a network

The board sections use the same load generator and servers on a second machine and the proxy on the board, driven over ssh (as root, or inside a privileged container with the host's network); the tables and charts are made from the saved results of each test:

- the servers listen on the desktop's address, the proxies on the board's (titer, nginx and sniproxy configured as above, with the desktop's servers as upstreams, as many workers as the board has cores); the direct column connects to a server on the board;
- every connection ends with a reset from the client and from the server (`SO_LINGER` 0), not a FIN: with a FIN the desktop keeps a TIME_WAIT socket per connection for 60 s (its `tcp_tw_reuse` applies to loopback only, and it is not changed) and its connection tracking (active, Docker is installed) an entry for 120 s, which would run out of ports within seconds and fill the table within a minute; with a reset an entry lasts 10 s, and each rate test waits until the desktop's table holds fewer than 40000 entries (and is stopped above 200000);
- each test is run with the board's CPU and process counters read before and after: the proxy's CPU time (all its processes), the share of all cores busy and that of the busiest core (from /proc/stat), its resident memory;
- on the board, for the runs only: `ip_local_port_range 1024 65535`, `tcp_tw_reuse 1`, `somaxconn` and `tcp_max_syn_backlog 65535`, `nf_conntrack_max 262144` (the Cortex-A53 board has Docker and 8192 entries by default) and the `performance` governor; the values before are put back at the end; before the start of each proxy and before each test, the run waits (at most 180 s) until the connection-tracking tables of the desktop and of the board are below 40000 entries, and flushes the board's once (`conntrack -F`, when installed) if it is still above after 15 s; the counts are kept in the JSON (`ct_before_start`, `rate_cN_ct_before`, `bulk_cN_ct_before`, `hold_ct_before`); a proxy that does not start or a test that fails is recorded (`failed`, or `error` in the test) with the proxy's whole log, kept on the desktop in build/bench/netbench-logs-DATE (`--logs`), and the next block runs;
- three repeats, each proxy started, measured and stopped in turn within a repeat, a 2 s rate test at 64 at a time as warm-up after each start; 5 s per rate test (bounded by the desktop's connection tracking), 10 s per throughput test, 10000 held connections; the median of the repeats with the lowest and highest value; the temperature before and after each proxy, the throttling flags before and after the run.

## Pitfalls found while measuring

- **Connection tracking.** Run on the host, the benchmark filled the kernel's conntrack table (262144 entries, active because Docker loads it) within seconds; the kernel then dropped new connections on the whole machine (`nf_conntrack: table full, dropping packet`). A fresh network namespace has no connection tracking in use, which is why the benchmark runs in one. A titer host with a firewall and high connection rates needs `nf_conntrack_max` sized for them, or `notrack` rules for the proxied traffic.
- **TIME_WAIT table size.** With `tcp_max_tw_buckets` raised to 4 million, every upstream `connect()` searched a long list of TIME_WAIT sockets (`__inet_hash_connect`, 75% of titer's CPU in the profile) and titer reached only 33000 connections a second. With the kernel's default (131072) it reached 140000. A larger TIME_WAIT table does not help a proxy that opens many short connections to few upstreams.
- **nginx's `worker_connections`** preallocates its connection tables: set to 200000, nginx used 863 MB with 10000 connections open; the benchmark sets 32768, enough for every test.
- **A listening port taken as a source port.** The benchmark's namespace gives the whole port range 1024-65535 to outgoing connections, and the proxies' ports lie inside it: an upstream connection that had used 18445 as its source port, still in TIME_WAIT after the proxy closed it, made sniproxy (which binds without `SO_REUSEADDR`) fail to start in a later run ("Address already in use"). The ports of the proxies and servers are now reserved in the namespace.
- **Connection tracking and TIME_WAIT over a network.** The load generator cannot run in a namespace of its own when its connections have to leave the machine: the desktop's conntrack table (262144 entries, 120 s per closed connection) and its TIME_WAIT sockets (one per connection for 60 s, 28232 ephemeral ports) bound a test with ordinary closes to a few hundred connections a second. Closing with a reset avoids both; the proxy then sees a client reset after the server's byte, the same for every proxy.
- **A board with Docker** tracks every connection too: the Cortex-A53 board's `nf_conntrack_max` of 8192 would have dropped new connections at about 400 a second (two entries per proxied connection, 10 s each); it was raised for the runs.
- **The path, not the port.** The Cortex-A72 board's port reported 1000 Mb/s, yet in the first run every transfer to and from it ran at 0.09 Gbit/s with lost connection attempts (a device between it and the switch; on the desktop's switch the same port carried 0.94 Gbit/s); a direct transfer to the board, before the proxies are measured, shows such a path at once.
- **One core takes the network.** On the Cortex-A53 board the busiest core was at 93-98% in every proxied test while the board as a whole was half idle: the network interface's interrupts and the kernel's TCP work land on one core. The share of all cores alone hides this; the busiest core is reported next to it.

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
