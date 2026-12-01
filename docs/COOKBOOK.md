# titer cookbook

The recipes are chapters of the handbook (docs/HANDBOOK.md), each with its diagram, complete files and a table of the values to change, the settings of each browser and program, checks with their expected output, logs and metrics, troubleshooting and undo. Every block of those chapters is run as written in the network-namespace lab (`make integ-handbook`, tests/integ/test_handbook.py). The table names the chapter of each recipe.

| Recipe | Chapter |
|---|---|
| 0. Installation (once) | [chapter 2, Install](handbook/02-install.md) |
| 1. HTTP proxy for browsers | [chapter 3, The first proxy in five minutes](handbook/03-first-proxy.md), [chapter 4, HTTP proxy](handbook/04-http-proxy.md) (PAC file, programs, logins) |
| 2. SOCKS5 proxy | [chapter 5, SOCKS5](handbook/05-socks5.md) (logins, UDP) |
| 3. Transparent proxy on a router | [chapter 6, Transparent proxy](handbook/06-transparent.md) |
| 4. Transparent proxy for this computer | [chapter 6, Transparent proxy](handbook/06-transparent.md) (the `output` chain) |
| 5. Router with real client addresses (TPROXY) | [chapter 7, TPROXY and QUIC](handbook/07-tproxy-quic.md) |
| 6. HTTP/3 (QUIC) on the router | [chapter 7, TPROXY and QUIC](handbook/07-tproxy-quic.md) (checked with Chrome over HTTP/3) |
| 7. Blocking by DNS, no firewall rules | [chapter 9, DNS listener](handbook/09-dns.md) |
| 8. Reverse proxy for several HTTPS sites | [chapter 8, sni listener, reverse proxy, PROXY protocol](handbook/08-sni-reverse.md) |
| Browser settings | [chapter 4, "Client side"](handbook/04-http-proxy.md#client-side), [chapter 5, "Client side"](handbook/05-socks5.md#client-side) |
| Everyday commands | [chapter 3](handbook/03-first-proxy.md) (`titer -t`, `--match`, the access log), [chapter 13](handbook/13-live-rules.md) (changes while titer runs) |
| When something does not work | the "Troubleshooting" part of each chapter |
