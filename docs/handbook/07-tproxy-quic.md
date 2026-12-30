# 7. TPROXY and QUIC

<!-- handbook: part II, kind task -->

This chapter covers TPROXY (real client addresses) and QUIC (HTTP/3) on a router.

## What it does and when to use it

Chapter 6's redirect rewrites the destination address (NAT). TPROXY delivers the connection to titer unchanged and titer reads the destination from the socket; with `keep_client_ip` titer also connects to the server from the client's own address, so the servers and every firewall behind the router see the real client. This is for routers between internal networks (a server network, a DMZ, a site link); towards the internet the router masquerades anyway.

The same mechanism takes UDP: browsers reach many sites over QUIC (HTTP/3, UDP port 443), where a TCP listener sees nothing. A `quic` listener reads the name from the client's first packets: the keys of a QUIC Initial follow from a connection ID the client sends in clear, so this needs no secret, and nothing after the Initials is decrypted. Then the same rules apply as to TLS over TCP (host, ALPN, JA4 with the `q` prefix, ECH, TLS version, client, listener, time) with `proto quic`. A refused name is dropped (Chrome forced onto QUIC shows `ERR_QUIC_PROTOCOL_ERROR`); the same name over TCP reaches the tproxy listener, which refuses it as well.

## Diagram

![A client's TCP connection to port 80 or 443 and its UDP to port 443 arrive on eth1 unchanged; the mangle prerouting chain hands TCP to titer's tproxy listener on TCP port 299 and UDP to its quic listener on UDP port 299 and sets mark 1; the rule fwmark 1 lookup 100 and the route local 0.0.0.0/0 dev lo of table 100 deliver the marked packets to titer's sockets; titer connects from the client's address with keep_client_ip, and the server's answers to it are marked by socket transparent 1 and delivered to titer the same way](../img/tproxy-routing.svg)

![The router hands the connection to titer without address translation](../img/mode-tproxy.svg)

![UDP flows of QUIC are taken over by TPROXY and decided from the hello in their Initial packets](../img/mode-quic.svg)

## What is needed

- A Linux router with nftables (with the kernel's nft_tproxy and nft_socket, in every distribution kernel) and policy routing (`ip rule`), the clients' gateway; it must also be the servers' route back to the clients (it is, when it is their gateway): their answers to the client's address pass through it.
- `CAP_NET_ADMIN` for titer: tproxy and quic listeners and `keep_client_ip` need it; without it titer stops at start with "tproxy needs CAP_NET_ADMIN". A second systemd drop-in gives it.
- titer with the build features `quic` for the quic listener and `firewall` for the directives below (every package and the default build).
- On OpenBSD: pf in place of nftables (`firewall yes` loads `divert-to` rules into the anchor `titer`), and for the quic listener titer-opener(8), the root daemon that makes the sockets its replies leave from (`rcctl enable titeropener`, and the line `anchor "titeropener"` in /etc/pf.conf for its guard; docs/INSTALL.md "OpenBSD"); titer itself needs no privilege for it. The listeners of the examples (299, DNS on 53) are below 1024, which only root binds on OpenBSD: with `user _titer` in titer.conf the rc.d script starts titer as root for them (`titer system needs-root` decides), titer is `_titer` before it reads anything, and a helper of root's binds those ports alone, so titer.conf stays `_titer`'s and the panel writes it.
- On FreeBSD: pf in place of nftables (`firewall yes` loads `rdr-to` rules into the anchor `titer`). The listeners of the examples (299, DNS on 53) are below 1024, which only root binds on FreeBSD: with `user titer` in titer.conf the rc script starts titer as root by itself (`titer system needs-root` decides), titer opens /dev/pf and switches to `titer` for good before it reads anything, a helper of root's binding those ports alone. For `keep_client_ip` titer as root (no `user`: IP_BINDANY is root's) with ipfw loaded beside pf, accepting by default (`kenv net.inet.ip.fw.default_to_accept=1; kldload ipfw`; at boot `ipfw_load="YES"` and `net.inet.ip.fw.default_to_accept=1` in /boot/loader.conf). pf has no `divert-reply`: `titer system apply` loads rules 50 to 59 of ipfw's set 30, which take the servers' answers to the client's address to titer (a state of the packets of titer's sockets bound to a client's address, marked with SO_USER_COOKIE for ipfw's `sockarg`; its answers sent to the local stack with `fwd 127.0.0.1,1023` and `fwd ::1,1023`, where only titer's own socket takes them and nothing is to listen on port 1023); forwarded traffic and every other packet meet the system's own ipfw rules as before. The apply warns when `net.inet.ip.fw.dyn_max` is below `max_connections`, when `keepalive` is off or not faster than `net.inet.ip.fw.dyn_ack_lifetime`, and when `net.inet.ip.fw.dyn_udp_lifetime` is shorter than `idle_timeout` (quic). `titer system show` prints the rules for a firewall managed otherwise.

## Files

titer.conf: TCP by TPROXY with the client's address kept, QUIC by TPROXY, and a rule for QUIC alone. As root on the router:

```sh lab router os=linux
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /etc/titer/titer.conf --match "host NAME"
host .tiktok.com,.tiktokcdn.com    -> deny
# video over QUIC goes back to TCP, where ratelimit applies
proto quic host .googlevideo.com   -> deny
host .googlevideo.com              -> ratelimit 8mbit per client
*                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# TCP and QUIC through TPROXY; clients keep their own address
listen 0.0.0.0:299 tproxy keep_client_ip name=lan
listen [::]:299 tproxy keep_client_ip name=lan6
listen 0.0.0.0:299 quic keep_client_ip name=quic
listen [::]:299 quic keep_client_ip name=quic6
firewall yes
firewall_interfaces eth1
forwarding yes
rules rules.conf
default allow
idle_timeout 5m
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
mkdir -p /etc/systemd/system/titer.service.d
cat > /etc/systemd/system/titer.service.d/tproxy.conf <<'EOF'
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
EOF
systemctl daemon-reload
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
titerctl changes
```
```
titer: configuration /etc/titer/titer.conf is valid: 4 listener(s), 4 rule(s) from 1 file(s)
system changes recorded in /var/lib/titer-system/changes.json (undone by titerctl undo):
   1. route IPv4 local 0.0.0.0/0 dev lo table 29801 (titer /etc/titer/titer.conf, this boot)
   2. policy rule IPv4 fwmark 0x7469 lookup 29801 (titer /etc/titer/titer.conf, this boot)
   3. route IPv6 local ::/0 dev lo table 29801 (titer /etc/titer/titer.conf, this boot)
   4. policy rule IPv6 fwmark 0x7469 lookup 29801 (titer /etc/titer/titer.conf, this boot)
   5. nftables table inet titer (titer /etc/titer/titer.conf, this boot)
```

On OpenBSD the same with pf: both listeners on the LAN's address (divert-to reaches only a socket bound to the address its rule names), `keep_client_ip` on the tproxy listener only (titer refuses it on a quic listener there: pf sends no UDP answer to the client's address back to titer), and no drop-in: titer here runs as root, which makes the sockets of the clients' addresses itself (as `_titer` it needs titer-opener, above); rcctl(8) starts the service:

```sh lab router os=openbsd
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /etc/titer/titer.conf --match "host NAME"
host .tiktok.com,.tiktokcdn.com    -> deny
# video over QUIC goes back to TCP, where ratelimit applies
proto quic host .googlevideo.com   -> deny
host .googlevideo.com              -> ratelimit 8mbit per client
*                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# TCP through divert-to, clients keep their own address; QUIC through divert-to
listen 192.168.1.1:299 tproxy keep_client_ip name=lan
listen 192.168.1.1:299 quic name=quic
firewall yes
firewall_interfaces em1
forwarding yes
rules rules.conf
default allow
idle_timeout 5m
admin_socket /var/run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
rcctl restart titer
titerctl changes | grep -o 'pf anchor titer: loaded'
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 4 rule(s) from 1 file(s)
pf anchor titer: loaded
```

On FreeBSD the same with pf and ipfw: both listeners on any address, `keep_client_ip` on the tproxy and the quic listeners (titer as root, which `keep_client_ip` needs there: IP_BINDANY is root's; ipfw is loaded beside pf, accepting by default), and no drop-in; service(8) starts the service:

```sh lab router os=freebsd
mkdir -p /usr/local/etc/titer /var/log/titer
cat > /usr/local/etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /usr/local/etc/titer/titer.conf --match "host NAME"
host .tiktok.com,.tiktokcdn.com    -> deny
# video over QUIC goes back to TCP, where ratelimit applies
proto quic host .googlevideo.com   -> deny
host .googlevideo.com              -> ratelimit 8mbit per client
*                                  -> allow
EOF
cat > /usr/local/etc/titer/titer.conf <<'EOF'
# TCP and QUIC through pf rdr-to; clients keep their own address
listen 0.0.0.0:299 tproxy keep_client_ip name=lan
listen [::]:299 tproxy keep_client_ip name=lan6
listen 0.0.0.0:299 quic keep_client_ip name=quic
listen [::]:299 quic keep_client_ip name=quic6
firewall yes
firewall_interfaces em1
forwarding yes
rules rules.conf
default allow
idle_timeout 5m
admin_socket /var/run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /usr/local/etc/titer/titer.conf | grep valid
service titer restart
titerctl changes | grep -o 'pf anchor titer: loaded'
```
```
titer: configuration /usr/local/etc/titer/titer.conf is valid: 4 listener(s), 4 rule(s) from 1 file(s)
pf anchor titer: loaded
```

Forwarding was on already on this router, so it is not in the journal; on a machine where `forwarding yes` turns it on, the journal starts with `sysctl net.ipv4.ip_forward 0 -> 1` and the same for IPv6, and `titerctl undo` turns it off again.

With `firewall yes` the service loads the firewall and the policy routing before titer starts and removes them when it stops, not when it restarts, as in chapter 6 (`titer system apply` and `titer system undo --stop`, as root). While titer is down TPROXY finds no socket and would let the packets through to the servers; the chain `forward` of the table rejects them instead (TCP with a reset, UDP to `firewall_quic_ports` with an ICMP port unreachable, which sends browsers back to TCP). The chain `tproxy_prerouting` of the table `inet titer` marks the servers' answers to titer's own connections first (`socket transparent 1`: a socket titer holds with the client's address), then hands the clients' TCP to `firewall_ports` and UDP to `firewall_quic_ports` to titer, each with the mark 0x7469; the policy rule `fwmark 0x7469 lookup 29801` and the local default route of table 29801 deliver what carries the mark to the local sockets. The capability is the unit's (`tproxy.conf`); the firewall needs none of titer's.

| Value | Meaning | Here |
|---|---|---|
| `eth1` | the router's interface towards the clients | |
| `:299` | titer's TCP port (tcp/299) and QUIC port (udp/299): below 1024, so that no other local user can bind them and take the redirected traffic while titer is down; `titer -t` warns about a port of 1024 or above, which the next release refuses | |
| `firewall_mark 0x7469`, `firewall_table 29801` | the defaults; another mark and table when the router uses these otherwise. A table with routes of another program, or a rule of the mark of another program, makes the start fail rather than take it over | |
| FreeBSD and OpenBSD: `firewall_mark`, `firewall_table` | no packet mark and no routing table take part (pf delivers to the listener itself: rdr-to on FreeBSD, divert-to on OpenBSD); the capture rules of the tproxy and quic listeners carry the pf tag `titer_mark_0x7469` (the mark in hexadecimal), by which they are told apart in `pfctl -sr` (the packets end at titer's socket, so no later rule sees the tag); `firewall_table` is read and not used there: a pf `rtable` on those rules would route into that table the replies of the taken connections (FreeBSD) or the kernel's refusals while titer is not running (OpenBSD), away from the clients | |
| `firewall_quic_ports 443` | the UDP ports taken (the default); `all` takes every UDP port of the clients to unicast destinations (a flow that is not QUIC is decided as `proto udp`, so that a VPN on UDP is seen and judged by the rules; chapter 6 "Nothing past titer" with `firewall_forward deny` and `firewall_bypass`) | |
| `keep_client_ip` | connect from the client's address (the server sees it); left out, the server sees the router's | on both listeners |
| `8mbit per client` | the bandwidth of video once it is on TCP (`ratelimit` does not apply to UDP) | |

**The rulesets alone**, for a firewall managed otherwise (`firewall no`; `titer system show` prints what `firewall yes` would load). TCP (the server's answers to `keep_client_ip` connections marked by `socket transparent 1`) and the routing, which serves TCP and UDP alike and is set up once:

```nft titer-integ-tproxy
table inet titer_tproxy {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta l4proto tcp socket transparent 1 meta mark set 1 accept
    meta nfproto ipv4 tcp dport { 80, 443 } tproxy ip to :299 meta mark set 1 accept
    meta nfproto ipv6 tcp dport { 80, 443 } tproxy ip6 to :299 meta mark set 1 accept
  }
}
```

```sh titer-integ-tproxy-routing
ip -4 rule add fwmark 1 lookup 100
ip -4 route add local 0.0.0.0/0 dev lo table 100
ip -6 rule add fwmark 1 lookup 100
ip -6 route add local ::/0 dev lo table 100
```

QUIC (the replies of titer's flow sockets delivered locally by `socket transparent 1`):

```nft titer-integ-quic
table inet titer_quic {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta l4proto udp socket transparent 1 meta mark set 1 accept
    meta nfproto ipv4 udp dport 443 tproxy ip to :299 meta mark set 1 accept
    meta nfproto ipv6 udp dport 443 tproxy ip6 to :299 meta mark set 1 accept
  }
}
```

```sh titer-integ-quic-routing
ip -4 rule add fwmark 1 lookup 100
ip -4 route add local 0.0.0.0/0 dev lo table 100
ip -6 rule add fwmark 1 lookup 100
ip -6 route add local ::/0 dev lo table 100
```

(The integration tests of TPROXY and QUIC load exactly these blocks: tests/integ/test_routing.py, tests/integ/test_quic.py, tests/integ/test_faults.py.)

**How a QUIC flow is decided and relayed.**

- A flow is one client address and port with one original destination. Its datagrams are held until the ClientHello is read (it may span several packets and datagrams, in any order). Limits:
  - QUIC datagrams held before the decision: 16 per flow, 64 KiB;
  - QUIC CRYPTO data per flow: 8192 bytes (real hellos are 1 to 2 KB).

  Then the first matching rule decides the whole flow.
- allow: the datagrams go to the original destination, with `bind`, `dev` and `mark` of the rule; the replies come back from that destination's address and port, as the client expects. `upstream` sends the flow to an upstream instead (`lb` and health state apply); a name is resolved for each flow within `connect_timeout` (`resolve-failed`, `resolve-timeout`); there is no failover to the next upstream of a list, since UDP gives no connect error.
- deny: the datagrams are dropped. Over TCP the tproxy listener sees the same name: a deny rule for a host blocks it on both paths.
- A flow that is not QUIC (no client Initial of version 1 or 2) is decided as `proto udp` without a host; so is one of an unknown QUIC version. Authenticated QUIC whose hello cannot be read (too big, malformed, CRYPTO data that contradicts itself, an Initial with a packet number from 64 on or behind a packet of another connection ID, an Initial with the fixed bit 0 or a reserved bit set, no complete hello within 16 datagrams or 64 KiB) is dropped as `bad-hello`: the server could still read a name the rules never saw. Most servers drop an Initial whose fixed bit is 0 (RFC 9000 section 17.2) and close the connection for reserved bits that are not 0, so titer would read a hello the server never reads; a client that clears the fixed bit in its first Initial (RFC 9287, with a token of an earlier connection to a server that allows it) is refused as well, since titer cannot tell which server allows it.
- Initials that a server discards are not read either, so that titer and the server read the same ClientHello: Initials in a datagram smaller than 1200 bytes, and packets whose packet number the flow used before. On a relayed flow, such a small Initial that authenticates under a connection ID or version other than the one decided on is still another connection and is dropped, held or not: a server that does not discard it would read a hello titer skipped.
- On a relayed flow, a client Initial that starts another QUIC connection (another DCID, or the DCID decided on in another QUIC version or with another ClientHello, protected with its own keys) is dropped: the flow was decided for the name of the first connection. A server that does not speak the version of the hello titer read answers it with a Version Negotiation and keeps nothing, so an Initial of another version under the same DCID is a new connection to it. So is such an Initial among the datagrams held until the decision (sent while the hello was read, or while a name was looked up): the held datagrams go on only as they would after the decision. The client's later Initials of the same connection are relayed: under the DCID decided on, those that repeat the ClientHello titer read, byte for byte, in any packets, or carry none (an acknowledgement); an Initial under that DCID that the connection's keys do not open is dropped. After a server's Retry the client sends its hello again under the connection ID the Retry gave it, which may be shorter than the 8 bytes a client's own has: titer reads it again and relays it when it gets the same name and rule, else drops it. What was held under that connection ID until then goes on as after the decision: an Initial of another version under it, with a hello of its own, is another connection and is dropped. On a flow decided as QUIC, a long-header datagram of a version titer does not read (draft-29 `ff00001d`, gQUIC `Q050`, any other) is dropped as another connection too, under any connection ID, the one decided on included, held or not: its hello cannot be read, and a server that still speaks that version would open a connection to a name the rules never saw. Compatible version negotiation (RFC 9368) moves a connection only between versions 1 and 2, both read here, so it is not affected; a flow decided as plain UDP (`proto udp`) relays such datagrams as before. Every long-header packet coalesced in a client datagram is checked the same way: a datagram that carries, behind a packet of the connection decided on, a packet of another version or connection ID is dropped as another connection, since a server may read that packet on its own.
- `via`, `proxy_protocol`, `ratelimit` and `bind classifier` do not apply to UDP: a flow matched by such a rule is refused and logged (hence `proto quic` first in the rules above).
- With `keep_client_ip` the socket to the server is bound to the client's address (the kernel picks the port), and the server's replies pass the `socket transparent 1` rule; a rule's `bind` takes precedence.
- A flow sent to titer's own address (not by TPROXY) goes to the rule's `upstream`; without one, the name in the hello is resolved and the flow goes there on the listener's port, as on an `sni` listener (chapter 8), only for a flow sent to a private address of titer's unless `open_proxy yes`. A destination that is titer's own quic listener, or another address or port of titer's machine reached by TPROXY, is refused as a loop.
- On Linux 5.0 and later, datagrams of a flow that arrive together are relayed together (UDP_GRO and UDP_SEGMENT), which takes about half the CPU time, or less, for a server or client that sends in bursts. Client and server see the same datagrams either way, and nothing is held back to wait for more. In the router's own packet filter such a batch passes as one packet until the kernel takes it apart: packet counters and a `limit rate` in packets count it once, byte counters count its data and the headers of one packet. An older kernel relays each datagram alone.
- A flow ends after `idle_timeout` without a datagram either way (QUIC clients close idle connections after about 30 seconds); a hello not complete within `hello_timeout` ends it as `hello-timeout`. A denied or refused flow (state `dropped` in `titerctl conns`) ends `hello_timeout` after the client's last datagram, without another access-log line: a client that has gone, such as one whose cable moved to another machine, is no longer listed as connected for the whole `idle_timeout`. A later datagram of the same addresses starts a new flow, decided and logged again: a client resending on one port within `hello_timeout` keeps its one flow and one record; one resending less often gets a record per datagram (tests/integ/test_quic.py: every 1 s, one record; every 3.6 s with `hello_timeout 3s`, one per datagram). Browsers open a new connection from a new port, which was a new flow and record before as well. QUIC flows whose hello is not read: 256 at a time, 32 per client address; in all at most `max_connections` flows, from one client `max_connections_per_client` (counted apart from its TCP connections). Datagrams of more new flows are dropped, with a warning at most every 10 seconds.

## Client side

Nothing: the clients keep their settings, with the router as their gateway. Browsers use HTTP/3 where a site offers it (Chrome and Firefox learn it from the site's `Alt-Svc` answer or its DNS HTTPS record, and remember it); with the policy `QuicAllowed` false Chrome stays on TCP.

## Checks

From a client: TCP through the tproxy listener, and the address the server sees, which is the client's own (192.168.1.20), not the router's:

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' https://www.tiktok.com/ || true
curl -sS https://ifconfig.me/ip
```
```
200
000
192.168.1.20
```

HTTP/3: Chrome forced onto QUIC for a site (as a browser that learned HTTP/3 from the site does by itself) gets the page over UDP through the quic listener; the server answers with the name, its address and port, and the client address it sees (the lab's HTTP/3 server speaks only QUIC):

<!-- lab openbsd: Chromium 154 of OpenBSD 8.0 ends every QUIC connection before it sends (its net-log: QUIC_SESSION_POOL_JOB_CONNECT net_error -2, ERR_FAILED), while the aioquic client reaches the same HTTP/3 server from the same client; measured 23 December 2026 -->

```sh lab client needs=chrome,py:aioquic os=linux,freebsd
google-chrome --headless=new --enable-quic --origin-to-force-quic-on=www.example.com:443 \
    --dump-dom https://www.example.com/ 2> /dev/null | grep -o 'www.example.com [0-9.]* 443 [0-9.]*'
```
```
www.example.com 10.0.0.11 443 192.168.1.20
```

The refused name over QUIC: titer drops its datagrams, Chrome gets no answer:

<!-- lab openbsd: Chromium 154 of OpenBSD 8.0 ends every QUIC connection before it sends (its net-log: QUIC_SESSION_POOL_JOB_CONNECT net_error -2, ERR_FAILED), while the aioquic client reaches the same HTTP/3 server from the same client; measured 23 December 2026 -->

```sh lab client needs=chrome,py:aioquic os=linux,freebsd
timeout 20 google-chrome --headless=new --enable-quic --origin-to-force-quic-on=www.tiktok.com:443 \
    --dump-dom https://www.tiktok.com/ 2>&1 | grep -o 'ERR_[A-Z_]*' | sort -u
```
```
ERR_QUIC_PROTOCOL_ERROR
```

On the router: the QUIC flow of the allowed site is still open (it ends after `idle_timeout`), the refused one is logged at once:

<!-- lab openbsd: the flows of the two Chrome checks above, which do not run there: Chromium 154 of OpenBSD 8.0 ends every QUIC connection before it sends (its net-log: QUIC_SESSION_POOL_JOB_CONNECT net_error -2, ERR_FAILED), while the aioquic client reaches the same HTTP/3 server from the same client; measured 23 December 2026 -->

```sh lab router needs=py:aioquic os=linux,freebsd
titerctl conns | grep -o 'www.example.com .*proto=quic' | awk '{ print $1, $2, $NF }'
grep -o 'www.tiktok.com quic rule=1 denied' /var/log/titer/access.log | sort -u
```
```
www.example.com flow proto=quic
www.tiktok.com quic rule=1 denied
```

Stopping titer takes the firewall and the policy routing away, so that the clients' traffic is forwarded directly; the next start puts them back:

```sh lab router os=linux
systemctl stop titer
ip -4 rule | grep -c 0x7469 || true
ip -4 route show table 29801 | grep -c local || true
systemctl start titer
ip -4 rule | grep -c 0x7469
```
```
0
0
1
```

On OpenBSD the stop empties the anchor, the start loads its divert-to rules again (TCP to ports 80 and 443, UDP to 443):

```sh lab router os=openbsd
rcctl stop titer
pfctl -a titer -s rules | grep -c divert-to || true
rcctl start titer
pfctl -a titer -s rules | grep -c divert-to
```
```
0
3
```

On FreeBSD `service titer stop` empties the anchor and takes the ipfw rules of `keep_client_ip` away, `service titer start` loads them again (pfctl lists six rdr-to rules: TCP to ports 80 and 443 and UDP to 443, each for IPv4 and IPv6):

```sh lab router os=freebsd
service titer stop
pfctl -a titer -s rules | grep -c rdr-to || true
ipfw -S list | grep -c 'set 30' || true
service titer start
pfctl -a titer -s rules | grep -c rdr-to
ipfw -S list | grep -c 'set 30'
```
```
0
0
6
9
```

**Datagrams without an Initial.** A flow already in progress may be classified as UDP without a host name. With an all-port listener named quic, the following rule after the QUIC refusals and before any allow also refuses non-QUIC UDP on port 443. Other UDP ports remain subject to the following rules.

```titer-rules
listener quic proto udp udp_port 443 -> deny
```

`titer --match` for a QUIC flow (the facts `proto quic` and the listener):

```sh lab router
titer -c /etc/titer/titer.conf --match 'listener quic proto quic host r3.googlevideo.com' 2> /dev/null
titer -c /etc/titer/titer.conf --match 'listener lan proto tls host r3.googlevideo.com' 2> /dev/null
```
```
rule 2 (/etc/titer/rules.conf:4): deny
rule 3 (/etc/titer/rules.conf:5): ratelimit 1000000B per client
```

## Logs and Grafana

One access-log line per flow, when it ends (a denied flow: when it is decided), with `proto quic` or `udp`, the bytes both ways, and the results `closed`, `denied`, `hello-timeout`, `bad-hello`, `refused`, `no-destination`, `resolve-failed`, `resolve-timeout`, `loop`, `drained` or `stopped`. `titerctl conns` lists the flows with the connections, `titerctl kill ID` ends one (result `killed`). With `log` on a rule each decision is logged:

```
titer[info]: quic 192.168.1.23:51344 -> 203.0.113.5:443 www.tiktok.com: denied
```

| Metric | Shows |
|---|---|
| `titer_quic_flows_active{listener}` | flows open now, per quic listener |
| `titer_quic_flows_total{listener,result}` | flows ended, per listener and access-log result |

The share of HTTP/3 among the router's traffic, and refused flows per second:

```promql
sum(titer_quic_flows_active) / (sum(titer_quic_flows_active) + titer_connections_active)
sum by (listener) (rate(titer_quic_flows_total{result="denied"}[5m]))
```

One thread serves all quic listeners. A binary upgrade hands the listener socket to the new process; the old one keeps relaying its flows until they are idle (or `drain_timeout`). Flows sent to titer's own address end with the upgrade, and the clients connect again.

### Leaving the flows to the kernel

On Linux the option `handover` (chapter 6, "Leaving the traffic to the kernel") works on a quic listener too: titer reads the hello of each flow, and the kernel forwards an allowed one from the client's own address, as it forwards everything else. No `keep_client_ip` and no capability of the servers' network is needed for that, only the router's masquerading where it has one:

```titer-conf
listen 0.0.0.0:299 transparent handover name=lan
listen 0.0.0.0:298 quic handover name=lan-quic
firewall yes
firewall_interfaces eth1
forwarding ipv4
```

A denied flow is dropped, and the browser goes to TCP, as with the relay. `titerctl conns` shows such flows in the states `hello`, `answer` (allowed, the handshake is under way), `kernel` and `dropped`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `titer -t` or the start refuses: `listener quic (quic 0.0.0.0:4433): the firewall sends connections to port 4433, which any local user may bind while titer is not running and so receive them: a port below 1024 is needed (such as udp 299)` | a listener the firewall sends connections to (transparent, tproxy, quic) on a port of 1024 or above: while titer is down (stopped by hand, crashed, a start that failed with the rules loaded) any local user can bind that port and receive the LAN's redirected connections | a port below 1024 for the listener (`listen 0.0.0.0:299 transparent`, `listen 0.0.0.0:299 quic`), then `systemctl restart titer` (the apply before the start loads the redirect to the new port); a warning in 1.0.0-63, refused since |
| titer does not start: "tproxy needs CAP_NET_ADMIN" | the `tproxy.conf` drop-in is missing, or `daemon-reload` was not run | the drop-in; `systemctl show titer -p AmbientCapabilities` |
| the service does not start: `... exists already, made by another program` | the mark or the table is used by another program; titer takes nothing over | another `firewall_mark` or `firewall_table`; `ip rule show`; `ip route show table 29801` |
| the service does not start: nft refuses the `tproxy` or `socket` rule | the kernel lacks nft_tproxy or nft_socket | `modprobe nft_tproxy nft_socket`; a kernel with them |
| TCP hangs with `keep_client_ip` | the server's answers do not come back through the router | the servers' route to the clients via the router; `nft list table inet titer` shows `socket transparent 1` |
| everything arrives, nothing is decided | the policy routing is missing: titer started without its service, or removed by hand | `titerctl changes`; `ip rule show`; `ip route show table 29801` |
| browsers still use HTTP/3 to a refused site | no quic listener, or `firewall_interfaces` names another interface | `nft list table inet titer`; the access log shows `quic` lines |
| a QUIC flow is dropped as `bad-hello` | the hello did not fit 16 datagrams or 64 KiB, or was malformed | nothing on titer's side: the same name over TCP is decided by the rules |
| a flow with `ratelimit` or `via` gets nothing | these do not apply to UDP | `proto quic ... -> deny` before such a rule sends the browser to TCP |
| `titerctl conns` lists a flow long after the tab closed | the flow ends after `idle_timeout` without datagrams | a shorter `idle_timeout`; QUIC clients send nothing once closed |
| `titerctl conns`  still shows a client that left, its QUIC flows in state `dropped` | a denied or refused flow ends `hello_timeout` after its last datagram (in 1.0.0-35 and before: after `idle_timeout`); relayed flows (state `flow`) end after `idle_timeout` | `titerctl conns`; a shorter `idle_timeout`, or `titerctl kill ID` |

## Undo

As root on the router; stopping titer removes the firewall rules and the policy routing, `titerctl undo` puts forwarding back as it was:

```sh lab router os=linux
systemctl disable --now titer
titerctl undo
rm -f /etc/systemd/system/titer.service.d/tproxy.conf
systemctl daemon-reload
titerctl changes
```
```
no system changes recorded (/var/lib/titer-system/changes.json)
```

On OpenBSD, with rcctl(8); the journal is /var/db/titer-system/changes.json there:

```sh lab router os=openbsd
rcctl stop titer
rcctl disable titer
titerctl undo
titerctl changes
```
```
no system changes recorded (/var/db/titer-system/changes.json)
```

On FreeBSD, with service(8) and sysrc(8); the journal is /var/db/titer-system/changes.json there:

```sh lab router os=freebsd
service titer stop
sysrc titer_enable=NO
titerctl undo
titerctl changes
```
```
no system changes recorded (/var/db/titer-system/changes.json)
```
