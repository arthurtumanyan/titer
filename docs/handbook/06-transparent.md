# 6. Transparent proxying

<!-- handbook: part II, kind task -->

This chapter covers titer on a router with nftables, and for the programs of the computer it runs on (owner match).

## What it does and when to use it

The clients need no setting at all: they think they connect to the server. The firewall of the machine that routes their traffic redirects chosen ports (HTTP and HTTPS) to titer's listener; titer reads the name in the hello, applies the rules and connects to the address the client wanted (the kernel keeps it: `SO_ORIGINAL_DST`). This is the setup for a router or a gateway of a LAN, for phones, TVs and guests nobody configures, and for the programs of titer's own machine, whose connections an `output` rule sends to titer (all but titer's own, matched by its user).

The redirect is network address translation (`redirect`): the server sees the router's address, as it does with masquerade anyway. Chapter 7 keeps the client's address (TPROXY) and takes QUIC (UDP) too.

## Diagram

![On a router, a client's TCP connection to port 80 or 443 arrives on eth1, the nat prerouting chain of the table inet titer redirects it to titer's port 299, titer reads the original destination and connects there, and the router masquerades towards the internet; on the titer machine itself, the nat output chain redirects the machine's own connections to titer's port 298 except those of the user titer, so titer's own connections leave directly](../img/transparent-router.svg)

![A router redirects the client's TCP connection to titer, which connects to the original destination](../img/mode-transparent.svg)

## What is needed

- Linux with nftables (`nft`; every current distribution); the titer machine is the clients' router (their default gateway) for the router part.
- titer with its service (chapter 2), built with the feature firewall (`titer -V`; every package and the default build have it). Transparent listeners need no capability beyond the unit's; the firewall is loaded by `titer system apply`, which the packaged unit runs as root before titer starts (`ExecStartPre=+`).
- The router's NAT towards the internet as before (unchanged).
- On OpenBSD the redirect is a pf `divert-to` rule. With `firewall yes`, `titer system apply` loads it into the pf anchor `titer` (pf.conf calls the anchor with the one line `anchor "titer"`; titer never edits pf.conf); the listener is then on an address of this machine, one of the LAN's (divert-to reaches the socket bound to the address the rule names: a listener on any address or on a loopback address is refused). Without `firewall` the rule is written by hand: docs/INSTALL.md, section "OpenBSD", has the listener and the pf.conf line.
- On FreeBSD the redirect is a pf `rdr-to` rule. With `firewall yes`, `titer system apply` loads it into the pf anchor `titer` (pf.conf calls the anchor with the one line `anchor "titer"`; titer never edits pf.conf); a listener on any address takes the connections that arrive on `firewall_interfaces`, and a listener on a loopback address is refused. Without `firewall` the rule is written by hand: docs/INSTALL.md, section "FreeBSD". The rest of this chapter is about Linux; the blocks marked for OpenBSD and FreeBSD show their forms.

## Files

titer.conf: a listener for the LAN's redirected connections and one for the machine's own programs, each with a name the rules and the access log use. As root on the router:

```sh lab router os=linux
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /etc/titer/titer.conf --match "host NAME"
host .tiktok.com,.tiktokcdn.com    -> deny
# the machine's own programs: no plain HTTP (an old updater, a script)
listener local,local6 proto http   -> deny
*                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# transparent proxy for the LAN behind eth1, and for this machine's own connections
listen 0.0.0.0:299 transparent name=lan
listen [::]:299 transparent name=lan6
listen 127.0.0.1:298 transparent name=local
listen [::1]:298 transparent name=local6
firewall yes
firewall_interfaces eth1
forwarding yes
rules rules.conf
default allow
hello_timeout 5s
idle_timeout 5m
max_connections_per_client 512
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
titerctl changes | grep table
```
```
titer: configuration /etc/titer/titer.conf is valid: 4 listener(s), 3 rule(s) from 1 file(s)
   1. nftables table inet titer (titer /etc/titer/titer.conf, this boot)
```

On OpenBSD the same proxy for the LAN: pf's divert-to reaches only a socket bound to the address its rule names, so the listener is on the LAN's address, and a transparent listener on a loopback address with `firewall yes` is refused (pf redirects what arrives on an interface, not what this machine sends: the machine's own connections are not taken); rcctl(8) starts the service:

```sh lab router os=openbsd
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
host .tiktok.com,.tiktokcdn.com    -> deny
*                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# transparent proxy for the LAN behind em1 (pf divert-to)
listen 192.168.1.1:299 transparent name=lan
firewall yes
firewall_interfaces em1
forwarding yes
rules rules.conf
default allow
hello_timeout 5s
idle_timeout 5m
max_connections_per_client 512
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
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 2 rule(s) from 1 file(s)
pf anchor titer: loaded
```

On FreeBSD the same proxy for the LAN with pf: `firewall yes` loads `rdr-to` rules into the anchor `titer` (pf.conf calls it with `anchor "titer"`), a listener on any address takes the connections of `firewall_interfaces`, and a transparent listener on a loopback address with `firewall yes` is refused (pf redirects what arrives on an interface, not what this machine sends: the machine's own connections are not taken); service(8) starts the service, and the package's configuration is in /usr/local/etc/titer:

```sh lab router os=freebsd
mkdir -p /usr/local/etc/titer /var/log/titer
cat > /usr/local/etc/titer/rules.conf <<'EOF'
host .tiktok.com,.tiktokcdn.com    -> deny
*                                  -> allow
EOF
cat > /usr/local/etc/titer/titer.conf <<'EOF'
# transparent proxy for the LAN behind em1 (pf rdr-to)
listen 0.0.0.0:299 transparent name=lan
firewall yes
firewall_interfaces em1
forwarding yes
rules rules.conf
default allow
hello_timeout 5s
idle_timeout 5m
max_connections_per_client 512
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
titer: configuration /usr/local/etc/titer/titer.conf is valid: 1 listener(s), 2 rule(s) from 1 file(s)
pf anchor titer: loaded
```

`firewall yes` has the service load the redirects into the nftables table `inet titer` before titer starts and remove them when the service stops (`systemctl stop`, `disable --now`, the removal of the package), so that traffic goes directly again while the service is stopped. A restart keeps them (`systemctl restart`, a crash that systemd answers with a new start, the binary handover of a package upgrade): no connection passes outside titer in the gap, and the LAN's web connections fail until titer is back. The table also has a chain `forward` for the connections that bypass titer: a forwarded TCP connection of `firewall_interfaces` to `firewall_ports` that was not redirected gets a reset, client and server alike, at its next packet (UDP to `firewall_quic_ports` an ICMP port unreachable, with chapter 7's quic listener). Such a connection was opened while the table was missing; nat sees only a connection's first packet, so connection tracking would forward it past titer for its whole life. A redirected connection is delivered to titer and never forwarded, so nothing titer handles is touched, nor the router's own traffic, other ports or other interfaces. The listeners on the LAN's addresses take the connections that arrive on `firewall_interfaces` (nat `prerouting`), those on a loopback address this machine's own programs' (nat `output`), except the connections of the user titer runs as: titer's own connections to the servers must not come back to it. A router that only serves its LAN leaves the loopback listeners out; a desktop that only filters itself has only those and needs no `firewall_interfaces` and no forwarding. Each change is recorded in the journal /var/lib/titer-system/changes.json with what was there before (`titerctl changes`; forwarding is listed as `sysctl net.ipv4.ip_forward 0 -> 1` when titer turned it on, and not at all when it was on already, as on this router); `titerctl undo` and the removal of the package take everything back (chapter 15). titer writes into no other table: a firewall of the machine's own (firewalld, a script) stays as it is. Root loads it only from a titer.conf of root's in a directory of root's, both not writable by others, below directories that are all root's and not writable by others (/ and /etc for /etc/titer): a titer.conf that titer's user owns and that says `firewall yes` stops the start. Root follows no link on the way to titer.conf in a directory others may write, opens nothing but a regular file, and in a directory it may not trust reads only a file of that directory's owner with one name.

| Value | Meaning | Here |
|---|---|---|
| `eth1` | the router's interface towards the clients (`ip -br addr`); `wlan*` names a prefix, `any` every interface | |
| `firewall_ports 80 443` | the ports taken (the default); other TCP (mail, SSH) passes as before. A port of another TLS protocol (993, 8443) may be added: titer decides it by its SNI | |
| `:299`, `:298` | titer's ports for the LAN and for this machine: ports below 1024, which only root and the service (CAP_NET_BIND_SERVICE) may bind, so no other local user takes the redirected connections while titer is down; `titer -t` warns about a port of 1024 or above, which the next release refuses | |
| `forwarding yes` | IPv4 and IPv6 forwarding for the clients (`ipv4` for one family); the value before is recorded and restored by `titerctl undo` | |
| `max_connections_per_client 512` | one client cannot take every place (default: no limit per client; `max_connections` 65536 in all) | |
| `hello_timeout 5s` | how long titer waits for the first bytes; a protocol where the server speaks first (SSH, SMTP on 80) is then decided without a name | |

The redirects leave alone the connections to the router's own addresses (a web interface, titer's admin endpoint) and, from this machine, those to itself (`oifname != "lo"`). `0.0.0.0:299` and `[::]:299` are separate IPv4 and IPv6 sockets; `*:299` would be one socket for both. A router usually also does NAT for the clients (`masquerade` on the internet interface); that stays as it is: titer's own connections leave from the router's address like any other.

**The ruleset alone**, for a router whose firewall is managed otherwise (firewalld, a script of its own), with `firewall no`: `titer system show -c /etc/titer/titer.conf` prints the commands and the ruleset that `firewall yes` would load, without changing anything. The redirect itself is one rule, loaded with `nft -f titer.nft` (`iifname "lan0"` before `tcp dport` limits it to one interface):

```nft titer-integ
table inet titer {
  chain prerouting {
    type nat hook prerouting priority dstnat;
    tcp dport { 80, 443 } redirect to :299
  }
}
```

(The integration test of transparent listeners loads exactly this block, tests/integ/test_transparent.py.) With iptables instead of nftables, the same two redirects (Checks runs them), and the same with ip6tables:

```sh
iptables -t nat -A PREROUTING -i eth1 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 299
iptables -t nat -A OUTPUT ! -o lo -p tcp -m owner ! --uid-owner titer -m multiport --dports 80,443 -j REDIRECT --to-ports 298
```

Traffic that the router itself originates must never reach titer's LAN listener: titer's own connections would loop. titer detects that case and refuses such a connection (`loop` in the access log, and the warning `refusing a connection to ...: that is titer itself, it would loop`). A destination is titer's own when it is one of the machine's addresses; with `net.ipv4.ip_nonlocal_bind=1` (or the IPv6 one) an address counts as the machine's when it is loopback or the route to it uses it as its source.

### Nothing past titer: firewall_forward deny and all ports

The redirects above take TCP 80 and 443 only. Everything else a client sends is forwarded by the kernel as before: a browser's built-in VPN or proxy on another port, WireGuard (UDP 51820), DNS to an outside resolver or DNS over TLS (853) reach the internet without titer seeing any of it, and the access log stays empty while the client's traffic flows. Three directives close that gap:

```titer-conf-part
firewall_ports all
firewall_forward deny
firewall_bypass udp/51820
```

| Value | Meaning | Here |
|---|---|---|
| `firewall_ports all` | every TCP port of the clients (to unicast destinations other than the router) goes to titer, which decides each connection by its rules; a connection without a TLS hello or HTTP request is decided without a host name (`dst`, `client`, `listener` rules) and relayed as it is, and the access log shows its destination address and port. `firewall_quic_ports all` does the same for UDP with chapter 7's quic listener (a flow that is not QUIC is `proto udp`) | |
| `firewall_forward deny` | the TCP and UDP titer still does not take are dropped on the router (chain `forward_deny`, both families, every packet): DNS to any server but the router (53, and 853 for DNS over TLS and QUIC), VPNs on UDP, and every TCP or UDP port titer does not take. A TCP connection gets a reset, a UDP datagram an ICMP administratively prohibited, so that a client falls back at once (to titer, to TCP, to IPv4). Every other protocol passes untouched: ping and the ICMP errors of both families, IPsec ESP and AH, GRE. The router's own services (DHCP, titer's dns listener, SSH to the router, the admin endpoint) are not forwarded traffic and are never touched, nor are the replies of what titer relays, a port forward (DNAT) or traffic between the LAN's own interfaces | |
| `firewall_bypass udp/51820` | the TCP and UDP ports that pass the router directly, never taken by `all` and never dropped: `tcp/PORT`, `udp/PORT` (or `PORT-PORT`); titer sees nothing of them. Other protocols need no entry (`icmp`, `esp`, `ah`, `gre` are refused as entries) | |

Each drop is handed to titer (NFLOG group 29801) and counted per protocol and destination port in `titer_forward_dropped_total` (and `forward_drops` of `/stats`); the error log names the first drop of each protocol and port, for example `firewall_forward deny: dropped tcp 10.1.0.2 -> 10.2.0.2 port 8080 (later drops of tcp/8080 are counted only: titer_forward_dropped_total)`. The metrics after a client tried TCP 8080 of both families, DNS over TLS, UDP 51820 of both families and an outside DNS server, while its pings of both families and its GRE and ESP packets passed (tests/integ/test_fw_forward.py, titer 1.0.0, nftables 1.0.9, Linux 7.0):

```
titer_forward_drop_log{reason="counting"} 1
titer_forward_dropped_total{proto="tcp",port="8080"} 2
titer_forward_dropped_total{proto="tcp",port="853"} 1
titer_forward_dropped_total{proto="udp",port="51820"} 2
titer_forward_dropped_total{proto="udp",port="53"} 1
titer_forward_drop_log_lost_total 0
```

Binding the group needs `CAP_NET_ADMIN`: titer binds it at its start, before it switches to its user, and keeps no capability for it (`grep CapEff /proc/PID/status` shows 0 without a quic or tproxy listener); a binary upgrade (`titerctl upgrade`) hands the bound socket to the new process, which counts on. A titer started as its user without the capability, or one that turns `firewall_forward deny` on by a reload, drops all the same but counts nothing until a restart: `titer_forward_drop_log{reason="restart_needed"} 0`, `forward_drops.reason` of `/stats`, and one warning in the error log (`the drops are enforced but not counted until titer restarts`). `firewall_forward deny` needs `firewall_interfaces` naming the LAN's interfaces (`any` is refused: the uplink's replies could not be told apart). Under `firewall_ports all`, a protocol where the server speaks first (SMTP, FTP, a database) waits `hello_timeout` before titer connects, as through a proxy's CONNECT: such a port goes into `firewall_bypass`, or `hello_timeout` is made shorter. A TCP or UDP server on a client reached from outside without a port forward (routed IPv6) is cut off by `deny` as well. Existing configurations keep `firewall_forward allow` and their port lists; the packaged examples are unchanged.

The group needs the kernel module `nfnetlink_log`, which not every kernel loads on its own: `titer system apply` loads it (`modprobe nfnetlink_log`) whenever the plan has `firewall_forward deny`, and on systems with systemd-modules-load writes `/etc/modules-load.d/titer.conf` (recorded in the journal as `kernel-module`; `titer system undo` and the removal of the package delete the file while it holds titer's text, the module stays loaded). Without the module nothing is counted nor logged: `forward_drops.reason` is `module_missing`, the error log says so once, the panel warns under Needs attention, and once the module is loaded a titer that kept `CAP_NET_ADMIN` (a quic or tproxy listener) binds the group within a second, any other at its next restart. The group is read through a netlink socket: a sandbox that refuses the family (a unit's `RestrictAddressFamilies=` without `AF_NETLINK`, a container's seccomp profile) leaves the drops uncounted with `forward_drops.reason` `sandbox` and an error log line that names `RestrictAddressFamilies=`; the shipped units allow it (chapter 15). The file `/etc/modules-load.d/titer.conf` is written with mode 0644, as the other files there.

#### Every refusal visible

A client whose application fails behind titer is told nothing by the router: its packets are dropped. So that the reason is never hidden, every refusal of `firewall_forward deny` is shown per flow (client, protocol, destination address and port): the first refusal of a flow is written to the access log at once, later ones as one line with their count at most once a minute (at most 100 lines a second in all; 4096 flows kept, the least recently refused dropped first, its count written before it goes):

```
2026-12-09T10:15:02Z firewall 192.168.1.20 203.0.113.9:51820 - udp rule=0 forward-denied packets=1 total=1
2026-12-09T10:16:02Z firewall 192.168.1.20 203.0.113.9:51820 - udp rule=0 forward-denied packets=58 total=59
2026-12-09T10:15:07Z firewall 192.168.1.31 198.51.100.4 - gre rule=0 forward-denied packets=1 total=1
```

The fields are those of a connection's line (time, listener `firewall`, client, destination with its port where the protocol has one, host `-`, protocol, rule 0, result `forward-denied`), then the refusals since the flow's last line and since its first; with `access_log ... json` the same as a JSON object, and `access_log_format` does not apply to these lines. `forward_drops.top` of `/stats` lists the 16 flows refused most. No host name is shown: titer keeps no record of the names its dns listener resolved.

#### firewall_forward deny strict

`deny` refuses TCP and UDP alone, so a tunnel over another IP protocol (GRE, IPsec ESP, IPv6 in IPv4, SCTP) still passes titer by. `firewall_forward deny strict` refuses every IP protocol but ICMP and ICMPv6, which always pass (ping, errors, path MTU discovery; neighbour discovery is never forwarded); a refused packet of a protocol other than TCP gets an ICMP administratively prohibited, and the refusals are logged and counted as above (`titer_forward_dropped_total{proto="gre"}`). `firewall_bypass` then names the protocols that may pass, by name or number:

```titer-conf-part
firewall_forward deny strict
firewall_bypass udp/500 udp/4500 esp gre proto/253
```

The names are `igmp`, `ipip`, `dccp`, `ipv6` (also `6in4`), `rsvp`, `gre`, `esp`, `ah`, `ospf`, `etherip`, `pim`, `vrrp`, `l2tp`, `sctp`, `udplite` and `mpls-in-ip`; any other protocol is `proto/NUMBER` (0 to 255). ICMP and ICMPv6 take no entry (they always pass), TCP and UDP are bypassed by port, and without `strict` a protocol entry is refused by `titer -t` (plain `deny` passes every protocol but TCP and UDP already). The apply that turns strict on takes the forwarded flows of the refused protocols out of connection tracking, as it does for TCP and UDP.

## Client side

Nothing: the clients keep their settings, with the router as their default gateway (DHCP gives it). Proxy settings of chapters 3 to 5 are removed (a browser that sends proxy requests to a transparent port gets `loop`). On this machine, browsers and programs need nothing either.

Browsers that use HTTP/3 reach some sites over UDP port 443, which this setup does not redirect: a browser that learned HTTP/3 for a site (from an `Alt-Svc` answer, a DNS HTTPS record or an earlier visit elsewhere) reaches it past titer's rules, also a refused one (Checks: Chrome made to use QUIC loads the refused site). UDP port 443 is dropped on the router, or chapter 7's quic listener decides QUIC as well.

## Checks

From a client of the LAN, without any proxy setting: an HTTPS and an HTTP site, the refused one (curl gets the TLS alert: `000`):

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' https://www.tiktok.com/ || true
curl -sS -o /dev/null -w '%{http_code}\n' http://www.example.com/
```
```
200
000
200
```

As an ordinary user of the titer machine itself: HTTPS passes, the refused site and plain HTTP (rule 2 of the local listener) do not:

```sh lab local os=linux
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' https://www.tiktok.com/ || true
curl -s -o /dev/null -w '%{http_code}\n' http://www.example.com/
```
```
200
000
403
```

On OpenBSD and FreeBSD this machine's own connections have no transparent form: pf's divert-to and rdr-to take what arrives on an interface, and titer refuses a loopback listener with `firewall yes` (`titer -t`):

```sh lab router os=openbsd,freebsd
printf 'listen 127.0.0.1:298 transparent name=local\nfirewall yes\nrules rules.conf\n' > /etc/titer/local.conf
titer -t -c /etc/titer/local.conf 2>&1 | sed 's|^titer: .*local.conf: ||'
rm /etc/titer/local.conf
```
```
firewall: the transparent listener local is on a loopback address, for this machine's own connections: pf redirects what arrives on an interface, not what this machine sends (a listener on a LAN address or on any takes the LAN's)
```

On the router, the lines of each listener (the client's connections on `lan`, the machine's own on `local`):

```sh lab router os=linux
awk '{ print $2, $5, $6, $7, $8 }' /var/log/titer/access.log | sort | uniq -c
nft list chain inet titer nat_prerouting | grep -c redirect
```
```
      1 lan www.example.com http rule=3 ok
      1 lan www.example.com tls rule=3 ok
      1 lan www.tiktok.com tls rule=1 denied
      1 local www.example.com http rule=2 denied
      1 local www.example.com tls rule=3 ok
      1 local www.tiktok.com tls rule=1 denied
2
```

On OpenBSD, the lines of the LAN's listener (uniq(1) pads its counts to four places) and the anchor's two divert-to rules:

```sh lab router os=openbsd
awk '{ print $2, $5, $6, $7, $8 }' /var/log/titer/access.log | sort | uniq -c
pfctl -a titer -s rules | grep -c divert-to
```
```
   1 lan www.example.com http rule=2 ok
   1 lan www.example.com tls rule=2 ok
   1 lan www.tiktok.com tls rule=1 denied
2
```

On FreeBSD, the lines of the LAN's listener (uniq(1) pads its counts to four places) and the anchor's two rdr-to rules (pfctl lists one for each port of the list):

```sh lab router os=freebsd
awk '{ print $2, $5, $6, $7, $8 }' /var/log/titer/access.log | sort | uniq -c
pfctl -a titer -s rules | grep -c rdr-to
```
```
   1 lan www.example.com http rule=2 ok
   1 lan www.example.com tls rule=2 ok
   1 lan www.tiktok.com tls rule=1 denied
2
```

A browser of the LAN without a setting (Chrome shows `ERR_SSL_PROTOCOL_ERROR` for the refused site, Firefox "Secure Connection Failed" with `SSL_ERROR_ACCESS_DENIED_ALERT`; chapter 11 has the other ways to refuse):

```sh lab client needs=chrome
google-chrome --headless=new --dump-dom https://www.example.com/ 2> /dev/null | grep -o 'hello from'
google-chrome --headless=new --dump-dom https://www.tiktok.com/ 2>&1 | grep -o 'ERR_[A-Z_]*' | sort -u
```
```
hello from
ERR_SSL_PROTOCOL_ERROR
```

HTTP/3 passes this setup: Chrome forced onto QUIC for the refused site (as a browser that learned HTTP/3 for it does by itself) loads it over UDP, which no rule sees (the lab's HTTP/3 server answers with the name, its address and port, and the client it sees):

<!-- lab openbsd: Chromium 154 of OpenBSD 8.0 ends every QUIC connection before it sends (its net-log: QUIC_SESSION_POOL_JOB_CONNECT net_error -2, ERR_FAILED), while the aioquic client reaches the same HTTP/3 server from the same client; measured 23 December 2026 -->

```sh lab client needs=chrome,py:aioquic os=linux,freebsd
google-chrome --headless=new --enable-quic --origin-to-force-quic-on=www.tiktok.com:443 \
    --dump-dom https://www.tiktok.com/ 2> /dev/null | grep -o 'www.tiktok.com [0-9.]* 443 [0-9.]*'
```
```
www.tiktok.com 10.0.0.12 443 192.168.1.20
```

Stopping titer removes the redirect (the `ExecStop=` of titer-system.service, which stops with titer: `titer system undo --stop`, run for a stop job alone, also of a titer that failed), and the clients go directly; forwarding stays on, so that they keep their route. Starting it puts the redirect back:

```sh lab router os=linux
systemctl stop titer
nft list table inet titer > /dev/null 2>&1 || echo 'no titer table: traffic goes directly'
sysctl -n net.ipv4.ip_forward
systemctl start titer
nft list table inet titer | grep -c redirect
```
```
no titer table: traffic goes directly
1
2
```

On OpenBSD `rcctl stop titer` takes the anchor's rules away (`titer system undo --stop`), and `rcctl start titer` loads them again:

```sh lab router os=openbsd
rcctl stop titer
pfctl -a titer -s rules | grep -q divert-to || echo 'no divert-to rule: traffic goes directly'
sysctl -n net.inet.ip.forwarding
rcctl start titer
pfctl -a titer -s rules | grep -c divert-to
```
```
no divert-to rule: traffic goes directly
1
2
```

On FreeBSD `service titer stop` takes the anchor's rules away (`titer system undo --stop`), and `service titer start` loads them again:

```sh lab router os=freebsd
service titer stop
pfctl -a titer -s rules | grep -q rdr-to || echo 'no rdr-to rule: traffic goes directly'
sysctl -n net.inet.ip.forwarding
service titer start
pfctl -a titer -s rules | grep -c rdr-to
```
```
no rdr-to rule: traffic goes directly
1
2
```

A restart keeps the table; its chain `forward` holds the guard of both families, for the clients' packets arriving on eth1 and the servers' replies leaving on it, after a first rule that lets every connection sent elsewhere by DNAT (a port forward of the router's own firewall) leave the chain:

```sh lab router os=linux
systemctl restart titer
nft list chain inet titer forward | grep -o 'ct status dnat accept'
nft list chain inet titer forward | grep -c 'reject with tcp reset'
```
```
ct status dnat accept
2
```

On OpenBSD a restart keeps the anchor; its guard answers with a reset what reaches the redirected ports on em1 without the divert-to (a connection opened while the anchor was empty), in both directions:

```sh lab router os=openbsd
rcctl restart titer
pfctl -a titer -s rules | grep -c '^block return in quick on em1 inet proto tcp'
pfctl -a titer -s rules | grep -c '^block return out quick on em1 inet proto tcp'
```
```
2
2
```

On FreeBSD a restart keeps the anchor; its guard answers with a reset what reaches the redirected ports on em1 without the rdr-to (a connection opened while the anchor was empty), in both directions:

```sh lab router os=freebsd
service titer restart
pfctl -a titer -s rules | grep -c '^block return in quick on em1 inet proto tcp'
pfctl -a titer -s rules | grep -c '^block return out quick on em1 inet proto tcp'
```
```
2
2
```

Each apply that loads the table (the start, a reload, a change that widens the guard) also takes the connections the guard rejects out of connection tracking (ctnetlink): a flowtable (OpenWrt's `flow_offloading`, any `flow add @ft` rule) switches an offloaded connection past the forward chain, so the guard alone would never see it. Only forwarded connections to the redirected ports whose client the router reaches through `firewall_interfaces` (a route lookup, so a client behind another router counts too) are deleted, none of DNAT, none of the router's own and none that titer holds a socket for (TPROXY); `titer system apply` prints how many, and warns of any that stay. On a kernel without the socket lookup of UDP (`CONFIG_INET_UDP_DIAG` not set, as in some distributions) or of TCP, no entry of that protocol is recognised as titer's own, and each one the guard covers is deleted: it is only tracked anew.

The iptables form of the redirects, for a machine whose firewall is iptables, with `firewall no` in place of the nftables table: a client's HTTPS and the machine's own reach titer as before (the counters of the two rules count one packet each):

```sh lab router os=linux
sed -i 's/^firewall yes$/firewall no/' /etc/titer/titer.conf
systemctl restart titer
iptables -t nat -A PREROUTING -i eth1 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 299
iptables -t nat -A OUTPUT ! -o lo -p tcp -m owner ! --uid-owner titer -m multiport --dports 80,443 -j REDIRECT --to-ports 298
```

On OpenBSD the same by hand, with `firewall no`: one divert-to rule in an anchor that pf.conf calls (here the anchor titer, which titer leaves alone with `firewall no`):

```sh lab router os=openbsd
sed -i 's/^firewall yes$/firewall no/' /etc/titer/titer.conf
rcctl restart titer
echo 'pass in quick on em1 inet proto tcp to port { 80 443 } divert-to 192.168.1.1 port 299' | pfctl -a titer -f -
```

On FreeBSD the same by hand, with `firewall no`: one rdr-to rule in the anchor titer, which pf.conf calls and which titer leaves alone with `firewall no`:

```sh lab router os=freebsd
sed -i '' 's/^firewall yes$/firewall no/' /usr/local/etc/titer/titer.conf
service titer restart
echo 'pass in quick on em1 inet proto tcp to port { 80 443 } rdr-to 192.168.1.1 port 299' | pfctl -a titer -f -
```

<!-- lab openbsd: this machine's own connections are not redirected there (titer refuses a loopback transparent listener with firewall yes, above) -->

```sh lab local os=linux
curl -sS -o /dev/null -w 'this machine: %{http_code}\n' https://www.example.com/
```
```
this machine: 200
```

```sh lab client
curl -sS -o /dev/null -w 'a client: %{http_code}\n' https://www.example.com/
```
```
a client: 200
```

```sh lab router os=linux
iptables -t nat -L -v -n | awk '$3 == "REDIRECT" { print $1, $NF }'
iptables -t nat -F
sed -i 's/^firewall no$/firewall yes/' /etc/titer/titer.conf
systemctl restart titer
```
```
1 299
1 298
```

On OpenBSD, the rule loaded (pf makes one rule of each port of the list), then the anchor emptied and `firewall yes` back:

```sh lab router os=openbsd
pfctl -a titer -s rules | grep -c 'divert-to 192.168.1.1 port 299'
pfctl -a titer -F rules 2> /dev/null
sed -i 's/^firewall no$/firewall yes/' /etc/titer/titer.conf
rcctl restart titer
```
```
2
```

On FreeBSD, the rule loaded (pfctl lists one rule for each port of the list), then the anchor emptied and `firewall yes` back:

```sh lab router os=freebsd
pfctl -a titer -s rules | grep -c 'rdr-to 192.168.1.1 port 299'
pfctl -a titer -F rules 2> /dev/null
sed -i '' 's/^firewall no$/firewall yes/' /usr/local/etc/titer/titer.conf
service titer restart
```
```
2
```

### Leaving the traffic to the kernel

On Linux the listen option `handover` has titer read only the first bytes of each connection; the kernel forwards an allowed one by itself, as it would without titer, and a denied one gets a reset. The processor then works for each new connection, and no longer for each packet of a download. With `firewall_flowtable`, which names the uplink's interface, what the server sends goes from there to the client ahead of the router's own chains as well:

```titer-conf
listen 0.0.0.0:299 transparent handover name=lan
firewall yes
firewall_interfaces eth1
firewall_flowtable eth0
forwarding ipv4
```

What changes for these connections: the server sees the client's address, so the router has to masquerade as it does for its other traffic; a denied HTTP request gets no page; a rule that relays (`upstream`, `via`, `ratelimit`, `header` and the like) keeps the connections it may match on the listener, so such rules are best given their `client`, `listener` or `dst` conditions; and shaping by the router's own tools does not see the downloads with a flowtable. New rules apply to open connections within about a second: those they deny are cut. If titer is not running, nothing new gets through. titer keeps CAP_NET_ADMIN with this option, also for a transparent listener: under systemd that takes the drop-in `tproxy.conf` of chapter 7.

The router's own flow offloading has to be off (OpenWrt: `uci set firewall.@defaults[0].flow_offloading=0`). It would send a connection past titer before its first bytes are read. As long as any other table has a flowtable the listener therefore takes every connection, and titer's log says so (`table fw4 has a flowtable`).

A firewall of one's own can keep its flowtable for the traffic titer does not take. Its rules leave titer's connections out, by their label, and titer.conf names the table with `firewall_flowtable_trust box`:

```nft
table inet box {
	flowtable fast {
		hook ingress priority filter
		devices = { eth0, eth1 }
	}
	chain forward {
		type filter hook forward priority filter + 10
		ct label 125 accept
		ct state established tcp dport != { 80, 443 } tcp sport != { 80, 443 } flow add @fast
	}
}
```

The ports stay excluded as well: a connection to them that was opened while titer was stopped has to meet titer's table again once it runs.

| what | value |
|---|---|
| connections of `handover` not decided yet | 4096, 256 per client; past it the listener relays the next ones |

| Metric | Shows |
|---|---|
| `titer_handover_active` | connections the kernel carries now |
| `titer_handover_pending` | connections titer has not decided yet, or whose first bytes the server has not acknowledged |
| `titer_handover_relayed_total` | connections left to the listener: a rule may need the relay |
| `titer_handover_ended_total{result}` | ended, by the result in the access log; `hello-stalled` is a client whose first bytes came in pieces, its next connections go to the listener |

## Logs and Grafana

The access-log lines are those of chapter 3; the listener's name tells the LAN's connections from the machine's own, and the destination is the address the client wanted. A client that connects to titer's port directly (not redirected) is refused as a loop: titer reads its request (the line has the host and the protocol, and the rule that held), then does not connect to itself, and answers the plain HTTP request with 502 and the error page:

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.1.1:299/ || true
```
```
502
```

```sh lab router os=linux
grep ' loop ' /var/log/titer/access.log | awk '{ print $2, $4, $5, $6, $7, $8 }'
journalctl -u titer | grep -o 'refusing a connection to [0-9.:]*: that is titer itself, it would loop' | sort -u
```
```
lan 192.168.1.1:299 192.168.1.1 http rule=3 loop
refusing a connection to 192.168.1.1:299: that is titer itself, it would loop
```

On OpenBSD the rule that held is rule 2 (its rules have no line for this machine's own connections), and titer's messages are in syslog (the rc.d script sends titer's standard error there, daemon.err):

```sh lab router os=openbsd
grep ' loop ' /var/log/titer/access.log | awk '{ print $2, $4, $5, $6, $7, $8 }'
grep -o 'refusing a connection to [0-9.:]*: that is titer itself, it would loop' /var/log/daemon | sort -u
```
```
lan 192.168.1.1:299 192.168.1.1 http rule=2 loop
refusing a connection to 192.168.1.1:299: that is titer itself, it would loop
```

On FreeBSD the rule that held is rule 2 as well, and titer's messages are in syslog (the rc.d script sends titer's standard error there, daemon.err, to /var/log/messages):

```sh lab router os=freebsd
grep ' loop ' /var/log/titer/access.log | awk '{ print $2, $4, $5, $6, $7, $8 }'
grep -o 'refusing a connection to [0-9.:]*: that is titer itself, it would loop' /var/log/messages | sort -u
```
```
lan 192.168.1.1:299 192.168.1.1 http rule=2 loop
refusing a connection to 192.168.1.1:299: that is titer itself, it would loop
```

| Metric | Shows |
|---|---|
| `titer_connections_refused_total{reason}` | `loop`: connections addressed to titer itself; `limit`: over `max_connections` or `max_connections_per_client` |
| `titer_host_connections_total{host}` | finished connections per name: what the LAN uses |
| `titer_host_up_bytes_total{host}`, `titer_host_down_bytes_total{host}` | bytes per name, up and down |

The busiest names of the last hour, as the Grafana row "Hosts" shows them:

```promql
topk(20, sum by (host) (increase(titer_host_down_bytes_total[1h])))
```

A rising `rate(titer_connections_refused_total{reason="loop"}[5m]) > 0` after a firewall change means titer's own connections are redirected back to it.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `titer -t` or the start refuses: `listener lan (transparent 0.0.0.0:8443): the firewall sends connections to port 8443, which any local user may bind while titer is not running and so receive them: a port below 1024 is needed (such as tcp 299)` | a listener the firewall sends connections to (transparent, tproxy, quic) on a port of 1024 or above: while titer is down (stopped by hand, crashed, a start that failed with the rules loaded) any local user can bind that port and receive the LAN's redirected connections | a port below 1024 for the listener (`listen 0.0.0.0:299 transparent`, `listen 0.0.0.0:299 quic`), then `systemctl restart titer` (the apply before the start loads the redirect to the new port); a warning in 1.0.0-63, refused since |
| the clients get no answer at all | the router does not forward, or `firewall_interfaces` is not the clients' interface | `forwarding yes`; `sysctl net.ipv4.ip_forward` (1); `ip -br addr`; `titerctl changes` |
| sites load, but nothing in the access log | the redirect is not loaded: `firewall yes` missing, a titer started without its service, or a titer built without the feature firewall | `titerctl changes`; `nft list table inet titer`; `titer -V`; titer's log warns `firewall yes, but titer system apply has not loaded the table inet titer` |
| the service does not start: `titer system apply` failed | nft is missing, or a policy rule or route of another program is in the way (chapter 7) | `journalctl -u titer`; `titer system show -c /etc/titer/titer.conf` |
| the service does not start: `titer system apply: sysctl net.ipv6.conf.all.forwarding=1: No such file or directory` | titer 1.0.0 with `forwarding yes` on a kernel whose IPv6 forwarding handler takes the number and leaves the newline (seen with Linux 6.12 on an ARM board) | a later titer; with 1.0.0, `forwarding ipv4` where IPv6 is not routed |
| the service does not start: `titer system apply: ... is not root's or is writable by others; it sets firewall or forwarding directives` | titer.conf (or /etc/titer) belongs to titer's user, or others may write it | `chown root:titer` and `chmod go-w` on /etc/titer and titer.conf, or the firewall directives out of that file |
| `firewall yes with a listener for the LAN: firewall_interfaces names ...` from `titer -t` | `firewall yes` with a listener on a LAN address | the clients' interfaces named, or `any` |
| the access log shows `loop` for every connection of this machine | titer's own connections are redirected: titer runs as another user than the `user` directive (or titer) names | `ps -o user= -C titer`; `meta skuid` in `titer system show` |
| `loop` for a browser | a proxy setting points at the transparent port | the setting removed, or the `proxy` port of chapter 4 |
| `no-destination` in the access log | the name resolved to `0.0.0.0` (a DNS blocklist answered) | as meant; titer does not connect there |
| `connect-timeout` after about 5 s | the server did not answer within `connect_timeout` | a longer `connect_timeout` |
| SSH or mail on port 80/443 hangs for 5 s, then works | the server speaks first; titer waits `hello_timeout` for a hello | a shorter `hello_timeout`, or the port left out of the redirect |
| a download or a stream goes on after titer's restart, while the access log and the counters show no connection to its server (a flow bypasses titer after a restart) | the connection was opened while the table `inet titer` was missing (an earlier titer took it back at every restart), and connection tracking forwards it past titer; or titer is down with a tproxy or quic listener, whose packets TPROXY lets through without its socket | a titer whose table has the chain `forward` (`nft list chain inet titer forward`; its counters count the packets rejected): such a connection is reset at its next packet and comes back through titer; `systemctl reload titer` loads it after an upgrade |
| a port forward, a container's published port or a hairpin NAT to port 80 or 443 is reset while titer runs | a titer whose chain `forward` matched DNATed connections too (`ct status != dnat` compares the whole status word: `nft list chain inet titer forward` has no `ct status dnat accept`) | an upgrade, then `systemctl reload titer`: the chain's first rule lets DNATed connections leave it |
| a connection opened before titer started keeps going past titer on a router with flow offloading | it was offloaded to a flowtable before the table existed, and offloaded packets skip the forward chain; each apply deletes such entries, and `titer system apply` warns of those that stayed (`stay tracked`, with the reason) | `systemctl reload titer` (an apply again); the connection reopened |
| a client's traffic flows (the router's interface counters grow) while the access log shows none of it: a VPN, a browser proxy or DNS on another port bypasses titer | only `firewall_ports` (80 443) and `firewall_quic_ports` are redirected; every other port is forwarded by the kernel | `firewall_ports all` and `firewall_forward deny` (above); `titer_forward_dropped_total` then names what was blocked |
| after `firewall_forward deny` a VPN or a game stops working | it uses a TCP or UDP port titer does not take, which deny drops (ping, ESP and GRE always pass) | `titer_forward_dropped_total` (or the error log) names the protocol and port; added to `firewall_bypass` |
| `titer_forward_drop_log 0`, nothing counted, while clients are refused | the `reason` label: `restart_needed` (started without `CAP_NET_ADMIN`, or deny turned on by a reload: the group is bound only at a start), `busy` (another program holds NFLOG group 29801), `module_missing` (below), `sandbox` (the error log: `a sandbox refuses netlink sockets`), `error` | a restart of titer (`systemctl restart titer`) as root or with `CAP_NET_ADMIN`; for `busy` the other program |
| "the drops are not counted", `forward_drops.reason` `sandbox` (in revision 42 and earlier `error` with `Address family not supported by protocol`), while `/sys/module/nfnetlink_log` exists | a sandbox refuses netlink sockets: a unit or drop-in whose `RestrictAddressFamilies=` lacks `AF_NETLINK` (the units of revision 42 and earlier), or a container's seccomp profile | the unit of the package (`systemctl cat titer`: `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`), a drop-in of one's own updated alike, `systemctl daemon-reload`, a restart (`systemctl restart titer`: a service running since before the unit change keeps the sandbox of its start, which a binary upgrade does not change; chapter 16 "A changed unit") |
| a refused site loads in the browser, curl gets `000` | the browser reached it over HTTP/3 (UDP), which this setup does not redirect | chapter 7's quic listener, or UDP port 443 dropped on the router |

## Undo

As root on the router; stopping titer removes the redirect, so the clients go directly again, and `titerctl undo` takes back what the journal still holds (forwarding, to the value it had before):

```sh lab router
systemctl disable --now titer
titerctl undo
titerctl changes
```
```
no system changes recorded (/var/lib/titer-system/changes.json)
```

The removal of the package does the same (chapter 15).
