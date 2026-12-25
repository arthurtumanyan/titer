# 5. SOCKS5

<!-- handbook: part II, kind task -->

This chapter covers the SOCKS5 listener, with logins, and SOCKS UDP; the same listener serves SOCKS 4 and 4a.

## What it does and when to use it

SOCKS5 (RFC 1928) is the proxy protocol of programs that are not web browsers, or that tunnel more than HTTP: `ssh -o ProxyCommand`, chat and mail programs, games, libraries with a `socks5h://` proxy URL, `ssh -D`'s clients. Browsers speak it too. A client asks titer to connect to a name or an address; titer decides it and connects before it answers: a refusal gets reply 2 ("connection not allowed by ruleset"), a server that cannot be reached the reply code of the cause (4 host unreachable, 5 connection refused, 6 TTL expired for a timeout), otherwise success; then titer reads the first bytes inside the tunnel, the TLS hello or the HTTP request, so the rules see the real name even when the client sent only an address. UDP (`UDP ASSOCIATE`) is relayed as well, each destination decided once by the rules as `proto udp`: DNS, games, VoIP.

The same listener serves the older SOCKS 4 and SOCKS 4a: CONNECT to an IPv4 address (4) or to a name that titer resolves (4a), under the same rules, limits and timeouts. Firefox speaks it with SOCKS v4 in its dialog and when it takes GNOME's SOCKS host. SOCKS 4 has no password and no UDP: a listener with logins refuses it.

A socks listener shares the logins (`proxy_users`), `open_proxy`, the resolver and every rule with the HTTP proxy of chapter 4, and both kinds run side by side.

## Diagram

![A SOCKS5 client offers the user/password method, sends its login, then CONNECT www.example.com:443, and titer reads the TLS hello inside the tunnel and applies the rules; for UDP the client sends UDP ASSOCIATE, titer answers with a relay address, and each datagram's destination is decided once as proto udp and relayed from a socket of titer's own](../img/socks-udp.svg)

![The client asks titer to connect with SOCKS5](../img/mode-socks.svg)

## What is needed

- titer with the build feature `socks` (every package and the default build).
- A fixed LAN address (`192.168.1.1`), root on the titer machine; no firewall rule, no capability.
- For UDP: the clients reach titer's address on any UDP port (the relay takes a new port per association).

## Files

The rules: as in chapter 4 no destination on the titer machine itself, the refused site, then UDP only to the site's DNS resolver; everything else allowed. As root:

```sh lab router
mkdir -p /etc/titer /var/log/titer /run/titer
cat > /etc/titer/rules.conf <<'EOF'
# 1. nothing on this machine, its link-local neighbours or a cloud metadata service
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10   -> deny
# 2. a site nobody gets, over TCP and UDP
host .tiktok.com,.tiktokcdn.com                    -> deny
# 3-4. UDP only to the site's DNS resolver
proto udp dst 9.9.9.9/32                           -> allow
proto udp                                          -> deny
*                                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# SOCKS5 and HTTP proxy for the LAN
listen 192.168.1.1:1080 socks name=socks
listen 192.168.1.1:3910 proxy name=http
rules rules.conf
default allow
connect_timeout 10s
idle_timeout 15m
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 5 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `192.168.1.1:1080` | the SOCKS address and port the clients use; 1080 is the usual port | |
| `dst 9.9.9.9/32` | the one UDP destination allowed: the site's DNS resolver; `proto udp host NAME` decides by the name a client sent (datagrams to an address have none) | |
| `proto udp -> deny` | every other UDP destination | |

As for the HTTP proxy, titer refuses a socks listener on a public address (or on all addresses) unless `proxy_users` asks for logins or `open_proxy yes` says it is meant. Logins are added at the end of Checks, after the browsers (which cannot log in to a SOCKS proxy, below).

**The UDP check program.** No common command-line tool sends UDP through SOCKS5, so the checks use a small one (Python 3, no modules beyond its own): it asks for an association, sends one DNS query for a name through it to a server, and prints the answer's code. It goes to any machine of the LAN:

```sh lab client
mkdir -p /usr/local/bin
cat > /usr/local/bin/socks-udp-dns <<'EOF'
#!/usr/bin/env python3
# a DNS query through a SOCKS5 proxy's UDP ASSOCIATE: socks-udp-dns PROXY:PORT DNS-SERVER[:PORT] NAME [USER:PASSWORD]
import random, socket, struct, sys

proxy, port = sys.argv[1].rsplit(":", 1)
server, _, dport = sys.argv[2].partition(":")
name, login = sys.argv[3], (sys.argv[4] if len(sys.argv) > 4 else None)

def recv(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            sys.exit("the proxy closed the connection")
        b += x
    return b

def addr(host, p):                       # SOCKS5 address: IPv4, or a name the proxy resolves
    try:
        return b"\x01" + socket.inet_aton(host) + struct.pack(">H", p)
    except OSError:
        return b"\x03" + bytes([len(host)]) + host.encode() + struct.pack(">H", p)

c = socket.create_connection((proxy, int(port)), timeout=5)
c.sendall(b"\x05\x01" + (b"\x02" if login else b"\x00"))
if recv(c, 2)[1] == 0xFF:
    sys.exit("the proxy accepts none of the methods offered")
if login:
    u, pw = login.split(":", 1)
    c.sendall(b"\x01" + bytes([len(u)]) + u.encode() + bytes([len(pw)]) + pw.encode())
    if recv(c, 2)[1] != 0:
        sys.exit("login refused")
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("0.0.0.0", 0))
c.sendall(b"\x05\x03\x00" + addr("0.0.0.0", u.getsockname()[1]))
r = recv(c, 4)
if r[1] != 0:
    sys.exit(f"UDP ASSOCIATE refused: reply {r[1]}")
relay = (socket.inet_ntoa(recv(c, 4)), struct.unpack(">H", recv(c, 2))[0])
qid = random.randrange(65536)
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
    bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
u.sendto(b"\x00\x00\x00" + addr(server, int(dport or 53)) + q, relay)
u.settimeout(3)
try:
    d, _ = u.recvfrom(4096)
except socket.timeout:
    sys.exit(f"no answer from {server} through the proxy")
p = 4 + (4 if d[3] == 1 else 1 + d[4]) + 2           # the SOCKS UDP header: RSV FRAG ATYP ADDR PORT
src = socket.inet_ntoa(d[4:8]) if d[3] == 1 else d[5:5 + d[4]].decode()
rid, flags, _, ancount = struct.unpack(">HHHH", d[p:p + 8])
rcode = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN"][flags & 15] if flags & 15 < 4 else str(flags & 15)
print(f"answer from {src}: {rcode}, {ancount} record(s)" + ("" if rid == qid else " (wrong id)"))
EOF
chmod 755 /usr/local/bin/socks-udp-dns
```

## Client side

| Client | Setting |
|---|---|
| Firefox | its connection settings, "Manual proxy configuration": HTTP Proxy empty, SOCKS Host `192.168.1.1`, Port `1080`, SOCKS v5, "Proxy DNS when using SOCKS v5" ticked (so that titer resolves the names and sees them even for plain HTTP); `user.js`: `network.proxy.type` 1, `network.proxy.socks`, `network.proxy.socks_port`, `network.proxy.socks_version` 5, `network.proxy.socks_remote_dns` true. SOCKS v4 (`network.proxy.socks_version` 4) works as well, without logins: with "Proxy DNS" ticked Firefox sends the name (SOCKS 4a), without it the address (SOCKS 4) |
| GNOME | Settings, Network, Proxy: "Network Proxy" on, Configuration "Manual", under "SOCKS Host" URL `192.168.1.1` and Port `1080`, Save (GNOME Settings 48.4); or `gsettings set org.gnome.system.proxy mode manual`, `host` `192.168.1.1` and `port` `1080` of `org.gnome.system.proxy.socks` (Chrome, Chromium and Edge send the names through it as well); Firefox, set to the system's settings, speaks SOCKS 4 to that host, which titer serves as SOCKS 4 (no logins on that listener) |
| curl | `--socks5-hostname 192.168.1.1:1080`, or `-x socks5h://192.168.1.1:1080` (`socks5://` resolves on the client and sends an address; titer still reads the name from the hello); SOCKS 4: `--socks4a 192.168.1.1:1080` (the name) or `--socks4 192.168.1.1:1080` (the address) |
| programs | `ALL_PROXY=socks5h://192.168.1.1:1080` for curl and Python httpx (with `httpx[socks]`) and requests (with `requests[socks]`) |
| ssh | `ssh -o ProxyCommand='nc -X 5 -x 192.168.1.1:1080 %h %p' host` (OpenBSD netcat; no logins), or `ProxyCommand ncat --proxy 192.168.1.1:1080 --proxy-type socks5 --proxy-auth alice:PASSWORD %h %p` |
| git | `git config --global http.proxy socks5h://192.168.1.1:1080` |
| Chrome, Chromium, Edge | `--proxy-server=socks5://192.168.1.1:1080` (they send the names to the proxy with socks5; run on Linux, and Edge and Chrome on Windows 11), or the desktop's setting (next row) |

Browsers do not log in to a SOCKS5 proxy: against a socks listener with `proxy_users` Firefox and Chrome get `auth-required`; their place is then the HTTP proxy of chapter 4, which the same titer serves. SOCKS 4 carries no password, only a user-id that anyone can type: against a listener with `proxy_users` a SOCKS 4 client (no password) gets reply 91 (request rejected) and `auth-required`, and without logins the user-id is read past and logged nowhere, so it never stands for a login. Firefox on GNOME's SOCKS host against a listener with `proxy_users` gets reply 91 as well (`auth-required`) and shows its page "Unable to connect" (`connectionFailure`). The programs of the table were run through titer, the browsers' settings as well.

## Checks

From a client, curl over SOCKS5 (`--socks5-hostname` hands the name to titer, as Firefox's setting does): the allowed site, the refused one, and the titer machine's own admin endpoint, which the `dst` rule keeps out of reach. titer decides a SOCKS CONNECT on the name or address asked for before it answers it: both refusals get reply 2 ("connection not allowed by ruleset") instead of success, curl ends with exit 97 and no answer (`000`):

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' --socks5-hostname 192.168.1.1:1080 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' --socks5-hostname 192.168.1.1:1080 https://www.tiktok.com/ || true
curl -s -o /dev/null -w '%{http_code}\n' --socks5-hostname 192.168.1.1:1080 http://127.0.0.1:9180/metrics || true
```
```
200
000
000
```

Chrome with the SOCKS proxy:

```sh lab client needs=chrome
google-chrome --headless=new --proxy-server=socks5://192.168.1.1:1080 --dump-dom https://www.example.com/ 2> /dev/null |
  grep -o 'hello from'
```
```
hello from
```

SOCKS 4a and SOCKS 4 with curl (the name, then the address curl resolved itself):

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' --socks4a 192.168.1.1:1080 https://www.example.com/
curl -sS -o /dev/null -w '%{http_code}\n' --socks4 192.168.1.1:1080 https://www.example.com/
```
```
200
200
```

Firefox with the settings of the dialog in a `user.js`:

```sh lab client needs=firefox os=linux
p=$(mktemp -d)
cat > "$p/user.js" <<'EOF'
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "192.168.1.1");
user_pref("network.proxy.socks_port", 1080);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
EOF
firefox --headless --profile "$p" --screenshot "$p/page.png" https://www.example.com/ > /dev/null 2>&1
ls "$p/page.png" | wc -l
```
```
1
```

On OpenBSD, wc(1) pads its count to eight places:

```sh lab client needs=firefox os=openbsd
p=$(mktemp -d)
cat > "$p/user.js" <<'EOF'
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "192.168.1.1");
user_pref("network.proxy.socks_port", 1080);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
EOF
firefox --headless --profile "$p" --screenshot "$p/page.png" https://www.example.com/ > /dev/null 2>&1
ls "$p/page.png" | wc -l
```
```
       1
```

UDP: a DNS query to the site's resolver passes, one to another server and one to a name of a tracker are dropped (the client gets no answer):

```sh lab client
socks-udp-dns 192.168.1.1:1080 9.9.9.9 www.example.com
socks-udp-dns 192.168.1.1:1080 192.0.2.53 www.example.com || true
socks-udp-dns 192.168.1.1:1080 stun.tracker.example:3478 www.example.com || true
```
```
answer from 9.9.9.9: NOERROR, 1 record(s)
```

On the titer machine, each SOCKS connection and association in the access log (an association: `udp`, the relay's address as destination and the payload bytes each way), and the refused UDP destinations in titer's own log:

```sh lab router
grep -c ' socks .* udp ' /var/log/titer/access.log
journalctl -u titer | grep -o "socks udp 'socks': .*" | awk '{ print $4, $(NF - 1), $NF }' | sort -u
```
```
3
192.0.2.53:53 refused: denied
stun.tracker.example refused: denied
```

**Logins.** The file of `proxy_users` (the same as for chapter 4's HTTP proxy) turns on RFC 1929 user/password: a client that offers no user/password method is refused (reply 05 FF):

```sh lab router
cat > /etc/titer/users <<'EOF'
alice:Ohz7ieWa3c
EOF
chown titer: /etc/titer/users
chmod 600 /etc/titer/users
grep -q '^proxy_users' /etc/titer/titer.conf || echo 'proxy_users users' >> /etc/titer/titer.conf
titer -t -c /etc/titer/titer.conf | grep valid
systemctl reload titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 5 rule(s) from 1 file(s)
```

Without a login, then with alice's, over TCP and UDP:

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' --socks5-hostname 192.168.1.1:1080 https://www.example.com/ || true
curl -sS -o /dev/null -w '%{http_code}\n' -x socks5h://alice:Ohz7ieWa3c@192.168.1.1:1080 https://www.example.com/
socks-udp-dns 192.168.1.1:1080 9.9.9.9 www.example.com || true
socks-udp-dns 192.168.1.1:1080 9.9.9.9 www.example.com alice:Ohz7ieWa3c
```
```
000
200
answer from 9.9.9.9: NOERROR, 1 record(s)
```

## Logs and Grafana

A SOCKS connection's line is that of any other listener; an association's line has `udp` and the bytes of the datagrams, the login as `user=`:

```sh lab router os=linux
grep 'user=alice' /var/log/titer/access.log | awk '{ print $2, $6, $8 }' | sort | uniq -c
```
```
      1 socks tls ok
      1 socks udp ok
```

On OpenBSD and FreeBSD, uniq(1) pads its counts to four places:

```sh lab router os=openbsd,freebsd
grep 'user=alice' /var/log/titer/access.log | awk '{ print $2, $6, $8 }' | sort | uniq -c
```
```
   1 socks tls ok
   1 socks udp ok
```

The refused requests: `auth-required` (no or a wrong login, SOCKS 4 while logins are needed) and `bad-request` (neither SOCKS5 nor SOCKS 4, a bad message, or no complete handshake within `hello_timeout`). Denied UDP destinations are logged by titer (`socks udp ...`) and counted in no metric of their own; the association's line counts its datagrams. The metrics of chapters 3 and 4 apply (`titer_connections_*`, `titer_user_*` per login):

```sh lab router
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_user_(connections|bytes)_total\{user="alice"' | cut -d' ' -f1 | sort
```
```
titer_user_bytes_total{user="alice",direction="down"}
titer_user_bytes_total{user="alice",direction="up"}
titer_user_connections_total{user="alice"}
```

The version of each request: `titer_socks_requests_total{version}` counts the requests served (CONNECT and UDP ASSOCIATE) as `4`, `4a` and `5`, and the access-log field `socks` (`socks=4a`, left out of the default line, `access_log_format ... socks`) writes it on the connection's line. With the curl checks above:

```sh lab router
curl -s http://127.0.0.1:9180/metrics | grep '^titer_socks_requests_total' | awk '$2 > 0 { print $1 }'
```
```
titer_socks_requests_total{version="4"}
titer_socks_requests_total{version="4a"}
titer_socks_requests_total{version="5"}
```

How titer serves the requests: CONNECT to an IPv4 or IPv6 address or a name (resolved by titer) and UDP ASSOCIATE; BIND gets reply 7; a target that is no host name or port 0 reply 4, an unknown address type reply 8, each with a close. SOCKS 4 and 4a: CONNECT only, answered with reply 90 (granted) at once. A SOCKS 4 request holds a user-id of at most 255 bytes and a 4a name of at most 255 bytes (each before its NUL). BIND, port 0, the address 0.0.0.0 or a 4a name that spells it (`0`, `0.0.0.0.`, `0x0`), a longer user-id or name, a 4a name that is not a host name, and any SOCKS 4 request while logins are needed get reply 91 and a close. A SOCKS5 request for 0.0.0.0, as an address or as a name, gets the success answer and is then closed as `no-destination`. A name that is a number (`127.1`, `2130706433`, `0x7f.1`, in a SOCKS5 or 4a request) is resolved by titer to the address it spells and decided by the `dst` rules (`dst 127.0.0.0/8` denies those three); a `host` rule matches it only as the name written. A connection that a rule denies on the address or name of the request gets reply 2 (SOCKS 4: 91) before any tunnel, as a proxy listener's CONNECT gets 403, also with `deny close`, and `deny reset` resets it; the actions that answer inside the tunnel (chapter 22), and a connection denied only on what comes through it, get the success answer first and their answer inside the tunnel as in an HTTP CONNECT tunnel (the TLS alert, the 403 page of plain HTTP, a close or a reset); a failed one is closed.

The UDP relay takes datagrams only from the client's IP address and from one port (the one the request named, else the first one used); fragments (FRAG not 0) are dropped. Each destination gets a socket of its own, connected to it, with the rule's `bind`, `dev` and `mark`; only that destination's answers come back. SOCKS5 UDP: 16 destinations per association, the one used longest ago replaced (its late answers are lost), 64 datagrams per socket and wake-up. `upstream`, `via`, `proxy_protocol`, `ratelimit` and `bind classifier` cannot be followed for UDP: a destination whose rule has one of them gets nothing, so a datagram is never sent directly that a rule meant for another proxy. An association ends with its TCP connection or after `idle_timeout` without datagrams.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| curl: `(97) No authentication method was acceptable.` | `proxy_users` is set and the client offers no login | `socks5h://user:password@...`, curl `--proxy-user` |
| a browser cannot use the SOCKS proxy after logins were added | browsers do not log in to SOCKS5 | the HTTP proxy of chapter 4 for browsers |
| the access log shows an address and `-` as host for plain HTTP | the client resolved the name itself (`socks5://`, Firefox without "Proxy DNS") and the server speaks first or HTTP has no Host | `socks5h://`, "Proxy DNS when using SOCKS v5" |
| UDP gets no answer | the destination's rule denies it or has `via`, `upstream`, `ratelimit`; or a firewall between the client and titer drops UDP to high ports | `journalctl -u titer \| grep 'socks udp'`; the firewall |
| a UDP program gets answers from a wrong port | the relay accepts one client port per association | the program sends from the port it named in UDP ASSOCIATE |
| `bad-request` in the access log | neither SOCKS5 nor SOCKS 4 (an HTTP client on the socks port), or a SOCKS 4 BIND | the program's SOCKS version; HTTP clients use port 3910 |
| a SOCKS 4 client (Firefox with SOCKS v4, curl `--socks4`) gets `auth-required` | `proxy_users` is set and SOCKS 4 has no password | SOCKS5 with a login, or the HTTP proxy of chapter 4 |

## Undo

As root on the titer machine; afterwards the SOCKS settings are removed from the clients:

```sh lab router
systemctl disable --now titer
rm -f /etc/titer/users
```
