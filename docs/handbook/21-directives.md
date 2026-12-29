# 21. Directives

<!-- handbook: part V, kind reference -->

This chapter covers every directive of titer.conf.

## What it lists

Every directive titer.conf takes, in the order of titer.conf(5): its synopsis, whether a reload applies it or a new process is needed (`titerctl upgrade`, chapter 16), and its full description; at the end the forms of durations, sizes and rates. The task chapters show the directives in working setups; this chapter is where a directive is looked up. `titer -t` checks a configuration against the same rules.

## How it is made

The entries are those of the DIRECTIVES section of man/titer.conf.5; whether a reload applies a directive comes from the settings src/live.c names as kept until a new process. tests/doccheck.py fails when a directive of src/config.c has no item in the man page. The text is the man page's, with its fonts dropped.

## Entries

67 directives, in the order of titer.conf(5).

### listen

`listen ADDRESS:PORT MODE [name=NAME] [proxy_protocol] [keep_client_ip] [handover] [elite] [backlog=N] [answer=IP,...] [ttl=N] [deny_answer=titer|unspecified]`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Accept connections (a dns listener: queries). May be given up to 32 times. ADDRESS:PORT is 192.0.2.1:8443, \[2001:db8::1\]:443 or \*:443 (all IPv4 and IPv6 addresses). MODE says where the destination comes from:

- **transparent**: the original destination of a connection redirected by nftables or iptables REDIRECT (or DNAT).

- **tproxy**: the local address of a connection delivered by nftables/iptables TPROXY. Needs CAP\_NET\_ADMIN.

- **reverse**: the upstream of the matching rule; clients connect to titer directly.

- **sni**: the host name the client sent (TLS SNI, or the HTTP Host header), resolved by titer, on the port the client connected to; clients connect to titer directly, typically because a DNS server answers their names with titer's address. A rule's upstream or via applies as on other listeners (with via the name goes to that proxy, which resolves it). A connection without a host name is closed (no-destination), an unknown name is logged as resolve-failed, and a name that resolves to titer itself is refused as a loop. An sni listener connects to any name a client sends, so it must be on a loopback, private or link-local address (see open\_proxy).

- **dns**: a DNS server on UDP and TCP (build feature dns), for clients that use titer as their DNS server: the names the rules choose are answered with titer's address, so that their connections come to titer's other listeners on that address (an sni listener on ports 443 and 80, typically), and every other query is relayed to dns\_upstream. A query is matched against the rules that name this listener in a listener condition, and only those (a rule without one, such as \* -&gt; allow, never decides a query): its host is the name asked for, its client the address it came from; a rule with proto, alpn, ja4, tls, ech yes or connect\_mismatch yes never matches a query. A name such a rule allows (also with upstream or via) is answered by titer: A with the IPv4 address the query came to, AAAA with the IPv6 one (an empty answer for the other family), or the addresses of answer=; a denied name gets 0.0.0.0 and :: (with deny\_answer=titer the answer of an allowed name instead), and a name denied with deny close gets NXDOMAIN without records, for every type (the answer Firefox's DNS-over-HTTPS canary use-application-dns.net is to get). Other types of these names (HTTPS, SVCB, MX, ...) get an empty answer, so that no HTTPS record sends a client elsewhere. The TTL of these answers is ttl= (seconds, 0-86400, default 60).

Every other query (and every query of a dns listener without name=) is relayed as it is, except its ID: each one goes out from a socket of its own (a new port) with a random ID, a reply counts only when it comes from that server with that ID and the same question, and the client gets it with its own ID. A server that does not answer within 2 seconds is replaced by the next one (a single server is asked twice); when none answers, the client gets SERVFAIL. A TCP query is forwarded over TCP; a truncated UDP answer goes to the client as it is (the client asks again over TCP). A query that is not a standard query gets NOTIMP, a malformed one FORMERR, a response or a message shorter than a header no answer. At most 1024 forwarded queries are under way at a time (more get SERVFAIL); at most 256 TCP clients are served, each one query at a time; a TCP connection without a query for 10 seconds, or that does not take its whole answer within 10 seconds, is closed. A dns listener must be on a loopback, private or link-local address (an open resolver is used to flood others with answers; see open\_proxy). titer opens its sockets itself, never from systemd socket activation (port 53 needs root or CAP\_NET\_BIND\_SERVICE before the user switch); a UDP or TCP port that is in use already is an error at the start (the UDP socket is never shared with another program). A binary upgrade hands both sockets to the new process; a drain takes no more queries (the UDP socket stays open only for the answers), answers the forwarded queries under way (until drain\_timeout) and closes TCP clients that wait for nothing (no query forwarded, none partly read or unread in the socket, no answer being written).

- **proxy**: an explicit HTTP proxy (build feature httpproxy): clients are configured to use titer as their proxy. A CONNECT host:port request opens a tunnel. titer decides it first on the host asked for, connects to the destination, and only then answers 200 (see ANSWERS): a refusal gets 403, a failure 502 or 504, both before any tunnel. A rule that needs what only the tunnel's first bytes tell (proto, alpn, ja4, ech, tls\_min, tls\_max, connect\_mismatch; for an address asked for, also the host conditions) and would allow is decided after the 200, as is the deny answer that belongs inside a TLS session (deny alert). Then titer reads the TLS hello inside the tunnel, so every rule works as for the other listeners, and connect\_mismatch compares the TLS name with the host asked for (with an address asked for, the address with the TLS name's addresses): the tunnel's first bytes are decided again, by every rule, and a connection made for the CONNECT carries the tunnel when the same rule decides it (another rule makes its own, as does a destination that closed it while the client was silent: nothing was sent on it yet). A tunnel whose first bytes are then refused leaves the destination a connection that carried nothing. A plain HTTP request in proxy form (GET http://host/path) is passed on as GET /path, with the Host header taken from the URL, Proxy-Authorization, Proxy-Connection, Connection and Keep-Alive removed, and Via: 1.1 NAME (see proxy\_name) and Connection: close added: one request per connection, which ends with its answer (by Content-Length or chunked coding, else when the server closes). The destination is the host and port asked for (a name is resolved by titer, its addresses tried in turn), unless the rule has an upstream; with via the name is sent to that proxy, which resolves it. A failure before an answer gives a plain HTTP request 502 (504 for a timeout; 508 when the via proxy answered 508 Loop Detected) with the page of error\_page and a Proxy-Status field (RFC 9209), also the first request inside a CONNECT tunnel (nothing was sent into it yet), a denied one 403 (unless the rule says deny reset); a request that is not a proxy request gets 400 (431 when its head is longer than hello\_max, 408 when it is not complete within hello\_timeout), a missing or wrong login 407, a request whose Via already names this titer 508 (a loop). Without proxy\_users a proxy listener must be on a loopback, private or link-local address (see open\_proxy).

- **socks**: a SOCKS5 server (RFC 1928; build feature socks), for clients set to use a SOCKS proxy (curl -x socks5h://, browsers, ssh ProxyCommand), that also serves SOCKS 4 and SOCKS 4a (below). CONNECT and UDP ASSOCIATE are served (BIND gets reply 7). The target of a CONNECT may be an IPv4 or IPv6 address or a host name, which titer resolves. As a proxy listener's CONNECT, it is decided on the name or address asked for and connected before the answer: a refusal gets reply 2 (connection not allowed by ruleset), a failure its code (see ANSWERS), the rest success; then titer reads the first bytes inside the tunnel: the rules see the TLS hello (or the HTTP Host), and connect\_mismatch compares the TLS name with the name asked for (with an address asked for, the address with the TLS name's addresses). With proxy\_users the client must log in with user/password (RFC 1929); without it, no login is asked for and the same address rule as for proxy applies. A request that is refused gets its RFC 1928 reply code (4 for a target that is not a host name or port 0, 8 for an unknown address type) and a close; a denied or failed CONNECT gets the code of ANSWERS; one decided after the success answer (by the tunnel's first bytes) gets the TLS alert or is closed.

SOCKS 4 and 4a (a first byte 4: Firefox with SOCKS v4 and on GNOME's SOCKS host, curl --socks4, --socks4a): CONNECT to an IPv4 address (4) or, with the address 0.0.0.x (x not 0), to the host name after the user-id (4a), which titer resolves; served as a SOCKS5 CONNECT (the same rules, facts, limits and timeouts), answered with reply 90 (granted) once connected, or 91 (rejected) for a refusal or a failure before it. The user-id (at most 255 bytes) is read past: it is no login, is not logged and matches no rule. BIND, port 0, the address 0.0.0.0 or a name that spells it (0, 0.0.0.0., 0x0), a user-id or a name of more than 255 bytes (without its NUL), a name that is no host name, and every SOCKS 4 request on a listener with proxy\_users (SOCKS 4 has no password) get reply 91 (rejected) and a close; logged as bad-request or, with proxy\_users, auth-required. SOCKS 4 has no UDP.

UDP ASSOCIATE (RFC 1928 section 7) answers with the address of a UDP relay: titer's address the client connected to, with a port of its own. Datagrams are taken only from the client's IP address (and from one port: the one the request named, otherwise the first one used); fragments (FRAG not 0) are dropped. Each destination, an address or a name that titer resolves, is decided by the rules once, as proto udp with the name as host; datagrams to a denied destination are dropped and logged. A destination gets a socket of its own, connected to it, with the rule's bind, dev and mark; only that destination's answers are passed back. A rule with upstream, via, proxy\_protocol, ratelimit or bind classifier cannot be followed for UDP: its datagrams are dropped (never sent another way). At most 16 destinations are in use per association; a new one replaces the one used longest ago. The association ends with its TCP connection, after idle\_timeout without datagrams, or when the client sends anything on the TCP connection.

- **quic**: QUIC and other UDP flows delivered by nftables/iptables TPROXY (build feature quic), for HTTP/3: the name, ALPN and JA4 are read from the ClientHello in the client's QUIC Initial packets (version 1 and 2; nothing else is decrypted), and the first matching rule decides the flow (one client address and port with one original destination). Its datagrams are held until then (at most 16 or 64 KB). A client Initial that starts another QUIC connection (another Destination Connection ID, or the one decided on in another QUIC version) is dropped, whether it was held before the decision (or before the hello read again after a server's Retry) or came after it. So is such an Initial in a datagram below 1200 bytes, which titer does not read: a conforming server discards it, one that does not would read a hello the rules never saw. On a flow decided as QUIC, a long-header datagram of a version titer does not read (draft-29, gQUIC, any other) is dropped the same way, under any Destination Connection ID, the one decided on included: its hello cannot be read. So is a datagram that coalesces, behind its first packet, a packet of another version or Destination Connection ID. allow sends them to the original destination (or the rule's upstream; a name is resolved for each flow, within connect\_timeout), with bind, dev and mark; the replies leave from the original destination's address and port. deny drops them, so that browsers fall back to TCP. A flow that is not QUIC is decided as proto udp without a host. An authenticated Initial that a server may not read as titer does (a packet number from 64 on, one behind a packet of another connection ID, the fixed bit 0, a reserved bit set) ends the flow as bad-hello; so does an Initial whose fixed bit a client clears as RFC 9287 (grease\_quic\_bit) allows, since titer cannot tell whether the server reads it. via, proxy\_protocol, ratelimit and bind classifier do not apply: such a flow is refused. With keep\_client\_ip the socket to the destination is bound to the client's address, so that the server sees the real client (not for a flow sent to titer's own address). A flow sent to titer's own address goes to the rule's upstream (none: to the name in the hello, resolved, on the listener's port, as on an sni listener; from a public address of titer's only with open\_proxy yes; no name: no-destination); a flow TPROXY sends to titer's own machine is refused as a loop. On OpenBSD the flows come from a pf divert-to rule (with firewall yes, the one titer system apply loads): the original destination of each datagram is in its ancillary data, and the replies leave from a socket bound to that destination, which needs SO\_BINDANY, set only by titer-opener(8), a root daemon (rc.d titeropener, enabled by hand), whether titer runs as root or as user. Without it titer starts and logs at error level that the flows needing such a socket are dropped (clients fall back to TCP), and asks again at most once a second; an address of this machine (in any rdomain) is refused as a reply source, so a flow diverted to one is dropped. firewall yes adds to the anchor a rule per family that refuses UDP made on this machine, leaving through an interface of titer's rdomain from an address of none of its interfaces (told by a tag through (IF), which follows address changes), outside a flow pf diverted: the opener's sockets reach only those clients, and the machine's own UDP and the services of other rdomains are left alone. titer-opener(8) loads its own guard as well, from its flags, into the anchor titeropener (the line anchor "titeropener" in pf.conf); titer logs at error level at its start a quic or dns listener on a port of the opener's -p, which that guard leaves without traffic. A flow ends after idle\_timeout without datagrams; a hello not complete after hello\_timeout ends it as hello-timeout. A denied or refused flow (state dropped in titerctl conns) ends, without another access-log line, hello\_timeout after the client's last datagram; a later datagram starts a new flow, decided and logged again. At most max\_connections flows (and max\_connections\_per\_client from one client address), and 256 waiting for a hello, 32 of them from one client address. Needs CAP\_NET\_ADMIN.

Every listener accepts both TLS and plain HTTP and detects which from the first byte. name= (1-31 characters of A-Z a-z 0-9 \_ -) is used by the listener rule condition. proxy\_protocol expects a PROXY protocol v1 or v2 header from the connecting side; its client address is then used for rules, limits and logs, and a connection without a valid header is reset. Not on proxy, socks, dns and quic listeners. keep\_client\_ip (only with tproxy and quic) connects to the destination from the client's own address, so that the server sees the real client. On OpenBSD a tproxy listener is an ordinary socket that a pf divert-to rule sends connections to, and keep\_client\_ip binds with SO\_BINDANY, which only root may set: titer refuses it together with user, by titer -t as by the start. On OpenBSD keep\_client\_ip on a quic listener is refused by titer -t and the start: pf sends no UDP answer to the client's address back to titer, and SO\_BINDANY is set only by titer-opener(8). On FreeBSD keep\_client\_ip binds with IP\_BINDANY (IPV6\_BINDANY), which only root may set: titer refuses it together with user, by titer -t as by the start. FreeBSD's pf has no divert-reply, so the server's answers to the client's address are taken to titer by ipfw beside pf: with firewall yes, titer system apply loads rules 50 to 59 of ipfw's set 30 (tproxy and quic listeners, each family; see firewall), and ipfw must be loaded (kenv net.inet.ip.fw.default\_to\_accept=1; kldload ipfw; at boot ipfw\_load="YES" and net.inet.ip.fw.default\_to\_accept=1 in /boot/loader.conf). pf's divert-to reaches only a socket bound to the address the rule names: on OpenBSD a transparent or tproxy listener on any address (0.0.0.0, ::, \*:PORT) gets no diverted connection, and titer -t and the start warn for it.

handover (build feature handover, Linux; only with transparent, tproxy and quic, with firewall yes and without proxy\_protocol) leaves an allowed connection to the kernel. The packets of a client's TCP connection come to titer through nftables' queue statement until its first bytes are read: none of them reaches the server, and nothing the server says reaches the client, before the rules have decided. The kernel then forwards an allowed connection as the router's other traffic (its firewall, masquerading and routes apply), between the client's own address and the server's, and titer sees no further packet of it; a denied one gets a reset in place of the page or the alert. The connection is released when the server has acknowledged the bytes titer decided by, so that a hello that never reached the server cannot stand for another one. Bytes sent twice have to be the same, urgent data is refused, and so is a hello that is not whole within hello\_timeout.

A connection the kernel carries counts for max\_connections\_per\_client and idle\_timeout (looked at every 1 to 30 seconds), and is in the access log and in titerctl conns with the kernel's byte counts, IP and TCP headers included. After a reload it is decided again within about a second, and cut when the new rules deny it. A stop of titer cuts it, a binary upgrade hands it to the new process, and after a crash it goes on until titer starts again. keepalive and connect\_timeout do not apply to it: the two ends keep their own.

With quic the same holds for the UDP flows the listener would get. A hello may take 16 datagrams or 64 KiB, as there; what a denied flow goes on sending is dropped until it has been quiet for hello\_timeout, and what a flow cut by new rules or titerctl kill sends, which its server still knows, until it has been quiet for idle\_timeout (5 minutes with idle\_timeout 0). A flow is released when the client answers the server's handshake: until then titer compares every Initial with the hello it decided by, and reads a hello sent again after the server's Retry anew. After that the kernel hands titer the client's datagrams with a long header alone, by which another connection on the same addresses would begin, and drops them without titer. UDP flows never go into the flowtable of firewall\_flowtable, and max\_connections\_per\_client counts them apart from TCP connections. During a binary upgrade a flow whose handshake is under way starts over by itself.

The listener relays, as without this option: every connection that a rule with upstream, via, bind, mark, dev, proxy\_protocol, ratelimit, header or response may match, as far as the client, the listener, the destination address and the time tell when it begins; one that the rules deny whatever it sends; the later connections of a client to a destination where its hello did not come in one go (that connection is refused with the result hello-stalled); connections past 4096 undecided ones, or 256 of one client; and every connection while a table of nftables other than titer's has a flowtable (OpenWrt's flow\_offloading), which can carry a connection past titer from the end of its handshake on: titer cuts what it has handed over, says so in its log, and hands over again once the flowtable is gone. Without titer nothing passes: a new connection finds no listener, the packets of an undecided one are dropped. Needs CAP\_NET\_ADMIN, as tproxy does, and a kernel with nftables' queue statement and the connection tracking entries in its messages (nfnetlink\_queue, nf\_conntrack\_netlink).

elite (not on dns and quic) makes the listener an elite (high-anonymity) proxy: every plain HTTP request head titer rewrites (absolute-form requests of a proxy listener, requests rewritten by header rules) goes to the server without titer's Via, without the client's Via entries and without the fields that name a client or a proxy: Forwarded, X-Forwarded-\*, X-Real-IP, Client-IP, True-Client-IP, X-Client-IP, X-Cluster-Client-IP, X-Originating-IP, CF-Connecting-IP, Proxy-Connection, X-Proxy-ID and the like. Cookies, User-Agent and header set fields stay. Loop detection is unchanged: the CONNECT to a via http:// proxy still carries titer's Via (it goes to that proxy, not to the server), and a request naming titer is still refused with 508. backlog= sets the listen queue (1-65535, default 4096; of a dns listener: its TCP socket). answer= (only dns) gives the addresses of titer's answers in place of the one the query came to: at most 4 IPv4 and 4 IPv6 addresses, comma-separated (for titer behind a NAT, or listeners on other machines). ttl= (only dns): see above. deny\_answer= (only dns) says what a name denied by a rule of the listener gets (other than with deny close, which is NXDOMAIN): unspecified (the default) 0.0.0.0 and ::, so that the client connects nowhere; titer the answer of an allowed name (the address the query came to, or those of answer=, with ttl=), so that the client's connection comes to titer's other listeners on that address and gets the deny answer of their rules there: the 403 page over plain HTTP, the alert of deny alert in TLS. The listener the client reaches decides the connection by its own rules, not by the dns listener's rule: a rule such as listener sni hostlist blocked -&gt; deny alert gives the alert there. The query is counted and logged as blocked as the default is; the log of a rule names the answer as "blocked, titer's address". At least one listen is required.

### user

`user NAME`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Switch to this user, its group and its supplementary groups (from /etc/passwd and /etc/group) once the listening sockets, the admin sockets, the logs and the pid file are open, before any connection is accepted. titer must start as root for this, or as that user already (then nothing changes, and the start logs the same "running as user" line with "started as that user: nothing to switch"); a user that does not exist is an error of titer -t. Real, effective and saved ids all change, so there is no way back to root. Of root's capabilities titer keeps only what the configuration it starts with needs: CAP\_NET\_ADMIN for a quic listener, a tproxy listener with keep\_client\_ip or a rule with mark, CAP\_NET\_RAW for a rule with dev (kernels before 5.7 need it for SO\_BINDTODEVICE); they are ambient, so a binary upgrade keeps them. With or without user, seccomp and landlock, titer sets no\_new\_privs and cuts its capability bounding set down to the capabilities it keeps (all those it holds when it does not switch), so that no program it starts, the new process of a binary upgrade included, gains a capability from file capabilities or a set-user-ID bit. On OpenBSD there are no capabilities to keep: the user switch is setresgid and setresuid alone, and keep\_client\_ip cannot be used with user. On FreeBSD the switch is the same, and titer sets the kernel's no-new-privileges flag (procctl(2) PROC\_NO\_NEW\_PRIVS\_CTL) with or without user: no program started by titer or by its sandbox helper gains privileges from a set-user-ID or set-group-ID bit. Everything later runs as the user: rule files, lists and the key file of client\_address hash are read with its rights when they are reloaded, a reload that brings a mark rule while titer has no CAP\_NET\_ADMIN is refused, and the pid file and the admin\_socket (handed over to the user on the socket's own descriptor; when a link or another file has taken the socket's place by then, the start is refused; on OpenBSD and FreeBSD, which do not open a socket's descriptor, it is bound as the user when the user may write its directory, as /var/run/titer of the rc.d script, and else handed over by name only in a directory that only root may change) are removed at the stop only when the user may remove them. The files titer opens as root before the switch (access\_log and pid\_file) are opened without following a link that someone else may have planted: a link on the path is followed only when root made it in a directory that only root may change (as /var/run -&gt; /run or /dev/stdout), and an existing file must have one name and belong to root, titer or the user; otherwise the start is refused with the reason. A missing log file and its missing directories, and a missing pid file, are made by root for the user (owner the user; mode 0640, 0750 and 0644), so that the user opens them again after a rotation, at a reload and in a binary upgrade.

### seccomp

`seccomp yes|no|log`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

A seccomp-bpf filter that allows titer only the system calls it makes, installed after the user switch and before any thread starts; it holds for every thread and for a binary upgrade. Calls with another architecture's numbers (x32 on x86\_64, i386 calls through int 0x80) are refused too. Namespaces are refused: unshare, setns, and clone with a CLONE\_NEW\* flag; clone3, whose flags a filter cannot read, fails with ENOSYS, and the C library uses clone instead. ioctl is allowed only with the requests made for titer (FIONREAD in name resolution, SIOCGIFINDEX for a link-local nameserver in resolv.conf, TCGETS and TIOCGPGRP for a bash wrapper script at titer's path, TCGETS2 where glibc asks it instead of TCGETS (glibc 2.44), TIOCGWINSZ for musl's isatty and stdout); any other request (TIOCSTI among them) is refused. yes (default): a refused call, in any thread, stops titer with SIGSYS after the line titer: seccomp: system call N is not allowed on stderr; the kernel also writes an audit record of type 1326 with code=0x30000 (Linux 4.14 or later; in the kernel log, or in auditd's log when auditd runs), unless trap is missing from /proc/sys/kernel/seccomp/actions\_logged, audit is off or the kernel's printk rate limit drops it. log: refused calls are allowed but the kernel logs each (Linux 4.14 or later), to find a call titer is missing before switching to yes. no: no filter. On an architecture titer has no filter for (it has one for x86\_64, i386, aarch64, arm, riscv64, mips o32 and n64, ppc64 and s390x) or a kernel without seccomp, titer warns and runs without one. A binary upgrade cannot lift a filter: what runs at titer's path runs under it (a wrapper script there may only exec titer), the new titer adds its own only for a stricter mode, and a switch to no or from yes to log applies after a restart. A titer whose filter in mode yes is not the one this binary makes (another version or build, with other system calls) is not taken over: the new titer ends before it serves, the running one goes on, and a restart starts the new binary (the filter before would end the new process at the first call it does not allow). On OpenBSD titer calls pledge(2) instead, at the same point, with the promises stdio rpath wpath cpath inet dns unix; log adds error, so that a refused call fails with ENOSYS instead of ending titer; the kernel logs none of these calls (OpenBSD reports a refused call only on the terminal of a process it ends, and titer has none): ktrace -t p of titer records them (ktrace(1), kdump(1)). On FreeBSD yes is capability mode (Capsicum, cap\_enter(2)) at the same point: titer itself reaches no path and connects, binds or sends to no address; these calls of titer's own code go to a helper process forked just before (pdfork(2), titer: sandbox helper in ps), which makes them for it and ends with it, and a helper that ends stops titer. The helper allows the paths of landlock (with landlock no every path) and any network address. log does not enter capability mode, which cannot only log (ktrace -t p of titer shows what it would refuse).

### landlock

`landlock yes|no`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Landlock file system rules, set after the user switch and before any thread starts; they hold for every thread and for a binary upgrade. yes (default): titer may read beneath the directories of titer.conf, the rules files, list paths (a list directory itself), proxy\_users and proxy\_user\_features (when files), admin\_users, client\_key and beneath /etc, /usr, /lib, /lib64 and /sys/devices/system/cpu (name resolution, time zone, CPU count), the file /proc/sys/net/ipv4/ip\_local\_port\_range (split among the workers, read again by the new titer of a binary upgrade), and the directory that /etc/resolv.conf, /etc/hosts, /etc/nsswitch.conf, /etc/host.conf or /etc/gai.conf links to when it is a link out of /etc (Ubuntu: /run/systemd/resolve), and beneath the lists directory of the state directory when it is there at the start (/var/lib/titer/lists, /var/titer/lists on OpenBSD, /var/db/titer/lists on FreeBSD, and under systemd the first directory of STATE\_DIRECTORY with /lists: the category directories the blocklists' fetcher fills), so that a list line added later that names a directory made there since the start is read by a reload; write and create files and directories beneath that of the access\_log; write, truncate, create and remove files in that of the pid\_file; remove files and create sockets in that of the admin\_socket; and, with the feature upgrade, run programs beneath its own directory (also that of the file a link at its path points to), /usr, /lib and /lib64 (a wrapper script at titer's path may start nothing elsewhere). Everything else is refused (EACCES); a reload that reads a file outside fails with that reason and the note titer.conf(5) landlock: outside the file system rules, and the configuration and rules in use stay. The rules name directories, so a file replaced by a rename (an editor, logrotate) stays reachable; a directory that titer.conf names only after the start, outside those directories, needs a restart. With Landlock ABI 6 (Linux 6.12) titer may also not signal processes or connect to abstract unix sockets outside its own rules. The network is not restricted. A kernel without Landlock (before 5.13, or without landlock in its lsm= list) logs a warning, and titer runs without rules. no: no rules. A binary upgrade cannot lift them: the new titer adds its own for its titer.conf, which can only narrow them (until the kernel's limit of 16 nested rule sets; then the inherited ones stay), and a switch to no applies after a restart. On OpenBSD the same paths with the same permissions are passed to unveil(2) (paths that do not exist and paths titer's user may not reach, such as another user's directory, are left out, as under Landlock, and the Linux-only ones such as /proc and /sys are not named), then unveil is locked; a path outside fails with ENOENT. The unix sockets titer sends to (classifier and events unix: sinks) are unveiled with "w", which connect(2) and sendto(2) need there. A titer that runs as root (keep\_client\_ip, or no user) is given /etc/resolv.conf, /etc/hosts, /etc/services, /etc/protocols, /etc/localtime, /etc/pwd.db and /etc/group instead of the whole /etc directory. On FreeBSD the same paths, those of root too, are the rules of the sandbox helper of seccomp yes, with the rights of every rule above a path joined as under Landlock; a directory the helper opens for titer carries those rights (cap\_rights\_limit(2)), so that what titer opens beneath it gets no more, and a path outside fails with EACCES. Without seccomp yes nothing holds titer to them; landlock yes then logs so.

### workers

`workers auto|N`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Worker threads (1-1024). Default auto: one per CPU.

### max_connections

`max_connections N`  
Applied by a reload.

Connections at the same time (1-1000000, default 65536). titer raises its open-file limit, as far as the hard limit allows, to 6 descriptors per connection, 2 more per connection with quic listeners (their flows), 1280 more with dns listeners (forwarded queries and TCP clients), 64 per worker (the empty pipes it keeps for its next connections), and 1024 to spare; started as root (procd on OpenWrt, a container run as root), it raises the hard limit too, before it switches its user. It warns, at the start and at a reload, when the limit stays below the descriptors needed plus 64. The shipped service files set the hard limit to 1048576 (LimitNOFILE=1024:1048576 in titer.service and titer@.service, TITER\_NOFILE of the OpenRC script), above the need of the default with quic and dns listeners (525888 with 4 workers); systemd's own default hard limit, 524288, is below it. When the descriptors run out all the same, a listener that cannot accept is left alone for 100 ms and the new clients wait in the kernel's queue meanwhile; one warning a second says so (accept: Too many open files; new connections wait). A connection accepted that finds no descriptor left for its upstream socket or its pipes ends with error; those failures, too, are written once a second at most per worker, each line with the number since the one before (socket: Too many open files (at most one such line a second; N more since the last one)). When the failures stop, the last count is written within two seconds (socket failed N more times since the last line (Too many open files)).

### max_connections_per_client

`max_connections_per_client N`  
Applied by a reload.

Connections at the same time from one client address (0 = unlimited, the default). Flows of quic listeners are counted apart from TCP connections, with the same limit. A proxy listener's client over the limit gets 429 with the page of limit\_page, any other a TCP reset.

### hello_timeout

`hello_timeout DURATION`  
Applied by a reload.

Time a client has to send its TLS ClientHello or HTTP request head (default 5s). A ClientHello or request head that has started but is not complete by then is refused (bad-hello), also when only part of the method came (GE), or a method without lower-case letters and a target whose line does not end; a connection that sent nothing, or bytes of another protocol, is decided without a hostname. A request that titer does not read but a server may (an empty line before it, a method in lower case or with - or \_, a tab or other whitespace in place of a space in the request line or before the method, a version other than HTTP/1.x such as HTTP/01.1 or HTTP/0.9, the HTTP/0.9 form GET with a target and no version, a bare LF after the request line) is refused at once (malformed-http). A TLS record that a server may read but titer does not (an alert or change\_cipher\_spec record before the ClientHello, whatever its version and, for an alert, its length, an empty handshake record of a version other than 3.x before another TLS record, a ClientHello in a record whose version is not 3.x, whatever that version, a record of a version other than 3.x after another record) is refused at once (bad-hello).

### connect_timeout

`connect_timeout DURATION`  
Applied by a reload.

Time allowed to connect to the destination (default 5s). With via it applies to the connection to the proxy and, again, to the proxy's answer. Each upstream of a list that is tried gets its own connect\_timeout.

### idle_timeout

`idle_timeout DURATION`  
Applied by a reload.

A relayed connection with no traffic in either direction for this long is closed (default 5m).

### keepalive

`keepalive IDLE INTERVAL COUNT|off`  
Applied by a reload.

TCP keepalive on the TCP connections of clients (every TCP listener, the admin endpoint included) and on those to upstreams, so that a peer that vanished without a close (a pulled cable, a machine switched off, a lost Wi-Fi) ends its connection long before idle\_timeout. After IDLE without a byte received the kernel sends a probe every INTERVAL; after COUNT probes without an answer the connection ends. While data waits for a peer the kernel sends no probes; a relayed connection is then checked every INTERVAL from its socket's TCP\_INFO, and it ends once the peer has acknowledged nothing for the same total time while data is in flight or a window probe of the kernel is unanswered, so a download that was under way does not wait for the kernel's retransmissions (about 15 minutes). Default 60s 10s 3: a vanished peer is noticed after about 90 s, with data waiting up to two INTERVAL later. A receiver that keeps its window closed (a client that stopped reading: a paused video, an application in the background) and answers the kernel's window probes is alive, however long it pauses; only idle\_timeout ends it. If it vanishes while its window is closed, the kernel's next window probe, which it spaces up to 2 minutes apart, has to go unanswered first: such a peer is noticed after at most the total plus 2 minutes plus two INTERVALs. TCP\_USER\_TIMEOUT is not set: since Linux 5.11 it also ends a receiver that keeps its window closed that long although it answers the window probes. On OpenBSD only SO\_KEEPALIVE is set: the system has no per-socket times (sysctl net.inet.tcp.keepidle and net.inet.tcp.keepintvl hold for every socket). There the check of a relayed connection with data waiting takes the bytes queued from kqueue(2) and the times since data was sent and since a segment was received from TCP\_INFO, whose count of unacknowledged data an unprivileged process does not get; that check is made when the total is below 71 minutes, the span of those times. IDLE and INTERVAL are whole seconds from 1s to 32767s, COUNT 1-127. Such a connection ends with the access log result client-gone or upstream-gone, counted in titer\_connections\_ended\_total. off leaves the kernel's defaults: no probes, and a vanished peer holds its connection until idle\_timeout (or, with data waiting, the kernel's retransmissions end it). A peer that is alive answers the probes, however long it stays quiet, and only idle\_timeout ends its connection. QUIC and other UDP flows are not concerned: they end after idle\_timeout. A reload applies the new values to connections accepted or connected after it; open connections keep theirs. On the admin endpoint the probes apply; an answer waiting for its reader is bounded by the endpoint's own write limits (2 s for an answer, 10 s for a long one).

### upgrade_timeout

`upgrade_timeout DURATION`  
Applied by a reload.

A binary upgrade (SIGUSR2, titerctl upgrade; see titer(8)) waits this long for the new process to start its workers (default 60s). A new process that is not ready by then is stopped, and titer goes on as before. Needs the build-time feature upgrade.

### drain_timeout

`drain_timeout DURATION`  
Applied by a reload.

How long a drain waits for the open connections: after a binary upgrade the old process, and titerctl drain without a duration (default 30s). The connections, QUIC flows and DNS queries still open then are closed (access log result drained; the log counts them) and the process exits. 0 waits as long as they last: an old process then keeps running, with its threads and timers, for as long as a connection of it lasts. It also bounds a SIGTERM that comes during a drain (see titer(8)).

### hello_max

`hello_max SIZE`  
Applied by a reload.

Bytes buffered while waiting for the ClientHello or request head (1k-64k, default 16704). The response head an HTTP proxy listener reads from the server starts in a buffer of this size and may grow up to 256 KiB; a longer one ends the connection as bad-response.

### health_check

`health_check off|tcp|tls`  
Applied by a reload.

How the upstreams of rules with two or more upstreams (and no via) are checked, every health\_interval, by one thread, independently of traffic (default tcp). tcp needs the connection to be accepted within health\_timeout. tls also sends a ClientHello (TLS 1.2 and 1.3; the server name is the rule's first exact host pattern, if it has one) and needs a TLS record back (a handshake message or an alert). Checks leave like the rule's connections do (bind, dev, mark). An upstream named by several rules is checked once, with the first of them. off runs no checks: an upstream that is down is tried again by one real connection after health\_interval.

### health_interval

`health_interval DURATION`  
Applied by a reload.

Time between checks (100ms-1h, default 5s).

### health_timeout

`health_timeout DURATION`  
Applied by a reload.

Time a check may take (100ms-1h, default 2s); at most health\_interval.

### health_rise

`health_rise N`  
Applied by a reload.

Successful checks in a row that bring a down upstream up again (1-100, default 2). A real connection that succeeds brings it up at once.

### health_fall

`health_fall N`  
Applied by a reload.

Failures in a row, of checks or of real connections, that take an upstream down (1-100, default 3).

### admin

`admin ADDRESS:PORT`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Read-only HTTP endpoint: GET /metrics (the Prometheus text format) and GET /stats (JSON, with titer's proxy\_name and its listen modes as roles; /stats?top=N for the N largest hosts and clients, default 20; N above 1000 counts as 1000). Nothing can be changed through it. Without admin\_users anyone who can reach it can read the statistics (host names and client addresses), on loopback every local user: bind it to a loopback or management address. titer -t and the start warn when it has no admin\_users (on loopback too), unless admin\_users none says that no login is wanted, and the start warns when it is not a loopback address. The per-host families of /metrics name the 10000 host names with the most bytes (so that the answer stays far below its 64 MiB limit with account\_max up to 1000000); /stats and titerctl top show the others.

The endpoint has a thread of its own (titerctl has another, so HTTP clients cannot delay it) that serves every connection without blocking, one request per connection, within these fixed limits: 64 connections at a time (another is answered 503 at once and closed); per client address (an IPv6 address counts by its /64) 8 connections at a time and 10 requests a second, 20 at once (beyond that: 429 at once); a request head of at most 8192 bytes, read within 2 s, and its answer written within 2 s (else the connection is closed without an answer). A body (/metrics, and /stats for each value of N) is rendered at most once a second and the requests in between get the same body; at most 8 bodies are rendered a second in all (beyond that: 429). With admin\_users, a request without a login is answered 401 ("authorization required") and counts as no failure, so that a browser's first request does not delay the login typed after it; a wrong login is answered 401 ("login failed"), and then the logins of that client address are not checked for 250 ms, doubled with each further failure up to 8 s: such a request is answered 401 with the time left in its body and in Retry-After (counted as backoff). The count starts again after a minute without failure, and after a successful login when every failure of the address since its count began was of the same user: a user who mistyped a password and then logged in is not held further, and the address no longer counts among its network's failing addresses (a running backoff of the network stays). A successful login of another user clears nothing, so that an account does not reset the backoff of guesses at another one from the same address. Failed logins also count per network (IPv4 /24, IPv6 /48): once two of its addresses have failed in a row (an address counted once, however often it fails), every failure from it steps the network's backoff and holds the failing address as long; in each backoff two logins of its untrusted addresses are checked, the others refused unchecked ("too many failed logins from this network"). Logins of untrusted addresses are checked at most 5 a second, 10 at once, in all, those of networks with recent failures at most 3 a second, 6 at once, of it (beyond: 429, counted as auth-rate). An address that logged in well in the last day is trusted: always checked. A new operator address inside an attacked network gets in within one backoff (8 s at most), or from another network or titerctl. Up to 256 client addresses and 256 networks are remembered (the one seen longest ago is replaced; one with a failed login in the last minute only after the others, an address with a good login in the last day last). Refused requests are counted in titer\_admin\_refused\_total by reason (auth, limit, rate, backoff) and the bodies rendered in titer\_admin\_renders\_total; /stats has both under admin.

### admin_users

`admin_users FILE|none`  
Applied by a reload.

none says that the endpoint is meant to have no login (no warning about it). Otherwise logins for the admin endpoint, in the format of proxy\_users: one user:password per line, read when titer starts and at every reload (and checked by titer -t); the start and every reload warn when the file is readable by its group or others. With it, every request needs Authorization: Basic with one of these logins (the password compared in constant time); one without it, or with a wrong one, gets 401 with WWW-Authenticate: Basic realm="titer". The login travels unencrypted: on an address that is not a loopback one, titer warns about it. Needs admin. The control socket (admin\_socket) takes no password: its file mode and peer check decide.

### admin_socket

`admin_socket PATH`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Unix socket for titerctl(8), at most 107 bytes long on Linux and 103 on FreeBSD and OpenBSD (a relative path also after it is joined to the directory of the configuration file). titer creates it with mode 0600 (a socket file left by an earlier run is replaced; any other file there stops the start) and answers only root and its own user, whatever the file's mode. Commands that change something are logged with the caller's uid and pid. Removed when titer stops.

### proxy_users

`proxy_users FILE|URL`  
Applied by a reload.

Logins for proxy and socks listeners: one user:password per line (users 1-63, passwords 1-127 characters), \# starts a comment. Each user once: a name given again refuses the source, naming both lines. At most proxy\_users\_max users (1024 unless set): from the next one on, the users are not used (they cannot log in), and the start, every reload and titer -t log a warning that names the source and says no more users are allowed, with how many are left out and the line of the first. It is read when titer starts and at every reload (and checked by titer -t); the file is meant to be readable by titer only: the start and every reload warn when it is readable by its group or others. A client of a proxy listener without a valid Proxy-Authorization: Basic login gets 407 with the page of auth\_page; a SOCKS5 client must log in with user/password (RFC 1929); a SOCKS 4 client, which has no password, is refused (reply 91).

With build feature netsrc the logins may come from a network source, written as for rules: redis://\[\[USER\]:PASSWORD@\|USER@\]HOST\[:PORT\]\[/DB\]/KEY\[?password\_file=PATH\] is a hash, read with HGETALL, each field a user and its value the password (HSET KEY alice secret adds or changes one, HDEL KEY alice removes one; a field holding : is refused, as is a field starting with \# (it would make a comment line); the fields are taken in byte order of their names, so the users past the limit are the last names; a Redis ACL user needs SELECT, HGETALL and, for redis\_channel, SUBSCRIBE); riak://HOST\[:PORT\]/BUCKET/KEY is an object holding the text of the file. Besides the start and every reload, titer fetches it again every source\_interval and, for Redis, at each message on redis\_channel; when its text changed, the configuration in use is made a new version with the new logins: only they are read (titer.conf, admin\_users, deny\_page and error\_page are not read again, the version in use shares them); the log says proxy\_users reloaded and how many users. A build that fails (a bad line, a features file with a mistake) keeps the logins in use, is logged, and is tried again at every source\_interval and redis\_channel message until it succeeds. The fetches run beside the other work of titer (a slow server holds up no titerctl command), and a stop ends a fetch under way. A hash that is empty or does not exist and an empty Riak object mean no logins at all: every client of the proxy and socks listeners is refused, and a warning says so (a file without users stays an error). A fetch that fails (the server down or too slow, a key of another type, a refused command, a text of more than 1 MiB (for Redis the text of a hash, a string or a set, not the reply with its protocol around it), a hash reply that is not pairs, Riak's 404, which it also answers while nodes are down, another HTTP status) keeps the logins in use and is logged, without the URL's password; at the start and for titer -t it is an error.

When the logins change (a network source, a reload), every open connection whose login is not in the new logins, whose password changed (the connection logged in with the old one), or that no longer has the feature of proxy\_user\_features that the connection uses, is ended and logged as user-revoked; the log says how many. A connection accepted before the change whose login arrives after it is checked against the new logins.

With redis:// and riak:// the passwords cross the network in clear, and Riak's HTTP interface has no login: whoever can write to the hash or the object can give themselves a login. Neither has TLS here: the servers belong on the same machine (a loopback address) or on a network only titer and the administrators reach; a Redis ACL user for titer may only read (the commands above).

### proxy_users_max

`proxy_users_max N`  
Applied by a reload.

The most logins proxy\_users holds (1-1000000, default 1024); the users past it cannot log in, and a warning says no more users are allowed. A reload applies a change. A login costs the same whatever N (a check compares a few entries of a hash bucket). Each user takes about 220 bytes: only the logins in use are kept (an older version of the configuration that open connections still use keeps no table of them; its connections are checked against the logins in use), so at 1000000 users titer holds about 214 MB, and a change of the logins briefly twice that. A network source of the logins may be 256 bytes a user (at least 1 MiB). The admin endpoint's admin\_users keep a limit of 1024.

### proxy_user_features

`proxy_user_features FILE|URL`  
Applied by a reload.

What each login of proxy\_users may use: one user:feature,... or user:role=NAME per line. A role is resolved from proxy\_role. \# starts a comment; the features are http (plain HTTP requests through a proxy listener, GET http://...), connect (CONNECT tunnels through a proxy listener), socks (SOCKS5 CONNECT), udp (SOCKS5 UDP ASSOCIATE), all and none. Without this directive every login has every feature; with it, a login has only the features its line names, and one without a line none. A line for a user not in proxy\_users is passed over; an unknown feature or a malformed line refuses the whole source (the message names the line and the position of the word, never the word itself, which could be a password of a source given by mistake; the start, titer -t, a reload or a refetch fails with the line named, and the features in use stay). A login refused for a feature gets 403 (proxy) or reply 2, connection not allowed by ruleset (socks), and is logged as user-feature with its user; an open connection whose login loses the feature it uses is ended (user-revoked, see proxy\_users). A network source as for proxy\_users (Redis: a hash, each field a user and its value the features or role assignment, as in HSET KEY alice role=office; Riak: the same lines as a file), fetched at the same times. Needs proxy\_users.

### proxy_role

`proxy_role NAME FEATURE,...`  
Applied by a reload.

Defines a named group of the proxy permissions described by proxy\_user\_features, for example proxy\_role office http,connect. At most 64 roles are accepted, with at most six features per definition. Names are case-sensitive, contain 1-31 letters, digits, dots, underscores or hyphens, and are unique. A role definition requires proxy\_user\_features. An assignment to an unknown role refuses the whole permission source and retains the previous version during reload or refetch. The role mask is resolved when permissions are loaded. A role that loses a permission revokes the connections using that permission on reload, as with a direct assignment.

### open_proxy

`open_proxy yes|no`  
Applied by a reload.

Allow a proxy or socks listener without proxy\_users on a public address or on all addresses, and an sni or dns listener on one (they have no login) (default no: titer refuses to start, so that it is never an open proxy by mistake).

### dns_upstream

`dns_upstream IP[:PORT] ...`  
Applied by a reload.

The DNS servers that dns listeners forward to, 1-4, asked in this order (port 53 unless given; an IPv6 address with a port is written \[IPv6\]:PORT). Default: the nameserver lines of /etc/resolv.conf (at most 4; a link-local address such as fe80::1%eth0 keeps its interface), without titer's own dns listeners, so that a machine whose resolv.conf names titer forwards to the other servers; when none is left, titer refuses to start. A dns\_upstream that is one of titer's own dns listeners is an error (queries would loop). A reload reads it (and resolv.conf) again, for the dns listeners in use: a reload keeps them even when the file names others or none, so resolv.conf is read for them when the file read has no dns listener, and a dns\_upstream that is one of them refuses the reload.

### dns_access_log

`dns_access_log yes|no`  
Applied by a reload.

With yes (the default) and an access\_log, every query a dns listener answers gets a line there (time, listener, client, name, type, dns, rule, answer kind, rcode, milliseconds; JSON with access\_log ... json); no leaves these lines out (a busy resolver), the counters of the metrics go on. A reload applies it.

### proxy_name

`proxy_name NAME`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

titer's name in the Via fields it adds (RFC 9110 7.6.3): 1-63 letters, digits, ., \_ or -. Default: a random name, titer- and 8 hex digits, new at each start (it names no host and no version). titer adds Via: 1.1 NAME to the requests it writes: plain HTTP requests of a proxy listener, the CONNECT request to a via http:// proxy (after the Via entries the client's request came with), and requests rewritten by header rules (unless the rule removes or sets Via, as header anonymous does). A request that comes back with this name in its Via (on a proxy listener, or through a header rule) is answered 508 Loop Detected and logged as loop, as is one whose Via entries take 1024 bytes or more. Give each titer of a chain its own name, or keep the default. The name and the listen modes are in /stats.

### account_max

`account_max N`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Rows in each accounting table, per host name and per client address (0-1000000, default 1024; 0 turns accounting off). Each table takes 144 to 288 bytes per row (slots kept at most half full, their number rounded up to a power of two; 240 to 480 bytes with the build feature api) and 64 bytes per row for the names (written only as rows are used; when names are longer than that on average, the table counts as full earlier). A row's place in its table is chosen by a hash keyed anew at each start, so that names clients send cannot be aimed at one part of the table to slow every lookup there. Each row counts finished connections, denied connections and bytes in each direction; a connection is counted when it ends (with the build feature api, the bytes an open connection or QUIC flow moved are added to its rows every 250 ms, the rest when it ends). When a table is full, further names count under (other); a connection or flow without a host name (plain UDP, TLS without a server name, other TCP) counts under its destination's address (203.0.113.7, 2001:db8::7), or under the name its client looked up for that address through a dns listener of this titer (the A and AAAA records of the answers it relayed, per client address, at most 1024 entries in 300 KB made at the first answer, each kept for its TTL, at least 5 minutes and at most an hour; a connection keeps the row it took first). Only answers to a query over TCP, or over UDP from an address that completed a TCP handshake with this titer within the last hour (the full address, whatever client\_address makes of it in the records; at most 1024 addresses, about 24 KB), give names: a datagram or a UDP flow proves no source, so a forged one names nothing for an address that never connected over TCP (one sent as such an address still can); the places of the entries are chosen by a hash keyed anew at each start, so that no entry can be aimed at another's place. Under (none) only without a destination (a reverse or sni listener, reached at titer's own address). The rows are shown by titerctl top, /stats and, per host, by /metrics.

### account_redis

`account_redis URL`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

The counters are added to Redis hashes every account\_interval, and once more when titer stops: HINCRBY PREFIX:host:NAME and PREFIX:client:ADDRESS with the fields conns, denied, up and down (only what changed since the last push). URL: redis://\[\[USER\]:PASSWORD@\|USER@\]HOST\[:PORT\]\[/DB\]/PREFIX\[?password\_file=PATH\]. If a push fails, the changes of that interval are not sent again (they would be counted twice if Redis had applied them): the totals in Redis are a lower bound, and the failure is logged and counted in /metrics. A push ends within 10 times source\_timeout like a delivery of events, as both run in one thread, which titer's stop waits for.

### account_interval

`account_interval DURATION`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

How often the counters are pushed to account\_redis (1s-1d, default 60s).

### account_clients

`account_clients yes|no`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Whether the per-client accounting table is kept (default yes). With no, only the per-host totals are kept: /stats has "account\_clients":false and no clients, titerctl top clients says that accounting per client is off, and account\_redis writes no PREFIX:client: hashes.

### client_address

`client_address full|truncate [V4BITS [V6BITS]]|hash [KEYFILE]`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

How titer's own records name a client: the access log, events, the per-client accounting rows (/stats, titerctl top clients, account\_redis) and titerctl conns. full (the default) is the address, with the port where the record has one. truncate keeps the network only, without a port: the first V4BITS bits of an IPv4 address (1-32, default 24) or V6BITS of an IPv6 address (1-128, default 48), as in 192.168.2.0/24 and 2001:db8:7::/48. hash names the client h: and 16 hex digits, SipHash-2-4 of the address (16 bytes, IPv4 as IPv4-mapped IPv6) under a 128-bit key, without a port. The key is read from KEYFILE (32 hex digits, white space around them allowed), at start and by titer -t; the key is a secret (it names the clients behind the names): the file must be a regular file of root or titer's user, not a link, readable by its owner only (mode 0600 or 0400), else titer does not start and titer -t names the reason; without KEYFILE it is random and new at each start. Rules, limits, the PROXY header and keep\_client\_ip still use the real address; titer's error log names no client address.

### events

`events URL`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Send an event for every denied connection (up to 4 lines, each a destination): one JSON object with the fields of the JSON access log (time, listener, client, dst, host, proto, rule, result, up, down, ms). redis://\[\[USER\]:PASSWORD@\|USER@\]HOST\[:PORT\]\[/DB\]/CHANNEL\[?password\_file=PATH\] publishes each event on CHANNEL; unix:PATH sends each as one datagram to a unix datagram socket (when its queue is full, titer waits up to source\_timeout for room; a receiver that is restarted is found again); http://HOST\[:PORT\]/PATH POSTs a JSON array of up to 100 events (any 2xx answer is success). Events wait in a queue of 1024; when it is full, events are dropped. Dropped, sent and failed deliveries are counted in /metrics; a destination that fails is logged once, and again when it works. HTTP query strings are omitted from these messages. source\_timeout limits each connection and answer, and a whole delivery to a Redis or HTTP destination (connecting, the request and the whole answer) ends within 10 times source\_timeout (30s by default): a destination that sends a byte now and then fails like an unreachable one, and cannot hold titer's stop.

### rules

`rules FILE|URL`  
Applied by a reload.

Rules are read from FILE or from a network source (see SOURCES); up to 16, read in the order given. A relative path is relative to the configuration file. titer watches the directory of each file and reads all rule files again 200 ms after one of them was written and closed, renamed into place, removed or touched. A file that is a symbolic link is followed (up to 4 links): a change of its target, or of the first name of a relative target in the link's directory (the ..data link that Kubernetes replaces to update a mounted ConfigMap), counts as a change of the file (at most 2 s after the first change, if changes keep coming), and on SIGHUP. New connections use the new rules; open connections keep theirs. A change that cannot be loaded (unreadable file, an error in a rule, a feature this version cannot run) is logged and the rules in use stay. To change a file in one step, write the new version under another name in the same directory and rename it over the old one.

### list

`list NAME PATH|URL [format auto|hosts|plain|filter]`  
Applied by a reload.

A named host list for the rule condition hostlist, read from a network source (see SOURCES), from the file PATH or from every file in the directory PATH (in name order; not hidden files or names ending in ~), at start and on every reload; the files are watched like rule files. Up to 64 lists, names of 1-31 characters of A-Z a-z 0-9 \_ -. Formats, by line:

- **hosts**: IP NAME \[NAME...\]: each name exactly (as a hosts file resolves it), e.g. 0.0.0.0 ads.example.com.

- **plain**: NAME exactly, \*.NAME the names below it, .NAME both (the same as host patterns in rules).

- **filter**: domain filter rules, in the rule syntax of common ad-blocking filter lists: \|\|NAME^ the name and the names below it, \|NAME^ the name only; either may end in \| and carry the options $important and $badfilter. @@\|\|NAME^ and @@\|NAME^ are exceptions: the names they cover are not in the list for the blocking rules of the same file or source, also where a blocking rule names a name below them, and also for its hosts and plain lines; an exception of one file does not touch the names of another file of the same directory. A rule with $important blocks also where an exception of its file applies; an exception with $important is skipped. A rule with $badfilter turns off the rule of the same file that equals it without that option. The order is: important rules, then exceptions, then the other rules. Rules with any other option, with a wildcard (\*), regular expressions, paths and cosmetic filters are skipped, never applied in part. adblock is the former name of this format and is still read as filter.

- **auto**: (default) each line by its look: filter if it starts with \|, @@, ! or \[, hosts if its first word is an IP address, plain otherwise.

\# starts a comment, also after an entry; in filter lists ! and \[ lines are comments. Lines that cannot be used are skipped and counted, and the log names the first one; the rest of the list is used. The log line of a list also counts its exceptions and the rules turned off by $badfilter. A missing file or directory is an error. A list takes about 50 bytes per name.

### classifier

`classifier PATH`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

The unix socket of a classifier for bind classifier, a service that answers per host name: titer sends GET /cc HTTP/1.0 with the host name in Host:, and reads the first line of the answer (after an HTTP head, if there is one); its second tab-separated field is the source address. Titer reads only up to that line and never waits on the data path: the connection waits, nothing else. PATH is absolute and at most as long as the system's unix socket paths: 107 bytes on Linux, 103 on FreeBSD and OpenBSD.

### classifier_timeout

`classifier_timeout DURATION`  
Applied by a reload.

Time the classifier has to answer (10ms-10s, default 500ms).

### classifier_ttl

`classifier_ttl DURATION`  
Applied by a reload.

How long an answer is reused for the same host name, by all workers (0-1d, default 60s; 0 asks every time). Only answers are reused: no answer within classifier\_timeout, an error, or a connection that ends before an answer line is asked again next time.

### source_interval

`source_interval DURATION`  
Applied by a reload.

How often network sources are fetched again (1s-1d, default 60s). Rules are rebuilt only when one of them changed. The fetches of a poll, of a redis\_channel message and of a reload run before titer takes the lock of its rule builds, so a slow server holds up no titerctl command; a reload that names a source of logins without any copy (it cannot be fetched) is refused with the reason at once; a stop ends a fetch under way, and a reload that it cuts short is not applied.

### source_timeout

`source_timeout DURATION`  
Applied by a reload.

Time allowed to connect to a network source, and for each read and write (100ms-60s, default 3s). A whole fetch of one source (connecting, the request and the whole answer) ends within 10 times this (30s by default): a server that sends a byte now and then fails like an unreachable one.

### redis_channel

`redis_channel NAME|off`  
Applied by a reload.

The Redis channel titer subscribes to on every Redis server it reads from; any message on it reloads all sources at once (default titer:reload). Connecting and subscribing take at most one source\_timeout; a subscription that fails or ends is tried again after source\_interval (at most 5 s), the wait doubling with each failure in a row up to 60 s, and the outage is logged once; when it is back, every source is fetched once (a message sent meanwhile was missed).

### default

`default allow|deny`  
Applied by a reload.

Verdict when no rule matches (default allow).

### deny_page

`deny_page FILE`  
Applied by a reload.

The page a denied plain HTTP request is answered with (see deny under Actions): 403 Forbidden with Content-Type: text/html; charset=utf-8, Cache-Control: no-store and Connection: close, for a request whose Accept field names text/html (with a q other than 0); any other request gets the line Forbidden as text/plain, a HEAD request the head alone. Without the directive a built-in page is sent: titer's mark as inline SVG, light and dark, phone width to desktop, no outside resources, the host, the rule, the client, the time and the request number, with a Content-Security-Policy that allows inline styles only. FILE is a template of at most 64 KiB without a NUL byte in which the placeholders {{host}} (the name asked for), {{rule}} (the rule's position in the rule set, default for the default verdict; never a file name), {{client}} (the client as client\_address writes it), {{time}} (UTC, 2026-11-19T10:00:00Z) and {{id}} (the connection's number, as titerctl conns shows it) are replaced, each value HTML-escaped (& &lt; &gt; " ' and control bytes); any other {{name}} of lower-case letters refuses the file (other braces stay as they are), and so do more than 256 placeholders, a link, a FIFO, a file writable by group or others and one owned by another user than root or titer's. It is read at the start, by titer -t, and again on every reload (a refused file leaves the configuration in use as it was); connections take the page of the configuration they were accepted with. A relative path is relative to the directory of this file; only its directory is on Landlock's read list, so a reload may name another file there. The placeholders of error\_page ({{status}}, {{reason}}, {{detail}}) may be used too: 403 Forbidden, denied and a sentence on the policy.

### error_page

`error_page FILE`  
Applied by a reload.

The page an HTTP client gets when its connection failed before anything was relayed (see ANSWERS): the status of the failure (502 Bad Gateway, 504 Gateway Timeout, 508 Loop Detected) with the head of deny\_page, the page for a request whose Accept field names text/html, else the phrase of the status and the cause as one line of text/plain (Bad Gateway: The destination refused the connection.). Without the directive a built-in page is sent, in the look of the built-in deny page. The template has the placeholders of deny\_page and {{status}} (the status line, 502 Bad Gateway), {{reason}} (the access-log result: resolve-failed, resolve-timeout, connect-failed, connect-timeout, loop, no-destination, via-failed, error) and {{detail}} (one sentence of titer's own on the cause), and the same checks: read at the start, by titer -t, and on every reload, refused (with the configuration in use kept) as a deny\_page file is.

### auth_page

`auth_page FILE`  
Applied by a reload.

The page a proxy listener's client gets with 407 Proxy Authentication Required when proxy\_users is set and its request carries no valid login (see proxy\_users): with Proxy-Authenticate: Basic realm="titer" and the head of deny\_page, the page for a request whose Accept field names text/html, else the line Proxy Authentication Required: and a sentence of titer's own. A browser shows its login dialog first and the page only when the dialog is cancelled. Without the directive a built-in page is sent, in the look of the built-in deny page with a blue stripe: the host asked for, the client, the time and the request number. The template has the placeholders of error\_page ({{status}} is 407 Proxy Authentication Required, {{reason}} auth-required, {{rule}} empty: nothing was decided yet) and the same checks and reloads. The other refusals of a proxy listener before any rule (400 Bad Request, 408 Request Timeout, 431 Request Header Fields Too Large, 508 Loop Detected, 503) get the page of error\_page, and a login without the feature of proxy\_user\_features gets 403 with the page of deny\_page. The login is never written into a page.

### limit_page

`limit_page FILE`  
Applied by a reload.

The page a proxy listener's client gets when it is over max\_connections\_per\_client (429 Too Many Requests) or titer is at max\_connections (503 Service Unavailable), with Retry-After: 1 and the head of deny\_page: the page when the request's head names text/html in Accept, else the line Too Many Requests: and a sentence; then the connection is closed. The connection is not counted and holds no buffers of a connection: a request that has not arrived when it is accepted is waited for 1 second at most, by at most 8 such clients a worker (a place of 4 KiB each), the others answered at once with what they sent (the line of text when that is no whole head). Without the directive a built-in page is sent, in the look of the built-in deny page with a violet stripe: the status, the reason (limit), the client and the time. Other listeners' clients over a limit get a TCP reset: nothing of what they sent is read, so no answer of their protocol can be given. The template has the placeholders of error\_page ({{host}}, {{rule}} and {{id}} empty) and the same checks and reloads.

### pages_host

`pages_host NAME`  
Applied by a reload.

Build feature pages. The router's own pages are served by titer under NAME, before any rule and on every listener, and the name never leaves titer: requests for it are never relayed, resolved, sent to an upstream or a via, and no rule sees them. Paths (GET and HEAD; another method gets 405 with Allow: GET, HEAD; another path 404; a body is never read; one request a connection): / and /index.html a neutral page that names nothing of the network; /denied the page of deny\_page (or the built-in deny page) with 403; /sign-in the page of auth\_page (or the built-in one, which says that the router never asks for a password on a web page) with 200, a page to read only: the browser's login prompt comes from the proxy's 407. On these two pages the facts are those of the visit, not of a refused request: {{client}} (the visitor's address), {{time}}, {{status}} (403 Forbidden, 407 Proxy Authentication Required), {{reason}} (denied, auth-required) and {{detail}} are filled, {{host}}, {{rule}} and {{id}} are empty (the built-in pages say "the requested site"). Nothing of the request (path, query, fields) is written into an answer. A path is matched as it is, against this table: a percent sign, a backslash, an empty, . or .. segment, a trailing slash or a path longer than 255 bytes is no page (404); no file is read for a request: the templates are read at the start and at a reload, with the checks of deny\_page. Every answer has Cache-Control: no-store, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, Cross-Origin-Resource-Policy: same-origin and Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none' (also for a template: no script, no outside resource, no form, no framing). The host is plain HTTP only: no certificate a client could check can be made, and the pages carry no secret, no form and no credential. A TLS ClientHello naming it then gets the alert unrecognized\_name, a proxy's CONNECT to port 443 a 502 with Proxy-Status: titer; error=destination\_unavailable, to any port but 80 and 443 a 403, to port 80 a tunnel that only this host's answers use (another Host gets 421 Misdirected Request), SOCKS reply 2 where it is refused, and a QUIC Initial naming it is dropped, so that a browser that tries HTTPS first takes plain HTTP at once. titer never sends Strict-Transport-Security for it. Every dns listener answers NAME before any rule: A and AAAA of the address the query came to (or of answer=; never a loopback or link-local address: the answer is then empty), other types an empty answer; a name under it gets NXDOMAIN unless a rule of the listener names it. The name reaches titer through a proxy listener by its name alone, else through a dns listener of titer and sni listeners on ports 80 (and 443) of its address, as for deny\_answer=titer. Names (the owner's rule): a name under home.arpa or internal (reserved for local names) is taken; one under lan, home, corp, intranet, localdomain or test is taken with a warning of titer -t and the start, as these are reserved by nothing (and test for testing, RFC 6761); every other name is refused (local, private, a public suffix), and so is a name with a label localhost and a suffix alone (at least one label before it). titer -t warns as well for a dns listener on a loopback or link-local address without answer= and when no sni, transparent or tproxy listener takes port 80. The access log has the result internal-page (the CA page's own answers: ca-page; DNS: internal); the metrics titer\_internal\_pages\_total{page,scheme} and titer\_internal\_page\_failures\_total{reason}. titer -m "host NAME" says that the name is the router's own.

### log_level

`log_level error|warn|info|debug`  
Applied by a reload.

Default info.

### error_log

`error_log stderr|syslog`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Where titer's own messages go. stderr (default): one line each with the level, and a timestamp unless run by systemd (journald adds its own). syslog: to /dev/log with facility daemon, tag titer\[PID\] and the level as severity (err, warning, info, debug). On OpenBSD a line carries no time, as syslog(3) sends it there: syslogd(8) stamps it with the system's time, whatever zone titer's process sees (TZ, the /etc/localtime of a chroot); on other systems titer writes its local time. Messages before the configuration is loaded, such as configuration errors, always go to stderr.

### access_log

`access_log PATH|syslog|off [json]`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

One line per connection; off by default. A file is opened once at start, for appending (mode 0640); directories of PATH that do not exist are created (mode 0750). syslog sends each line to /dev/log as one message, facility daemon, severity info; a line that the syslog socket cannot take at once is dropped instead of holding up connections. With syslog in either directive, titer does not start when /dev/log cannot be reached.

### access_log_format

`access_log_format FIELD...`  
Applied by a reload.

The fields of each access-log line (text or JSON) and their order: any of time, conn (the id of titerctl conns), listener, client (as client\_address says, with the port in full mode), client\_ip (the address alone, as client\_address says), client\_port (only with client\_address full), dst, host, proto, rule, result, up, down, ms, user (the proxy login that succeeded, as log\_user says; never a name tried with a wrong password), alpn, ja4 (build feature ja4; without it the field has no value), tls (the highest version the ClientHello offered), ech (the TLS facts of the ClientHello) and socks (the SOCKS version of a socks listener's request: 4, 4a or 5), each at most once. A field left out is never written; one without a value on a connection (no login, no TLS) is left out of that line, except the positional ones of the text line (time, listener, client, dst, host, proto, result), written as -. The default writes the line titer always wrote, with user= after the duration: time listener client dst host proto rule result up down ms user. In the text line the positional fields are bare values, the others NAME=VALUE; a value is never split: a byte outside ! to ~, and % itself, is written as %XX. Changed by a reload, for connections that begin after it.

### events_format

`events_format FIELD...`  
Applied by a reload.

Build feature events: the fields of deny events, from the same list (always JSON). Default: every field but client\_ip and client\_port (which client holds).

### log_user

`log_user full|hash|none`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

How titer's records name a proxy login (the access log, deny events, the per-login metrics): full (the default) the name; hash "h:" and 16 hex digits of a keyed SipHash-2-4 of it, under the key of client\_address hash or a key drawn at each start; none not at all. Needs a restart to change.

### pid_file

`pid_file PATH`  
A new process applies it (`titerctl upgrade` or a restart); a reload keeps the old value.

Write the process id to this file. After a binary upgrade it names the new process, which writes it as the user titer runs as then: with user, the file has to be writable by that user (in a directory the user owns), otherwise the upgrade fails and the old process goes on; a pid file titer makes as root belongs to that user, one that root made or owns stays root's. It is opened as the logs are (no planted link followed, see user). Landlock lets titer create and remove files in the file's directory, so the start and every reload warn when that directory is not owned by the user titer runs as (naming the directory and its owner's uid).

### firewall

`firewall yes|no`  
Applied by a reload.

Build feature firewall: whether titer system apply (titer(8), SYSTEM CHANGES), run as root by the service before titer starts, loads the firewall of the transparent, tproxy and quic listeners into the nftables table inet titer (default no: titer changes nothing). The table is titer's alone (a table of that name is replaced) and titer writes into no other table; it is recorded in the journal /var/lib/titer-system/changes.json and removed when the service stops, so that the clients go directly while titer is not running. Root applies these directives (firewall, firewall\_\*, forwarding) only from a titer.conf of root's in a directory of root's, neither writable by others, with every directory above it root's and not writable by others as well. With one of them in a file of the service's user the service does not start. A transparent listener on a loopback address takes this machine's own TCP connections to firewall\_ports (nat output: all but those of the user titer runs as, the user directive or titer, and none to the machine itself); one on any other address takes those of the clients that arrive on firewall\_interfaces (nat prerouting, by redirect to the listener's port, or to its address when it has one; connections to the machine's own addresses are left alone). A tproxy listener takes them by TPROXY instead, a quic listener takes UDP to firewall\_quic\_ports; both mark the packets with firewall\_mark and add the policy routing that delivers them (a rule fwmark MARK lookup TABLE, and a local default route of firewall\_table, for each family that has such a listener). One listener of each kind per family; a transparent and a tproxy listener for the LAN of the same family are refused, as is a tproxy or quic listener on a loopback address. titer system show prints the commands and the ruleset without changing anything (the ruleset for a firewall managed otherwise). nftables (the nft program, with TPROXY: the kernel's nft\_tproxy and nft\_socket) is needed. The service's reload applies a change (systemd and OpenRC run titer system apply before titerctl reload; titerctl reload alone does not). For a LAN listener (transparent or tproxy) and a quic listener the table also rejects the forwarded connections of firewall\_interfaces to those ports (with all, every port but those left out) that bypass titer (chain forward, every packet: a TCP reset, for UDP an ICMP port unreachable), such as a connection opened while the table was missing, which connection tracking would otherwise go on forwarding past titer; nothing redirected is ever forwarded, so titer's own connections are not touched, and a connection another firewall sent elsewhere by DNAT (a port forward) is left alone. Each apply that loads the table also deletes the connection tracking entries of such connections, so that a flowtable (flow offload) cannot keep switching them past the guard. The service's restart (and Restart= after a crash) keeps the table, its stop takes it back, also of a unit that failed (titer(8), SYSTEM CHANGES); while titer is down the redirected connections fail. titer -t and the start refuse a transparent, tproxy or quic listener on a port of 1024 or above, naming the listener and a port below 1024 to use (the same on Linux, FreeBSD and OpenBSD): the rules stay while titer is down (a crash, a start that failed), and any local user could then bind such a port and receive the redirected connections. Proxy, socks and the other listeners, and every listener without firewall yes, keep any port. A port below 1024 is bound only by root and by a service with CAP\_NET\_BIND\_SERVICE (the packaged systemd units and the OpenRC script give it; OpenWrt's procd starts titer as root, as do sysrc titer\_user=root on FreeBSD and rcctl set titer user root on OpenBSD, and titer switches to user after opening its listeners). On OpenBSD the rc.d script starts titer as root by itself when titer system needs-root (titer(8)), run as \_titer, finds a port below 1024 in titer.conf; titer then refuses to start unless user names \_titer (the variable TITER\_SERVICE\_USER the script sets). Such a titer forks a helper of root's that binds those ports on sockets titer sends it, switches to \_titer for good before it reads anything, and ends the helper once its listeners are open, so titer.conf stays \_titer's as for a start as \_titer. The examples use 299 (TCP for transparent and tproxy, UDP for quic; IANA unassigned) and 298 for a second transparent listener on a loopback address. On FreeBSD the firewall is the pf anchor titer in place of the table (titer(8), SYSTEM CHANGES): the rules redirect with rdr-to (a listener on any address: IPv4 to 127.0.0.1, IPv6 to the address of the interface the packet arrives on, (IF), one rule per interface, since the kernel drops an IPv6 packet sent to ::1 there; firewall\_interfaces any with an IPv6 listener on any address is refused; the UDP of firewall\_quic\_ports to the quic listener), refuse what passes titer by with block return and, with firewall\_forward deny, log the drops to pflog0, which titer reads through bpf(4); a transparent listener on a loopback address is refused (pf redirects what arrives on an interface), and a prefix of firewall\_interfaces is the interface group of a driver (em\*: the group em). On FreeBSD a tproxy or quic listener with keep\_client\_ip (titer as root) adds titer's rules of ipfw, rules 50 to 59 of set 30, beside the anchor: an outgoing packet of one of titer's sockets bound to a client's address (IP\_BINDANY, marked with SO\_USER\_COOKIE: ipfw's sockarg; a forwarded packet and pf's redirected answers are left out) records a state, and the server's answers of such a state are sent to the local stack (fwd 127.0.0.1,1023, fwd ::1,1023), which delivers them to titer's socket; a packet of the state that no socket of titer's takes goes to the loopback port 1023, where nothing is to listen, never to another local service. Every other packet leaves the rules at rule 52 and meets the system's own ipfw rules as before. ipfw must be loaded (accepting by default, or with rules of the system's own), and a rule numbered 50 to 59 in another set makes titer system apply refuse; titer system undo deletes rules 50 to 59 of set 30 and no other rule of the set, and service ipfw restart (which flushes every set but 31) takes them away until the next apply. The apply warns when net.inet.ip.fw.dyn\_max (the states; a packet whose state cannot be made is dropped) is below max\_connections, when keepalive is off or its idle time is not below net.inet.ip.fw.dyn\_ack\_lifetime (an idle state's own keep-alive probes reach the real client, whose reset ends it), and, with a quic listener, when net.inet.ip.fw.dyn\_udp\_lifetime is shorter than idle\_timeout (a server's datagram after a longer quiet goes to the client until titer sends on the flow again). ICMP errors for these connections (path MTU) are not taken to titer. On FreeBSD the addresses the rules leave alone are those of this machine when the anchor is loaded and every address it has at the time a packet arrives: the anchor tags the packets to and from pf's dynamic (self), which pf updates whenever an address is added or removed (a new DHCP lease, a SLAAC temporary address, an alias, an interface made later), titer running or not, and no rule that redirects or refuses touches a tagged packet; one pf serves a vnet, and the addresses of its interfaces in every FIB are this machine's. On OpenBSD the anchor titer holds divert-to rules: the connection is delivered unchanged to the socket bound to the address the rule names, so a transparent or tproxy listener with firewall yes is given an address of this machine (one of the LAN's); one on any address is refused, as is one on a loopback address. A tproxy listener with keep\_client\_ip (titer as root) adds pass out quick ... from ! &lt;titer\_local&gt; user UID divert-reply for the replies of the connections titer makes from the client's address. The addresses the rules leave alone are those of the interfaces in titer's routing domain when the anchor is loaded (one ruleset serves every rdomain), and every address those interfaces have at the time a packet arrives: the anchor tags the packets to and from each interface's addresses in parentheses, (em0), which pf updates whenever an address is added or removed (a new DHCP lease, a SLAAC temporary address, an alias), titer running or not, and no rule that diverts or refuses touches a tagged packet. pf's self names the addresses of every rdomain and is not used: an address of another rdomain is a destination like any other. An interface made after the anchor was loaded is not named until the next titer system apply; titer refuses a connection sent to it to an address of this machine (never relayed to the machine's own service). When the anchor is loaded, the connections of the redirected ports that pass titer by are ended; the connections titer holds (marked in their state by the anchor's scrub (max-mss 65535), which changes no packet) and those of other rdomains are kept. The drops of firewall\_forward deny are read from pflog0 (ifconfig pflog0 create; rcctl enable pflogd). firewall\_quic\_ports does not apply: the feature quic is not built there.

### firewall_interfaces

`firewall_interfaces IFACE...|any`  
Applied by a reload.

Build feature firewall: the interfaces whose clients' connections the firewall takes (1 to 16 names of at most 15 characters, or a prefix with a final \*, such as wlan\*), or any for every interface. Required with firewall yes and a listener for the LAN (not one on a loopback address only).

### firewall_ports

`firewall_ports PORT...|all`  
Applied by a reload.

Build feature firewall: the TCP ports the firewall sends to the transparent or tproxy listener, 1 to 32 (default 80 443). A port of another TLS protocol (993, 8443) may be added: titer decides it by its SNI. all sends every TCP port, but those of firewall\_bypass and, with firewall\_forward deny, DNS (53 and 853), of the clients on firewall\_interfaces (and, with a transparent listener on a loopback address, of this machine's own connections) to unicast destinations other than this machine; titer decides each connection by its rules (a connection without a TLS hello or HTTP request is decided without a host name, by dst, client, listener, and relayed as it is), and the access log shows it with its destination address and port. A client that waits for the server to speak first (SMTP, FTP, a database) waits hello\_timeout before titer connects, as through a CONNECT. A port of firewall\_bypass may not be one of the ports listed.

### firewall_quic_ports

`firewall_quic_ports PORT...|all`  
Applied by a reload.

Build feature firewall: the UDP ports sent to a quic listener, 1 to 32 (default 443). all sends every UDP port (unicast only, so that DHCP, mDNS and other broadcast and multicast datagrams to this machine are not handed to titer), but those of firewall\_bypass and, with firewall\_forward deny, DNS (53 and 853); a datagram flow that is not QUIC is decided as proto udp without a host and relayed or dropped by its rule.

### firewall_forward

`firewall_forward allow|deny [strict]`  
Applied by a reload.

Build feature firewall: what happens to the TCP and UDP of the clients on firewall\_interfaces that the firewall does not send to titer (default allow: the kernel forwards it). deny drops it in the chain forward\_deny of table inet titer, both families (also one forwarding does not name), every packet (a connection of before the table included), except: the replies of the connections titer or a bypass made (they arrive on another interface), what goes back out on firewall\_interfaces (between the LAN's own networks), a port forward (DNAT) of another firewall, and firewall\_bypass. Only TCP and UDP are refused: ICMP of both families (ping, path MTU discovery), ESP, AH, GRE and every other IP protocol always pass. deny strict refuses every other IP protocol as well (GRE, ESP, AH, SCTP, IPv6 in IPv4 and the rest) but ICMP and ICMPv6, which always pass (echo, errors, path MTU discovery; neighbour discovery is never forwarded), and the protocols firewall\_bypass names; a refused packet of a protocol other than TCP gets an ICMP administratively prohibited. An apply that turns strict on takes the forwarded flows of the refused protocols out of connection tracking too. The router's own services (DHCP, a dns listener of titer, SSH, the admin endpoint) are input, not forwarded, and never dropped; DNS to any other server (UDP and TCP port 53, DNS over TLS and QUIC on 853), VPNs on UDP (WireGuard 51820, IPsec 500 and 4500) and every TCP or UDP port titer does not take are dropped unless firewall\_bypass names them. A dropped TCP segment gets a reset, a UDP datagram an ICMP administratively prohibited, so that a client falls back at once (to titer's listener, to TCP, to IPv4). The drops are handed to titer through NFLOG group 29801 (at most 1000 a second) and counted per protocol and destination port (titer\_forward\_dropped\_total, forward\_drops in the statistics of the admin endpoint); the first drop of each protocol and port is written to the error log. Every refusal is shown per flow (client, protocol, destination address and port; 4096 flows kept, the least recently refused dropped first): the first refusal of a flow is written to the access log at once, as TIME firewall CLIENT DST - PROTO rule=0 forward-denied packets=N total=T (DST with :PORT for TCP, UDP and SCTP, \[ADDR\]:PORT for IPv6; JSON with access\_log ... json; access\_log\_format does not apply to it), and later ones as one such line with their count at most once a minute, at most 100 lines a second in all (beyond it a line waits; the refusals of a flow dropped before a line named them are written as one line of client -). forward\_drops.top in the statistics names the 16 flows refused most. A host name is not shown: titer keeps no record of the names its dns listener resolved. Binding the group needs CAP\_NET\_ADMIN: titer binds it at the start, before it switches the user, and keeps no capability for it; a binary upgrade hands the bound socket to the new process. A titer started without the capability (as its user), or one that turns deny on by a reload, drops all the same but counts nothing until it is restarted with the capability (the error log says so once, titer\_forward\_drop\_log is 0 with the reason restart\_needed). The group needs the kernel module nfnetlink\_log: titer system apply loads it (modprobe) and, where systemd-modules-load runs, writes /etc/modules-load.d/titer.conf (recorded in the journal, removed by the undo while it is titer's text; the module stays loaded); without it nothing is counted nor logged (the reason module\_missing), and once the module is loaded a titer that kept the capability (a quic or tproxy listener) binds the group within a second, any other at its next restart. The group is read through a netlink socket: a sandbox that refuses the family (systemd's RestrictAddressFamilies= without AF\_NETLINK, a container's seccomp profile) leaves the drops uncounted with the reason sandbox and a line in the error log that names it; the units of the package allow AF\_NETLINK. Needs a listener for the LAN and firewall\_interfaces naming its interfaces (any is refused: the uplink's replies could not be told apart). With firewall\_ports all and firewall\_quic\_ports all, which take every other TCP and UDP port, only DNS and what titer cannot take (IPv6 UDP without an IPv6 quic listener) reach the chain. A server on a client reached from outside over TCP or UDP without a port forward (routed IPv6) is cut off as well.

### firewall_bypass

`firewall_bypass ENTRY...`  
Applied by a reload.

Build feature firewall: traffic of the clients that passes the router by the kernel's forwarding, never taken by all and never dropped by firewall\_forward deny, 1 to 32 entries: tcp/PORT or udp/PORT (or PORT-PORT); for example firewall\_bypass udp/51820 udp/500 udp/4500 for a VPN titer is not to see. With firewall\_forward deny strict an entry may also name a whole IP protocol, by name (igmp, ipip, dccp, ipv6 or 6in4 (41), rsvp, gre, esp, ah, ospf, etherip, pim, vrrp, l2tp, sctp, udplite, mpls-in-ip) or as proto/NUMBER (0 to 255), for example firewall\_bypass gre esp udp/500 udp/4500 for an IPsec or GRE tunnel; without strict such an entry is refused (deny and allow pass every protocol but TCP and UDP). ICMP and ICMPv6 (icmp, icmpv6, proto/1, proto/58) always pass and are refused as entries, as are proto/6 and proto/17 (TCP and UDP are bypassed by port). Entries of one protocol do not overlap. Such traffic is invisible to titer (no rule, no log line, no counter).

### firewall_mark

`firewall_mark MARK`  
Applied by a reload.

Build feature firewall: the packet mark of TPROXY, 1 to 0xffffffff, decimal or 0x hexadecimal (default 0x7469). A mark the machine uses otherwise (a mark rule of titer's own included) is to be avoided: such packets are delivered locally. On FreeBSD and OpenBSD no packet mark takes part: pf delivers to the listener itself (rdr-to on FreeBSD, divert-to on OpenBSD). The capture rules of tproxy and quic listeners carry the pf tag titer\_mark\_0xMARK (the mark in hexadecimal, default titer\_mark\_0x7469), by which they are told apart in pfctl -sr; the packets end at titer's socket and the later ones match their state, so no later rule sees the tag.

### firewall_table

`firewall_table TABLE`  
Applied by a reload.

Build feature firewall: the policy routing table of TPROXY, 1 to 4294967295 other than 253, 254 and 255 (default 29801). A table with routes titer did not make, or a rule fwmark MARK lookup TABLE of another program, makes titer system apply fail (it takes nothing over). On FreeBSD and OpenBSD the table is read and not used: pf delivers to the listener without one, and a pf rtable on the capture rules would route into that table the replies of the taken connections (FreeBSD: the syncache answers through that FIB; FIBs are 0 to net.fibs - 1, so the default names none) or the kernel's refusals while titer is not running (OpenBSD: TCP resets, ICMP port unreachable), where they do not reach the clients.

### firewall_flowtable

`firewall_flowtable INTERFACE...`  
Applied by a reload.

Build feature handover: the uplink's interfaces, 1 to 16, none of them one of firewall\_interfaces (which cannot be any then), nor a prefix (eth\*). A connection of a listener with the option handover also goes into the kernel's flowtable once titer has released it, and what the server sends then goes from these interfaces to the client ahead of the chains of every table and of routing, which costs less for each packet of a download. What the client sends keeps passing the chains, by which titer sees every new connection. The interfaces exist when titer system apply runs, or it fails. The rules of the router's other tables, and counters and traffic shaping that see each forwarded packet, do not see the server's packets of these connections, but at the connection's end. One that is cut stops within about a second. Default: no flowtable.

### firewall_flowtable_trust

`firewall_flowtable_trust TABLE...`  
Applied by a reload.

Build feature handover: 1 to 8 tables of nftables, by name without the family, whose flowtables titer leaves alone. As a rule nothing is handed over while a table other than titer's has a flowtable (see handover), since its rules can send a connection past titer before its first bytes are read. A table named here is one whose rules do not: ahead of each flow add of its chains stands ct label 125 accept, 125 being the label of the connections titer reads or has handed over. The router's other traffic then goes on through that flowtable. titer checks it now and then: when it finds a connection of its own there, it logs so, cuts what it has handed over and trusts no table until the next reload. Default: none.

### forwarding

`forwarding no|ipv4|ipv6|yes`  
Applied by a reload.

Build feature firewall: IP forwarding for the clients of a router, set by titer system apply (net.ipv4.ip\_forward, net.ipv6.conf.all.forwarding or both to 1; default no: left as it is). The value before is recorded in the journal; forwarding stays on when titer stops (the clients keep their route) and goes back to it with titerctl undo and the removal of the package (unless something else changed it since). Forwarding that was on already is not recorded. IPv6 forwarding makes Linux ignore router advertisements on interfaces that accept them by default: a router whose IPv6 address comes from them sets accept\_ra 2 or uses ipv4.

### Values

The values that directives take, as titer.conf(5) "Values" gives them:

- **DURATION**: a whole number with ms, s, m, h or d (a bare number is seconds), at most 30d. Examples: 500ms, 5s, 2m.
- **SIZE**: bytes, or a whole number with k, m or g (powers of 1024).
- **RATE**: bytes per second, or with KB, MB, GB (powers of 1024) or bit, kbit, mbit, gbit (powers of 1000, in bits). Examples: 800kbit, 10mbit, 2MB.
- **ADDRESS**: an IPv4 address in four dotted decimal parts, or an IPv6 address. A part with a leading zero (010.0.0.1, also inside an IPv6 address such as ::ffff:010.0.0.1) is refused on every system, as other programs read such a part as octal (010 is 8) and the same text would name another address.
