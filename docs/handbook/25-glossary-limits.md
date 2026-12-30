# 25. Glossary and limits

<!-- handbook: part V, kind reference -->

This chapter covers the terms of the handbook, and every limit with its value.

## What it lists

The terms the handbook uses in a sense of its own, each with the chapter that explains it; and every limit titer sets on what one client, one peer or one mistake can make it hold, with its value and its reason.

## How it is made

The glossary is written here. The table of limits is that of docs/ARCHITECTURE.md "Limits and their reasons", the source the code's constants are documented in; tests/doccheck.py holds the handbook to it: every limit is named with its value here and in at least one task chapter.

## Entries

### Glossary

| term | meaning | chapter |
|---|---|---|
| access log | one line per finished connection, QUIC flow or DNS query (`access_log`) | [17](17-monitoring.md), [23](23-metrics-fields.md#access-log) |
| admin endpoint | the read-only HTTP endpoint of `/metrics` and `/stats` (`admin`, `admin_users`) | [18](18-control.md) |
| admin socket | the unix socket titerctl talks to (`admin_socket`) | [18](18-control.md) |
| condition | a test of a rule on a fact of the connection (`host`, `client`, `dst` ...); a rule holds when all hold | [11](11-rule-model.md) |
| `default` | the verdict when no rule matches (`default allow`, `default deny`) | [11](11-rule-model.md) |
| drain | titer takes no new connections and ends when the open ones have (`titerctl drain`, an upgrade's old process) | [16](16-upgrades.md) |
| elite | a listener that leaves no trace of a proxy in the requests it rewrites | [10](10-elite-chains.md) |
| fleet | many titers that read their rules and lists from one Redis or Riak | [12](12-host-lists.md), [19](19-containers-fleets.md) |
| hello | the first bytes of a connection titer reads before it decides: a TLS ClientHello, an HTTP request head, a QUIC Initial | [1](01-what-titer-is.md) |
| host list | a set of host patterns from a file, a directory, HTTP, Redis or Riak, matched by `hostlist` | [12](12-host-lists.md) |
| JA4 | a fingerprint of a TLS ClientHello, the condition `ja4` | [11](11-rule-model.md) |
| lab | the network namespaces in which tests/integ/test_handbook.py runs every chapter's blocks | [HANDBOOK](../HANDBOOK.md) |
| listener | an address and port with a mode (`listen ... proxy`, `transparent`, `sni` ...) and a name | [1](01-what-titer-is.md) |
| reload | titer.conf and every rule source read again, used when all of it is good (SIGHUP, `titerctl reload`) | [13](13-live-rules.md), [16](16-upgrades.md) |
| rule source | a rules file, a Redis string or a Riak object of rules (`rules`) | [12](12-host-lists.md) |
| SOCKS 4, 4a | the older SOCKS versions a socks listener also serves: CONNECT to an IPv4 address (4) or to a name titer resolves (4a), without logins | [5](05-socks5.md) |
| upgrade | a new titer process started with the sockets handed over, the old one drained (`titerctl upgrade`, SIGUSR2) | [16](16-upgrades.md) |
| via | a rule's next proxy, HTTP CONNECT or SOCKS5 | [10](10-elite-chains.md) |
| facts | what titer knows of a connection when it decides: host, client, ALPN, JA4 ... | [11](11-rule-model.md), [22](22-rule-grammar.md#the-facts-of-the-match-option) |
| action | what a rule does with a connection it decides: `allow`, `deny`, `upstream`, `via` ... | [11](11-rule-model.md) |
| verdict | allow or deny, of a connection | [11](11-rule-model.md) |

### Limits

From [ARCHITECTURE.md "Limits and their reasons"](../ARCHITECTURE.md#limits-and-their-reasons); the limits of the admin endpoint in detail are in chapter 23, "Limits".

| limit | value | reason |
|---|---|---|
| `max_connections` | 65536 (configurable) | descriptors and memory; the open-file limit is raised to match (6 per connection: 2 sockets, 2 pipes; plus 64 per worker for its kept pipes, `PROXY_PIPE_POOL`) |
| `max_connections_per_client` | off (configurable) | one client cannot take every slot |
| connections of `handover` not decided yet | 4096, 256 per client (`HANDOVER_PENDING`, `HANDOVER_PENDING_CLIENT`); 48 packets of each side waiting (UDP: 16 datagrams or 64 KiB, as on a quic listener), 64 MiB of first bytes in all | the memory of packets that wait in the kernel's queue and of titer's copies; past it the listener relays |
| `hello_timeout` | 5 s (configurable) | silent connections are decided or closed, not kept |
| `hello_max` | 16704 bytes (1k to 64k) | bytes buffered before a decision; a ClientHello of `TLS_HELLO_MAX_MSG` bytes in its records fits |
| ClientHello | 16 KiB message, 128 extensions, 512 cipher suites, 128 signature algorithms, 512 bytes of ALPN kept | bounds the parser's work; real clients are far below; a larger hello is refused (`bad-hello`), never passed undecided |
| QUIC CRYPTO data per flow | 8192 bytes (`QUIC_HELLO_MAX`) | the ClientHello must fit |
| QUIC flows whose hello is not read | 256 at a time, 32 per client address (`QUIC_PENDING`, `QUIC_PENDING_CLIENT`) | a flood of Initials holds a bounded amount of hello state |
| QUIC datagrams held before the decision | 16 per flow, 64 KiB (`QUIC_HOLD`, `QUIC_HOLD_BYTES`) | the same |
| `connect_timeout` | 5 s (configurable), per upstream tried | a dead destination fails fast; failover stays quick |
| `idle_timeout` | 5 m (configurable) | connections abandoned without a close are reclaimed |
| `keepalive` | 60 s idle, 3 probes 10 s apart (configurable, or off) | a TCP peer gone without a close (a pulled cable) ends after about 90 s idle, with data waiting up to 20 s later (the relay's check every 10 s from TCP_INFO; up to 2 minutes more for a peer gone while its window was closed), not at `idle_timeout`; a client that stops reading but answers the window probes is not ended |
| resolver | 8 threads, 1024 jobs queued, 4 addresses kept per name | a few slow names do not hold up others; a full queue fails the connection as `resolve-failed` instead of growing |
| entries in one rule list | 16 (`RULE_MAX_LIST`) | rules stay readable; larger sets belong in a host list |
| rules in one rule set | 2^24 (`RULES_MAX`) | index sizes fit their types |
| host lists in one rule set | 64 (`RULES_MAX_HOSTLISTS`) | |
| one configuration, rule or list file, one fetched source | 256 MiB (`CFG_FILE_MAX`) | a wrong path (a disk image) cannot exhaust memory |
| titer.conf line | 1023 bytes and 24 words (`CFG_LINE_MAX`, `CFG_WORDS_MAX`) | a line is read into a fixed buffer; the words fit an `access_log_format` or `events_format` with every field |
| `proxy_users` | `proxy_users_max` logins (1024 by default, at most 1000000), names of 1 to 63 and passwords of 1 to 127 bytes (more: the first ones used, a warning "no more users allowed") | fixed-size fields, constant-time checks of one hash bucket whatever the number of users |
| SOCKS 4 request | a user-id of 255 and a 4a name of 255 bytes before their NUL (`SK4_ID_MAX`, `SK4_NAME_MAX`) | a request is complete or refused within 520 bytes; a request that never ends holds no buffer beyond that |
| `header` actions | 32 names per direction, 8 `header set`, values of 256 bytes per rule | bounded rewriting |
| Via entries carried | 1024 bytes (`HTTP_VIA_MAX`) | a long proxy chain cannot grow a request head without end |
| last answer (403, alert, 407, SOCKS refusal) | read and drop up to 256 KiB for at most 1 s (`LINGER_MAX`, `LINGER_MS`) | the client reads the answer before the close; a client that keeps sending is cut off |
| SOCKS5 UDP | 16 destinations per association (least recently used replaced), 64 datagrams per socket and wake-up | one association cannot hold many sockets or starve the others |
| dns listener | 1024 forwarded queries, 256 TCP clients, 2 s per server tried, 10 s for an idle TCP client | a slow upstream or idle clients cannot pile up sockets; queries beyond get SERVFAIL at once |
| admin HTTP | 64 connections, 8 per client address (IPv6 /64), 10 requests a second (20 at once) per address, 8 KiB head, 2 s to read and 2 s to write, 64 MiB answer, a body rendered at most once in 1 s per variant and 8 times a second in all, failed logins backed off from 250 ms to 8 s | scraping, a slow client or a password guesser cannot load titer |
| `/stats?top=N`, `/metrics` host rows | 1000, 10000 (`ADMIN_HTTP_TOP_MAX`, `METRICS_HOSTS_MAX`) | answers stay small whatever `account_max` is |
| titerctl request | 8 KiB in, 2 s to arrive, 2 s to answer, 64 MiB out, top up to 100000 rows | one request at a time, each bounded |
| events | 1024 queued, 100 per HTTP request; a delivery to Redis or HTTP (and an `account_redis` push): `source_timeout` per step, 10 times that in all | a slow destination drops events (counted), never slows the workers nor holds titer's stop |
| upstream state | 4096 addresses (`LB_MAX_BACKENDS`) | a fixed lock-free table; addresses beyond it are balanced but never marked down |
| health checks | 256 at a time (src/health.c `BATCH`) | a large fleet is checked in rounds |
| classifier answers cached | 1024 names (`CCACHE`) | |
| rule file changes | 200 ms of quiet, at most 2 s after the first change | an editor's several writes give one reload |
| watched names | 320 (rule and list files, and the names of symbolic links they go through, 4 links at most per file) | a fixed table; names beyond it are reloaded on SIGHUP only, with a warning |
| network source fetch | `source_timeout` per step, 10 times that in all | a hung Redis or Riak cannot hold the sources thread |
| accept failing for want of descriptors or memory | listener paused 100 ms, one warning a second per thread (`ACCEPT_PAUSE_MS`) | no busy loop and no log flood when the descriptor table is full |
