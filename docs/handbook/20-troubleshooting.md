# 20. Troubleshooting

<!-- handbook: part IV, kind index -->

This chapter covers a symptom index: symptom, cause, the check that confirms it, the fix.

## How the index is used

Each row starts from what is seen: an error a browser, a program, curl or titer prints, a line that is missing, a number that grows. The cause is the usual one; the check is a command or a log line that tells it apart from the others (run on the titer machine unless it says otherwise); the fix is the change, and the chapter holds the setup in full with its own troubleshooting table. Three commands answer most questions first:

| Command | What it tells |
|---|---|
| `journalctl -u titer` (or `logread -e titer`, `docker logs`, `kubectl logs`) | why titer refused to start, a reload, an upgrade; every change made through titerctl |
| `tail /var/log/titer/access.log` | whether the connection reached titer at all, which rule decided it (`rule=N`) and how it ended (the result) |
| `titer --match 'host NAME client ADDRESS ...'` | which rule decides such a connection now, without traffic (chapter 11) |

A connection with no access-log line never reached titer (a client setting, a firewall rule, DNS), was refused before any rule at the limits (`titer_connections_refused_total{reason="limit"}`), or is still open (`titerctl conns`): the line is written when a connection ends. The results of the access log are listed in chapter 23.

## Symptoms

**Browsers**

| Symptom | Cause | Check | Fix |
|---|---|---|---|
| Firefox `PR_END_OF_FILE_ERROR`, Chrome `ERR_CONNECTION_CLOSED` | `deny close` on TLS (not through a proxy: there it gets 403), or a hello titer could not read (`bad-hello`) | the result of the line | the rule, or the client ([chapter 11](11-rule-model.md)) |
| `ERR_CONNECTION_RESET`, Firefox `PR_CONNECT_RESET_ERROR` | `deny reset`, or the server reset (`upstream-reset`) | the result: `denied` or `upstream-reset` | the rule, or the server |
| an allowed name is denied through a transparent, tproxy or quic listener, or through a proxy client that asks for an address (`CONNECT 192.0.2.7:443`), by a rule with `connect_mismatch yes` | the client's resolver gave an address that titer's resolver does not give for that name (a content delivery network, split DNS, an /etc/hosts entry on the client), or titer cannot resolve the name | titer's log: `connect_mismatch: ADDRESS is not an address of NAME`, or `the name NAME could not be looked up` | clients and titer on the same resolver (titer's dns listener, or the same upstream), or the name left out of the `connect_mismatch` rule ([chapter 11](11-rule-model.md)) |
| Chrome `ERR_INVALID_AUTH_CREDENTIALS`, the page of a 407 | the proxy listener has `proxy_users` and the browser sent no login, or a wrong one (titer answered the CONNECT 407) | the line: `auth-required` | the browser's login ([chapter 4](04-http-proxy.md)) |
| a login that worked gets 403 (`CONNECT tunnel failed, response 403`), or an open tunnel ends | `proxy_user_features` lacks that feature for the login, or the login or the feature was removed while the tunnel was open | the result: `user-feature` or `user-revoked`, with `user` | the user's line in `proxy_user_features` or `proxy_users` (handbook chapter 4) |
| some users of a large proxy_users source get 407 | more users than `proxy_users_max` (1024 by default): titer's log says `no more users allowed: at most 1024, N more from line L on not used` | the log line | `proxy_users_max N` and `titerctl reload` |
| Firefox "Unable to connect" (`connectionFailure`) with SOCKS v4, its own setting or GNOME's SOCKS host | the socks listener has `proxy_users`: SOCKS 4 has no password, titer answers reply 91 | `auth-required` on the socks listener's line | the HTTP proxy of chapter 4 with a login, or a socks listener without logins ([chapter 5](05-socks5.md)) |
| Chrome `ERR_SSL_PROTOCOL_ERROR`, Firefox `SSL_ERROR_INTERNAL_ERROR_ALERT`; curl "tlsv1 alert internal error" (exit 35) | a destination that failed after the hello was read (a transparent, sni or reverse listener, or a tunnel whose rule needs the hello): titer answered the ClientHello with the alert `internal_error` (a refused port, no answer within `connect_timeout`, a loop) | `connect-failed`, `connect-timeout`, `loop` | the destination, `connect_timeout` |
| Chrome `ERR_SSL_UNRECOGNIZED_NAME_ALERT`, Firefox `SSL_ERROR_UNRECOGNIZED_NAME_ALERT`; curl "tlsv1 unrecognized name" (exit 35) | the same for a name that does not resolve (or resolves to 0.0.0.0): the alert `unrecognized_name` | `resolve-failed`, `resolve-timeout`, `no-destination` | DNS, the name |
| `ERR_PROXY_CONNECTION_FAILED`, "the proxy server is refusing connections" with no line in the access log | the browser's proxy setting (on Windows the "Port" of "Manual proxy setup") names an address or port where titer does not listen | `ss -ltn` on the titer machine; the PAC file's answer | the setting or the `listen` line ([chapter 4](04-http-proxy.md)) |
| Chrome on Android loads a name that titer's dns listener denies, and titer logs no query of it | the mobile network is the default network: Wi-Fi not (yet) validated, so the mobile network kept up beside it answers the queries ([chapter 9](09-dns.md)); or an answer still in Chrome's cache | `adb shell dumpsys connectivity`: "Active default network" is not the Wi-Fi network, or not `IS_VALIDATED` | internet access for the Wi-Fi network, or the name denied on the proxy listener the phone uses ([chapter 4](04-http-proxy.md)) |
| a page loads although its name is denied, and no TCP line appears | HTTP/3 over QUIC, which titer does not see on a proxy listener | the browser's network log shows h3 | QUIC turned off by policy (`QuicAllowed`), or QUIC denied on a quic listener ([chapter 7](07-tproxy-quic.md)) |
| `508 Loop Detected` | the request passed this titer before: a `via` chain or a proxy setting that comes back to it | `refusing a request that has passed this titer before` in the log; `rule=0 loop` | the next proxy's rules, or the client's setting ([chapter 10](10-elite-chains.md)) |
| 502 Bad Gateway, 504 Gateway Timeout on plain HTTP (also inside a CONNECT tunnel, and passed on by a titer whose `via` it was) | the destination (or the `via` proxy) failed or did not answer within `connect_timeout` | `connect-failed`, `connect-timeout`, `resolve-failed`, `via-failed` | the destination, the DNS, `connect_timeout` |
| 400 Bad Request, 431 | a request titer cannot read, a head longer than `hello_max` | `bad-request`, `malformed-http` | the client; `hello_max` up to 64k for very long heads |
| 407 Proxy Authentication Required in a loop | a wrong or missing login on a listener with `proxy_users` | `auth-required` in the log; `titer -t` reads the file | the login, the file's line ([chapter 4](04-http-proxy.md)) |
| Firefox `SSL_ERROR_ACCESS_DENIED_ALERT`, Chrome `ERR_SSL_PROTOCOL_ERROR` | a `deny` of a TLS connection: titer answered the ClientHello with the alert `access_denied` (a transparent, sni or reverse listener; through a proxy only for `deny alert` and a rule that needs the hello) | the line has `denied` and the rule's number | intended ([chapter 11](11-rule-model.md#deny-and-what-each-client-sees)) |
| Chrome `ERR_TUNNEL_CONNECTION_FAILED`, Firefox "The proxy server is refusing connections" (`proxyConnectFailure`), curl "CONNECT tunnel failed, response 403" | a `deny` (or `deny close`) of the name asked for: titer answered the `CONNECT` 403 before any tunnel | the line has `unknown rule=N denied` | intended ([chapter 11](11-rule-model.md#deny-and-error-answers)) |
| Chrome `ERR_TUNNEL_CONNECTION_FAILED`, Firefox "Unable to connect" (`connectionFailure`) on an allowed HTTPS name through the proxy; curl "CONNECT tunnel failed, response 502" (or 504, 508) | the destination failed before the tunnel: titer answered the `CONNECT` 502 (a refused port, a name that does not resolve, a loop), 504 (no answer within `connect_timeout`) or 508 (a loop through `via`; Firefox then says "The proxy server is refusing connections"), with `Proxy-Status` naming the cause | `connect-failed`, `resolve-failed`, `connect-timeout`, `via-failed`; `curl -v -x` shows the `Proxy-Status` | the destination, DNS, `connect_timeout` |
| Firefox on Windows ignores policies set as registry values (none active) | values only in a subkey such as `Firefox\Proxy`, none in the key `Firefox` itself | the registry key `HKLM\SOFTWARE\Policies\Mozilla\Firefox` | a value there as well, such as `DisableAppUpdate` 1 |
| `gpupdate /force` on a domain member: "Windows could not resolve the computer name", and the GPO's proxy does not arrive | the machine does not find the domain controller (its DNS server is not one of the domain; after a change Windows keeps "no domain controller" for a while) | `nltest /dsgetdc:` and the domain's name (`ERROR_NO_SUCH_DOMAIN`); `gpresult /scope computer /h` | the domain controller as DNS server, `nltest /dsgetdc:DOMAIN /force`, then `gpupdate /force` |

**Programs, curl**

| Symptom | Cause | Check | Fix |
|---|---|---|---|
| curl `--socks4` or `--socks4a` fails, `auth-required` in the access log | a socks listener with `proxy_users`: SOCKS 4 has no password, titer answers reply 91 | the line's result | SOCKS5 with a login (`-x socks5h://user:password@HOST:1080`), or a socks listener without logins ([chapter 5](05-socks5.md)) |
| `curl: (35) Recv failure: Connection reset by peer` through a proxy | the tunnel was cut before TLS was up: `deny reset`; `(56)` is a reset after it, by the destination | the line's result | the rule or the destination |
| `curl: (35) ... SSL_ERROR_SYSCALL` | the TLS connection was closed before the handshake (`deny close`, `bad-hello`) | the line's result | as above |
| `curl: (7) Failed to connect` to the proxy | titer is not listening there (stopped, draining, another port) | `systemctl status titer`, `ss -ltn` | the service, the port |
| a program goes around titer | it ignores HTTPS_PROXY (or HTTP_PROXY) | no line for its connections | the program's own proxy setting, or a transparent listener ([chapter 6](06-transparent.md)) |
| a program retries for a long time | not titer's 403: a timeout or a 5xx of the server | the line's result and `ms=` | the server |

**titer itself**

| Symptom | Cause | Check | Fix |
|---|---|---|---|
| `titer: FILE:LINE: ...` at the start, the service does not start | an error in titer.conf or the rules | `titer -t -c /etc/titer/titer.conf` | the line it names |
| `not reloaded ..., the configuration and rules in use stay: ...` | an error in a changed file; the rules in use stay | `systemctl reload titer` fails with the reason | the file ([chapter 13](13-live-rules.md)) |
| `... Permission denied (titer.conf(5) landlock: outside the file system rules ...)` | a file in a directory new since the start | the path is outside the directories titer.conf named at the start | `systemctl restart titer` ([chapter 15](15-service.md)) |
| `... Permission denied` without the Landlock note | titer's user may not read the file or a directory on its way | `ls -l` of the path; `sudo -u titer cat FILE` | the file's mode or group ([chapter 15](15-service.md)) |
| `status=31/SYS`, `seccomp: system call N is not allowed` | a system call titer's filter misses (a defect) | `journalctl -k \| grep type=1326`; `ausyscall N` | a report with N and the architecture; `seccomp log` meanwhile ([chapter 15](15-service.md)) |
| `Watchdog timeout`, titer restarted | a worker stopped answering for 20 s | the journal before it | a report |
| `bind: Permission denied` for a port below 1024 | no CAP_NET_BIND_SERVICE | the unit's `AmbientCapabilities=`, the container's | the capability, or a higher port ([chapter 15](15-service.md), [chapter 19](19-containers-fleets.md)) |
| `'mark' needs CAP_NET_ADMIN, which titer does not have` | the first `mark` rule after a start without one | `grep CapEff /proc/$(cat /run/titer/titer.pid)/status` | the capability in a drop-in, a restart ([chapter 15](15-service.md)) |
| `open-file limit N is low for max_connections M` | the hard limit of descriptors | `ulimit -Hn` of the service | `LimitNOFILE=` in a drop-in, or a smaller `max_connections` |
| `accept: Too many open files`, `socket: Too many open files (... N more since the last one)` or the same with `pipe2:`; connections end with `error` | the descriptors ran out: more connections than the limit allows, or a client that opens many | `titer_connections_active` against `max_connections`; `ls /proc/$(cat /run/titer/titer.pid)/fd \| wc -l` as root | `LimitNOFILE=` in a drop-in, a smaller `max_connections`, `max_connections_per_client` ([chapter 15](15-service.md)) |
| `the new titer exited with status 1` after an upgrade | the new binary refuses the configuration | the lines before it | `titer -t` with the new binary ([chapter 16](16-upgrades.md)) |
| two titer processes for a long time | an upgrade's old process drains long connections | `ps`; `drain_timeout` | expected, or a shorter `drain_timeout` |
| connections refused before any rule, `titer_connections_refused_total{reason="limit"}` grows | `max_connections` or `max_connections_per_client` reached | `titerctl top clients` | the limits, or the client that holds them |
| `loop` for connections to titer's own address (with the rule that held; `rule=0` for a request refused by its `Via`) | a transparent redirect that catches titer's own traffic, or a client that names titer as its destination | `titer_connections_refused_total{reason="loop"}` | titer running as the user of its `user` directive (or titer), which `firewall yes` exempts; in a script of its own, the rule's exception for that user ([chapter 6](06-transparent.md)) |
| the service does not start; the journal shows `titer system apply` failed | the firewall of `firewall yes` could not be loaded: nft missing, a TPROXY module missing, a policy rule or routing table of another program in the way | `journalctl -u titer`; `titer system show -c /etc/titer/titer.conf`; `ip rule show` | nftables installed; another `firewall_mark` or `firewall_table` ([chapter 7](07-tproxy-quic.md)) |
| the service does not start: `titer system apply: ... is not root's or is writable by others; it sets firewall or forwarding directives` | `firewall`, `firewall_*` or `forwarding` in a titer.conf of titer's user or one others may write: root never builds the firewall from it | `ls -ld /etc/titer /etc/titer/titer.conf` | both root's and not writable by others (`chown root:titer`, `chmod go-w`), or the directives taken out ([chapter 15](15-service.md)) |
| the service does not start: `titer system apply: ... is a symbolic link in the directory ... not followed` | titer.conf is a symbolic link in a directory titer's user (or anyone but root) may write: root never follows it | `ls -ld /etc/titer /etc/titer/titer.conf` | the file itself in place of the link, or the directory root's and not writable by others |
| the service does not start: `titer system apply: ... it has 2 links (a hard link to a file elsewhere): not read` or `... is not a regular file: not opened` | titer.conf of titer's user is a hard link, a FIFO or a device: root opens only a regular file and reads a file it may not trust only with one name | `ls -l /etc/titer/titer.conf` | a regular file with one name |
| the service does not start: `titer system apply: ... the directory /srv of ... is not root's or is writable by others; it sets firewall ...` or `... /srv/conf is a symbolic link in the directory /srv ... not followed` | a directory above titer.conf (not only its own) is not root's or is writable by others, or holds a link there: its owner could swap the configuration's directory | `ls -ld / /srv /srv/conf` (each directory of the path) | every directory of the path root's and not writable by others, or titer.conf moved below such directories (/etc/titer) |
| transparent clients reach sites directly, no access-log line | the redirect is not loaded: `firewall no`, a titer started without its service, or the table removed by hand | `titerctl changes`; `nft list table inet titer` | `firewall yes` and `systemctl restart titer` ([chapter 6](06-transparent.md)) |
| after titer's removal, forwarding or a rule is still there | it was not made by titer (not in the journal), or changed by something else since (a sysctl titer set and another program changed is left) | `titerctl changes` before the removal | removed by hand; titer takes back only what it recorded ([chapter 15](15-service.md)) |
| `no-destination` for names a DNS blocklist answers with 0.0.0.0 | the name resolves to the unspecified address (titer's log: `the unspecified address is no destination ...`); connecting to it would reach titer's own machine | the resolver's answer | intended: no connection to it |
| a rule seems ignored | an earlier rule decides first, or the connection was opened before the change | `titer --match` with the connection's facts; `titerctl rules show` | the order of the rules ([chapter 11](11-rule-model.md)); `titerctl kill` for an open connection |
| a file change is not used | an error in it, or more than 320 watched names | `not reloaded` or `watched names` in the log | the error; fewer files ([chapter 13](13-live-rules.md)) |
| a network source keeps its old copy | Redis or the URL cannot be reached | `using the copy fetched last` in the log; `titer_rules` stays | the source ([chapter 12](12-host-lists.md)) |
| the service does not start: `titer system apply: ... the file belongs to root, its directory /etc/titer to titer: not read` | titer.conf is root's (or another user's) in a directory titer's user (or anyone but root) may write: root reads a file there only when the directory's owner owns it, since it may be a hard link to a file of root's | `ls -ld /etc/titer /etc/titer/titer.conf` | file and directory with one owner: both root's and not writable by others (`chown root:titer`), or both titer's ([chapter 18](18-control.md)) |

**Monitoring and control**

| Symptom | Cause | Check | Fix |
|---|---|---|---|
| Prometheus shows the target down with 401 | a wrong password, or `admin_users` changed | `curl -u prometheus:PASSWORD http://127.0.0.1:9180/metrics` | the password file ([chapter 17](17-monitoring.md)) |
| `titerctl: /run/titer/titer.sock: Permission denied (is titer running with admin_socket /run/titer/titer.sock?)` | not root nor titer's user | `id` | `sudo titerctl` ([chapter 18](18-control.md)) |
| the access log goes on in a rotated file | no reload after the rotation | the packaged logrotate file | `postrotate` reloads ([chapter 17](17-monitoring.md)) |
| deny events missing | the collector failed or was too slow | `titer_events_total{result="failed"}` | the collector ([chapter 17](17-monitoring.md)) |

