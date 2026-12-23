# 24. Tools

<!-- handbook: part V, kind reference -->

This chapter covers titer, titerctl, and the places of the nftables and key commands.

## What it lists

The options of titer, every titerctl command, and where the tested nftables commands and the command that makes a key are.

These commands are not repeated here: each is in the chapter that runs it in the lab, with its output.

| snippet | chapter |
|---|---|
| a key for `client_address hash` (`openssl rand -hex 16`) | [chapter 17](17-monitoring.md#files) |
| nftables: transparent redirect on a router and for this computer | [chapter 6, "Files"](06-transparent.md#files) |
| nftables and policy routing for TPROXY and QUIC | [chapter 7, "Files"](07-tproxy-quic.md#files) |
| nftables: marks and routing tables per uplink | [chapter 14](14-routing.md) |

## How it is made

The entries are those of the manual pages: the options from the OPTIONS section of man/titer.8, the commands from the COMMANDS section of man/titerctl.8. tests/doccheck.py holds both pages to the code: every option of src/main.c and src/ctl.c, every command of titerctl's help text.

## Entries

### titer

The options of titer(8):

`-c, --config file`

Configuration file; default /etc/titer/titer.conf.

`--no-system-changes`

An unprivileged configuration is used in a service without privileged network setup. Root execution and configurations that enable the firewall or forwarding are refused. The restriction applies to configuration checks, edits, reloads and binary upgrades.

`-t, --test`

The configuration and all rule files are read, the first error is reported with file and line, and titer exits.

`-m, --match facts`

Load the configuration and print the rule that would decide a connection with these facts, as

rule N (file:line): actions

or no rule matched: default allow\|deny when none does. For the listener fact naming a dns listener only the rules that name that listener decide; when none matches, the answer is no rule of dns listener NAME matched: forwarded to dns\_upstream. No traffic is involved. Facts are written like rule conditions: host NAME, client IP, dst IP, listener NAME, proto tls\|http\|quic\|udp, alpn P1,P2, ja4 FINGERPRINT, ech yes\|no, connect\_mismatch yes\|no, tls 1.0\|1.1\|1.2\|1.3, time DAY HH:MM. Facts left out: no hostname, client 192.0.2.1, no destination address (rules with dst do not match; a name is not looked up), no listener, proto tls, no ALPN, no JA4, ech no, connect\_mismatch no, TLS 1.3 (none for proto http), current local time. Example:

titer -m "host www.example.com client 10.0.0.5 time wed 10:00"

`-V, --version`

The version and the features this binary was built with are printed, and titer exits; a line build: follows with the release revision of its package and the commit the binary was built from, when the build knew them. A configuration that uses a feature the binary was built without is refused with the feature's name.

`--licences, --licenses`

Print titer's licence (the file LICENSE), an empty line and the third-party notices (the file THIRD-PARTY-NOTICES: the components the binaries and the handbook contain and their licence texts), and exit; exit status 1 when the output cannot be written. The texts are built into the binary, so a binary on its own (a static binary, a binary copied out of a package) carries them; the packages also install both files (see LICENCE).

`-h, --help`

Print a short usage text and exit.

### titerctl

The commands of titerctl(8). `titer ctl` takes the same options and commands (`titer ctl -s /run/titer/titer.sock conns`), for a titer without the titerctl link, such as the static binary:

`titerctl stats [N]`

Counters, upstreams and the N largest hosts and clients (default 20, at most 100000) as JSON, the same as GET /stats (which counts N above 1000 as 1000), rendered for this command.

`titerctl metrics`

The counters in the Prometheus text format, the same as GET /metrics (the 10000 host names with the most bytes), rendered for this command.

`titerctl top [hosts|clients] [N] [bytes|conns|denied]`

A table of the N largest rows (default: hosts, 20, ordered by bytes; conns orders them by connections, denied by denied connections): connections, denied connections, bytes up (from the client) and down. Needs account\_max above 0, and for clients also account\_clients yes. Clients are named as client\_address says.

`titerctl conns`

One line per open connection: ID LISTENER CLIENT DESTINATION HOST STATE up=N down=N age=Ns. STATE is hello, classify, connect, via or relay; on proxy and socks listeners also request, socks (the SOCKS5 or SOCKS 4 handshake), udp (a SOCKS5 UDP association; the destination is its relay address) and resolve; closing after a last answer (a refusal, 403, 407 or a TLS alert), while titer waits up to 1 s for the client to close. The destination is - while the hello is read. The flows of quic listeners are listed the same way, with proto=quic or proto=udp at the end of the line; their STATE is hello (the ClientHello is being read), resolve (an upstream name is being looked up), flow (relayed) or dropped (denied or refused: its datagrams are dropped until none came for hello\_timeout). Connections and flows share one sequence of IDs.

`titerctl kill ID`

Close that connection now, with a reset to both sides (access log result killed), or end that flow (the same result; a dropped flow was logged when it was decided).

`titerctl reload`

The configuration file and every rule source are read again, as on SIGHUP, and the result is waited for: reloaded when they are used, reloaded; changed but kept until titerctl upgrade: and the directives that only a new process applies when some of them changed, or exit status 1 and the reason when nothing changed (the configuration and rules in use stay). titer waits at most 10 seconds for the reload; when network sources are still being fetched then, the answer is the reload is still running after 10 s with exit status 1, and the result goes to titer's log.

`titerctl drain [DURATION]`

No more connections are accepted (the listening sockets are closed); titer exits when the open connections have ended, or after DURATION (e.g. 30s, 5m; without one, drain\_timeout of titer.conf(5), 30 s unless it is set), when the rest are closed (access log result drained). titer exits with status 0. A SIGTERM during the drain waits for it (see titer(8), SIGNALS).

`titerctl upgrade`

A binary upgrade, as on SIGUSR2 (see titer(8)): answered at once with upgrade started; the log has the outcome. From then on titerctl reaches the new process. A titer built without the upgrade feature answers with exit status 1 and says so.

`titerctl rules show`

Every rule in use, in order, as it was written: N ORIGIN:LINE: RULE. Control characters (a carriage return or a terminal escape in a comment of a rule from a network source) are shown as \\xHH.

`titerctl rules add RULE`

A rule is added ahead of all others, used at once by new connections. Added rules stay across reloads, until titer stops (at most 1000; a binary upgrade starts without them); their origin is titerctl. A rule that does not parse, or that the rules cannot be built with, is refused and nothing changes.

`titerctl rules del N`

The N-th rule added with rules add (as numbered in its origin, titerctl:N) is removed.

`titerctl lists`

Every host list of titer.conf: its source (a URL without its password), its format, and the entries added with list add.

`titerctl list add NAME PATTERN`

A host pattern (NAME, \*.NAME or .NAME, as in the plain list format) to the list NAME is added, used at once by new connections (rules with hostlist). Added entries stay across reloads, also when the list's own source changes, until titer stops (at most 10000; a binary upgrade starts without them). A list that titer.conf does not name, a pattern that is not one, or one added already is refused.

`titerctl list del NAME PATTERN`

A pattern added with list add is removed; entries of the list's own source are changed there.

`titerctl changes [--json]`

The system changes recorded in titer's journal /var/lib/titer-system/changes.json (the firewall and forwarding of titer system apply), read from the file without titer (titer system status; titer(8), SYSTEM CHANGES). Build feature firewall.

`titerctl undo`

Takes back every change of that journal as root (titer system undo): titer's nftables table and policy routing, forwarding to its earlier value. A running titer service gets them back at its next start or reload. Exit status 1 when a change stays.

`titerctl status`

titer's version.

`titerctl help`

The list of commands.
