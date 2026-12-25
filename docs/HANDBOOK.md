# titer handbook

The handbook is where the use of titer is described: each task chapter is a complete setup, with the files to paste, the client side, the checks with their expected output, what the logs show, troubleshooting and the way back. Overview chapters explain a model (the data path, the rules); the reference part lists every directive, rule word, metric, tool and limit.

Every task chapter has the same parts, in this order: what it does and when to use it; the diagram; what is needed (build features, privileges, OS); the files, ready to paste, with a table of the values to change; the client side; the checks with their expected output; the logs and Grafana; troubleshooting; how to undo it.

The blocks of the chapters are tested as they are written: configuration and rules by tests/doctest.py, the shell blocks marked `sh lab router`, `sh lab client` or `sh lab local` in network namespaces (on OpenBSD in routing domains, on FreeBSD in vnet jails) by tests/integ/test_handbook.py, which compares each check with the output printed after it, and the Kubernetes blocks of chapter 19 (`yaml kube`, `sh kube`) in a kind cluster by tests/integ/test_kube.py (TESTING.md). The reference chapters 21 to 25 hold the text of the man pages and the reference documents, and tests/doccheck.py fails when a directive, rule word, metric, titerctl command or limit is missing from the reference or from every task chapter. ADMIN.md, DEPLOYMENT.md, COOKBOOK.md and CONCEPTS.md list their sections with the chapter that holds each; MONITORING.md is the reference the chapters link to.

A separate guide:

## Part I. Getting started

- [1. What titer is](handbook/01-what-titer-is.md): what titer does in one picture, and which chapter serves which goal
- [2. Installation](handbook/02-install.md): packages, the static binary, the container image, a build from source and build features
- [3. The first proxy in five minutes](handbook/03-first-proxy.md): an HTTP proxy and a browser, the access log, `titer -t` and `--match`

## Part II. Ways to put titer in the path

- [4. HTTP proxy](handbook/04-http-proxy.md): the explicit proxy: browsers, curl, a PAC file, programs that read HTTPS_PROXY
- [5. SOCKS5](handbook/05-socks5.md): SOCKS5 with and without logins, SOCKS UDP
- [6. Transparent proxying](handbook/06-transparent.md): on a router (nftables) and for this computer (owner match)
- [7. TPROXY and QUIC](handbook/07-tproxy-quic.md): real client addresses, QUIC and HTTP/3
- [8. sni and reverse listeners](handbook/08-sni-reverse.md): an sni listener, a reverse proxy for several sites, PROXY protocol to backends
- [9. DNS listener](handbook/09-dns.md): blocking without firewall rules
- [10. Elite listeners, chains and header privacy](handbook/10-elite-chains.md): listeners that leave no proxy trace, chains of proxies (`via`), header privacy

## Part III. Deciding: rules in depth

- [11. The rule model](handbook/11-rule-model.md): evaluation order, every condition and action with an example, the `deny` modes and what each client sees, the `--match` workflow
- [12. Host lists and blocklists](handbook/12-host-lists.md): formats and sources (files, directories, HTTP, Redis, Riak), a fleet
- [13. Changing rules live](handbook/13-live-rules.md): reload, inotify, `titerctl rules add`, what open connections keep
- [14. Routing by domain](handbook/14-routing.md): marks, dev, bind, the classifier, upstream lists, load balancing, health checks, rate limits

## Part IV. Operating

- [15. Running as a service](handbook/15-service.md): systemd, an unprivileged user, capabilities, seccomp, Landlock
- [16. Upgrades and reloads without drops](handbook/16-upgrades.md): binary upgrades, reloads, drain
- [17. Monitoring](handbook/17-monitoring.md): /metrics, /stats, the Grafana dashboard, alerts
- [18. Control: titerctl and the admin HTTP endpoint](handbook/18-control.md): every titerctl command and the admin HTTP endpoint
- [19. Containers, Kubernetes, OpenWrt and fleets](handbook/19-containers-fleets.md): sidecar and gateway patterns, OpenWrt, many titers from one source
- [20. Troubleshooting](handbook/20-troubleshooting.md): a symptom index: symptom, cause, the check that confirms it, the fix

## Part V. Reference

- [21. Directives](handbook/21-directives.md): every directive of titer.conf
- [22. Rule grammar](handbook/22-rule-grammar.md): the grammar of rules, every condition and action word, the facts of `--match`
- [23. Metrics and record fields](handbook/23-metrics-fields.md): every metric and /stats field, every access-log field
- [24. Tools](handbook/24-tools.md): titer, titerctl, the scripts of tools/ for operators, nftables and key commands
- [25. Glossary and limits](handbook/25-glossary-limits.md): the terms of the handbook, and every limit with its value

