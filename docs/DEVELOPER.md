# titer developer guide

## Building

titer links only libc. GNU make, gcc or clang.

```
make            # ./titer
make test       # unit tests (tests/unit/test_*.c, one binary each)
make gate       # everything a release must pass, see below
```

`titerctl` is no program of its own: it is the titer binary started under that name (`src/main.c` compares the base name of `argv[0]` with `titerctl` and hands over to `ctl_main` of `src/ctl.c`, the client of the control socket; build feature `admin`). The packages and `make install` install it as a link; in a source tree the link is made by hand, and the control socket is taken from the `admin_socket` line of the configuration (`-c`) or named with `-s` (default /run/titer/titer.sock):

```
ln -sf titer titerctl
./titerctl -c examples/forward.conf stats
```

Variables: `CC`, `CFLAGS` (default `-O2 -g`), `LDFLAGS`, `WERROR=-Werror`, `PREFIX`, `DESTDIR`. `SMALL=1` replaces `CFLAGS` with the size profile (`-Os -flto=auto`, no unwind tables, `-ffunction-sections -fdata-sections`) and links with `--gc-sections`; nothing in titer unwinds the stack, so the tables are dead weight. `make sizes` builds the three presets this way in `build/size-*`, strips them to `build/titer-PRESET`, runs the feature test with each and the explicit proxy lab test with the forward one. Hardening flags (`HARDEN`, `HARDEN_LD`) are always added: stack protector, stack-clash protection, PIE, `_FORTIFY_SOURCE=3`, full RELRO, non-executable stack. `OBJDIR` (objects), `BIN` (the binary) and `TESTDIR` (unit test binaries, default `build/test`) let several builds live side by side. On targets without lock-free 8-byte atomics (32-bit mips) `-latomic` is added to the link line (`LDLIBS`) with `--as-needed`; the compiler is probed once per `make` run, and only when something is linked.

### Packages

`make rpm`, `make deb` and `make apk` build the distribution packages (binary packages only: `rpmbuild -bb`, `dpkg-buildpackage -b`, `abuild -r`; the tarball of `make dist` is their input), `make container` the container image, `make openwrt` the OpenWrt packages (with the OpenWrt SDK images); `make docker-test`, `make container-test` and `make openwrt-test` (OpenWrt booted in qemu) build and test them (docs/INSTALL.md "Building the packages"). The files: packaging/titer.spec (with packaging/titer.rpmlintrc), debian/, packaging/alpine (APKBUILD and the install scripts), packaging/openrc, packaging/container, packaging/openwrt (the feed: net/titer/Makefile, the procd script, the UCI file and one titer.conf per variant), packaging/etc (the shipped titer.conf and rules.conf), packaging/logrotate, packaging/systemd. `make install-package` installs everything a package contains; the spec and debian/rules call it with the distribution's paths. debian/rules then moves the guides (`docs/`) into the binary package `titer-doc` (Architecture: all); the RPM keeps them in `titer`, Alpine's APKBUILD splits them off into its own `titer-doc` with the man pages.

The package `titer-monitoring` (docs/INSTALL.md "titer-monitoring") is made from packaging/monitoring/package (the command titer-monitoring, its configuration, the units, the sysusers file, the OpenRC scripts), the alert rules packaging/monitoring/alerts.yml and the dashboard packaging/monitoring/grafana/dashboards/titer.json; `make install-monitoring` with `install-monitoring-systemd` or `install-monitoring-openrc` installs it and rewrites the paths to `SBINDIR`, `SYSCONFDIR` and `PREFIX`. debian/control declares it Architecture all (debian/titer-monitoring.postinst makes the user and try-restarts the services on an upgrade, its prerm runs `titer-monitoring remove-login` and stops the services on removal, since `dh_installsystemd --no-start` adds neither), the spec builds it as the noarch subpackage of `titer` (`%systemd_postun_with_restart`, `remove-login` in `%preun` on erase), the APKBUILD as the subpackage `titer-monitoring:monitoring:noarch` before `titer-openrc`, which would otherwise take its OpenRC scripts (post-upgrade: `rc-service --ifstarted ... restart`; pre-deinstall: `remove-login`, stop).

### Packages for arm64

The debs are built for arm64 in the `arm64v8/` images of the same distributions (`arm64v8/debian:13` ...), run with `docker --platform linux/arm64` under qemu-user on the x86_64 host: the same packaging/container-build.sh, `make test` included, then packaging/test-installed.sh under systemd in a second arm64 container (`PLATFORM=linux/arm64 packaging/docker-test.sh arm64v8/debian:13`; `JOBS=N` for parallel compilation, `REUSE=1` tests the packages of the previous build again). The build gets `TITER_TEST_EMULATED=1`. The install test of an arm64 image passes its package checks; titer.service does not start under qemu-user (no seccomp there), so the service's checks fail; a real arm64 machine runs the rest. The aarch64 apks come the same way from `arm64v8/alpine:latest` (`PLATFORM=linux/arm64 packaging/docker-test.sh arm64v8/alpine:latest`, `JOBS=N` for abuild's `make -jN`; docker-test.sh runs an image named `alpine*` or `NAMESPACE/alpine*` under OpenRC). Under OpenRC the service starts there and every check passes; where `/proc/PID/exe` names `/usr/bin/qemu-aarch64`, the switch checks look for the installed `/usr/sbin/titer` (its inode, not deleted) in /proc/PID/maps. The same packages pass packaging/test-installed-openrc.sh in full in an `alpine:latest` container on an aarch64 board (docs/INSTALL.md "Package tests"). The `arm64v8/` names keep the host's `debian:13` and `ubuntu:*` tags on amd64 (Docker's image store holds one platform per tag). A container of another architecture needs a binfmt entry with the F flag, whose interpreter the kernel opens at registration; the entries of Ubuntu's and Debian's `qemu-user-binfmt` (flags `PO`) name an interpreter path inside each container and do not work there. packaging/qemu-binfmt.sh registers `qemu-aarch64-F` (the static `qemu-aarch64-static` of Debian 13's `qemu-user-static`, from a privileged `debian:13` container), beside the distribution's entry and matched before it, until the next boot, and checks that an arm64 container runs. The cross toolchains (dpkg-buildpackage `-a arm64`) were not taken: the build dependencies would have to be installable for both architectures (`systemd`, `python3-yaml` for the documentation tests) and the tests would run under qemu-user anyway. `make test` passes with the distributions' flags (`-flto`, `_FORTIFY_SOURCE=3`): the test binaries that use `--wrap` link with `-fno-lto` when the objects are fat LTO objects (`WRAP_LD`), and the tests that depend on the environment (seccomp filters of a container, capabilities of root in a container) count from what is there or say what they leave out. They pass with musl too (Alpine): texts of the C library's `strerror` are taken from it (musl says "Address in use"), and a documentation example that needs a program Alpine does not have (`systemd-analyze`) is marked `sh doctest needs=PROGRAM` and counted as skipped there.

### Cross builds

`make cross` (packaging/cross-build.sh) builds titer statically against musl for the architectures it is run on, `CROSS_ARCHS` (default `x86_64 aarch64 armv7 mipsel mips`; one: `make cross CROSS_ARCHS=mips`), with `-Werror` and the C toolchains (gcc 13, musl 1.2.5) of the OpenWrt 24.10 SDK images: x86-64, mediatek-filogic (aarch64, `-mcpu=cortex-a53`), bcm53xx-generic (armv7, Cortex-A9, soft float), ramips-mt7621 (mipsel 24Kc) and ath79-generic (mips 24Kc). The SDK's own armv7 toolchain (armsr-armv7) is not used: its C library is built with NEON. Each architecture is built in a container into `build/cross/ARCH`, mounted at the same path as on the host, so the unit tests, linked dynamically (`TEST_LDFLAGS`) against the toolchain's musl loader copied to `build/cross/ARCH/root/lib`, run on the host: natively on x86_64, else through binfmt with `QEMU_CPU` set to the oldest processor meant (cortex-a53, cortex-a9, 24Kc). Checked: titer is static, the armv7 disassembly holds no VFP or NEON instruction, `titer -V`, `titer -t` on `examples/titer.conf`, the feature test and the unit tests of the features built (the Makefile's `TESTS`, as `make test` runs them; each bounded by `CROSS_TEST_TIMEOUT`, default 600 s; logs in `build/cross/ARCH`). The stripped binaries `build/release/titer-VERSION-linux-ARCH` and `build/release/SHA256SUMS` are the release files. Needs Docker and qemu-user with binfmt (Debian/Ubuntu: `qemu-user-binfmt` or `qemu-user-static`; the entry `qemu-NAME` or `qemu-NAME-SUFFIX`, enabled); exit 77 without them. The unit tests cannot link statically: test_files defines its own `fileno`.

`make cross-glibc` runs the same checks with the glibc cross compilers of Debian and Ubuntu (`gcc-TARGET`), dynamically linked into `build/cross-TARGET`, for each target of `CROSS_TARGETS` whose compiler is installed (default `aarch64-linux-gnu arm-linux-gnueabihf mipsel-linux-gnu mips-linux-gnu`); `QEMU_LD_PREFIX=/usr/TARGET` points qemu at the target's C library. `i686-linux-gnu` can be added: it is the one target where `uint64_t` is only 4-aligned. Targets without a compiler are skipped; with none at all the target exits 77.

packaging/board-smoke.sh runs a release binary on a real board, as an unprivileged user, in a temporary directory (`sh board-smoke.sh ./titer-VERSION-linux-ARCH`; it needs curl): `titer -V` and `-t`, the seccomp filter in place, requests through the HTTP proxy (plain and CONNECT) and through the socks listener with SOCKS5, SOCKS 4 and 4a (to the admin endpoint of a second titer), a denied host (403, and closed through SOCKS5), the access log, `titerctl stats`, a reload by SIGHUP with a new rule in force and the same process, the resident memory, and a stop by SIGTERM; nothing is left running. It was run on two aarch64 boards (one also with the armv7 binary in 32-bit compatibility mode, both with the seccomp filter). seccomp cannot be installed under qemu-user, so test_seccomp checks only its BPF program there; Landlock and user namespaces are skipped the same way. On the host, test_seccomp also looks for the trapped call's audit record (type 1326, `code=0x30000`) in `journalctl -k`, waiting up to 5 s; it prints why and does not judge it when the journal is not readable, auditd runs, `trap` is not in `/proc/sys/kernel/seccomp/actions_logged`, or kauditd's printk rate limit dropped lines.

### Build-time features

`make FEATURES=full` (the default), `make FEATURES=minimal`, `make FEATURES=forward` (`httpproxy headers lists via`: an explicit HTTP proxy with header privacy, host lists and upstream chaining), or a list such as `make FEATURES="lists via account admin"`; a list may name a preset (`make FEATURES="forward quic"`). `titer -V` prints what was built. The core is always there: transparent, TPROXY and reverse listeners, the relay, rules with host, client, listener, protocol, ALPN, ECH, TLS version and time conditions, allow, deny, bind, dev, mark and a single upstream, limits, timeouts, the access log, rule files watched and reloaded.

| feature | what it adds | files | needs |
|---|---|---|---|
| `ja4` | the `ja4` condition (TLS fingerprints) | ja4.c, vendor/sha256.c | |
| `lists` | `list`, `hostlist` | hostset.c | |
| `netsrc` | rules and lists from `redis://` and `riak://`, `source_*`, `redis_channel` | fetch.c | |
| `classifier` | `classifier`, `bind classifier` | classify.c | |
| `balance` | several upstreams, `lb`, `health_*` | lb.c, health.c | |
| `via` | `via socks5://`, `via http://` | chain.c | |
| `ratelimit` | `ratelimit` | ratelimit.c | |
| `proxyproto` | `proxy_protocol` (listen option and action) | proxyproto.c | |
| `account` | `account_max`, `account_interval`, `account_clients` | account.c | |
| `admin` | `admin`, `admin_socket`, titerctl | admin.c, metrics.c, ctl.c | account |
| `events` | `events`, `account_redis` | events.c | netsrc |
| `httpproxy` | `listen ... proxy`, `proxy_users`, `open_proxy`, `connect_mismatch` | httpproxy.c | headers (the one-request framing of absolute-form requests) |
| `socks` | `listen ... socks`, `proxy_users`, `open_proxy`, `connect_mismatch` | socks.c | |
| `headers` | the rule actions `header` and `response` (header privacy for plain HTTP) | headers.c | |
| `upgrade` | binary upgrade (SIGUSR2, `titerctl upgrade`), `upgrade_timeout`; without it a titer started by an upgrading one refuses to take over | upgrade.c | |
| `dns` | `listen ... dns`, `dns_upstream`, `dns_access_log` | dns.c | |
| `quic` | `listen ... quic` (QUIC and UDP flows by TPROXY) and the QUIC client Initial reader | quic.c, quicrelay.c, vendor/aes128.c, vendor/gcm.c, vendor/hkdf.c, vendor/sha256.c | |
| `firewall` | the system changes and their journal: `firewall`, `firewall_interfaces`, `firewall_ports`, `firewall_quic_ports`, `firewall_mark`, `firewall_table`, `forwarding`, `titer system`, `titerctl changes`, `titerctl undo` ("System changes" below); without it `titer system apply`, `undo` and `status` do nothing and exit 0, so that the packaged units and package scripts run with any build | syschange.c, json.c | |

How it works: the Makefile builds the files of the features it was given and, for each one left out, `src/off/NAME.c`, which has stand-ins for the functions the core calls. It passes `-DFEAT_name=0/1` (`src/feature.h`). Code tests those with a plain `if`, never `#if`, so every build compiles all the code, and the compiler leaves out what can only run for an absent feature. The configuration and rule parsers refuse the words of an absent feature: `'via': this titer was built without via (make FEATURES=...)`. A changed feature set rebuilds everything (a stamp file in `build/`).

Adding an optional feature: put its code in files of its own, add it to `FULL_FEATURES` and `files_NAME` in the Makefile, write `src/off/NAME.c`, refuse its words in `config.c` and `rules.c` (the tables there), guard its uses in the core with `FEAT_NAME`, add a case to `tests/cli/test_features.sh`, and list the unit tests that need it (`needs_test_...`). `make features-matrix` then builds it alone and every other feature without it. What the two explicit proxies share (logins in `users.c`, the resolver, the target and tunnel code in `proxy.c`) is guarded with `FEAT_explicit` (either of them); `make features-labs` runs each one's lab test with a titer that has only it (httpproxy with headers, which it needs: an absolute-form request goes through the one-request framing of `header` rules; `make FEATURES=httpproxy` is refused with "feature httpproxy needs headers").

| target | what it does |
|---|---|
| `make test` | builds `titer` and every unit test, runs them |
| `make asan` | unit tests under AddressSanitizer + UndefinedBehaviorSanitizer |
| `make tsan` | unit tests under ThreadSanitizer (ASLR disabled through `setarch -R`) |
| `make valgrind` | unit tests under valgrind memcheck, leaks are errors |
| `make integ` | integration tests in unprivileged network namespaces (`make integ-quick`: smaller, ~80 s; `make integ-balance`: upstream lists, health, via and rate limits only, ~22 s; `make integ-admin`: admin endpoint, titerctl, events, accounting, ~8 s; `make integ-hardening`: `user` and the capabilities kept, systemd notifications, socket activation and binary upgrades, ~55 s; `make integ-upgrade`: binary upgrades only, ~35 s; `make integ-dns`: the dns listener with dig, ~20 s; `make integ-quic`: the quic listener with aioquic and Chrome, ~60 s (aioquic from `TITER_AIOQUIC_PYTHON`, default `~/.cache/titer/venv/bin/python`: `python3 -m venv ~/.cache/titer/venv && ~/.cache/titer/venv/bin/pip install aioquic`; skipped without it); `make integ-systemd`: the shipped units under the user's own systemd, ~10 s, skipped without one) |
| `make integ-kube` | handbook chapter 19 in a local kind cluster (tests/integ/test_kube.py; opt-in, needs docker, kind and kubectl) |
| `make monitoring-up`, `make monitoring-down` | Prometheus (127.0.0.1:9090) and Grafana (127.0.0.1:3000) with the titer dashboard and alert rules, in Docker (packaging/monitoring); needs the demo's login |
| `make monitoring-tools`, `make integ-dashboard` | the Prometheus and Grafana binaries of the pinned images into `~/.cache/titer/monitoring`; the dashboard test with them (tests/integ/test_dashboard.py) |
| `make mutate` | mutation testing of `src/` (see docs/TESTING.md) |
| `make static` | statically linked binary |
| `make dist` | `build/titer-<version>.tar.gz` from the tracked files |
| `make servers-images`, `make integ-servers` | the pinned Redis image and Riak KV 2.2.3 built with leveldb (tests/integ/servers/riak.Dockerfile, `titer-test-riak:2.2.3`); the tests of the sources, events, accounting, `proxy_users` and `proxy_user_features` against those real servers (tests/integ/test_servers.py, tests/integ/test_proxy_users_net.py) |
| `make integ-handbook` | the `sh lab` blocks of the handbook's chapters (docs/handbook/NN-*.md) run as written in the lab, each chapter from a clean machine (tests/integ/test_handbook.py, about 2 minutes with Chrome and Firefox; `TITER_HANDBOOK=04,14` for some chapters only) |
| `make demo-update` | the demo on the committed tree: HEAD exported with `git archive`, built with the default features into build/demo-src, checked with `titer -t` against the demo's configuration, installed as `~/.local/lib/titer-demo/titer` (`DEMO_TITER`) by rename, and the service restarted |

### Continuous integration and releases

The repository on github.com is built, tested and published by the workflows of `.github/workflows`. The scripts they run are in `.github/scripts`, each with its usage and exit statuses in its header.

| Workflow | Started by | What it does |
|---|---|---|
| `ci.yml` | every push to a branch, every pull request | in a container of Debian 13, Ubuntu 24.04, Ubuntu 26.04, Fedora and Alpine, each with gcc and with clang (and Debian 13 with gcc on an arm64 runner): the build, `.github/scripts/version.sh` (the version is the same in every file that states it), `make check` and `make gate`. The tests run as the user `ci`, who has no privileges and owns the tree, with `TITER_TEST_NO_TIMING=1` (the timing comparison is reported, not judged, on shared machines) |
| `packages.yml` | `latest.yml` and `release.yml` | the source tarball (`make dist` with the commit's time as `SOURCE_DATE_EPOCH`), the source RPM (`.copr/Makefile`), and the deb (Debian 13), the rpm (Fedora) and the apk (Alpine) for x86-64 and arm64, each built, tested and linted by packaging/container-build.sh in a clean container on a runner of its architecture; the debug packages of the deb and the rpm are checked there by packaging/check-debug.sh. Nothing is published |
| `latest.yml` | every push to `main` | the packages of that commit, with its snapshot version (below), as the one pre-release "latest build" under the tag `latest`: the tag is moved to the commit, the new files are uploaded over those of the same name, the files of the commit before are deleted and the notes name the commit. The release is made on the first run only and edited after it, so that it is never missing and the watchers of the repository's releases are not notified per push. The files are not signed. A run whose commit is no longer the head of `main` publishes nothing |
| `release.yml` | a tag `vX.Y.Z` | the release described below |

The rules every workflow keeps are checked by tests/workflows_check.py (run by tests/cli/test_ci.sh in `make check`): the token of a run reads the repository and nothing else unless a job says so, every action is pinned by a full commit id, a checkout leaves no credentials in the work tree, no expression stands inside a script, a secret is read only by a job of the environment `release`, and every job has a time limit. Dependabot (`.github/dependabot.yml`) proposes newer commits of the actions weekly. A copy of the repository on another forge that reads the same files runs none of the jobs (`github.server_url`).

**The files of a release.** `.github/scripts/pick.sh` takes them from each package build and `.github/scripts/assets.sh` gathers them (two different files of one name stop the run):

| File | From |
|---|---|
| `titer-X.Y.Z.tar.gz`, `titer-X.Y.Z-1.fcN.src.rpm` | `make dist`, `make -f .copr/Makefile srpm` |
| `titer_X.Y.Z_ARCH.deb`, `titer-dbgsym_X.Y.Z_ARCH.deb`, `titer-doc_X.Y.Z_all.deb`, `titer-monitoring_X.Y.Z_all.deb` | Debian 13, amd64 and arm64; the deb needs libc6 2.38 or later and installs on Ubuntu 24.04 as well |
| `titer-X.Y.Z-1.fcN.ARCH.rpm`, `titer-debuginfo-...`, `titer-debugsource-...`, `titer-monitoring-X.Y.Z-1.fcN.noarch.rpm` | Fedora, x86_64 and aarch64 |
| `titer-X.Y.Z-r0.ARCH.apk`, `titer-doc-...`, `titer-openrc-...`, `titer-monitoring-X.Y.Z-r0.noarch.apk` | Alpine, x86_64 and aarch64. The architecture is added to the file name here (an apk file has none in its name). The files are signed with a key that exists for one build only, so they are installed with `apk add --allow-untrusted` |
| `SHA256SUMS`, and in a release `SHA256SUMS.asc` and `titer-X.Y.Z.spdx.json` | the SHA-256 of every file; its detached OpenPGP signature; the SPDX 2.3 document of `.github/scripts/sbom.py` (the source, the third-party components it contains, every file with its checksum) |

The packages without an architecture are taken from the x86-64 builds.

**Snapshot versions.** The packages of `latest.yml` are built with the input `snapshot` of `packages.yml`: `.github/scripts/snapshot.sh DATE SHA` first gives the packaging files the version of the commit, which sorts below the release of the tree's version (so that the release replaces a snapshot as an upgrade) and names other files than the release: debian/changelog `X.Y.Z~gitDATE.SHA`, the spec's `Release` `0.DATEgitSHA` (the package `X.Y.Z-0.DATEgitSHA`), the APKBUILD's `pkgver` `X.Y.Z_preDATE` (apk versions hold digits only after a suffix, and `_git` would sort above the release). DATE is the commit's day (UTC), SHA the first seven digits of its id; src/titer.h keeps `X.Y.Z`. The tarball is named by the deb's version. `.github/scripts/assets.sh` publishes `~` as `-` (GitHub changes other characters of an asset's name), and stops on any other character outside letters, digits, `.`, `_` and `-`. A release builds the tree's version unchanged.

**A release.** The OpenPGP release key is `162CB4139CC7C77F0130CA89A29435275BEECF2B` (the fingerprint of its primary key). The steps:

1. The version is changed in src/titer.h (`TITER_VERSION`), packaging/titer.spec (`Version` and a `%changelog` entry), packaging/alpine/APKBUILD (`pkgver`) and debian/changelog (a new first entry), and CHANGELOG.md gets the section `## X.Y.Z`, whose text becomes the release notes. `sh .github/scripts/version.sh vX.Y.Z` prints the version once all of them agree.
2. The commit is merged to `main`, and its run of `ci.yml` passes.
3. That commit is tagged and the tag is pushed: `git tag -s vX.Y.Z` and `git push origin vX.Y.Z`.
4. The job `version` of `release.yml` refuses a tag that is not `v` and the version of the tree, a tree whose files disagree, a changelog without the section and a commit that is not on `main`; nothing is built then.
5. The job `release` waits for the approval of the environment `release`. It writes `SHA256SUMS`, signs it with the release key (`.github/scripts/key.sh` refuses any other key, and a key that carries the secret part of its primary key), writes the SPDX document, attests the build provenance and the SPDX document of every file (`actions/attest`) and makes the GitHub release with all files.
6. The job `ppa` (only with the variable `PPA_TARGET`) makes a source package per Ubuntu series with `.github/scripts/ppa.sh` (version `X.Y.Z~SERIESn`), signs each with the release key (`debsign`) and uploads it (`dput`); Launchpad builds the binary packages. The job `copr` (only with the secret `COPR_CONFIG`) builds the source RPM in the COPR project with `copr-cli build`. Both wait for the approval of the environment too.

A failed run is repeated from the Actions page ("Re-run failed jobs"); a version tag is never moved to another commit. A second upload of one version to a PPA series needs the next `PPA_REVISION`.

**Settings of the repository.** The environment `release` is made under Settings, Environments, with the owner as required reviewer and with `v*` as the only deployment tag, and holds the secrets:

| Name | Kind | Value |
|---|---|---|
| `RELEASE_SIGNING_KEY` | secret of the environment `release` | the armored export of the signing subkey of the release key, without a passphrase (below) |
| `COPR_CONFIG` | secret of the environment `release`, optional | the API configuration of the COPR account (the text that https://copr.fedorainfracloud.org/api/ shows, the content of `~/.config/copr`); without it the job `copr` builds nothing. Its token ends after 180 days and is then stored again |
| `PPA_TARGET` | variable, optional | `ppa:tumanyan/titer`; without it the job `ppa` is skipped |
| `PPA_SERIES` | variable, optional | the Ubuntu series, `noble resolute` by default |
| `PPA_REVISION` | variable, optional | n of the version `X.Y.Z~SERIESn`, 1 by default |
| `COPR_PROJECT` | variable, optional | `atumanyan/titer` by default |

Under Settings, Actions, General the default permissions of the workflow token are "Read repository contents", and `main` is a protected branch whose required status checks are the jobs of `ci.yml`. Under Settings, Code security, "Private vulnerability reporting" is enabled: SECURITY.md and the issue forms send reporters to that form, which answers 404 to everyone but the maintainers without it. A tag ruleset (Settings, Rules, Rulesets) restricts the creation, update and deletion of the tags `v*` to the administrators of the repository: the workflow file of a tagged commit is the one that runs, so a version tag pushed by anyone else could run an altered `release.yml`, with the approval of the environment as the only barrier. The tag `latest` is left out of the ruleset, since `latest.yml` moves it with the workflow token, which the ruleset would refuse.

**The signing subkey.** The primary key never leaves the machine of its owner. The secret holds a subkey that can only sign, made and exported once (GnuPG 2.4):

1. `gpg --quick-add-key 162CB4139CC7C77F0130CA89A29435275BEECF2B ed25519 sign 2y` adds the subkey; `gpg --list-secret-keys --with-subkey-fingerprint 162CB4139CC7C77F0130CA89A29435275BEECF2B` shows the fingerprint of the new key (the `ssb` line with `[S]`), SUBKEY below.
2. `gpg --armor --export-secret-subkeys SUBKEY! > subkey.asc` writes that subkey alone (the `!` keeps every other subkey out), still under the passphrase of the key.
3. The passphrase is taken off in a keyring made for it: `export GNUPGHOME=$(mktemp -d)`, `gpg --import subkey.asc` (the passphrase is asked for), then `gpg --passwd 162CB4139CC7C77F0130CA89A29435275BEECF2B` with the old passphrase, an empty new one and the confirmation that no protection is wanted. gpg ends this with `error changing passphrase: No secret key`, which names the primary key (its secret part is not in this keyring); the subkey has no passphrase after it.
4. `gpg --armor --export-secret-subkeys 162CB4139CC7C77F0130CA89A29435275BEECF2B > release-signing-key.asc` is the value of `RELEASE_SIGNING_KEY`. It is checked before it is stored: `RELEASE_SIGNING_KEY="$(cat release-signing-key.asc)" GNUPGHOME=$(mktemp -d) sh .github/scripts/key.sh` prints the fingerprint of the release key and makes a signature.
5. The secret is stored (`gh secret set RELEASE_SIGNING_KEY --env release < release-signing-key.asc`), the two files and the two keyrings are deleted, and `unset GNUPGHOME` returns to the owner's keyring.
6. The public key with its new subkey is published where the old one is: `gpg --keyserver keyserver.ubuntu.com --send-keys 162CB4139CC7C77F0130CA89A29435275BEECF2B` (Launchpad checks the uploads of a PPA against it) and keys.openpgp.org. A signature of the subkey verifies only with a public key that holds it.

A subkey that is lost or ends is revoked with `gpg --edit-key` (`key N`, `revkey`), the public key is published again, and the steps above make the next one.

**Checking a release.** docs/INSTALL.md "Getting the packages" describes it for users. With the public key imported, `gpg --verify SHA256SUMS.asc SHA256SUMS` proves the list and `sha256sum -c --ignore-missing SHA256SUMS` the downloaded files against it. `gh attestation verify FILE --repo arthurtumanyan/titer` proves that a file was built by the workflow of this repository from the tagged commit.

**COPR from the repository.** A COPR package of source type "SCM" with the SRPM build method "make srpm" builds from a clone: COPR runs `make -f .copr/Makefile srpm outdir=DIR`, which packs the tree with `make dist` and writes the source RPM of packaging/titer.spec.

**Local checks.** `actionlint` (with `shellcheck`) reads the workflows. The steps of a job are plain shell: the package builds are `packaging/container-build.sh` in the image of the job, as in "Packages" above, and `sh .github/scripts/ppa.sh build/titer-X.Y.Z.tar.gz build/ppa noble` makes an unsigned source package where devscripts and debhelper are installed.

## The handbook

docs/HANDBOOK.md is the index of the handbook, docs/handbook/NN-*.md its chapters (one file each, numbered as the index lists them, under the part it names). The first lines of a chapter are its title `# N. Title`, as the index gives it, and a line `<!-- handbook: part P, kind K -->`; the `##` headings are the fixed parts of the kind:

| kind | parts, in this order |
|---|---|
| task | What it does and when to use it; Diagram; What is needed; Files; Client side; Checks; Logs and Grafana; Troubleshooting; Undo |
| overview (chapters 1 and 11) | What it covers; Diagram; In detail; Where to go next |
| index (chapter 20) | How the index is used; Symptoms |
| reference (chapters 21 to 25) | What it lists; How it is made; Entries |

The blocks of a chapter are typed as in the other documents (tests/doctest.py: `titer-conf`, `titer-conf-part`, `titer-rules`, `titer-check`, `titer-list NAME` and `sh doctest`); a shell block run in the lab is `sh lab router`, `sh lab client` or `sh lab local` (with `needs=FEATURE[,...]` where it needs a build feature), and a plain block right after it is its expected output (tests/integ/test_handbook.py; TESTING.md). Diagrams are the files docs/img/NAME.svg; a chapter shows one as an image of `../img/NAME.svg` whose alt text says in words what it shows.

tests/doccheck.py (by tests/handbook_check.py) checks the index and the chapters' titles, parts and kinds; every link and anchor of the index and the chapters (anchors as both Python-Markdown and the forge make them); alt text for every image of the documentation; and the coverage: every directive (src/config.c), rule word (src/rules.c), metric, titerctl command and limit (the table "Limits and their reasons" of ARCHITECTURE.md) is in the reference chapter of its kind and in at least one other chapter (in code, as `covers()` reads it: a directive starting a line of a typed block or a code span with its arguments, or a span of its own when its name has a `_`; a rule word in a line or span with `->`, or starting a span of several words; a titerctl command after `titerctl` or as a span of its own; a metric as a word anywhere in code; never as part of a path such as /dev/null or /metrics; a limit on a line that gives its value), unless docs/handbook/reference-only.txt lists it with a reason; no part is still the placeholder `*Not written yet*`; every task chapter of Part II has an `sh lab` block. Every gap is a doccheck problem: a feature adds its directive, rule word, metric or command to a task chapter (in code, with a check where the lab can run it) and to its source of the reference (the man page, MONITORING.md, ARCHITECTURE.md), whose text the reference chapter holds.

The reference chapters 21 to 25 hold the text of their sources (the rest of each chapter is written by hand): the directives (chapter 21) from the DIRECTIVES section of man/titer.conf.5, with whether src/live.c keeps the directive until a new process; the rules (chapter 22) from its RULES, SOURCES and LOOPS sections and titer(8)'s `--match`; the words (chapter 22) from the rule parser's words (src/rules.c) with the first rule of a task chapter that uses each, or the man page's synopsis; the metrics (chapter 23) the tables of MONITORING.md; the tools (chapter 24) the options of titer(8) and the commands of titerctl(8); the limits (chapter 25) the table of ARCHITECTURE.md. A change of one of these sources is made in its chapter too. Man page text is Markdown there with its fonts dropped and the characters Markdown reads as markup escaped; a nested `.TP` is a bullet with its head in bold.

**Proof of the handbook's statements.** No statement of chapters 1 to 20 is marked as checked against documentation only: tests/handbook_check.py fails on the words "review", "(not run", "not run in the lab", "documented to". A line that only the user's machine or account can prove (`USER_ONLY`) is listed in docs/handbook/coverage-user.txt as `NN \| exact words of the line \| what proves it`; an unlisted line and an entry whose words left its chapter are problems, and only opt-in runs prove entries. Everything else is run: a lab block, a doctest, or one of the runs of TESTING.md "Runs against other programs". Figures come from runs or from the code: chapter 2's sizes from a measured build (`make sizes` measures them again), the limits table of ARCHITECTURE.md (chapter 25) from the constants of src/, and the figures of the task chapters from measured runs and docs/BENCHMARKS.md. A block of PromQL is tagged `promql` (doccheck). The lab's unit emulation runs the units a chapter writes (ExecStart=, Type=oneshot, User=, DynamicUser=, RuntimeDirectory=, which it removes at a stop as systemd does); tests/integ/test_units_systemd.py runs them under a real systemd.

## The gate

`make gate` runs `make check` and the documentation checks of tests/doccheck.py (every documented feature has a test, the documents agree with the sources). A defect of a parser is fixed in the parser, and when its input shows a rule worth stating, a unit test is added.

Parallel runs (`tests/mutate.py` with integration judges) start many titers at once, and each one's rule-file watcher takes an inotify instance; the per-user limit `fs.inotify.max_user_instances` defaults to 128 on many distributions. When inotify_init1 fails, titer only warns and reloads rule files on SIGHUP, and tests that wait for the watcher then fail by chance. So the runner checks the headroom first (`netlab.require_inotify`: limit minus the instances the user holds, against `INOTIFY_PER_RUN` per parallel run) and stops at once with the limit, the count and the `sysctl` line to raise it. A persistent setting: `echo fs.inotify.max_user_instances=512 | sudo tee /etc/sysctl.d/60-inotify.conf`. Inside a test namespace the user's other processes cannot be counted, so `netlab` takes the count before it re-executes a test there (`TITER_INOTIFY_AT_START`), and test_upgrade's watcher check names it when titer logged the inotify failure.

The test origin server (`tests/integ/server.py`) serves its "whoami" ports 8006/8007 from one selector loop per address family, so that it closes its side at once also at thousands of connections per second: load tests that wait for an old titer to drain (test_upgrade) rely on that, a thread per connection made the drain take seconds. The other ports keep a thread per connection.

### Fault injection

Allocation failures are injected in two places. `tests/unit/test_oom.c` wraps malloc, calloc, realloc, strdup and strndup (`-Wl,--wrap=...`; libc allocates the copies of the last two itself) and fails allocation N for every N while parsing rules, lists, configurations and accounting tables, and while loading a whole configuration as titer starts: `config_load` of a titer.conf with relative paths, the users file, `sources_build` with rule files (header policies too), a list file and a list directory, and `live_new`. The running proxy is tested with `build/test/titer-faults`: titer's objects linked with `tests/unit/faults.c` and `-Wl,--wrap=theap_set`. With `TITER_TEST_FAIL_THEAP_SET=N` in its environment, the N-th call of `theap_set` fails as a timer heap that cannot grow fails (false, the node not in the heap), and a line `faults: theap_set call N failed` goes to stderr. The shipped titer is not linked with that file and has no such variable. `--wrap` only catches calls between object files, so the binary is not built with `SMALL=1` (link-time optimization). The same binary also wraps `epoll_ctl` and `epoll_create1`: with `TITER_TEST_FAIL_EPOLL_CTL=K:N` the N-th `EPOLL_CTL_ADD` or `EPOLL_CTL_MOD` on the K-th epoll instance created fails with ENOMEM (`faults: epoll_ctl call N failed`). The workers' instances are created first, then the dns thread's, then the quic thread's, all on the main thread, so with `workers 1` and a dns or a quic listener instance 2 is that thread's, whatever the order in which the threads run.

`tests/integ/test_faults.py` (`make integ-faults`, part of `make integ`) starts titer once per N for six kinds of connection: a CONNECT to a name, `bind classifier`, a rate-limited relay, `via` a SOCKS5 proxy, a denied request, and a SOCKS5 UDP association. It goes up to the first N that the connection never reaches. Each injected failure must close the connection at once: `error` in the access log and a reset, or `denied` and a close for the linger after a refused client's answer, with the reason in titer's log. The next connection must be served, and `titerctl drain 200ms` must end titer within 3 s: a connection left outside the heap would keep the drain from ending. Every `timer_set` call in `src/proxy.c` is reached by one of these kinds. Mutation testing judges the mutants of `src/proxy.c` that `integ-quick` leaves alive once more with `integ-faults` (`SECOND` in `tests/mutate.py`). Allocations other than the timer heap's are not injected in the running proxy yet: a failing malloc counted over all threads would not fail the same allocation on every run. Then, for the dns and the quic thread, every `epoll_ctl` that adds or changes a socket is made to fail in turn: at the start titer must stop with `titer: dns: epoll_ctl: ...` (or `quic:`); a forwarded query must get SERVFAIL and a TCP client be closed within 1 s (a try lasts 2 s), with the reason logged; a quic flow must be refused with `cannot watch the flow's sockets`; the next query or flow is served and a drain ends in time.

### Licence

titer is free software under the GNU Affero General Public License, version 3 only (LICENSE); THIRD-PARTY-NOTICES lists every third-party component of the binaries with its licence text, word for word. The rules the gate holds (tools/licences.py, run by tests/doccheck.py):

- Every source file of titer's own (the sources and their headers, Python, shell, manual pages, Makefiles, the spec, the APKBUILD, Dockerfiles, init and package scripts, any file starting with `#!`) begins with the two lines `SPDX-License-Identifier: AGPL-3.0-only` and `Copyright (c) 2026 Arthur Tumanyan`, in the file's comment syntax, within its first five lines. Configuration files, units and documents need none.
- THIRD-PARTY-NOTICES names every component of the binaries with its licence text word for word; a new component changes it in the same commit. Texts that are not in the source tree (the JA4 licence of FoxIO, the SipHash notice, musl's COPYRIGHT and the notices of the musl files a static link takes) were taken from the releases named there; a new musl of the OpenWrt SDK or Alpine (the static binaries, the image) is checked against them: the static link's map (`-Wl,-Map=FILE`) lists the musl objects, whose sources' copyright comments are the notices.
- `tools/licences.py` writes src/licences.c (the two texts as C strings for `titer --licences`, so that a binary on its own carries them) and debian/copyright (machine-readable: titer's licence, where the notices are installed, the licence text as the last paragraph) from LICENSE and THIRD-PARTY-NOTICES; a change of either file is followed by `python3 tools/licences.py` and both outputs are committed with it.
- `make install-licences` installs LICENSE and THIRD-PARTY-NOTICES into `LICENSEDIR` (default `DOCDIR`); the spec, debian/rules, the APKBUILD, the OpenWrt Makefile, the Dockerfile and packaging/cross-build.sh put them where docs/INSTALL.md "Licence" says.
- The installed binary of every format is stripped (no `.symtab`, no `.debug_*`). The deb and the RPM follow the debug information rules of their distributions: the build takes the packager's `CFLAGS`, `CPPFLAGS` and `LDFLAGS` as given (`dpkg-buildflags` through dh's environment; `%{optflags}` and `%{build_ldflags}` in the spec), `make install` installs the binary as built (no `install -s`), and neither debian/rules nor the spec strips or turns the debug packages off: `dh_strip` makes `titer-dbgsym`, rpm's `find-debuginfo` makes `titer-debuginfo` and `titer-debugsource` (docs/INSTALL.md "Debug packages"). `make deb` moves `titer-dbgsym` into `build/pkg` with the other packages. `DEB_BUILD_OPTIONS=noopt` gives `-O0` through `dpkg-buildflags`; debian/rules then passes the Makefile's own `HARDEN` flags without `_FORTIFY_SOURCE`, which needs optimization; `nostrip` is honoured by `dh_strip`. packaging/check-debug.sh (run by packaging/container-build.sh on the packages it built) unpacks the packages and checks with readelf that the debug file named after the build ID of the packaged binary exists, carries the same build ID and holds `.debug_info`, that the binary itself holds none, that `titer-debugsource` holds the sources, and that `titer-doc` and `titer-monitoring` got no debug package. The apk, the OpenWrt packages, the image and the static binaries are stripped by abuild, sstrip, the Dockerfile and packaging/cross-build.sh. packaging/check-stripped.sh reads the section headers (readelf of the host, any architecture) and is run by docker-test.sh on the installed binaries (the tests copy them to the build's directory), by test-container.sh, openwrt-build.sh and cross-build.sh.

## Source layout

| file | purpose |
|---|---|
| `src/titer.h` | version and shared macros |
| `src/rd.h` | bounds-checked big-endian reader used by every wire parser |
| `src/hostname.c` | hostname validation and normalization |
| `src/tls_hello.c` | TLS ClientHello parser (record reassembly, SNI, ALPN, versions, ECH, sigalgs) |
| `src/ja4.c` | JA4 fingerprint |
| `src/http_host.c` | HTTP/1.x request-line and Host header parser; Via: titer's own name found, the entries collected |
| `src/vendor/sha256.c` | SHA-256 (FIPS 180-4) |
| `src/vendor/aes128.c`, `src/vendor/gcm.c`, `src/vendor/hkdf.c` | AES-128 encryption (FIPS 197), AES-128-GCM (SP 800-38D), HMAC-SHA256 and HKDF (RFC 2104, RFC 5869): only what QUIC Initials need |
| `src/quicrelay.c` | quic listeners: a thread with its own epoll set, flows keyed by client and original destination, held until `quic_hello_feed` decides, then relayed through a socket to the destination (with `keep_client_ip` bound to the client's address) and one bound to the original destination (TPROXY); a flow whose destination is a name (an upstream name, or the hello's name for a flow sent to titer's own address) waits in `F_RESOLVE` for the resolver, which delivers to the thread's own `res_done_q` (`g_resq`, woken through the thread's eventfd) |
| `src/syschange.c` | system changes and their journal (feature firewall): `titer system show/apply/undo/status`, the journal /var/lib/titer/changes.json (validated on every read, locked, replaced atomically), the nftables table inet titer generated from the listeners and loaded with `nft -f`, policy rules and local routes by rtnetlink, the forwarding sysctls; `titerctl changes` and `titerctl undo` |
| `src/quic.c` | QUIC client Initial reader: Initial keys, header and packet protection removed, frames, CRYPTO stream reassembly, the ClientHello passed to `tls_hello_parse_msg` |
| `src/logfmt.c` | the fields of the access log and deny events (`access_log_format`, `events_format`): the field registry, the parser, the renderer of text lines and JSON objects with their escaping |
| `src/connstats.c` | counters of finished connections for /metrics: by result (a closed list), a duration histogram, per proxy login (a bounded table) |
| `src/util.c` | strict parsers for numbers, durations, sizes, rates, CIDRs, socket addresses |
| `src/config.c` | `titer.conf` parser, file reading (size limit, NUL check) |
| `src/rules.c` | rule-line parser, host index, matcher, schedules, shared snapshot; a rule holds its lists out of line, exactly as long as they are (about 470 bytes per host rule in total, measured by `test_rules` with 100000 host rules, which allows at most 512) |
| `src/proxy.c` | listeners, worker threads, connection state machine (hello, connect attempts with failover, `via` handshake, relay with rate limits), destinations, timers, limits, access log lines ; bytes go into the worker's own `m_up`/`m_down` as they move (`bytes_flush` after each `relay` pass, SOCKS UDP datagram and at `conn_free`), summed by `proxy_get_stats` under `g_tot` |
| `src/egress.c` | `bind`, `dev` and `mark` on an outgoing socket (connections and health checks) |
| `src/lb.c` | upstream state table (up/down, open connections) and the `lb` policies |
| `src/health.c` | health-check thread (`tcp`, `tls` with its ClientHello) |
| `src/chain.c` | SOCKS5 and HTTP CONNECT requests and reply readers for `via` |
| `src/ratelimit.c` | GCRA buckets for `ratelimit`, shared `per client` buckets |
| `src/hostset.c` | host lists: compact name set, look-up by name and parent domains, hosts/plain/adblock readers |
| `src/live.c` | the configuration in use: reference-counted versions shared like the rules (with the `proxy_users` logins and the `deny_page` template), and which settings only a new process applies (`live_fixed_diff`, `live_fixed_keep`) |
| `src/denypage.c` | the answers titer writes itself ("Denials and block pages" below): the 403 of a denied HTTP request and the 502/504/508 of a failed one, the built-in pages or the `deny_page` and `error_page` templates, placeholders written HTML-escaped, `Accept` read for text/html; `Proxy-Status` (RFC 9209) and the answers of each failure (`dp_failure_of`: status, Proxy-Status error, SOCKS5 reply, TLS alert) |
| `src/account.c` | accounting tables per host and per client (lock-free, fixed size; the client table optional); `account_add` counts a finished connection with the bytes not added yet, `account_bytes` the bytes of an open one (proxy.c `bytes_flush` and quicrelay.c `flow_moved`, once per ACCOUNT_FLUSH_MS at most); rows rank by their bytes with or without a finished connection |
| `src/clientaddr.c` | how titer's own records name a client (`client_address`): full, truncated, or a keyed SipHash-2-4 |
| `src/metrics.c` | the Prometheus text and the JSON of `/stats`; the per-host families are the 10000 largest rows, by bytes, and by denials for `titer_host_denied_total` |
| `src/events.c` | deny events (queue and sending thread: Redis, unix datagram, HTTP) and the counters in Redis |
| `src/ctl.c` | `titerctl`: the client side of the control socket (the same binary under that name); exit status 0 done, 1 refused, 2 usage or no titer, 3 a `-c` configuration without `admin_socket` (the service files then send SIGHUP) |
| `src/sbuf.c` | growing text buffer with a size limit, JSON string escaping |
| `src/httpproxy.c` | explicit proxy: CONNECT and absolute-form requests, Basic logins, the request passed on |
| `src/socks.c` | SOCKS5 server messages: greeting, user/password login, request, reply |
| `src/headers.c` | header privacy: the policy of `header`/`response`, request and response heads rewritten, the request body's framing (Content-Length, chunked) |
| `src/users.c` | the logins of both explicit proxies (`proxy_users`), compared in constant time |
| `src/dns.c` | dns listeners: the DNS message format (`dns_parse_query`, `dns_build`, `dns_reply_matches`), a thread with its own epoll set for UDP and TCP queries, titer's answers by the listener's rules, the forwarder (a socket and a random ID per query, the next server after 2 s), the access-log line of each answered query (`query_done`) and the counters per listener and answer kind read by metrics.c (`dns_stats_each`, `dns_forward_failures`) |
| `src/resolve.c` | name resolution without blocking the workers (getaddrinfo in 8 threads of its own): proxy and sni targets, upstream and `via` names; a `res_done_q` per consumer (each worker, the quic thread), filled under its mutex and signalled through its eventfd; `resolve_stop` (before the consumers end) stops every delivery |
| `src/classify.c` | the classifier's answer |
| `src/feature.h`, `src/off/*.c` | build-time features: the switches, and stand-ins for absent features |
| `src/proxyproto.c` | PROXY protocol v1/v2 parser and builder |
| `src/theap.c` | timer heap (min-heap with positions stored in the nodes) |
| `src/climit.c` | per-client connection counts, striped hash tables; `climit_set` changes the limit and grows the table while in use |
| `src/log.c` | stderr logging and the access log (one `write(2)` per line) |
| `src/priv.c` | `user`: the switch to an unprivileged user and the capabilities kept (raw capget/capset, no libcap) |
| `src/landlock.c` | `landlock`: Landlock rules from the configuration (raw system calls, ABI probe; `add_read` gives every file read again at a reload its directory and, for a link out of it, the directory of its target), the rule sets added across binary upgrades, the note on a refused reload |
| `src/seccomp.c` | `seccomp`: the hand-written seccomp-bpf filter (allowed calls in `seccomp_calls.h`), the SIGSYS message, the mode kept across binary upgrades |
| `src/sysd.c` | systemd without libsystemd: `NOTIFY_SOCKET` (READY, STOPPING, WATCHDOG), `WATCHDOG_USEC`, socket activation (`LISTEN_FDS` matched to the listen directives by address) |
| `src/upgrade.c` | binary upgrade: the old process starts the binary at its own path (fork, then only async-signal-safe calls up to `execve`) with the descriptors in `TITER_FDS` and a ready pipe in `TITER_READY`, waits for the pipe from the main thread's loop, then hands over (`MAINPID=`, admin sockets) and drains; the new process takes the descriptors its configuration names (`upgrade_take`) and closes the rest |
| `src/main.c` | command line: `-c`, `-t`, `-m`/`--match`, `-V`; signals, open-file limit, pid file; `on_config`, what a reload applies outside the versions; `titerctl` when called by that name or as `titer ctl`; the start order: everything that may need root is opened (logs, the notify socket, the sockets from systemd and the listeners, pid file, `admin_open`), then `upgrade_close_rest` (what a previous titer handed over and nothing took), `priv_drop`, `landlock_apply`, `seccomp_apply`, then the threads (events, sources, `admin_start`, workers), so the switch happens while titer has one thread |
| `src/fetch.c` | network sources: source URLs, RESP2 and HTTP/1.1 reply readers, fetching from Redis and Riak; the per-thread cancel eventfd of the waits |
| `src/sources.c` | builds the rule set from all sources; the control thread that reloads it (inotify) and, on SIGHUP and `titerctl reload`, titer.conf with it (`reload()`); after a reload the inotify watches are set again by `rewatch()`, the new ones added before the unused old ones are removed, so that a change queued during the reload keeps its watch descriptor and is not dropped; `sources_reload_wait()` is the bounded wait of `titerctl reload`, with the reason the reload logs; rules added with titerctl |
| `src/admin.c` | the admin threads: the HTTP endpoint (`/metrics`, `/stats`, `admin_users`, limits, cache) and the control socket and its commands |
| `src/json.c` | strict JSON parser (RFC 8259) into a caller's token array: UTF-8 and escapes checked, depth 64, no allocation; lookups by member and element; decoded strings cut at a character boundary; read by the journal of the system changes (src/syschange.c) |

## Coding rules

- **No raw indexing into untrusted input.** Wire formats are read through `rd_t` (`rd_u8`, `rd_u16`, `rd_u24`, `rd_vec8`, `rd_vec16`, `rd_sub`). Every accessor fails instead of reading past the end. Length prefixes become sub-readers, so a field can never run into its neighbour.
- **Copy what is valid, nothing more.** When a validated value is copied into a fixed buffer, copy its length plus the NUL, not the whole scratch buffer (the rest of it holds uninitialized bytes).
- **Parsers return a status, never abort.** `*_MORE` means "valid so far, need more bytes"; every proper prefix of a valid input must return it. Callers decide on timeouts.
- **One hostname rule** for every source (SNI, HTTP Host, DNS): `hostname_normalize()`. Lower-case, one trailing dot dropped, bytes `A-Z a-z 0-9 - _ .`, labels 1..63, total at most 253. Anything else is "no usable hostname".
- **Dependencies.** libc only. If one function from a larger library is needed, it is copied into `src/vendor/` with its origin and licence header instead of linking the library, and only from code under a permissive licence (MIT, BSD, Apache-2.0, CC0 or public domain), never from code under a copyleft licence; its notice goes into THIRD-PARTY-NOTICES (section "Licence"). Code written from a specification says which one.
- **Warnings** are errors in the gate: `-Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wvla -Wundef -Wwrite-strings -Wimplicit-fallthrough -Wcast-qual`.
- **Documentation** changes in the same commit as the code: this guide and `docs/ARCHITECTURE.md` for developers, the handbook (`docs/HANDBOOK.md`) and the man pages for administrators.
- **One paragraph per line** in every Markdown file: a paragraph, the text of a list item and a quote are each written on one line, without a line break inside a sentence, so that a changed sentence is one changed line. Tables, fenced blocks, front matter and HTML comments are written as before; manual pages, code comments and commit messages keep their line length. tests/para_check.py (run by tests/doccheck.py) names every line that continues the line before it, and `tests/para_check.py --join [FILE...]` writes the files with those lines joined.

## Parsers

### TLS ClientHello (`tls_hello_parse`, `tls_hello_parse_msg`)

Input is the start of the TCP stream. Handshake records (type 22, major version 3, length 1..16384) are concatenated until the ClientHello message is complete, so hellos split over many records parse the same as a single record. The message is limited to 16384 bytes (`TLS_HELLO_MAX_MSG`). An incomplete record is read too: a handshake header that is not a ClientHello, or announces more than the limit, is rejected as soon as its four bytes have arrived.

| status | meaning |
|---|---|
| `TLS_HELLO_OK` | parsed |
| `TLS_HELLO_MORE` | incomplete, read more |
| `TLS_HELLO_NOT_TLS` | first record is not a handshake record or the message is not a ClientHello |
| `TLS_HELLO_MALFORMED` | lengths inconsistent, duplicate extension, empty ALPN entry, … |
| `TLS_HELLO_TOO_BIG` | message or a list larger than the limits |
| `TLS_HELLO_SSL2` | SSLv2-compatible hello, which has no extensions |

Extracted: legacy and best version (`supported_versions` without GREASE), SNI (first `host_name` entry, normalized; `has_sni_ext` is set even if the name is invalid), the ALPN list (whole entries, up to 512 bytes), ECH presence (`0xfe0d`; real ECH and GREASE ECH look the same), cipher suites, extension types and signature algorithms, all with GREASE values removed.

`tls_hello_parse_msg` takes a bare handshake message; QUIC uses it with `proto = 'q'`.

### QUIC client Initial (`quic_hello_feed`)

The datagrams a client sends first are fed one at a time into a `quic_hello_state` of the flow. The keys of an Initial come from its Destination Connection ID (RFC 9001 section 5.2, RFC 9369 for v2), which travels in clear, so reading the ClientHello needs no secret; nothing after the Initials is decrypted. The vendored AES and GCM use lookup tables and data-dependent branches: that is safe only because these keys are public.

Each datagram is walked packet by packet (coalesced packets, RFC 9000 section 12.2) up to a short header. Packets of other types are skipped by their Length. In a v1 or v2 Initial the header protection is removed, the packet number read (the truncated number is the full one: nothing was received from the server yet), and the payload decrypted with AES-128-GCM into the caller's scratch buffer, which must hold the datagram's length; the datagram itself is not changed. A packet whose tag does not verify is skipped. The first Initial that authenticates fixes the version and the DCID; later Initials with another one are skipped. A first DCID shorter than 8 bytes is not a client's first Initial (RFC 9000 section 7.2).

Frames: PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE (the ones allowed in an Initial, RFC 9000 section 12.4); any other frame is `QUIC_MALFORMED`. CRYPTO data goes into an 8192-byte buffer (`QUIC_HELLO_MAX`) with a bitmap of the bytes received, so frames may come in any order and overlap, as browsers send them. Overlapping bytes must be equal: if they differed, titer and the server could read different hellos. When the four-byte handshake header and then the whole message are in, `tls_hello_parse_msg` parses it.

| status | meaning |
|---|---|
| `QUIC_OK` | ClientHello parsed into the `tls_hello` |
| `QUIC_MORE` | Initial accepted, the hello is not complete |
| `QUIC_IGNORED` | nothing for this flow in the datagram (later datagrams only) |
| `QUIC_NOT_QUIC` | the first datagram holds no client Initial that authenticates (short header, truncated, wrong tag) |
| `QUIC_UNKNOWN_VER` | the first datagram is a long header of a version other than 1 and 2 |
| `QUIC_MALFORMED` | authenticated, but a frame, the CRYPTO data or the ClientHello is invalid |
| `QUIC_TOO_BIG` | the hello does not fit in `QUIC_HELLO_MAX` |

`QUIC_OK` and the errors are final: later datagrams of the flow return the same status. The state is about 9.6 KB (`sizeof(quic_hello_state)`); it is needed only until the hello is read.

### JA4 (`ja4_compute`)

Implements the FoxIO JA4 specification. GREASE is removed from ciphers, extensions and signature algorithms; SNI and ALPN are left out of the extension hash but counted. Verified against Wireshark's implementation on real hellos (`tests/golden/ja4.txt`).

### HTTP Host (`http_host_parse`)

Reads the request head without consuming it, up to `max` bytes. Target host precedence follows RFC 9112: absolute-form target, then `CONNECT` authority, then the `Host` header. A port in the authority is returned in `port`. IP literals are accepted but leave `host_valid` false. Rejected as `HTTP_HOST_MALFORMED`, because origin servers may read them differently (request smuggling): duplicate `Host`, whitespace before `:`, obsolete line folding, bare LF, CR inside a line, userinfo in the authority, bad ports.

`http_via_has` looks for titer's name as the received-by of a Via entry: every Via field, entries split on commas outside comments (a comment may hold commas and `\)`), the name compared as a whole token without case. `http_via_collect` joins the values of all Via fields with `, ` and refuses (-1) more than `HTTP_VIA_MAX` - 1 bytes instead of cutting them.

### Denials and block pages (`deny`, `answer_page`, src/denypage.c)

`deny()` in src/proxy.c picks the answer from the rule's `deny_mode` and the connection's protocol: `DENY_DEFAULT` (a bare `deny`, the default verdict) and `DENY_ALERT` give plain HTTP the 403 answer and TLS the alert; `DENY_CLOSE` and `DENY_RESET` never answer (except a proxy listener's absolute-form request, which always gets the 403). A CONNECT not answered yet (`c->early`, see "Explicit proxy" in docs/ARCHITECTURE.md) gets `early_answer`: 403 with the page (`c->px_html` from the CONNECT's own Accept) or the SOCKS reply 2 / 91, `DENY_RESET` a reset; `DENY_ALERT` sets `c->pre_denied` and answers success (`early_open`), and `decide` then answers the tunnel's first bytes with `deny` without matching again. Each answer is counted in `st_deny_ans` (`titer_deny_answers_total`).

A failure before the relay goes through `fail_before_relay`: a CONNECT not answered yet `early_answer`, a plain HTTP request the error answer (`page_answer` with `error`: `dp_answer_ex` with the status, `{{reason}}` the access-log result and `{{detail}}` of `dp_failure_of`), a read ClientHello (`c->hello_tls`, nothing sent yet) the alert of `dp_failure_of` (`fail_alert`), anything else a reset. `c->cerr` keeps the errno of the last failed attempt (`attempt`, `connected`), which tells the cases of connect-failed apart. Proxy and socks listeners add `Proxy-Status` (`dp_proxy_status`: the name as an RFC 8941 token or string, the error a token from titer's own table). These answers are counted in `st_err_ans` (`titer_error_answers_total`).

The 403 answer is built by `dp_answer` from the facts of the connection (`deny_answer`: the host, the rule's position via `rules_position`, the client through `clientaddr_text`, UTC time, `c->id`). The template is read with the configuration version (`live_new` → `dp_load`, and by `config_load` for `titer -t`), so a connection answers with the page of the version it was accepted with. `dp_parse` refuses an unknown `{{name}}` of lower-case letters and more than `DP_PLACES_MAX` placeholders, which bounds the answer: 64 KiB of template plus 256 values, each at most six times its length after escaping. An answer can be longer than one `send` takes: `answer_owned` keeps it in `c->ro` and `linger_send` sends the rest on EPOLLOUT within `ANSWER_MS`, while `linger_drop` reads and drops what the client sends meanwhile (unread input would keep EPOLLIN ready and the worker spinning; after its end of stream only EPOLLOUT is waited for); only then is the sending side shut and the connection lingers (`linger_read`, `LINGER_MS`).

## Configuration and rules

`config_parse` turns text into a `config`; every directive is handled in `directive()`. A single-value directive given twice is an error (the `seen` bit set), and so is an option with a value (`name=`, `backlog=`, `answer=`, `ttl=`) given twice in one `listen` line. `config_load` resolves every relative file path (`rules`, `list`, `proxy_users`, `admin_users`, `access_log`, `pid_file`, `admin_socket` and the key file of `client_address hash`) against the configuration file's directory.

Rules are built incrementally (`rules_new`, `rules_add_text` per file, `rules_finish`), so errors name the right file and line. A ruleset is immutable after `rules_finish`.

### Host index

Every host pattern goes into one open-addressing hash table under a key made of a class byte and the normalized name: `=name` (exact), `*name` (subdomains only), `.name` (name and subdomains). Each key holds the ascending list of rule indexes that use it. Rules without a host condition are in `nohost_ids`; rules with `host *` in `anyhost_ids`.

A lookup for `a.b.example.com` collects the lists for `=a.b.example.com`, `.a.b.example.com`, and for each parent (`b.example.com`, `example.com`, `com`) the `*` and `.` keys, plus the two global lists. That is at most two hash probes per label. The lists are merged in ascending rule order and the remaining conditions (client, listener, proto, ALPN, JA4, ECH, TLS version, time) are checked per candidate; the first candidate that passes is the result. So file order decides, exactly as a linear scan would, which `test_rules` checks against a linear-scan reference on random rule sets.

### Snapshot

`rules_publish` replaces the shared ruleset and increments a version counter; `rules_acquire` returns the current ruleset with its reference count raised, under a mutex held for a few instructions; `rules_release` frees it when the last reference goes. Workers re-acquire only when `rules_current_version()` changed, so the mutex is not touched per connection. A connection keeps the ruleset it was decided with until it closes.

## System changes (src/syschange.c, feature firewall)

titer owns one nftables table, `inet titer`, and writes into no other. Everything the project changes on a machine outside its own files goes through `titer system`, run as root, and is recorded before it is made in the journal `TITER_CHANGES_FILE` (/var/lib/titer/changes.json; `TITER_JOURNAL` names another absolute path for the tests). The daemon itself changes nothing and needs no capability for it.

- The journal is `{"version":1,"changes":[...]}`, at most 64 entries and 64 KiB, read with json.c. Every read checks it: a regular file of uid 0, not writable by group or others, one link, opened with O_NOFOLLOW; every entry of a closed vocabulary (kinds nft-table, ip-rule, ip-route, sysctl; the owner titer; the table name titer only, the two forwarding sysctls only). A forged journal can therefore make the undo touch nothing but titer's own objects. Writers take `changes.json.lock` (flock, bounded at 30 s) and replace the file by `.new`, fsync, rename and a directory fsync.
- Runtime entries carry `boot` (the boot id and the inode of the network namespace): one of another boot or namespace describes state that is gone, and it is dropped without an undo.
- `apply` builds the wanted entries from the configuration (`make_plan`: the listeners, `firewall_*`, `forwarding`), takes back titer's entries of the same configuration that are no longer wanted, records each new one (write-ahead) and makes it, in the order sysctl, route, rule, table. A failure takes back every runtime entry of that configuration. A pre-existing policy rule of the mark and table, or a non-empty routing table, that the journal does not name is refused (an `RTM_GETRULE`/`RTM_GETROUTE` dump: `NLM_F_EXCL` does not see an identical fib rule with another priority). A pre-existing `inet titer` table is replaced: the name is titer's.
- `apply` reads the configuration through `read_config` (src/syschange.c): the path (a relative one after `getcwd`) is walked from / one name at a time with `openat(O_PATH|O_NOFOLLOW)` and `fstat` of each descriptor, so the directory a name is looked up in is the one examined; `..` is `openat(dfd, "..")`. A symbolic link, of a directory or of the file, is read with `readlinkat(fd, "")` and followed (at most 8 in all, the rest of the path appended to its target) only when the directory holding it is uid 0's and not writable by group or others (`root_dir`), else refused unread; anything but a regular file is refused before an open; the file is then opened with `openat(O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC)`, its `fstat` must match the examined entry, and owner, mode and link count come from that descriptor, which `read_text_fd` (src/config.c) reads. Reading as the service's uid was not chosen: that uid is only known after parsing, and the bound descriptor already makes the file whose owner decides the file read. In a directory `root_dir` refuses, a file of uid 0 or of another uid than the directory's is refused unread, on the descriptor and whatever its link count (a hard link made there and renamed away between the open and `fstat` reads 1); a file that is not trusted and has more than one link is refused unread as well. `load_config` (apply and show) runs `config_parse` and `sys_config_check` only, not `config_load_text`: the files the configuration names are titer's to read as the unit's `User=`, so root neither opens them nor applies titer-as-root's owner rules to them (a file of the service's user refused while titer.conf has no `user` line). `apply` parses and acts on a configuration only when it is trusted: a regular file of uid 0, not writable by group or others, every directory a name was looked up in (those of `..` and of followed links included) the same. A test that runs apply as the root of a user namespace chroots into tests/sysroot.sh's tmpfs, since / and the directories above the test's own belong to an unmapped uid there. Any other file (titer.conf of the service's user, for one) is read for one answer only, `config_has_system_directive` (src/config.c: a line whose first word, split as `config_parse` splits it, is `firewall`, `firewall_*` or `forwarding`, whatever its value); nothing else of it is parsed as root. Without such a line apply exits 0 and neither locks nor touches the journal (so leftovers of an earlier root-owned configuration are not taken back on the word of a file the service's user wrote: that waits for the stop's undo); with one it exits 1 with the file, its owner, its mode and the fix.
- `undo` runs newest first and is idempotent: a table, rule or route that is gone counts as undone; a sysctl is restored only while it still holds the value titer set. `--stop` (the services' stop) keeps the sysctls, so that clients keep their route.
- The ruleset is generated text (`ruleset`): nat `prerouting` redirects or DNATs for transparent listeners on LAN addresses (`fib daddr type != local`), nat `output` DNAT for those on loopback (`meta skuid != UID`, the `user` directive or titer), a mangle `prerouting` chain with `socket transparent 1` and `tproxy` for tproxy and quic listeners. `titer system show` prints it.
- nft is found in a fixed list of directories and run by fork and exec with a cleared environment and a 30 s bound; routes and rules use rtnetlink directly; sysctls are files under /proc/sys.
- `sys_config_check` (from `config_load`) refuses inconsistent firewall directives, so `titer -t` finds them. `sys_start_check` warns at the daemon's start when `firewall yes` has no table of this boot.
- The package scripts run `titer system undo` at the removal (deb prerm, rpm %preun, apk pre-deinstall, the OpenWrt procd stop), and purge removes the journal.

Tests: tests/cli/test_syschange.sh (in `make check`; a user and network namespace by `unshare -rmn`) and packaging/test-journal.sh (the packages installed, configured, removed and purged in containers: the system compared with the snapshot taken before the installation).

## titerctl requests to the worker and quic threads

`titerctl conns` and `kill` are answered by the threads that own the connections, never by reading their state from the admin control thread. `proxy_conns`/`proxy_kill` (src/proxy.c, `ctl_all`) store one `ctl_req` in every worker's `req` slot and wake its eventfd; each worker serves it in its loop and counts itself done under `g_ctl_lock`; a worker that has exited is detected by its `exited` flag and the request taken back. The quic thread (src/quicrelay.c, `quic_conns`/`quic_kill`, `request`) uses the same form with one slot: the request is stored, the thread woken, and the caller waits on a condition variable in 100 ms steps; when the thread's loop has ended (`g_exited`) the request is taken back with a compare-and-exchange, so that a request stored just before the end is either answered or withdrawn, never lost. Flow ids come from `proxy_next_id()`, so one id names one connection or flow and `kill` tries the workers first, then the quic thread. The flow counters for the metrics (`quic_stats`, `quic_bytes`) are atomics written by the quic thread and read by the admin threads.

## Adding a feature that is not ready at run time

A directive, listen option or rule action that is parsed before its runtime exists must be listed in `proxy_check_supported()` (src/proxy.c), so that titer refuses to start with it instead of ignoring it. It is removed from that list in the commit that implements it, together with the tests and documentation.
