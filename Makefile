# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# titer build. Default build links only libc. The gate targets are described in docs/DEVELOPER.md.

# the test and release recipes are bash's (pipefail, PIPESTATUS, substitutions); building titer needs only sh
# (OpenBSD: bash is a package, /usr/local/bin/bash)
SHELL := $(or $(wildcard /bin/bash),$(wildcard /usr/local/bin/bash),/bin/sh)
# the system titer is built for: Linux, or OpenBSD (docs/INSTALL.md); FreeBSD builds as a BSD like OpenBSD (the features,
# the system call file, the tests and the reading of make's environment), its transparent modes and packaging not yet
# written
UNAME_S ?= $(shell uname -s)
BSD_OS   := $(filter OpenBSD FreeBSD,$(UNAME_S))
# the scripts of the tests run "make" for this Makefile, which is GNU make's; the make(1) of FreeBSD and OpenBSD is
# BSD make and GNU make is gmake: a directory with make as a link to gmake goes first in PATH of every recipe
ifneq ($(filter OpenBSD FreeBSD,$(shell uname -s)),)
GNU_MAKE_BIN := $(shell command -v gmake 2> /dev/null)
ifneq ($(GNU_MAKE_BIN),)
GNU_MAKE_DIR := $(CURDIR)/build/gnu-make
$(shell mkdir -p '$(GNU_MAKE_DIR)' && ln -sf '$(GNU_MAKE_BIN)' '$(GNU_MAKE_DIR)/make')
export PATH := $(GNU_MAKE_DIR):$(PATH)
endif
endif

CC       ?= cc
CFLAGS   ?= -O2 -g
PREFIX   ?= /usr/local
SBINDIR  ?= $(PREFIX)/sbin
ifeq ($(UNAME_S),OpenBSD)
MANDIR   ?= $(PREFIX)/man
else
MANDIR   ?= $(PREFIX)/share/man
endif
SYSCONFDIR ?= /etc
DOCDIR   ?= $(PREFIX)/share/doc/titer
UNITDIR  ?= $(PREFIX)/lib/systemd/system
SYSUSERSDIR ?= $(PREFIX)/lib/sysusers.d
LIBEXECDIR ?= $(PREFIX)/libexec
# the lists directory of the state directory (titer's TITER_LISTS_DIR, src/landlock.h): the category directories of the
# blocklists that titer-fetch-lists fills
ifeq ($(UNAME_S),OpenBSD)
LISTSDIR ?= /var/titer/lists
else ifeq ($(UNAME_S),FreeBSD)
LISTSDIR ?= /var/db/titer/lists
else
LISTSDIR ?= /var/lib/titer/lists
endif
VERSION  := $(shell sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' src/titer.h)

STD      := -std=c11
WARN     := -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wformat=2 -Wvla -Wundef -Wwrite-strings -Wimplicit-fallthrough -Wcast-qual
# The directive texts made from man/titer.conf.5 are compiled as one string each, some
# longer than the 4095 bytes the language standard requires a compiler to take (gcc and clang take any length): -Wpedantic warns of
# that for that object only, which a -Werror build (WERROR=-Werror, make features-matrix) refused
%/directives.o: WARN += -Wno-overlength-strings
THREADS  := -pthread
CPPFLAGS += -D_GNU_SOURCE -Isrc
# Hardening is on by default; distributions may pass their own flags on top.
ifeq ($(UNAME_S),OpenBSD)
# OpenBSD's clang has no -fstack-clash-protection (the kernel's guard pages and W^X take its place) and its
# C library no _FORTIFY_SOURCE
HARDEN   ?= -fstack-protector-strong -fPIE
else
HARDEN   ?= -fstack-protector-strong -fstack-clash-protection -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
endif
HARDEN_LD ?= -pie -Wl,-z,relro,-z,now,-z,noexecstack
WERROR   ?=
# Targets without lock-free 8-byte atomics (32-bit mips, for example) get them from libatomic, the
# compiler's runtime; --as-needed keeps it off the link line where nothing uses it. Probed once, when a
# link needs it.
ATOMIC_PROBE = printf '\043include <stdint.h>\nuint64_t v;\nint main(void) { return (int)__atomic_fetch_add(&v, 1, __ATOMIC_SEQ_CST); }\n' \
               | $(CC) -x c - -o /dev/null 2>/dev/null || echo -Wl,--push-state,--as-needed -latomic -Wl,--pop-state
ATOMIC_LIB = $(eval ATOMIC_LIB := $$(shell $$(ATOMIC_PROBE)))$(ATOMIC_LIB)
LDLIBS   += $(ATOMIC_LIB)
# SMALL=1: the smallest binary (embedded builds, make sizes): -Os, no unwind tables, link-time
# optimization, unused functions dropped. Hardening stays as it is.
ifeq ($(SMALL),1)
  override CFLAGS := -Os -flto=auto -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections
  override LDFLAGS += -Wl,--gc-sections
endif

# ---- build-time features (docs/DEVELOPER.md) --------------------------------
# FEATURES=full (default), FEATURES=minimal, FEATURES=forward (an explicit HTTP proxy with header
# privacy, lists and upstream chaining), or a list: FEATURES="lists via admin account"; a list may
# name a preset too (FEATURES="full dns").
# A feature that is not built is replaced by src/off/NAME.c (stubs);
# its configuration lines are refused with "built without NAME". titer -V lists what was built.
FULL_FEATURES := ja4 lists netsrc classifier balance via ratelimit proxyproto account admin events httpproxy socks headers \
                 upgrade dns quic firewall handover pages
PRESET_forward := httpproxy headers lists via
# Linux-only features: OpenBSD and FreeBSD build without them (full there means the others), and refuse them by name;
# FreeBSD has firewall (titer system apply: the pf anchor titer) and quic (pf rdr-to of UDP, the original destination
# from pf's state), not handover (its packets come through nftables' queue statement); upgrade is built on both, made through titer-supervise (src/supervise/titer-supervise.c)
LINUX_FEATURES := quic firewall handover
ifeq ($(UNAME_S),FreeBSD)
LINUX_FEATURES := handover
endif
# OpenBSD has firewall (titer system apply: the pf anchor titer with divert-to) and quic (pf divert-to of UDP, the
# original destination in each datagram's ancillary data, the replies' sockets made by titer-opener)
ifeq ($(UNAME_S),OpenBSD)
LINUX_FEATURES := handover
endif
ifneq ($(BSD_OS),)
  SYS_FEATURES := $(filter-out $(LINUX_FEATURES),$(FULL_FEATURES))
  $(if $(filter $(LINUX_FEATURES),$(FEATURES)),$(error feature(s) $(filter $(LINUX_FEATURES),$(FEATURES)) are Linux-only))
else
  SYS_FEATURES := $(FULL_FEATURES)
endif
FEATURES ?= full
override FEATURES := $(foreach f,$(FEATURES),$(if $(filter full,$(f)),$(SYS_FEATURES),$(if $(filter forward,$(f)),$(PRESET_forward),$(if $(filter minimal,$(f)),,$(f)))))
FEAT_ON  := $(filter $(FEATURES),$(FULL_FEATURES))
# the features left out (the CLI and documentation tests need none of them missing)
FEAT_OFF := $(filter-out $(FEAT_ON),$(FULL_FEATURES))
$(if $(filter-out $(FULL_FEATURES),$(FEATURES)),$(error unknown feature(s): $(filter-out $(FULL_FEATURES),$(FEATURES)); known: $(FULL_FEATURES)))
$(if $(and $(filter events,$(FEAT_ON)),$(if $(filter netsrc,$(FEAT_ON)),,x)),$(error feature events needs netsrc))
$(if $(and $(filter httpproxy,$(FEAT_ON)),$(if $(filter headers,$(FEAT_ON)),,x)),$(error feature httpproxy needs headers))
$(if $(and $(filter admin,$(FEAT_ON)),$(if $(filter account,$(FEAT_ON)),,x)),$(error feature admin needs account))
$(if $(and $(filter handover,$(FEAT_ON)),$(if $(filter firewall,$(FEAT_ON)),,x)),$(error feature handover needs firewall))
files_ja4        := src/ja4.c src/vendor/sha256.c
files_lists      := src/hostset.c
files_netsrc     := src/fetch.c
files_classifier := src/classify.c
files_balance    := src/lb.c src/health.c
files_via        := src/chain.c
files_ratelimit  := src/ratelimit.c
files_proxyproto := src/proxyproto.c
files_account    := src/account.c
files_admin      := src/admin.c src/metrics.c src/ctl.c
files_events     := src/events.c
files_httpproxy  := src/httpproxy.c
files_socks      := src/socks.c
files_headers    := src/headers.c
files_upgrade    := src/upgrade.c
files_dns        := src/dns.c
files_pages      := src/pages.c
files_firewall   := src/syschange.c src/fwlog.c src/json.c src/vendor/sha256.c
files_handover   := src/handover.c src/nfct.c src/firstbytes.c src/ctlask.c
files_quic       := src/quic.c src/quicrelay.c src/ctlask.c src/opener.c src/vendor/aes128.c src/vendor/gcm.c src/vendor/hkdf.c src/vendor/sha256.c
FEAT_FILES := $(foreach f,$(FULL_FEATURES),$(files_$(f)))
FEAT_DEFS  := $(foreach f,$(FULL_FEATURES),-DFEAT_$(f)=$(if $(filter $(f),$(FEAT_ON)),1,0)) \
              -DTITER_FEATURES='"$(or $(FEAT_ON),minimal)"'
empty :=
space := $(empty) $(empty)
OBJDIR   ?= build/obj
BIN      ?= titer
TESTDIR  ?= build/test
# extra link flags for the unit tests only (make cross: the musl loader of the cross toolchain)
TEST_LDFLAGS ?=
FEAT_STAMP := $(OBJDIR)/features.$(subst $(space),-,$(or $(strip $(FEAT_ON)),none))
CPPFLAGS += $(FEAT_DEFS)

# the system calls of each system: seccomp-bpf on Linux, pledge(2) on OpenBSD (titer.conf(5) seccomp)
ifneq ($(BSD_OS),)
  SYS_OUT := src/seccomp.c
else
  SYS_OUT := src/pledge.c
endif
# FreeBSD: seccomp yes is capability mode; the calls of titer's own code that it refuses go to the sandbox helper
# (src/capsicum.c) through these wrappers (src/capwrap.c, linked into titer alone); uname(3) is an inline function over
# __xuname there, which is wrapped in its place
ifeq ($(UNAME_S),FreeBSD)
  CAP_WRAP := open openat fopen opendir scandir stat lstat fstatat access eaccess faccessat realpath readlink unlink \
              unlinkat rmdir mkdir mkdirat chmod fchmod rename renameat statfs statvfs connect bind sendto sendmsg getaddrinfo \
              getifaddrs __xuname sysctl sysctlbyname if_nametoindex kenv
  CAP_LD := $(foreach w,$(CAP_WRAP),-Xlinker --wrap=$(w))
endif
# sort: a file shared by two features (sha256.c: ja4 and quic) is built once
SRC      := $(sort $(filter-out $(FEAT_FILES) $(SYS_OUT),$(wildcard src/*.c) $(wildcard src/vendor/*.c)) \
            $(foreach f,$(FEAT_ON),$(files_$(f))) $(foreach f,$(FEAT_OFF),src/off/$(f).c))
LIBSRC   := $(filter-out src/main.c src/capwrap.c,$(SRC))
HDR      := $(wildcard src/*.h) $(wildcard src/vendor/*.h)
OBJ      := $(SRC:src/%.c=$(OBJDIR)/%.o)
LIBOBJ   := $(filter-out $(OBJDIR)/main.o $(OBJDIR)/capwrap.o,$(OBJ))
# unit tests that need features: built and run only when those features are
needs_test_account    := account
needs_test_admin      := admin account events netsrc balance
needs_test_chain      := via balance
needs_test_fetch      := netsrc classifier
needs_test_hostset    := lists
needs_test_lb         := balance
needs_test_admin_http := admin
needs_test_live       := admin account events classifier httpproxy balance netsrc lists dns
needs_test_proxyproto := proxyproto
needs_test_ratelimit  := ratelimit
needs_test_sha256     := ja4
needs_test_tls_hello  := ja4
needs_test_httpproxy  := httpproxy
needs_test_socks      := socks
needs_test_headers    := headers
needs_test_dns        := dns
needs_test_dns_thread := dns
needs_test_quic       := quic
needs_test_quicrelay  := quic
needs_test_fwlog      := firewall
needs_test_journal_json := firewall
needs_test_nfct       := handover
needs_test_firstbytes := handover
needs_test_pfrules    := firewall
needs_test_oom        := $(SYS_FEATURES)
needs_test_rules      := $(FULL_FEATURES)
needs_test_config     := $(FULL_FEATURES)
TESTS_ALL := $(patsubst tests/unit/%.c,%,$(wildcard tests/unit/test_*.c))
# tests of Linux interfaces (seccomp-bpf, Landlock, capabilities): Linux only; FreeBSD's capability mode has
# tests/freebsd/test_capsicum.sh
LINUX_TESTS := test_seccomp test_landlock test_priv
TESTS    := $(foreach t,$(TESTS_ALL),$(if $(filter-out $(FEAT_ON),$(needs_$(t))),,$(t)))
ifneq ($(BSD_OS),)
  TESTS  := $(filter-out $(LINUX_TESTS),$(TESTS))
endif
SANFLAGS := -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all

all: titer

$(BIN): $(OBJ)
	$(CC) $(THREADS) $(CFLAGS) $(HARDEN_LD) $(LDFLAGS) $(CAP_LD) -o $@ $^ $(LDLIBS)

$(FEAT_STAMP):
	@mkdir -p $(OBJDIR)
	@rm -f $(OBJDIR)/features.*
	@touch $@

# the build beside TITER_VERSION (src/build.c; titer -V, GET /api/v1/status, /stats, titer_build_info, the panel):
# TITER_BUILD_COMMIT and TITER_BUILD_PACKAGE when given; else the file .titer-build of a tree without git, written by
# the packaging (the commit on its first line, the package version on its second); else, in a work tree, the commit,
# with -dirty when tracked files have changes not committed. Letters, digits and . _ + - only, 40 at most each.
# build.o alone is built again when they change (the stamp file's name holds them, as FEAT_STAMP's the features).
BUILD_FILE    := $(wildcard .titer-build)
build_clean    = $(shell printf '%s' '$(subst ','',$(1))' | tr -cd 'A-Za-z0-9._+-' | cut -c1-40)
BUILD_COMMIT  := $(call build_clean,$(or $(TITER_BUILD_COMMIT),$(if $(BUILD_FILE),$(shell sed -n 1p $(BUILD_FILE)),$(shell \
                   [ -e .git ] && c=$$(git rev-parse --short=8 HEAD 2> /dev/null) && { git diff --quiet HEAD -- 2> /dev/null \
                   && echo $$c || echo $$c-dirty; }))))
BUILD_PACKAGE := $(call build_clean,$(or $(TITER_BUILD_PACKAGE),$(if $(BUILD_FILE),$(shell sed -n 2p $(BUILD_FILE)))))
BUILD_STAMP   := $(OBJDIR)/buildid.$(or $(BUILD_COMMIT),none).$(or $(BUILD_PACKAGE),none)
$(BUILD_STAMP):
	@mkdir -p $(OBJDIR)
	@rm -f $(OBJDIR)/buildid.*
	@touch $@
$(OBJDIR)/build.o: $(BUILD_STAMP)
$(OBJDIR)/build.o: CPPFLAGS += -DTITER_BUILD_COMMIT='"$(BUILD_COMMIT)"' -DTITER_BUILD_PACKAGE='"$(BUILD_PACKAGE)"'

$(OBJDIR)/%.o: src/%.c $(HDR) $(FEAT_STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(HARDEN) $(CFLAGS) -c -o $@ $<

# ---- unit tests ------------------------------------------------------------
$(TESTDIR)/%: tests/unit/%.c $(LIBOBJ) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(LIBOBJ) $(TEST_LDFLAGS) $(LDLIBS)

# test_oom: allocation-failure injection and a small RULES_MAX (see the file header); only
# rules.c depends on RULES_MAX, the other objects are shared
$(OBJDIR)-oom/rules.o: src/rules.c $(HDR) $(FEAT_STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) -DRULES_MAX=64 $(STD) $(THREADS) $(WARN) $(WERROR) $(HARDEN) $(CFLAGS) -c -o $@ $<

# --wrap only reaches calls between object files: with link-time optimization from the distribution's
# flags (-flto -ffat-lto-objects in Fedora and Ubuntu package builds) these links use the objects' plain code
WRAP_LD = $(if $(findstring -ffat-lto-objects,$(CFLAGS)),-fno-lto)

$(TESTDIR)/test_oom: tests/unit/test_oom.c $(filter-out $(OBJDIR)/rules.o,$(LIBOBJ)) $(OBJDIR)-oom/rules.o $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) -DRULES_MAX=64 $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) $(WRAP_LD) -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=strndup -o $@ $< $(filter-out $(OBJDIR)/rules.o,$(LIBOBJ)) $(OBJDIR)-oom/rules.o $(TEST_LDFLAGS) $(LDLIBS)

# titer with timer insertions and epoll_ctl calls failing on request (tests/unit/faults.c, tests/integ/test_faults.py).
# --wrap works because theap_set is called across object files; not with SMALL=1 (link-time
# optimization may resolve the call inside one unit).
# the event queue's changes: epoll on Linux, titer's evq functions over kqueue elsewhere (tests/unit/faults.c)
FAULT_WRAP = $(if $(filter Linux,$(UNAME_S)),--wrap=epoll_ctl$(comma)--wrap=epoll_create1,--wrap=evq_open$(comma)--wrap=evq_add$(comma)--wrap=evq_mod)
$(TESTDIR)/titer-faults: tests/unit/faults.c $(OBJ) $(HDR)
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(HARDEN) $(CFLAGS) $(HARDEN_LD) $(LDFLAGS) $(CAP_LD) $(WRAP_LD) -Wl,--wrap=theap_set,$(FAULT_WRAP) -o $@ $< $(OBJ) $(LDLIBS)

# test_users: users.c is built into the test itself (with a counter in the constant-time compare)
$(TESTDIR)/test_users: tests/unit/test_users.c src/users.c $(filter-out $(OBJDIR)/users.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/users.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_quicrelay: quicrelay.c is built into the test itself (with one hash bucket)
$(TESTDIR)/test_quicrelay: tests/unit/test_quicrelay.c src/quicrelay.c $(filter-out $(OBJDIR)/quicrelay.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/quicrelay.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_admin_http: admin.c is built into the test itself (as in a titer without upgrade)
$(TESTDIR)/test_admin_http: tests/unit/test_admin_http.c src/admin.c $(filter-out $(OBJDIR)/admin.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/admin.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_dns_thread: dns.c is built into the test itself
$(TESTDIR)/test_dns_thread: tests/unit/test_dns_thread.c src/dns.c $(filter-out $(OBJDIR)/dns.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/dns.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_pfrules: syschange.c is built into the test itself with the pf anchor's text (TITER_PF_TEXT), on every system
$(TESTDIR)/test_pfrules: tests/unit/test_pfrules.c src/syschange.c $(filter-out $(OBJDIR)/syschange.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/syschange.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_priv: priv.c is built into the test itself
$(TESTDIR)/test_priv: tests/unit/test_priv.c src/priv.c $(filter-out $(OBJDIR)/priv.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/priv.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_climit: climit.c is built into the test itself (with a lock that can turn the limit off)
$(TESTDIR)/test_climit: tests/unit/test_climit.c src/climit.c $(filter-out $(OBJDIR)/climit.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/climit.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_resolve: resolve.c is built into the test itself (with a getaddrinfo that can be held)
$(TESTDIR)/test_resolve: tests/unit/test_resolve.c src/resolve.c $(filter-out $(OBJDIR)/resolve.o,$(LIBOBJ)) $(HDR) tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(CPPFLAGS) $(STD) $(THREADS) $(WARN) $(WERROR) $(CFLAGS) -o $@ $< $(filter-out $(OBJDIR)/resolve.o,$(LIBOBJ)) $(TEST_LDFLAGS) $(LDLIBS)

# test_supervise: titer-supervise built with tests/unit/supervise-child.sh in place of titer (libc only); both paths
# relative to the top of the tree, where the tests run (the cross build compiles under /src, runs on the host), and
# TEST_LDFLAGS as for every test (the loader of the cross build)
$(TESTDIR)/titer-supervise: src/supervise/titer-supervise.c tests/unit/supervise-child.sh
	@mkdir -p $(TESTDIR)
	$(CC) $(STD) $(WARN) $(WERROR) $(CFLAGS) -DTITER_BIN='"tests/unit/supervise-child.sh"' -DSUP_LOG_FROM_ENV -o $@ $< $(TEST_LDFLAGS)
$(TESTDIR)/test_supervise: tests/unit/test_supervise.c $(TESTDIR)/titer-supervise tests/unit/t.h
	@mkdir -p $(TESTDIR)
	$(CC) $(STD) $(WARN) $(WERROR) $(CFLAGS) -DSUP_BIN='"$(TESTDIR)/titer-supervise"' -o $@ $< $(TEST_LDFLAGS)

# titer-supervise of rc.d on OpenBSD and FreeBSD (packaging/openbsd/titer.rc, packaging/freebsd/titer.rc): titer
# started again after a crash, and the new binary of an upgrade started as its child
titer-supervise: src/supervise/titer-supervise.c
	$(CC) $(STD) $(WARN) $(WERROR) $(HARDEN) $(CFLAGS) $(HARDEN_LD) $(LDFLAGS) -DTITER_BIN='"$(SBINDIR)/titer"' -o $@ $<

# titer-opener of rc.d on OpenBSD (packaging/openbsd/titeropener.rc): the root daemon that makes the reply sockets of
# QUIC flows for titer running as its user (titer-opener(8)); the records of src/opener.c, not its client
titer-opener: src/opener/titer-opener.c src/opener.c src/opener.h
	$(CC) $(CPPFLAGS) $(STD) $(WARN) $(WERROR) $(HARDEN) $(CFLAGS) $(HARDEN_LD) $(LDFLAGS) -DOPENER_RECORDS_ONLY -o $@ \
	  src/opener/titer-opener.c src/opener.c

# the CLI and documentation tests use every feature: they run with the full build; every build
# runs the feature test (what is built is accepted, what is not is refused by name)
FULL_ONLY = $(if $(FEAT_OFF),@echo "($(MAKE) FEATURES=$(or $(FEAT_ON),minimal): CLI and documentation tests need the full build)",$(1))
# the documented outputs are those of the default build (full)
DEFAULT_ONLY = $(if $(FEAT_OFF),@echo "($(MAKE) FEATURES=$(or $(FEAT_ON),minimal): documentation tests need the default build)",$(1))

test: titer $(TESTS:%=$(TESTDIR)/%)
	@set -e; for t in $(TESTS); do $(TESTDIR)/$$t; done
	@tests/cli/test_features.sh ./titer "$(FEAT_ON)"
	$(call FULL_ONLY,@tests/cli/test_cli.sh ./titer)
	$(call DEFAULT_ONLY,@python3 tests/doctest.py ./titer)

# every feature alone (with what it needs) and every feature left out: each builds, links and
# passes the feature test (~2 min)
features-matrix:
	@set -e; for f in $(FULL_FEATURES); do \
	  only="$$f"; case $$f in events) only="netsrc events";; admin) only="account admin";; handover) only="firewall handover";; httpproxy) only="headers httpproxy";; esac; \
	  but=" $(FULL_FEATURES) "; but="$${but/ $$f / }"; \
	  case $$f in netsrc) but="$${but/ events / }";; account) but="$${but/ admin / }";; headers) but="$${but/ httpproxy / }";; firewall) but="$${but/ handover / }";; esac; \
	  for set in "$$only" "$$but"; do \
	    $(MAKE) -s clean; $(MAKE) -s -j$$(nproc) FEATURES="$$set" WERROR=-Werror titer || exit 1; \
	    tests/cli/test_features.sh ./titer "$$set" | tail -1; test "$${PIPESTATUS[0]}" -eq 0; \
	  done; \
	done; $(MAKE) -s clean; echo "features matrix: every feature alone and every feature left out builds and passes"

# each explicit proxy alone, and header privacy alone: its lab test with a titer that has only it
# (code they share, such as logins and the resolver, must not depend on another feature)
features-labs:
	@set -e; for f in httpproxy socks headers; do d=build/only-$$f; set="$$f"; test $$f != httpproxy || set="headers httpproxy"; \
	  $(MAKE) -s -j$$(nproc) FEATURES="$$set" OBJDIR=$$d BIN=$$d/titer WERROR=-Werror $$d/titer; done
	set -o pipefail; python3 tests/integ/test_proxy.py build/only-httpproxy/titer | tail -1
	set -o pipefail; python3 tests/integ/test_socks.py build/only-socks/titer | tail -1
	set -o pipefail; python3 tests/integ/test_headers.py build/only-headers/titer | tail -1

# the stripped SMALL=1 sizes of the presets into build/sizes.txt (and each preset's feature test): `make sizes`
# prints them; chapter 2 of the handbook quotes the sizes of the release. SIZES_JOBS: the submakes' -j (default:
# every CPU)
SIZES_JOBS ?= -j$(shell nproc)
sizes-measure:
	@set -e; : > build/sizes.new; for p in minimal: "forward:$(PRESET_forward)" "full:$(FULL_FEATURES)"; do set=$${p%%:*}; \
	  d=build/size-$$set; $(MAKE) -s $(SIZES_JOBS) FEATURES=$$set SMALL=1 WERROR=-Werror OBJDIR=$$d BIN=$$d/titer $$d/titer; \
	  strip -o build/titer-$$set $$d/titer; feat="$$(build/titer-$$set -V | sed -n 's/^features: //p')"; \
	  tests/cli/test_features.sh build/titer-$$set "$${p#*:}" | tail -1; test $${PIPESTATUS[0]} -eq 0; \
	  printf '%-8s %7d bytes stripped (SMALL=1): %s\n' $$set $$(stat -c %s build/titer-$$set) "$$feat"; \
	  echo "$$set $$(stat -c %s build/titer-$$set)" >> build/sizes.new; done; \
	  echo "compiler $$($(CC) --version | head -n 1 | sed 's/^[^ ]* ([^)]*) /gcc /') on $$(uname -m)" >> build/sizes.new; \
	  cp build/sizes.new build/sizes.txt
sizes: sizes-measure
	set -o pipefail; python3 tests/integ/test_proxy.py build/titer-forward | tail -1

# cross builds (docs/DEVELOPER.md): static musl binaries for x86_64 aarch64 armv7 mipsel mips, built with the
# toolchains of the OpenWrt SDK images and tested under qemu-user (packaging/cross-build.sh); the release
# binaries and SHA256SUMS land in build/release. One architecture: make cross CROSS_ARCHS=mips.
CROSS_ARCHS ?= x86_64 aarch64 armv7 mipsel mips
cross:
	packaging/cross-build.sh $(CROSS_ARCHS)

# the configuration set of the static binaries (make cross): build/release/titer-VERSION-etc.tar.gz with
# etc/titer (the default titer.conf and rules.conf, the examples of FEATURES) and etc/logrotate.d/titer, owned by root
RELEASE_DIR = build/release
config-tarball:
	mkdir -p $(RELEASE_DIR)
	set -e; d=$$(mktemp -d build/etc-tarball.XXXXXX); trap 'rm -rf "$$d"' EXIT; \
	  $(MAKE) --no-print-directory install-config DESTDIR=$(CURDIR)/$$d SYSCONFDIR=/etc; \
	  $(DIST_TAR) --sort=name --owner=0 --group=0 --numeric-owner --mtime=@$$(git log -1 --format=%ct 2> /dev/null || echo 0) \
	    -C $$d -czf $(RELEASE_DIR)/titer-$(VERSION)-etc.tar.gz etc

# the same checks with the glibc cross compilers of Debian/Ubuntu (gcc-TARGET), dynamically linked: each
# target whose compiler is installed is built with -Werror into build/cross-TARGET and run under qemu-user
# (binfmt). QEMU_LD_PREFIX points qemu at the target's libraries. i686-linux-gnu can be added: it is the one
# target where uint64_t is only 4-aligned.
CROSS_TARGETS ?= aarch64-linux-gnu arm-linux-gnueabihf mipsel-linux-gnu mips-linux-gnu
cross-glibc:
	@set -e; done=; for t in $(CROSS_TARGETS); do \
	  if ! command -v $$t-gcc >/dev/null; then echo "cross $$t: skipped, no $$t-gcc"; continue; fi; \
	  d=build/cross-$$t; export QEMU_LD_PREFIX=/usr/$$t; \
	  $(MAKE) -s -j$$(nproc) CC=$$t-gcc WERROR=-Werror OBJDIR=$$d/obj BIN=$$d/titer TESTDIR=$$d/test $$d/titer; \
	  $$d/titer -V >/dev/null; $$d/titer -t -c examples/titer.conf >/dev/null; \
	  $(MAKE) -s -j$$(nproc) CC=$$t-gcc WERROR=-Werror OBJDIR=$$d/obj BIN=$$d/titer TESTDIR=$$d/test test-only \
	    > $$d/test.log 2>&1 || { cat $$d/test.log; echo "cross $$t: unit tests failed"; exit 1; }; \
	  echo "cross $$t: built, titer -V and -t ran, $$(grep -c 'checks passed' $$d/test.log) unit tests passed"; \
	  done="$$done $$t"; done; test -n "$$done" || { echo "cross: no cross compiler installed"; exit 77; }

# integration tests in unprivileged network namespaces (exit 77 = skipped: tools missing). Where a test has no form on the
# system (the firewall tests outside Linux: they exit 77 with a SKIP line) the run goes on there (SKIP77, empty on Linux, where
# a test that exits 77 is a failure)
SKIP77 = $(if $(filter Linux,$(UNAME_S)),,|| [ $$? = 77 ])
integ: titer
	python3 tests/integ/test_transparent.py ./titer $(SKIP77)
	python3 tests/integ/test_routing.py ./titer $(SKIP77)
	python3 tests/integ/test_fw_bypass.py ./titer $(SKIP77)
	python3 tests/integ/test_fw_failclosed.py ./titer $(SKIP77)
	python3 tests/integ/test_fw_forward.py ./titer $(SKIP77)
	python3 tests/integ/test_fw_strict.py ./titer $(SKIP77)
	python3 tests/integ/test_handover.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_handover.py --flowtable ./titer || [ $$? = 77 ]
	python3 tests/integ/test_balance.py ./titer $(SKIP77)
	python3 tests/integ/test_reload.py ./titer $(SKIP77)
	python3 tests/integ/test_conf_reload.py ./titer $(SKIP77)
	python3 tests/integ/test_sources.py ./titer $(SKIP77)
	python3 tests/integ/test_admin.py ./titer $(SKIP77)
	python3 tests/integ/test_proxy.py ./titer $(SKIP77)
	python3 tests/integ/test_socks.py ./titer $(SKIP77)
	python3 tests/integ/test_keepalive.py ./titer $(SKIP77)
	python3 tests/integ/test_keepalive_window.py ./titer $(SKIP77)
	python3 tests/integ/test_splice_order.py ./titer $(SKIP77)
	python3 tests/integ/test_cmismatch.py ./titer $(SKIP77)
	python3 tests/integ/test_connect_alternates.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_answers.py ./titer $(SKIP77)
	python3 tests/integ/test_ownsockets.py ./titer $(SKIP77)
	python3 tests/integ/test_sni.py ./titer $(SKIP77)
	python3 tests/integ/test_tlsfacts.py ./titer $(SKIP77)
	python3 tests/integ/test_resources.py ./titer $(SKIP77)
	python3 tests/integ/test_dns.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_pwfile_resolve.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_quic.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_logging.py ./titer $(SKIP77)
	python3 tests/integ/test_events_format.py ./titer $(SKIP77)
	python3 tests/integ/test_headers.py ./titer $(SKIP77)
	python3 tests/integ/test_hardening.py ./titer $(SKIP77)
	python3 tests/integ/test_handbook.py ./titer $(SKIP77)
	$(MAKE) --no-print-directory integ-faults
	@$(MIN)
	python3 tests/integ/test_upgrade.py --without-upgrade build/min/titer ./titer $(SKIP77)
	python3 tests/integ/test_upgrade_supervised.py ./titer $(SKIP77)
	python3 tests/integ/test_systemd.py ./titer || [ $$? = 77 ]

# quick integration run, after the unit, CLI and documentation tests (judges mutants of src/proxy.c)
integ-quick: check
	python3 tests/integ/test_transparent.py --quick ./titer
	python3 tests/integ/test_routing.py ./titer
	python3 tests/integ/test_fw_bypass.py ./titer
	python3 tests/integ/test_fw_failclosed.py ./titer
	python3 tests/integ/test_fw_forward.py ./titer
	python3 tests/integ/test_fw_strict.py ./titer
	python3 tests/integ/test_handover.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_handover.py --flowtable ./titer || [ $$? = 77 ]
	python3 tests/integ/test_balance.py ./titer
	python3 tests/integ/test_reload.py ./titer
	python3 tests/integ/test_conf_reload.py ./titer
	python3 tests/integ/test_sources.py ./titer
	python3 tests/integ/test_admin.py ./titer
	python3 tests/integ/test_proxy.py ./titer
	python3 tests/integ/test_socks.py ./titer
	python3 tests/integ/test_keepalive.py ./titer
	python3 tests/integ/test_keepalive_window.py ./titer
	python3 tests/integ/test_splice_order.py ./titer
	python3 tests/integ/test_cmismatch.py ./titer
	python3 tests/integ/test_connect_alternates.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_answers.py ./titer
	python3 tests/integ/test_ownsockets.py ./titer
	python3 tests/integ/test_sni.py ./titer
	python3 tests/integ/test_tlsfacts.py ./titer
	python3 tests/integ/test_resources.py ./titer
	python3 tests/integ/test_dns.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_quic.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_logging.py ./titer
	python3 tests/integ/test_events_format.py ./titer
	python3 tests/integ/test_headers.py ./titer
	python3 tests/integ/test_hardening.py ./titer
	@$(MIN)
	python3 tests/integ/test_upgrade.py --without-upgrade build/min/titer ./titer
	python3 tests/integ/test_upgrade_supervised.py ./titer
	python3 tests/integ/test_systemd.py ./titer || [ $$? = 77 ]

# upstream lists, health checks, via and rate limits only (judges mutants of src/health.c)
integ-balance: check
	python3 tests/integ/test_balance.py ./titer

# rule and titer.conf reloads, network sources and rules added with titerctl (judges mutants of src/sources.c,
# src/live.c and src/fetch.c)
integ-sources: check
	python3 tests/integ/test_reload.py ./titer
	python3 tests/integ/test_conf_reload.py ./titer
	python3 tests/integ/test_sources.py ./titer
	python3 tests/integ/test_admin.py ./titer

# main.c: its reload handler and the order of the start (the user switch, then the system call filter)
integ-main: check
	python3 tests/integ/test_reload.py ./titer
	python3 tests/integ/test_conf_reload.py ./titer
	python3 tests/integ/test_sources.py ./titer
	python3 tests/integ/test_admin.py ./titer
	python3 tests/integ/test_hardening.py ./titer
	python3 tests/integ/test_quic.py ./titer || [ $$? = 77 ]

# the admin endpoint, titerctl, events and accounting, and the admin sockets across binary
# upgrades (judges mutants of src/admin.c, src/ctl.c, src/events.c and src/metrics.c)
integ-admin: check
	python3 tests/integ/test_admin.py ./titer
	@$(MIN)
	python3 tests/integ/test_upgrade.py --without-upgrade build/min/titer ./titer
	python3 tests/integ/test_upgrade_supervised.py ./titer

# the switch to an unprivileged user and the capabilities kept, systemd notifications, socket
# activation and binary upgrades (judges mutants of src/priv.c, src/sysd.c and src/upgrade.c; the quic
# listeners next to TCP ones on the same address too)
integ-hardening: check
	python3 tests/integ/test_hardening.py ./titer
	python3 tests/integ/test_quic.py ./titer || [ $$? = 77 ]
	@$(MIN)
	python3 tests/integ/test_upgrade.py --without-upgrade build/min/titer ./titer
	python3 tests/integ/test_upgrade_supervised.py ./titer

# binary upgrades only
integ-upgrade: check
	@$(MIN)
	python3 tests/integ/test_upgrade.py --without-upgrade build/min/titer ./titer
	python3 tests/integ/test_upgrade_supervised.py ./titer

# the shipped systemd units with the user's own service manager (skipped without one)
integ-systemd: titer
	python3 tests/integ/test_systemd.py ./titer || [ $$? = 77 ]

# header privacy only
integ-headers: check
	python3 tests/integ/test_headers.py ./titer

# Prometheus (127.0.0.1:9090) and Grafana (127.0.0.1:3000) with the titer dashboard, in Docker
# (packaging/monitoring); the Grafana admin password is generated once into packaging/monitoring/.env.
# Prometheus logs in to titer as `prometheus` with the password in packaging/monitoring/titer.password (mode 600):
# taken from the `prometheus:` line of TITER_ADMIN_USERS (titer's admin_users file) when that is set, otherwise
# generated once; the line for titer's admin_users file is printed
MONITORING_DATA ?= $(HOME)/.local/share/titer-monitoring
MONITORING = docker compose -f packaging/monitoring/docker-compose.yml --env-file packaging/monitoring/.env
MONITORING_PASSWORD = packaging/monitoring/titer.password
TITER_ADMIN_USERS ?=
monitoring-password:
	if [ -n "$(TITER_ADMIN_USERS)" ]; then \
	    grep -q '^prometheus:.' "$(TITER_ADMIN_USERS)" || { echo "monitoring-password: no prometheus login in $(TITER_ADMIN_USERS)"; exit 1; }; \
	    (umask 077; sed -n 's/^prometheus://p' "$(TITER_ADMIN_USERS)" | head -n 1 > $(MONITORING_PASSWORD)); \
	elif [ ! -s $(MONITORING_PASSWORD) ]; then \
	    (umask 077; openssl rand -hex 16 > $(MONITORING_PASSWORD)); \
	fi
	chmod 600 $(MONITORING_PASSWORD)
	@echo "titer's admin_users file needs the line: prometheus:$$(cat $(MONITORING_PASSWORD))"
monitoring-up: monitoring-password
	test -s packaging/monitoring/.env || (umask 077; printf 'GRAFANA_ADMIN_PASSWORD=%s\n' "$$(openssl rand -hex 12)" > packaging/monitoring/.env)
	grep -q '^MONITORING_UID=' packaging/monitoring/.env || printf 'MONITORING_UID=%s\nMONITORING_GID=%s\n' "$$(id -u)" "$$(id -g)" >> packaging/monitoring/.env
	grep -q '^MONITORING_DATA=' packaging/monitoring/.env || printf 'MONITORING_DATA=%s\n' "$(MONITORING_DATA)" >> packaging/monitoring/.env
	install -d -m 700 $$(sed -n 's/^MONITORING_DATA=//p' packaging/monitoring/.env)/prometheus
	$(MONITORING) up -d
	@echo "Prometheus http://127.0.0.1:9090  Grafana http://127.0.0.1:3000 (admin password in packaging/monitoring/.env)"

monitoring-down:
	$(MONITORING) down

# Prometheus and Grafana as native binaries for tests/integ/test_dashboard.py (it runs them inside its network
# namespaces, where Docker's network does not reach): taken from the images docker-compose.yml pins, into
# MONITORING_TOOLS (default ~/.cache/titer/monitoring, the test's TITER_MONITORING_DIR)
MONITORING_TOOLS ?= $(HOME)/.cache/titer/monitoring
PROM_IMAGE    = $(shell sed -n 's/^ *image: *\(prom\/prometheus:.*\)/\1/p' packaging/monitoring/docker-compose.yml)
GRAFANA_IMAGE = $(shell sed -n 's/^ *image: *\(grafana\/grafana-oss:.*\)/\1/p' packaging/monitoring/docker-compose.yml)
monitoring-tools:
	install -d -m 755 $(MONITORING_TOOLS)
	docker pull -q $(PROM_IMAGE) >/dev/null && docker pull -q $(GRAFANA_IMAGE) >/dev/null
	c=$$(docker create $(PROM_IMAGE)) && docker cp $$c:/bin/prometheus $(MONITORING_TOOLS)/prometheus && \
	  docker cp $$c:/bin/promtool $(MONITORING_TOOLS)/promtool; r=$$?; docker rm $$c >/dev/null; exit $$r
	rm -rf $(MONITORING_TOOLS)/grafana
	c=$$(docker create $(GRAFANA_IMAGE)) && docker cp $$c:/usr/share/grafana $(MONITORING_TOOLS)/grafana; \
	  r=$$?; docker rm $$c >/dev/null; exit $$r
	$(MONITORING_TOOLS)/prometheus --version | head -1
	$(MONITORING_TOOLS)/grafana/bin/grafana --version

integ-dashboard: titer
	python3 tests/integ/test_dashboard.py ./titer
# the real servers of tests/integ/test_servers.py and test_proxy_users_net.py: Redis pulled, Riak KV built with
# leveldb
SERVERS_REDIS  = redis:7.4.12-alpine
servers-images:
	docker pull -q $(SERVERS_REDIS) >/dev/null
	docker build -q -t titer-test-riak:2.2.3 -f tests/integ/servers/riak.Dockerfile tests/integ/servers >/dev/null
	@echo "servers-images: $(SERVERS_REDIS) titer-test-riak:2.2.3"

integ-servers: titer
	python3 tests/integ/test_servers.py ./titer
	python3 tests/integ/test_proxy_users_net.py ./titer
	python3 tests/integ/test_redis_pwfile.py ./titer

# the lab blocks of the handbook's chapters, run as written (a full build: chapters 7 and 9 use quic and dns
# listeners)
integ-handbook: titer
	python3 tests/integ/test_handbook.py ./titer

# handbook chapter 19's Kubernetes manifests and checks in a local kind cluster (docker, kind and kubectl on PATH or
# in ~/.cache/titer/kube/bin; the image of make container): opt-in, a few minutes
integ-kube: container
	TITER_KUBE=1 TITER_KUBE_IMAGE=titer:$(VERSION) python3 tests/integ/test_kube.py

integ-proxyproto-servers: titer
	python3 tests/integ/test_proxyproto_servers.py ./titer || [ $$? = 77 ]
# what stands in for AWS and Alibaba Cloud: an AWS NLB's PROXY v2 header with AWS's TLVs sent by HAProxy (a capped
# container, haproxy:3.0-alpine), and the clouds' metadata addresses in a network namespace
integ-cloud: titer
	python3 tests/integ/test_aws_proxyv2.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_cloud_metadata.py ./titer || [ $$? = 77 ]
integ-units: titer
	python3 tests/integ/test_units_systemd.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_unit_nflog.py ./titer || [ $$? = 77 ]
integ-dhcp:
	python3 tests/integ/test_dhcp.py || [ $$? = 77 ]
integ-messages: titer
	python3 tests/integ/test_messages.py ./titer

# the explicit proxies and the sni listener only (judges mutants of src/httpproxy.c, src/socks.c and src/resolve.c)
integ-proxy: check
	python3 tests/integ/test_proxy.py ./titer
	python3 tests/integ/test_socks.py ./titer
	python3 tests/integ/test_keepalive.py ./titer
	python3 tests/integ/test_keepalive_window.py ./titer
	python3 tests/integ/test_splice_order.py ./titer
	python3 tests/integ/test_cmismatch.py ./titer
	python3 tests/integ/test_connect_alternates.py ./titer || [ $$? = 77 ]
	python3 tests/integ/test_answers.py ./titer
	python3 tests/integ/test_ownsockets.py ./titer
	python3 tests/integ/test_sni.py ./titer
	python3 tests/integ/test_tlsfacts.py ./titer

# timer insertions failing on request, with build/test/titer-faults (judges the mutants of src/proxy.c
# that integ-quick leaves alive)
integ-faults: titer $(TESTDIR)/titer-faults
	python3 tests/integ/test_faults.py $(TESTDIR)/titer-faults || [ $$? = 77 ]

# the dns listener only (judges mutants of src/dns.c)
integ-dns: check
	python3 tests/integ/test_dns.py ./titer || [ $$? = 77 ]

# the quic listener only, HTTP/3 with aioquic (judges mutants of src/quicrelay.c; skipped without aioquic)
integ-quic: check
	python3 tests/integ/test_quic.py ./titer || [ $$? = 77 ]

# the minimal build next to the full one, in build/min: the feature guards of the core can only
# be seen there (part of check: mutation testing judges them with it)
MIN = $(MAKE) -s --no-print-directory OBJDIR=build/min BIN=build/min/titer FEATURES=minimal build/min/titer

check-min:
	@$(MIN)
	@tests/cli/test_features.sh build/min/titer ""

# everything test-only runs, plus the CLI and documentation tests (used by mutation testing)
check: titer test-only $(if $(FEAT_OFF),,check-min)
	@tests/cli/test_features.sh ./titer "$(FEAT_ON)"
	@packaging/test-openwrt-dirs.sh > build/test-openwrt-dirs.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-openwrt-dirs.out; exit 1; }; tail -1 build/test-openwrt-dirs.out
	@packaging/test-openrc-running.sh > build/test-openrc-running.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-openrc-running.out; exit 1; }; tail -1 build/test-openrc-running.out
	@packaging/test-freebsd-rc-signal.sh > build/test-freebsd-rc-signal.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-freebsd-rc-signal.out; exit 1; }; tail -1 build/test-freebsd-rc-signal.out
	@tests/cli/test_syschange.sh ./titer > build/test-syschange.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-syschange.out; exit 1; }; tail -1 build/test-syschange.out
	@tests/cli/test_unit_distros.sh > build/test-unit-distros.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-unit-distros.out; exit 1; }; tail -1 build/test-unit-distros.out
	@tests/cli/test_i386_align.sh > build/test-i386-align.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-i386-align.out; exit 1; }; tail -1 build/test-i386-align.out
	$(call FULL_ONLY,@tests/cli/test_cli.sh ./titer)
	$(call DEFAULT_ONLY,@python3 tests/doctest.py ./titer)
	@tests/cli/test_dist.sh > build/test-dist.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-dist.out; exit 1; }; tail -1 build/test-dist.out
	@tests/cli/test_ci.sh > build/test-ci.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-ci.out; exit 1; }; tail -1 build/test-ci.out
	@tests/cli/test_feedsign.sh > build/test-feedsign.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-feedsign.out; exit 1; }; tail -1 build/test-feedsign.out
	@tests/cli/test_build_id.sh > build/test-build-id.out 2>&1 || { cat build/test-build-id.out; exit 1; }; \
	  tail -1 build/test-build-id.out
	@tests/cli/test_monitoring_pkg.sh > build/test-monitoring-pkg.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-monitoring-pkg.out; exit 1; }; tail -1 build/test-monitoring-pkg.out
	@tests/cli/test_cross_binfmt.sh > build/test-cross-binfmt.out 2>&1; r=$$?; [ $$r = 0 ] || [ $$r = 77 ] || \
	  { cat build/test-cross-binfmt.out; exit 1; }; tail -1 build/test-cross-binfmt.out
	@python3 tests/test_config_set.py > build/test-config-set.out 2>&1 || \
	  { cat build/test-config-set.out; exit 1; }; tail -1 build/test-config-set.out
	@python3 tests/test_mutate_runner.py > build/test-mutate-runner.out 2>&1 || \
	  { cat build/test-mutate-runner.out; exit 1; }; tail -1 build/test-mutate-runner.out
	@python3 tests/test_netlab_bridge.py > build/test-netlab-bridge.out 2>&1 || \
	  { cat build/test-netlab-bridge.out; exit 1; }; tail -1 build/test-netlab-bridge.out
	@python3 tests/test_ports.py > build/test-ports.out 2>&1 || \
	  { cat build/test-ports.out; exit 1; }; tail -1 build/test-ports.out
	@tests/cli/test_stop_titer.sh > build/test-stop-titer.out 2>&1 || \
	  { cat build/test-stop-titer.out; exit 1; }; tail -1 build/test-stop-titer.out
	@python3 tests/test_doctest.py ./titer > build/test-doctest.out 2>&1 || \
	  { cat build/test-doctest.out; exit 1; }; tail -1 build/test-doctest.out
	@python3 tests/test_handbook_check.py > build/test-handbook-check.out 2>&1 || \
	  { cat build/test-handbook-check.out; exit 1; }; tail -1 build/test-handbook-check.out
	@python3 tests/test_doc_checks.py ./titer > build/test-doc-checks.out 2>&1 || \
	  { cat build/test-doc-checks.out; exit 1; }; tail -1 build/test-doc-checks.out
	@python3 tests/synopsis_check.py ./titer > build/synopsis-check.out 2>&1 || \
	  { cat build/synopsis-check.out; exit 1; }; tail -1 build/synopsis-check.out

# unit, CLI and documentation tests with titer itself built under ASan+UBSan
asan:
	$(MAKE) --no-print-directory clean-test
	rm -rf build/obj titer
	$(MAKE) --no-print-directory check CFLAGS="$(SANFLAGS)"
	$(MAKE) --no-print-directory clean-test
	rm -rf build/obj titer

# ThreadSanitizer needs the address space without randomization: setarch -R on Linux, proccontrol -m aslr on FreeBSD
NO_ASLR = $(if $(filter FreeBSD,$(UNAME_S)),proccontrol -m aslr -s disable,setarch $$(uname -m) -R)
tsan:
	$(MAKE) --no-print-directory clean-test
	rm -rf build/obj titer
	$(NO_ASLR) $(MAKE) --no-print-directory test-only CFLAGS="-g -O1 -fsanitize=thread"
	$(MAKE) --no-print-directory clean-test
	rm -rf build/obj titer

valgrind:
	$(MAKE) --no-print-directory clean-test
	rm -rf build/obj titer
	$(MAKE) --no-print-directory test-only RUNNER="valgrind -q --error-exitcode=1 --leak-check=full --errors-for-leak-kinds=definite,indirect"
	$(MAKE) --no-print-directory clean-test

# everything the tests need, built but not run (mutation testing builds this once)
test-bins: titer $(TESTDIR)/titer-faults $(TESTS:%=$(TESTDIR)/%)
	$(if $(FEAT_OFF),,@$(MIN))

test-only: $(TESTS:%=$(TESTDIR)/%)
	@set -e; for t in $(TESTS); do $(RUNNER) $(TESTDIR)/$$t; done

clean-test:
	rm -rf $(TESTDIR)

# ---- the gate ----------------------------------------------------------------
# make check and the documentation checks of tests/doccheck.py (every documented feature has a test, the
# documents agree with the sources)
gate: check
	python3 tests/doccheck.py

# ---- mutation testing and reports -------------------------------------------
mutate:
	python3 tests/mutate.py --jobs $$(nproc)

# ---- install / packaging ---------------------------------------------------
static:
	$(MAKE) clean
	$(MAKE) HARDEN="-fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3" HARDEN_LD="-static" titer

install: titer
	install -D -m 755 titer $(DESTDIR)$(SBINDIR)/titer
	ln -sf titer $(DESTDIR)$(SBINDIR)/titerctl
	install -D -m 644 man/titer.8 $(DESTDIR)$(MANDIR)/man8/titer.8
	install -D -m 644 man/titerctl.8 $(DESTDIR)$(MANDIR)/man8/titerctl.8
	install -D -m 644 man/titer.conf.5 $(DESTDIR)$(MANDIR)/man5/titer.conf.5

# the systemd units and the sysusers file, with titer at $(SBINDIR)
install-systemd:
	install -d $(DESTDIR)$(UNITDIR) $(DESTDIR)$(SYSUSERSDIR)
	sed -e 's,/usr/sbin/titer,$(SBINDIR)/titer,g' -e 's,/etc/titer/,$(SYSCONFDIR)/titer/,g' packaging/systemd/titer.service > $(DESTDIR)$(UNITDIR)/titer.service
	install -m 644 packaging/systemd/titer.socket $(DESTDIR)$(UNITDIR)/titer.socket
	install -m 644 packaging/systemd/titer.sysusers $(DESTDIR)$(SYSUSERSDIR)/titer.conf
	sed -e 's,/usr/sbin/titer,$(SBINDIR)/titer,g' -e 's,/etc/titer/,$(SYSCONFDIR)/titer/,g' packaging/systemd/titer@.service > '$(DESTDIR)$(UNITDIR)/titer@.service'
	sed -e 's,/usr/sbin/titer,$(SBINDIR)/titer,g' -e 's,/etc/titer/,$(SYSCONFDIR)/titer/,g' packaging/systemd/titer-system.service > $(DESTDIR)$(UNITDIR)/titer-system.service
	sed -e 's,/usr/sbin/titer,$(SBINDIR)/titer,g' -e 's,/etc/titer/,$(SYSCONFDIR)/titer/,g' packaging/systemd/titer-system@.service > '$(DESTDIR)$(UNITDIR)/titer-system@.service'
	chmod 644 $(DESTDIR)$(UNITDIR)/titer.service '$(DESTDIR)$(UNITDIR)/titer@.service' $(DESTDIR)$(UNITDIR)/titer-system.service '$(DESTDIR)$(UNITDIR)/titer-system@.service'

# OpenBSD (docs/INSTALL.md "OpenBSD"): titer, titerctl and the manual pages, the rc.d(8) script, and titer.conf
# with its sockets in /var/run/titer and the user _titer (an existing titer.conf or rules.conf is kept)
install-openbsd: titer titer-supervise titer-opener
	install -d -m 755 $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man8 \
	  $(DESTDIR)$(SYSCONFDIR)/rc.d $(DESTDIR)$(SYSCONFDIR)/titer $(DESTDIR)$(PREFIX)/share/examples/titer
	install -m 755 titer $(DESTDIR)$(SBINDIR)/titer
	install -m 755 titer-supervise $(DESTDIR)$(SBINDIR)/titer-supervise
	install -d -m 755 $(DESTDIR)$(PREFIX)/libexec/titer
	install -m 755 titer-opener $(DESTDIR)$(PREFIX)/libexec/titer/titer-opener
	sed 's,/usr/local/libexec/titer/titer-opener,$(PREFIX)/libexec/titer/titer-opener,g' packaging/openbsd/titeropener.rc \
	  > $(DESTDIR)$(SYSCONFDIR)/rc.d/titeropener
	chmod 555 $(DESTDIR)$(SYSCONFDIR)/rc.d/titeropener
	install -m 644 packaging/openbsd/newsyslog.conf $(DESTDIR)$(PREFIX)/share/examples/titer/newsyslog.conf
	ln -sf titer $(DESTDIR)$(SBINDIR)/titerctl
	install -m 644 man/titer.8 man/titerctl.8 man/titer-opener.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 644 man/titer.conf.5 $(DESTDIR)$(MANDIR)/man5/
	sed 's,/usr/local/sbin/titer,$(SBINDIR)/titer,g' packaging/openbsd/titer.rc > $(DESTDIR)$(SYSCONFDIR)/rc.d/titer
	chmod 555 $(DESTDIR)$(SYSCONFDIR)/rc.d/titer
	test -e $(DESTDIR)$(SYSCONFDIR)/titer/titer.conf || { sed 's,/run/titer/,/var/run/titer/,g' packaging/etc/titer.conf; \
	  printf '\n# the user titer switches to once its listeners are open\nuser _titer\n# titer'"'"'s own messages (rc.d puts it in the background)\nerror_log syslog\n'; } > $(DESTDIR)$(SYSCONFDIR)/titer/titer.conf
	test -e $(DESTDIR)$(SYSCONFDIR)/titer/rules.conf || install -m 644 packaging/etc/rules.conf $(DESTDIR)$(SYSCONFDIR)/titer/rules.conf
# FreeBSD (docs/INSTALL.md "FreeBSD"): titer, titerctl and the manual pages, the rc(8) script under daemon(8), and
# titer.conf in PREFIX/etc/titer (hier(7): the configuration of a program not of the base system) with its sockets in
# /var/run/titer and its messages to syslog (an existing titer.conf or rules.conf is kept)
FREEBSD_ETC ?= $(PREFIX)/etc
# titer.conf and rules.conf are installed only where neither a file nor a link has the name (the directory may be
# titer's user's, docs/INSTALL.md), by install(1), which puts a new file in place by a rename: no link is written
# through. The FreeBSD titer.conf is made in the build tree first.
build/freebsd/titer.conf: packaging/etc/titer.conf
	mkdir -p build/freebsd
	{ sed 's,/run/titer/,/var/run/titer/,g' packaging/etc/titer.conf; \
	  printf '\n# titer'"'"'s own messages (daemon(8) and titer-supervise keep it in the background)\nerror_log syslog\n'; } > $@
install-freebsd: titer titer-supervise build/freebsd/titer.conf
	install -d -m 755 $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man8 \
	  $(DESTDIR)$(FREEBSD_ETC)/rc.d $(DESTDIR)$(FREEBSD_ETC)/titer
	install -m 755 titer $(DESTDIR)$(SBINDIR)/titer
	install -m 755 titer-supervise $(DESTDIR)$(SBINDIR)/titer-supervise
	ln -sf titer $(DESTDIR)$(SBINDIR)/titerctl
	install -m 644 man/titer.8 man/titerctl.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 644 man/titer.conf.5 $(DESTDIR)$(MANDIR)/man5/
	sed -e 's,/usr/local/sbin/titer,$(SBINDIR)/titer,g' -e 's,/usr/local/etc/titer,$(FREEBSD_ETC)/titer,g' \
	  -e 's,/usr/local/etc/rc.d,$(FREEBSD_ETC)/rc.d,g' packaging/freebsd/titer.rc > $(DESTDIR)$(FREEBSD_ETC)/rc.d/titer
	chmod 555 $(DESTDIR)$(FREEBSD_ETC)/rc.d/titer
	test -e $(DESTDIR)$(FREEBSD_ETC)/titer/titer.conf || test -L $(DESTDIR)$(FREEBSD_ETC)/titer/titer.conf || \
	  install -m 644 build/freebsd/titer.conf $(DESTDIR)$(FREEBSD_ETC)/titer/titer.conf
	test -e $(DESTDIR)$(FREEBSD_ETC)/titer/rules.conf || test -L $(DESTDIR)$(FREEBSD_ETC)/titer/rules.conf || \
	  install -m 644 packaging/etc/rules.conf $(DESTDIR)$(FREEBSD_ETC)/titer/rules.conf

# the OpenRC script and its settings (Alpine; docs/INSTALL.md "Alpine")
install-openrc:
	install -D -m 755 packaging/openrc/titer.initd $(DESTDIR)$(SYSCONFDIR)/init.d/titer
	install -D -m 644 packaging/openrc/titer.confd $(DESTDIR)$(SYSCONFDIR)/conf.d/titer

# titer-monitoring (docs/INSTALL.md "titer-monitoring", titer-monitoring(8)): Prometheus and Grafana for the
# local titer, started only by titer-monitoring enable. install-monitoring: the command, its configuration in
# $(SYSCONFDIR)/titer-monitoring (an existing file is kept), the alert rules and the dashboard;
# install-monitoring-systemd the units and the sysusers file, install-monitoring-openrc the OpenRC scripts
MON = packaging/monitoring/package
MON_SED = sed -e 's,/usr/sbin/titer-monitoring,$(SBINDIR)/titer-monitoring,g' -e 's,/etc/titer-monitoring,$(SYSCONFDIR)/titer-monitoring,g' \
  -e 's,/etc/titer/,$(SYSCONFDIR)/titer/,g' -e 's,/usr/share/titer-monitoring,$(PREFIX)/share/titer-monitoring,g'
MON_CONF = titer-monitoring.conf prometheus.yml grafana.ini grafana/provisioning/datasources/prometheus.yml \
  grafana/provisioning/dashboards/titer.yml
install-monitoring:
	install -d -m 755 $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man8 $(DESTDIR)$(PREFIX)/share/titer-monitoring/dashboards \
	  $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/grafana/provisioning/datasources $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/grafana/provisioning/dashboards \
	  $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/grafana/provisioning/alerting $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/grafana/provisioning/plugins \
	  $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/grafana/provisioning/notifiers
	$(MON_SED) $(MON)/titer-monitoring > $(DESTDIR)$(SBINDIR)/titer-monitoring && chmod 755 $(DESTDIR)$(SBINDIR)/titer-monitoring
	install -m 644 man/titer-monitoring.8 $(DESTDIR)$(MANDIR)/man8/titer-monitoring.8
	install -m 644 packaging/monitoring/grafana/dashboards/titer.json $(DESTDIR)$(PREFIX)/share/titer-monitoring/dashboards/titer.json
	for f in $(MON_CONF); do test -e $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/$$f \
	  || { $(MON_SED) $(MON)/$$f > $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/$$f && chmod 644 $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/$$f; }; done
	test -e $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/alerts.yml \
	  || install -m 644 packaging/monitoring/alerts.yml $(DESTDIR)$(SYSCONFDIR)/titer-monitoring/alerts.yml

install-monitoring-systemd:
	install -d $(DESTDIR)$(UNITDIR) $(DESTDIR)$(SYSUSERSDIR)
	for u in titer-prometheus.service titer-grafana.service titer-monitoring.target; do \
	  $(MON_SED) $(MON)/$$u > $(DESTDIR)$(UNITDIR)/$$u && chmod 644 $(DESTDIR)$(UNITDIR)/$$u || exit 1; done
	install -m 644 $(MON)/titer-monitoring.sysusers $(DESTDIR)$(SYSUSERSDIR)/titer-monitoring.conf

install-monitoring-openrc:
	install -d $(DESTDIR)$(SYSCONFDIR)/init.d
	for s in titer-prometheus titer-grafana; do \
	  $(MON_SED) $(MON)/$$s.initd > $(DESTDIR)$(SYSCONFDIR)/init.d/$$s && chmod 755 $(DESTDIR)$(SYSCONFDIR)/init.d/$$s || exit 1; done

# The example configurations of examples/, installed (not active) into $(SYSCONFDIR)/titer/examples beside the
# default titer.conf, each where the build has the features its directives and rules need: NAME=FEATURES, the
# files NAME.conf, NAME.rules (EXAMPLE_RULES_NAME when another) and EXAMPLE_FILES_NAME. tests/test_config_set.py
# holds the list to what titer -t says of each example with the builds full, forward and minimal, and to
# examples/ (every configuration file of it in the list). make list-examples prints the files of FEATURES.
EXAMPLES := chain-edge=via,httpproxy,socks chain-hq=via,httpproxy dns=lists,ratelimit,admin,dns \
            elite=httpproxy,socks forward=via,ratelimit,admin,httpproxy,headers,socks \
            gateway=ja4,lists,classifier,ratelimit,admin quic=ja4,admin,quic reverse=balance,ratelimit,proxyproto,admin \
            sources=lists,netsrc,account,admin,events titer=ja4,balance,proxyproto,admin
EXAMPLE_RULES_titer := rules.conf
EXAMPLE_FILES_forward := users.example pages/auth.html pages/deny.html pages/error.html pages/limit.html
EXAMPLE_FILES_dns := lists/ads.hosts
EXAMPLE_FILES_gateway := lists/ads.hosts lists/work.txt
comma := ,
EXAMPLES_ON := $(foreach e,$(EXAMPLES),$(if $(filter-out $(FEAT_ON),$(subst $(comma), ,$(lastword $(subst =, ,$(e))))),,$(firstword $(subst =, ,$(e)))))
EXAMPLE_SET := $(sort $(foreach n,$(EXAMPLES_ON),$(n).conf $(or $(EXAMPLE_RULES_$(n)),$(n).rules) $(EXAMPLE_FILES_$(n))))
# FreeBSD and OpenBSD: no systemd units among the examples (the fetcher's schedule is cron(8) there)
ifneq ($(filter FreeBSD OpenBSD,$(UNAME_S)),)
EXAMPLE_SET := $(filter-out %.service %.timer,$(EXAMPLE_SET))
endif

list-examples:
	@$(if $(EXAMPLE_SET),printf '%s\n' $(EXAMPLE_SET),:)

# the examples of FEATURES into $(SYSCONFDIR)/titer/examples, the directories mode 0755 (titer refuses a pages
# directory others may write to); an existing file is kept
# EXAMPLESDIR: where install-examples puts them (a package may name a directory of root's outside that of titer.conf,
# such as /usr/local/share/examples/titer of hier(7))
EXAMPLESDIR ?= $(SYSCONFDIR)/titer/examples
install-examples:
	$(if $(EXAMPLE_SET),install -d -m 755 $(sort $(dir $(EXAMPLE_SET:%=$(DESTDIR)$(EXAMPLESDIR)/%))))
	for f in $(EXAMPLE_SET); do test -e $(DESTDIR)$(EXAMPLESDIR)/$$f \
	  || install -m 644 examples/$$f $(DESTDIR)$(EXAMPLESDIR)/$$f; done

# /etc/titer/titer.conf and rules.conf as the packages install them, and the examples (an existing file is kept)
install-config: install-examples
	install -d -m 755 $(DESTDIR)$(SYSCONFDIR)/titer
	for f in titer.conf rules.conf; do test -e $(DESTDIR)$(SYSCONFDIR)/titer/$$f \
	  || install -m 644 packaging/etc/$$f $(DESTDIR)$(SYSCONFDIR)/titer/$$f; done
	install -d -m 755 $(DESTDIR)$(SYSCONFDIR)/logrotate.d
	install -m 644 packaging/logrotate/titer $(DESTDIR)$(SYSCONFDIR)/logrotate.d/titer

# the documentation for administrators (the handbook, its chapters and diagrams, the references it links to) and
# the example configurations
DOC_FILES := README.md CHANGELOG.md docs/HANDBOOK.md docs/INSTALL.md docs/MONITORING.md \
             docs/ARCHITECTURE.md docs/BENCHMARKS.md docs/CATALOG.md \
             docs/ADMIN.md docs/DEPLOYMENT.md docs/CONCEPTS.md docs/COOKBOOK.md
# the examples of the documentation: the files of examples/ itself (those git holds in a checkout, else every
# file there); its directories lists and pages are installed as directories, the others not at all
DOC_EXAMPLES_SKIP = -e '^examples/lists/' -e '^examples/pages/'
IN_GIT = [ "$$(git rev-parse --show-toplevel 2>/dev/null)" = "$$(pwd -P)" ]
install-doc:
	install -d $(DESTDIR)$(DOCDIR)/docs/img $(DESTDIR)$(DOCDIR)/docs/handbook $(DESTDIR)$(DOCDIR)/examples/lists \
	  $(DESTDIR)$(DOCDIR)/examples/pages
	install -m 644 README.md CHANGELOG.md $(DESTDIR)$(DOCDIR)/
	install -m 644 $(filter docs/%,$(DOC_FILES)) $(DESTDIR)$(DOCDIR)/docs/
	install -m 644 docs/handbook/[0-9][0-9]-*.md $(DESTDIR)$(DOCDIR)/docs/handbook/
	install -m 644 docs/img/*.svg $(DESTDIR)$(DOCDIR)/docs/img/
	install -m 644 $$({ if $(IN_GIT); then git ls-files examples | grep -v '^examples/.*/'; else find examples -maxdepth 1 -type f; fi; } \
	  | grep -v $(DOC_EXAMPLES_SKIP) | sort) $(DESTDIR)$(DOCDIR)/examples/
	install -m 644 examples/lists/* $(DESTDIR)$(DOCDIR)/examples/lists/
	install -m 644 examples/pages/* $(DESTDIR)$(DOCDIR)/examples/pages/

# titer's licence and the third-party notices (docs/INSTALL.md "Licence"), into LICENSEDIR (default: the
# documentation directory); every package and the container image carry them, titer --licences prints them
LICENSEDIR ?= $(DOCDIR)
install-licences:
	install -D -m 644 LICENSE $(DESTDIR)$(LICENSEDIR)/LICENSE
	install -D -m 644 THIRD-PARTY-NOTICES $(DESTDIR)$(LICENSEDIR)/THIRD-PARTY-NOTICES

# everything a distribution package ships (docs/INSTALL.md, packaging/titer.spec, debian/rules)
install-package: install install-systemd install-config install-doc install-licences

# the release tarball: the files git tracks; outside a checkout (an unpacked tarball) the files of the source
# directories and the top-level files, without build outputs
DIST_DIRS  := src tests docs man debian packaging tools examples .github .copr
DIST_FILES := Makefile README.md CHANGELOG.md CONTRIBUTING.md LICENSE SECURITY.md THIRD-PARTY-NOTICES \
              TRADEMARKS.md .gitignore .dockerignore .titer-build
DIST_SKIP  := -e '^debian/titer/' -e '^debian/titer-doc/' -e '^debian/titer-monitoring/' -e '^debian/\.debhelper/' \
              -e '^debian/files$$' -e '\.substvars$$' -e '\.debhelper\.log$$' -e '^debian/debhelper-build-stamp$$' \
              -e '^access\.log$$' -e '/__pycache__/' -e '\.pyc$$'
# With SOURCE_DATE_EPOCH in the environment (the time of the released commit) the tarball does not depend on the
# checkout it is made from: every member has that time, owner and group 0 and the modes 644 or 755, the members are
# in the order of their names, and the gzip header holds neither a name nor a time.
# GNU tar's options (--transform, --mtime, --owner, --mode): tar on Linux, gtar (the package gtar) on FreeBSD and OpenBSD
DIST_TAR   := $(if $(filter FreeBSD OpenBSD,$(shell uname -s)),gtar,tar)
DIST_FIXED = $(if $(SOURCE_DATE_EPOCH),--mtime=@$(SOURCE_DATE_EPOCH) --owner=0 --group=0 --numeric-owner --mode=u+rw$(comma)go+r-w)
dist:
	mkdir -p build
	{ if $(IN_GIT); then git ls-files --cached; \
	  else find $(DIST_DIRS) -type f; ls -d $(DIST_FILES) 2> /dev/null; fi; } | LC_ALL=C sort -u \
	  | grep -v $(DIST_SKIP) \
	  | $(DIST_TAR) --transform 's,^,titer-$(VERSION)/,' $(DIST_FIXED) -I 'gzip -n' -cf build/titer-$(VERSION).tar.gz -T -
	@echo build/titer-$(VERSION).tar.gz

# native packages for this system (docs/INSTALL.md "Building the packages"); binary packages only, no source
# package (rpmbuild -bb, dpkg-buildpackage -b, abuild -r)
rpm: dist
	mkdir -p build/rpm
	rpmbuild -bb packaging/titer.spec --define "_topdir $(CURDIR)/build/rpm" --define "_sourcedir $(CURDIR)/build"
	@ls build/rpm/RPMS/*/*.rpm

# (the version of debian/changelog: VERSION, or VERSION-N with a package revision N)
deb:
	dpkg-buildpackage -b -us -uc
	mkdir -p build/pkg
	mv ../titer_$(VERSION)*_*.deb ../titer-doc_$(VERSION)*_all.deb ../titer-monitoring_$(VERSION)*_all.deb ../titer_$(VERSION)*_*.buildinfo \
	  ../titer_$(VERSION)*_*.changes build/pkg/
	# the debug symbol package of dh_strip (.deb on Debian, .ddeb on Ubuntu; none with DEB_BUILD_OPTIONS=noautodbgsym)
	for f in ../titer-dbgsym_$(VERSION)*_*.ddeb ../titer-dbgsym_$(VERSION)*_*.deb; do [ ! -e "$$f" ] || mv "$$f" build/pkg/; done
	@ls build/pkg/*.deb

# the Alpine packages (titer, titer-doc, titer-openrc, titer-monitoring), with abuild
# (alpine-sdk) and a signing key (abuild-keygen -a); NOCHECK=1 skips make test,
# APKREL=N also builds the same source as release N (the upgrade test of packaging/docker-test.sh)
apk: dist
	rm -rf build/apk && mkdir -p build/apk/titer build/pkg
	cp packaging/alpine/APKBUILD packaging/alpine/titer.pre-install packaging/alpine/titer.post-install packaging/alpine/titer.post-upgrade packaging/alpine/titer.pre-deinstall packaging/alpine/titer.post-deinstall packaging/alpine/titer-openrc.pre-deinstall \
	  packaging/alpine/titer-monitoring.pre-install packaging/alpine/titer-monitoring.post-upgrade packaging/alpine/titer-monitoring.pre-deinstall \
	  build/titer-$(VERSION).tar.gz build/apk/titer/
	$(if $(NOCHECK),echo 'options="!check"' >> build/apk/titer/APKBUILD)
	cd build/apk/titer && abuild $(ABUILD_FLAGS) checksum && REPODEST=$(CURDIR)/build/apk/repo abuild $(ABUILD_FLAGS) -r
	cp build/apk/repo/*/*/titer-*.apk build/pkg/
	$(if $(APKREL),sed -i 's/^pkgrel=.*/pkgrel=$(APKREL)/' build/apk/titer/APKBUILD && echo 'options="!check"' >> build/apk/titer/APKBUILD \
	  && cd build/apk/titer && REPODEST=$(CURDIR)/build/apk/repo abuild $(ABUILD_FLAGS) -r && cp $(CURDIR)/build/apk/repo/*/*/titer-*-r$(APKREL).apk $(CURDIR)/build/pkg/)
	@ls build/pkg/*.apk

# the container image (packaging/container/Dockerfile; docs/INSTALL.md "Container image") and its test
container:
	docker build -f packaging/container/Dockerfile -t titer:$(VERSION) .

container-test:
	packaging/test-container.sh titer:$(VERSION)

# the OpenWrt packages (packaging/openwrt; docs/INSTALL.md "OpenWrt") with the OpenWrt SDK images: OPENWRT_SDKS
# are openwrt/sdk tags; openwrt-test boots the x86-64 images in qemu and tests the packages there
OPENWRT_SDKS ?= x86-64-24.10.8 x86-64-25.12.6 ramips-mt7621-24.10.8 ath79-generic-24.10.8 mediatek-filogic-24.10.8 armsr-armv7-24.10.8
OPENWRT_RELEASES ?= 24.10.8 25.12.6
openwrt: dist
	packaging/openwrt-build.sh $(OPENWRT_SDKS)

openwrt-test: dist
	packaging/test-openwrt-dirs.sh
	packaging/openwrt-build.sh $(OPENWRT_RELEASES:%=x86-64-%)
	packaging/openwrt-test.sh $(OPENWRT_RELEASES)

# build, install, start under systemd or OpenRC and remove the packages in clean containers (packaging/docker-test.sh)
docker-test:
	packaging/docker-test.sh $(IMAGES)

# the package upgrade of a running unit: a restart after a change of the unit files, the binary upgrade otherwise
# (packaging/test-unit-restart.sh; the debs of Debian 13 in UNITRESTART_DIR, from make docker-test IMAGES=debian:13)
UNITRESTART_DIR ?= build/containers/debian-13
test-unit-restart:
	packaging/test-unit-restart.sh $(UNITRESTART_DIR)

# the low-port cleanup of the package scripts through a real upgrade (packaging/test-lowport-upgrade.sh; the debs of
# Debian 13 or the rpms of Fedora of this tree in LOWPORT_DIR, those of a tree before the refusal (commit fe051884) in
# LOWPORT_OLD_DIR, each built by packaging/container-build.sh; LOWPORT_MUTANT=1: the package of this tree without the
# cleanup call, whose checks fail)
LOWPORT_DIR ?= build/containers/debian-13
LOWPORT_OLD_DIR ?= build/containers-old/debian-13
test-lowport-upgrade:
	packaging/test-lowport-upgrade.sh $(LOWPORT_DIR) $(LOWPORT_OLD_DIR)

clean:
	rm -rf build titer titer-supervise titer-opener

.PHONY: gate servers-images integ-servers integ-handbook monitoring-tools integ-dashboard integ-cloud integ-kube integ-proxyproto-servers integ-units integ-dhcp integ-messages monitoring-password monitoring-up monitoring-down all features-matrix features-labs sizes sizes-measure cross cross-glibc check-min test-bins test check integ integ-quick integ-balance integ-sources integ-main integ-admin integ-headers integ-proxy integ-dns integ-quic integ-faults integ-hardening integ-upgrade integ-systemd asan tsan valgrind test-only clean-test mutate static install install-systemd install-openbsd install-freebsd install-openrc install-monitoring install-monitoring-systemd install-monitoring-openrc install-examples list-examples config-tarball install-config install-doc install-licences install-package dist rpm deb apk container container-test docker-test openwrt openwrt-test clean
