# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenWrt package (docs/INSTALL.md "OpenWrt"): a feed directory for the OpenWrt SDK or buildroot.
# Built by "make openwrt" (packaging/openwrt-build.sh) for OpenWrt 24.10 (.ipk) and 25.12 (.apk).
# Three variants of the same source, one installed at a time: titer (the full features), titer-forward
# (explicit HTTP proxy preset) and titer-mini (FEATURES=minimal), all built for size.

include $(TOPDIR)/rules.mk

PKG_NAME:=titer
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
# the source tarball is not published (no download URL): packaging/openwrt-build.sh puts the tarball of
# "make dist" into the SDK's dl/ and its hash into its copy of this file; no hash matches this one (fails closed)
PKG_HASH:=0000000000000000000000000000000000000000000000000000000000000000

PKG_MAINTAINER:=Arthur Tumanyan <arthurtumanyan@gmail.com>
# titer's licence (LICENSE); the third-party notices: THIRD-PARTY-NOTICES
PKG_LICENSE:=AGPL-3.0-only
PKG_LICENSE_FILES:=LICENSE THIRD-PARTY-NOTICES

# -Os comes with TARGET_CFLAGS; unused functions dropped and link-time optimization (titer's SMALL=1)
PKG_BUILD_FLAGS:=gc-sections lto
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

define Package/titer/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=Hostname-aware traffic router that never decrypts
  URL:=https://titer.network
  # 8-byte atomics come from libatomic on 32-bit targets without them (mips, for example); titer's
  # Makefile links it only where it is needed
  DEPENDS:=+libpthread +!ARCH_64BIT:libatomic
  USERID:=titer:titer
  PROVIDES:=titer
endef

# Every variant names every other one in its conflicts: opkg (24.10) checks only the conflicts of the package it
# installs, and a refusal by that check leaves nothing behind; one refused later (by a file another variant owns)
# stays in /usr/lib/opkg/status as wanted and blocks the next installations (docs/INSTALL.md "OpenWrt")

define Package/titer
  $(call Package/titer/Default)
  TITLE+= (all features)
  VARIANT:=full
  DEFAULT_VARIANT:=1
  CONFLICTS:=titer-forward titer-mini
endef

define Package/titer-forward
  $(call Package/titer/Default)
  TITLE+= (HTTP proxy preset)
  VARIANT:=forward
  CONFLICTS:=titer titer-mini
endef

define Package/titer-mini
  $(call Package/titer/Default)
  TITLE+= (minimal)
  VARIANT:=mini
  CONFLICTS:=titer titer-forward
endef

define Package/titer/description/Default
  titer routes TCP, TLS and QUIC connections by the host name the client asks for
  (HTTP Host, TLS SNI, QUIC Initial) without decrypting them. Needs only the C library.
  Licensed under the GNU Affero General Public License, version 3 only
  (/usr/share/doc/titer/LICENSE).
endef
define Package/titer/description
$(Package/titer/description/Default)
  Full variant: transparent, TPROXY, explicit HTTP and SOCKS (5, 4, 4a) proxy, reverse
  and SNI listeners, rules on names, lists, users and addresses, upstream chaining, metrics.
endef
define Package/titer-forward/description
$(Package/titer/description/Default)
  Forward variant: the explicit HTTP proxy with header privacy, host lists and upstream
  chaining, the transparent listener; no SOCKS proxy, no metrics endpoint, no titerctl.
endef
define Package/titer-mini/description
$(Package/titer/description/Default)
  Minimal variant: transparent, TPROXY, reverse and SNI listeners and rules; no HTTP or
  SOCKS proxy, no metrics endpoint, no titerctl.
endef

TITER_FEATURES_full:=full
TITER_FEATURES_forward:=forward
TITER_FEATURES_mini:=minimal
# the shipped titer.conf uses only listeners the variant has
TITER_CONF_full:=titer.conf
TITER_CONF_forward:=titer-forward.conf
TITER_CONF_mini:=titer-mini.conf

# titer's Makefile appends its own CPPFLAGS to the ones in the environment (MAKE_VARS); OpenWrt's
# toolchain brings the hardening flags (stack protector, fortify, PIE, relro), so titer's are left out
MAKE_FLAGS += \
	FEATURES=$(TITER_FEATURES_$(BUILD_VARIANT)) \
	HARDEN= HARDEN_LD= \
	titer

# the example configurations of /etc/titer/examples (not active) whose features the variant has: what
# "make list-examples FEATURES=..." of titer's Makefile prints (tests/test_config_set.py holds the two equal)
TITER_EXAMPLES_full:=chain-edge.conf chain-edge.rules chain-hq.conf chain-hq.rules dns.conf dns.rules elite.conf \
	elite.rules forward.conf forward.rules gateway.conf gateway.rules lists/ads.hosts lists/work.txt pages/auth.html \
	pages/deny.html pages/error.html pages/limit.html quic.conf quic.rules reverse.conf reverse.rules rules.conf \
	sources.conf sources.rules titer.conf users.example
TITER_EXAMPLES_forward:=chain-hq.conf chain-hq.rules
TITER_EXAMPLES_mini:=

TITER_EMPTY:=
TITER_SPACE:=$(TITER_EMPTY) $(TITER_EMPTY)
define TITER_NEWLINE


endef

# the examples are configuration files as well: an upgrade keeps their changes
define Package/titer/conffiles
/etc/config/titer
/etc/titer/titer.conf
/etc/titer/rules.conf
$(subst $(TITER_SPACE),$(TITER_NEWLINE),$(strip $(addprefix /etc/titer/examples/,$(TITER_EXAMPLES_$(BUILD_VARIANT))) $(TITER_BLOCKLISTS_$(BUILD_VARIANT))))
endef
Package/titer-forward/conffiles=$(Package/titer/conffiles)
Package/titer-mini/conffiles=$(Package/titer/conffiles)

# the removal (not an upgrade, not an image build) takes back every system change titer recorded, titer(8) "SYSTEM
# CHANGES": the service's stop (default_prerm, after this) takes back only the redirects and the policy routing;
# forwarding goes back to its value before here, and the journal goes with its last entry
define Package/titer/prerm
[ -n "$${IPKG_INSTROOT}" ] || [ "$${PKG_UPGRADE}" = 1 ] || [ ! -x /usr/sbin/titer ] || /usr/sbin/titer system undo || true
endef
Package/titer-forward/prerm=$(Package/titer/prerm)
Package/titer-mini/prerm=$(Package/titer/prerm)

# the removal (not an upgrade, not an image build) takes the state and the logs the service made, which opkg and apk
# leave (/var/lib/titer: the journal's lock and the lists; /var/lib/titer-system: the accepted plans; /var/log/titer),
# and the directories of the package that opkg leaves once empty (it removes files only); a configuration file the
# administrator changed stays (docs/INSTALL.md "Removal")
define Package/titer/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || [ "$${PKG_UPGRADE}" = 1 ] || {
	rm -rf /var/lib/titer /var/lib/titer-system /var/log/titer
	rmdir /etc/titer/examples/* /etc/titer/examples /etc/titer/blocklists /etc/titer /usr/libexec/titer /usr/share/doc/titer /usr/share/titer /usr/share/doc 2> /dev/null
}
exit 0
endef
Package/titer-forward/postrm=$(Package/titer/postrm)
Package/titer-mini/postrm=$(Package/titer/postrm)
define Package/titer/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/titer $(1)/usr/share/doc/titer
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/titer $(1)/usr/sbin/titer
	# the licence and the third-party notices (titer --licences prints the same)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/LICENSE $(PKG_BUILD_DIR)/THIRD-PARTY-NOTICES $(1)/usr/share/doc/titer/
	$(if $(filter full,$(BUILD_VARIANT)),$(LN) titer $(1)/usr/sbin/titerctl)
	$(INSTALL_BIN) ./files/titer.init $(1)/etc/init.d/titer
	$(INSTALL_CONF) ./files/titer.uci $(1)/etc/config/titer
	# readable by the user titer runs as (it reads them again on reload)
	$(INSTALL_DATA) ./files/$(TITER_CONF_$(BUILD_VARIANT)) $(1)/etc/titer/titer.conf
	$(INSTALL_DATA) ./files/rules.conf $(1)/etc/titer/rules.conf
	$(foreach d,$(sort $(dir $(TITER_EXAMPLES_$(BUILD_VARIANT)))),$(INSTALL_DIR) $(1)/etc/titer/examples/$(d)
	)
	$(foreach f,$(TITER_EXAMPLES_$(BUILD_VARIANT)),$(INSTALL_DATA) $(PKG_BUILD_DIR)/examples/$(f) $(1)/etc/titer/examples/$(f)
	)
endef
Package/titer-forward/install=$(Package/titer/install)
Package/titer-mini/install=$(Package/titer/install)

$(eval $(call BuildPackage,titer))
$(eval $(call BuildPackage,titer-forward))
$(eval $(call BuildPackage,titer-mini))
