# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# A skeleton of a port for OpenBSD's ports tree (net/titer); packaging/openbsd/README.md says what is still
# needed before it can be imported (a user id, distinfo).

COMMENT =		hostname-aware TLS, QUIC and HTTP router that never decrypts

V =			1.0.0
DISTNAME =		titer-${V}
GH_ACCOUNT =		arthurtumanyan
GH_PROJECT =		titer
GH_TAGNAME =		v${V}

CATEGORIES =		net

HOMEPAGE =		https://github.com/arthurtumanyan/titer

# AGPL-3.0-only
PERMIT_PACKAGE =	Yes

WANTLIB +=		c pthread

USE_GMAKE =		Yes
MAKE_FLAGS =		CC="${CC}" CFLAGS="${CFLAGS}" PREFIX="${PREFIX}" \
			MANDIR="${PREFIX}/man" SYSCONFDIR="${SYSCONFDIR}"
ALL_TARGET =		titer titer-supervise titer-opener

TEST_DEPENDS =		shells/bash \
			lang/python/3
TEST_TARGET =		test-only

do-install:
	${INSTALL_PROGRAM} ${WRKSRC}/titer ${PREFIX}/sbin/titer
	${INSTALL_PROGRAM} ${WRKSRC}/titer-supervise ${PREFIX}/sbin/titer-supervise
	${INSTALL_PROGRAM_DIR} ${PREFIX}/libexec/titer
	${INSTALL_PROGRAM} ${WRKSRC}/titer-opener ${PREFIX}/libexec/titer/titer-opener
	ln -sf titer ${PREFIX}/sbin/titerctl
	${INSTALL_MAN} ${WRKSRC}/man/titer.8 ${WRKSRC}/man/titerctl.8 ${WRKSRC}/man/titer-opener.8 ${PREFIX}/man/man8/
	${INSTALL_MAN} ${WRKSRC}/man/titer.conf.5 ${PREFIX}/man/man5/
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/titer
	sed -e 's,/run/titer/,/var/run/titer/,g' ${WRKSRC}/packaging/etc/titer.conf \
		> ${PREFIX}/share/examples/titer/titer.conf
	printf '\n# the user titer switches to once its listeners are open\nuser _titer\n# its own messages (rc.d puts it in the background)\nerror_log syslog\n' \
		>> ${PREFIX}/share/examples/titer/titer.conf
	${INSTALL_DATA} ${WRKSRC}/packaging/etc/rules.conf ${PREFIX}/share/examples/titer/
	${INSTALL_DATA} ${WRKSRC}/packaging/openbsd/newsyslog.conf ${PREFIX}/share/examples/titer/

.include <bsd.port.mk>
