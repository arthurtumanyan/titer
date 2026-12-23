# titer on OpenBSD

`titer.rc` is the rc.d(8) script that `make install-openbsd` installs as `/etc/rc.d/titer` (docs/INSTALL.md "OpenBSD"). `port/` is the port of the free titer for the ports tree (`net/titer`), built with `gmake`; `port/pkg/titer.rc` is the same script with `${TRUEPREFIX}` for the ports tree. Besides rcctl(8)'s actions the script takes `upgrade` (`/etc/rc.d/titer upgrade`), the binary upgrade of a running titer through titer-supervise; the packing list ends with an `@exec-update` line that runs it for each rc.d script of titer at `pkg_add -u`.

Before the port can be imported it needs:

- a user and group id for `_titer` from `ports/infrastructure/db/user.list`: the packing list carries the provisional id 1001;
- `make makesum` once the release tag exists (distinfo).

