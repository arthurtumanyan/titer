# titer on OpenBSD

`titer.rc` is the rc.d(8) script that `make install-openbsd` installs as `/etc/rc.d/titer` (docs/INSTALL.md "OpenBSD"). `port/` is a skeleton of a port for the ports tree (`net/titer`), built with `gmake`; `port/pkg/titer.rc` is the same script with `${TRUEPREFIX}` for the ports tree.

Before the port can be imported it needs:

- a user and group id for `_titer` from `ports/infrastructure/db/user.list`, in place of the `@comment` lines of `pkg/PLIST`;
- `make makesum` once the release tag exists (distinfo);
- `make port-lib-depends-check` and `make update-plist` on a real OpenBSD system.
