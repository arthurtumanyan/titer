# Changelog

## 1.0.0

- First public release of titer under the GNU Affero General Public License, version 3 only.
- Debug packages for the deb and the RPM, which are built with the flags of their distribution: `titer-dbgsym` (Debian, Ubuntu), `titer-debuginfo` and `titer-debugsource` (Fedora, the RHEL family); docs/INSTALL.md "Debug packages".
- The packages of a release are built by the workflows of the repository; `SHA256SUMS` is signed with the OpenPGP release key, and every file has a build provenance attestation (docs/DEVELOPER.md "Continuous integration and releases"). `make dist` with `SOURCE_DATE_EPOCH` writes a reproducible tarball.
