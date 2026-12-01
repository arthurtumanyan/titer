# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The source RPM of this tree. Fedora COPR builds its packages from the repository with it (source type SCM, SRPM
# build method "make srpm": COPR runs "make -f .copr/Makefile srpm outdir=DIR" in the top directory of a clone, as
# root in a build root), and the release workflow makes the source RPM of a release the same way.
# The tarball is that of make dist; rpm-build is installed when the build root does not have it.
outdir ?= $(CURDIR)/build/srpm

srpm:
	command -v rpmbuild > /dev/null 2>&1 || dnf -y -q install rpm-build
	mkdir -p $(outdir)
	$(MAKE) dist
	rpmbuild -bs packaging/titer.spec --define "_topdir $(CURDIR)/build/rpm" \
	    --define "_sourcedir $(CURDIR)/build" --define "_srcrpmdir $(outdir)"

.PHONY: srpm
