#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The signing key of a release, taken from the environment variable RELEASE_SIGNING_KEY (the armored export of the
# signing subkey of the OpenPGP release key, without a passphrase) into the keyring of GNUPGHOME, which has to be a
# directory made for this run. The key is refused unless
#   - it is one key, whose primary key has the fingerprint of the release key (RELEASE_KEY below; another value in
#     the environment is for a test or a copy of the repository with a key of its own),
#   - the secret part of the primary key is not in it (the export of the subkeys only: the primary key stays off
#     the build machines),
#   - a secret subkey that signs is in it, and a signature made with it verifies.
# Exit 0: the fingerprint of the primary key on standard output; 1: refused, with the reason on standard error;
# 2: usage (no RELEASE_SIGNING_KEY, no GNUPGHOME).
# usage: RELEASE_SIGNING_KEY=... GNUPGHOME=DIR .github/scripts/key.sh
set -u
want=${RELEASE_KEY:-162CB4139CC7C77F0130CA89A29435275BEECF2B}
[ -n "${RELEASE_SIGNING_KEY:-}" ] || { echo "key: RELEASE_SIGNING_KEY is not set" >&2; exit 2; }
[ -n "${GNUPGHOME:-}" ] && [ -d "$GNUPGHOME" ] || { echo "key: GNUPGHOME is not a directory" >&2; exit 2; }
chmod 700 "$GNUPGHOME" || exit 1
printf '%s\n' "$RELEASE_SIGNING_KEY" | gpg --batch --quiet --import 2> "$GNUPGHOME/import.err" \
    || { echo "key: the key is not imported:" >&2; cat "$GNUPGHOME/import.err" >&2; exit 1; }
list=$(gpg --batch --list-secret-keys --with-colons --fingerprint) || exit 1
# the records of the listing: sec (the primary key; field 15 is # when its secret part is absent), ssb (a subkey;
# field 12 holds its capabilities), fpr (the key fingerprint of the record before it)
[ "$(printf '%s\n' "$list" | grep -c '^sec:')" = 1 ] || { echo "key: not exactly one key in RELEASE_SIGNING_KEY" >&2; exit 1; }
got=$(printf '%s\n' "$list" | awk -F: '$1 == "sec" { p = 1; next } p && $1 == "fpr" { print $10; exit }')
[ "$got" = "$want" ] || { echo "key: the key is $got, the release key is $want" >&2; exit 1; }
printf '%s\n' "$list" | awk -F: '$1 == "sec" && $15 != "#" { bad = 1 } END { exit bad }' \
    || { echo "key: the secret part of the primary key is in RELEASE_SIGNING_KEY (the subkeys only are exported)" >&2; exit 1; }
printf '%s\n' "$list" | awk -F: '$1 == "ssb" && $15 != "#" && $2 !~ /[der]/ && $12 ~ /s/ { ok = 1 } END { exit !ok }' \
    || { echo "key: no usable secret subkey that signs" >&2; exit 1; }
probe=$GNUPGHOME/probe
echo probe > "$probe"
if ! { gpg --batch --quiet --yes --local-user "$want" --detach-sign -o "$probe.sig" "$probe" \
        && gpg --batch --quiet --verify "$probe.sig" "$probe"; } 2> "$GNUPGHOME/sign.err"; then
    echo "key: a signature cannot be made (a passphrase on the key?):" >&2; cat "$GNUPGHOME/sign.err" >&2; exit 1
fi
rm -f "$probe" "$probe.sig"
echo "$got"
