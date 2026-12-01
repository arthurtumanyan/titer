#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Regenerate tests/golden/ja4.txt with Wireshark's JA4 implementation (independent reference).
# Needs podman (or docker via PODMAN=docker). Output: "<name> <ja4> <sni>" per captured hello.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for f in "$here"/*.bin; do
    python3 "$here/topcap.py" "$f" "$work/$(basename "$f" .bin).pcap"
done
${PODMAN:-podman} run --rm -v "$work:/p:Z" registry.fedoraproject.org/fedora:44 sh -c '
    dnf -q -y install wireshark-cli >/dev/null 2>&1
    for f in /p/*.pcap; do
        n=$(basename "$f" .pcap)
        tshark -r "$f" -o tcp.check_checksum:FALSE -T fields -E separator=" " \
            -e tls.handshake.ja4 -e tls.handshake.extensions_server_name 2>/dev/null | sed "s/^/$n /"
    done' | sort > "$here/ja4.txt"
cat "$here/ja4.txt"
