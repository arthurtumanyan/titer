#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Wrap raw TLS bytes into a one-segment IPv4/TCP pcap (port 443) so that an
independent dissector (Wireshark) can compute reference values."""
import struct, sys
data = open(sys.argv[1], 'rb').read()
tcp = struct.pack('!HHIIBBHHH', 40000, 443, 1, 1, 5 << 4, 0x18, 65535, 0, 0)
ip_len = 20 + len(tcp) + len(data)
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, ip_len, 1, 0, 64, 6, 0,
                 bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
frame = b'\x00' * 12 + b'\x08\x00' + ip + tcp + data
with open(sys.argv[2], 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    f.write(struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame)
