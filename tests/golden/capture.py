#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Capture the first TLS ClientHello a client sends to 127.0.0.1:PORT.

usage: capture.py PORT OUTFILE
Reads TLS records until one complete handshake message is buffered, writes the
raw bytes (record layer included) to OUTFILE and closes the connection.
"""
import socket, sys

port, out = int(sys.argv[1]), sys.argv[2]
srv = socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', port))
srv.listen(1)
srv.settimeout(60)
c, _ = srv.accept()
c.settimeout(10)
buf = b''
def complete(b):
    hs, pos = b'', 0
    while pos + 5 <= len(b):
        n = int.from_bytes(b[pos + 3:pos + 5], 'big')
        if pos + 5 + n > len(b):
            return False
        hs += b[pos + 5:pos + 5 + n]
        pos += 5 + n
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], 'big'):
            return True
    return False
while not complete(buf):
    d = c.recv(65536)
    if not d:
        break
    buf += d
open(out, 'wb').write(buf)
c.close()
print(out, len(buf))
