#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Generate synthetic ClientHellos for JA4 edge cases.

Independent of the C code: the bytes are built here from RFC 8446 and the
expected JA4 values come from Wireshark (reference-ja4.sh), never from titer.
Writes tests/golden/syn-*.bin.
"""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))

def u16(v): return struct.pack('!H', v)
def vec8(b): return bytes([len(b)]) + b
def vec16(b): return u16(len(b)) + b
def ext(t, body): return u16(t) + vec16(body)

def sni(name): return ext(0, vec16(b'\x00' + vec16(name)))
def alpn(protos): return ext(16, vec16(b''.join(vec8(p) for p in protos)))
def versions(vs): return ext(43, vec8(b''.join(u16(v) for v in vs)))
def sigalgs(ss): return ext(13, vec16(b''.join(u16(s) for s in ss)))
def groups(gs): return ext(10, vec16(b''.join(u16(g) for g in gs)))

def hello(ciphers, exts, legacy=0x0303, sid=b''):
    body = u16(legacy) + bytes(range(32)) + vec8(sid) + vec16(b''.join(u16(c) for c in ciphers)) + b'\x01\x00'
    if exts is not None:
        body += vec16(b''.join(exts))
    msg = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + u16(len(msg)) + msg

BASE_C = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f]
BASE_E = [versions([0x0304, 0x0303]), groups([0x001d, 0x0017]), sigalgs([0x0403, 0x0804, 0x0401])]

CASES = {
    # no extensions at all (TLS 1.2-style): JA4 version from legacy, c = zeros
    'syn-noext':        hello(BASE_C, None),
    # ALPN first/last characters that are not alphanumeric -> hex rule
    'syn-alpn-slash':   hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'/x/'])]),
    'syn-alpn-edge-az': hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'az', b'h2'])]),
    'syn-alpn-edge-AZ': hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'AZ'])]),
    'syn-alpn-edge-09': hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'09'])]),
    'syn-alpn-brace':   hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'{a@'])]),
    'syn-alpn-one':     hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'x'])]),
    'syn-alpn-high':    hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'\xffab\x01'])]),
    'syn-alpn-mixed1':  hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'a/'])]),
    'syn-alpn-mixed2':  hello(BASE_C, BASE_E + [sni(b'a.example'), alpn([b'/a'])]),
    # exactly TLS_HELLO_MAX_EXT (128) non-GREASE extensions
    'syn-ext128':       hello(BASE_C, BASE_E + [ext(0x1000 + i, b'') for i in range(125)]),
    # more than 99 ciphers and extensions -> counts capped at 99
    'syn-many':         hello(list(range(0x0100, 0x0100 + 120)),
                              BASE_E + [ext(0x1000 + i, b'') for i in range(110)]),
    'syn-99':           hello(list(range(0x0100, 0x0100 + 99)), BASE_E + [ext(0x1000 + i, b'') for i in range(96)]),
    # duplicate cipher suites are legal; sort must keep both
    'syn-dupciph':      hello([0x1301, 0x1301, 0x00ff], BASE_E),
    # no signature_algorithms: hash input ends without '_'
    'syn-nosig':        hello(BASE_C, [versions([0x0304]), groups([0x001d])]),
    # only SNI and ALPN: extension list for the hash is empty
    'syn-onlysni':      hello(BASE_C, [sni(b'only.example'), alpn([b'h2'])]),
    # GREASE everywhere
    'syn-grease':       hello([0x0a0a] + BASE_C + [0xfafa],
                              [ext(0x1a1a, b''), versions([0x2a2a, 0x0304]), sigalgs([0x3a3a, 0x0403]),
                               ext(0xeaea, b'\x00')]),
    # legacy versions without supported_versions
    'syn-tls11':        hello(BASE_C, [sigalgs([0x0401])], legacy=0x0302),
    'syn-tls10':        hello(BASE_C, [sigalgs([0x0401])], legacy=0x0301),
    'syn-ssl3':         hello(BASE_C, [sigalgs([0x0401])], legacy=0x0300),
    # unknown version
    'syn-v-unknown':    hello(BASE_C, [versions([0x7f17])]),
    # max session id length
    'syn-sid32':        hello(BASE_C, BASE_E, sid=b'\x11' * 32),
    # SNI with upper case and trailing dot
    'syn-sni-case':     hello(BASE_C, BASE_E + [sni(b'WWW.Example.ORG.')]),
}

if __name__ == '__main__':
    for name, data in CASES.items():
        open(os.path.join(HERE, name + '.bin'), 'wb').write(data)
    print(len(CASES), 'synthetic hellos written')
