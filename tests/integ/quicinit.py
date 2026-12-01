# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Hand-made QUIC v1 client Initials for titer's integration tests (RFC 9001 keys and protection),
written independently of titer: test_quic.py and test_dashboard.py."""
import struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as chmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def hkdf_label(secret, label, n):
    full = b"tls13 " + label
    info = struct.pack(">HB", n, len(full)) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), n, info).derive(secret)


def initial(dcid, pn, frames, size=1200, scid=b"\xcc\xcc\xcc"):
    """A protected QUIC v1 client Initial of exactly size bytes."""
    h = chmac.HMAC(bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), hashes.SHA256())
    h.update(dcid)
    client = hkdf_label(h.finalize(), b"client in", 32)
    k, iv, hp = hkdf_label(client, b"quic key", 16), hkdf_label(client, b"quic iv", 12), hkdf_label(client, b"quic hp", 16)
    hlen = 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2
    frames = frames + b"\x00" * (size - hlen - 2 - 16 - len(frames))
    hdr = bytes([0xc1]) + b"\x00\x00\x00\x01" + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00" + \
        struct.pack(">H", 0x4000 | (2 + len(frames) + 16))
    pnb = struct.pack(">H", pn)
    nonce = bytes(a ^ b for a, b in zip(iv, b"\x00" * 10 + pnb))
    ct = AESGCM(k).encrypt(nonce, frames, hdr + pnb)
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(ct[2:18])
    first = bytes([hdr[0] ^ (mask[0] & 0x0f)])
    out = first + hdr[1:] + bytes(a ^ b for a, b in zip(pnb, mask[1:3])) + ct
    assert len(out) == size
    return out


def crypto(off, data):
    return b"\x06" + struct.pack(">IH", 0x80000000 | off, 0x4000 | len(data)) + data


HELLO = bytes.fromhex(
    "010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c0000041301130201"
    "0000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504"
    "616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1"
    "5d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001"
    "003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e5157"
    "0806048000ffff")                                  # RFC 9001 A.2: example.com, ALPN "alpn"
