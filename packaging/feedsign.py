#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The signatures of the OpenWrt feed (packaging/openwrt-feed.sh), made on the build host with the Python standard
library and the openssl program of the host, so that a secret key never enters a container image:

  feedsign.py usign-keygen DIR           a usign key pair: DIR/usign.key (secret, mode 0600) and DIR/usign.pub
  feedsign.py usign-sign KEY MSG SIG     SIG: the usign signature of the file MSG (Ed25519, as usign -S writes it)
  feedsign.py usign-verify PUB MSG SIG   exit 0 when SIG is a signature of MSG by the key of PUB
  feedsign.py usign-fingerprint FILE     the fingerprint (16 hex digits) of a usign key or signature file
  feedsign.py ipk-index DIR              the opkg index of the .ipk files of DIR on standard output (the fields of
                                         each control file, with Filename, Size and SHA256sum before Description,
                                         as scripts/ipkg-make-index.sh of OpenWrt writes them)
  feedsign.py apk-sign KEY.pem IN OUT    OUT: the apk v3 index IN (uncompressed, "ADB.", without a signature) with
                                         the signature block of the EC key KEY.pem added (apk-tools 3: version 0,
                                         SHA-512, the key id the first 16 bytes of the SHA-512 of the public point,
                                         ECDSA over the schema, the signature header and the SHA-512 of the ADB
                                         block)

usign files: a line "untrusted comment: ..." and one base64 line; the secret key holds "Ed", "BK", four bytes of KDF
rounds (0: no passphrase), 16 bytes of salt, 8 of checksum (the first 8 of the SHA-512 of the secret key), 8 of
fingerprint and the 64 bytes of the Ed25519 secret key (seed, public key); the public key "Ed", the fingerprint and
the 32-byte public key; a signature "Ed", the fingerprint and the 64-byte signature.
Every file is opened without following a symbolic link: an input has to be a regular file of at most 256 MiB with
one link (fstat of the open descriptor), an output is created new (O_EXCL), so a link or a file planted where an
index is read or written (by the SDK image, which writes the unsigned apk index) is refused instead of followed.
Exit 0: done; 1: a refused input (named) or a failed openssl; 2: usage.
"""
import base64, errno, hashlib, io, os, re, stat, struct, subprocess, sys, tarfile, tempfile

ED_PRIV_DER = bytes.fromhex("302e020100300506032b657004220420")   # PKCS#8 of an Ed25519 seed
ED_PUB_DER = bytes.fromhex("302a300506032b6570032100")              # SubjectPublicKeyInfo of an Ed25519 key


def die(msg):
    sys.exit(f"feedsign: {msg}")


MAX_INPUT = 256 << 20


# open(2) with O_NOFOLLOW on a symbolic link: ELOOP on Linux and OpenBSD, EMLINK on FreeBSD
SYMLINK_ERRNOS = (errno.ELOOP, errno.EMLINK)


def read_file(path):
    """the bytes of the regular file path: no symbolic link (O_NOFOLLOW), one link, at most MAX_INPUT bytes"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        die(f"{path}: {e.strerror}" + (" (a symbolic link)" if e.errno in SYMLINK_ERRNOS else ""))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            die(f"{path}: not a regular file of one link")
        if st.st_size > MAX_INPUT:
            die(f"{path}: larger than {MAX_INPUT} bytes")
        data = f.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        die(f"{path}: larger than {MAX_INPUT} bytes")
    return data


def write_new(path, data, mode=0o644):
    """path created new (O_EXCL, no symbolic link followed) with data"""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as e:
        die(f"{path}: {e.strerror}")
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        die(f"openssl {args[0]} failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def read_usign(path, kind):
    """the decoded body of a usign file of kind 'sec', 'pub' or 'sig'"""
    lines = read_file(path).decode(errors="replace").split("\n")
    if len(lines) < 2 or not lines[0].startswith("untrusted comment: "):
        die(f"{path}: not a usign file")
    body = base64.b64decode(lines[1], validate=True)
    want = {"sec": 104, "pub": 42, "sig": 74}[kind]
    if len(body) != want or body[:2] != b"Ed":
        die(f"{path}: not a usign {kind} file")
    if kind == "sec":
        if body[2:4] != b"BK" or body[4:8] != b"\0\0\0\0":
            die(f"{path}: a usign secret key with a passphrase (not supported)")
        if hashlib.sha512(body[40:104]).digest()[:8] != body[24:32]:
            die(f"{path}: the checksum of the secret key does not match")
    return body


def usign_file(comment, body):
    return f"untrusted comment: {comment}\n{base64.b64encode(body).decode()}\n"


def pem(der, label):
    return (f"-----BEGIN {label}-----\n" + base64.encodebytes(der).decode() + f"-----END {label}-----\n").encode()


def ed_sign(seed, msg):
    with tempfile.TemporaryDirectory() as d:
        k = os.path.join(d, "k.pem")
        fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem(ED_PRIV_DER + seed, "PRIVATE KEY"))
        m = os.path.join(d, "m")
        with open(m, "wb") as f:
            f.write(msg)
        return openssl("pkeyutl", "-sign", "-rawin", "-inkey", k, "-in", m)


def ed_verify(pub, msg, sig):
    with tempfile.TemporaryDirectory() as d:
        p, m, s = (os.path.join(d, n) for n in ("p.pem", "m", "s"))
        for path, data in ((p, pem(ED_PUB_DER + pub, "PUBLIC KEY")), (m, msg), (s, sig)):
            with open(path, "wb") as f:
                f.write(data)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", p, "-in", m, "-sigfile", s],
                           capture_output=True)
        return r.returncode == 0


def usign_keygen(d):
    os.makedirs(d, mode=0o700, exist_ok=True)
    if os.listdir(d):
        die(f"{d} is not empty")
    der = openssl("genpkey", "-algorithm", "ed25519", "-outform", "DER")
    seed = der[-32:]
    if der[:-32] != ED_PRIV_DER:
        die("openssl wrote an Ed25519 key of another form")
    with tempfile.TemporaryDirectory() as t:
        k = os.path.join(t, "k.der")
        fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(der)
        pub = openssl("pkey", "-inform", "DER", "-in", k, "-pubout", "-outform", "DER")[-32:]
    fp = os.urandom(8)
    sec = seed + pub
    body = b"Ed" + b"BK" + b"\0\0\0\0" + os.urandom(16) + hashlib.sha512(sec).digest()[:8] + fp + sec
    for name, text, mode in (("usign.key", usign_file("titer feed signing key, secret", body), 0o600),
                             ("usign.pub", usign_file("titer feed signing key", b"Ed" + fp + pub), 0o644)):
        fd = os.open(os.path.join(d, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w") as f:
            f.write(text)


def usign_sign(key, msg, sig):
    body = read_usign(key, "sec")
    fp, sec = body[32:40], body[40:104]
    data = read_file(msg)
    s = ed_sign(sec[:32], data)
    if len(s) != 64 or not ed_verify(sec[32:], data, s):
        die("the signature made does not verify with the key's own public key")
    write_new(sig, usign_file(f"signed by key {fp.hex()}", b"Ed" + fp + s))


def usign_verify(pub, msg, sig):
    p, s = read_usign(pub, "pub"), read_usign(sig, "sig")
    if p[2:10] != s[2:10]:
        print(f"feedsign: the signature is of key {s[2:10].hex()}, the public key is {p[2:10].hex()}", file=sys.stderr)
        return 1
    return 0 if ed_verify(p[10:42], read_file(msg), s[10:74]) else 1


def ipk_index(d):
    out = []
    for name in sorted(os.listdir(d)):
        if not name.endswith(".ipk"):
            continue
        path = os.path.join(d, name)
        raw = read_file(path)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as outer:
            inner = outer.extractfile("./control.tar.gz")
            with tarfile.open(fileobj=io.BytesIO(inner.read()), mode="r:gz") as ctl:
                control = ctl.extractfile("./control").read().decode()
        if not re.search(r"(?m)^Description:", control):
            die(f"{name}: a control file without Description")
        extra = f"Filename: {name}\nSize: {len(raw)}\nSHA256sum: {hashlib.sha256(raw).hexdigest()}\n"
        out.append(re.sub(r"(?m)^Description:", lambda m: extra + "Description:", control, count=1).rstrip("\n") + "\n")
    sys.stdout.write("\n".join(out) + ("\n" if out else "\n"))


def blocks(data):
    """(type, start, end of payload, end of block) of each block after the file header"""
    off, res = 8, []
    while off < len(data):
        if off + 4 > len(data):
            die("a truncated block header")
        ts, = struct.unpack_from("<I", data, off)
        if ts >> 30 == 3:
            if off + 16 > len(data):
                die("a truncated block header")
            typ, raw, hdr = ts & 0x3fffffff, struct.unpack_from("<Q", data, off + 8)[0], 16
        else:
            typ, raw, hdr = ts >> 30, ts & 0x3fffffff, 4
        if raw < hdr or off + raw > len(data):
            die("a block beyond the end of the file")
        res.append((typ, off + hdr, off + raw, off + (raw + 7) // 8 * 8))
        off += (raw + 7) // 8 * 8
    return res


def apk_sign(key, src, dst):
    data = read_file(src)
    if data[:4] != b"ADB.":
        die(f"{src}: not an uncompressed apk v3 file (apk mkndx --compression none)")
    schema = data[4:8]
    bl = blocks(data)
    if not bl or bl[0][0] != 0 or any(b[0] == 1 for b in bl):
        die(f"{src}: not one ADB block first, or a signature there already")
    adb = data[bl[0][1]:bl[0][2]]
    point = openssl("ec", "-in", key, "-pubout", "-outform", "DER", "-conv_form", "uncompressed")
    if len(point) < 65 or point[-65] != 4:
        die(f"{key}: not an EC key with an uncompressed public point")
    kid = hashlib.sha512(point[-65:]).digest()[:16]
    hdr = bytes([0, 0x04]) + kid                          # version 0, APK_DIGEST_SHA512, the key id
    msg = schema + hdr + hashlib.sha512(adb).digest()
    with tempfile.TemporaryDirectory() as t:
        m = os.path.join(t, "m")
        with open(m, "wb") as f:
            f.write(msg)
        sig = openssl("dgst", "-sha512", "-sign", key, m)
    payload = hdr + sig
    raw = 4 + len(payload)
    block = struct.pack("<I", (1 << 30) + raw) + payload + b"\0" * ((raw + 7) // 8 * 8 - raw)
    end = bl[0][3]
    write_new(dst, data[:end] + block + data[end:])


def main(a):
    cmds = {"usign-keygen": 1, "usign-sign": 3, "usign-verify": 3, "usign-fingerprint": 1, "ipk-index": 1, "apk-sign": 3}
    if not a or a[0] not in cmds or len(a) - 1 != cmds[a[0]]:
        print(__doc__, file=sys.stderr)
        return 2
    c, args = a[0], a[1:]
    if c == "usign-keygen":
        usign_keygen(*args)
    elif c == "usign-sign":
        usign_sign(*args)
    elif c == "usign-verify":
        return usign_verify(*args)
    elif c == "usign-fingerprint":
        body = base64.b64decode(read_file(args[0]).split(b"\n")[1])
        print((body[32:40] if len(body) == 104 else body[2:10]).hex())
    elif c == "ipk-index":
        ipk_index(*args)
    elif c == "apk-sign":
        apk_sign(*args)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
