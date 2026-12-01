#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Boots an OpenWrt x86-64 image in qemu and runs packaging/test-installed-openwrt.sh against the
# packages built by packaging/openwrt-build.sh:
#   packaging/openwrt-qemu.py IMAGE.img.gz PKGDIR
# The console is the serial port (stdin/stdout of qemu). The packages and the test script reach
# the guest as a tar archive on a second disk (/dev/vdb). eth0 (br-lan, 192.168.1.1) is a qemu
# user network; the host's port FWD reaches the guest's 192.168.1.1:80 through br-lan, which is
# how the redirect check makes a LAN client connection. Every wait is bounded. Exit status: the
# number of failed checks (or 1 for a boot or console failure). OPENWRT_STEPS picks steps (default: all).
# OPENWRT_FEED names a signed feed (packaging/openwrt-feed.sh) and OPENWRT_FEED_FOREIGN one of the same packages
# signed with another key: the step feed (last) then installs titer from the feed over HTTP from this host
# (192.168.1.2 in the guest), as the release's feed is installed (docs/INSTALL.md "OpenWrt"). The server answers
#   /feed/FILE       the feed's file
#   /redir/FILE      a redirection (302) to /feed/FILE, as the download address of a GitHub release answers
#   /foreign/FILE    the foreign feed's file
#   /tampered/FILE   the feed's file, but the indexes changed after their signature (opkg: another version of
#                    titer in Packages and Packages.gz; apk: a byte of the signed block of packages.adb)

import gzip, http.server, os, re, selectors, shutil, socket, subprocess, sys, tarfile, tempfile, threading, time, urllib.request, uuid, zlib

BOOT_TIMEOUT = 600     # seconds; qemu without KVM boots OpenWrt in about a minute
STEP_TIMEOUT = 300
# the driver's own shell prompt (set after the console is up)
PROMPT = re.compile(rb'__P__# ')

def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p

class Console:
    def __init__(self, proc, log):
        self.proc, self.log, self.buf = proc, log, b''
        self.sel = selectors.DefaultSelector()
        self.sel.register(proc.stdout, selectors.EVENT_READ)

    def expect(self, pattern, timeout):
        end = time.monotonic() + timeout
        while True:
            m = pattern.search(self.buf)
            if m:
                out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                return out
            left = end - time.monotonic()
            if left <= 0 or self.proc.poll() is not None:
                raise TimeoutError(f'no {pattern.pattern!r} within {timeout} s')
            for _ in self.sel.select(min(left, 1.0)):
                data = os.read(self.proc.stdout.fileno(), 65536)
                self.log.write(data)
                self.log.flush()
                self.buf += data

    def send(self, line):
        self.proc.stdin.write(line.encode() + b'\n')
        self.proc.stdin.flush()

    def run(self, cmd, timeout=STEP_TIMEOUT):
        """runs cmd in the guest shell; returns (status, output)"""
        self.send(f'{cmd}; echo "__R""C=$?__"')
        out = self.expect(re.compile(rb'__RC=(\d+)__\r?\n'), timeout)
        status = int(re.search(rb'__RC=(\d+)__', out).group(1))
        self.expect(PROMPT, 30)
        # the console does not echo (stty -echo); the status line is dropped
        text = out.decode(errors='replace').replace('\r', '')
        return status, text[:text.rindex('__RC=')]

def feed_server(feed, foreign, work):
    """the HTTP server of the step feed on 127.0.0.1 (the guest's 192.168.1.2); returns it and its port"""
    tampered = os.path.join(work, 'tampered')
    shutil.copytree(feed, tampered)
    pk = os.path.join(tampered, 'Packages')
    if os.path.exists(pk):
        with open(pk) as f:
            text = f.read()
        changed = re.sub(r'(?m)^(Package: titer\nVersion: )\S+', r'\g<1>9.9.9-r9', text, count=1)
        assert changed != text, 'no titer entry in Packages'
        with open(pk, 'w') as f:
            f.write(changed)
        with open(pk, 'rb') as f, gzip.GzipFile(pk + '.gz', 'wb', mtime=0) as g:
            g.write(f.read())
    adb = os.path.join(tampered, 'packages.adb')
    if os.path.exists(adb):
        # a byte of the signed ADB block (the first block: after the file header and its own 4-byte header) of an
        # uncompressed index; of a compressed one, the last byte of the stream (the padding of the signature block
        # is not signed, so the end of an uncompressed file would prove nothing)
        with open(adb, 'r+b') as f:
            data = f.read()
            at = 16 if data[:4] == b'ADB.' else len(data) - 1
            f.seek(at)
            f.write(bytes([data[at] ^ 0xff]))
    roots = {'feed': feed, 'foreign': foreign, 'tampered': tampered}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            print('# feed server: ' + fmt % args)

        def do_GET(self):
            parts = self.path.split('?')[0].strip('/').split('/')
            if len(parts) == 2 and parts[0] == 'redir' and re.fullmatch(r'[A-Za-z0-9._-]+', parts[1]):
                self.send_response(302)
                self.send_header('Location', f'http://192.168.1.2:{self.server.server_port}/feed/{parts[1]}')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            if len(parts) != 2 or parts[0] not in roots or not re.fullmatch(r'[A-Za-z0-9._-]+', parts[1]) \
                    or not os.path.isfile(os.path.join(roots[parts[0]], parts[1])):
                self.send_error(404)
                return
            with open(os.path.join(roots[parts[0]], parts[1]), 'rb') as f:
                data = f.read()
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_port

def main():
    if len(sys.argv) != 3:
        sys.exit('usage: openwrt-qemu.py IMAGE.img.gz PKGDIR')
    image, pkgdir = sys.argv[1], sys.argv[2]
    here = os.path.dirname(os.path.abspath(__file__))
    work = tempfile.mkdtemp(prefix='openwrt-qemu-', dir=os.path.dirname(os.path.abspath(pkgdir)))
    try:
        disk = os.path.join(work, 'openwrt.img')
        # the release images carry padding after the gzip stream ("trailing garbage")
        with open(image, 'rb') as f, open(disk, 'wb') as o:
            o.write(zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(f.read()))
        data = os.path.join(work, 'pkgs.tar')
        with tarfile.open(data, 'w') as t:
            for name in sorted(os.listdir(pkgdir)):
                if name.endswith(('.ipk', '.apk')) or name.startswith('examples-'):
                    t.add(os.path.join(pkgdir, name), name)
            t.add(os.path.join(here, 'test-installed-openwrt.sh'), 'test-installed-openwrt.sh')
            for name in ('LICENSE', 'THIRD-PARTY-NOTICES'):    # what the package's copies are compared with
                t.add(os.path.join(here, '..', name), name)
        with open(data, 'ab') as f:
            f.truncate((os.path.getsize(data) + 1023) // 1024 * 1024 + 1024 * 1024)
        fwd = free_port()
        feed, foreign = os.environ.get('OPENWRT_FEED'), os.environ.get('OPENWRT_FEED_FOREIGN')
        srv = None
        if feed:
            if not foreign:
                sys.exit('openwrt-qemu.py: OPENWRT_FEED needs OPENWRT_FEED_FOREIGN')
            srv, feed_port = feed_server(feed, foreign, work)
        # SMBIOS type 1 (a UUID and a serial number) as on x86 hardware
        qemu = ['qemu-system-x86_64', '-m', '256', '-smp', '2', '-display', 'none', '-monitor', 'none',
                '-smbios', f'type=1,uuid={uuid.uuid4()},serial=QEMU-{os.getpid()}',
                '-serial', 'stdio', '-no-reboot',
                '-drive', f'file={disk},format=raw,if=virtio',
                '-drive', f'file={data},format=raw,if=virtio,readonly=on',
                '-netdev', f'user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,'
                           f'hostfwd=tcp:127.0.0.1:{fwd}-192.168.1.1:80',
                '-device', 'virtio-net-pci,netdev=lan']
        if os.access('/dev/kvm', os.W_OK):
            qemu[1:1] = ['-enable-kvm', '-cpu', 'host']
        log = open(os.path.join(pkgdir, 'qemu-console.log'), 'wb')
        proc = subprocess.Popen(qemu, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        con = Console(proc, log)
        failed = 0
        try:
            t0 = time.monotonic()
            con.expect(re.compile(rb'Please press Enter to activate this console'), BOOT_TIMEOUT)
            # procd finishes the boot scripts (network, uhttpd) after the console is up
            con.send('')
            con.expect(re.compile(rb'root@[^:]*:[^#]*# '), 60)
            # kernel messages off the console; a prompt that no output can be mistaken for. With KVM the
            # shell is up while the boot scripts still run, and a line typed then can be lost: sent again
            # until the prompt comes (6 times 5 s; the command may run twice, which changes nothing)
            for attempt in range(6):
                con.send("dmesg -n 1; stty -echo; PS1='__P_''_# '")
                try:
                    con.expect(PROMPT, 5)
                    break
                except TimeoutError:
                    if attempt == 5:
                        raise
            con.run('until ubus call network.interface.lan status 2>/dev/null | grep -q \'"up": true\'; do sleep 1; done', 120)
            con.run('i=0; until wget -q -O /dev/null http://192.168.1.1/ || [ $i -ge 60 ]; do i=$((i+1)); sleep 1; done', 90)
            print(f'# booted {os.path.basename(image)} in {time.monotonic() - t0:.0f} s')
            st, out = con.run('mkdir -p /tmp/p && tar -xf /dev/vdb -C /tmp/p && ls /tmp/p')
            print('# guest files:', ' '.join(out.split()))
            if st:
                raise RuntimeError('the package disk could not be read')
            # OPENWRT_STEPS (space-separated) runs only those steps, in that order (install first: it adds titer)
            steps = os.environ.get('OPENWRT_STEPS', '').split() or \
                ['install', 'base', 'redirect-on', 'redirect-check', 'rest', 'variants', 'stuck'] + (['feed'] if feed else [])
            for step in steps:
                if step == 'redirect-check':
                    # a LAN client: the host's connection arrives on br-lan with destination 192.168.1.1:80
                    try:
                        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                                f'http://127.0.0.1:{fwd}/', timeout=30) as r:
                            print(f'# LAN client fetch through the redirect: HTTP {r.status}')
                    except Exception as e:
                        print(f'# LAN client fetch through the redirect failed: {e}')
                extra = f' http://192.168.1.2:{feed_port}' if step == 'feed' and srv else ''
                st, out = con.run(f'sh /tmp/p/test-installed-openwrt.sh {step} /tmp/p{extra} 2>&1')
                sys.stdout.write(out)
                sys.stdout.flush()
                failed += st
            con.send('poweroff')
            try:
                proc.wait(60)
            except subprocess.TimeoutExpired:
                pass
        except (TimeoutError, RuntimeError) as e:
            print(f'not ok - {e} (console log: {log.name})')
            failed = failed or 1
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if srv:
                srv.shutdown()
            log.close()
        print(f'# {os.path.basename(image)}: {"all checks passed" if not failed else f"{failed} failed"}')
        return min(failed, 125)
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == '__main__':
    sys.exit(main())
