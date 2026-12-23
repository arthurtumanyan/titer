# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The Redis servers of the integration tests: a container of the pinned image on Linux (docker run with its port on
the loopback address, as the tests did), and on FreeBSD and OpenBSD, or on any system with TITER_TEST_REDIS_NATIVE=1,
a redis-server process of the system's package (FreeBSD: databases/redis), the same arguments with the container's
ports and mounted directories put in their host's form. Also a small Riak HTTP API (tests/integ/fakeriak.py) in place
of the Riak container where a test needs only GET, PUT and DELETE of objects.

    ok, why = available(image)       # False and the reason when neither docker with the image nor redis-server is there
    s = Redis(name, image, {6379: port}, ["--requirepass", PW], mounts={tls_dir: "/tls"}, memory="256m")
    s.pause(); s.unpause(); s.stop()   # docker pause/unpause/rm, or SIGSTOP/SIGCONT/SIGTERM of the process"""
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

LINUX = sys.platform.startswith("linux")
HERE = os.path.dirname(os.path.abspath(__file__))


def native():
    """the path of redis-server when the native form is used, else None"""
    if LINUX and os.environ.get("TITER_TEST_REDIS_NATIVE") != "1":
        return None
    return shutil.which("redis-server") or next((p for p in ("/usr/local/bin/redis-server",) if os.access(p, os.X_OK)),
                                                None)


def available(image):
    if not LINUX or os.environ.get("TITER_TEST_REDIS_NATIVE") == "1":
        return (True, "") if native() else (False, "no redis-server (FreeBSD: pkg install redis; OpenBSD: pkg_add redis)")
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        return False, "docker is not usable by this user"
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        return False, f"{image} missing (make servers-images)"
    return True, ""


def _listening(port, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class Redis:
    def __init__(self, name, image, ports, args, mounts=None, memory="256m", wait=True):
        """ports: {the container's port: the host's port on 127.0.0.1}; args: those of redis-server in the container;
        mounts: {host directory: the container's path} (read-only)"""
        self.name, self.proc, self.dir = name, None, None
        mounts = mounts or {}
        exe = native()
        if exe is None:
            run = ["docker", "run", "-d", f"--memory={memory}", f"--memory-swap={memory}", "--pids-limit=256",
                   "--label", "titer-test", "--name", name]
            for h, c in mounts.items():
                run += ["-v", f"{h}:{c}:ro"]
            for c, h in ports.items():
                run += ["-p", f"127.0.0.1:{h}:{c}"]
            subprocess.run(run + [image, "redis-server", *args], check=True, capture_output=True)
        else:
            a = []
            for x in args:                      # the container's paths in the host's form
                for h, c in mounts.items():
                    if x == c or x.startswith(c.rstrip("/") + "/"):
                        x = h.rstrip("/") + x[len(c.rstrip("/")):]
                a.append(x)
            for i in range(len(a) - 1):         # the container's ports in the host's form
                if a[i] in ("--port", "--tls-port") and a[i + 1] != "0":
                    a[i + 1] = str(ports[int(a[i + 1])])
            if "--port" not in a:
                a = ["--port", str(ports[6379])] + a
            self.dir = tempfile.mkdtemp(prefix="titer-redis-")
            self.log = os.path.join(self.dir, "redis.log")
            self.proc = subprocess.Popen([exe, "--bind", "127.0.0.1", "--daemonize", "no", "--dir", self.dir,
                                          "--logfile", self.log, *a], stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.ports = ports
        if wait and not all(_listening(p, 15) for p in ports.values()):
            raise RuntimeError(f"redis {name}: not listening on {sorted(ports.values())}" +
                               (f": {open(self.log).read()[-400:]}" if self.proc and os.path.exists(self.log) else ""))

    def pause(self):
        if self.proc:
            self.proc.send_signal(signal.SIGSTOP)
        else:
            subprocess.run(["docker", "pause", self.name], check=True, capture_output=True)

    def unpause(self):
        if self.proc:
            self.proc.send_signal(signal.SIGCONT)
        else:
            subprocess.run(["docker", "unpause", self.name], check=True, capture_output=True)

    def stop(self):
        if self.proc:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.SIGCONT)
                self.proc.terminate()
                try:
                    self.proc.wait(10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            shutil.rmtree(self.dir, ignore_errors=True)
            self.proc = None
        elif self.name:
            subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)
            self.name = None


class FakeRiak:
    """tests/integ/fakeriak.py on 127.0.0.1:port (Riak's HTTP API for objects), with pause and unpause"""

    def __init__(self, port, logpath):
        self.proc = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "fakeriak.py"), "127.0.0.1", str(port),
                                      logpath], stdin=subprocess.DEVNULL)
        if not _listening(port, 10):
            raise RuntimeError("fakeriak: not listening")

    def pause(self):
        self.proc.send_signal(signal.SIGSTOP)

    def unpause(self):
        self.proc.send_signal(signal.SIGCONT)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)
            self.proc.kill()
            self.proc.wait()
