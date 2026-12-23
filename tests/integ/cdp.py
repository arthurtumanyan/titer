# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A Chromium-family browser (Chrome, Chromium, Edge) driven over the DevTools protocol on a pipe
(--remote-debugging-pipe: commands on its descriptor 3, answers and events on 4, each message ending in a NUL
byte), for what --dump-dom does not show: the security state of the page as the address bar shows it
(Security.visibleSecurityStateChanged: "secure" for a padlock, "insecure" or "insecure-broken" for a warning), the
certificate the page came with, and the network error of a load.

    with Browser(exe, home, flags) as b:
        r = b.load("https://example.com/")
        r["error"], r["state"], r["issuer"], r["text"]

Every wait is bounded (the load: 30 s by default).
"""
import collections, fcntl, json, os, select, subprocess, time


class Browser:
    def __init__(self, exe, home, flags=(), env=None):
        r3, self.w = os.pipe()                  # the browser reads its commands from descriptor 3
        self.r, w4 = os.pipe()                  # and writes to descriptor 4
        args = [exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-dev-shm-usage",
                "--disable-background-networking", "--disable-component-update", "--disable-sync",
                "--password-store=basic", f"--user-data-dir={home}/profile", "--remote-debugging-pipe", *flags]

        def fds():
            # moved above 9 first (either may be 3 or 4 already); dup2 leaves 3 and 4 inheritable, every other
            # descriptor of this process is close-on-exec (Python's default), so close_fds is not needed
            a, b = fcntl.fcntl(r3, fcntl.F_DUPFD_CLOEXEC, 10), fcntl.fcntl(w4, fcntl.F_DUPFD_CLOEXEC, 10)
            os.dup2(a, 3)
            os.dup2(b, 4)
        self.proc = subprocess.Popen(args, close_fds=False, preexec_fn=fds, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env=dict(env or os.environ, HOME=home))
        os.close(r3)
        os.close(w4)
        # events: every event seen since the last load; pending: those a load has not looked at yet (an event that
        # arrives while a command waits for its answer is kept there)
        self.buf, self.id, self.events, self.pending = b"", 0, [], collections.deque()
        t = self.cmd("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.session = self.cmd("Target.attachToTarget", {"targetId": t, "flatten": True})["sessionId"]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _msg(self, deadline):
        while b"\0" not in self.buf:
            left = deadline - time.time()
            if left <= 0 or not select.select([self.r], [], [], left)[0]:
                raise TimeoutError("the browser did not answer in time")
            d = os.read(self.r, 1 << 20)
            if not d:
                raise RuntimeError("the browser closed its DevTools pipe")
            self.buf += d
        m, self.buf = self.buf.split(b"\0", 1)
        return json.loads(m)

    def send(self, method, params=None, session=None):
        """a command whose answer is not waited for; its id"""
        self.id += 1
        msg = {"id": self.id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self.w, json.dumps(msg).encode() + b"\0")
        return self.id

    def cmd(self, method, params=None, session=None, bound=30):
        want = self.send(method, params, session)
        deadline = time.time() + bound
        while True:
            m = self._msg(deadline)
            if m.get("id") == want:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})
            if "method" in m:
                self.events.append(m)
                self.pending.append(m)

    def page(self, method, params=None, bound=30):
        return self.cmd(method, params, self.session, bound)

    def load(self, url, bound=30):
        """{"error": the net::ERR_ text or "", "state": the security state, "issuer": of the page's certificate,
        "subject": its name, "text": the page's text}"""
        self.events, self.pending = [], collections.deque()
        self.page("Page.enable")
        self.page("Security.enable")
        # the state Security.enable reports (before its answer) is the one of the blank tab: only the states that
        # follow the navigation are the page's
        first = len(self.events)
        nav = self.page("Page.navigate", {"url": url})
        deadline = time.time() + bound
        loaded = bool(nav.get("errorText"))
        while not loaded:
            if self.pending:
                m = self.pending.popleft()
            else:
                m = self._msg(deadline)
                if m.get("id"):
                    continue
                self.events.append(m)
            if m.get("method") in ("Page.loadEventFired", "Page.frameStoppedLoading"):
                loaded = True
        # the last security state the address bar got (it may follow the load event)
        end = time.time() + 2
        state = cert = None
        while True:
            for m in self.events[first:]:
                if m.get("method") == "Security.visibleSecurityStateChanged":
                    v = m["params"]["visibleSecurityState"]
                    state, cert = v.get("securityState"), v.get("certificateSecurityState") or {}
            if state or time.time() > end:
                break
            try:
                m = self._msg(min(end, time.time() + 0.2))
                if "method" in m:
                    self.events.append(m)
            except TimeoutError:
                pass
        text = ""
        if not nav.get("errorText"):
            r = self.page("Runtime.evaluate", {"expression": "document.body ? document.body.innerText : ''",
                                               "returnByValue": True})
            text = r.get("result", {}).get("value", "")
        return {"error": nav.get("errorText", ""), "state": state, "issuer": (cert or {}).get("issuer", ""),
                "subject": (cert or {}).get("subjectName", ""), "text": text}

    def close(self):
        try:
            self.cmd("Browser.close", bound=5)
        except Exception:
            pass
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(10)
        for fd in (self.r, self.w):
            try:
                os.close(fd)
            except OSError:
                pass
