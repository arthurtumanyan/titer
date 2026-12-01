#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A Firefox driven through its remote protocol (Marionette), for the checks a screenshot cannot make: the error a
page load ends with (about:neterror's code), a preference, the result of Firefox's own modules in its chrome context.

usage: marionette.py [--pref NAME=JSON]... [--policies FILE] COMMAND ARG...
  neterror URL        the load of URL: "ok" and the page's text start, or the error page's code (e.g.
                      SSL_ERROR_ACCESS_DENIED_ALERT, NS_ERROR_CONNECTION_REFUSED) and its "e=" kind
  chrome SCRIPT       SCRIPT (an async function body; `resolve(value)` ends it) run in the chrome context, its value
                      printed as JSON
Firefox is the one named by TITER_FIREFOX (default ~/.cache/titer/firefox-esr/firefox/firefox), run headless with a
new profile in a temporary directory; every wait is bounded (30 s for the start, 30 s per command).
"""
import json, os, socket, subprocess, sys, tempfile, time

FIREFOX = os.path.expanduser(os.environ.get("TITER_FIREFOX") or "~/.cache/titer/firefox-esr/firefox/firefox")


class Marionette:
    def __init__(self, prefs=None, timeout=30, page_load="normal", env=None, profile=None, home=None):
        """profile: an existing profile directory, used and kept (default: a new one, removed by close);
        home: HOME of Firefox (default: the profile directory)"""
        self.keep = bool(profile)
        self.dir = profile or tempfile.mkdtemp(prefix="titer-ff-")
        base = {"marionette.port": 0, "browser.shell.checkDefaultBrowser": False,
                "datareporting.policy.dataSubmissionEnabled": False, "toolkit.telemetry.reportingpolicy.firstRun": False,
                "browser.startup.homepage_override.mstone": "ignore", "app.update.disabledForTesting": True,
                "browser.aboutwelcome.enabled": False, "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False}
        base.update(prefs or {})
        with open(os.path.join(self.dir, "user.js"), "w") as fh:
            for k, v in base.items():
                fh.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
        try:                                            # a kept profile's port file of an earlier run
            os.unlink(os.path.join(self.dir, "MarionetteActivePort"))
        except FileNotFoundError:
            pass
        env = dict(os.environ, HOME=home or self.dir, MOZ_HEADLESS="1", **(env or {}))   # env: a desktop session's settings
        self.proc = subprocess.Popen([FIREFOX, "--headless", "--marionette", "--remote-allow-system-access", "--no-remote", "--profile", self.dir],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        port_file = os.path.join(self.dir, "MarionetteActivePort")
        deadline = time.time() + timeout
        while not (os.path.exists(port_file) and open(port_file).read().strip()):
            if time.time() > deadline or self.proc.poll() is not None:
                self.close()
                raise RuntimeError("Firefox did not open its Marionette port")
            time.sleep(0.05)
        self.sock = None
        try:
            self.sock = socket.create_connection(("127.0.0.1", int(open(port_file).read())), timeout=timeout)
            self.buf, self.id = b"", 0
            self._read()                                # the server's hello
            self.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": False,
                                                                               "pageLoadStrategy": page_load}}})
        except Exception:                               # no Firefox left running when the session did not start
            self.close()
            raise

    def _read(self):
        while b":" not in self.buf:
            self._more()
        n, rest = self.buf.split(b":", 1)
        while len(rest) < int(n):
            self.buf = n + b":" + rest
            self._more()
            n, rest = self.buf.split(b":", 1)
        self.buf = rest[int(n):]
        return json.loads(rest[:int(n)])

    def _more(self):
        d = self.sock.recv(65536)
        if not d:
            raise RuntimeError("Firefox closed its Marionette connection")
        self.buf += d

    def cmd(self, name, params=None):
        """the result of one command, or {'error': ..., 'message': ...}"""
        self.id += 1
        data = json.dumps([0, self.id, name, params or {}]).encode()
        self.sock.sendall(str(len(data)).encode() + b":" + data)
        while True:
            m = self._read()
            if m[0] == 1 and m[1] == self.id:
                return m[2] if m[2] else (m[3] or {})

    def close(self):
        try:
            if getattr(self, "sock", None):
                self.cmd("Marionette:Quit", {"flags": ["eForceQuit"]})
        except Exception:
            pass
        try:
            self.proc.wait(10)
        except Exception:
            self.proc.kill()
            self.proc.wait(10)                          # reaped: nothing of it left running
        if not self.keep:
            subprocess.run(["rm", "-rf", self.dir])


NETERROR = """
const u = document.documentURI;
if (!u.startsWith("about:neterror") && !u.startsWith("about:certerror")) return "ok " + document.body.innerText.slice(0, 40);
const kind = new URLSearchParams(u.split("?")[1]).get("e");
let code = "";
try { code = document.getNetErrorInfo().errorCodeString; } catch (e) {}
if (!code) { try { code = window.wrappedJSObject.document.getNetErrorInfo().errorCodeString; } catch (e) {} }
if (!code) { try { code = document.getFailedCertSecurityInfo().errorCodeString; } catch (e) {} }
let text = "";
try { text = (document.querySelector(".title-text") || document.querySelector("h1") || document.body).innerText; } catch (e) {}
if (!text) { try { const card = document.querySelector("net-error-card");
  text = card && card.shadowRoot ? card.shadowRoot.querySelector("h1").innerText : ""; } catch (e) {} }
return (code || "-") + " e=" + kind + " | " + (text || "").split(String.fromCharCode(10))[0];
"""


def main(argv):
    prefs = {}
    while argv and argv[0] == "--pref":
        k, v = argv[1].split("=", 1)
        prefs[k] = json.loads(v)
        argv = argv[2:]
    cmd, arg = argv[0], argv[1]
    m = Marionette(prefs)
    try:
        if cmd == "neterror":
            m.cmd("WebDriver:SetTimeouts", {"pageLoad": 30000, "script": 30000})
            m.cmd("WebDriver:Navigate", {"url": arg})        # an error page is "Reached error page": read it below
            r = m.cmd("WebDriver:ExecuteScript", {"script": NETERROR, "args": []})
            print(r.get("value", r))
        elif cmd == "chrome":
            m.cmd("WebDriver:SetTimeouts", {"script": 30000})
            m.cmd("Marionette:SetContext", {"value": "chrome"})
            r = m.cmd("WebDriver:ExecuteAsyncScript", {"script": "const resolve = arguments[arguments.length - 1];\n"
                                                       "(async () => {" + arg + "})().catch(e => resolve('error: ' + e));",
                                                       "args": []})
            print(json.dumps(r.get("value", r)))
        else:
            raise SystemExit(__doc__)
    finally:
        m.close()


if __name__ == "__main__":
    main(sys.argv[1:])
