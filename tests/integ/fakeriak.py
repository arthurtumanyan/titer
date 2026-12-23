# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""A small Riak HTTP API for titer's tests: GET, PUT and DELETE of objects at /buckets/B/keys/K and
/types/T/buckets/B/keys/K, written from Riak KV's HTTP API documentation, independently of
titer. GET answers 200 with an ETag and Content-Length, 304 Not Modified when If-None-Match
equals the object's ETag, 404 for a missing object, and 300 Multiple Choices for an object
put with the header "X-Test-Siblings: 1" (as Riak does for siblings). Every request is
logged as one JSON line: method, path, If-None-Match, status.

usage: fakeriak.py ADDRESS PORT LOGFILE
"""
import hashlib, http.server, json, socketserver, sys, threading

addr, port, logpath = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
objects = {}                  # path -> (body, etag, siblings)


def log(rec):
    with lock, open(logpath, "a") as f:
        f.write(json.dumps(rec) + "\n")


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if status != 304:
            self.wfile.write(body)
        log({"method": self.command, "path": self.path, "inm": self.headers.get("If-None-Match"), "status": status})

    def do_GET(self):
        with lock:
            o = objects.get(self.path)
        if o is None:
            return self.reply(404, b"not found\n")
        body, etag, siblings = o
        if siblings:
            return self.reply(300, b"Siblings:\n1\n2\n", [("Content-Type", "text/plain")])
        if self.headers.get("If-None-Match") == etag:
            return self.reply(304, headers=[("ETag", etag)])
        self.reply(200, body, [("ETag", etag), ("Content-Type", "text/plain")])

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        etag = '"' + hashlib.sha256(body).hexdigest()[:22] + '"'
        with lock:
            objects[self.path] = (body, etag, self.headers.get("X-Test-Siblings") == "1")
        self.reply(204)

    def do_DELETE(self):
        with lock:
            gone = objects.pop(self.path, None)
        self.reply(204 if gone else 404, b"" if gone else b"not found\n")


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


srv = S((addr, port), H)
print("ready", flush=True)
srv.serve_forever()
