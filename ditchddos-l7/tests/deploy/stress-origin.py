#!/usr/bin/env python3
"""The origin behind the proxied domains of stress-test.sh. A deliberately ordinary origin: a thread per request and a fixed 5 ms of work, counting hits."""
import sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

count = 0
lock = threading.Lock()
BODY = b"<!doctype html><title>shop</title>" + b"x" * 4000

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def _answer(self, body):
        global count
        with lock:
            count += 1
        time.sleep(0.005)
        self.send_response(200)
        ctype = "text/css" if self.path.split("?")[0].endswith(".css") else "text/html"
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        self._answer(BODY)
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        while length > 0:
            chunk = self.rfile.read(min(length, 65536))
            if not chunk:
                break
            length -= len(chunk)
        self._answer(b"ok")

def report(path):
    while True:
        with open(path + ".tmp", "w") as out:
            out.write(str(count))
        import os
        os.replace(path + ".tmp", path)
        time.sleep(1)

ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer.request_queue_size = 1024
server = ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler)
threading.Thread(target=report, args=(sys.argv[3],), daemon=True).start()
server.serve_forever()
