#!/usr/bin/env python3
"""Lets the attacker guest throw switches on the target: GET /<command> runs control.sh <command>."""
import subprocess, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        name = self.path.strip("/")
        if not name.replace("-", "").isalnum():
            self.send_response(400); self.end_headers(); return
        out = subprocess.run(["/usr/bin/bash", "/opt/ditchddos/test/stress-control.sh", name],
                             capture_output=True, text=True, timeout=120)
        body = (out.stdout + out.stderr).encode()
        self.send_response(200 if out.returncode == 0 else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
