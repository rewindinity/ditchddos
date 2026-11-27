#!/usr/bin/env python3
"""Logs in as root on a VM's serial console and runs one command, like an operator at VNC.

console.py SOCKET COMMAND [TIMEOUT]  -> prints the command's output, exits with its status.
"""
import re
import socket
import sys
import time

path, command = sys.argv[1], sys.argv[2]
timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 120.0
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(path)
s.settimeout(0.5)
buf = b""


def read_until(patterns, limit):
    global buf
    end = time.time() + limit
    while time.time() < end:
        try:
            chunk = s.recv(65536)
            if chunk:
                buf += chunk
        except socket.timeout:
            pass
        text = buf.decode("utf-8", "replace")
        for p in patterns:
            m = re.search(p, text)
            if m:
                return p, text, m
    return None, buf.decode("utf-8", "replace"), None


def send(line):
    s.sendall(line.encode() + b"\r")


# Get to a root shell whatever state the console is in.
for attempt in range(6):
    buf = b""
    send("")
    p, text, _ = read_until([r"login: ?$", r"assword: ?$", r"root@[^ ]*:[^#]*# ?$", r"\$ ?$"], 15)
    if p is None:
        continue
    if "login" in p:
        send("root")
        continue
    if "assword" in p:
        send("audit")
        time.sleep(1)
        continue
    if p.startswith(r"\$"):
        send("exit")
        continue
    break
else:
    print("console: no root shell", file=sys.stderr)
    sys.exit(97)

marker = "__AUDIT_DONE_%d__" % int(time.time() * 1000)
buf = b""
send("stty -echo cols 250 2>/dev/null; " + command + "; echo " + marker + "=$?")
p, text, m = read_until([marker + r"=(\d+)"], timeout)
if m is None:
    print(text, file=sys.stderr)
    print("console: timed out", file=sys.stderr)
    sys.exit(98)
out = text[: m.start()]
lines = out.replace("\r", "").split("\n")
print("\n".join(l for l in lines if "stty -echo" not in l).strip())
send("stty echo; exit")
sys.exit(int(m.group(1)))
