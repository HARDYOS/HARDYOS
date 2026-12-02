#!/usr/bin/env python3
"""Runs one shell command on a HardyOS test VM through the web desktop's
terminal (GET /api/v1/terminal/ws, a root shell), for os/upgrade-test.sh.

Usage: vm-shell.py <base URL, like https://127.0.0.1:18443> <curl cookie jar> <ticket> <command>

Prints the command's output (stdout and stderr together) and exits with its
exit status. Only the Python standard library: a minimal WebSocket client
(RFC 6455, masked client frames, no extensions) over TLS without
certificate checks, since the test VM's certificate is self-signed.
"""
import base64
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse

START = "__HARDY_START__"
DONE = "__HARDY_DONE__"
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][A-Za-z0-9]|\x1b[=>]")


def cookies(jar, host):
    out = []
    with open(jar, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            elif not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) == 7 and parts[0].lstrip(".") in (host, "127.0.0.1", "localhost"):
                out.append(parts[5] + "=" + parts[6])
    return "; ".join(out)


class WS:
    def __init__(self, base, jar, path):
        u = urllib.parse.urlsplit(base)
        raw = socket.create_connection((u.hostname, u.port or (443 if u.scheme == "https" else 80)), timeout=60)
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.s = ctx.wrap_socket(raw, server_hostname=u.hostname)
        else:  # a local development hardyd (make dev-daemon)
            self.s = raw
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nX-HardyOS-Request: 1\r\n"
            f"Cookie: {cookies(jar, u.hostname)}\r\n\r\n"
        )
        self.s.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.s.recv(4096)
            if not chunk:
                raise SystemExit("terminal: connection closed during the handshake")
            head += chunk
        head, self.buf = head.split(b"\r\n\r\n", 1)
        status = head.split(b"\r\n", 1)[0]
        if b" 101 " not in status + b" ":
            raise SystemExit("terminal: " + head.decode(errors="replace"))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, data, opcode=2):
        hdr = bytes([0x80 | opcode])
        n = len(data)
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        """The next data frame's payload (bytes), or None when closed."""
        while True:
            b1, b2 = self._read(2)
            opcode, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b2 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 8:
                return None
            if opcode == 9:
                self.send(data, 10)
                continue
            if opcode in (0, 2):
                return data
            if opcode == 1:
                sys.stderr.write("terminal: " + data.decode(errors="replace") + "\n")
                continue


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    base, jar, ticket, cmd = sys.argv[1:]
    ws = WS(base, jar, "/api/v1/terminal/ws?" + urllib.parse.urlencode({"ticket": ticket, "cols": 250, "rows": 50}))
    # The markers are split in the typed line, so its echo never matches.
    line = (
        "stty -echo cols 250; export PS1= PS2= TERM=dumb SYSTEMD_PAGER= PAGER=cat SYSTEMD_COLORS=0; "
        f"echo; echo '{START[:7]}''{START[7:]}'; {{ {cmd}\n}} 2>&1 </dev/null; __rc=$?; "
        f"echo; echo \"{DONE[:7]}\"\"{DONE[7:]} $__rc\"\n"
    )
    ws.send(line.encode())
    out = ""
    deadline = time.time() + 600
    ws.s.settimeout(30)
    while time.time() < deadline:
        try:
            data = ws.recv()
        except (socket.timeout, TimeoutError):
            continue
        except EOFError:
            data = None
        if data is None:
            break
        out += data.decode(errors="replace")
        m = re.search(re.escape(DONE) + r" (\d+)", out)
        if m:
            text = ANSI.sub("", out[: m.start()]).replace("\r", "")
            if START in text:
                text = text.split(START, 1)[1]
            sys.stdout.write(text.strip("\n") + "\n")
            try:
                ws.send(b"exit\n")
            except OSError:
                pass
            sys.exit(int(m.group(1)))
    sys.stdout.write(ANSI.sub("", out).replace("\r", ""))
    raise SystemExit("terminal: no end marker (the command didn't finish in time)")


if __name__ == "__main__":
    main()
