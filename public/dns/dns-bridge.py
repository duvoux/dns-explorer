#!/usr/bin/env python3
"""Local bridge between https://duvoux.net/dns and the DNS servers your machine can reach.

    python3 dns-bridge.py [--port 8794] [--origin URL] [--no-default-origin] [--quiet]

The /dns page works without it, through the public DNS-over-HTTPS resolvers that allow it (Cloudflare, Google…).
The bridge adds what a browser cannot do: send DNS messages itself, in UDP or TCP, to port 53 of any address.
That gives a real trace from the root servers, each authoritative server asked one by one, the resolvers that offer
no DNS-over-HTTPS to web pages (Quad9, OpenDNS, AdGuard…) and those of your own network, internal ones included.

What it does, and only that:
  - POST /query {server, proto, msg}: sends the DNS query `msg` (wire format, base64) to server:53 over UDP or TCP
    and returns the answer as it came. `server` must be an IP address (never a name), the port is always 53, and the
    message must be one standard query (QUERY opcode, one question, not a zone transfer AXFR/IXFR);
  - POST /mta-sts {domain}: reads https://mta-sts.<domain>/.well-known/mta-sts.txt (certificate checked, no
    redirect, 64 KB at most), the MTA-STS policy a browser cannot read because of CORS;
  - GET /bridge: its version and the resolvers your system uses (resolv.conf, scutil --dns or Windows' DNS client).
Safeguards:
  - listens on 127.0.0.1 only, answers only Host 127.0.0.1/localhost (no DNS rebinding);
  - answers only the allowed origin (https://duvoux.net) with CORS; --origin adds another page
    (e.g. your own build of it on localhost), --no-default-origin then drops duvoux.net;
  - every request needs the random token printed at start (Authorization: Bearer);
  - no file is read or written, no command is run from the page, nothing is stored; every query is printed here
    (--quiet to silence them).
Nothing goes through duvoux.net: the page talks to this bridge from your browser.
Stop it with Ctrl+C. Python 3.8+, standard library only.
"""

import argparse
import base64
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

VERSION = "1"
PAGE = "https://duvoux.net/dns"
MAX_BODY = 16384
MAX_MSG = 4096
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)


def now():
    return time.strftime("%H:%M:%S")


def system_resolvers():
    """The resolvers this machine uses, by what each system offers"""
    found = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"\s*nameserver\s+(\S+)", line)
                if m:
                    found.append(m.group(1))
    except OSError:
        pass
    cmds = []
    if platform.system() == "Darwin":
        cmds.append(["scutil", "--dns"])
    elif platform.system() == "Windows":
        cmds.append(["powershell", "-NoProfile", "-Command",
                     "(Get-DnsClientServerAddress).ServerAddresses"])
    for cmd in cmds:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        found += (re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out) if cmd[0] == "scutil" else out.split())
    out = []
    for ip in found:
        ip = ip.split("%")[0]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_link_local or a.is_unspecified:
            continue
        if str(a) not in out:
            out.append(str(a))
    return out[:12]


def has_ipv6():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.connect(("2001:4860:4860::8888", 53))  # UDP connect sends nothing: it only checks there is a route
        s.close()
        return True
    except OSError:
        return False


def check_query(msg):
    """One standard query, no zone transfer; returns (qname, qtype) for the log"""
    if len(msg) < 17 or len(msg) > MAX_MSG:
        raise ValueError("bad message size")
    flags, qd = struct.unpack(">HH", msg[2:6])
    if flags & 0x8000 or (flags >> 11) & 0xF != 0 or qd != 1:
        raise ValueError("only one standard query is relayed")
    o, labels = 12, []
    while True:
        if o >= len(msg):
            raise ValueError("bad question")
        n = msg[o]
        if n == 0:
            o += 1
            break
        if n > 63:
            raise ValueError("bad question")
        labels.append(msg[o + 1:o + 1 + n].decode("ascii", "replace"))
        o += 1 + n
    if o + 4 > len(msg):
        raise ValueError("bad question")
    qtype = struct.unpack(">H", msg[o:o + 2])[0]
    if qtype in (251, 252):
        raise ValueError("zone transfers are not relayed")
    return ".".join(labels) + ".", qtype


def dns_exchange(server, proto, msg, timeout):
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    t = time.monotonic()
    if proto == "udp":
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((server, 53))
            s.send(msg)
            deadline = time.monotonic() + timeout
            while True:
                s.settimeout(max(0.05, deadline - time.monotonic()))
                data = s.recv(65535)
                if len(data) >= 12 and data[:2] == msg[:2]:  # same ID: ignore stray datagrams
                    return data, time.monotonic() - t
    with socket.create_connection((server, 53), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">H", len(msg)) + msg)
        head = recv_exact(s, 2)
        data = recv_exact(s, struct.unpack(">H", head)[0])
        return data, time.monotonic() - t


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch_mta_sts(domain):
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={"User-Agent": "dns-bridge/" + VERSION})
    try:
        with opener.open(req, timeout=8) as r:
            return {"url": url, "status": r.status, "body": r.read(65536).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code, "body": ""}
    except (urllib.error.URLError, OSError, ssl.SSLError) as e:
        reason = getattr(e, "reason", e)
        return {"url": url, "status": 0, "body": "", "error": str(reason)[:200]}


def make_handler(cfg):
    class Handler(BaseHTTPRequestHandler):
        server_version = "dns-bridge/" + VERSION
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *a):
            pass

        def origin_ok(self):
            return self.headers.get("Origin") in cfg["origins"]

        def host_ok(self):
            return self.headers.get("Host", "") in cfg["hosts"]

        def token_ok(self):
            auth = self.headers.get("Authorization", "")
            return hmac.compare_digest(auth.encode(), ("Bearer " + cfg["token"]).encode())

        def reply(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            if self.origin_ok():
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Vary", "Origin")
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def fail(self, code, msg):
            self.reply(code, {"status": "Failure", "code": code, "message": msg})

        def guard(self):
            if not self.host_ok():
                self.fail(403, "host not allowed")
            elif not self.origin_ok():
                self.fail(403, "origin not allowed (start the bridge with --origin for another page)")
            elif not self.token_ok():
                self.fail(401, "bad or missing bridge token")
            else:
                return True
            return False

        def do_OPTIONS(self):
            if not (self.host_ok() and self.origin_ok()):
                return self.fail(403, "origin not allowed")
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_GET(self):
            if not self.guard():
                return
            if urlsplit(self.path).path == "/bridge":
                return self.reply(200, {"version": VERSION, "resolvers": system_resolvers(), "ipv6": cfg["ipv6"]})
            self.fail(404, "not found")

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_POST(self):
            if not self.guard():
                return
            path = urlsplit(self.path).path
            try:
                req = self.body()
            except (ValueError, json.JSONDecodeError):
                return self.fail(400, "bad request body")
            if path == "/query":
                try:
                    server = str(ipaddress.ip_address(str(req.get("server", "")).strip()))
                    proto = req.get("proto", "udp")
                    if proto not in ("udp", "tcp"):
                        raise ValueError("proto: udp or tcp")
                    msg = base64.b64decode(req.get("msg", ""), validate=True)
                    qname, qtype = check_query(msg)
                    timeout = min(max(float(req.get("timeout", 4)), 0.5), 10)
                except (ValueError, TypeError, base64.binascii.Error) as e:
                    return self.fail(400, str(e) or "bad query")
                try:
                    data, rtt = dns_exchange(server, proto, msg, timeout)
                except socket.timeout:
                    self.log_q(server, proto, qname, qtype, "timeout")
                    return self.fail(504, f"{server}: timeout")
                except OSError as e:
                    self.log_q(server, proto, qname, qtype, e.strerror or str(e))
                    return self.fail(502, f"{server}: {e.strerror or e}")
                self.log_q(server, proto, qname, qtype, f"{int(rtt * 1000)} ms")
                return self.reply(200, {"msg": base64.b64encode(data).decode(), "rtt": int(rtt * 1000)})
            if path == "/mta-sts":
                domain = str(req.get("domain", "")).strip().rstrip(".").lower()
                if not (3 < len(domain) < 250 and "." in domain and all(LABEL.match(l) for l in domain.split("."))):
                    return self.fail(400, "bad domain")
                res = fetch_mta_sts(domain)
                if not cfg["quiet"]:
                    print(f"{now()} GET  {res['url']} → {res.get('error') or res['status']}")
                return self.reply(200, res)
            self.fail(404, "not found")

        def log_q(self, server, proto, qname, qtype, result):
            if not cfg["quiet"]:
                print(f"{now()} {proto.upper():<4} {server:<16} {qname} {qtype} → {result}")

    return Handler


def main():
    # A pipe (the desktop app) or a Windows code page without "→" or "—": print each line at once, never crash on a character
    sys.stdout.reconfigure(line_buffering=True, errors="replace")
    sys.stderr.reconfigure(errors="replace")
    p = argparse.ArgumentParser(description="Bridge between duvoux.net/dns and the DNS servers your machine can reach (UDP/TCP 53).")
    p.add_argument("--port", type=int, default=8794, help="local port (default 8794)")
    p.add_argument("--origin", action="append", default=[], help="another page allowed to use the bridge (e.g. http://localhost:4321)")
    p.add_argument("--no-default-origin", action="store_true", help="do not allow https://duvoux.net")
    p.add_argument("--quiet", action="store_true", help="do not print each query")
    p.add_argument("--exit-on-stdin-eof", action="store_true",
                   help="stop when standard input closes (used by the desktop app, so the bridge never outlives it)")
    args = p.parse_args()
    if args.exit_on_stdin_eof:  # the app holds our stdin: when it quits or crashes, so do we
        def watch():
            try:
                while sys.stdin.buffer.read(4096):
                    pass
            except (OSError, ValueError):
                pass
            os._exit(0)
        threading.Thread(target=watch, daemon=True).start()
    token = secrets.token_urlsafe(24)
    default_origins = set() if args.no_default_origin else {"https://duvoux.net", "https://www.duvoux.net"}
    origins = {*default_origins, *[o.rstrip("/") for o in args.origin]}
    if not origins:
        sys.exit("--no-default-origin: give the page that may use the bridge with --origin (e.g. http://localhost:4321)")
    cfg = {"token": token, "origins": origins, "quiet": args.quiet, "ipv6": has_ipv6(),
           "hosts": {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}}
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(cfg))
    except OSError as e:
        sys.exit(f"port {args.port}: {e.strerror} (another bridge running? --port to pick another)")
    server.daemon_threads = True
    res = system_resolvers()
    print(f"dns-bridge {VERSION} — IPv6 {'yes' if cfg['ipv6'] else 'no'} — system resolvers: {', '.join(res) or 'none found'}")
    links = ([PAGE] if default_origins else []) + [f"{o}/dns" for o in sorted(origins - default_origins)]
    for i, page in enumerate(links):
        print(f"{'Open:' if i == 0 else '  or:'} {page}#bridge=127.0.0.1:{args.port}&token={token}")
    print("Ctrl+C to stop." + ("" if args.quiet else " Every query is printed below."))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
