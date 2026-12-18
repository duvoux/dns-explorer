#!/usr/bin/env python3
"""Start test of the bridge, run by the release workflow on every target before publishing.

    python3 scripts/smoke-bridge.py dist/dns-bridge                      a built binary
    python3 scripts/smoke-bridge.py python3 public/dns/dns-bridge.py     the script itself

It starts the bridge for real, reads the link it prints, then checks over HTTP that it answers with the token,
refuses without it, refuses another page's origin and another Host, and refuses what is not one standard DNS query
to an IP address (a name as server, a zone transfer). One real query goes over TCP to 127.0.0.1:53, so the whole
path (checks, socket, log line) runs without depending on outbound DNS from the CI runner: the answer may be a
DNS reply (a local resolver listens), a refused connection or a timeout, never a crash. One MTA-STS read over
HTTPS (mta-sts.gmail.com) shows whether the build can check a certificate; it only warns when it cannot.
"""
import base64
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.request

sys.stdout.reconfigure(errors="replace")  # the bridge prints — and →, a Windows code page may lack them
CMD = sys.argv[1:]
if not CMD:
    raise SystemExit(__doc__)
if os.path.exists(CMD[0]):
    CMD[0] = os.path.abspath(CMD[0])
ORIGIN = "https://duvoux.net"
procs = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT = free_port()


def request(path, token=None, origin=ORIGIN, body=None, host=None):
    headers = {"Host": host or f"127.0.0.1:{PORT}", "Origin": origin, "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f": {detail[:300]}" if detail and not ok else ""), flush=True)
    if not ok:
        raise SystemExit(1)


def query(name, qtype):
    """One standard query in wire format, base64, as the page builds it"""
    qname = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    msg = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)
    return base64.b64encode(msg).decode()


def start_bridge():
    # The script prints its link into our pipe at once only unbuffered. A built binary must manage on its own
    # (its build options), as it does in the desktop app: no help from the environment then.
    env = dict(os.environ)
    env.pop("PYTHONUNBUFFERED", None)
    if os.path.basename(CMD[0]).lower().startswith("python"):
        env["PYTHONUNBUFFERED"] = "1"
    p = subprocess.Popen([*CMD, "--port", str(PORT)], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    procs.append(p)
    out, token = [], None
    found = threading.Event()

    def read():
        nonlocal token
        for line in p.stdout:
            out.append(line.rstrip())
            print("  | " + line.rstrip(), flush=True)
            m = re.search(r"token=([\w-]+)", line)
            if m and not token:
                token = m[1]
                found.set()
        found.set()

    threading.Thread(target=read, daemon=True).start()
    found.wait(120)
    check("bridge printed its link with a token", bool(token), "\n".join(out))
    return token


def main():
    token = start_bridge()
    code, body = request("/bridge", token)
    check("GET /bridge answers with the token", code == 200 and '"version"' in body and '"resolvers"' in body,
          f"{code} {body}")
    code, body = request("/query", token, body={"server": "127.0.0.1", "proto": "tcp", "msg": query("example.com", 1),
                                                "timeout": 1})
    check("a query over TCP to 127.0.0.1:53 runs (answer, refused or timeout)", code in (200, 502, 504),
          f"{code} {body}")
    code, body = request("/query", token, body={"server": "dns.google", "proto": "udp", "msg": query("example.com", 1)})
    check("a server given by name is refused", code == 400, f"{code} {body}")
    code, body = request("/query", token, body={"server": "127.0.0.1", "proto": "tcp", "msg": query("example.com", 252)})
    check("a zone transfer (AXFR) is refused", code == 400, f"{code} {body}")
    code, body = request("/mta-sts", token, body={"domain": "not a domain"})
    check("an MTA-STS read for a bad domain is refused", code == 400, f"{code} {body}")
    # Informative only (needs outbound HTTPS): can the build check a certificate? A failure here is a warning
    code, body = request("/mta-sts", token, body={"domain": "gmail.com"})
    ok = code == 200 and '"status": 200' in body
    print(f"{'ok  ' if ok else 'warn'} MTA-STS read over HTTPS with a checked certificate" + ("" if ok else f": {code} {body[:300]}"),
          flush=True)
    code, body = request("/bridge")
    check("refused without the token", code == 401, f"{code} {body}")
    code, body = request("/bridge", token, origin="https://evil.example")
    check("refused from another origin", code == 403, f"{code} {body}")
    code, body = request("/bridge", token, host=f"evil.example:{PORT}")
    check("refused with another Host (DNS rebinding)", code == 403, f"{code} {body}")
    print("smoke test passed", flush=True)


try:
    main()
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
