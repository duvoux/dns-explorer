# Security model

The page runs in your browser. The bridge, which is optional, runs on your machine. This file describes what each
part sends and to whom, what the bridge accepts and refuses, and what you trust when you use them.

## Who talks to whom

Without the bridge:

```
browser (page from duvoux.net, or your own build)
   │  DNS-over-HTTPS (RFC 8484), HTTPS
   ▼
the public resolver you pick (Cloudflare by default, Google, DNS.SB, Control D, AliDNS)
```

With the bridge:

```
browser
   │  HTTP to 127.0.0.1 only, Bearer token
   ▼
dns-bridge.py (127.0.0.1:8794)
   │  DNS over UDP or TCP, port 53 only        │  one HTTPS read: the MTA-STS policy
   ▼                                           ▼
root, authoritative and recursive servers      https://mta-sts.<domain>/.well-known/mta-sts.txt
```

Nothing goes through duvoux.net. The site serves static files only (HTML, JS, CSS, the bridge script). It never
receives the names you analyse, the answers, or the bridge token.

## Without the bridge

- Every query leaves your browser to the DNS-over-HTTPS resolver you pick. That resolver sees the names you
  analyse, as with any browsing.
- Nothing is stored, except in the browser tab (`sessionStorage`): the DKIM selectors you typed and the bridge
  address and token.
- DNSSEC is validated in the page. It asks for the records with their signatures (DO=1, CD=1) and checks each
  signature with WebCrypto, from the root trust anchors published by IANA (KSK-2017 and KSK-2024), without
  trusting the resolver's AD bit.

## The bridge's guards

| Guard | Detail |
|---|---|
| Loopback only | It listens on 127.0.0.1 and answers only `Host: 127.0.0.1` or `localhost` (with its port). That blocks DNS rebinding. |
| One page origin | CORS answers only https://duvoux.net, plus each `--origin` you add. `--no-default-origin` drops duvoux.net. Other origins get a 403. |
| Token | A random token (`secrets.token_urlsafe(24)`) is printed at start and checked on every request with a constant-time comparison. The link carries it in the URL fragment (`#bridge=…&token=…`), which browsers never send to a server. The page keeps it in `sessionStorage` for the tab, then removes it from the address bar. |
| DNS queries only | `POST /query`: the server must be an IP address (never a name), the port is always 53, and the message must be one standard query (QUERY opcode, one question). Zone transfers (AXFR, IXFR) are refused. The bridge sends the message as given and returns the answer as it came; it cannot be used to reach another service or port. |
| One web read | `POST /mta-sts`: only `https://mta-sts.<domain>/.well-known/mta-sts.txt`, for a well-formed domain name, certificate checked, no redirect, 64 KB at most. Browsers usually cannot read it because of CORS. |
| Nothing else | No file read or written, no command run on behalf of the page, nothing stored. At start the bridge reads which resolvers your system uses (`resolv.conf`, `scutil --dns` on macOS, the DNS client on Windows) to offer them to the page. Every query is printed in its terminal (`--quiet` silences them). |
| Request size | Bodies are capped at 16 KiB, DNS messages at 4 KiB. |

The checks are in `check_query()` and `make_handler()` in `public/dns/dns-bridge.py`.

## What you trust

1. **The servers you query.** A DoH resolver sees the names you ask. With the bridge, root, authoritative and
   recursive servers also see your IP address, and the MTA-STS host of the domain you check sees one HTTPS request.
2. **The page you open.** A page whose origin the bridge accepts can make it send DNS queries to any address on
   port 53, including the resolvers of your local network, and read one MTA-STS policy per domain. Nothing more.
   The /dns pages are static files on S3 behind CloudFront: no server-side code generates them. Changing them
   would take write access to the AWS account that hosts them, or a malicious npm dependency at build time. To
   depend only on your own copy, build the page from this repository and run the bridge with
   `--no-default-origin --origin http://localhost:4321`.
3. **The bridge script.** It is one readable file, Python standard library only. Check that the one you run
   matches this repository: `curl -s https://duvoux.net/dns/dns-bridge.py | shasum -a 256` against `SHA256SUMS`.

## The desktop app

The app starts the bridge (built from `public/dns/dns-bridge.py`) on a free port of 127.0.0.1 with
`--no-default-origin` and the app's own origin only, so https://duvoux.net cannot use the app's bridge. The page
gets no Tauri permission: it talks to the bridge over HTTP like in a browser. The app stops the bridge when it
quits, and the bridge (started with `--exit-on-stdin-eof`) also stops by itself if the app is killed (crash,
force quit), since its standard input then closes.

## What duvoux.net sees

- The standard CloudFront access logs: your IP address, user agent, and the paths you load, with their query
  string (`?q=domain` when you share a link to an analysis), never the `#fragment`. They feed a private traffic
  statistics page.
- There is no analytics script, no cookie and no tracker on /dns.
- duvoux.net loads its fonts from Google Fonts. A build from this repository doesn't: they are part of it.

## Reporting a problem

Open an issue, or for anything sensitive write to contact@duvoux.net.
