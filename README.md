# dns-explorer

A DNS checker that runs in your browser. This is the code behind [duvoux.net/dns](https://duvoux.net/dns). It is
published so you can read it, build it and run it yourself.

It works with nothing to install: every query leaves your browser over DNS-over-HTTPS to a public resolver. A small
optional local bridge adds what a browser cannot do: send DNS messages itself, over UDP or TCP to port 53 of any
address.

## What it does

- **Records**: every common type (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, PTR, DS, DNSKEY, HTTPS, SVCB, TLSA,
  NAPTR, SSHFP, CDS, NSEC3PARAM), with a `dig`-style raw view.
- **Propagation**: the same question asked to several resolvers, answers compared.
- **Delegation**: the chain from the root to the domain's name servers, each one asked, with SOA serials compared.
- **DNSSEC**: the chain of trust checked in the page with WebCrypto, from the IANA root trust anchors, without
  trusting the resolver.
- **Mail**: SPF (and its DNS lookup count), DKIM, DMARC, MTA-STS, TLS-RPT, BIMI.
- **Reverse DNS** of the addresses found.
- **Health report**: every problem found, explained, in French, English or Spanish.

With the bridge, also: a real trace from the root servers, each authoritative server asked one by one, the
resolvers that offer no DNS-over-HTTPS to web pages (Quad9, OpenDNS, AdGuard…), your own network's resolvers
(internal ones included), and MTA-STS policies that a browser cannot read because of CORS.

## Desktop app

**DNS Explorer** is the same checker in its own window, with the bridge inside: no Python, no terminal, no link to
copy. Download it from the [latest release](https://github.com/duvoux/dns-explorer/releases/latest):

| System | File |
|---|---|
| macOS (Apple Silicon / Intel) | `dns-explorer-macos-arm64.dmg` / `dns-explorer-macos-amd64.dmg` |
| Windows (x64 / ARM) | `dns-explorer-windows-amd64-setup.exe` / `dns-explorer-windows-arm64-setup.exe` |
| Linux (x64) | `dns-explorer-linux-amd64.deb` or `dns-explorer-linux-amd64.AppImage` |
| Linux (ARM) | `dns-explorer-linux-arm64.deb` |

It starts the bridge on a free port of 127.0.0.1 and opens the checker already connected. Options on the app's
command line go to the bridge:

```bash
open -a "DNS Explorer" --args --quiet          # macOS
"DNS Explorer.exe" --quiet                     # Windows
dns-explorer --quiet                           # Linux
```

The page gets no access to the app's native side (no Tauri permission): it talks to the bridge over HTTP like in a
browser, and the bridge accepts only the app's origin. If the bridge cannot start, the checker still opens and works
over DNS-over-HTTPS.

The app is not signed. On macOS, after copying it to Applications: `xattr -cr "/Applications/DNS Explorer.app"`
(or right click → Open). On Windows, SmartScreen asks once: More info → Run anyway. The code is in
[src-tauri/](src-tauri/).

## Run it

The page needs nothing: open [duvoux.net/dns](https://duvoux.net/dns). For the bridge you need Python 3.8+, and
nothing else (standard library only).

```bash
python3 public/dns/dns-bridge.py                 # port 8794
python3 public/dns/dns-bridge.py --quiet         # do not print each query
python3 public/dns/dns-bridge.py --help
```

The bridge prints a link with a one-time token. Open it and the page connects. See [SECURITY.md](SECURITY.md)
for what it accepts and refuses.

### Standalone executable, no Python to install

Each [release](https://github.com/duvoux/dns-explorer/releases/latest) has the bridge as a single file (Python
inside) for Linux, macOS and Windows, on amd64 and arm64: `dns-bridge-<system>-<arch>`. It takes the same options
as the script. Each one is built by [the release workflow](.github/workflows/release.yml) from this repository and
started for real on its system before release ([scripts/smoke-bridge.py](scripts/smoke-bridge.py)).

```bash
chmod +x dns-bridge-macos-arm64 && ./dns-bridge-macos-arm64 --help
sha256sum -c SHA256SUMS --ignore-missing                       # from the same release
gh attestation verify dns-bridge-macos-arm64 --repo duvoux/dns-explorer
```

The files are not signed. On macOS, run `xattr -d com.apple.quarantine <file>` first (or right click → Open). On
Windows, SmartScreen asks once: More info → Run anyway. If the MTA-STS read fails with a certificate error on Linux
or macOS, point the executable to your system's CA bundle, e.g. `SSL_CERT_FILE=/etc/ssl/cert.pem` (the desktop app
does this itself).

### Your own build of the page, without duvoux.net

```bash
npm install
npm run build && npm run preview                     # serves the page on http://localhost:4321
python3 public/dns/dns-bridge.py --no-default-origin --origin http://localhost:4321
```

`--no-default-origin` makes the bridge refuse https://duvoux.net, so only your build can use it. It prints a link
to `http://localhost:4321/dns#bridge=…`. The paths are the same as on duvoux.net: `/dns` in French, `/en/dns` in
English, `/es/dns` in Spanish, and `/en/dns/securite` for the security model.

### Check that the bridge is the one served by duvoux.net

```bash
curl -s https://duvoux.net/dns/dns-bridge.py | shasum -a 256
shasum -a 256 public/dns/dns-bridge.py        # also in SHA256SUMS
```

The page at duvoux.net/dns shows the same fingerprint, and so does [its security page](https://duvoux.net/en/dns/securite).

### Test the bridge

```bash
python3 scripts/smoke-bridge.py python3 public/dns/dns-bridge.py     # the script
python3 scripts/smoke-bridge.py ./dns-bridge-macos-arm64             # a built executable
```

## Security

See [SECURITY.md](SECURITY.md): what the page sends and to whom, what the bridge accepts and refuses, and what
duvoux.net can and cannot see.

## Layout

| Path | What |
|---|---|
| `public/dns/dns-bridge.py` | The bridge: a single file, Python standard library only |
| `src/components/DnsExplorer.astro` | The page: form, views, bridge connection |
| `src/components/DnsSecurity.astro` | The security page, in three languages |
| `src/lib/dns.ts` | Resolvers, DNS-over-HTTPS and bridge transport, root servers |
| `src/lib/dnsWire.ts` | DNS wire format: building queries, parsing answers |
| `src/lib/dnssec.ts` | DNSSEC chain-of-trust validation (WebCrypto) |
| `src/lib/dnsMail.ts` | SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI |
| `src/lib/dnsHealth.ts` | Delegation, trace from the root, resolver comparison and the health report |
| `src/lib/dnsText.ts` | The page's texts in French, English and Spanish |
| `src-tauri/` | The desktop app |

On duvoux.net the same files sit inside the site, which is a private repository. They are copied here byte for
byte, so `public/dns/dns-bridge.py` has the same SHA-256 as the one the site serves. The other explorers of the
same site are at [duvoux/aws-explorer](https://github.com/duvoux/aws-explorer) and
[duvoux/k8s-explorer](https://github.com/duvoux/k8s-explorer).

## Status

This is a personal project. It has no automated tests besides the bridge's smoke test. Issues and pull requests
are welcome.

## License

MIT. See [LICENSE](LICENSE).
