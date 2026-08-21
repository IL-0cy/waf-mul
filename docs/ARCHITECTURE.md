# Architecture

Single async Rust binary, five modules.

```
src/
├── main.rs      CLI parsing, payload and proxy loading
├── engine.rs    Fuzz loop, redirect and scope handling, rotation state machine
├── mullvad.rs   Mullvad daemon control through the CLI
├── mutate.rs    Payload mutation strategies
└── detect.rs    Response classification, WAF fingerprints, reflection check
tests/
└── test_server.py  Fake WAF for local testing
```

## engine.rs

The loop works like this:

1. Build one reqwest client per proxy up front, or a single direct client. Proxies are client-scoped in reqwest, so switching is just an index bump.
2. Snapshot the current exit IP through the active client.
3. For each payload, generate shuffled mutations and send them with a rotating user agent.
4. Redirects are followed manually, up to six hops. Every hop's host gets checked against the scope list: target host plus `--scope` entries, subdomain suffix matching included. An off-scope hop aborts that request before anything is sent.
5. The final response body goes through `detect::classify`. On a block verdict, rotate: next proxy, next Mullvad location, or plain reconnect, in that priority order. After a Mullvad switch, poll until the tunnel reports connected, then verify the exit IP actually changed before resuming.
6. Clean responses get a reflection check against both the original payload and the mutation that was sent.

Mullvad failures degrade instead of aborting. First error flips a flag, prints one warning, and the run continues without rotation.

## mullvad.rs

Thin wrapper over the CLI binary:

- `status()` parses `mullvad status` into connected flag, relay name and visible IPv4
- `set_location()` maps `cc`, `cc:city`, `cc:city:host` onto `mullvad relay set location`
- `wait_connected()` polls every 500 ms until the daemon reports connected

Subprocess calls instead of private IPC keeps this working across app versions on Linux, macOS and Windows.

## mutate.rs

Six strategies per payload:

| Name | What it does |
|---|---|
| raw | Untouched baseline |
| random-case | Per character ASCII case randomization |
| url-encode | Percent encoding of non-alphanumerics |
| double-encode | `%253C` style double percent encoding |
| tab-newline | Random tab or newline between letters, hits parser differentials |
| comment-split | Spaces become `/**/` |

Variant order is shuffled every cycle so request sequences are not fingerprintable.

## detect.rs

`classify(status, server, body)` returns clean, blocked with a signature, or indeterminate. A 429 always blocks. A 403 or 503 blocks by server header or body fingerprint, falling back to a generic http signature. Fingerprints are compiled once into a static table: Cloudflare, Akamai, Imperva, Sucuri, challenge pages, rate limit phrasing.

`reflected(body, payload)` lowercases both sides and percent-decodes the body first, so payloads reflected in encoded form still match. This matters more than it sounds: decode-once filters reflect double-encoded input all the time, and that is exactly what you want to catch.

## tests/test_server.py

Fake WAF on 127.0.0.1:8899. Blocks script tags with a decode-once filter (so double-encoded variants bypass it, which makes a good live demo), returns 429 on `alert(`, reflects everything else, and serves a `/redirect` endpoint that bounces to an out-of-scope host.

## Roadmap

- [x] SOCKS5 proxy pool transport
- [x] Reflection detection
- [x] Scope enforcement on redirects
- [ ] TLS/JA3 impersonation through rquest, the big one against Cloudflare bot scoring
- [ ] Concurrent worker pool with per-worker proxy affinity
- [ ] Adaptive mutation loop, score variants by survival and reflection
- [ ] JSON and HTML report export
- [ ] MCP server wrapper so agents can drive it
