# Architecture

`waf-mul` is a single async Rust binary organized into four modules.

```
src/
├── main.rs      CLI parsing (clap derive), payload loading, validation
├── engine.rs    Fuzz loop, rotation state machine, output reporting
├── mullvad.rs   Mullvad daemon control via subprocess
├── mutate.rs    Payload mutation strategies
└── detect.rs    Response classification / WAF fingerprinting
```

## Module Breakdown

### `mullvad.rs` — VPN control plane

Thin wrapper over the `mullvad` CLI:

- `status()` — parses `mullvad status` into `Status { connected, relay, ipv4 }`
- `set_location(loc)` — maps `cc`, `cc:city`, `cc:city:host` onto `mullvad relay set location ...`
- `connect()` / `reconnect()` — tunnel establishment
- `wait_connected(timeout)` — polls every 500 ms until the daemon reports `Connected`
- `exit_ip(timeout)` — GETs `https://ipinfo.io/ip` with retries to confirm the visible source address

### `mutate.rs` — evasion layer

Deterministic + randomized transforms applied per payload:

| Strategy | Technique |
|---|---|
| `raw` | Unmodified baseline |
| `random-case` | Per-character ASCII case randomization (`<ScRiPt>`) |
| `url-encode` | Percent-encoding of non-alphanumerics |
| `double-encode` | `%253Cscript%253E` style double percent-encoding |
| `tab-newline` | Random `\t` / `\n` injection between letters (parser-differential) |
| `comment-split` | Space → `/**/` replacement (SQL filter evasion) |

Variants are shuffled each cycle so request order isn't fingerprintable.

### `detect.rs` — classification layer

Classifies every response into one of three verdicts:

- `Clean(status)` — status < 400, no fingerprints matched
- `Blocked(signature)` — HTTP 429; 403/503 with a matching fingerprint or Cloudflare `server` header; or body regex hit on any status
- `Indeterminate(status)` — other 4xx/5xx without signatures

Fingerprints are compiled once into a static table: Cloudflare (`just a moment`, `cf-ray`, `__cf_chl`), Akamai (`access denied`, `reference #`), Imperva/Incapsula, Sucuri, generic challenge/captcha pages, and rate-limit phrasing.

### `engine.rs` — the loop

State machine per run:

1. Snapshot current exit IP (through the active client, so proxy mode reports the proxy's egress).
2. For each payload → generate mutations → send request (rotating User-Agent pool).
3. On `Blocked`: check the rotation budget, then rotate via the highest-priority source:
   - **Proxy pool** (`--proxy` / `--proxies-file`): advance to the next pre-built proxied client and verify its egress IP.
   - **Mullvad locations** (`--locations`): `relay set location` → wait tunnel-up → verify exit IP changed.
   - **Fallback**: plain `mullvad reconnect`.
4. Track hits, distinct exit IPs, and observed WAF signatures for the end-of-run summary.

One `reqwest::Client` is built per proxy up front (reqwest proxies are client-scoped), so switching is a zero-cost index bump.

## Design Notes

- **Why subprocess instead of Mullvad's IPC/API?** The CLI is stable across app versions and works identically on Linux/macOS/Windows — no private API coupling.
- **Exit-IP verification** prevents the classic failure mode of resuming an attack from the same blocked address after a "successful" reconnect that silently failed.
- **Rotation budget** (`--max-rotations`) bounds worst-case behavior against hard-blocking targets.

## Roadmap

- [x] SOCKS5 proxy-pool backend as alternative transport
- [ ] Response diffing to auto-generate new WAF fingerprints
- [ ] JSON/CSV report export for bounty write-ups
- [ ] Header-order and HTTP/2 fingerprint randomization
