# Usage & CLI Reference

## Prerequisites

1. Mullvad VPN app installed and logged in (`mullvad account login <account>`)
2. Connect once manually to verify the tunnel works: `mullvad connect && mullvad status`
3. Recommended: enable the kill switch so traffic never leaks during rotation:

```bash
mullvad lockdown-mode set on
```

## Command Line Options

| Flag | Default | Description |
|---|---|---|
| `--url` | *(required)* | Target URL, e.g. `https://target.com/search` |
| `--param` | *(required)* | Query parameter that receives each payload |
| `--method` | `GET` | HTTP method, `GET` or `POST` |
| `--payloads` | *(required)* | File with one payload per line; `#` starts a comment |
| `--locations` | *(empty = reconnect only)* | Comma-separated Mullvad locations: `cc` or `cc:city` or `cc:city:host` |
| `--proxy` | *(none)* | Single proxy URL (`socks5://` or `http://`) used for all requests |
| `--proxies-file` | *(none)* | File with proxy URLs, one per line; rotates to the next proxy on block |
| `--mode` | `sequential` | Location order: `sequential` or `random` |
| `--delay-ms` | `500` | Sleep between requests |
| `--max-rotations` | `30` | Hard cap on relay switches per run |
| `--timeout-secs` | `10` | Per-request HTTP timeout |

## Examples

### Basic run against a single target

```bash
waf-mul --url https://target.com/api/search --param q --payloads payloads.txt
```

### Rotate through specific cities

```bash
waf-mul \
  --url https://target.com/login --param email \
  --payloads payloads.txt \
  --locations us:nyc,de:ber,gb:lon,se:got \
  --mode random
```

### Slow-and-quiet scan (evade burst detection)

```bash
waf-mul \
  --url https://target.com/search --param q \
  --payloads payloads.txt \
  --delay-ms 2500 --max-rotations 10
```

## Payload File Format

One payload per line. Blank lines and `#` comments are ignored.

```
# classic XSS probes
<script>alert(1)</script>
<img src=x onerror=alert(1)>

# SQLi probes
' OR 1=1--
union select null,null,null
```

Each payload is expanded into up to 6 mutations per request cycle:
`raw`, `random-case`, `url-encode`, `double-encode`, `tab-newline`, `comment-split`.

## Reading the Output

| Marker | Meaning |
|---|---|
| `[+] HIT [200] mutation payload=...` | Request returned clean — payload not blocked |
| `[-] blocked (cloudflare) ...` | WAF signature matched, rotation triggered |
| `[-] blocked (rate-limit) ...` | HTTP 429 received |
| `[*] new exit-ip=...` | Rotation verified with a changed IP |
| `[!] rotation returned same exit-ip` | Relay re-roll landed on same address; tool rotates again |

## Proxy Pool Mode

When `--proxy` or `--proxies-file` is set, waf-mul routes all traffic through SOCKS5/HTTP proxies instead of relying on the system tunnel. On a block it advances to the next proxy and verifies the egress IP through that proxy before resuming.

```
# proxies.txt
socks5://127.0.0.1:9050
socks5://user:pass@proxy2.example.com:1080
http://proxy3.example.com:8080
```

```bash
waf-mul --url https://target.com/search --param q \
  --payloads payloads.txt --proxies-file proxies.txt
```

Rotation source priority: **proxies > Mullvad locations > plain reconnect**. Proxy mode is ideal on headless servers where the Mullvad GUI/tunnel isn't available, or when you want per-request isolation without touching the global VPN state.

## Hardening Mullvad API Access (censored networks)

waf-mul depends on the Mullvad daemon reaching `api.mullvad.net` for relay lists, login, and device validation. On restrictive networks (or a VPS in a censored region) that API can be blocked, which silently breaks rotation. The app ships an **API access** feature with bridge methods; manage it via CLI:

```bash
mullvad api-access list
mullvad api-access test 3
```

If every method shows unreachable, add a local SOCKS5 remote entry pointing at a bridge you control:

```bash
mullvad api-access add socks5 remote "bridge" 127.0.0.1 1080
mullvad api-access test <id>
```

Note: Mullvad's standalone `apisocks5` utility (which served this exact purpose) is discontinued — the functionality now lives in the app's API access / encrypted DNS proxy settings. Also be aware that **lockdown mode blocks local proxy listeners while disconnected**; if you run both lockdown mode and an API bridge, test the combination before a live engagement.

## Tips

- **Sequential mode** gives deterministic coverage of your location list; **random** avoids predictable patterns.
- Datacenter VPN ASNs (including Mullvad's) are often flagged by Cloudflare/Akamai — rotation defeats *IP-based* blocks and rate limits, while the mutation engine handles *signature-based* detection. Both layers matter.
- Keep `--max-rotations` bounded so a hard-blocked target doesn't burn your whole relay list.
- Only run against in-scope targets; log your runs for bounty reports.
