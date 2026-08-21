# Usage and CLI reference

## Before you start

1. Install the Mullvad app and log in if you want relay rotation. Proxy mode works without it.
2. Verify the tunnel once by hand: `mullvad connect && mullvad status`
3. Consider the kill switch so nothing leaks if the tunnel drops mid-run:

```bash
mullvad lockdown-mode set on
```

## Flags

| Flag | Default | What it does |
|---|---|---|
| `--url` | required | Target URL, e.g. `https://target.com/search` |
| `--param` | required | Query parameter that receives each payload |
| `--method` | `GET` | HTTP method, GET or POST |
| `--payloads` | required | File with one payload per line. Blank lines and `#` comments are skipped |
| `--locations` | empty | Comma separated Mullvad locations: `cc`, `cc:city`, or `cc:city:host`. Empty means reconnect only |
| `--proxy` | none | Single proxy URL, `socks5://` or `http://` |
| `--proxies-file` | none | File with proxy URLs, one per line. Rotates to the next proxy on block |
| `--scope` | target host only | Extra hosts allowed during redirects. Subdomains of each entry are included |
| `--mode` | `sequential` | Location order: `sequential` or `random` |
| `--delay-ms` | `500` | Base sleep between requests |
| `--jitter-ms` | `0` | Random extra delay from 0 up to this value, added per request |
| `--max-rotations` | `30` | Hard cap on address switches per run |
| `--timeout-secs` | `10` | Per request timeout |

Redirects are followed manually and every hop is checked against the scope list: the target host plus anything you pass in `--scope`. A redirect off that list is refused and logged, and no request is sent to it.

Rotation priority when blocked: proxies first, then Mullvad locations, then a plain reconnect.

If the Mullvad daemon is unreachable or errors out mid-run, waf-mul warns once and keeps fuzzing without rotation instead of dying. You will see a `[!] mullvad unavailable` line when this happens.

## Examples

Slow run with jitter for burst-sensitive targets:

```bash
waf-mul --url https://target.com/search --param q \
  --payloads payloads.txt --delay-ms 2500 --jitter-ms 1500
```

Random city rotation:

```bash
waf-mul --url https://target.com/login --param email \
  --payloads payloads.txt \
  --locations us:nyc,de:ber,gb:lon,se:got --mode random
```

Proxy pool:

```bash
# proxies.txt
# socks5://127.0.0.1:9050
# socks5://user:pass@proxy2.example.com:1080
# http://proxy3.example.com:8080

waf-mul --url https://target.com/search --param q \
  --payloads payloads.txt --proxies-file proxies.txt
```

Scope-restricted:

```bash
waf-mul --url https://target.com/search --param q \
  --payloads payloads.txt --scope cdn.target.com,api.target.com
```

## Payload file

One per line:

```
# XSS probes
<script>alert(1)</script>
<img src=x onerror=alert(1)>

# SQLi probes
' OR 1=1--
union select null,null,null
```

Each payload gets expanded into up to six mutations per cycle: raw, random case, URL encode, double encode, tab/newline injection, comment split. Order is shuffled each cycle so your request sequence is not predictable.

## Output markers

| Marker | Meaning |
|---|---|
| `[R] REFLECTED [200]` | Payload survived and came back in the response body. Highest value results |
| `[+] HIT [200]` | Clean response without reflection |
| `[-] blocked (cloudflare)` | Block detected, source named in parens |
| `[-] blocked (rate-limit)` | Got a 429 |
| `[!] out-of-scope redirect refused` | Redirect target failed the scope check, nothing was sent |
| `[!] mullvad unavailable` | Daemon error, run continues without rotation |

Reflection matching percent-decodes the response body before comparing, so payloads reflected in encoded form still get flagged.

## Local testing

Do not point this at random hosts while developing. Use the bundled fake WAF:

```bash
python tests/test_server.py &
./target/release/waf-mul --url http://127.0.0.1:8899/search --param q --payloads payloads.txt
```

The fake WAF blocks script tags with a decode-once filter, returns 429 on `alert(`, reflects everything else, and has a `/redirect` endpoint that bounces to an out-of-scope host. Good for verifying blocks, reflection flags, rotation paths and scope refusals without touching a real target.

## Mullvad API access on censored networks

Relay rotation needs the Mullvad daemon to reach its own API for relay lists and login. On restrictive networks that API can be blocked, which breaks rotation quietly. Check it before a run:

```bash
mullvad api-access list
mullvad api-access test 3
```

If everything shows unreachable, add a SOCKS5 remote entry pointing at a bridge you control:

```bash
mullvad api-access add socks5 remote "bridge" 127.0.0.1 1080
```

Two things worth knowing: Mullvad's standalone `apisocks5` utility is discontinued, the functionality moved into the app's API access settings. And lockdown mode blocks local proxy listeners while disconnected, so test that combination before you rely on it.
