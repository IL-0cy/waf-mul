# waf-mul

> Rust-powered WAF evasion fuzzer with automatic Mullvad VPN relay rotation — payload mutation, WAF fingerprinting, and exit-IP rotation for authorized security testing.

[![Rust](https://img.shields.io/badge/rust-1.97%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey)](#requirements)
[![Built with](https://img.shields.io/badge/vpn-Mullvad-yellow)](https://mullvad.net/)

**waf-mul** is an offensive-security automation tool built for bug bounty hunters, red team operators, and penetration testers who need to test Web Application Firewall (WAF) protections and IP-based rate limiting against targets they are **explicitly authorized** to assess.

It combines two evasion layers into a single async Rust binary:

1. **Payload mutation** — random casing, URL/double encoding, tab/newline injection, SQL comment splitting.
2. **Network-level rotation** — when a block is detected, `waf-mul` drives the [Mullvad VPN CLI](https://mullvad.net/en/help/cli-command-wg) to switch relays, waits for the tunnel to settle, verifies the exit IP actually changed, then resumes fuzzing from a fresh source address.

## ✨ Features

- 🔄 **Automatic Mullvad relay rotation** on WAF block / HTTP 429 / rate-limit detection
- 🧦 **SOCKS5/HTTP proxy-pool mode** — per-request egress rotation without touching the system tunnel (`--proxies-file`)
- 🧬 **Payload mutation engine**: raw, random-case, URL-encode, double-encode, tab-newline injection, comment-split
- 🕵️ **WAF fingerprinting**: Cloudflare, Akamai, Imperva, Sucuri, generic challenge pages, rate-limit responses
- ✅ **Exit-IP verification** after every rotation (no blind retries from a stale address)
- 🌍 **Location targeting**: rotate through country/city lists (`us`, `de:ber`, `se:got`) sequentially or randomly
- ⚡ **Fully async** (tokio + reqwest with rustls), single static release binary
- 🔐 **Kill-switch friendly**: pairs with Mullvad lockdown mode so nothing leaks mid-rotation

## 📦 Requirements

| Dependency | Purpose |
|---|---|
| [Mullvad VPN app](https://mullvad.net/download) (with subscription) | Relay control via `mullvad` CLI |
| Rust 1.70+ | Build from source |
| Active authorization | Bug bounty scope / pentest engagement / your own lab |

## 🚀 Quick Start

```bash
git clone https://github.com/IL-0cy/waf-mul.git
cd waf-mul
cargo build --release
```

Connect Mullvad, then run:

```bash
./target/release/waf-mul \
  --url https://target.example.com/search \
  --param q \
  --payloads payloads.txt \
  --locations us,de:ber,se:got,nl \
  --mode sequential \
  --delay-ms 500 \
  --max-rotations 30
```

## 🧠 How It Works

```mermaid
flowchart TD
    A[Load payloads] --> B[Mutate payload]
    B --> C[Send request]
    C --> D{Classify response}
    D -->|Clean| E[Log HIT]
    D -->|Blocked| F{Rotations left?}
    F -->|no| G[Stop]
    F -->|yes| H[mullvad relay set location next]
    H --> I[Wait until tunnel Connected]
    I --> J{Exit IP changed?}
    J -->|yes| B
    J -->|no| H
```

On every block, `waf-mul` shells out to the Mullvad daemon:

```
mullvad relay set location <cc>[:city]   # pick next relay location
mullvad connect                          # establish tunnel
mullvad status                           # poll until Connected
https://ipinfo.io/ip                     # confirm new exit IP
```

## 📖 Documentation

- [Usage & CLI reference](docs/USAGE.md) — proxy pool mode, censored-network hardening
- [Architecture internals](docs/ARCHITECTURE.md)

## 🏷️ Releases

Prebuilt binaries (Linux x86_64, macOS x86_64/ARM64, Windows x86_64) are attached automatically to every `v*` tag release via GitHub Actions.

## ⚠️ Legal Disclaimer

`waf-mul` is provided for **lawful security research only**: authorized bug bounty programs, contracted penetration tests, CTF labs, and your own infrastructure. Unauthorized use against systems you do not own or lack written permission to test is illegal. The authors accept no liability for misuse.

## 🤝 Contributing

PRs welcome — new mutation strategies, additional WAF fingerprints, SOCKS5 proxy-pool backend, report generation.

## 📜 License

MIT
