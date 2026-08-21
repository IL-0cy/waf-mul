use crate::{detect::{self, Verdict}, mullvad, mutate};
use anyhow::Result;
use colored::Colorize;
use rand::seq::SliceRandom;
use rand::Rng;
use reqwest::{Client, Method};
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

pub struct Config {
    pub url: String,
    pub param: String,
    pub method: String,
    pub payloads: Vec<String>,
    pub locations: Vec<String>,
    pub proxies: Vec<String>,
    pub scope: Vec<String>,
    pub mode: String,
    pub delay_ms: u64,
    pub jitter_ms: u64,
    pub max_rotations: u32,
    pub timeout_secs: u64,
}

fn build_client(proxy: Option<&str>, timeout_secs: u64) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(p) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(p)?);
    }
    Ok(builder.build()?)
}

async fn egress_ip(client: &Client, timeout_secs: u64) -> Result<String> {
    for _ in 0..5 {
        if let Ok(resp) = client
            .get("https://ipinfo.io/ip")
            .timeout(Duration::from_secs(timeout_secs))
            .send()
            .await
        {
            if let Ok(body) = resp.text().await {
                let ip = body.trim().to_string();
                if !ip.is_empty() {
                    return Ok(ip);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    anyhow::bail!("could not determine exit ip")
}

fn host_allowed(candidate: &Url, allowed: &[String]) -> bool {
    let Some(host) = candidate.host_str().map(|h| h.to_lowercase()) else {
        return false;
    };
    allowed.iter().any(|entry| host == *entry || host.ends_with(&format!(".{entry}")))
}

async fn send_and_follow(
    client: &Client,
    start_url: &str,
    method: Method,
    allowed_hosts: &[String],
    timeout_secs: u64,
) -> Result<(u16, String, String)> {
    let mut current = Url::parse(start_url)?;
    for _ in 0..6 {
        let resp = client
            .request(method.clone(), current.as_str())
            .header("user-agent", random_ua())
            .timeout(Duration::from_secs(timeout_secs))
            .send()
            .await?;
        let status = resp.status().as_u16();
        if !(300..400).contains(&status) {
            let server = resp
                .headers()
                .get("server")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let body = resp.text().await.unwrap_or_default();
            return Ok((status, server, body));
        }
        let Some(loc) = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
        else {
            let body = resp.text().await.unwrap_or_default();
            return Ok((status, String::new(), body));
        };
        current = current.join(&loc)?;
        if !host_allowed(&current, allowed_hosts) {
            anyhow::bail!("OUT_OF_SCOPE:{}", current.as_str());
        }
    }
    anyhow::bail!("too many redirects")
}

pub async fn run(cfg: Config) -> Result<()> {
    let mut clients: Vec<Client> = Vec::new();
    if cfg.proxies.is_empty() {
        clients.push(build_client(None, cfg.timeout_secs)?);
    } else {
        for p in &cfg.proxies {
            match build_client(Some(p), cfg.timeout_secs) {
                Ok(c) => clients.push(c),
                Err(e) => println!("{} skipping proxy {p}: {e}", "[!]".yellow()),
            }
        }
        anyhow::ensure!(!clients.is_empty(), "no usable proxies");
    }

    let mut locations = cfg.locations.clone();
    if cfg.mode == "random" {
        locations.shuffle(&mut rand::thread_rng());
    }

    let target_host = Url::parse(&cfg.url)?
        .host_str()
        .map(|h| h.to_lowercase())
        .ok_or_else(|| anyhow::anyhow!("could not parse host from {}", cfg.url))?;
    let mut allowed_hosts = vec![target_host];
    for entry in &cfg.scope {
        allowed_hosts.push(entry.to_lowercase());
    }
    let method = Method::from_bytes(cfg.method.as_bytes())?;

    let mut loc_idx = 0usize;
    let mut proxy_idx = 0usize;
    let mut rotations = 0u32;
    let mut hits = 0u32;
    let mut reflected_hits = 0u32;
    let mut scope_violations = 0u32;
    let mut mullvad_ok = true;
    let mut seen_ips: HashSet<String> = HashSet::new();
    let mut waf_signatures: HashSet<String> = HashSet::new();

    let start_ip = egress_ip(&clients[0], cfg.timeout_secs)
        .await
        .unwrap_or_else(|_| "unknown".into());
    seen_ips.insert(start_ip.clone());
    println!("{} exit-ip={start_ip}", "[*]".cyan());

    'outer: for payload in &cfg.payloads {
        for m in mutate::mutate(payload) {
            let url = build_url(&cfg.url, &cfg.param, &m.value);

            let outcome =
                send_and_follow(&clients[proxy_idx], &url, method.clone(), &allowed_hosts, cfg.timeout_secs).await;
            let (status, server, body) = match outcome {
                Ok(v) => v,
                Err(e) => {
                    let msg = e.to_string();
                    if let Some(dest) = msg.strip_prefix("OUT_OF_SCOPE:") {
                        scope_violations += 1;
                        println!(
                            "{} out-of-scope redirect refused: {dest}",
                            "[!]".yellow()
                        );
                        continue;
                    }
                    println!("{} request error: {msg}", "[-]".red());
                    continue;
                }
            };

            match detect::classify(status, &server, &body) {
                Verdict::Clean(code) => {
                    hits += 1;
                    if detect::reflected(&body, payload) || detect::reflected(&body, &m.value) {
                        reflected_hits += 1;
                        println!(
                            "{} REFLECTED [{code}] {} payload={:?}",
                            "[R]".green().bold(),
                            m.name,
                            payload
                        );
                    } else {
                        println!("{} HIT [{code}] {} payload={:?}", "[+]".green(), m.name, payload);
                    }
                }
                Verdict::Indeterminate(code) => {
                    println!("{} indeterminate [{code}] {}", "[?]".yellow(), m.name);
                }
                Verdict::Blocked(sig) => {
                    waf_signatures.insert(sig.clone());
                    println!("{} blocked ({sig}) {}", "[-]".red(), m.name);

                    if rotations >= cfg.max_rotations {
                        println!("{}", "[!] max rotations reached, stopping".yellow());
                        break 'outer;
                    }

                    if !cfg.proxies.is_empty() {
                        rotations += 1;
                        proxy_idx = (proxy_idx + 1) % clients.len();
                        let p = &cfg.proxies[proxy_idx];
                        println!("{} switched to proxy {p}", "[*]".cyan());
                        let ip = egress_ip(&clients[proxy_idx], cfg.timeout_secs)
                            .await
                            .unwrap_or_else(|_| "unknown".into());
                        if seen_ips.insert(ip.clone()) {
                            println!("{} new exit-ip={ip}", "[*]".cyan());
                        } else {
                            println!("{} proxy returned known exit-ip {ip}", "[!]".yellow());
                        }
                    } else if !locations.is_empty() && mullvad_ok {
                        let loc = &locations[loc_idx % locations.len()];
                        loc_idx += 1;
                        println!("{} mullvad relay set location {loc}", "[*]".cyan());
                        if let Err(e) = mullvad::set_location(loc).and_then(|_| mullvad::connect()) {
                            mullvad_ok = false;
                            println!("{} mullvad unavailable ({e}), continuing without rotation", "[!]".yellow());
                            continue;
                        }
                        rotations += 1;

                        match mullvad::wait_connected(Duration::from_secs(30)).await {
                            Ok(st) => {
                                match (&st.relay, &st.ipv4) {
                                    (Some(relay), Some(ip)) => println!("{} tunnel up via {relay} ({ip})", "[*]".cyan()),
                                    (Some(relay), None) => println!("{} tunnel up via {relay}", "[*]".cyan()),
                                    _ => {}
                                }
                                let new_ip = egress_ip(&clients[0], cfg.timeout_secs)
                                    .await
                                    .unwrap_or_else(|_| "unknown".into());
                                if seen_ips.contains(&new_ip) {
                                    println!("{} rotation returned same exit-ip {new_ip}", "[!]".yellow());
                                } else {
                                    seen_ips.insert(new_ip.clone());
                                    println!("{} new exit-ip={new_ip}", "[*]".cyan());
                                }
                            }
                            Err(e) => {
                                mullvad_ok = false;
                                println!("{} mullvad unavailable ({e}), continuing without rotation", "[!]".yellow());
                                continue;
                            }
                        }
                    } else if mullvad_ok {
                        println!("{} mullvad reconnect", "[*]".cyan());
                        if let Err(e) = mullvad::reconnect() {
                            mullvad_ok = false;
                            println!("{} mullvad unavailable ({e}), continuing without rotation", "[!]".yellow());
                            continue;
                        }
                        rotations += 1;

                        match mullvad::wait_connected(Duration::from_secs(30)).await {
                            Ok(st) => {
                                if let Some(relay) = &st.relay {
                                    println!("{} tunnel up via {relay}", "[*]".cyan());
                                }
                                let new_ip = egress_ip(&clients[0], cfg.timeout_secs)
                                    .await
                                    .unwrap_or_else(|_| "unknown".into());
                                if seen_ips.contains(&new_ip) {
                                    println!("{} rotation returned same exit-ip {new_ip}", "[!]".yellow());
                                } else {
                                    seen_ips.insert(new_ip.clone());
                                    println!("{} new exit-ip={new_ip}", "[*]".cyan());
                                }
                            }
                            Err(e) => {
                                mullvad_ok = false;
                                println!("{} mullvad unavailable ({e}), continuing without rotation", "[!]".yellow());
                                continue;
                            }
                        }
                    } else {
                        continue;
                    }
                }
            }

            let jitter = if cfg.jitter_ms > 0 {
                rand::thread_rng().gen_range(0..=cfg.jitter_ms)
            } else {
                0
            };
            tokio::time::sleep(Duration::from_millis(cfg.delay_ms + jitter)).await;
        }
    }

    println!(
        "\n{} done: {hits} hits ({reflected_hits} reflected), {rotations} rotations, {} distinct exits",
        "[*]".cyan(),
        seen_ips.len()
    );
    if scope_violations > 0 {
        println!("{} {scope_violations} out-of-scope redirects refused", "[*]".cyan());
    }
    if !waf_signatures.is_empty() {
        println!("{} waf signatures observed: {waf_signatures:?}", "[*]".cyan());
    }
    Ok(())
}

fn build_url(base: &str, param: &str, value: &str) -> String {
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{param}={value}")
}

fn random_ua() -> &'static str {
    const UAS: &[&str] = &[
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ];
    UAS.choose(&mut rand::thread_rng()).copied().unwrap_or(UAS[0])
}
