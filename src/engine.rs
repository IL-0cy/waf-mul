use crate::{detect::{self, Verdict}, mullvad, mutate};
use anyhow::Result;
use colored::Colorize;
use rand::seq::SliceRandom;
use reqwest::Client;
use std::collections::HashSet;
use std::time::Duration;

pub struct Config {
    pub url: String,
    pub param: String,
    pub method: String,
    pub payloads: Vec<String>,
    pub locations: Vec<String>,
    pub proxies: Vec<String>,
    pub mode: String,
    pub delay_ms: u64,
    pub max_rotations: u32,
    pub timeout_secs: u64,
}

fn build_client(proxy: Option<&str>, timeout_secs: u64) -> Result<Client> {
    let mut builder = Client::builder().timeout(Duration::from_secs(timeout_secs));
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

    let mut loc_idx = 0usize;
    let mut proxy_idx = 0usize;
    let mut rotations = 0u32;
    let mut hits = 0u32;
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
            let builder = match cfg.method.as_str() {
                "POST" => clients[proxy_idx].post(&url),
                _ => clients[proxy_idx].get(&url),
            };
            let resp = builder.header("user-agent", random_ua()).send().await;

            let verdict = match resp {
                Ok(r) => detect::classify(r).await,
                Err(e) => {
                    println!("{} request error: {e}", "[-]".red());
                    continue;
                }
            };

            match verdict {
                Verdict::Clean(code) => {
                    hits += 1;
                    println!("{} HIT [{code}] {} payload={:?}", "[+]".green(), m.name, payload);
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
                    rotations += 1;

                    if !cfg.proxies.is_empty() {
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
                    } else if !locations.is_empty() {
                        let loc = &locations[loc_idx % locations.len()];
                        loc_idx += 1;
                        println!("{} mullvad relay set location {loc}", "[*]".cyan());
                        mullvad::set_location(loc)?;
                        mullvad::connect()?;

                        let st = mullvad::wait_connected(Duration::from_secs(30)).await?;
                        match (&st.relay, &st.ipv4) {
                            (Some(relay), Some(ip)) => println!("{} tunnel up via {relay} ({ip})", "[*]".cyan()),
                            (Some(relay), None) => println!("{} tunnel up via {relay}", "[*]".cyan()),
                            _ => {}
                        }

                        let new_ip = egress_ip(&clients[0], cfg.timeout_secs).await?;
                        if seen_ips.contains(&new_ip) {
                            println!("{} rotation returned same exit-ip {new_ip}", "[!]".yellow());
                            continue;
                        }
                        seen_ips.insert(new_ip.clone());
                        println!("{} new exit-ip={new_ip}", "[*]".cyan());
                    } else {
                        println!("{} mullvad reconnect", "[*]".cyan());
                        mullvad::reconnect()?;

                        let st = mullvad::wait_connected(Duration::from_secs(30)).await?;
                        if let Some(relay) = &st.relay {
                            println!("{} tunnel up via {relay}", "[*]".cyan());
                        }

                        let new_ip = egress_ip(&clients[0], cfg.timeout_secs).await?;
                        if seen_ips.contains(&new_ip) {
                            println!("{} rotation returned same exit-ip {new_ip}", "[!]".yellow());
                            continue;
                        }
                        seen_ips.insert(new_ip.clone());
                        println!("{} new exit-ip={new_ip}", "[*]".cyan());
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(cfg.delay_ms)).await;
        }
    }

    println!(
        "\n{} done: {hits} hits, {rotations} rotations, {} distinct exits",
        "[*]".cyan(),
        seen_ips.len()
    );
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
