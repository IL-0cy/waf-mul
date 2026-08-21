use anyhow::{bail, Context, Result};
use std::process::Command;
use std::time::Duration;
use tokio::time::sleep;

#[derive(Debug, Clone)]
pub struct Status {
    pub connected: bool,
    pub relay: Option<String>,
    pub ipv4: Option<String>,
}

fn run_cli(args: &[&str]) -> Result<String> {
    let out = Command::new("mullvad")
        .args(args)
        .output()
        .context("failed to spawn mullvad cli; is the Mullvad app installed?")?;
    if !out.status.success() {
        bail!(
            "mullvad {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn status() -> Result<Status> {
    let out = run_cli(&["status"])?;
    let connected = out.trim_start().starts_with("Connected");
    let mut relay = None;
    let mut ipv4 = None;
    for line in out.lines() {
        let line = line.trim();
        if let Some(r) = line.strip_prefix("Relay:") {
            relay = Some(r.split_whitespace().next().unwrap_or_default().to_string());
        }
        if let Some(rest) = line.strip_prefix("Visible location:") {
            if let Some(idx) = rest.find("IPv4:") {
                ipv4 = Some(rest[idx + 5..].trim().trim_end_matches('.').to_string());
            }
        }
    }
    Ok(Status { connected, relay, ipv4 })
}

pub fn set_location(loc: &str) -> Result<()> {
    let parts: Vec<&str> = loc.split(':').collect();
    match parts.len() {
        1 => {
            run_cli(&["relay", "set", "location", parts[0]])?;
        }
        2 => {
            run_cli(&["relay", "set", "location", parts[0], parts[1]])?;
        }
        _ => {
            run_cli(&["relay", "set", "location", parts[0], parts[1], parts[2]])?;
        }
    }
    Ok(())
}

pub fn connect() -> Result<()> {
    run_cli(&["connect"])?;
    Ok(())
}

pub fn reconnect() -> Result<()> {
    run_cli(&["reconnect"])?;
    Ok(())
}

pub async fn wait_connected(timeout: Duration) -> Result<Status> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let s = status()?;
        if s.connected {
            return Ok(s);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timeout waiting for mullvad tunnel to come up");
        }
        sleep(Duration::from_millis(500)).await;
    }
}

pub async fn exit_ip(timeout: Duration) -> Result<String> {
    let client = reqwest::Client::builder().timeout(timeout).build()?;
    for _ in 0..5 {
        if let Ok(resp) = client.get("https://ipinfo.io/ip").send().await {
            if let Ok(body) = resp.text().await {
                let ip = body.trim().to_string();
                if !ip.is_empty() {
                    return Ok(ip);
                }
            }
        }
        sleep(Duration::from_millis(700)).await;
    }
    bail!("could not determine exit ip")
}
