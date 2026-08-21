mod detect;
mod engine;
mod mullvad;
mod mutate;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "waf-mul",
    version,
    about = "WAF evasion fuzzer with Mullvad relay rotation",
    after_help = "Only use against targets you are explicitly authorized to test."
)]
struct Args {
    #[arg(long, help = "Target URL, e.g. https://target.com/search")]
    url: String,

    #[arg(long, help = "Query parameter to inject payloads into")]
    param: String,

    #[arg(long, default_value = "GET", help = "HTTP method: GET or POST")]
    method: String,

    #[arg(long, help = "Path to payload file (one payload per line, # = comment)")]
    payloads: PathBuf,

    #[arg(
        long,
        value_delimiter = ',',
        help = "Mullvad locations for rotation, format cc or cc:city (e.g. us,de:ber,se:got)"
    )]
    locations: Vec<String>,

    #[arg(long, help = "Single proxy URL (socks5:// or http://), e.g. socks5://127.0.0.1:1080")]
    proxy: Option<String>,

    #[arg(long, help = "File with proxy URLs, one per line; rotates to next proxy on block")]
    proxies_file: Option<PathBuf>,

    #[arg(
        long,
        value_delimiter = ',',
        help = "Extra hosts allowed for redirects (target host is always allowed). Subdomains included"
    )]
    scope: Vec<String>,

    #[arg(long, default_value_t = 0, help = "Max random extra delay per request in ms")]
    jitter_ms: u64,

    #[arg(long, default_value = "sequential", help = "Location rotation mode: sequential|random")]
    mode: String,

    #[arg(long, default_value_t = 500, help = "Delay between requests in ms")]
    delay_ms: u64,

    #[arg(long, default_value_t = 30, help = "Max relay rotations per run")]
    max_rotations: u32,

    #[arg(long, default_value_t = 10, help = "HTTP timeout in seconds")]
    timeout_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let payloads = std::fs::read_to_string(&args.payloads)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect::<Vec<_>>();

    anyhow::ensure!(!payloads.is_empty(), "no payloads loaded from {:?}", args.payloads);
    anyhow::ensure!(
        args.method.to_uppercase() == "GET" || args.method.to_uppercase() == "POST",
        "method must be GET or POST"
    );

    let mut proxies: Vec<String> = Vec::new();
    if let Some(p) = &args.proxy {
        proxies.push(p.clone());
    }
    if let Some(f) = &args.proxies_file {
        let file_proxies = std::fs::read_to_string(f)?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect::<Vec<_>>();
        anyhow::ensure!(!file_proxies.is_empty(), "no proxies loaded from {f:?}");
        proxies.extend(file_proxies);
    }

    engine::run(engine::Config {
        url: args.url,
        param: args.param,
        method: args.method.to_uppercase(),
        payloads,
        locations: args.locations,
        proxies,
        scope: args.scope.iter().map(|s| s.to_lowercase()).collect(),
        mode: args.mode,
        delay_ms: args.delay_ms,
        jitter_ms: args.jitter_ms,
        max_rotations: args.max_rotations,
        timeout_secs: args.timeout_secs,
    })
    .await
}
