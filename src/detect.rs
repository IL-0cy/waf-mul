use regex::Regex;
use reqwest::Response;
use std::sync::OnceLock;

pub enum Verdict {
    Clean(u16),
    Blocked(String),
    Indeterminate(u16),
}

static FINGERPRINTS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();

fn fingerprints() -> &'static Vec<(Regex, &'static str)> {
    FINGERPRINTS.get_or_init(|| {
        [
            ("(?i)attention required|just a moment|cf-ray|__cf_chl", "cloudflare"),
            ("(?i)access denied|akamai|reference #", "akamai"),
            ("(?i)incapsula|imperva|request unsuccessful", "imperva"),
            ("(?i)sucuri|cloudsca", "sucuri"),
            ("(?i)captcha|verify you are human|are you a robot", "challenge"),
            ("(?i)banned|blocked|rate limit exceeded|too many requests", "generic-block"),
        ]
        .iter()
        .map(|(p, n)| (Regex::new(p).unwrap(), *n))
        .collect()
    })
}

pub async fn classify(resp: Response) -> Verdict {
    let status = resp.status().as_u16();
    let server = resp
        .headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = resp.text().await.unwrap_or_default();

    if status == 429 {
        return Verdict::Blocked("rate-limit".into());
    }

    if status == 403 || status == 503 {
        if server.contains("cloudflare") {
            return Verdict::Blocked("cloudflare".into());
        }
        for (re, name) in fingerprints().iter() {
            if re.is_match(&body) {
                return Verdict::Blocked(name.to_string());
            }
        }
        return Verdict::Blocked(format!("http-{status}"));
    }

    for (re, name) in fingerprints().iter() {
        if re.is_match(&body) {
            return Verdict::Blocked(name.to_string());
        }
    }

    if status < 400 {
        Verdict::Clean(status)
    } else {
        Verdict::Indeterminate(status)
    }
}
