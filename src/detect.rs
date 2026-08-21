use regex::Regex;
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

pub fn classify(status: u16, server: &str, body: &str) -> Verdict {
    if status == 429 {
        return Verdict::Blocked("rate-limit".into());
    }

    if status == 403 || status == 503 {
        if server.to_lowercase().contains("cloudflare") {
            return Verdict::Blocked("cloudflare".into());
        }
        for (re, name) in fingerprints().iter() {
            if re.is_match(body) {
                return Verdict::Blocked(name.to_string());
            }
        }
        return Verdict::Blocked(format!("http-{status}"));
    }

    for (re, name) in fingerprints().iter() {
        if re.is_match(body) {
            return Verdict::Blocked(name.to_string());
        }
    }

    if status < 400 {
        Verdict::Clean(status)
    } else {
        Verdict::Indeterminate(status)
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn reflected(body: &str, payload: &str) -> bool {
    let lower = body.to_lowercase();
    let needle = payload.to_lowercase();
    if lower.contains(&needle) {
        return true;
    }
    percent_decode(&lower).contains(&needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_200_is_clean() {
        assert!(matches!(classify(200, "nginx", "<html>ok</html>"), Verdict::Clean(200)));
    }

    #[test]
    fn cloudflare_403_by_server_header() {
        assert!(matches!(classify(403, "cloudflare", ""), Verdict::Blocked(_)));
    }

    #[test]
    fn rate_limit_429_is_blocked() {
        assert!(matches!(classify(429, "", ""), Verdict::Blocked(_)));
    }

    #[test]
    fn akamai_body_fingerprint_on_200() {
        match classify(200, "", "Access Denied. Reference #18.af3d17") {
            Verdict::Blocked(sig) => assert_eq!(sig, "akamai"),
            _ => panic!("expected blocked"),
        }
    }

    #[test]
    fn unknown_404_is_indeterminate() {
        assert!(matches!(classify(404, "", "not found here"), Verdict::Indeterminate(404)));
    }

    #[test]
    fn reflected_finds_raw_payload() {
        assert!(reflected("<p><script>alert(1)</script></p>", "<script>alert(1)</script>"));
    }

    #[test]
    fn reflected_finds_encoded_payload() {
        assert!(reflected("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "<script>alert(1)</script>"));
    }

    #[test]
    fn reflected_misses_unrelated_body() {
        assert!(!reflected("<p>nothing here</p>", "<script>alert(1)</script>"));
    }
}
