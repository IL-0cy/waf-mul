use rand::seq::SliceRandom;
use rand::Rng;

pub struct Mutation {
    pub name: &'static str,
    pub value: String,
}

pub fn random_case(s: &str) -> String {
    let mut rng = rand::thread_rng();
    s.chars()
        .map(|c| {
            if rng.gen_bool(0.5) {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn double_encode(s: &str) -> String {
    url_encode(&url_encode(s))
}

pub fn tab_newline_inject(s: &str) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_ascii_alphabetic() && rng.gen_bool(0.12) {
            out.push(if rng.gen_bool(0.5) { '\t' } else { '\n' });
        }
        out.push(c);
    }
    out
}

pub fn comment_split(s: &str) -> String {
    s.replace(' ', "/**/")
}

pub fn mutate(payload: &str) -> Vec<Mutation> {
    let mut variants = vec![
        Mutation { name: "raw", value: payload.to_string() },
        Mutation { name: "random-case", value: random_case(payload) },
        Mutation { name: "url-encode", value: url_encode(payload) },
        Mutation { name: "double-encode", value: double_encode(payload) },
        Mutation { name: "tab-newline", value: tab_newline_inject(payload) },
    ];
    if payload.contains(' ') {
        variants.push(Mutation { name: "comment-split", value: comment_split(payload) });
    }
    variants.shuffle(&mut rand::thread_rng());
    variants
}
