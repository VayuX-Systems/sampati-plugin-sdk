use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

const SENSITIVE_KEY_WORDS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "client_secret",
    "authorization",
    "cookie",
    "credential",
    "bearer",
];

static SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
        Regex::new(r"gh[pousr]_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(),
        Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(),
        Regex::new(r"AIza[0-9A-Za-z\-_]{30,}").unwrap(),
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
        Regex::new(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap(),
    ]
});

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_WORDS.iter().any(|word| lower.contains(word))
}

pub fn redact_string(value: &str, known_secrets: &[&str]) -> String {
    let mut out = value.to_string();
    for secret in known_secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    for pat in SECRET_PATTERNS.iter() {
        out = pat.replace_all(&out, "[REDACTED]").to_string();
    }
    out
}

pub fn redact_secrets(payload: &Value, known_secrets: &[&str]) -> Value {
    match payload {
        Value::String(s) => Value::String(redact_string(s, known_secrets)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| redact_secrets(item, known_secrets))
                .collect(),
        ),
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) {
                    clean.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    clean.insert(k.clone(), redact_secrets(v, known_secrets));
                }
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

pub fn find_secret_leaks(payload: &Value, known_secrets: &[&str]) -> Vec<String> {
    let mut leaks = Vec::new();
    walk_leaks(payload, "", known_secrets, &mut leaks);
    leaks
}

fn walk_leaks(val: &Value, path: &str, known_secrets: &[&str], leaks: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            if s == "[REDACTED]" {
                return;
            }
            for secret in known_secrets {
                if secret.len() >= 4 && s.contains(secret) {
                    leaks.push(format!("{path}: contains known secret value"));
                }
            }
            for pat in SECRET_PATTERNS.iter() {
                if pat.is_match(s) {
                    leaks.push(format!("{path}: matches secret pattern"));
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                walk_leaks(item, &format!("{path}[{idx}]"), known_secrets, leaks);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if is_sensitive_key(k)
                    && let Value::String(s) = v
                    && !s.is_empty()
                    && s != "[REDACTED]"
                {
                    leaks.push(format!("{next_path}: unredacted sensitive key"));
                    continue;
                }
                walk_leaks(v, &next_path, known_secrets, leaks);
            }
        }
        _ => {}
    }
}


/// Normalise a hostname / allowed_hosts entry: lowercase, strip trailing dot.
pub fn normalize_host(host: &str) -> String {
    host.trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

/// True for loopback/private/link-local/CGNAT/ULA literal hosts and internal names.
pub fn is_private_or_loopback_host(raw_host: &str) -> bool {
    let host = normalize_host(raw_host)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        return ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || (o[0] == 100 && (64..=127).contains(&o[1]))
            || o[0] >= 240;
    }
    // Short / integer IPv4 forms (127.1, 2130706433) fail closed when private.
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') && !host.is_empty() {
        let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() == 1 {
            if let Ok(n) = parts[0].parse::<u32>() {
                return is_private_or_loopback_host(&std::net::Ipv4Addr::from(n).to_string());
            }
        }
        if (2..=4).contains(&parts.len()) {
            if let Ok(first) = parts[0].parse::<u8>() {
                return matches!(first, 0 | 10 | 127)
                    || (first == 169 && parts.get(1) == Some(&"254"))
                    || (first == 192 && parts.get(1) == Some(&"168"))
                    || (first == 100
                        && parts
                            .get(1)
                            .and_then(|p| p.parse::<u8>().ok())
                            .is_some_and(|b| (64..=127).contains(&b)));
            }
        }
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        let seg = ip.segments();
        return ip.is_loopback()
            || ip.is_unspecified()
            || (seg[0] & 0xffc0) == 0xfe80
            || (seg[0] & 0xfe00) == 0xfc00;
    }
    false
}

/// Validate one allowed_hosts entry; Err(message) when invalid.
pub fn validate_allowed_host_entry(raw_entry: &str) -> Result<(), String> {
    let entry = normalize_host(raw_entry);
    if entry.is_empty() {
        return Err("allowed_hosts entries must not be empty".to_string());
    }
    if entry == "*" {
        return Err("allowed_hosts must not contain bare '*'".to_string());
    }
    if entry.contains(['/', ':', '@', '?', '#', ' ']) {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' must be a hostname only"
        ));
    }
    let (wildcard, host) = match entry.strip_prefix("*.") {
        Some(rest) => (true, rest.to_string()),
        None => (false, entry.clone()),
    };
    if host.contains('*') || is_private_or_loopback_host(&host) {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' is not an allowed public hostname"
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels
            .iter()
            .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' is not a valid hostname"
        ));
    }
    if wildcard
        && (labels.len() < 2
            || matches!(
                host.as_str(),
                "com" | "net" | "org" | "io" | "co.in" | "com.in" | "co.uk" | "com.au"
            ))
    {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' wildcards a public suffix"
        ));
    }
    Ok(())
}

/// Single-label wildcard matcher with dot-boundary safety.
pub fn host_matches_allowed(host_raw: &str, allowed_hosts: &[String]) -> bool {
    let host = normalize_host(host_raw);
    if host.is_empty() || is_private_or_loopback_host(&host) {
        return false;
    }
    allowed_hosts.iter().any(|raw| {
        let pattern = normalize_host(raw);
        if validate_allowed_host_entry(&pattern).is_err() {
            return false;
        }
        if pattern == host {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if let Some(label) = host
                .strip_suffix(suffix)
                .and_then(|prefix| prefix.strip_suffix('.'))
            {
                return !label.is_empty() && !label.contains('.');
            }
        }
        false
    })
}
