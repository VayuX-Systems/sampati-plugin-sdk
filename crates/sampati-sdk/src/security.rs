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
