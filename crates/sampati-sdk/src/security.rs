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

// The patterns below are compile-time constants, not untrusted input; a
// pattern that failed to compile would be a programming error caught by
// every test run, so unwrap is safe here and only here.
#[allow(clippy::unwrap_used)]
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

/// Host categories from the single shared classifier. Only `Public` is
/// acceptable for outbound or marketplace URLs. The JavaScript SDK returns
/// the same category names; shared fixtures prove the same table in both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCategory {
    Public,
    Loopback,
    Private,
    Cgnat,
    LinkLocal,
    Ula,
    Multicast,
    Reserved,
    Unspecified,
    InternalName,
    Invalid,
}

impl HostCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            HostCategory::Public => "public",
            HostCategory::Loopback => "loopback",
            HostCategory::Private => "private",
            HostCategory::Cgnat => "cgnat",
            HostCategory::LinkLocal => "link_local",
            HostCategory::Ula => "ula",
            HostCategory::Multicast => "multicast",
            HostCategory::Reserved => "reserved",
            HostCategory::Unspecified => "unspecified",
            HostCategory::InternalName => "internal_name",
            HostCategory::Invalid => "invalid",
        }
    }
}

const INTERNAL_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".home",
    ".corp",
    ".lan",
    ".home.arpa",
    ".example",
    ".invalid",
    ".test",
];

fn parse_inet_aton_part(part: &str) -> Option<u64> {
    if let Some(hex) = part.strip_prefix("0x") {
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') && part.chars().all(|c| ('0'..='7').contains(&c)) {
        return u64::from_str_radix(part, 8).ok();
    }
    if part == "0"
        || (!part.starts_with('0') && !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    {
        return part.parse::<u64>().ok();
    }
    None
}

/// Parse an IPv4 address in any inet_aton form (dotted quad, short forms,
/// single integer, hex/octal parts). `None` means not numeric at all;
/// `Some(Err(()))` means numeric-looking but invalid.
fn parse_ipv4_loose(host: &str) -> Option<Result<[u8; 4], ()>> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut values: Vec<u64> = Vec::new();
    for part in &parts {
        values.push(parse_inet_aton_part(part)?);
    }
    let (last, head) = values.split_last()?;
    if head.iter().any(|value| *value > 255) {
        return Some(Err(()));
    }
    let tail_bytes = 4 - head.len();
    if *last >= 256u64.pow(tail_bytes as u32) {
        return Some(Err(()));
    }
    let mut octets: Vec<u8> = head.iter().map(|value| *value as u8).collect();
    for i in (0..tail_bytes).rev() {
        octets.push((last / 256u64.pow(i as u32) % 256) as u8);
    }
    Some(Ok([octets[0], octets[1], octets[2], octets[3]]))
}

fn classify_ipv4(octets: [u8; 4]) -> HostCategory {
    let [a, b, c, d] = octets;
    if a == 0 && b == 0 && c == 0 && d == 0 {
        return HostCategory::Unspecified;
    }
    if a == 0 {
        return HostCategory::Reserved;
    }
    if a == 127 {
        return HostCategory::Loopback;
    }
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return HostCategory::Private;
    }
    if a == 100 && (64..=127).contains(&b) {
        return HostCategory::Cgnat;
    }
    if a == 169 && b == 254 {
        return HostCategory::LinkLocal;
    }
    if (224..=239).contains(&a) {
        return HostCategory::Multicast;
    }
    if a >= 240
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 31 && c == 196)
        || (a == 192 && b == 52 && c == 193)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 175 && c == 48)
    {
        return HostCategory::Reserved;
    }
    HostCategory::Public
}

fn parse_ipv6_groups(host: &str) -> Option<[u16; 8]> {
    let mut rest = host.to_string();
    let mut embedded: Option<[u8; 4]> = None;
    if let Some(last_colon) = rest.rfind(':') {
        let tail = &rest[last_colon + 1..];
        if tail.contains('.') {
            match parse_ipv4_loose(tail) {
                Some(Ok(octets)) => embedded = Some(octets),
                _ => return None,
            }
            rest = format!("{}0:0", &rest[..=last_colon]);
        }
    }
    let halves: Vec<&str> = rest.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let parse_side = |side: &str| -> Option<Vec<u16>> {
        if side.is_empty() {
            return Some(Vec::new());
        }
        let mut groups = Vec::new();
        for part in side.split(':') {
            if part.is_empty() || part.len() > 4 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            groups.push(u16::from_str_radix(part, 16).ok()?);
        }
        Some(groups)
    };
    let left = parse_side(halves[0])?;
    let mut groups: Vec<u16> = if halves.len() == 2 {
        let right = parse_side(halves[1])?;
        if left.len() + right.len() > 7 {
            return None;
        }
        let mut groups = left.clone();
        groups.resize(8 - right.len(), 0);
        groups.extend(right);
        groups
    } else {
        if left.len() != 8 {
            return None;
        }
        left
    };
    if let Some(octets) = embedded {
        groups[6] = u16::from(octets[0]) * 256 + u16::from(octets[1]);
        groups[7] = u16::from(octets[2]) * 256 + u16::from(octets[3]);
    }
    groups.try_into().ok()
}

fn classify_ipv6(groups: [u16; 8]) -> HostCategory {
    let embedded_ipv4 = || {
        classify_ipv4([
            (groups[6] >> 8) as u8,
            (groups[6] & 255) as u8,
            (groups[7] >> 8) as u8,
            (groups[7] & 255) as u8,
        ])
    };
    if groups.iter().all(|group| *group == 0) {
        return HostCategory::Unspecified;
    }
    if groups[..7].iter().all(|group| *group == 0) && groups[7] == 1 {
        return HostCategory::Loopback;
    }
    if groups[..5].iter().all(|group| *group == 0) && groups[5] == 0xffff {
        return embedded_ipv4();
    }
    if groups[0] == 0x0064 && groups[1] == 0xff9b && groups[2] == 0 {
        if groups[2..6].iter().all(|group| *group == 0) {
            return embedded_ipv4();
        }
        return HostCategory::Reserved;
    }
    if (groups[0] & 0xfe00) == 0xfc00 {
        return HostCategory::Ula;
    }
    if (groups[0] & 0xffc0) == 0xfe80 {
        return HostCategory::LinkLocal;
    }
    if (groups[0] & 0xff00) == 0xff00 {
        return HostCategory::Multicast;
    }
    if (groups[0] == 0x2001 && groups[1] == 0x0db8)
        || (groups[0] == 0x2001 && groups[1] == 0x0000)
        || (groups[0] == 0x0100 && groups[1] == 0 && groups[2] == 0 && groups[3] == 0)
        || groups[0] == 0x2002
    {
        return HostCategory::Reserved;
    }
    HostCategory::Public
}

/// The single shared host classifier, mirrored in the JavaScript SDK.
/// Only `Public` is acceptable for outbound or marketplace URLs.
pub fn classify_host(raw_host: &str) -> HostCategory {
    let host = normalize_host(raw_host)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '?' | '#' | '\\' | '%'))
    {
        return HostCategory::Invalid;
    }
    if host.contains(':') {
        return match parse_ipv6_groups(&host) {
            Some(groups) => classify_ipv6(groups),
            None => HostCategory::Invalid,
        };
    }
    match parse_ipv4_loose(&host) {
        Some(Ok(octets)) => return classify_ipv4(octets),
        Some(Err(())) => return HostCategory::Invalid,
        None => {}
    }
    if host == "localhost"
        || host == "metadata.google.internal"
        || host == "metadata.google"
        || host == "instance-data"
        || INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(suffix))
    {
        return HostCategory::InternalName;
    }
    if !host.contains('.') {
        return HostCategory::InternalName;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let valid_label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let tld = labels[labels.len() - 1];
    if labels.len() < 2
        || !labels.iter().all(|label| valid_label(label))
        || tld.len() < 2
        || !tld.chars().all(|c| c.is_ascii_alphabetic())
    {
        return HostCategory::Invalid;
    }
    HostCategory::Public
}

/// True for every non-public host.
pub fn is_private_or_loopback_host(raw_host: &str) -> bool {
    classify_host(raw_host) != HostCategory::Public
}

/// Validate a public HTTPS URL (archive/repository/homepage): https only,
/// no embedded credentials, host must classify as public. This offline
/// check does not resolve DNS; use `validate_public_https_url_resolved`
/// at fetch/submit time where resolution is possible. Even then there is
/// a time-of-check/time-of-use gap unless the runtime pins the validated
/// address; this SDK does not claim otherwise.
pub fn validate_public_https_url(raw_url: &str, what: &str) -> Option<String> {
    if raw_url
        .chars()
        .any(|c| c.is_whitespace() || c == '\\' || c.is_control())
    {
        return Some(format!("{what} '{raw_url}' is not a valid URL"));
    }
    let Some(rest) = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("HTTPS://"))
    else {
        let scheme = raw_url.split(':').next().unwrap_or("");
        return Some(format!("{what} must use https (got '{scheme}')"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Some(format!("{what} has no host"));
    }
    if authority.contains('@') {
        return Some(format!(
            "{what} must not embed credentials (user:pass@host)"
        ));
    }
    let host_raw = if let Some(inner) = authority.strip_prefix('[') {
        match inner.split(']').next() {
            Some(host) if authority.contains(']') => host,
            _ => return Some(format!("{what} '{raw_url}' is not a valid URL")),
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = normalize_host(host_raw);
    if host.is_empty() {
        return Some(format!("{what} has no host"));
    }
    let category = classify_host(&host);
    if category != HostCategory::Public {
        return Some(format!(
            "{what} host '{host}' is {} and is not allowed",
            category.as_str()
        ));
    }
    if host == "example.com" || host == "example.org" {
        return Some(format!(
            "{what} host '{host}' is a placeholder example host"
        ));
    }
    None
}

/// `validate_public_https_url` plus a DNS-to-private check through an
/// injected resolver (so unit tests never do real DNS lookups). Every
/// resolved address must classify as public; an empty answer fails closed.
pub fn validate_public_https_url_resolved(
    raw_url: &str,
    resolve_host: &dyn Fn(&str) -> Result<Vec<String>, String>,
    what: &str,
) -> Option<String> {
    if let Some(problem) = validate_public_https_url(raw_url, what) {
        return Some(problem);
    }
    let rest = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("HTTPS://"))
        .unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_raw = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = normalize_host(host_raw);
    let addresses = match resolve_host(&host) {
        Ok(addresses) => addresses,
        Err(_) => return Some(format!("{what} host '{host}' could not be resolved")),
    };
    if addresses.is_empty() {
        return Some(format!("{what} host '{host}' resolved to no addresses"));
    }
    for address in &addresses {
        let category = classify_host(address);
        if category != HostCategory::Public {
            return Some(format!(
                "{what} host '{host}' resolves to a {} address and is not allowed",
                category.as_str()
            ));
        }
    }
    None
}

/// Validate one allowed_hosts entry; Err(message) when invalid. Mirrors the
/// JavaScript validator: hostname only, optional single leading wildcard
/// that never covers a public suffix, no IP literals, public hosts only.
pub fn validate_allowed_host_entry(raw_entry: &str) -> Result<(), String> {
    let entry = normalize_host(raw_entry);
    if entry.is_empty() {
        return Err("allowed_hosts entries must not be empty".to_string());
    }
    if entry == "*" {
        return Err("allowed_hosts must not contain bare '*' (declare specific hosts)".to_string());
    }
    if entry.contains(['/', ':', '@', '?', '#', ' ']) || entry.contains("://") {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' must be a hostname only (no scheme, port, path, or userinfo)"
        ));
    }
    let (wildcard, host) = match entry.strip_prefix("*.") {
        Some(rest) => (true, rest.to_string()),
        None => (false, entry.clone()),
    };
    if host.contains('*') {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' has a misplaced wildcard"
        ));
    }
    if parse_ipv4_loose(&host).is_some() || host.contains(':') {
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' is an IP literal; declare a hostname instead"
        ));
    }
    if classify_host(&host) != HostCategory::Public {
        // A public-suffix wildcard base such as "co.in" classifies as a
        // public hostname; the wildcard check below rejects it. Internal
        // or invalid hosts are rejected here.
        return Err(format!(
            "allowed_hosts entry '{raw_entry}' is a private/loopback/internal host"
        ));
    }
    if wildcard {
        const PUBLIC_SUFFIX_WILDCARDS: &[&str] = &[
            "com", "net", "org", "io", "dev", "app", "co", "in", "co.in", "com.in", "net.in",
            "org.in", "ac.in", "gov.in", "co.uk", "org.uk", "com.au", "co.nz", "com.br", "co.jp",
            "com.cn", "co.kr", "com.sg", "com.mx", "co.za",
        ];
        if host.split('.').count() < 2 || PUBLIC_SUFFIX_WILDCARDS.contains(&host.as_str()) {
            return Err(format!(
                "allowed_hosts entry '{raw_entry}' wildcards a public suffix; use a registrable domain (e.g. '*.example.com')"
            ));
        }
    }
    Ok(())
}

/// Validate a whole allowed_hosts list, including duplicate entries.
pub fn validate_allowed_hosts(entries: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in entries {
        let entry = normalize_host(raw);
        if !seen.insert(entry) {
            errors.push(format!("allowed_hosts contains duplicate entry '{raw}'"));
            continue;
        }
        if let Err(error) = validate_allowed_host_entry(raw) {
            errors.push(error);
        }
    }
    errors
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
        if let Some(suffix) = pattern.strip_prefix("*.")
            && let Some(label) = host
                .strip_suffix(suffix)
                .and_then(|prefix| prefix.strip_suffix('.'))
        {
            return !label.is_empty() && !label.contains('.');
        }
        false
    })
}
