//! Env Contract Validator core: parse `.env` + `.env.schema`, validate, mask secrets.
//! Std-only, no dependencies.
//!
//! Security invariants (adversarial audit 2026-12-12):
//! - Secret values are never echoed in full anywhere, including parse errors.
//! - Placeholder matching is exact (case-insensitive), never substring, and
//!   strong secret prefixes are checked before placeholders.
//! - All echoed input is sanitized of control characters (ANSI/CR/LF).

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarType {
    String,
    Url,
    Port,
    Int,
    Bool,
    Email,
}

impl VarType {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "string" => Some(Self::String),
            "url" => Some(Self::Url),
            "port" => Some(Self::Port),
            "int" | "integer" => Some(Self::Int),
            "bool" | "boolean" => Some(Self::Bool),
            "email" => Some(Self::Email),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Url => "url",
            Self::Port => "port",
            Self::Int => "int",
            Self::Bool => "bool",
            Self::Email => "email",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SchemaEntry {
    pub key: String,
    pub ty: VarType,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub level: Level,
    pub key: String,
    pub message: String,
}

impl Finding {
    fn err(key: &str, msg: String) -> Self {
        Self {
            level: Level::Error,
            key: sanitize(key),
            message: sanitize(&msg),
        }
    }
    fn warn(key: &str, msg: String) -> Self {
        Self {
            level: Level::Warning,
            key: sanitize(key),
            message: sanitize(&msg),
        }
    }
}

/// Strip control characters (ESC/ANSI, CR, LF, DEL, C1) from echoed input so a
/// hostile .env cannot inject terminal escapes or forge output lines.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || ('\u{7f}'..='\u{9f}').contains(&c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

fn valid_key(k: &str) -> bool {
    let mut chars = k.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parse dotenv content into key/value pairs plus duplicate keys and parse
/// errors (with line numbers, never echoing line content). Supports
/// `export KEY=val` (any whitespace after `export`), single/double quotes,
/// comments, a UTF-8 BOM. Malformed lines are errors, not silently skipped:
/// missing `=`, empty/invalid key, unterminated quote, garbage after a
/// closing quote. Later duplicates win (validate() warns).
pub fn parse_env(content: &str) -> (BTreeMap<String, String>, Vec<String>, Vec<String>) {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut map = BTreeMap::new();
    let mut duplicates = Vec::new();
    let mut errors = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `export` prefix only when followed by whitespace (space or tab).
        let line = match line
            .get(..6)
            .filter(|p| p.eq_ignore_ascii_case("export"))
            .and_then(|_| line[6..].chars().next())
        {
            Some(c) if c.is_whitespace() => line[6..].trim_start(),
            _ => line,
        };
        let Some((k, v)) = line.split_once('=') else {
            errors.push(format!(
                "env line {line_no}: expected KEY=value (missing '=')"
            ));
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            errors.push(format!("env line {line_no}: empty key"));
            continue;
        }
        if !valid_key(key) {
            // Do not echo the key: it may itself be pasted secret material.
            errors.push(format!(
                "env line {line_no}: invalid key (expected [A-Za-z_][A-Za-z0-9_]*)"
            ));
            continue;
        }
        let val = match parse_value(v.trim()) {
            Ok(val) => val,
            Err(msg) => {
                errors.push(format!("env line {line_no}: {msg}"));
                continue;
            }
        };
        if map.insert(key.to_string(), val).is_some() {
            duplicates.push(key.to_string());
        }
    }
    (map, duplicates, errors)
}

/// Parse the value part of a KEY=value line.
fn parse_value(v: &str) -> Result<String, &'static str> {
    if let Some(rest) = v.strip_prefix('"') {
        // Double quotes: backslash escapes are honoured, so \" does not end
        // the value (previously the value was silently truncated there).
        let mut out = String::new();
        let mut chars = rest.chars();
        loop {
            match chars.next() {
                None => return Err("unterminated double-quoted value"),
                Some('"') => {
                    check_trailing(chars.as_str())?;
                    return Ok(out);
                }
                Some('\\') => match chars.next() {
                    None => return Err("unterminated double-quoted value"),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                },
                Some(c) => out.push(c),
            }
        }
    }
    if let Some(rest) = v.strip_prefix('\'') {
        // Single quotes are literal: no escape processing.
        return match rest.find('\'') {
            None => Err("unterminated single-quoted value"),
            Some(end) => {
                check_trailing(&rest[end + 1..])?;
                Ok(rest[..end].to_string())
            }
        };
    }
    // Unquoted: an inline comment starts at " #".
    let val = match v.split_once(" #") {
        Some((before, _)) => before.trim_end(),
        None => v,
    };
    Ok(val.to_string())
}

/// After a closing quote only whitespace and an optional `# comment` may follow.
fn check_trailing(rest: &str) -> Result<(), &'static str> {
    let rest = rest.trim();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err("unexpected characters after closing quote")
    }
}

/// Parse schema lines: `KEY=type:required`, `KEY=type:optional`, or `KEY=type`
/// (required). `#` comments (whole-line and inline) and blank lines ignored.
/// Exactly 1-2 spec segments; duplicate keys rejected. Error messages never
/// echo the unknown type/modifier/key, which may be pasted secret material.
pub fn parse_schema(content: &str) -> (Vec<SchemaEntry>, Vec<String>) {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (i, raw) in content.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, spec)) = line.split_once('=') else {
            errors.push(format!(
                "schema line {line_no}: expected KEY=type[:required|optional]"
            ));
            continue;
        };
        let key = k.trim();
        if !valid_key(key) {
            errors.push(format!(
                "schema line {line_no}: invalid key (expected [A-Za-z_][A-Za-z0-9_]*)"
            ));
            continue;
        }
        if !seen.insert(key.to_string()) {
            errors.push(format!("schema line {line_no}: duplicate key {key}"));
            continue;
        }
        // Inline comment: `port:required # komentar`. Schema specs never
        // legitimately contain '#'.
        let spec = spec.split('#').next().unwrap_or("").trim();
        let parts: Vec<&str> = spec.split(':').map(str::trim).collect();
        if parts.len() > 2 || parts.iter().any(|p| p.is_empty()) {
            errors.push(format!(
                "schema line {line_no}: expected KEY=type[:required|optional] for {key}"
            ));
            continue;
        }
        let Some(ty) = VarType::parse(parts[0]) else {
            errors.push(format!(
                "schema line {line_no}: unknown type for {key} (expected string|url|port|int|bool|email)"
            ));
            continue;
        };
        let required = if parts.len() == 1 {
            true
        } else {
            match parts[1].to_ascii_lowercase().as_str() {
                "required" => true,
                "optional" => false,
                _ => {
                    errors.push(format!(
                        "schema line {line_no}: expected required|optional for {key}"
                    ));
                    continue;
                }
            }
        };
        entries.push(SchemaEntry {
            key: key.to_string(),
            ty,
            required,
        });
    }
    (entries, errors)
}

const URL_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "rediss",
    "mongodb",
    "mongodb+srv",
    "amqp",
    "amqps",
    "ftp",
    "sftp",
    "ssh",
    "git",
];

fn valid_host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // All-numeric dotted form that is not a valid IPv4 address is a typo,
    // not a hostname (e.g. 999.1.1.1).
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') && host.contains('.') {
        return false;
    }
    host.split('.').all(valid_host_label)
}

fn valid_port(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_digit())
        && matches!(s.parse::<u32>(), Ok(p) if (1..=65535).contains(&p))
}

pub fn valid_url(v: &str) -> bool {
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c.is_control()) || v.contains('\\') {
        return false;
    }
    let Some((scheme, rest)) = v.split_once("://") else {
        return false;
    };
    // Scheme is case-insensitive (HTTPS://...) and may contain '+' (mongodb+srv).
    if !URL_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    // Userinfo: everything before the last '@'; must be non-empty if present.
    let hostport = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => {
            if userinfo.is_empty() {
                return false;
            }
            hp
        }
        None => authority,
    };
    if hostport.is_empty() {
        return false;
    }
    // IPv6 literal: [::1] or [::1]:8080
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((addr, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match tail.strip_prefix(':') {
            None => tail.is_empty(),
            Some(port) => valid_port(port),
        };
    }
    if hostport.contains(['[', ']']) {
        return false;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    if host.contains(':') {
        return false; // bare IPv6 without brackets
    }
    if let Some(port) = port {
        if !valid_port(port) {
            return false;
        }
    }
    valid_host(host)
}

pub fn valid_email(v: &str) -> bool {
    if v.len() > 254 || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    // Exactly one '@'.
    let mut parts = v.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '/'
                        | '='
                        | '?'
                        | '^'
                        | '_'
                        | '`'
                        | '{'
                        | '|'
                        | '}'
                        | '~'
                        | '.'
                )
        })
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| valid_host_label(l))
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
}

pub fn check_type(ty: VarType, v: &str) -> Result<(), String> {
    match ty {
        VarType::String => Ok(()),
        VarType::Url if valid_url(v) => Ok(()),
        VarType::Url => Err("not a valid URL (expected scheme://host[:port][/path])".into()),
        VarType::Port => match v.parse::<u32>() {
            Ok(p) if (1..=65535).contains(&p) => Ok(()),
            _ => Err("not a valid port (1-65535)".into()),
        },
        VarType::Int => v
            .parse::<i64>()
            .map(|_| ())
            .map_err(|_| "not an integer".into()),
        VarType::Bool => match v.to_ascii_lowercase().as_str() {
            "true" | "false" | "1" | "0" | "yes" | "no" => Ok(()),
            _ => Err("not a boolean (true/false/1/0/yes/no)".into()),
        },
        VarType::Email if valid_email(v) => Ok(()),
        VarType::Email => Err("not a valid email address".into()),
    }
}

/// Exact placeholder values (case-insensitive) that must not satisfy a
/// required variable. Deliberately excludes legit values like `test`,
/// `none`, `default`, `sample`.
const PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change-me",
    "change_me",
    "todo",
    "null",
    "undefined",
    "placeholder",
    "example",
    "password",
    "your-api-key-here",
    "your_api_key_here",
    "your-key-here",
    "your-api-key",
    "your_api_key",
    "your-key",
    "your-secret-here",
    "your-token-here",
    "your-password-here",
    "replace-me",
    "replaceme",
    "insert-here",
    "fill-me-in",
    "redacted",
    "****",
    "...",
];

/// Exact values that are not treated as secrets even under a secret-like key.
/// Superset of PLACEHOLDERS; still exact-match only, never substring.
const NON_SECRET_EXACT: &[&str] = &[
    "test", "testing", "dummy", "sample", "demo", "fake", "mock", "stub", "none", "n/a", "default",
    "secret", "token", "api-key", "apikey",
];

fn normalized_placeholder(v: &str) -> String {
    let v = v.trim();
    // <your-api-key-here> style angle-bracket placeholders.
    let v = v
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(v);
    v.trim().to_ascii_lowercase()
}

/// Is this value exactly a placeholder (case-insensitive)? `your-<thing>-here`
/// for a small set of <thing>s also counts. Substrings never count:
/// `sk-live-...test...` is not a placeholder.
pub fn is_placeholder(value: &str) -> bool {
    let lower = normalized_placeholder(value);
    if PLACEHOLDERS.contains(&lower.as_str()) {
        return true;
    }
    // xxx / xxxxxxxx / ****** style filler.
    if lower.len() >= 3 && (lower.chars().all(|c| c == 'x') || lower.chars().all(|c| c == '*')) {
        return true;
    }
    if let Some(mid) = lower
        .strip_prefix("your-")
        .or_else(|| lower.strip_prefix("your_"))
        .and_then(|s| s.strip_suffix("-here").or_else(|| s.strip_suffix("_here")))
    {
        return matches!(
            mid,
            "api-key" | "api_key" | "key" | "secret" | "token" | "password" | "auth-token"
        );
    }
    false
}

fn is_non_secret_exact(value: &str) -> bool {
    is_placeholder(value) || NON_SECRET_EXACT.contains(&normalized_placeholder(value).as_str())
}

const SECRET_VALUE_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "ASIA",
    "AIza",
    "npm_",
    "pypi-",
    "hf_",
    "dop_v1_",
    "-----BEGIN",
];

/// Password embedded in URL userinfo (`scheme://user:pass@host`) or in a
/// `Password=...;` / `Pwd=...;` connection-string fragment.
fn embedded_password(value: &str) -> Option<String> {
    if let Some((_, rest)) = value.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if let Some((_, pass)) = userinfo.split_once(':') {
                if !pass.is_empty() {
                    return Some(pass.to_string());
                }
            }
        }
    }
    let lower = value.to_ascii_lowercase();
    for marker in ["password=", "pwd="] {
        if let Some(idx) = lower.find(marker) {
            let tail = &value[idx + marker.len()..];
            let pass: String = tail
                .chars()
                .take_while(|c| !matches!(c, ';' | '&' | ' ' | '"' | '\''))
                .collect();
            if !pass.is_empty() {
                return Some(pass);
            }
        }
    }
    None
}

/// Heuristic: does this key/value look like a real secret (not a placeholder)?
///
/// Order matters: strong value prefixes and embedded URL passwords are
/// checked *before* placeholders, and placeholders match exactly only, so
/// `sk-live-...test...` and `AKIA...EXAMPLE` are still detected.
pub fn looks_like_secret(key: &str, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    // 1. Strong prefixes first (before any placeholder exemption).
    if v.len() >= 12 && SECRET_VALUE_PREFIXES.iter().any(|p| v.starts_with(p)) {
        return true;
    }
    // JWT shape: three base64url segments, header starts with eyJ.
    if v.starts_with("eyJ") && v.matches('.').count() == 2 && v.len() >= 20 {
        return true;
    }
    // 2. Embedded password (URL userinfo / connection string), any key name.
    if let Some(pass) = embedded_password(v) {
        if pass.len() >= 4 && !is_non_secret_exact(&pass) {
            return true;
        }
    }
    // 3. Exact placeholders are not secrets.
    if is_non_secret_exact(v) {
        return false;
    }
    // 4. Secret-like key name (token-based, so COMPASS/PASSPORT/AUTHOR do
    //    not match PASS/AUTH) with a length threshold by clarity of name.
    let upper = key.to_ascii_uppercase();
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let has = |t: &str| tokens.contains(&t);
    let very_clear = has("PASSWORD") || has("PASSWD") || has("PWD");
    let clear = has("SECRET")
        || has("TOKEN")
        || has("PRIVATE")
        || has("CREDENTIAL")
        || has("CREDENTIALS")
        || has("JWT")
        || has("BEARER")
        || has("SESSION")
        || has("COOKIE")
        || has("APIKEY")
        || (has("API") && has("KEY"))
        || (has("CONNECTION") && has("STRING"))
        || has("DSN");
    let hint = has("PASS") || has("AUTH");
    if very_clear && v.len() >= 8 {
        return true;
    }
    if (clear || hint) && v.len() >= 12 {
        return true;
    }
    false
}

/// Mask a value for display: at most the first 2 characters plus `****`.
/// Never reveals a suffix.
pub fn mask(v: &str) -> String {
    let head: String = v.chars().take(2).collect();
    if head.chars().count() < 2 || v.chars().count() <= 4 {
        return "****".into();
    }
    format!("{}****", sanitize(&head))
}

/// Glob match within one path segment: `*` (any run) and `?` (one char).
fn glob_segment(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative wildcard matching with backtracking on '*'.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a slash-containing gitignore pattern against path segments,
/// supporting `**` (zero or more whole segments).
fn glob_path(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        return (0..=path.len()).any(|skip| glob_path(&pat[1..], &path[skip..]));
    }
    !path.is_empty() && glob_segment(pat[0], path[0]) && glob_path(&pat[1..], &path[1..])
}

/// Does one gitignore pattern (already stripped of `!`) match `rel_path`
/// (slash-separated, relative to the .gitignore location)?
fn pattern_matches(pat: &str, rel_path: &str) -> bool {
    let path = rel_path.trim_start_matches('/');
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    let mut pat = pat.trim();
    let dir_only = pat.ends_with('/');
    if dir_only {
        pat = pat.trim_end_matches('/');
    }
    if pat.is_empty() {
        return false;
    }
    let anchored = pat.contains('/');
    let pat = pat.trim_start_matches('/');
    if !anchored {
        // No slash: matches any segment (file or directory) at any depth.
        // A directory match ignores everything under it; for dir-only
        // patterns the matched segment must not be the final file segment
        // unless the path itself is that directory.
        return segments
            .iter()
            .enumerate()
            .any(|(idx, seg)| glob_segment(pat, seg) && (!dir_only || idx + 1 < segments.len()));
    }
    let pat_segments: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    // Match the full path or any ancestor directory prefix (excluding a
    // directory excludes its contents). For dir-only patterns only ancestor
    // prefixes count (the env file itself is not a directory).
    let max_prefix = if dir_only {
        segments.len().saturating_sub(1)
    } else {
        segments.len()
    };
    (1..=max_prefix).any(|n| glob_path(&pat_segments, &segments[..n]))
}

/// Is `rel_path` covered by .gitignore content? Patterns are applied in
/// order and the last matching pattern decides, including `!` negations.
/// Handles subdirectory paths (`config/.env`, `config/`, `**/.env`).
/// This is the fallback when git itself is unavailable; when inside a git
/// repository the CLI asks git directly (`git check-ignore` / `ls-files`),
/// which is authoritative.
pub fn gitignore_covers(gitignore: &str, rel_path: &str) -> bool {
    let mut ignored = false;
    for raw in gitignore.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        // \# and \! escape a literal leading # / !.
        let (negated, pat) = if let Some(p) = line.strip_prefix("\\#") {
            (false, format!("#{p}"))
        } else if let Some(p) = line.strip_prefix("\\!") {
            (false, format!("!{p}"))
        } else if line.starts_with('#') {
            continue;
        } else if let Some(p) = line.strip_prefix('!') {
            (true, p.to_string())
        } else {
            (false, line.to_string())
        };
        if pattern_matches(pat.trim(), rel_path) {
            ignored = !negated;
        }
    }
    ignored
}

/// How git sees the env file, for the secret-commit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitState {
    /// Covered by .gitignore and not tracked: secrets are safe from commit.
    Ignored,
    /// Not ignored: `git add .` would stage it.
    NotIgnored,
    /// Already tracked by git: .gitignore no longer protects it.
    Tracked,
}

pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.level == Level::Error)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.level == Level::Warning)
            .count()
    }
    pub fn ok(&self) -> bool {
        self.errors() == 0
    }
}

/// Validate env map against schema. `git` = git state of the env file;
/// `env_path` = display path of the env file (sanitized before printing).
pub fn validate(
    env: &BTreeMap<String, String>,
    duplicates: &[String],
    schema: &[SchemaEntry],
    git: GitState,
    env_path: &str,
) -> Report {
    let mut findings = Vec::new();
    // Aggregate duplicate warnings per key (bounded output).
    let mut dup_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for dup in duplicates {
        *dup_counts.entry(dup.as_str()).or_insert(0) += 1;
    }
    for (key, count) in dup_counts {
        findings.push(Finding::warn(
            key,
            format!("defined {} times; last value wins", count + 1),
        ));
    }
    let known: BTreeSet<&str> = schema.iter().map(|e| e.key.as_str()).collect();
    for entry in schema {
        match env.get(&entry.key) {
            None => {
                if entry.required {
                    findings.push(Finding::err(
                        &entry.key,
                        format!("missing required variable ({})", entry.ty.name()),
                    ));
                }
            }
            Some(v) if v.trim().is_empty() => {
                if entry.required {
                    findings.push(Finding::err(
                        &entry.key,
                        "required variable is empty".into(),
                    ));
                } else {
                    findings.push(Finding::warn(
                        &entry.key,
                        "optional variable is empty".into(),
                    ));
                }
            }
            Some(v) if is_placeholder(v) => {
                if entry.required {
                    findings.push(Finding::err(
                        &entry.key,
                        "required variable is still a placeholder value".into(),
                    ));
                } else {
                    findings.push(Finding::warn(
                        &entry.key,
                        "optional variable is a placeholder value".into(),
                    ));
                }
            }
            Some(v) => {
                if let Err(msg) = check_type(entry.ty, v.trim()) {
                    findings.push(Finding::err(
                        &entry.key,
                        format!("{}: {msg}", entry.ty.name()),
                    ));
                }
            }
        }
    }
    for key in env.keys() {
        if !known.contains(key.as_str()) {
            findings.push(Finding::warn(
                key,
                "not in schema (unknown variable)".into(),
            ));
        }
    }
    // Secret-commit risk: secret-looking values in a file git would track
    // (or already tracks — .gitignore cannot protect a tracked file).
    if git != GitState::Ignored {
        for (key, value) in env {
            if looks_like_secret(key, value) {
                let msg = if git == GitState::Tracked {
                    format!(
                        "looks like a real secret ({}) and {} is tracked by git — remove it from the repo and rotate the secret",
                        mask(value.trim()),
                        sanitize(env_path)
                    )
                } else {
                    format!(
                        "looks like a real secret ({}) but {} is not covered by .gitignore — risk of committing it",
                        mask(value.trim()),
                        sanitize(env_path)
                    )
                };
                findings.push(Finding::err(key, msg));
            }
        }
    }
    Report { findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(env: &str, schema: &str, git: GitState) -> Report {
        let (map, dups, errs) = parse_env(env);
        assert!(errs.is_empty(), "{errs:?}");
        let (entries, serrs) = parse_schema(schema);
        assert!(serrs.is_empty(), "{serrs:?}");
        validate(&map, &dups, &entries, git, ".env")
    }

    #[test]
    fn valid_env_passes() {
        let r = run(
            "DATABASE_URL=postgres://localhost:5432/app\nPORT=8080\nDEBUG=true\nADMIN_EMAIL=a@b.co\n",
            "DATABASE_URL=url:required\nPORT=port\nDEBUG=bool:optional\nADMIN_EMAIL=email\n",
            GitState::Ignored,
        );
        assert!(r.ok(), "{:?}", r.findings);
    }

    #[test]
    fn missing_and_wrong_types() {
        let r = run(
            "PORT=99999\nDEBUG=maybe\n",
            "DATABASE_URL=url\nPORT=port\nDEBUG=bool\n",
            GitState::Ignored,
        );
        assert_eq!(r.errors(), 3);
    }

    #[test]
    fn unknown_var_is_warning_not_error() {
        let r = run("FOO=bar\n", "BAR=string:optional\n", GitState::Ignored);
        assert!(r.ok());
        assert_eq!(r.warnings(), 1);
    }

    #[test]
    fn secret_not_gitignored_is_error_and_masked() {
        let r = run(
            "API_KEY=sk-live-1234567890abcdef\n",
            "API_KEY=string\n",
            GitState::NotIgnored,
        );
        assert_eq!(r.errors(), 1);
        let msg = &r.findings[0].message;
        assert!(!msg.contains("1234567890"), "secret leaked: {msg}");
        assert!(msg.contains("sk****"), "{msg}");
        assert!(!msg.contains("ef"), "suffix leaked: {msg}");
    }

    #[test]
    fn secret_gitignored_is_fine_but_tracked_is_error() {
        let env = "API_KEY=sk-live-1234567890abcdef\n";
        assert!(run(env, "API_KEY=string\n", GitState::Ignored).ok());
        let r = run(env, "API_KEY=string\n", GitState::Tracked);
        assert_eq!(r.errors(), 1);
        assert!(r.findings[0].message.contains("tracked by git"));
    }

    #[test]
    fn placeholder_exact_only() {
        assert!(!looks_like_secret("API_KEY", "your-api-key-here"));
        assert!(!looks_like_secret("PASSWORD", "changeme"));
        // Substring placeholders must not bypass detection.
        assert!(looks_like_secret("API_KEY", "sk-live-9f8e7d6c5b4atest0000"));
        assert!(looks_like_secret("AWS_KEY", "AKIAIOSFODNN7EXAMPLE"));
        assert!(looks_like_secret("API_KEY", "ghp_1234567890exampleAB"));
        // changeme123 is not an exact placeholder: a real weak password.
        assert!(looks_like_secret("PASSWORD", "changeme123"));
    }

    #[test]
    fn url_and_email_checks() {
        assert!(valid_url("https://example.com:8443/path?q=1"));
        assert!(!valid_url("example.com"));
        assert!(!valid_url("https://localhost:99999"));
        assert!(valid_email("ezar@example.co.id"));
        assert!(!valid_email("ezar@example"));
    }

    #[test]
    fn schema_parse_errors_do_not_echo_values() {
        let secret = "sk-live-1234567890abcdef";
        let (_, errs) = parse_schema(&format!("X={secret}\nY=string:{secret}\n"));
        assert_eq!(errs.len(), 2);
        for e in &errs {
            assert!(!e.contains(secret), "secret echoed: {e}");
            assert!(!e.contains("1234567890"), "secret echoed: {e}");
        }
    }

    #[test]
    fn quotes_and_export() {
        let (map, _, errs) =
            parse_env("export A=\"hello world\"\nB='x' # comment\nC=plain # note\n");
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(map["A"], "hello world");
        assert_eq!(map["B"], "x");
        assert_eq!(map["C"], "plain");
    }
}
