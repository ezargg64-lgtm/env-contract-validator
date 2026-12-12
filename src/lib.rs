//! Env Contract Validator core: parse `.env` + `.env.schema`, validate, mask secrets.
//! Std-only, no dependencies.

use std::collections::BTreeMap;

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
            key: key.into(),
            message: msg,
        }
    }
    fn warn(key: &str, msg: String) -> Self {
        Self {
            level: Level::Warning,
            key: key.into(),
            message: msg,
        }
    }
}

/// Parse dotenv content into ordered key/value pairs. Supports `export KEY=val`,
/// quotes, comments, empty lines. Later duplicates win (with a warning from validate()).
pub fn parse_env(content: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut duplicates = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim().to_string();
        // Quoted value, optionally followed by a comment: B='x' # note
        if val.starts_with('"') || val.starts_with('\'') {
            let quote = val.chars().next().unwrap();
            if let Some(end) = val[1..].find(quote) {
                val = val[1..1 + end].to_string();
            }
        } else if let Some((before, _)) = val.split_once(" #") {
            val = before.trim_end().to_string();
        }
        if map.insert(key.clone(), val).is_some() {
            duplicates.push(key);
        }
    }
    (map, duplicates)
}

/// Parse schema lines: `KEY=type:required`, `KEY=type:optional`, or `KEY=type` (required).
/// `#` comments and blank lines ignored. Returns entries + parse errors.
pub fn parse_schema(content: &str) -> (Vec<SchemaEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for (i, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, spec)) = line.split_once('=') else {
            errors.push(format!(
                "schema line {}: expected KEY=type[:required|optional]",
                i + 1
            ));
            continue;
        };
        let key = k.trim().to_string();
        let mut parts = spec.trim().split(':');
        let ty_str = parts.next().unwrap_or("");
        let Some(ty) = VarType::parse(ty_str) else {
            errors.push(format!(
                "schema line {}: unknown type '{ty_str}' for {key} (string|url|port|int|bool|email)",
                i + 1
            ));
            continue;
        };
        let required = match parts
            .next()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("required") => true,
            Some("optional") => false,
            Some(other) => {
                errors.push(format!(
                    "schema line {}: expected required|optional for {key}, got '{other}'",
                    i + 1
                ));
                continue;
            }
        };
        entries.push(SchemaEntry { key, ty, required });
    }
    (entries, errors)
}

pub fn valid_url(v: &str) -> bool {
    let Some((scheme, rest)) = v.split_once("://") else {
        return false;
    };
    if !matches!(
        scheme,
        "http"
            | "https"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "redis"
            | "mongodb"
            | "amqp"
            | "ws"
            | "wss"
    ) {
        return false;
    }
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    if hostport.is_empty() || hostport.contains(char::is_whitespace) {
        return false;
    }
    if let Some((host, port)) = hostport.rsplit_once(':') {
        if host.is_empty() {
            return false;
        }
        match port.parse::<u32>() {
            Ok(p) if (1..=65535).contains(&p) => {}
            _ => return false,
        }
    }
    let host = hostport.split(':').next().unwrap_or("");
    host == "localhost" || host.contains('.') || host.parse::<std::net::IpAddr>().is_ok()
}

pub fn valid_email(v: &str) -> bool {
    let Some((local, domain)) = v.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.contains(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains(char::is_whitespace)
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

const SECRET_KEY_HINTS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
];

const SECRET_VALUE_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "AIza",
    "-----BEGIN",
    "eyJ",
];

/// Heuristic: does this key/value look like a real secret (not a placeholder)?
pub fn looks_like_secret(key: &str, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v.len() < 8 {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if [
        "changeme",
        "example",
        "placeholder",
        "your-",
        "your_",
        "xxx",
        "todo",
        "dummy",
        "test",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return false;
    }
    if SECRET_VALUE_PREFIXES.iter().any(|p| v.starts_with(p)) {
        return true;
    }
    let key_upper = key.to_ascii_uppercase();
    SECRET_KEY_HINTS.iter().any(|h| key_upper.contains(h)) && v.len() >= 12
}

/// Mask a value for display: never print a full secret.
pub fn mask(v: &str) -> String {
    let chars: Vec<char> = v.chars().collect();
    if chars.len() <= 4 {
        return "****".into();
    }
    format!(
        "{}****{}",
        chars[..2].iter().collect::<String>(),
        chars[chars.len() - 2..].iter().collect::<String>()
    )
}

/// Is `env_filename` covered by .gitignore content? Simple pattern match:
/// exact name, `*.env`, `.env*`, `*` lines, ignoring comments/negations.
pub fn gitignore_covers(gitignore: &str, env_filename: &str) -> bool {
    for line in gitignore.lines() {
        let pat = line.trim().trim_start_matches('/');
        if pat.is_empty() || pat.starts_with('#') || pat.starts_with('!') {
            continue;
        }
        if pat == env_filename
            || pat == "*"
            || pat == ".env*"
            || pat == "*.env" && env_filename.ends_with(".env")
        {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix('*') {
            if env_filename.starts_with(prefix) {
                return true;
            }
        }
        if let Some(suffix) = pat.strip_prefix('*') {
            if env_filename.ends_with(suffix) {
                return true;
            }
        }
    }
    false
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

/// Validate env map against schema. `gitignore` = contents of .gitignore if present;
/// `env_filename` = name of the env file (for the secret-commit check).
pub fn validate(
    env: &BTreeMap<String, String>,
    duplicates: &[String],
    schema: &[SchemaEntry],
    gitignore: Option<&str>,
    env_filename: &str,
) -> Report {
    let mut findings = Vec::new();
    for dup in duplicates {
        findings.push(Finding::warn(
            dup,
            "defined more than once; last value wins".into(),
        ));
    }
    let known: std::collections::BTreeSet<&str> = schema.iter().map(|e| e.key.as_str()).collect();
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
    // Secret-commit risk: secret-looking values in a file git would track.
    let ignored = gitignore
        .map(|g| gitignore_covers(g, env_filename))
        .unwrap_or(false);
    if !ignored {
        for (key, value) in env {
            if looks_like_secret(key, value) {
                findings.push(Finding::err(
                    key,
                    format!(
                        "looks like a real secret ({}) but {env_filename} is not covered by .gitignore — risk of committing it",
                        mask(value.trim())
                    ),
                ));
            }
        }
    }
    Report { findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(env: &str, schema: &str, gitignore: Option<&str>) -> Report {
        let (map, dups) = parse_env(env);
        let (entries, errs) = parse_schema(schema);
        assert!(errs.is_empty(), "{errs:?}");
        validate(&map, &dups, &entries, gitignore, ".env")
    }

    #[test]
    fn valid_env_passes() {
        let r = run(
            "DATABASE_URL=postgres://localhost:5432/app\nPORT=8080\nDEBUG=true\nADMIN_EMAIL=a@b.co\n",
            "DATABASE_URL=url:required\nPORT=port\nDEBUG=bool:optional\nADMIN_EMAIL=email\n",
            Some(".env\n"),
        );
        assert!(r.ok(), "{:?}", r.findings);
    }

    #[test]
    fn missing_and_wrong_types() {
        let r = run(
            "PORT=99999\nDEBUG=maybe\n",
            "DATABASE_URL=url\nPORT=port\nDEBUG=bool\n",
            Some(".env"),
        );
        assert_eq!(r.errors(), 3);
    }

    #[test]
    fn unknown_var_is_warning_not_error() {
        let r = run("FOO=bar\n", "BAR=string:optional\n", Some(".env"));
        assert!(r.ok());
        assert_eq!(r.warnings(), 1);
    }

    #[test]
    fn secret_not_gitignored_is_error_and_masked() {
        let r = run(
            "API_KEY=sk-live-1234567890abcdef\n",
            "API_KEY=string\n",
            Some("node_modules\n"),
        );
        assert_eq!(r.errors(), 1);
        let msg = &r.findings[0].message;
        assert!(!msg.contains("1234567890"), "secret leaked: {msg}");
    }

    #[test]
    fn secret_gitignored_is_fine() {
        let r = run(
            "API_KEY=sk-live-1234567890abcdef\n",
            "API_KEY=string\n",
            Some(".env*\n"),
        );
        assert!(r.ok(), "{:?}", r.findings);
    }

    #[test]
    fn placeholder_is_not_secret() {
        assert!(!looks_like_secret("API_KEY", "your-api-key-here"));
        assert!(!looks_like_secret("PASSWORD", "changeme123"));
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
    fn schema_parse_errors() {
        let (_, errs) = parse_schema("X=nonsense\nY=string:sometimes\n");
        assert_eq!(errs.len(), 2);
    }

    #[test]
    fn quotes_and_export() {
        let (map, _) = parse_env("export A=\"hello world\"\nB='x' # comment\nC=plain # note\n");
        assert_eq!(map["A"], "hello world");
        assert_eq!(map["B"], "x");
        assert_eq!(map["C"], "plain");
    }
}
