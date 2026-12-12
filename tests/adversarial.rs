//! Adversarial regression tests for the 2026-12-12 audit findings.
use env_contract_validator::{
    gitignore_covers, is_placeholder, looks_like_secret, mask, parse_env, parse_schema, sanitize,
    valid_email, valid_url, validate, GitState,
};
use std::path::{Path, PathBuf};
use std::process::Command;

// ---- 1. .gitignore negation / ordering / subdirectories (fallback parser) ----

#[test]
fn gitignore_negation_last_match_wins() {
    assert!(!gitignore_covers(".env\n!.env\n", ".env"));
    assert!(gitignore_covers("!.env\n.env\n", ".env"));
    assert!(!gitignore_covers(".env*\n!.env.example\n", ".env.example"));
    assert!(gitignore_covers(".env*\n!.env.example\n", ".env"));
}

#[test]
fn gitignore_subdirectory_patterns() {
    assert!(gitignore_covers("config/.env\n", "config/.env"));
    assert!(!gitignore_covers("config/.env\n", "other/.env"));
    assert!(gitignore_covers("config/\n", "config/.env"));
    assert!(gitignore_covers("config/\n", "config/sub/.env"));
    assert!(!gitignore_covers("config/\n", "config2/.env"));
    assert!(gitignore_covers(".env\n", "config/.env")); // no slash: any depth
    assert!(gitignore_covers("**/.env\n", "a/b/.env"));
    assert!(gitignore_covers("*.env\n", "config/prod.env"));
    assert!(!gitignore_covers("/.env\n", "config/.env")); // anchored to root
    assert!(gitignore_covers("/.env\n", ".env"));
}

// ---- 2/3. Secret detection: exact placeholders, prefixes first, hints ----

#[test]
fn placeholder_substring_does_not_bypass_secret() {
    assert!(looks_like_secret("API_KEY", "sk-live-9f8e7d6ctest0000"));
    assert!(looks_like_secret(
        "AWS_ACCESS_KEY_ID",
        "AKIAIOSFODNN7EXAMPLE"
    ));
    assert!(looks_like_secret("X", "ghp_1234567890todoABCD"));
    assert!(!looks_like_secret("API_KEY", "TODO"));
    assert!(!looks_like_secret("API_KEY", "Example"));
}

#[test]
fn url_userinfo_password_is_secret() {
    assert!(looks_like_secret(
        "DATABASE_URL",
        "postgres://app:s3cretpass@db.example.com:5432/app"
    ));
    assert!(looks_like_secret(
        "REDIS_URL",
        "redis://:hunter2hunter2@cache.example.com:6379"
    ));
    assert!(!looks_like_secret(
        "DATABASE_URL",
        "postgres://app:changeme@db.example.com/app"
    ));
    assert!(!looks_like_secret(
        "DATABASE_URL",
        "postgres://db.example.com:5432/app"
    ));
    assert!(looks_like_secret(
        "CONNECTION_STRING",
        "Server=db;Database=app;Password=s3cretpass;"
    ));
}

#[test]
fn secret_key_hints_and_thresholds() {
    // 11-char password under a very clear name must be detected.
    assert!(looks_like_secret("DB_PASSWORD", "hunter2hunt"));
    assert!(looks_like_secret("SESSION_SECRET", "abcdefghijkl"));
    assert!(looks_like_secret("AUTH_COOKIE", "abcdefghijkl"));
    assert!(looks_like_secret("JWT_SIGNING", "abcdefghijkl"));
    assert!(looks_like_secret("BEARER_VALUE", "abcdefghijkl"));
    assert!(looks_like_secret("APP_DSN", "abcdefghijkl"));
    assert!(looks_like_secret("DB_PASS", "abcdefghijkl"));
    assert!(looks_like_secret("DB_PWD", "abcdefgh"));
    // Token-based hints: innocent names do not match.
    assert!(!looks_like_secret("COMPASS_HEADING", "abcdefghijkl"));
    assert!(!looks_like_secret("AUTHOR_NAME", "abcdefghijkl"));
    assert!(!looks_like_secret("PASSPORT_OFFICE", "abcdefghijkl"));
}

// ---- 4. Schema errors never echo unknown values ----

#[test]
fn schema_errors_never_echo_secret() {
    let secret = "sk-live-1234567890abcdef";
    let (_, errs) = parse_schema(&format!(
        "A={secret}\nB=string:{secret}\n{secret}=string\nC=string:required:extra\n"
    ));
    assert_eq!(errs.len(), 4, "{errs:?}");
    for e in &errs {
        assert!(!e.contains(secret) && !e.contains("1234567890"), "{e}");
    }
}

// ---- 5/8/12. Env parsing: malformed lines, quotes, BOM, export tab ----

#[test]
fn malformed_env_lines_are_errors_with_line_numbers() {
    let (map, _, errs) = parse_env("GOOD=1\nNO_EQUALS_HERE\n=orphan\n1BAD=x\nBAD KEY=y\n");
    assert_eq!(map.len(), 1);
    assert_eq!(errs.len(), 4, "{errs:?}");
    assert!(errs[0].contains("line 2"), "{errs:?}");
    assert!(errs[1].contains("line 3"), "{errs:?}");
}

#[test]
fn quote_parsing_errors_and_escapes() {
    // Escaped quote inside double quotes: value not truncated.
    let (map, _, errs) = parse_env("A=\"say \\\"hi\\\" ok\"\n");
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(map["A"], "say \"hi\" ok");
    // Unterminated quotes are errors.
    let (_, _, errs) = parse_env("A=\"unterminated\nB='unterminated\n");
    assert_eq!(errs.len(), 2, "{errs:?}");
    // Garbage after closing quote is an error; comment is fine.
    let (map, _, errs) = parse_env("A=\"x\"garbage\nB='y' # fine\nC=\"z\" trailing\n");
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert_eq!(map["B"], "y");
    assert!(!map.contains_key("A") && !map.contains_key("C"));
}

#[test]
fn bom_and_export_tab() {
    let (map, _, errs) = parse_env("\u{feff}export\tA=1\nexport  B=2\nC=3\n");
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(map["A"], "1");
    assert_eq!(map["B"], "2");
    let (entries, errs) = parse_schema("\u{feff}A=string\n");
    assert!(errs.is_empty() && entries.len() == 1);
}

// ---- 6/15. Schema segments, duplicates, inline comments ----

#[test]
fn schema_segments_duplicates_and_inline_comment() {
    let (_, errs) = parse_schema("A=string:required:extra\n");
    assert_eq!(errs.len(), 1);
    let (_, errs) = parse_schema("A=string\nA=port\n");
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("duplicate"));
    let (entries, errs) = parse_schema("PORT=port:required # komentar\nDEBUG=bool # x\n");
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(entries.len(), 2);
    assert!(entries[0].required && entries[1].required);
}

// ---- 7. Exact placeholders rejected for required vars ----

#[test]
fn required_placeholder_rejected() {
    for v in [
        "changeme",
        "TODO",
        "null",
        "undefined",
        "your-api-key-here",
        "Your-Api-Key-Here",
    ] {
        assert!(is_placeholder(v), "{v}");
        let (map, dups, _) = parse_env(&format!("API_KEY={v}\n"));
        let (schema, _) = parse_schema("API_KEY=string:required\n");
        let r = validate(&map, &dups, &schema, GitState::Ignored, ".env");
        assert_eq!(r.errors(), 1, "{v}: {:?}", r.findings);
    }
    // Legit values that merely resemble placeholders still pass.
    assert!(!is_placeholder("test"));
    let (map, dups, _) = parse_env("APP_ENV=test\n");
    let (schema, _) = parse_schema("APP_ENV=string:required\n");
    assert!(validate(&map, &dups, &schema, GitState::Ignored, ".env").ok());
}

// ---- 9. URL validation ----

#[test]
fn url_edge_cases() {
    assert!(valid_url("https://[::1]:8080/path"));
    assert!(valid_url("https://[2001:db8::1]/path"));
    assert!(valid_url("HTTPS://Example.COM/path"));
    assert!(valid_url("mongodb+srv://cluster.example.net/db"));
    assert!(valid_url("postgres://user:pass@db.example.com:5432/app"));
    assert!(!valid_url("https://.com"));
    assert!(!valid_url("https://a..b"));
    assert!(!valid_url("https://bad_host.example.com"));
    assert!(!valid_url("https://exa mple.com"));
    assert!(!valid_url("https://example.com/\u{1b}[31m"));
    assert!(!valid_url("https://example.com:0"));
    assert!(!valid_url("https://999.1.1.1"));
    assert!(!valid_url("https://-bad.example.com"));
    assert!(!valid_url("javascript://example.com"));
}

// ---- 10. Email validation ----

#[test]
fn email_edge_cases() {
    assert!(valid_email("first.last+tag@sub.example.co.id"));
    assert!(!valid_email("a@b@example.com")); // two @
    assert!(!valid_email(".a@example.com"));
    assert!(!valid_email("a.@example.com"));
    assert!(!valid_email("a..b@example.com"));
    assert!(!valid_email("a@example..com"));
    assert!(!valid_email("a@-example.com"));
    assert!(!valid_email("a@exam_ple.com"));
    assert!(!valid_email("a@example.c"));
    assert!(!valid_email("@example.com"));
}

// ---- 11. Sanitization and masking ----

#[test]
fn sanitize_and_mask() {
    assert_eq!(
        sanitize("a\u{1b}[31mred\r\nFAKE"),
        "a\u{fffd}[31mred\u{fffd}\u{fffd}FAKE"
    );
    assert_eq!(mask("sk-live-1234567890abcdef"), "sk****");
    assert_eq!(mask("short"), "sh****");
    assert_eq!(mask("abc"), "****");
    assert!(!mask("sk-live-1234567890abcdef").contains("ef"));
}

// ---- CLI-level: 1 (git), 13 (limits), 14 (args) ----

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("envcheck-adv-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, content).unwrap();
    p
}

fn run_cli(args: &[&std::ffi::OsStr]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_envcheck"))
        .args(args)
        .output()
        .expect("run envcheck");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn cli_flag_equals_form_and_repeated_flag_error() {
    let dir = temp_dir("flags");
    let env = write(&dir, ".env", "PORT=8080\n");
    let schema = write(&dir, ".env.schema", "PORT=port\n");
    let (code, out) = run_cli(&[
        format!("--env={}", env.display()).as_ref(),
        format!("--schema={}", schema.display()).as_ref(),
    ]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run_cli(&[
        "--env".as_ref(),
        env.as_os_str(),
        "--env".as_ref(),
        env.as_os_str(),
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("more than once"), "{out}");
    let (code, _) = run_cli(&["--env=".as_ref()]);
    assert_eq!(code, 2);
}

#[cfg(unix)]
#[test]
fn cli_non_utf8_argument_is_exit_2_not_panic() {
    use std::os::unix::ffi::OsStringExt;
    let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
    let (code, out) = run_cli(&[bad.as_os_str()]);
    assert_eq!(code, 2, "{out}");
}

#[test]
fn cli_file_size_limit_and_finding_cap() {
    let dir = temp_dir("limits");
    let big = write(&dir, ".env", &format!("A={}\n", "x".repeat(2_000_000)));
    let schema = write(&dir, ".env.schema", "A=string:optional\n");
    let (code, out) = run_cli(&[
        "--env".as_ref(),
        big.as_os_str(),
        "--schema".as_ref(),
        schema.as_os_str(),
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("limit"), "{out}");

    // 300 unknown vars: printed findings capped with a summary line.
    let mut env_content = String::new();
    for i in 0..300 {
        env_content.push_str(&format!("UNKNOWN_{i}=x\n"));
    }
    let env = write(&dir, "many.env", &env_content);
    let (code, out) = run_cli(&[
        "--env".as_ref(),
        env.as_os_str(),
        "--schema".as_ref(),
        schema.as_os_str(),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("more finding(s) not shown"), "{out}");
    assert!(out.lines().count() < 120, "{}", out.lines().count());
}

#[test]
fn cli_git_negation_and_tracked_file() {
    // Real git repo: .env ignored then negated => secret must error;
    // tracked file stays an error even when .gitignore matches.
    let dir = temp_dir("git");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "t@example.com"]);
    git(&["config", "user.name", "t"]);
    write(&dir, "config/.env", "API_KEY=sk-live-1234567890abcdef\n");
    write(&dir, ".env.schema", "API_KEY=string\n");
    let env = dir.join("config/.env");
    let schema = dir.join(".env.schema");
    let run = || {
        run_cli(&[
            "--env".as_ref(),
            env.as_os_str(),
            "--schema".as_ref(),
            schema.as_os_str(),
        ])
    };
    // config/ ignored => OK
    write(&dir, ".gitignore", "config/\n");
    let (code, out) = run();
    assert_eq!(code, 0, "ignored: {out}");
    // Negation re-includes it => secret error, secret not printed.
    write(&dir, ".gitignore", "config/\n!config/.env\n");
    // git cannot re-include a file under an excluded directory; use file pattern.
    write(&dir, ".gitignore", "config/.env\n!config/.env\n");
    let (code, out) = run();
    assert_eq!(code, 1, "negated: {out}");
    assert!(!out.contains("1234567890abcdef"), "secret leaked: {out}");
    // Tracked + ignored pattern => still error.
    write(&dir, ".gitignore", "config/.env\n");
    git(&["add", "-f", "config/.env"]);
    git(&["commit", "-qm", "track env"]);
    let (code, out) = run();
    assert_eq!(code, 1, "tracked: {out}");
    assert!(out.contains("tracked by git"), "{out}");
}
