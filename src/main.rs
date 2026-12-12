use env_contract_validator::{
    gitignore_covers, parse_env, parse_schema, sanitize, validate, GitState, Level,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Refuse absurd inputs instead of loading them into memory.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Cap printed findings; the rest are summarized in one line.
const MAX_PRINTED: usize = 100;

const USAGE: &str = "\
envcheck — validate a .env file against a .env.schema contract

USAGE:
    envcheck [OPTIONS]

OPTIONS:
    --env <path>       env file to check        (default: .env)
    --schema <path>    schema file              (default: .env.schema)
    --gitignore <path> gitignore file           (default: .gitignore at/above env file)
    -h, --help         show this help
    -V, --version      show version

    --flag=<path> form is supported. Repeating a flag is an error.
    Inside a git repository, git itself decides whether the env file is
    ignored or tracked (git check-ignore / git ls-files); --gitignore is
    the fallback outside a repository.

SCHEMA FORMAT (one per line):
    KEY=type:required
    KEY=type:optional
    types: string | url | port | int | bool | email
    (no :required/:optional suffix means required; # starts a comment)

EXIT CODE: 0 = valid, 1 = validation errors, 2 = usage/IO error";

struct Cli {
    env_path: PathBuf,
    schema_path: PathBuf,
    gitignore_path: Option<PathBuf>,
}

/// Parse args from OsString so non-UTF8 arguments yield exit 2, not a panic.
/// Path values may be non-UTF8 (valid on Unix); flag names may not.
fn parse_cli(args: Vec<OsString>) -> Result<Cli, String> {
    let mut env_path: Option<PathBuf> = None;
    let mut schema_path: Option<PathBuf> = None;
    let mut gitignore_path: Option<PathBuf> = None;
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            return Err("argument is not valid UTF-8".into());
        };
        // Split --flag=value (value kept as OsString for non-UTF8 paths).
        let (flag, inline_value): (&str, Option<PathBuf>) = if text.starts_with("--") {
            match text.find('=') {
                Some(eq) => {
                    let value = PathBuf::from(&text[eq + 1..]);
                    if value.as_os_str().is_empty() {
                        return Err(format!("{} needs a non-empty path", &text[..eq]));
                    }
                    (&text[..eq], Some(value))
                }
                None => (text, None),
            }
        } else {
            (text, None)
        };
        match flag {
            "-h" | "--help" if inline_value.is_none() => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" if inline_value.is_none() => {
                println!("envcheck {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--env" | "--schema" | "--gitignore" => {
                let slot = match flag {
                    "--env" => &mut env_path,
                    "--schema" => &mut schema_path,
                    _ => &mut gitignore_path,
                };
                if slot.is_some() {
                    return Err(format!("{flag} given more than once"));
                }
                let value = match inline_value {
                    Some(v) => v,
                    None => match iter.next() {
                        Some(v) if !v.is_empty() => PathBuf::from(v),
                        _ => return Err(format!("{flag} needs a path")),
                    },
                };
                *slot = Some(value);
            }
            // Never echo the unknown argument: it may be pasted secret material.
            _ => return Err("unknown argument".into()),
        }
    }
    Ok(Cli {
        env_path: env_path.unwrap_or_else(|| PathBuf::from(".env")),
        schema_path: schema_path.unwrap_or_else(|| PathBuf::from(".env.schema")),
        gitignore_path,
    })
}

fn read_capped(p: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(p).map_err(|e| e.to_string())?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "file is {} bytes, over the {MAX_FILE_BYTES}-byte limit",
            meta.len()
        ));
    }
    std::fs::read_to_string(p).map_err(|e| e.to_string())
}

fn display(p: &Path) -> String {
    sanitize(&p.display().to_string())
}

/// Ask git directly: tracked files stay an error even if .gitignore matches,
/// and negations/subdirectory patterns follow git's own rules.
/// Returns None when git is unavailable or the env file is not in a repo.
fn git_state(env_path: &Path) -> Option<(GitState, String)> {
    let abs_env = std::fs::canonicalize(env_path).ok()?;
    let parent = abs_env.parent()?;
    let out = Command::new("git")
        .arg("-C")
        .arg(parent)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let root = PathBuf::from(String::from_utf8(out.stdout).ok()?.trim());
    let root = std::fs::canonicalize(&root).ok()?;
    let rel = abs_env.strip_prefix(&root).ok()?.to_path_buf();
    let rel_display = display(&rel);
    let tracked = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(&rel)
        .output()
        .ok()?;
    if tracked.status.success() {
        return Some((GitState::Tracked, rel_display));
    }
    let ignored = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["check-ignore", "-q", "--"])
        .arg(&rel)
        .output()
        .ok()?;
    match ignored.status.code() {
        Some(0) => Some((GitState::Ignored, rel_display)),
        Some(1) => Some((GitState::NotIgnored, rel_display)),
        _ => None,
    }
}

/// Fallback outside a git repo: ordered .gitignore pattern matching against
/// the env path relative to the .gitignore location.
fn fallback_state(
    env_path: &Path,
    gitignore_path: Option<&Path>,
) -> Result<(GitState, String), String> {
    let env_display = display(env_path);
    let gitignore_file: PathBuf = match gitignore_path {
        Some(p) => p.to_path_buf(),
        None => {
            // Nearest .gitignore at or above the env file, stopping at a
            // directory containing .git.
            let abs_env =
                std::fs::canonicalize(env_path).unwrap_or_else(|_| env_path.to_path_buf());
            let mut dir = abs_env.parent().map(Path::to_path_buf);
            let mut found = None;
            while let Some(d) = dir {
                let candidate = d.join(".gitignore");
                if candidate.is_file() {
                    found = Some(candidate);
                    break;
                }
                if d.join(".git").exists() {
                    break;
                }
                dir = d.parent().map(Path::to_path_buf);
            }
            match found {
                Some(f) => f,
                None => return Ok((GitState::NotIgnored, env_display)),
            }
        }
    };
    let content = match read_capped(&gitignore_file) {
        Ok(c) => c,
        Err(e) => {
            if gitignore_path.is_some() {
                return Err(format!("cannot read {}: {e}", display(&gitignore_file)));
            }
            return Ok((GitState::NotIgnored, env_display));
        }
    };
    // Env path relative to the .gitignore directory (for config/.env style
    // patterns); fall back to the bare file name.
    let rel = (|| -> Option<String> {
        let abs_env = std::fs::canonicalize(env_path).ok()?;
        let gi_dir = gitignore_file.parent().unwrap_or(Path::new("."));
        let abs_dir = std::fs::canonicalize(gi_dir).ok()?;
        let rel = abs_env.strip_prefix(&abs_dir).ok()?;
        Some(rel.to_string_lossy().replace('\\', "/"))
    })()
    .unwrap_or_else(|| {
        env_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".env".into())
    });
    let state = if gitignore_covers(&content, &rel) {
        GitState::Ignored
    } else {
        GitState::NotIgnored
    };
    Ok((state, sanitize(&rel)))
}

fn main() -> ExitCode {
    let cli = match parse_cli(std::env::args_os().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {}\n\n{USAGE}", sanitize(&e));
            return ExitCode::from(2);
        }
    };

    let env_content = match read_capped(&cli.env_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "error: cannot read {}: {}",
                display(&cli.env_path),
                sanitize(&e)
            );
            return ExitCode::from(2);
        }
    };
    let schema_content = match read_capped(&cli.schema_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "error: cannot read {}: {}",
                display(&cli.schema_path),
                sanitize(&e)
            );
            return ExitCode::from(2);
        }
    };

    // Git is authoritative inside a repository; .gitignore parsing is the
    // fallback (negations and subdirectory patterns handled in order).
    let (git, env_display) = match git_state(&cli.env_path) {
        Some(pair) => pair,
        None => match fallback_state(&cli.env_path, cli.gitignore_path.as_deref()) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("error: {}", sanitize(&e));
                return ExitCode::from(2);
            }
        },
    };

    let (env, duplicates, env_errors) = parse_env(&env_content);
    let (schema, schema_errors) = parse_schema(&schema_content);
    let report = validate(&env, &duplicates, &schema, git, &env_display);

    let mut lines: Vec<String> = Vec::new();
    for e in env_errors.iter().chain(schema_errors.iter()) {
        lines.push(format!("ERROR  {}", sanitize(e)));
    }
    for f in &report.findings {
        let tag = match f.level {
            Level::Error => "ERROR",
            Level::Warning => "WARN ",
        };
        lines.push(format!("{tag}  {}: {}", f.key, f.message));
    }
    let total_lines = lines.len();
    for line in lines.iter().take(MAX_PRINTED) {
        println!("{line}");
    }
    if total_lines > MAX_PRINTED {
        println!(
            "...    and {} more finding(s) not shown",
            total_lines - MAX_PRINTED
        );
    }

    let errors = report.errors() + env_errors.len() + schema_errors.len();
    if errors == 0 {
        println!(
            "OK     {} matches {} ({} warning(s))",
            display(&cli.env_path),
            display(&cli.schema_path),
            report.warnings()
        );
        ExitCode::SUCCESS
    } else {
        println!("FAIL   {errors} error(s), {} warning(s)", report.warnings());
        ExitCode::from(1)
    }
}
