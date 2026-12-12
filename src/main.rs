use env_contract_validator::{parse_env, parse_schema, validate, Level};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
envcheck — validate a .env file against a .env.schema contract

USAGE:
    envcheck [OPTIONS]

OPTIONS:
    --env <path>       env file to check        (default: .env)
    --schema <path>    schema file              (default: .env.schema)
    --gitignore <path> gitignore file           (default: .gitignore next to env file)
    -h, --help         show this help
    -V, --version      show version

SCHEMA FORMAT (one per line):
    KEY=type:required
    KEY=type:optional
    types: string | url | port | int | bool | email
    (no :required/:optional suffix means required)

EXIT CODE: 0 = valid, 1 = validation errors, 2 = usage/IO error";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut env_path = PathBuf::from(".env");
    let mut schema_path = PathBuf::from(".env.schema");
    let mut gitignore_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("envcheck {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--env" | "--schema" | "--gitignore" => {
                let flag = args[i].clone();
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: {flag} needs a path\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                match flag.as_str() {
                    "--env" => env_path = PathBuf::from(val),
                    "--schema" => schema_path = PathBuf::from(val),
                    _ => gitignore_path = Some(PathBuf::from(val)),
                }
            }
            other => {
                eprintln!("error: unknown argument '{other}'\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let env_content = match read(&env_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", env_path.display());
            return ExitCode::from(2);
        }
    };
    let schema_content = match read(&schema_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", schema_path.display());
            return ExitCode::from(2);
        }
    };
    let gitignore_file = gitignore_path.unwrap_or_else(|| {
        env_path
            .parent()
            .map(|p| p.join(".gitignore"))
            .unwrap_or_else(|| PathBuf::from(".gitignore"))
    });
    let gitignore = std::fs::read_to_string(&gitignore_file).ok();
    let env_filename = env_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".env".into());

    let (env, duplicates) = parse_env(&env_content);
    let (schema, schema_errors) = parse_schema(&schema_content);
    for e in &schema_errors {
        println!("ERROR  {e}");
    }
    let report = validate(
        &env,
        &duplicates,
        &schema,
        gitignore.as_deref(),
        &env_filename,
    );
    for f in &report.findings {
        let tag = match f.level {
            Level::Error => "ERROR",
            Level::Warning => "WARN ",
        };
        println!("{tag}  {}: {}", f.key, f.message);
    }
    let errors = report.errors() + schema_errors.len();
    if errors == 0 {
        println!(
            "OK     {} matches {} ({} warning(s))",
            env_path.display(),
            schema_path.display(),
            report.warnings()
        );
        ExitCode::SUCCESS
    } else {
        println!("FAIL   {errors} error(s), {} warning(s)", report.warnings());
        ExitCode::from(1)
    }
}

fn read(p: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(p)
}
