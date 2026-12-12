use std::process::Command;

fn run(env: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_envcheck"))
        .args([
            "--env",
            env,
            "--schema",
            "examples/.env.schema",
            "--gitignore",
            ".gitignore",
        ])
        .output()
        .expect("run envcheck");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn example_env_is_valid() {
    let (ok, stdout) = run("examples/.env.example");
    assert!(ok, "{stdout}");
    assert!(stdout.contains("OK"));
}

#[test]
fn bad_env_fails_and_masks_secret() {
    let (ok, stdout) = run("examples/.env.bad");
    assert!(!ok, "{stdout}");
    assert!(stdout.contains("DATABASE_URL"));
    assert!(stdout.contains("PORT"));
    assert!(
        !stdout.contains("1234567890abcdef"),
        "secret leaked:\n{stdout}"
    );
}
