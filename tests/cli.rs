use std::process::Command;

fn run(env: &str, gitignore: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_envcheck"))
        .args([
            "--env",
            env,
            "--schema",
            "examples/.env.schema",
            "--gitignore",
            gitignore,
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
    let (ok, stdout) = run("examples/.env.example", ".gitignore");
    assert!(ok, "{stdout}");
    assert!(stdout.contains("OK"));
}

#[test]
fn bad_env_fails_and_masks_secret() {
    // Write the bad env to a temp dir (never commit a secret-looking file).
    let dir = std::env::temp_dir().join("envcheck-test-bad");
    std::fs::create_dir_all(&dir).unwrap();
    let env_path = dir.join(".env");
    std::fs::write(
        &env_path,
        "DATABASE_URL=not-a-url\nPORT=99999\nDEBUG=maybe\nEXTRA_THING=hello\nAPI_KEY=sk-live-1234567890abcdef\n",
    )
    .unwrap();
    let gitignore_path = dir.join(".gitignore");
    std::fs::write(&gitignore_path, "node_modules\n").unwrap();
    let (ok, stdout) = run(env_path.to_str().unwrap(), gitignore_path.to_str().unwrap());
    assert!(!ok, "{stdout}");
    assert!(stdout.contains("DATABASE_URL"), "{stdout}");
    assert!(stdout.contains("PORT"), "{stdout}");
    assert!(stdout.contains("API_KEY"), "{stdout}");
    assert!(
        !stdout.contains("1234567890abcdef"),
        "secret leaked:\n{stdout}"
    );
}
