//! Live tests: login, logout, lock, unlock, status.

use crate::live_env::{FIXTURE_LOGIN_NAME, LiveTestEnv, TEST_PASSWORD};
use predicates::prelude::*;

// ── status ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn status_when_not_logged_in() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.clear_session();

    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Not logged in"));
    Ok(())
}

#[tokio::test]
async fn status_when_logged_in_locked() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    // Remove keys so vault is locked.
    env.lock_vault();

    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Logged in"))
        .stdout(predicate::str::contains(&env.email))
        .stdout(predicate::str::contains("Vault: Locked"));
    Ok(())
}

#[tokio::test]
async fn status_when_logged_in_unlocked() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    // keys.json is written during provisioning → vault is unlocked.

    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Logged in"))
        .stdout(predicate::str::contains("Vault: Unlocked"));
    Ok(())
}

// ── login ─────────────────────────────────────────────────────────────────

fn session_binary(env: &LiveTestEnv) -> assert_cmd::Command {
    let mut cmd = env.binary();
    if cfg!(target_os = "macos") {
        cmd.env_remove("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE");
    }
    cmd
}

fn login_locked(env: &LiveTestEnv) {
    env.clear_session();
    session_binary(env)
        .args([
            "login",
            "--server",
            &env.server_url,
            "--client-id",
            &env.client_id,
        ])
        .env("VAULTWARDEN_CLIENT_SECRET", &env.client_secret)
        .assert()
        .success()
        .stdout(predicate::str::contains("Login successful!"));
    session_binary(env)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault: Locked"));
}

#[tokio::test]
async fn login_with_valid_credentials() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    login_locked(&env);
    session_binary(&env)
        .env("VAULTWARDEN_PASSWORD", TEST_PASSWORD)
        .arg("unlock")
        .assert()
        .success();
    session_binary(&env)
        .args(["get", FIXTURE_LOGIN_NAME, "-p"])
        .assert()
        .success()
        .stdout(crate::live_env::FIXTURE_LOGIN_PASSWORD);
    session_binary(&env).arg("lock").assert().success();
    session_binary(&env).arg("logout").assert().success();
    Ok(())
}

#[tokio::test]
async fn login_with_invalid_client_secret_fails() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.clear_session();

    env.binary()
        .args([
            "--allow-insecure-http",
            "login",
            "--server",
            &env.server_url,
            "--client-id",
            &env.client_id,
            "--client-secret",
            "wrong-secret",
        ])
        .assert()
        .failure()
        .stderr(anyhow::Context::context(
            predicate::str::is_match("(?i)(login|auth|401|failed)"),
            "unwrap",
        )?);
    Ok(())
}

#[tokio::test]
async fn login_with_unreachable_server_fails() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.clear_session();

    env.binary()
        .args([
            "--allow-insecure-http",
            "login",
            "--server",
            "http://127.0.0.1:19", // no server listening here
            "--client-id",
            &env.client_id,
            "--client-secret",
            &env.client_secret,
        ])
        .assert()
        .failure();
    Ok(())
}

#[tokio::test]
async fn login_does_not_store_access_token_in_config_json() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    login_locked(&env);

    // config.json must not contain the access_token.
    let config_json = anyhow::Context::context(
        std::fs::read_to_string(env.config_dir.join("config.json")),
        "config.json",
    )?;
    assert!(
        !config_json.contains("access_token"),
        "access_token found in config.json — it must be stored in tokens.json instead"
    );
    Ok(())
}

// ── logout ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn logout_clears_session() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };

    // Confirm we start logged-in.
    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Logged in"));

    // Log out.
    env.binary()
        .arg("logout")
        .assert()
        .success()
        .stdout(predicate::str::contains("Logged out"));

    // Now status says logged out.
    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Not logged in"));
    Ok(())
}

#[tokio::test]
async fn logout_when_not_logged_in_is_graceful() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.clear_session();

    // Should not error out.
    env.binary()
        .arg("logout")
        .assert()
        .success()
        .stdout(predicate::str::contains("Not currently logged in"));
    Ok(())
}

// ── unlock ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn unlock_with_correct_password_succeeds() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    // Remove keys so vault starts locked.
    env.lock_vault();

    env.binary_with_password()
        .arg("unlock")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault unlocked"));

    // A native keyring may take precedence over the file fallback.
    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault: Unlocked"));
    Ok(())
}

#[tokio::test]
async fn unlock_with_wrong_password_fails() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();

    env.binary()
        .args(["unlock", "--password", "totally-wrong-password"])
        .assert()
        .failure()
        .stderr(anyhow::Context::context(
            predicate::str::is_match("(?i)(password|decrypt|failed)"),
            "unwrap",
        )?);
    Ok(())
}

#[tokio::test]
async fn unlock_reads_password_from_env_var() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();

    env.binary()
        .arg("unlock")
        .env("VAULTWARDEN_PASSWORD", TEST_PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::contains("unlocked"));
    Ok(())
}

// ── lock ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn lock_clears_vault_keys() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    // Vault starts unlocked (keys.json present).
    assert!(env.config_dir.join("keys.json").exists());

    env.binary()
        .arg("lock")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault locked"));

    // keys.json should be gone.
    assert!(
        !env.config_dir.join("keys.json").exists(),
        "keys.json still present after lock"
    );
    Ok(())
}

#[tokio::test]
async fn lock_when_already_locked_is_graceful() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();

    // Should not error — lock is idempotent.
    env.binary().arg("lock").assert().success();
    Ok(())
}

// ── vault commands require unlock ─────────────────────────────────────────

#[tokio::test]
async fn list_requires_vault_unlocked() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();

    env.binary()
        .arg("list")
        .assert()
        .failure()
        .stderr(anyhow::Context::context(
            predicate::str::is_match("(?i)(lock|unlock|key)"),
            "unwrap",
        )?);
    Ok(())
}

#[tokio::test]
async fn get_requires_vault_unlocked() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();

    env.binary()
        .args(["get", FIXTURE_LOGIN_NAME])
        .assert()
        .failure()
        .stderr(anyhow::Context::context(
            predicate::str::is_match("(?i)(lock|unlock|key)"),
            "unwrap",
        )?);
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_protected_item(env: &LiveTestEnv, id: &str) -> anyhow::Result<()> {
    use std::process::{Command, Stdio};

    let path = env.config_dir.join("config.json");
    let mut config: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    config["touch_id_reprompt"] = true.into();
    vaultwarden_cli::config::write_secure(&path, serde_json::to_vec(&config)?)?;
    session_binary(env)
        .args(["get", id, "-p"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("interactive terminal"));

    // Keep the terminal for the prompt, capturing only the secret on stdout.
    let output = Command::new(env!("CARGO_BIN_EXE_vaultwarden-cli"))
        .env("HOME", &env.home_dir)
        .env("XDG_CONFIG_HOME", &env.config_root)
        .env("VAULTWARDEN_ALLOW_HTTP", "1")
        .env_remove("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE")
        .env_remove("VAULTWARDEN_PASSWORD")
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .args(["get", id, "-p"])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "protected item verification failed"
    );
    assert_eq!(
        output.stdout,
        crate::live_env::FIXTURE_LOGIN_PASSWORD.as_bytes()
    );
    Ok(())
}

/// Run from a terminal on a Mac with enrolled fingers. Each operation must
/// require a separate biometric approval, including access after unlock.
#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires a disposable live server and three Touch ID approvals"]
async fn touch_id_round_trip() -> anyhow::Result<()> {
    let env = anyhow::Context::context(LiveTestEnv::maybe_create().await?, "live server required")?;
    let protected = env.add_protected_login().await?;
    login_locked(&env);
    let binary = || session_binary(&env);

    binary()
        .args(["unlock", "--touch-id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not enabled"));
    binary()
        .args(["unlock", "--enable-touch-id"])
        .env("VAULTWARDEN_PASSWORD", TEST_PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::contains("Touch ID enabled"));
    assert!(!env.config_dir.join("keys.json").exists());
    binary().arg("lock").assert().success();
    binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault: Locked"));
    binary()
        .args(["get", FIXTURE_LOGIN_NAME, "-p"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Vault is locked"));
    // Redirected stdin must not bring up a biometric prompt implicitly.
    binary()
        .arg("unlock")
        .assert()
        .failure()
        .stderr(predicate::str::contains("interactive terminal"));
    binary().args(["unlock", "--touch-id"]).assert().success();
    binary()
        .args(["get", FIXTURE_LOGIN_NAME, "-p"])
        .assert()
        .success()
        .stdout(crate::live_env::FIXTURE_LOGIN_PASSWORD);
    verify_protected_item(&env, &protected)?;
    assert!(!env.config_dir.join("keys.json").exists());
    binary().arg("lock").assert().success();
    binary()
        .args(["unlock", "--disable-touch-id"])
        .assert()
        .success();
    binary()
        .args(["unlock", "--touch-id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not enabled"));
    binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault: Locked"));
    binary()
        .arg("unlock")
        .env("VAULTWARDEN_PASSWORD", TEST_PASSWORD)
        .assert()
        .success();
    binary().arg("logout").assert().success();
    binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Not logged in"));
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn touch_id_requires_enrollment_and_valid_password() -> anyhow::Result<()> {
    let Some(env) = LiveTestEnv::maybe_create().await? else {
        return Ok(());
    };
    env.lock_vault();
    env.binary_with_password()
        .args(["unlock", "--touch-id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not enabled"));
    env.binary()
        .args(["unlock", "--enable-touch-id"])
        .env("VAULTWARDEN_PASSWORD", "deliberately wrong")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to decrypt vault key"));
    env.binary()
        .args(["unlock", "--disable-touch-id"])
        .assert()
        .success();
    env.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault: Locked"));
    env.binary_with_password()
        .env_remove("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE")
        .arg("unlock")
        .assert()
        .success();
    env.binary().arg("lock").assert().success();
    env.binary().arg("logout").assert().success();
    Ok(())
}
