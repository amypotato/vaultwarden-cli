pub mod support;

use predicates::prelude::*;
use support::TestContext;

#[test]
fn login_reads_client_credentials_from_environment() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("login")
        .arg("--server")
        .arg("http://127.0.0.1:9")
        .env("VAULTWARDEN_CLIENT_ID", "env-client")
        .env("VAULTWARDEN_CLIENT_SECRET", "env-secret")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to check server status"));
    Ok(())
}

#[test]
fn get_uri_subcommand_name_parses() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("get-uri")
        .arg("example.com")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_uri_subcommand_name_parses() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run-uri")
        .arg("example.com")
        .arg("--")
        .arg("env")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_accepts_credential_name_alias() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("--credential-name")
        .arg("My App")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_accepts_multiple_name_flags() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("--name")
        .arg("Alpha")
        .arg("--name")
        .arg("Beta")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_parses_trailing_command_after_double_dash() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("--name")
        .arg("My App")
        .arg("--")
        .arg("echo")
        .arg("hello")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_accepts_implicit_name_before_double_dash() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("My App")
        .arg("--")
        .arg("echo")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_accepts_multiple_implicit_names_before_double_dash() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("My App")
        .arg("Other App")
        .arg("--")
        .arg("echo")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn run_accepts_comma_separated_implicit_names_before_double_dash() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .arg("My App,Other App")
        .arg("--")
        .arg("echo")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn interpolate_accepts_output_file_option() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("interpolate")
        .arg("--file")
        .arg("config.yml")
        .arg("--output")
        .arg("rendered.yml")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not logged in"));
    Ok(())
}

#[test]
fn unlock_rejects_conflicting_authentication_modes() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    for flags in [
        ["--touch-id", "--password-prompt"],
        ["--enable-touch-id", "--disable-touch-id"],
        ["--touch-id", "--enable-touch-id"],
    ] {
        ctx.binary()
            .arg("unlock")
            .args(flags)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Choose only one"));
    }
    Ok(())
}

#[test]
fn explicit_unlock_modes_reject_password_flags_but_ignore_environment() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    for mode in ["--touch-id", "--password-prompt", "--disable-touch-id"] {
        ctx.binary()
            .args(["unlock", mode, "--password", "test-value"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("--password is only valid"));
        let error = if mode == "--disable-touch-id" && !cfg!(target_os = "macos") {
            "Touch ID requires macOS"
        } else {
            "Not logged in"
        };
        ctx.binary()
            .args(["unlock", mode])
            .env("VAULTWARDEN_PASSWORD", "test-value")
            .assert()
            .failure()
            .stderr(predicate::str::contains(error));
    }
    Ok(())
}
