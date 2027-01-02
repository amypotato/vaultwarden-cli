//! Exercise the real CLI with captured streams so an unexpected prompt cannot
//! leak a secret to stdout, an output file or a child process.
pub mod support;

use predicates::prelude::*;
use serde_json::json;
use support::{TestContext, encrypt_bytes_for_test, encrypt_string_for_test, test_crypto_keys};
use vaultwarden_cli::config::Config;
use vaultwarden_cli::crypto::CryptoKeys;
use vaultwarden_cli::models::{Cipher, Reprompt};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn reprompt_is_optional_but_must_be_recognized_when_present() -> anyhow::Result<()> {
    for field in ["reprompt", "Reprompt"] {
        let mut item = json!({"id":"item", "type":1});
        let parse = |value| serde_json::from_value::<Cipher>(value);
        assert_eq!(parse(item.clone())?.reprompt, Reprompt::None);
        item[field] = json!(0);
        assert_eq!(parse(item.clone())?.reprompt, Reprompt::None);
        item[field] = json!(1);
        assert_eq!(parse(item.clone())?.reprompt, Reprompt::MasterPassword);
        for invalid in [json!(-1), json!(2), json!("1"), json!(null), json!(false)] {
            item[field] = invalid;
            assert!(parse(item.clone()).is_err());
        }
    }
    Ok(())
}

async fn fixture() -> anyhow::Result<(TestContext, MockServer)> {
    let ctx = TestContext::new()?;
    let server = MockServer::start().await;
    let keys = test_crypto_keys();
    let item_keys = CryptoKeys::from_key_bytes([4; 32], [5; 32]);
    let encrypt = |value| encrypt_string_for_test(value, &item_keys);
    let direct = json!({
        "id":"protected-id", "type":1, "name":encrypt("Protected"),
        "key":wrap_key(&keys, &item_keys),
        "login":{
            "username":encrypt("hidden-username"),
            "password":encrypt("hidden-value"),
            "totp":encrypt("JBSWY3DPEHPK3PXP"),
            "uris":[{"uri":encrypt("https://private.example/path")}]
        },
        "folderId":"folder-1", "collectionIds":["collection-1"]
    });
    let encrypt = |value| encrypt_string_for_test(value, &keys);
    let public = json!({
        "id":"ordinary-id", "type":1, "name":encrypt("Ordinary"),
        "login":{"password":encrypt("ordinary-value")}
    });
    // Either endpoint can be the only one reporting a re-prompt.
    let mut protected = direct.clone();
    protected["reprompt"] = json!(1);
    let mut direct_only = public.clone();
    direct_only["reprompt"] = json!(1);
    let sync = json!({
        "ciphers":[public, protected],
        "folders":[{"id":"folder-1","name":encrypt("Folder")}],
        "collections":[{"id":"collection-1","organizationId":"org-1","name":"unused"}],
        "profile":{"id":"user","email":"user@example.com","organizations":[]}
    });
    let mut malformed = protected.clone();
    malformed["reprompt"] = json!(2);
    protected["reprompt"] = json!(0);
    for (route, response) in [
        ("/api/sync", sync),
        ("/api/ciphers/protected-id", direct),
        ("/api/ciphers/ordinary-id", direct_only),
        ("/api/ciphers/Ordinary", malformed),
        ("/api/ciphers", json!({"data":[protected]})),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(&server)
            .await;
    }
    ctx.write_config(&Config {
        server: Some(server.uri()),
        access_token: Some("fixture".to_owned()),
        ..Config::default()
    })?;
    ctx.write_saved_user_keys(&keys)?;
    Ok((ctx, server))
}

fn wrap_key(owner: &CryptoKeys, item: &CryptoKeys) -> String {
    let mut raw = [0; 64];
    raw[..32].copy_from_slice(item.enc_key_bytes());
    raw[32..].copy_from_slice(item.mac_key_bytes());
    encrypt_bytes_for_test(&raw, owner.enc_key_bytes(), owner.mac_key_bytes())
}

#[tokio::test]
async fn secure_notes_use_the_item_key_for_both_name_and_body() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let server = MockServer::start().await;
    let user = test_crypto_keys();
    let org = CryptoKeys::from_key_bytes([1; 32], [2; 32]);
    let item = CryptoKeys::from_key_bytes([3; 32], [4; 32]);
    let note = json!({
        "id":"personal", "type":2, "key":wrap_key(&user, &item),
        "name":encrypt_string_for_test("Personal note", &item),
        "notes":encrypt_string_for_test("personal body", &item)
    });
    let shared = json!({
        "id":"shared", "type":2, "organizationId":"org", "Key":wrap_key(&org, &item),
        "name":encrypt_string_for_test("Shared note", &item),
        "notes":encrypt_string_for_test("shared body", &item)
    });
    let sync = json!({
        "ciphers":[note, shared], "folders":[],
        "profile":{"id":"user","email":"user@example.com","organizations":[]}
    });
    for (route, response) in [("/api/sync", sync), ("/api/ciphers/personal", note)] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(&server)
            .await;
    }
    ctx.write_config(&Config {
        server: Some(server.uri()),
        access_token: Some("fixture".to_owned()),
        ..Config::default()
    })?;
    ctx.write_saved_keys(&user, &[("org", &org)])?;
    for (query, body) in [
        ("personal", "personal body"),
        ("Shared note", "shared body"),
    ] {
        ctx.binary()
            .args(["--allow-insecure-http", "get", query, "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains(body));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_item_keys_never_fall_back_to_the_owner_key() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let server = MockServer::start().await;
    let owner = test_crypto_keys();
    let other = CryptoKeys::from_key_bytes([9; 32], [8; 32]);
    let wrapped = wrap_key(&owner, &owner);
    let missing_mac = wrapped
        .rsplit_once('|')
        .ok_or_else(|| anyhow::anyhow!("missing test MAC"))?
        .0;
    let wrong_owner = wrap_key(&other, &owner);
    let short = encrypt_bytes_for_test(&[7; 32], owner.enc_key_bytes(), owner.mac_key_bytes());
    let ciphers: Vec<_> = [missing_mac, &wrong_owner, &short, ""]
        .iter()
        .enumerate()
        .map(|(index, key)| {
            json!({
                "id":format!("item-{index}"), "type":2, "key":key,
                "name":encrypt_string_for_test("Readable with owner key", &owner),
                "notes":encrypt_string_for_test("must not print", &owner)
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ciphers":ciphers, "folders":[],
            "profile":{"id":"user","email":"user@example.com","organizations":[]}
        })))
        .mount(&server)
        .await;
    ctx.write_config(&Config {
        server: Some(server.uri()),
        access_token: Some("fixture".to_owned()),
        ..Config::default()
    })?;
    ctx.write_saved_user_keys(&owner)?;
    for index in 0..ciphers.len() {
        ctx.binary()
            .args(["--allow-insecure-http", "--allow-insecure-mac", "get"])
            .arg(format!("item-{index}"))
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("failed to decrypt item key"));
    }
    Ok(())
}

#[tokio::test]
async fn direct_lookup_requires_a_matching_synced_item() -> anyhow::Result<()> {
    let (ctx, server) = fixture().await?;
    for (requested, returned, error) in [
        ("wrong-id", "ordinary-id", "unexpected ID"),
        ("missing-id", "missing-id", "missing from vault sync"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/api/ciphers/{requested}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": returned, "type": 1
            })))
            .mount(&server)
            .await;
        ctx.binary()
            .args(["--allow-insecure-http", "get", requested, "-p"])
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains(error));
    }
    Ok(())
}

#[tokio::test]
async fn noninteractive_access_fails_before_output_or_execution() -> anyhow::Result<()> {
    let (ctx, _server) = fixture().await?;
    for args in [
        &["get", "protected-id", "-p"][..],
        &["get", "ordinary-id", "-p"],
        &["get", "Protected", "--format", "env"],
        &["get", "Protected", "--collection", "collection-1"],
        &["get-uri", "private.example", "-u"],
        &["get", "totp", "protected-id"],
        &["get", "totp", "Protected"],
        &["list", "--json"],
        &["list", "--json", "--type", "login"],
        &["run", "--name", "protected-id", "--", "must-not-run"],
        &["run", "--name", "ordinary-id", "--", "must-not-run"],
        &[
            "run",
            "--name",
            "ordinary-id,Protected",
            "--",
            "must-not-run",
        ],
        &["run", "--collection", "collection-1", "--", "must-not-run"],
        &["run", "--folder", "folder-1", "--", "must-not-run"],
        &["run-uri", "private.example", "--", "must-not-run"],
    ] {
        ctx.binary()
            .env("VAULTWARDEN_PASSWORD", "inherited")
            .arg("--allow-insecure-http")
            .args(args)
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("interactive terminal"));
    }
    let file = ctx.root().join("input.yml");
    let template = "first: ((Ordinary.password))\nsecond: ((protected-id.password))";
    std::fs::write(&file, template)?;
    ctx.binary()
        .args([
            "--allow-insecure-http",
            "interpolate",
            "--skip-missing",
            "--file",
        ])
        .arg(&file)
        .arg("--output")
        .arg(&file)
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("interactive terminal"));
    assert_eq!(std::fs::read_to_string(file)?, template);
    Ok(())
}

#[tokio::test]
async fn selection_does_not_read_protected_values_or_retry_invalid_policies() -> anyhow::Result<()>
{
    let (ctx, _server) = fixture().await?;
    ctx.binary()
        .args([
            "--allow-insecure-http",
            "list",
            "--search",
            "hidden-username",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("No items found"));
    ctx.binary()
        .args([
            "--allow-insecure-http",
            "list",
            "--json",
            "--search",
            "Ordinary",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("ordinary-value"));
    ctx.binary()
        .args(["--allow-insecure-http", "get", "Ordinary", "-p"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("Failed to parse cipher"));
    Ok(())
}
