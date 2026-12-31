use crate::commands::tests::ENV_LOCK;
use crate::config::Config;
use crate::config::mock_keyring::MockKeyring;
use crate::{api::HttpPolicy, commands::PlaintextJsonPolicy};

use super::*;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
    Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
}

async fn mount_reachable_server(mock_server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(mock_server)
        .await;
}

async fn mount_login_token_response(mock_server: &MockServer, expires_in: i64) {
    let token_response = serde_json::json!({
        "access_token": "access-123",
        "expires_in": expires_in,
        "token_type": "Bearer",
        "refresh_token": "refresh-123",
        "scope": "api",
        "key": "2.encrypted-key",
        "privateKey": "2.encrypted-private-key",
        "kdf": 0,
        "kdfIterations": 600_000
    });

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_id=test-client"))
        .and(body_string_contains("client_secret=test-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&token_response))
        .expect(1)
        .mount(mock_server)
        .await;
}

#[test]
fn test_login_success_with_provided_credentials() -> Result<()> {
    let _guard = tokio_test::block_on(ENV_LOCK.lock());
    let _mock = MockKeyring::install()?;
    tokio_test::block_on(login_with_provided_credentials())
}

async fn login_with_provided_credentials() -> Result<()> {
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;

    mount_reachable_server(&mock_server).await;
    mount_login_token_response(&mock_server, 3600).await;

    let sync_response = serde_json::json!({
        "ciphers": [],
        "folders": [],
        "collections": [],
        "profile": {
            "id": "user-1",
            "email": "user@example.com",
            "name": "Test User",
            "privateKey": "2.encrypted-private-key",
            "organizations": [
                {
                    "id": "org-1",
                    "name": "Engineering",
                    "key": "2.org-key"
                }
            ]
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let before_login = anyhow::Context::context(unix_now(), "unwrap")?;
    let result = login(
        Some(mock_server.uri()),
        Some("test-client".to_string()),
        Some("test-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            allow_plaintext_json: PlaintextJsonPolicy::Allow,
            ..Default::default()
        },
    )
    .await;

    assert!(result.is_ok());

    let config = anyhow::Context::context(Config::load(), "unwrap")?;
    assert_eq!(config.server, Some(mock_server.uri()));
    assert_eq!(config.client_id, Some("test-client".to_string()));
    assert_eq!(config.access_token, Some("access-123".to_string()));
    assert_eq!(config.refresh_token, Some("refresh-123".to_string()));
    assert_eq!(config.email, Some("user@example.com".to_string()));
    assert_eq!(config.encrypted_key, Some("2.encrypted-key".to_string()));
    assert_eq!(
        config.encrypted_private_key,
        Some("2.encrypted-private-key".to_string())
    );
    assert_eq!(config.kdf_iterations.map(KdfIterations::get), Some(600_000));
    assert_eq!(config.org_keys.get("org-1"), Some(&"2.org-key".to_string()));
    let token_expiry = anyhow::Context::context(config.token_expiry, "unwrap")?;
    assert!(token_expiry >= before_login + 3600);
    assert!(token_expiry <= unix_now().context("unwrap")? + 3600);
    Ok(())
}

#[tokio::test]
async fn test_login_sync_failure_does_not_persist_logged_in_session() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;

    mount_reachable_server(&mock_server).await;
    mount_login_token_response(&mock_server, 3600).await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(500).set_body_string("sync failed"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = login(
        Some(mock_server.uri()),
        Some("test-client".to_string()),
        Some("test-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            allow_plaintext_json: PlaintextJsonPolicy::Allow,
            ..Default::default()
        },
    )
    .await;

    assert!(result.is_err());

    let config = anyhow::Context::context(Config::load(), "unwrap")?;
    assert!(!config.is_logged_in());
    assert!(config.server.is_none());
    assert!(config.client_id.is_none());
    assert!(config.access_token.is_none());
    assert!(config.refresh_token.is_none());
    assert!(config.token_expiry.is_none());
    assert!(config.email.is_none());
    assert!(config.encrypted_key.is_none());
    assert!(config.encrypted_private_key.is_none());
    assert!(config.org_keys.is_empty());
    assert!(!Config::tokens_path().context("unwrap")?.exists());
    Ok(())
}

async fn assert_login_rejects_invalid_expires_in(expires_in: i64) -> anyhow::Result<()> {
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;
    mount_reachable_server(&mock_server).await;
    mount_login_token_response(&mock_server, expires_in).await;

    let result = login(
        Some(mock_server.uri()),
        Some("test-client".to_string()),
        Some("test-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            allow_plaintext_json: PlaintextJsonPolicy::Allow,
            ..Default::default()
        },
    )
    .await;

    assert!(result.is_err());
    assert_eq!(
        result.err().context("expected error")?.to_string(),
        "Server returned invalid token lifetime: expires_in must be positive"
    );

    let config = anyhow::Context::context(Config::load(), "unwrap")?;
    assert!(config.access_token.is_none());
    assert!(config.refresh_token.is_none());
    assert!(config.token_expiry.is_none());
    Ok(())
}

#[tokio::test]
async fn test_login_rejects_zero_expires_in() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    assert_login_rejects_invalid_expires_in(0).await?;
    Ok(())
}

#[tokio::test]
async fn test_login_rejects_negative_expires_in() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    assert_login_rejects_invalid_expires_in(-60).await?;
    Ok(())
}

#[tokio::test]
async fn test_login_fails_when_server_unreachable() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = login(
        Some(mock_server.uri()),
        Some("test-client".to_string()),
        Some("test-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            allow_plaintext_json: PlaintextJsonPolicy::Allow,
            ..Default::default()
        },
    )
    .await;

    assert!(result.is_err());
    assert!(
        result
            .err()
            .context("expected error")?
            .to_string()
            .contains("Server is not reachable")
    );
    Ok(())
}

#[tokio::test]
async fn test_login_fails_on_invalid_credentials() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(401).set_body_string("{\"error\":\"invalid_client\"}"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = login(
        Some(mock_server.uri()),
        Some("test-client".to_string()),
        Some("bad-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            ..Default::default()
        },
    )
    .await;

    assert!(result.is_err());
    Ok(())
}

#[test]
fn test_login_uses_existing_config_server_and_client_id() -> Result<()> {
    let _guard = tokio_test::block_on(ENV_LOCK.lock());
    let _mock = MockKeyring::install()?;
    tokio_test::block_on(login_with_missing_tokens())
}

async fn login_with_missing_tokens() -> Result<()> {
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mock_server = MockServer::start().await;

    let existing = Config {
        server: Some(mock_server.uri()),
        client_id: Some("existing-client".to_string()),
        ..Default::default()
    };
    anyhow::Context::context(existing.save(), "unwrap")?;

    #[cfg(target_os = "macos")]
    let keys = {
        let entry = keyring_core::Entry::new("vaultwarden-cli", "existing-client:keys")?;
        entry.set_password("stale keys")?;
        entry
    };
    #[cfg(target_os = "macos")]
    existing.save_touch_id(b"stale enrollment")?;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let token_response = serde_json::json!({
        "access_token": "access-123",
        "expires_in": 3600,
        "token_type": "Bearer",
        "key": "2.encrypted-key",
        "kdfIterations": 600_000
    });

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("client_id=existing-client"))
        .and(body_string_contains("client_secret=new-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&token_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let sync_response = serde_json::json!({
        "ciphers": [],
        "folders": [],
        "collections": [],
        "profile": {
            "id": "user-1",
            "email": "user@example.com",
            "organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let result = login(
        None,
        None,
        Some("new-secret".to_string()),
        &CommandOptions {
            allow_insecure_http: HttpPolicy::AllowInsecure,
            ..Default::default()
        },
    )
    .await;

    result?;
    #[cfg(target_os = "macos")]
    assert!(matches!(
        keys.get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
    #[cfg(target_os = "macos")]
    assert!(existing.touch_id_record()?.is_none());

    let config = anyhow::Context::context(Config::load(), "unwrap")?;
    assert_eq!(config.server, Some(mock_server.uri()));
    assert_eq!(config.client_id, Some("existing-client".to_string()));
    assert_eq!(config.access_token, Some("access-123".to_string()));
    Ok(())
}

#[test]
fn login_accepts_profile_key_and_rejects_conflicting_keys() -> Result<()> {
    let key = Some("fixture".to_owned());
    assert_eq!(login_key(None, key.clone())?, key);
    assert_eq!(login_key(key.clone(), None)?, key);
    assert_eq!(login_key(key.clone(), key.clone())?, key);
    assert!(login_key(key, Some("different".to_owned())).is_err());
    Ok(())
}

#[test]
fn login_never_defaults_explicit_unsupported_or_invalid_kdf_settings() -> Result<()> {
    let mut response: TokenResponse = serde_json::from_value(serde_json::json!({
        "access_token": "fixture", "expires_in": 3600, "token_type": "Bearer"
    }))?;
    assert_eq!(login_iterations(&response)?, None);
    response.kdf_iterations = Some(0);
    assert!(login_iterations(&response).is_err());
    response.kdf_iterations = Some(3);
    response.kdf = Some(KdfType::Argon2id);
    assert!(login_iterations(&response).is_err());
    Ok(())
}

#[test]
fn login_org_summary_reports_one_org() {
    assert_eq!(
        login_org_summary(1),
        Some("Found 1 organization(s).".to_string())
    );
}

#[test]
fn login_org_summary_is_silent_without_orgs() {
    assert_eq!(login_org_summary(0), None);
}
