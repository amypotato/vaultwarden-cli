use crate::commands::tests::ENV_LOCK;
use crate::config;
use crate::config::mock_keyring::MockKeyring;
use crate::config::mock_keyring::{fail_next_keyring_call, mock_entry};
use crate::{crypto::CryptoKeys, models::OrgId};
use anyhow::Context;

use super::*;

fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
    Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
}

#[tokio::test]
async fn test_status_when_not_logged_in() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let result = status();
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_status_when_logged_in_locked() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let _mock = MockKeyring::install()?;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-123".to_string()),
        email: Some("user@example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(i64::MAX),
        ..Default::default()
    };
    anyhow::Context::context(config.save(), "unwrap")?;

    let result = status();
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_status_when_logged_in_unlocked() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let _mock = MockKeyring::install()?;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mut config = Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-123".to_string()),
        email: Some("user@example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(i64::MAX),
        ..Default::default()
    };
    config.crypto_keys = Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]));
    anyhow::Context::context(config.save(), "unwrap")?;
    anyhow::Context::context(config.save_keys(), "unwrap")?;

    let result = status();
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_status_token_expired() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(0),
        ..Default::default()
    };
    anyhow::Context::context(config.save(), "unwrap")?;

    let result = status();
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_lock_deletes_saved_keys() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mut config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        ..Default::default()
    };
    config.crypto_keys = Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]));
    anyhow::Context::context(config.save(), "unwrap")?;
    anyhow::Context::context(config.save_keys(), "unwrap")?;

    assert!(Config::keys_path().context("unwrap")?.exists());

    let result = lock();
    assert!(result.is_ok());
    assert!(!Config::keys_path().context("unwrap")?.exists());
    assert!(Config::config_path().context("unwrap")?.exists());
    Ok(())
}

#[tokio::test]
async fn test_lock_reports_keyring_delete_failure() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let _mock = MockKeyring::install()?;
    let entry = mock_entry("client-lock-fail:keys")?;
    anyhow::Context::context(entry.set_password("saved keys"), "unwrap")?;
    fail_next_keyring_call(&entry)?;

    let config = Config {
        client_id: Some("client-lock-fail".to_string()),
        ..Default::default()
    };

    let temp_dir = tempfile::tempdir()?;
    let _dir = set_temp_config_dir(&temp_dir);
    config.save()?;
    let err = anyhow::Context::context(lock().err(), "lock should report keyring delete failure")?;

    assert!(
        err.to_string()
            .contains("Failed to delete saved vault keys from system keyring"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn test_logout_when_not_logged_in() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let result = logout();
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_logout_keeps_config_when_only_server_is_set() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: None,
        ..Default::default()
    };
    anyhow::Context::context(config.save(), "unwrap")?;

    let session = anyhow::Context::context(logout(), "unwrap")?;
    assert_eq!(
        session.config.server,
        Some("https://vault.example.com".to_string())
    );
    Ok(())
}

#[tokio::test]
async fn test_logout_clears_config_and_keys() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let _mock = MockKeyring::install()?;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let mut config = Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-123".to_string()),
        email: Some("user@example.com".to_string()),
        access_token: Some("token".to_string()),
        refresh_token: Some("refresh".to_string()),
        token_expiry: Some(1_234_567_890),
        encrypted_key: Some("enc-key".to_string()),
        encrypted_private_key: Some("priv-key".to_string()),
        ..Default::default()
    };
    config.org_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        "key".to_string(),
    );
    config.crypto_keys = Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]));
    anyhow::Context::context(config.save(), "unwrap")?;
    anyhow::Context::context(config.save_keys(), "unwrap")?;

    logout()?;

    let loaded = anyhow::Context::context(Config::load(), "unwrap")?;
    assert!(loaded.server.is_none());
    assert!(loaded.client_id.is_none());
    assert!(loaded.email.is_none());
    assert!(loaded.access_token.is_none());
    assert!(loaded.refresh_token.is_none());
    assert!(loaded.token_expiry.is_none());
    assert!(loaded.crypto_keys.is_none());
    assert!(loaded.encrypted_key.is_none());
    assert!(loaded.encrypted_private_key.is_none());
    assert!(loaded.org_keys.is_empty());
    assert!(loaded.org_crypto_keys.is_empty());
    assert!(!Config::keys_path().context("unwrap")?.exists());
    Ok(())
}

#[tokio::test]
async fn test_logout_reports_client_secret_delete_failure() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let _mock = MockKeyring::install()?;
    let entry = mock_entry("client-logout-fail")?;
    anyhow::Context::context(entry.set_password("client secret"), "unwrap")?;
    fail_next_keyring_call(&entry)?;

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-logout-fail".to_string()),
        access_token: Some("token".to_string()),
        ..Default::default()
    };

    let temp_dir = tempfile::tempdir()?;
    let _dir = set_temp_config_dir(&temp_dir);
    config.save()?;
    let err = anyhow::Context::context(
        logout().err(),
        "logout should report client secret delete failure",
    )?;

    assert!(
        err.to_string()
            .contains("Failed to delete client secret from system keyring"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn async_cleanup_waits_for_a_pending_writer() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let _dir = set_temp_config_dir(&temp);
    let config = Config {
        server: Some("https://vault.example".into()),
        access_token: Some("fixture".into()),
        ..Config::default()
    };
    config.save()?;
    let writer = SessionStore::acquire(&config).await?;
    let (result, ()) = tokio::join!(biased; lock_async(), async {
        assert!(lock().is_err());
        drop(writer);
    });
    let locked = result?;
    assert!(locked.is_logged_in());
    assert!(!logout_async().await?.is_logged_in());
    Ok(())
}

#[test]
fn refresh_revokes_active_keys_and_enrollment_on_vault_changes() -> Result<()> {
    use crate::api::HttpPolicy;
    use crate::commands::ensure_valid_token;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    let _mock = MockKeyring::install()?;
    tokio_test::block_on(async {
        for changed in [
            serde_json::json!({"Key": "different"}),
            serde_json::json!({"KdfIterations": 800_000}),
            serde_json::json!({"Kdf": 1}),
        ] {
            let temp = tempfile::tempdir()?;
            let server = MockServer::start().await;
            let mut response = serde_json::json!({
                "access_token": "replacement", "expires_in": 3600, "token_type": "Bearer"
            });
            response
                .as_object_mut()
                .context("response")?
                .extend(changed.as_object().context("change")?.clone());
            Mock::given(path("/identity/connect/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(response))
                .expect(1)
                .mount(&server)
                .await;
            let mut config = Config {
                server: Some(server.uri()),
                client_id: Some("rotation".into()),
                access_token: Some("expired".into()),
                refresh_token: Some("fixture".into()),
                token_expiry: Some(0),
                encrypted_key: Some("original".into()),
                crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
                ..Config::default()
            }
            .with_config_dir(temp.path());
            config.save()?;
            config.save_keys()?;
            #[cfg(target_os = "macos")]
            config.save_touch_id(b"sealed")?;
            let err = ensure_valid_token(&mut config, HttpPolicy::AllowInsecure)
                .await
                .err()
                .context("refresh unexpectedly succeeded")?;
            assert!(err.to_string().contains("changed"), "{err:#}");
            let current = Config::load_from_dir(temp.path())?;
            assert!(!current.is_logged_in());
            assert!(!current.is_unlocked());
            #[cfg(target_os = "macos")]
            assert!(config.touch_id_record()?.is_none());
            assert!(matches!(
                mock_entry("rotation:keys")?.get_secret(),
                Err(keyring_core::Error::NoEntry)
            ));
        }
        Ok(())
    })
}

#[test]
fn sync_rejects_rotated_keys_without_revoking_a_replacement_login() -> Result<()> {
    use crate::{api::HttpPolicy, commands::load_api_context};
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    let _mock = MockKeyring::install()?;
    tokio_test::block_on(async {
        let temp = tempfile::tempdir()?;
        let _dir = set_temp_config_dir(&temp);
        let server = MockServer::start().await;
        Mock::given(path("/api/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Ciphers": [], "Folders": [],
                "Profile": {"Id": "user", "Email": "user@example.com", "Key": "rotated"}
            })))
            .expect(2)
            .mount(&server)
            .await;
        let mut config = Config {
            server: Some(server.uri()),
            client_id: Some("sync".into()),
            access_token: Some("valid".into()),
            encrypted_key: Some("original".into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Config::default()
        };
        config.save()?;
        config.save_keys()?;
        let ctx = load_api_context(HttpPolicy::AllowInsecure).await?;
        #[cfg(target_os = "macos")]
        config.save_touch_id(b"sealed")?;
        assert!(ctx.sync().await.is_err());
        assert!(!Config::load()?.is_logged_in());
        #[cfg(target_os = "macos")]
        assert!(config.touch_id_record()?.is_none());

        config.encrypted_key = Some("rotated".into());
        config.save()?;
        config.save_keys()?;
        assert!(ctx.sync().await.is_err());
        Config::load_session()?.require_unlocked()?;
        Ok(())
    })
}

#[test]
fn token_expiry_message_reports_hours_and_minutes() {
    assert_eq!(
        token_expiry_message(4_725, 1_000),
        "Token expires in: 1h 2m"
    );
}

#[test]
fn token_expiry_message_reports_expired_at_equal_timestamp() {
    assert_eq!(
        token_expiry_message(1_000, 1_000),
        "Token: Expired (will refresh on next request)"
    );
}

#[test]
fn token_expiry_message_reports_expired_before_now() {
    assert_eq!(
        token_expiry_message(999, 1_000),
        "Token: Expired (will refresh on next request)"
    );
}
