use super::*;
use crate::config::mock_keyring::{MockKeyring, fail_next_keyring_call, mock_entry};
use tempfile::TempDir;

// Client-secret keyring tests
mod client_secret_tests {
    use super::*;

    #[test]
    fn shared_client_id_cannot_reuse_credentials_on_another_server() -> Result<()> {
        let _mock = MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let mut original = Config {
            server: Some("https://vault.example".into()),
            client_id: Some("shared-id".into()),
            access_token: Some("test-token".into()),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        original.save()?;
        let secret = server_secret_entry("https://vault.example", "shared-id")?;
        secret.set_password("test-secret")?;
        let mut other = Config {
            server: Some("https://other.example".into()),
            client_id: Some("shared-id".into()),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        assert!(other.load_saved_tokens().is_err());
        assert!(!other.is_logged_in());
        assert!(matches!(
            server_secret_entry("https://other.example", "shared-id")?.get_password(),
            Err(KeyringError::NoEntry)
        ));
        original.clear()?;
        assert!(matches!(secret.get_password(), Err(KeyringError::NoEntry)));
        Ok(())
    }

    #[test]
    fn store_and_get_client_secret_round_trip() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        anyhow::Context::context(
            store_client_secret("client-secret-roundtrip", "stored-secret"),
            "storing a client secret should succeed",
        )?;
        assert_eq!(
            get_client_secret("client-secret-roundtrip")
                .context("stored client secret should be retrievable")?,
            "stored-secret"
        );
        Ok(())
    }

    #[test]
    fn get_client_secret_reports_missing_entry() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        let err = anyhow::Context::context(
            get_client_secret("client-secret-absent").err(),
            "missing client secret must be reported",
        )?;
        assert!(
            err.to_string().contains("Client secret not found"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}

mod keyring_delete_tests {
    use super::*;

    #[test]
    fn saved_keys_reject_unbound_and_wrong_vault_records() -> Result<()> {
        let _mock = MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let mut config = Config {
            server: Some("https://vault.example".into()),
            client_id: Some("shared-client".into()),
            encrypted_key: Some("key-1".into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        config.save_keys()?;
        config.crypto_keys = None;
        config.server = Some("https://other.example".into());
        assert!(config.load_saved_keys().is_err());
        assert!(!config.is_unlocked());
        config.server = Some("https://vault.example".into());
        config.encrypted_key = Some("key-2".into());
        assert!(config.load_saved_keys().is_err());
        assert!(!config.is_unlocked());
        let entry = keyring_entry_for_keys("shared-client")?;
        let mut old: SavedKeys = serde_json::from_str(&entry.get_password()?)?;
        old.vault = None;
        entry.set_password(&serde_json::to_string(&old)?)?;
        assert!(config.load_saved_keys().is_err());
        assert!(!config.is_unlocked());
        Ok(())
    }

    #[test]
    fn clear_removes_real_entries_before_forgetting_client_id() -> Result<()> {
        let _mock = MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let id = "cleanup-test";
        let mut config = Config {
            client_id: Some(id.into()),
            server: Some("https://vault.example".into()),
            access_token: Some("token".into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        config.save()?;
        config.save_keys()?;
        let keys = keyring_entry_for_keys(id)?;
        let tokens = keyring_entry_for_tokens(id)?;
        assert!(keys.get_secret().is_ok());
        assert!(tokens.get_secret().is_ok());
        #[cfg(target_os = "macos")]
        let enrollment = {
            config.save_touch_id(b"sealed")?;
            config.delete_saved_keys()?;
            assert_eq!(
                config.touch_id_record()?.as_deref(),
                Some(b"sealed".as_slice())
            );
            assert!(!Config::load_from_dir(temp.path())?.is_unlocked());
            config.save_keys_to_keyring()?;
            config.touch_id_entry()?
        };
        config.clear()?;
        assert!(matches!(keys.get_secret(), Err(KeyringError::NoEntry)));
        assert!(matches!(tokens.get_secret(), Err(KeyringError::NoEntry)));
        #[cfg(target_os = "macos")]
        assert!(matches!(
            enrollment.get_secret(),
            Err(KeyringError::NoEntry)
        ));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn enrollment_rolls_back_if_session_storage_fails() -> Result<()> {
        let _mock = MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let config = Config {
            client_id: Some("enrollment-test".into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        let keys = keyring_entry_for_keys("enrollment-test")?;
        for previous in [None, Some(b"old".as_slice())] {
            if let Some(record) = previous {
                config.save_touch_id(record)?;
            }
            fail_next_keyring_call(&keys)?;
            assert!(config.save_enrollment_and_keys(b"new").is_err());
            assert_eq!(config.touch_id_record()?.as_deref(), previous);
            assert!(matches!(keys.get_secret(), Err(KeyringError::NoEntry)));
            assert!(!config.keys_file_path()?.exists());
        }
        config.save_enrollment_and_keys(b"new")?;
        assert_eq!(
            config.touch_id_record()?.as_deref(),
            Some(b"new".as_slice())
        );
        assert!(keys.get_secret().is_ok());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_biometric_persistence_never_writes_plaintext() -> Result<()> {
        let _mock = MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let id = "test-biometric";
        let config = Config {
            client_id: Some(id.into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Config::default()
        }
        .with_config_dir(temp.path());
        let keys = keyring_entry_for_keys(id)?;
        fail_next_keyring_call(&keys)?;
        assert!(config.save_keys_to_keyring().is_err());
        assert!(!config.keys_file_path()?.exists());
        assert!(matches!(keys.get_secret(), Err(KeyringError::NoEntry)));
        config.save_touch_id(b"sealed")?;
        config.delete_touch_id()?;
        assert!(config.touch_id_record()?.is_none());
        Ok(())
    }

    #[test]
    fn delete_saved_keys_ignores_missing_keyring_entry() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        let config = Config {
            client_id: Some("client-keys-missing".to_string()),
            ..Default::default()
        };

        anyhow::Context::context(
            config.delete_saved_keys(),
            "missing keyring keys should be idempotent",
        )?;
        Ok(())
    }

    #[test]
    fn delete_saved_keys_reports_keyring_delete_failure() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        let entry = mock_entry("client-keys-fail:keys")?;
        anyhow::Context::context(entry.set_password("saved keys"), "unwrap")?;
        fail_next_keyring_call(&entry)?;

        let config = Config {
            client_id: Some("client-keys-fail".to_string()),
            ..Default::default()
        };

        let err = anyhow::Context::context(
            config.delete_saved_keys().err(),
            "keyring delete failure should be reported",
        )?;

        assert!(
            err.to_string()
                .contains("Failed to delete saved vault keys from system keyring"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn delete_saved_tokens_reports_keyring_delete_failure() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        let entry = mock_entry("client-tokens-fail:tokens")?;
        anyhow::Context::context(entry.set_password("saved tokens"), "unwrap")?;
        fail_next_keyring_call(&entry)?;

        let config = Config {
            client_id: Some("client-tokens-fail".to_string()),
            ..Default::default()
        };

        let err = anyhow::Context::context(
            config.delete_saved_tokens().err(),
            "keyring token delete failure should be reported",
        )?;

        assert!(
            err.to_string()
                .contains("Failed to delete saved tokens from system keyring"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn delete_client_secret_ignores_missing_keyring_entry() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;

        anyhow::Context::context(
            delete_client_secret("client-secret-missing"),
            "missing client secret should be idempotent",
        )?;
        Ok(())
    }

    #[test]
    fn delete_client_secret_reports_keyring_delete_failure() -> anyhow::Result<()> {
        let _mock = MockKeyring::install()?;
        let entry = mock_entry("client-secret-fail")?;
        anyhow::Context::context(entry.set_password("client secret"), "unwrap")?;
        fail_next_keyring_call(&entry)?;

        let err = anyhow::Context::context(
            delete_client_secret("client-secret-fail").err(),
            "client secret delete failure should be reported",
        )?;

        assert!(
            err.to_string()
                .contains("Failed to delete client secret from system keyring"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }
}

#[test]
fn test_keys_save_load_roundtrip() -> anyhow::Result<()> {
    let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
    let keys_path = temp_dir.path().join("keys.json");

    let config = Config {
        crypto_keys: Some(CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])),
        ..Default::default()
    };

    // Manually save keys
    let user_keys = config.crypto_keys.as_ref().map(|keys| KeyData {
        enc_key: BASE64.encode(keys.enc_key_bytes()),
        mac_key: BASE64.encode(keys.mac_key_bytes()),
    });

    let saved = SavedKeys {
        vault: None,
        user_keys,
        org_keys: HashMap::new(),
    };
    let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
    anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

    // Load keys back
    let loaded_content = anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
    let loaded_saved: SavedKeys =
        anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

    let keys_data = anyhow::Context::context(loaded_saved.user_keys, "unwrap")?;
    let enc_key = anyhow::Context::context(BASE64.decode(&keys_data.enc_key), "unwrap")?;
    let mac_key = anyhow::Context::context(BASE64.decode(&keys_data.mac_key), "unwrap")?;

    assert_eq!(enc_key, vec![0x42u8; 32]);
    assert_eq!(mac_key, vec![0x43u8; 32]);
    Ok(())
}

#[test]
fn test_org_keys_save_load_roundtrip() -> anyhow::Result<()> {
    let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
    let keys_path = temp_dir.path().join("keys.json");

    let mut config = Config::default();
    config.org_crypto_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        CryptoKeys::from_key_bytes([0x11u8; 32], [0x12u8; 32]),
    );
    config.org_crypto_keys.insert(
        OrgId::new("org-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        CryptoKeys::from_key_bytes([0x21u8; 32], [0x22u8; 32]),
    );

    // Manually save keys
    let org_keys: HashMap<String, KeyData> = config
        .org_crypto_keys
        .iter()
        .map(|(id, keys)| {
            (
                id.to_string(),
                KeyData {
                    enc_key: BASE64.encode(keys.enc_key_bytes()),
                    mac_key: BASE64.encode(keys.mac_key_bytes()),
                },
            )
        })
        .collect();

    let saved = SavedKeys {
        vault: None,
        user_keys: None,
        org_keys,
    };
    let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
    anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

    // Load keys back
    let loaded_content = anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
    let loaded_saved: SavedKeys =
        anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

    assert_eq!(loaded_saved.org_keys.len(), 2);

    let org1_data = &loaded_saved.org_keys["org-1"];
    let org1_enc = anyhow::Context::context(BASE64.decode(&org1_data.enc_key), "unwrap")?;
    assert_eq!(org1_enc, vec![0x11u8; 32]);
    Ok(())
}

#[test]
fn test_load_empty_keys_file() -> anyhow::Result<()> {
    let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
    let keys_path = temp_dir.path().join("keys.json");

    // Write empty saved keys structure
    let saved = SavedKeys::default();
    let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
    anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

    // Load it back
    let loaded_content = anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
    let loaded: SavedKeys =
        anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

    assert!(loaded.user_keys.is_none());
    assert!(loaded.org_keys.is_empty());
    Ok(())
}

#[test]
fn credential_records_fit_windows_and_read_legacy_utf16() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = TempDir::new()?;
    let id = "size-test";
    let mut config = Config {
        client_id: Some(id.into()),
        access_token: Some("a".repeat(1130)),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
        ..Config::default()
    }
    .with_config_dir(temp.path());
    for i in 0..7 {
        let org =
            OrgId::new(format!("11111111-2222-3333-4444-{i:012}")).map_err(anyhow::Error::msg)?;
        config
            .org_crypto_keys
            .insert(org, CryptoKeys::from_key_bytes([3; 32], [4; 32]));
    }
    config.save_tokens()?;
    config.save_keys()?;
    for entry in [keyring_entry_for_tokens(id)?, keyring_entry_for_keys(id)?] {
        let bytes = entry.get_secret()?;
        assert!(bytes.len() <= 2560);
        let wide = std::str::from_utf8(&bytes)?
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        entry.set_secret(&wide)?;
    }
    let mut restored = Config {
        client_id: Some(id.into()),
        ..Config::default()
    }
    .with_config_dir(temp.path());
    restored.load_saved_tokens()?;
    restored.load_saved_keys()?;
    assert_eq!(restored.access_token, config.access_token);
    assert_eq!(restored.org_crypto_keys.len(), 7);
    Ok(())
}

#[test]
fn oversized_credentials_never_fall_back_to_files() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = TempDir::new()?;
    let id = "too-long";
    let config = Config {
        client_id: Some(id.into()),
        access_token: Some("fixture".into()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
        ..Config::default()
    }
    .with_config_dir(temp.path());
    for entry in [keyring_entry_for_tokens(id)?, keyring_entry_for_keys(id)?] {
        entry
            .as_any()
            .downcast_ref::<keyring_core::mock::Cred>()
            .context("mock")?
            .set_error(KeyringError::TooLong("secret".into(), 2560));
    }
    assert!(config.save_tokens().is_err());
    assert!(config.save_keys().is_err());
    assert!(!config.tokens_file_path()?.exists());
    assert!(!config.keys_file_path()?.exists());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn failed_enrollment_rollback_reports_recovery_and_original_error() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let config = Config {
        client_id: Some("rollback-fixture".into()),
        ..Config::default()
    };
    for previous in [None, Some(b"old".as_slice())] {
        if let Some(record) = previous {
            config.save_touch_id(record)?;
        }
        let error = config
            .replace_enrollment(b"new", || {
                fail_next_keyring_call(&config.touch_id_entry()?)?;
                anyhow::bail!("session write failed")
            })
            .err()
            .context("rollback failure was ignored")?;
        assert!(error.to_string().contains("unlock --disable-touch-id"));
        assert_eq!(error.root_cause().to_string(), "session write failed");
        assert_eq!(
            config.touch_id_record()?.as_deref(),
            Some(b"new".as_slice())
        );
        config.delete_touch_id()?;
    }
    Ok(())
}

#[test]
fn legacy_token_cleanup_failure_is_reported() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = TempDir::new()?;
    let config = Config {
        client_id: Some("cleanup".into()),
        access_token: Some("fixture".into()),
        ..Config::default()
    }
    .with_config_dir(temp.path());
    fs::create_dir(config.tokens_file_path()?)?;
    assert!(config.save_tokens().is_err());
    Ok(())
}
