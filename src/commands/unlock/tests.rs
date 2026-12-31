use crate::commands::tests::ENV_LOCK;
#[cfg(target_os = "macos")]
use crate::config::mock_keyring::MockKeyring;
use crate::{config, crypto::KdfIterations, models::OrgId};

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rsa::pkcs8::EncodePrivateKey;
use rsa::{Oaep, PrivateKey, PublicKey};
use sha2::Sha256;

fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
    Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
}

pub(in crate::commands) fn encrypt_symmetric_key_for_test(
    symmetric_key: &[u8],
    password: &str,
    email: &str,
    iterations: u32,
) -> anyhow::Result<String> {
    use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
    use cbc::Encryptor;
    use hmac::{Hmac, KeyInit, Mac};

    type Aes256CbcEnc = Encryptor<aes::Aes256>;

    let master_key = MasterKey::derive(
        password,
        email,
        anyhow::Context::context(KdfIterations::new(iterations), "non-zero iterations")?,
    );
    let stretched = anyhow::Context::context(master_key.stretch(), "unwrap")?;

    let iv: Vec<u8> = (64u8..80).collect();
    let mut buf = symmetric_key.to_vec();
    let msg_len = buf.len();
    buf.resize(msg_len + 16, 0);

    let ciphertext = anyhow::Context::context(
        anyhow::Context::context(
            Aes256CbcEnc::new_from_slices(stretched.enc_key(), &iv),
            "unwrap",
        )?
        .encrypt_padded::<Pkcs7>(&mut buf, msg_len),
        "unwrap",
    )?
    .to_vec();

    let mut hmac = anyhow::Context::context(
        Hmac::<Sha256>::new_from_slice(stretched.mac_key()),
        "unwrap",
    )?;
    hmac.update(&iv);
    hmac.update(&ciphertext);
    let mac = hmac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        BASE64.encode(&iv),
        BASE64.encode(&ciphertext),
        BASE64.encode(mac)
    ))
}

fn encrypt_bytes_for_test(
    plaintext: &[u8],
    enc_key: &[u8],
    mac_key: &[u8],
) -> anyhow::Result<String> {
    use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
    use cbc::Encryptor;
    use hmac::{Hmac, KeyInit, Mac};

    type Aes256CbcEnc = Encryptor<aes::Aes256>;

    let iv: Vec<u8> = (64u8..80).collect();
    let mut buf = plaintext.to_vec();
    let msg_len = buf.len();
    buf.resize(msg_len + 16, 0);

    let ciphertext = anyhow::Context::context(
        anyhow::Context::context(Aes256CbcEnc::new_from_slices(enc_key, &iv), "unwrap")?
            .encrypt_padded::<Pkcs7>(&mut buf, msg_len),
        "unwrap",
    )?
    .to_vec();

    let mut hmac = anyhow::Context::context(Hmac::<Sha256>::new_from_slice(mac_key), "unwrap")?;
    hmac.update(&iv);
    hmac.update(&ciphertext);
    let mac = hmac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        BASE64.encode(&iv),
        BASE64.encode(&ciphertext),
        BASE64.encode(mac)
    ))
}

#[tokio::test]
async fn test_unlock_fails_when_not_logged_in() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let result = unlock(Some("password".to_string()), &CommandOptions::default()).await;
    assert!(result.is_err());
    assert!(
        result
            .err()
            .context("expected error")?
            .to_string()
            .contains("Not logged in")
    );
    Ok(())
}

#[tokio::test]
async fn test_unlock_with_password_argument() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
    let mut symmetric_key = Vec::with_capacity(64);
    symmetric_key.extend_from_slice(keys.enc_key_bytes());
    symmetric_key.extend_from_slice(keys.mac_key_bytes());

    let encrypted_key = encrypt_symmetric_key_for_test(
        &symmetric_key,
        "master-password",
        "user@example.com",
        100_000,
    )?;

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(i64::MAX),
        email: Some("user@example.com".to_string()),
        encrypted_key: Some(encrypted_key),
        kdf_iterations: KdfIterations::new(100_000),
        ..Default::default()
    };
    anyhow::Context::context(config.save(), "unwrap")?;

    let result = unlock(
        Some("master-password".to_string()),
        &CommandOptions::default(),
    )
    .await;
    assert!(result.is_ok());

    let loaded = anyhow::Context::context(Config::load(), "unwrap")?;
    assert!(loaded.is_unlocked());
    assert!(Config::keys_path().context("unwrap")?.exists());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn corrupt_enrollment_allows_password_recovery_without_replacement() -> Result<()> {
    let _guard = tokio_test::block_on(ENV_LOCK.lock());
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = set_temp_config_dir(&temp);
    let email = "test@example.com";
    let config = Config {
        server: Some("https://vault.example".into()),
        access_token: Some("token".into()),
        client_id: Some("recovery-test".into()),
        email: Some(email.into()),
        encrypted_key: Some(encrypt_symmetric_key_for_test(
            &[7; 64],
            "test-password",
            email,
            1000,
        )?),
        kdf_iterations: KdfIterations::new(1000),
        ..Config::default()
    };
    config.save()?;
    config.save_touch_id(b"broken")?;
    let opts = CommandOptions::default();
    let denied = tokio_test::block_on(unlock_with_method(UnlockMethod::TouchId, &opts));
    assert!(
        denied
            .err()
            .context("unexpected unlock")?
            .to_string()
            .contains("--password-prompt")
    );
    assert!(!Config::load()?.is_unlocked());
    tokio_test::block_on(unlock(Some("test-password".into()), &opts))?;
    assert!(Config::load()?.is_unlocked());
    assert_eq!(
        config.touch_id_record()?.as_deref(),
        Some(b"broken".as_slice())
    );
    assert!(!Config::keys_path()?.exists());
    Ok(())
}

#[tokio::test]
async fn test_unlock_fails_with_wrong_password() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
    let mut symmetric_key = Vec::with_capacity(64);
    symmetric_key.extend_from_slice(keys.enc_key_bytes());
    symmetric_key.extend_from_slice(keys.mac_key_bytes());

    let encrypted_key = encrypt_symmetric_key_for_test(
        &symmetric_key,
        "master-password",
        "user@example.com",
        100_000,
    )?;

    let config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(i64::MAX),
        email: Some("user@example.com".to_string()),
        encrypted_key: Some(encrypted_key),
        kdf_iterations: KdfIterations::new(100_000),
        ..Default::default()
    };
    anyhow::Context::context(config.save(), "unwrap")?;

    let result = unlock(
        Some("wrong-password".to_string()),
        &CommandOptions::default(),
    )
    .await;
    assert!(result.is_err());
    assert!(
        result
            .err()
            .context("expected error")?
            .to_string()
            .contains("Failed to decrypt vault key")
    );
    Ok(())
}

#[tokio::test]
async fn test_unlock_decrypts_org_keys() -> anyhow::Result<()> {
    let _guard = ENV_LOCK.lock().await;
    let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
    let _config_dir_override = set_temp_config_dir(&temp_dir);

    let user_keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
    let mut symmetric_key = Vec::with_capacity(64);
    symmetric_key.extend_from_slice(user_keys.enc_key_bytes());
    symmetric_key.extend_from_slice(user_keys.mac_key_bytes());

    let encrypted_key = encrypt_symmetric_key_for_test(
        &symmetric_key,
        "master-password",
        "user@example.com",
        100_000,
    )?;

    // Generate RSA key pair
    let mut rng = rand::rng();
    let private_key = anyhow::Context::context(PrivateKey::new(&mut rng, 2048), "unwrap")?;
    let public_key = PublicKey::from(&private_key);
    let der = anyhow::Context::context(private_key.to_pkcs8_der(), "unwrap")?
        .as_bytes()
        .to_vec();

    let encrypted_private_key =
        encrypt_bytes_for_test(&der, user_keys.enc_key_bytes(), user_keys.mac_key_bytes())?;

    // Encrypt org symmetric key with RSA
    let org_symmetric_key: Vec<u8> = (0..64).collect();
    let padding = Oaep::<Sha256>::new();
    let encrypted_org_key = anyhow::Context::context(
        public_key.encrypt(&mut rng, padding, &org_symmetric_key),
        "unwrap",
    )?;
    let encrypted_org_key_str = format!("6.{}", BASE64.encode(&encrypted_org_key));

    let mut config = Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        token_expiry: Some(i64::MAX),
        email: Some("user@example.com".to_string()),
        encrypted_key: Some(encrypted_key),
        encrypted_private_key: Some(encrypted_private_key),
        kdf_iterations: KdfIterations::new(100_000),
        ..Default::default()
    };
    config.org_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        encrypted_org_key_str,
    );
    anyhow::Context::context(config.save(), "unwrap")?;

    let result = unlock(
        Some("master-password".to_string()),
        &CommandOptions::default(),
    )
    .await;
    assert!(result.is_ok());

    let loaded = anyhow::Context::context(Config::load(), "unwrap")?;
    assert!(loaded.is_unlocked());
    let org_keys =
        anyhow::Context::context(loaded.org_crypto_keys.get("org-1"), "org key present")?;
    assert_eq!(*org_keys.enc_key_bytes(), org_symmetric_key[0..32]);
    assert_eq!(*org_keys.mac_key_bytes(), org_symmetric_key[32..64]);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn automatic_unlock_only_falls_back_when_unenrolled() -> Result<()> {
    for prompt in [Prompt::Interactive, Prompt::Redirected] {
        assert!(matches!(
            resolve_enrollment(None, prompt)?,
            ResolvedUnlock::Password(None)
        ));
    }
    assert!(resolve_enrollment(None, Prompt::Explicit).is_err());
    let record = || Some(b"enrolled".to_vec());
    assert!(resolve_enrollment(record(), Prompt::Redirected).is_err());
    for prompt in [Prompt::Explicit, Prompt::Interactive] {
        let method = resolve_enrollment(record(), prompt)?;
        assert!(matches!(&method, ResolvedUnlock::TouchId(bytes) if bytes == b"enrolled"));
        // A bad enrollment must return an error without trying the password path.
        let error = method
            .authenticate(&Config::default())
            .err()
            .context("unexpected fallback")?;
        assert!(error.to_string().contains("Missing encrypted vault key"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn explicit_password_modes_do_not_read_enrollment() -> Result<()> {
    use crate::config::mock_keyring::fail_next_keyring_call;
    let _mock = MockKeyring::install()?;
    let config = Config {
        client_id: Some("skip-lookup".into()),
        ..Config::default()
    };
    let entry = keyring_core::Entry::new("vaultwarden-cli.touch-id", "skip-lookup")?;
    fail_next_keyring_call(&entry)?;
    assert!(matches!(
        UnlockMethod::PasswordPrompt.resolve(&config)?,
        ResolvedUnlock::Password(None)
    ));
    assert!(matches!(
        UnlockMethod::Auto(Some(Zeroizing::new("fixture".into()))).resolve(&config)?,
        ResolvedUnlock::Password(Some(_))
    ));
    assert!(UnlockMethod::Auto(None).resolve(&config).is_err());
    Ok(())
}

#[test]
fn unlock_success_message_counts_org_keys() {
    assert_eq!(
        unlock_success_message(1),
        "Vault unlocked successfully! (1 organization keys decrypted)"
    );
}

#[test]
fn unlock_success_message_without_org_keys() {
    assert_eq!(unlock_success_message(0), "Vault unlocked successfully!");
}
