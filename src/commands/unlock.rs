//! Authenticate without holding a session lock. Only the final, revalidated
//! step can write credentials or report a successful unlock.
use super::{CommandOptions, ensure_valid_token, unlock_success_message};
use crate::config::{Config, KeyPersistenceOutcome, LoggedInUnlocked, Session, SessionStore};
use crate::crypto::{CryptoKeys, MasterKey};
use anyhow::{Context, Result, ensure};
#[cfg(target_os = "macos")]
use std::io::IsTerminal;
use std::io::{self, Write};
use zeroize::Zeroizing;

/// Unlock the vault with a supplied password or the interactive default.
///
/// # Errors
///
/// Returns an error if the session is not logged in, the token is invalid,
/// the key cannot be derived or decrypted, or the keys cannot be persisted.
pub async fn unlock(
    password: Option<String>,
    opts: &CommandOptions,
) -> Result<Session<LoggedInUnlocked>> {
    unlock_with_method(UnlockMethod::Auto(password.map(Zeroizing::new)), opts).await
}

/// How to obtain the vault key. An explicit password takes priority over
/// automatic biometric unlock so existing automation stays noninteractive.
pub enum UnlockMethod {
    Auto(Option<Zeroizing<String>>),
    PasswordPrompt,
    EnableTouchId(Option<Zeroizing<String>>),
    TouchId,
}

/// Remove the current enrollment without opening the vault or requiring a valid token.
///
/// # Errors
/// Returns an error if the platform is unsupported or Keychain deletion fails.
pub fn disable_touch_id() -> Result<()> {
    #[cfg(target_os = "macos")]
    return finish_disable(&SessionStore::for_sync_call(&Config::default())?);
    #[cfg(not(target_os = "macos"))]
    anyhow::bail!("Touch ID requires macOS");
}

/// Wait asynchronously for session writes before removing the enrollment.
///
/// # Errors
/// Returns an error if the platform is unsupported or removal fails.
pub async fn disable_touch_id_async() -> Result<()> {
    #[cfg(target_os = "macos")]
    return finish_disable(&SessionStore::acquire(&Config::default()).await?);
    #[cfg(not(target_os = "macos"))]
    std::future::ready(disable_touch_id()).await
}

#[cfg(target_os = "macos")]
fn finish_disable(store: &SessionStore) -> Result<()> {
    store.disable_touch_id()?;
    println!("Touch ID disabled.");
    Ok(())
}

/// Validate the token before requesting a password or Touch ID.
///
/// # Errors
/// Returns an error on authentication failure or if the session cannot be persisted.
pub async fn unlock_with_method(
    method: UnlockMethod,
    opts: &CommandOptions,
) -> Result<Session<LoggedInUnlocked>> {
    let session = Config::load_auth_session()?;
    let locked = session.require_logged_in()?;
    let mut config = locked.config;

    ensure_valid_token(&mut config, opts.allow_insecure_http).await?;

    let (config, source) = tokio::task::spawn_blocking(move || authenticate(config, method))
        .await
        .context("Vault authentication task failed")??;
    commit_unlock(config, source).await
}

enum KeySource {
    Password,
    #[cfg(target_os = "macos")]
    Enrollment(Vec<u8>),
    #[cfg(target_os = "macos")]
    TouchId(Vec<u8>),
}

fn authenticate(mut config: Config, method: UnlockMethod) -> Result<(Config, KeySource)> {
    let (keys, source) = match method {
        UnlockMethod::PasswordPrompt => (password_unlock(&config, None)?, KeySource::Password),
        #[cfg(not(target_os = "macos"))]
        UnlockMethod::Auto(password) => (password_unlock(&config, password)?, KeySource::Password),
        #[cfg(target_os = "macos")]
        UnlockMethod::Auto(Some(password)) => (
            password_unlock(&config, Some(password))?,
            KeySource::Password,
        ),
        #[cfg(not(target_os = "macos"))]
        UnlockMethod::EnableTouchId(_) | UnlockMethod::TouchId => {
            anyhow::bail!("Touch ID requires macOS")
        }
        #[cfg(target_os = "macos")]
        UnlockMethod::EnableTouchId(password) => {
            let keys = password_unlock(&config, password)?;
            let record = crate::touch_id::enroll(&config, &keys)?;
            (keys, KeySource::Enrollment(record))
        }
        #[cfg(target_os = "macos")]
        UnlockMethod::Auto(None) | UnlockMethod::TouchId => {
            let prompt = if matches!(method, UnlockMethod::TouchId) {
                Prompt::Explicit
            } else if io::stdin().is_terminal() {
                Prompt::Interactive
            } else {
                Prompt::Redirected
            };
            open_enrollment(config.touch_id_record()?, prompt, |record| {
                crate::touch_id::unlock(&config, record)
            })?
            .map_or_else(
                || password_unlock(&config, None).map(|keys| (keys, KeySource::Password)),
                Ok,
            )?
        }
    };
    install_vault_keys(&mut config, keys);
    Ok((config, source))
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
enum Prompt {
    Explicit,
    Interactive,
    Redirected,
}

// Only an absent enrollment in automatic mode permits a password fallback.
#[cfg(target_os = "macos")]
fn open_enrollment(
    record: Option<Vec<u8>>,
    prompt: Prompt,
    open: impl FnOnce(&[u8]) -> Result<CryptoKeys>,
) -> Result<Option<(CryptoKeys, KeySource)>> {
    let Some(record) = record else {
        ensure!(
            !matches!(prompt, Prompt::Explicit),
            "Touch ID is not enabled. Run 'unlock --enable-touch-id' first."
        );
        return Ok(None);
    };
    ensure!(
        !matches!(prompt, Prompt::Redirected),
        "Touch ID needs an interactive terminal. Use --touch-id to explicitly request a prompt."
    );
    Ok(Some((open(&record)?, KeySource::TouchId(record))))
}

async fn commit_unlock(config: Config, source: KeySource) -> Result<Session<LoggedInUnlocked>> {
    let guard = guard_unlock(&config).await?;
    #[cfg(target_os = "macos")]
    let mut config = config;
    match source {
        KeySource::Password => ensure!(
            config.save_keys()? != KeyPersistenceOutcome::NotPersisted,
            "Vault keys were not persisted. Unlock cannot create a reusable unlocked session \
             because the system keyring is unavailable and VAULTWARDEN_ALLOW_INSECURE_KEY_FILE \
             is not set."
        ),
        #[cfg(target_os = "macos")]
        KeySource::Enrollment(record) => {
            config.session_revision = guard.invalidate()?;
            config.save_enrollment_and_keys(&record)?;
            println!("Touch ID enabled.");
        }
        #[cfg(target_os = "macos")]
        KeySource::TouchId(record) => {
            ensure!(
                config.touch_id_record()?.as_ref() == Some(&record),
                "Touch ID enrollment changed during unlock"
            );
            config.save_keys_to_keyring()?;
        }
    }
    drop(guard);
    println!("{}", unlock_success_message(config.org_crypto_keys.len()));
    Ok(Session {
        config,
        _state: std::marker::PhantomData,
    })
}

// Do not block lock/logout while the user is at a prompt. Recheck the
// account under the same file lock as login, logout and token refresh.
async fn guard_unlock(config: &Config) -> Result<SessionStore> {
    let guard = SessionStore::acquire(config).await?;
    let current = guard.current_login(config)?;
    anyhow::ensure!(
        current.access_token == config.access_token,
        "Token changed during unlock. Please try again."
    );
    Ok(guard)
}

fn password_unlock(config: &Config, password: Option<Zeroizing<String>>) -> Result<CryptoKeys> {
    let email = config
        .email
        .as_ref()
        .context("Email not found. Please login again.")?;
    let encrypted_key = config
        .encrypted_key
        .as_ref()
        .context("Encrypted key not found. Please login again.")?;
    // Get password - either from argument or prompt
    let password = if let Some(p) = password {
        p
    } else {
        print!("Master password: ");
        io::stdout().flush()?;
        Zeroizing::new(rpassword::read_password()?)
    };

    println!("Deriving key...");

    // Derive master key from password and email. Bitwarden clients treat
    // absent iterations as the standard 600_000 default.
    let iterations = config.kdf_iterations.unwrap_or_default();
    let master_key = MasterKey::derive(&password, email, iterations);

    // Decrypt the symmetric key
    master_key
        .decrypt_symmetric_key(encrypted_key)
        .context("Failed to decrypt vault key. Check your master password.")
}

fn install_vault_keys(config: &mut Config, crypto_keys: CryptoKeys) {
    config.org_crypto_keys.clear();
    // Decrypt organization keys if present
    if let Some(encrypted_private_key) = &config.encrypted_private_key {
        println!("Decrypting organization keys...");

        // Decrypt RSA private key
        match crypto_keys.decrypt_private_key(encrypted_private_key) {
            Ok(private_key) => {
                // Decrypt each organization's key
                for (org_id, encrypted_org_key) in &config.org_keys {
                    match CryptoKeys::decrypt_org_key(encrypted_org_key, &private_key) {
                        Ok(org_keys) => {
                            config.org_crypto_keys.insert(org_id.clone(), org_keys);
                        }
                        Err(e) => {
                            eprintln!("Warning: Failed to decrypt org {org_id} key: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("Warning: Failed to decrypt private key: {e}");
            }
        }
    }

    config.crypto_keys = Some(crypto_keys);
}

#[cfg(test)]
mod authentication_tests {
    use super::*;
    use crate::commands::lock;

    #[cfg(target_os = "macos")]
    #[test]
    fn automatic_unlock_only_falls_back_when_unenrolled() -> Result<()> {
        let open = |_: &[u8]| Ok(CryptoKeys::from_key_bytes([1; 32], [2; 32]));
        assert!(open_enrollment(None, Prompt::Interactive, open)?.is_none());
        assert!(open_enrollment(None, Prompt::Explicit, open).is_err());
        let record = || Some(b"enrolled".to_vec());
        assert!(open_enrollment(record(), Prompt::Redirected, open).is_err());
        for prompt in [Prompt::Explicit, Prompt::Interactive] {
            let (_, source) = open_enrollment(record(), prompt, open)?.context("missing keys")?;
            assert!(matches!(source, KeySource::TouchId(bytes) if bytes == b"enrolled"));
        }
        let denied = open_enrollment(record(), Prompt::Interactive, |_| {
            anyhow::bail!("cancelled")
        });
        assert_eq!(
            denied.err().context("unexpected fallback")?.to_string(),
            "cancelled"
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn disabling_touch_id_invalidates_pending_enrollment_and_unlock() -> Result<()> {
        let _mock = crate::config::mock_keyring::MockKeyring::install()?;
        let temp = tempfile::tempdir()?;
        let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
        let config = Config {
            server: Some("https://vault.example".into()),
            client_id: Some("disable-test".into()),
            access_token: Some("test-token".into()),
            ..Config::default()
        };
        config.save()?;
        for source in [
            KeySource::Enrollment(b"new".to_vec()),
            KeySource::TouchId(b"old".to_vec()),
        ] {
            config.save_touch_id(b"old")?;
            let mut pending = Config::load_auth_session()?.config;
            pending.crypto_keys = Some(CryptoKeys::from_key_bytes([1; 32], [2; 32]));
            disable_touch_id()?;
            assert!(tokio_test::block_on(commit_unlock(pending, source)).is_err());
            assert!(config.touch_id_record()?.is_none());
            assert!(!Config::load()?.is_unlocked());
        }
        Ok(())
    }

    #[tokio::test]
    async fn lock_invalidates_pending_unlock_even_when_already_locked() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
        Config {
            server: Some("https://vault.example".into()),
            access_token: Some("test-token".into()),
            ..Config::default()
        }
        .save()?;

        let mut pending = Config::load_auth_session()?.config;
        pending.crypto_keys = Some(CryptoKeys::from_key_bytes([1; 32], [2; 32]));
        lock()?;
        assert!(commit_unlock(pending, KeySource::Password).await.is_err());
        let fresh = Config::load_auth_session()?.config;
        drop(guard_unlock(&fresh).await?);
        assert!(!Config::load()?.is_unlocked());
        Ok(())
    }
}

#[cfg(test)]
mod tests;
