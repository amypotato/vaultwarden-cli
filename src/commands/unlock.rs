//! Authenticate without holding a session lock. Only the final, revalidated
//! step can write credentials or report a successful unlock.
use super::{CommandOptions, ensure_valid_token, unlock_success_message};
#[cfg(target_os = "macos")]
use crate::config::SessionStore;
use crate::config::{Config, KeySource, LoggedInUnlocked, PendingUnlock, Session};
use crate::crypto::{CryptoKeys, MasterKey};
#[cfg(target_os = "macos")]
use anyhow::ensure;
use anyhow::{Context, Result};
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

    let enrolling = matches!(method, UnlockMethod::EnableTouchId(_));
    let pending = tokio::task::spawn_blocking(move || authenticate(config, method))
        .await
        .context("Vault authentication task failed")??;
    let unlocked = pending.commit().await?;
    if enrolling {
        println!("Touch ID enabled.");
    }
    println!("{}", unlock_success_message(unlocked.org_crypto_keys.len()));
    Ok(unlocked)
}

fn authenticate(mut config: Config, method: UnlockMethod) -> Result<PendingUnlock> {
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
    Ok(PendingUnlock { config, source })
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

#[cfg(all(test, target_os = "macos"))]
mod authentication_tests {
    use super::*;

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
}

#[cfg(test)]
mod tests;
