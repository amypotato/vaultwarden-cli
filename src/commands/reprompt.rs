//! Verify a protected item independently of the method used to unlock the vault.
use super::{get_cipher_keys, unlock};
use crate::config::{Config, SessionStore};
use crate::crypto::CryptoKeys;
use crate::models::{Cipher, Reprompt};
use anyhow::{Context, Result, ensure};
use std::io::{self, IsTerminal};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Selection may inspect names and URI matches. Before using item values,
/// authenticate against the user vault key, even for an organization item.
pub(super) async fn verify(config: &Config, cipher: &Cipher) -> Result<()> {
    if cipher.reprompt == Reprompt::None {
        return Ok(());
    }
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "Protected item requires an interactive terminal for re-prompt"
    );
    let name = get_cipher_keys(config, cipher)?
        .decrypt_to_string(cipher.get_name().context("Cipher has no name")?)
        .context("Failed to decrypt item name for re-prompt")?;
    // Only the auth snapshot crosses into the blocking prompt. Never hold the
    // session lock while waiting for user interaction.
    let snapshot = SessionStore::acquire(config).await?.current_login(config)?;
    let proof = tokio::task::spawn_blocking(move || {
        eprintln!("Verify access to protected item {name:?}");
        authenticate(&snapshot, || {
            rpassword::prompt_password("Master password: ")
        })
    })
    .await
    .context("Item verification task failed")??;
    proof.validate(config).await
}

struct Proof {
    keys: CryptoKeys,
    #[cfg(target_os = "macos")]
    enrollment: Option<Vec<u8>>,
}

impl Proof {
    async fn validate(self, config: &Config) -> Result<()> {
        let active = config.crypto_keys.as_ref().context("Vault locked")?;
        ensure!(
            bool::from(
                self.keys.enc_key_bytes().ct_eq(active.enc_key_bytes())
                    & self.keys.mac_key_bytes().ct_eq(active.mac_key_bytes())
            ),
            "Item verification did not match the unlocked vault"
        );
        let store = SessionStore::acquire(config).await?;
        let current = store.current_login(config)?;
        ensure!(
            current.access_token == config.access_token,
            "Session changed. Please try again."
        );
        #[cfg(target_os = "macos")]
        if let Some(record) = self.enrollment {
            ensure!(
                current.touch_id_reprompt && current.touch_id_record()?.as_ref() == Some(&record),
                "Touch ID settings changed during item verification"
            );
        }
        Ok(())
    }
}

fn authenticate(
    config: &Config,
    read_password: impl FnOnce() -> io::Result<String>,
) -> Result<Proof> {
    ensure!(
        config
            .encrypted_key
            .as_deref()
            .is_some_and(|key| key.split('|').count() == 3),
        "Item verification requires an authenticated vault key"
    );
    #[cfg(target_os = "macos")]
    if config.touch_id_reprompt
        && let Some(record) = config.touch_id_record()?
    {
        let keys = crate::touch_id::verify_item(config, &record)?;
        return Ok(Proof {
            keys,
            enrollment: Some(record),
        });
    }

    // Never use a password supplied to unlock or inherited from the environment.
    let password = Zeroizing::new(read_password()?);
    Ok(Proof {
        keys: unlock::derive_vault_keys(config, &password)?,
        #[cfg(target_os = "macos")]
        enrollment: None,
    })
}

#[cfg(test)]
mod tests;
