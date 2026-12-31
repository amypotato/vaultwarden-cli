//! Keyring entries and legacy file storage for credentials.
use super::{
    ALLOW_INSECURE_KEY_FILE_ENV, Config, VaultBinding, emit_warning,
    insecure_key_file_fallback_allowed, set_secure_dir_permissions, set_secure_file_permissions,
    write_secure,
};
use crate::{crypto::CryptoKeys, models::OrgId};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use keyring_core::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPersistenceOutcome {
    SystemKeyring,
    LegacyKeyFile,
    NotPersisted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStoragePolicy {
    Configured,
    #[cfg(target_os = "macos")]
    KeyringRequired,
}

// Store JSON as UTF-8 bytes. Windows converts password strings to UTF-16,
// which can push a valid record over Credential Manager's size limit.
fn decode_record<T: serde::de::DeserializeOwned>(content: Vec<u8>) -> Result<T> {
    let bytes = Zeroizing::new(content);
    // Previous Windows writes used set_password on compact JSON objects.
    if bytes.starts_with(b"{\0") {
        anyhow::ensure!(bytes.len().is_multiple_of(2), "Truncated UTF-16 credential");
        let units = Zeroizing::new(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        );
        let json = Zeroizing::new(String::from_utf16(&units)?);
        return Ok(serde_json::from_str(&json)?);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

impl Config {
    fn keys_to_key_data(keys: &CryptoKeys) -> KeyData {
        KeyData {
            enc_key: BASE64.encode(keys.enc_key_bytes()),
            mac_key: BASE64.encode(keys.mac_key_bytes()),
        }
    }

    fn key_data_to_keys(data: &KeyData) -> Result<CryptoKeys> {
        let mut raw = Zeroizing::new([0u8; 64]);
        anyhow::ensure!(
            BASE64.decode_slice(&data.enc_key, &mut raw[..32])? == 32,
            "enc_key must be exactly 32 bytes"
        );
        anyhow::ensure!(
            BASE64.decode_slice(&data.mac_key, &mut raw[32..])? == 32,
            "mac_key must be exactly 32 bytes"
        );
        CryptoKeys::from_symmetric_key(&raw[..])
    }

    fn serialized_keys(&self) -> Result<Zeroizing<String>> {
        let user_keys = self.crypto_keys.as_ref().map(Self::keys_to_key_data);
        let org_keys: HashMap<String, KeyData> = self
            .org_crypto_keys
            .iter()
            .map(|(id, keys)| (id.to_string(), Self::keys_to_key_data(keys)))
            .collect();

        let saved = SavedKeys {
            vault: Some(self.session_binding()?),
            user_keys,
            org_keys,
        };
        Ok(Zeroizing::new(serde_json::to_string(&saved)?))
    }

    /// Biometric sessions must never fall back to plaintext storage.
    #[cfg(target_os = "macos")]
    pub(crate) fn save_keys_to_keyring(&self) -> Result<()> {
        self.save_keys_with_policy(KeyStoragePolicy::KeyringRequired)?;
        Ok(())
    }

    /// Persist decrypted keys to the system keyring (or the insecure file
    /// fallback when explicitly enabled).
    ///
    /// # Errors
    ///
    /// Returns an error if the keys cannot be serialized or written to the
    /// selected storage.
    pub fn save_keys(&self) -> Result<KeyPersistenceOutcome> {
        self.save_keys_with_policy(KeyStoragePolicy::Configured)
    }

    fn save_keys_with_policy(&self, policy: KeyStoragePolicy) -> Result<KeyPersistenceOutcome> {
        let content = self.serialized_keys()?;
        // Never leave plaintext keys behind after a successful secure write.
        self.remove_legacy_keys()?;
        let entry = self
            .client_id
            .as_deref()
            .context("client_id is not set")
            .and_then(keyring_entry_for_keys);
        let result = entry.and_then(|entry| Ok(entry.set_secret(content.as_bytes())?));
        match result {
            Ok(()) => return Ok(KeyPersistenceOutcome::SystemKeyring),
            Err(err)
                if matches!(
                    err.downcast_ref::<KeyringError>(),
                    Some(KeyringError::TooLong(..))
                ) =>
            {
                return Err(err).context("Vault keys exceed the system keyring limit");
            }
            Err(err) if policy != KeyStoragePolicy::Configured => {
                return Err(err)
                    .context("Touch ID requires session key storage in the system keyring");
            }
            Err(err) => emit_warning(&format!(
                "Warning: Could not store keys in system keyring: {err}"
            )),
        }
        if !insecure_key_file_fallback_allowed() {
            emit_warning(&format!(
                "Warning: Vault keys were not persisted. Unlock state is memory-only because \
                 the system keyring is unavailable. To use the legacy plaintext keys.json \
                 fallback, set {ALLOW_INSECURE_KEY_FILE_ENV}=true."
            ));
            return Ok(KeyPersistenceOutcome::NotPersisted);
        }

        emit_warning(&format!(
            "Warning: {ALLOW_INSECURE_KEY_FILE_ENV}=true enables legacy plaintext keys.json \
             storage. keys.json is owner-only but decrypted vault keys are not encrypted at rest."
        ));

        let path = self.keys_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        write_secure(&path, content.as_bytes())?;
        Ok(KeyPersistenceOutcome::LegacyKeyFile)
    }

    /// Load saved keys from the system keyring, falling back to the legacy
    /// `keys.json` file.
    /// Load saved keys from the system keyring, falling back to the legacy
    /// `keys.json` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted keys cannot be read, parsed, or
    /// decoded.
    pub fn load_saved_keys(&mut self) -> Result<()> {
        // Try OS keyring first.
        //
        // Distinguish a genuinely absent entry (no keyring store, or NoEntry)
        // — benign, fall back to the legacy file — from an entry that is
        // present but corrupt or unreadable. The latter is a real persistence
        // problem and must be surfaced, not silently masked as a locked vault,
        // and must NOT fall back to a possibly-stale legacy file.
        if let Some(client_id) = &self.client_id
            && let Ok(entry) = keyring_entry_for_keys(client_id)
        {
            match entry.get_secret() {
                Ok(content) => {
                    let saved: SavedKeys = decode_record(content)
                        .with_context(|| "Saved keys in system keyring are corrupt")?;
                    return self.restore_keys(saved);
                }
                Err(KeyringError::NoEntry) => {
                    // Genuinely absent — fall back to the legacy file below.
                }
                Err(err) => {
                    // Entry present but unreadable (e.g. transient
                    // secret-service failure, or no default keychain in a
                    // headless/CI session). Surface it; only fall back to a
                    // possibly-stale legacy file when the insecure file
                    // fallback is explicitly opted in.
                    if !insecure_key_file_fallback_allowed() {
                        return Err(err)
                            .with_context(|| "Failed to load saved keys from system keyring");
                    }
                }
            }
        }

        // Fallback: read from file (legacy)
        let path = self.keys_file_path()?;
        if path.exists() {
            if !insecure_key_file_fallback_allowed() {
                drop(fs::remove_file(&path));
                emit_warning(&format!(
                    "Warning: Ignored and removed legacy plaintext keys.json. Unlock again with \
                     system keyring support, or set {ALLOW_INSECURE_KEY_FILE_ENV}=true to accept \
                     the insecure file fallback."
                ));
                return Ok(());
            }
            set_secure_file_permissions(&path)?;
            let content = Zeroizing::new(fs::read_to_string(&path)?);
            let saved: SavedKeys = serde_json::from_str(&content)?;

            self.restore_keys(saved)?;
        }
        Ok(())
    }

    fn restore_keys(&mut self, saved: SavedKeys) -> Result<()> {
        anyhow::ensure!(
            saved.vault == Some(self.session_binding()?),
            "Saved keys belong to a different or older session. Unlock again."
        );
        // Validate the entire record before installing any decrypted key.
        let user = saved
            .user_keys
            .as_ref()
            .map(Self::key_data_to_keys)
            .transpose()?;
        let mut orgs = HashMap::new();
        for (id, data) in saved.org_keys {
            let id =
                OrgId::new(id).map_err(|e| anyhow::anyhow!("Invalid org ID in saved keys: {e}"))?;
            orgs.insert(id, Self::key_data_to_keys(&data)?);
        }
        self.crypto_keys = user;
        self.org_crypto_keys = orgs;
        Ok(())
    }

    /// Delete active credentials before replacing the login. A headless
    /// Linux session can lack a Secret Service entirely. The new login ID
    /// prevents reusing old records if the service later becomes available.
    pub(super) fn remove_keys_for_login(&self) -> Result<()> {
        #[cfg(all(target_os = "linux", not(test)))]
        if ensure_native_keyring_store().is_err() {
            return self.remove_legacy_keys();
        }
        self.delete_saved_keys()
    }

    /// Delete saved keys from the system keyring and the legacy keys file.
    ///
    /// # Errors
    ///
    /// Returns an error if the keys cannot be deleted from the keyring or the
    /// file cannot be removed.
    pub fn delete_saved_keys(&self) -> Result<()> {
        // Delete from OS keyring
        if let Some(client_id) = &self.client_id
            && let Some(entry) = optional_keyring_entry_for_delete(
                keyring_entry_for_keys(client_id),
                "saved vault keys",
            )?
        {
            delete_keyring_credential(&entry, "saved vault keys")?;
        }

        self.remove_legacy_keys()
    }

    fn remove_legacy_keys(&self) -> Result<()> {
        match fs::remove_file(self.keys_file_path()?) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).context("Failed to remove legacy keys.json"),
        }
    }

    #[cfg(target_os = "macos")]
    fn touch_id_entry(&self) -> Result<Entry> {
        let client_id = self.client_id.as_deref().context("Missing client ID")?;
        #[cfg(not(test))]
        ensure_native_keyring_store()?;
        Ok(Entry::new("vaultwarden-cli.touch-id", client_id)?)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn touch_id_record(&self) -> Result<Option<Vec<u8>>> {
        if self.client_id.is_none() {
            return Ok(None);
        }
        match self.touch_id_entry()?.get_secret() {
            Ok(record) => Ok(Some(record)),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(err) => Err(err).context("Failed to read Touch ID enrollment"),
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn save_touch_id(&self, record: &[u8]) -> Result<()> {
        self.touch_id_entry()?
            .set_secret(record)
            .context("Failed to store Touch ID enrollment")
    }

    // The caller holds SessionLock across both Keychain writes. Restore the
    // old enrollment if the session can't be stored, including first use.
    #[cfg(target_os = "macos")]
    pub(crate) fn save_enrollment_and_keys(&self, record: &[u8]) -> Result<()> {
        self.replace_enrollment(record, || self.save_keys_to_keyring())
    }

    #[cfg(target_os = "macos")]
    fn replace_enrollment(
        &self,
        record: &[u8],
        persist_session: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let previous = self.touch_id_record()?;
        self.save_touch_id(record)?;
        if let Err(error) = persist_session() {
            let rollback =
                previous.map_or_else(|| self.delete_touch_id(), |old| self.save_touch_id(&old));
            if let Err(rollback_error) = rollback {
                return Err(error).context(format!(
                    "Could not restore the previous Touch ID enrollment ({rollback_error}). \
                     Touch ID may be enabled. Run 'unlock --disable-touch-id' to remove it."
                ));
            }
            return Err(error);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn delete_touch_id(&self) -> Result<()> {
        if self.client_id.is_some() {
            delete_keyring_credential(&self.touch_id_entry()?, "Touch ID enrollment")?;
        }
        Ok(())
    }

    /// Persist tokens to the system keyring, falling back to `tokens.json`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tokens cannot be serialized or written.
    pub fn save_tokens(&self) -> Result<()> {
        let Some(access_token) = self.access_token.as_ref() else {
            return Ok(()); // nothing to persist
        };
        let saved = SavedTokens {
            vault: Some(self.session_binding()?),
            access_token,
            refresh_token: self.refresh_token.as_ref(),
            token_expiry: self.token_expiry,
        };
        let content = Zeroizing::new(serde_json::to_string(&saved)?);

        // Stage 1: determine whether we can attempt the keyring.
        // `client_id` is used as the keyring account discriminator.
        let keyring_entry = self.client_id.as_deref().map_or_else(
            || {
                emit_warning(
                    "Warning: client_id is not set — tokens will be stored in a \
                     file instead of the system keyring (less secure).",
                );
                None
            },
            |client_id| match keyring_entry_for_tokens(client_id) {
                Ok(entry) => Some(entry),
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not create keyring entry for tokens: {err}. \
                         Falling back to file-based token storage (less secure).",
                    ));
                    None
                }
            },
        );

        // Stage 2: write to keyring if available; otherwise file.
        if let Some(entry) = keyring_entry {
            match entry.set_secret(content.as_bytes()) {
                Ok(()) => {
                    // Remove tokens.json if it exists (keyring is now authoritative)
                    let path = self.tokens_file_path()?;
                    if path.exists() {
                        drop(fs::remove_file(&path));
                    }
                    return Ok(());
                }
                Err(err @ KeyringError::TooLong(..)) => {
                    return Err(err).context("Tokens exceed the system keyring limit");
                }
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not store tokens in system keyring: {err}. \
                         Falling back to file-based token storage (less secure).",
                    ));
                }
            }
        }

        // File fallback — write_secure uses fchmod-via-fd to avoid the TOCTOU race.
        let path = self.tokens_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        write_secure(&path, content.as_bytes())?;
        Ok(())
    }

    /// Load saved tokens from the system keyring, falling back to the legacy
    /// `tokens.json` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted tokens cannot be read or parsed.
    pub fn load_saved_tokens(&mut self) -> Result<()> {
        // Try OS keyring first.
        //
        // A genuinely absent entry (no keyring store, or NoEntry) falls back to
        // the file; a present-but-corrupt or unreadable entry is a real
        // persistence problem and must be surfaced rather than silently
        // triggering a surprise re-auth.
        if let Some(client_id) = &self.client_id
            && let Ok(entry) = keyring_entry_for_tokens(client_id)
        {
            match entry.get_secret() {
                Ok(content) => {
                    let saved: SavedTokens = decode_record(content)
                        .with_context(|| "Saved tokens in system keyring are corrupt")?;
                    return self.restore_tokens(saved);
                }
                Err(KeyringError::NoEntry) => {
                    // Genuinely absent — fall back to file below.
                }
                Err(err) => {
                    // Entry present but unreadable (e.g. transient
                    // secret-service failure, or no default keychain in a
                    // headless/CI session). Surface it; only fall back to the
                    // file store when the insecure file fallback is opted in.
                    if !insecure_key_file_fallback_allowed() {
                        return Err(err)
                            .with_context(|| "Failed to load saved tokens from system keyring");
                    }
                }
            }
        }

        // Fallback: read from file
        let path = self.tokens_file_path()?;
        if path.exists() {
            set_secure_file_permissions(&path)?;
            let content = Zeroizing::new(fs::read_to_string(&path)?);
            let saved: SavedTokens = serde_json::from_str(&content)?;
            self.restore_tokens(saved)?;
        }
        Ok(())
    }

    fn restore_tokens(&mut self, saved: SavedTokens) -> Result<()> {
        anyhow::ensure!(
            saved.vault == Some(self.session_binding()?),
            "Saved tokens belong to a different or older session. Please login again."
        );
        self.access_token = Some(saved.access_token);
        self.refresh_token = saved.refresh_token;
        self.token_expiry = saved.token_expiry;
        Ok(())
    }

    /// Delete saved tokens from the system keyring and the legacy `tokens.json`
    /// file.
    ///
    /// # Errors
    ///
    /// Returns an error if the tokens cannot be deleted from the keyring or the
    /// file cannot be removed.
    pub fn delete_saved_tokens(&self) -> Result<()> {
        // Delete from OS keyring
        if let Some(client_id) = &self.client_id
            && let Some(entry) = optional_keyring_entry_for_delete(
                keyring_entry_for_tokens(client_id),
                "saved tokens",
            )?
        {
            delete_keyring_credential(&entry, "saved tokens")?;
        }

        // Also remove tokens.json if it exists
        let path = self.tokens_file_path()?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    pub(crate) fn delete_login_credentials(&self) -> Result<()> {
        self.delete_saved_tokens()?;
        if let (Some(server), Some(id)) = (&self.server, &self.client_id) {
            delete_keyring_credential(&server_secret_entry(server, id)?, "client secret")?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, zeroize::ZeroizeOnDrop)]
struct KeyData {
    enc_key: String,
    mac_key: String,
}

#[derive(Serialize, Deserialize)]
struct SavedTokens<T = String> {
    vault: Option<VaultBinding>,
    access_token: T,
    refresh_token: Option<T>,
    token_expiry: Option<i64>,
}

#[derive(Serialize, Deserialize, Default)]
struct SavedKeys {
    vault: Option<VaultBinding>,
    user_keys: Option<KeyData>,
    #[serde(default)]
    org_keys: HashMap<String, KeyData>,
}

// Keep the public, client-only keyring helpers for existing library users.
// CLI authentication must never send an unscoped secret to a supplied URL.
pub fn server_secret_entry(server: &str, client_id: &str) -> Result<Entry> {
    use sha2::{Digest, Sha256};

    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    let account = BASE64.encode(Sha256::digest(serde_json::to_vec(&(server, client_id))?));
    Ok(Entry::new("vaultwarden-cli.client-secret", &account)?)
}

fn keyring_entry(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new("vaultwarden-cli", client_id)?)
}

fn keyring_entry_for_keys(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new("vaultwarden-cli", &format!("{client_id}:keys"))?)
}

fn keyring_entry_for_tokens(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new(
        "vaultwarden-cli",
        &format!("{client_id}:tokens"),
    )?)
}

#[cfg(not(test))]
fn ensure_native_keyring_store() -> Result<()> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }

    install_native_keyring_store()
}

#[cfg(not(test))]
fn install_native_keyring_store() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        keyring_core::set_default_store(dbus_secret_service_keyring_store::Store::new()?);
    }

    #[cfg(target_os = "macos")]
    {
        keyring_core::set_default_store(apple_native_keyring_store::keychain::Store::new()?);
    }

    #[cfg(target_os = "windows")]
    {
        keyring_core::set_default_store(windows_native_keyring_store::Store::new()?);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        anyhow::bail!(
            "System keyring storage is not configured for this platform; \
             set {ALLOW_INSECURE_KEY_FILE_ENV}=true to use file fallback where available"
        );
    }

    Ok(())
}

fn optional_keyring_entry_for_delete(entry: Result<Entry>, label: &str) -> Result<Option<Entry>> {
    match entry {
        Ok(entry) => Ok(Some(entry)),
        Err(err) => {
            if err
                .downcast_ref::<KeyringError>()
                .is_some_and(|err| matches!(err, KeyringError::NoEntry))
            {
                Ok(None)
            } else {
                Err(err).with_context(|| format!("Failed to access {label} in system keyring"))
            }
        }
    }
}

fn delete_keyring_credential(entry: &Entry, label: &str) -> Result<()> {
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("Failed to delete {label} from system keyring"))
        }
    }
}

/// Store a client secret in the system keyring.
/// Store a client secret in the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret
/// cannot be stored.
pub fn store_client_secret(client_id: &str, secret: &str) -> Result<()> {
    keyring_entry(client_id)?.set_password(secret)?;
    Ok(())
}

/// Retrieve a client secret from the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret is
/// not found.
pub fn get_client_secret(client_id: &str) -> Result<String> {
    keyring_entry(client_id)?
        .get_password()
        .context("Client secret not found")
}

/// Delete a client secret from the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret
/// cannot be deleted.
pub fn delete_client_secret(client_id: &str) -> Result<()> {
    if let Some(entry) =
        optional_keyring_entry_for_delete(keyring_entry(client_id), "client secret")?
    {
        delete_keyring_credential(&entry, "client secret")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
