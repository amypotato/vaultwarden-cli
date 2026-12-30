use anyhow::{Context, Result};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

mod credentials;
#[cfg(test)]
pub(crate) mod mock_keyring;
pub(crate) use credentials::server_secret_entry;
pub use credentials::{
    KeyPersistenceOutcome, delete_client_secret, get_client_secret, store_client_secret,
};
mod session;
mod session_lock;
pub use session::{LoggedInLocked, LoggedInUnlocked, LoggedOut, Session, SessionState};
pub(crate) use session_lock::SessionLock;

use crate::crypto::{CryptoKeys, KdfIterations};
use crate::models::OrgId;

// ── Warning capture (for testability) ───────────────────────────────────────
//
// In production `emit_warning` writes directly to stderr via `eprintln!`.
// Tests can activate capture mode by calling `capture_warnings()`, which
// returns a RAII `WarnCapture` guard.  While the guard is live, all calls to
// `emit_warning` accumulate into an in-memory buffer instead of printing.
// When the guard is dropped, capture mode is deactivated.
//
// The static uses `Mutex<Option<_>>` so the same code path is exercised in
// both modes; there is no `#[cfg(test)]` split, which means this works
// correctly from integration tests in `tests/` (which compile the crate
// without the `test` cfg flag).

static WARN_CAPTURE: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);
thread_local! {
    static CONFIG_DIR_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

const ALLOW_INSECURE_KEY_FILE_ENV: &str = "VAULTWARDEN_ALLOW_INSECURE_KEY_FILE";

/// Lock the warning-capture mutex, recovering from poisoning.
///
/// Poisoning only occurs when a thread panics while holding the lock.  The
/// captured buffer is a plain `Option<Vec<String>>` whose invariants survive
/// such a panic, and warnings are best-effort diagnostics, so recovering the
/// guard is preferable to panicking the CLI.
fn warn_capture_guard() -> std::sync::MutexGuard<'static, Option<Vec<String>>> {
    WARN_CAPTURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Emit a warning.  In normal operation this prints to stderr.  While a
/// [`WarnCapture`] guard is active the message is recorded in its buffer
/// instead so that tests can assert on warning output.
fn emit_warning(msg: &str) {
    let mut guard = warn_capture_guard();
    if let Some(ref mut buf) = *guard {
        buf.push(msg.to_string());
    } else {
        eprintln!("{msg}");
    }
}

/// Activate warning capture mode and return a RAII guard.
///
/// While the returned [`WarnCapture`] is live, calls to [`emit_warning`]
/// accumulate into an internal buffer rather than printing to stderr.  Call
/// [`WarnCapture::drain`] to retrieve and clear the accumulated messages.
/// Dropping the guard restores normal stderr output.
///
/// Because capture is process-wide (not thread-local), callers must ensure
/// mutual exclusion — in tests, hold the `env_lock()` for the guard's
/// lifetime so parallel tests cannot interfere.
#[must_use]
pub fn capture_warnings() -> WarnCapture {
    *warn_capture_guard() = Some(Vec::new());
    WarnCapture { _private: () }
}

/// RAII guard returned by [`capture_warnings`].  Deactivates capture on drop.
pub struct WarnCapture {
    _private: (),
}

impl WarnCapture {
    /// Drain and return all warnings collected since capture was activated
    /// (or since the last `drain` call).
    #[must_use]
    pub fn drain(&self) -> Vec<String> {
        warn_capture_guard()
            .as_mut()
            .map_or_else(Vec::new, std::mem::take)
    }
}

impl Drop for WarnCapture {
    fn drop(&mut self) {
        *warn_capture_guard() = None;
    }
}

pub struct ConfigDirOverride {
    _private: (),
}

impl Drop for ConfigDirOverride {
    fn drop(&mut self) {
        Config::clear_config_dir_override_for_process();
    }
}

// ── Optional KdfIterations deserialization (graceful fallback for zero) ────

/// Deserialize `Option<KdfIterations>`, mapping zero and non-numeric values
/// to `None` and rejecting iteration counts outside the supported `u32` range.
fn deserialize_optional_kdf_iterations<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<KdfIterations>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(deserializer)?;
    match opt {
        Some(serde_json::Value::Number(n)) => {
            let Some(raw) = n.as_u64() else {
                return Ok(None);
            };
            let iterations = u32::try_from(raw).map_err(|err| {
                serde::de::Error::custom(format!(
                    "kdf_iterations value {raw} exceeds the supported u32 range: {err}"
                ))
            })?;
            Ok(KdfIterations::new(iterations))
        }
        Some(_) | None => Ok(None),
    }
}

// ── Secure file write ────────────────────────────────────────────────────────

/// Write `content` to `path` atomically with owner-only (0o600) permissions.
///
/// This eliminates both the TOCTOU race of the naive `fs::write` + `chmod`
/// pattern and the partial-write corruption of an in-place `O_TRUNC` write.
///
/// ## Why atomic (temp-file + rename + fsync)
///
/// The prior implementation opened the target with `O_CREAT | O_WRONLY | O_TRUNC`
/// and `write_all`'d in place: a process kill, power loss, or disk-full mid-write
/// could leave `config.json` / `tokens.json` / `keys.json` truncated or
/// half-written, breaking every subsequent command ("Failed to parse config"),
/// forcing a surprise re-login, or losing persisted unlock state.
///
/// This version writes to a uniquely-named temp file in the same directory,
/// fsyncs it, then atomically `rename`s it over the target. A reader only ever
/// observes either the complete old file or the complete new file. A subsequent
/// `fsync` on the parent directory makes the rename itself durable across a
/// power loss.
///
/// ## Security properties preserved
///
/// - **`fchmod(fd, 0o600)`** via `File::set_permissions` — operates on the
///   open file descriptor, not the path, so it is not subject to TOCTOU and
///   guarantees exactly `0o600` regardless of the umask, before any data is
///   written.
/// - **`O_NOFOLLOW`** — the temp file is opened with `O_NOFOLLOW`, and `rename`
///   replaces the destination *entry* (a symlink at the target is replaced,
///   never followed), so this never writes through a symlink.
///
/// # Errors
///
/// Returns an error if a unique temp file cannot be created, written, fsynced,
/// renamed, or if its permissions cannot be set.
pub fn write_secure(path: &std::path::Path, content: impl AsRef<[u8]>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let file_name = path
            .file_name()
            .context("Secret-file path must name a file")?
            .to_string_lossy();
        let process_id = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System clock is before the Unix epoch")?
            .as_nanos();

        let temp_path = parent.join(format!(".{file_name}.{process_id}.{nonce}.tmp"));
        // map_err (not with_context) embeds the OS error text into a single
        // message so that err.to_string() surfaces "No such file or directory"
        // rather than only the context wrapper. with_context would hide the
        // underlying io::Error behind a chain layer that Display does not show.
        let result = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true) // fail if the temp path already exists
                .custom_flags(libc::O_NOFOLLOW) // refuse to open through a symlink
                .mode(0o600) // initial creation mode (umask applied by kernel)
                .open(&temp_path)
                .map_err(|e| anyhow::anyhow!("Failed to open {}: {e}", temp_path.display()))?;
            // fchmod via fd — not path — ensures exactly 0o600 before any data lands
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    anyhow::anyhow!("Failed to set permissions on {}: {e}", temp_path.display())
                })?;
            file.write_all(content.as_ref())
                .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}", temp_path.display()))?;
            file.flush()
                .map_err(|e| anyhow::anyhow!("Failed to flush {}: {e}", temp_path.display()))?;
            file.sync_all()
                .map_err(|e| anyhow::anyhow!("Failed to fsync {}: {e}", temp_path.display()))?;
            drop(file);
            fs::rename(&temp_path, path)
                .map_err(|e| anyhow::anyhow!("Failed to rename onto {}: {e}", path.display()))?;
            // fsync the parent dir so the rename itself is durable across a power loss.
            if let Ok(parent_fd) = fs::File::open(parent) {
                drop(parent_fd.sync_all());
            }
            Ok(())
        })();

        // Clean up the temp file whenever the attempt failed. `remove_file` is a
        // no-op if the path never materialised. The original `temp_path.exists()`
        // guard and the AlreadyExists retry were equivalent mutants: every error
        // path wraps the io::Error into an anyhow message, so the downcast never
        // matched and the retry branch was unreachable.
        if let Err(err) = result {
            drop(fs::remove_file(&temp_path));
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}", path.display()))
    }
}

/// Set owner-only permissions (0o700) on a directory.
///
/// Directories cannot use the fd-based approach in [`write_secure`] because
/// `mkdir` has no equivalent atomic fd + `fchmod` primitive in the standard
/// library. A briefly world-traversable directory (before this call narrows it)
/// reveals directory structure but not file *contents*, so the risk is lower
/// than for secret-bearing files. On non-Unix platforms this is a no-op.
fn set_secure_dir_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set secure permissions on {}", path.display()))?;
    }
    Ok(())
}

fn set_secure_file_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set secure permissions on {}", path.display()))?;
    }
    Ok(())
}

fn insecure_key_file_fallback_allowed() -> bool {
    cfg!(test)
        || std::env::var(ALLOW_INSECURE_KEY_FILE_ENV)
            .is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Config {
    pub server: Option<String>,
    pub client_id: Option<String>,
    pub email: Option<String>,
    // Tokens are stored in the OS keyring (or tokens.json fallback) rather
    // than config.json.  We skip *serialization* only so that pre-existing
    // config.json files that still contain these fields are transparently read
    // and can be migrated into keyring/tokens.json storage on the next save.
    // Use save_tokens() / load_saved_tokens() to persist between sessions.
    #[serde(skip_serializing, default)]
    pub access_token: Option<String>,
    #[serde(skip_serializing, default)]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing, default)]
    pub token_expiry: Option<i64>,
    pub encrypted_key: Option<String>,
    pub encrypted_private_key: Option<String>,
    /// PBKDF2 iteration count. Uses `KdfIterations` newtype to enforce
    /// non-zero at construction.  Falls back to `None` (which callers
    /// typically treat as the Bitwarden default of 600 000) when the JSON
    /// value is missing, null, or zero.
    #[serde(default, deserialize_with = "deserialize_optional_kdf_iterations")]
    pub kdf_iterations: Option<KdfIterations>,
    // Organization encrypted keys: org_id -> encrypted_key
    #[serde(default)]
    pub org_keys: HashMap<OrgId, String>,
    // Store derived keys (base64 encoded) - only in memory/session
    #[serde(skip)]
    pub crypto_keys: Option<CryptoKeys>,
    // Decrypted organization keys: org_id -> keys
    #[serde(skip)]
    pub org_crypto_keys: HashMap<OrgId, CryptoKeys>,
    // Test and embedded callers can pin config I/O to an explicit directory
    // instead of mutating process-global HOME/XDG_CONFIG_HOME.
    #[serde(skip)]
    #[doc(hidden)]
    pub config_dir_override: Option<PathBuf>,
    /// Snapshot taken before reading credentials, used to reject stale session writes.
    #[serde(skip)]
    #[doc(hidden)]
    pub session_revision: u64,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("logged_in", &self.is_logged_in())
            .field("unlocked", &self.is_unlocked())
            .field("organization_count", &self.org_keys.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum KeyLoading {
    Session,
    Skip,
}

impl Config {
    /// Return the directory used to store configuration files.
    ///
    /// # Errors
    ///
    /// Returns an error if the platform config directory cannot be determined.
    pub fn config_dir() -> Result<PathBuf> {
        if let Some(path) = CONFIG_DIR_OVERRIDE.with(|override_dir| override_dir.borrow().clone()) {
            return Ok(path);
        }

        ProjectDirs::from("com", "vaultwarden", "vaultwarden-cli")
            .map(|dirs| dirs.config_dir().to_path_buf())
            .context("Failed to determine config directory")
    }

    /// Override this thread's config directory used by static path lookups.
    ///
    /// This is intended for tests around CLI entrypoints whose production code
    /// must call [`Config::load`]. Callers must serialize use externally and
    /// call [`clear_config_dir_override_for_process`] before releasing that
    /// lock when other tests on the same thread may call static path helpers.
    pub fn set_config_dir_override_for_process(config_dir: impl Into<PathBuf>) {
        CONFIG_DIR_OVERRIDE.with(|override_dir| {
            override_dir.replace(Some(config_dir.into()));
        });
    }

    pub fn scoped_config_dir_override_for_thread(
        config_dir: impl Into<PathBuf>,
    ) -> ConfigDirOverride {
        Self::set_config_dir_override_for_process(config_dir);
        ConfigDirOverride { _private: () }
    }

    /// Clear a thread-local config directory override set by
    /// [`set_config_dir_override_for_process`].
    pub fn clear_config_dir_override_for_process() {
        CONFIG_DIR_OVERRIDE.with(|override_dir| {
            override_dir.replace(None);
        });
    }

    /// Return the path to `config.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn config_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("config.json"))
    }

    /// Return the path to `keys.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn keys_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("keys.json"))
    }

    /// Return the path to `tokens.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn tokens_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("tokens.json"))
    }

    /// Return the path to the token-refresh lock file.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn token_refresh_lock_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("token-refresh.lock"))
    }

    /// Load the config from the default config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined or the
    /// config file cannot be read or parsed.
    pub fn load() -> Result<Self> {
        Self::load_from_dir(Self::config_dir()?)
    }

    /// Load the config from the given config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be read or parsed.
    pub fn load_from_dir(config_dir: impl Into<PathBuf>) -> Result<Self> {
        Self::read_config(config_dir.into(), KeyLoading::Session)
    }

    /// Authentication and cleanup never need to fetch existing decryption keys.
    pub(crate) fn load_auth_session() -> Result<Session<LoggedOut>> {
        Ok(Session {
            config: Self::read_config(Self::config_dir()?, KeyLoading::Skip)?,
            _state: std::marker::PhantomData,
        })
    }

    pub(crate) fn reload_auth(&self) -> Result<Self> {
        Self::read_config(self.effective_config_dir()?, KeyLoading::Skip)
    }

    fn read_config(config_dir: PathBuf, keys: KeyLoading) -> Result<Self> {
        let revision = session_lock::revision(&config_dir)?;
        let path = config_dir.join("config.json");
        if path.exists() {
            let content = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read config from {}", path.display()))?;
            let mut config: Self =
                serde_json::from_str(&content).context("Failed to parse config")?;
            config.session_revision = revision;
            config.config_dir_override = Some(config_dir);

            // Try to load saved keys. A genuinely absent entry falls back to
            // the legacy file and is benign; a present-but-corrupt or
            // unreadable keyring entry is a real persistence problem and must
            // be surfaced rather than silently masking an unlocked vault as
            // locked.
            if matches!(keys, KeyLoading::Session)
                && let Err(err) = config.load_saved_keys()
            {
                emit_warning(&format!(
                    "Warning: Failed to load saved keys from system keyring: {err:#}",
                ));
            }

            // Try to load saved tokens (non-fatal: user must re-login if
            // missing), but surface a corrupt/unreadable keyring entry instead
            // of silently triggering a surprise re-auth.
            if let Err(err) = config.load_saved_tokens() {
                emit_warning(&format!(
                    "Warning: Failed to load saved tokens from system keyring: {err:#}",
                ));
            }

            Ok(config)
        } else {
            Ok(Self {
                session_revision: revision,
                ..Self::default()
            }
            .with_config_dir(config_dir))
        }
    }

    #[must_use]
    pub fn with_config_dir(mut self, config_dir: impl Into<PathBuf>) -> Self {
        self.config_dir_override = Some(config_dir.into());
        self
    }

    fn effective_config_dir(&self) -> Result<PathBuf> {
        self.config_dir_override
            .clone()
            .map_or_else(Self::config_dir, Ok)
    }

    fn config_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("config.json"))
    }

    fn keys_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("keys.json"))
    }

    fn tokens_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("tokens.json"))
    }

    /// Return the path to the token-refresh lock file for this config.
    ///
    /// # Errors
    ///
    /// Returns an error if the effective config directory cannot be determined.
    pub fn token_refresh_lock_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("token-refresh.lock"))
    }

    pub fn config_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("config.json")
    }

    pub fn keys_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("keys.json")
    }

    pub fn tokens_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("tokens.json")
    }

    /// Persist the config and tokens to disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be written, or if saving
    /// tokens fails.
    pub fn save(&self) -> Result<()> {
        let path = self.config_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        // write_secure opens with O_CREAT+mode(0o600) then fchmod via fd before
        // writing, eliminating the TOCTOU race of fs::write + set_permissions.
        write_secure(&path, content.as_bytes())?;
        // Persist tokens to keyring/file whenever config is saved.
        // Tokens use #[serde(skip_serializing, default)]: not written to config.json,
        // but read back from legacy configs for migration into keyring/tokens.json.
        if self.access_token.is_some() {
            self.save_tokens()?;
        }
        Ok(())
    }

    /// Identify the vault whose keys may be reused across token refreshes.
    /// The domain is part of the original Touch ID enrollment format.
    ///
    /// # Errors
    /// Returns an error if the identity cannot be serialized.
    pub fn vault_binding(&self) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};

        let identity = (
            "vaultwarden-cli/touch-id/v1",
            &self.server,
            &self.client_id,
            &self.email,
            self.kdf_iterations.unwrap_or_default(),
            &self.encrypted_key,
        );
        Ok(Sha256::digest(serde_json::to_vec(&identity)?).into())
    }

    /// Clear all session state and persist the reset config.
    ///
    /// # Errors
    ///
    /// Returns an error if the saved keys or tokens cannot be deleted, or the
    /// config cannot be saved.
    pub fn clear(&mut self) -> Result<()> {
        let guard = SessionLock::for_sync_call(&self.token_refresh_lock_file_path()?)?;
        self.clear_locked(&guard)
    }

    pub(crate) fn clear_locked(&mut self, guard: &SessionLock) -> Result<()> {
        self.session_revision = guard.invalidate()?;
        // All Keychain lookups need the original account identifier.
        self.delete_saved_keys()?;
        #[cfg(target_os = "macos")]
        self.delete_touch_id()?;
        self.delete_login_credentials()?;
        self.server = None;
        self.client_id = None;
        self.email = None;
        self.access_token = None;
        self.refresh_token = None;
        self.token_expiry = None;
        self.crypto_keys = None;
        self.org_crypto_keys.clear();
        self.encrypted_key = None;
        self.encrypted_private_key = None;
        self.org_keys.clear();
        self.kdf_iterations = None;
        self.save()
    }

    #[must_use]
    pub fn get_keys_for_cipher(&self, org_id: Option<&str>) -> Option<&CryptoKeys> {
        org_id.map_or(self.crypto_keys.as_ref(), |org_id| {
            self.org_crypto_keys.get(org_id)
        })
    }

    #[must_use]
    pub const fn is_logged_in(&self) -> bool {
        self.access_token.is_some() && self.server.is_some()
    }

    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.crypto_keys.is_some()
    }

    #[must_use]
    pub fn get_server(&self) -> Option<&str> {
        self.server.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::mock_keyring::MockKeyring;

    // Config state tests
    mod config_state_tests {
        use super::*;

        #[test]
        fn test_config_default() {
            let config = Config::default();

            assert!(config.server.is_none());
            assert!(config.client_id.is_none());
            assert!(config.email.is_none());
            assert!(config.access_token.is_none());
            assert!(config.refresh_token.is_none());
            assert!(config.token_expiry.is_none());
            assert!(config.encrypted_key.is_none());
            assert!(config.encrypted_private_key.is_none());
            assert!(config.kdf_iterations.is_none());
            assert!(config.org_keys.is_empty());
            assert!(config.crypto_keys.is_none());
            assert!(config.org_crypto_keys.is_empty());
        }

        #[test]
        fn test_is_logged_in_false_when_no_token() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: None,
                ..Default::default()
            };
            assert!(!config.is_logged_in());
        }

        #[test]
        fn test_is_logged_in_false_when_no_server() {
            let config = Config {
                server: None,
                access_token: Some("token".to_string()),
                ..Default::default()
            };
            assert!(!config.is_logged_in());
        }

        #[test]
        fn test_is_logged_in_true_when_both_present() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: Some("token".to_string()),
                ..Default::default()
            };
            assert!(config.is_logged_in());
        }

        #[test]
        fn test_is_unlocked_false_when_no_keys() {
            let config = Config::default();
            assert!(!config.is_unlocked());
        }

        #[test]
        fn test_is_unlocked_true_when_keys_present() {
            let config = Config {
                crypto_keys: Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32])),
                ..Default::default()
            };
            assert!(config.is_unlocked());
        }

        #[test]
        fn test_get_server() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            };
            assert_eq!(config.get_server(), Some("https://vault.example.com"));
        }

        #[test]
        fn test_get_server_none() {
            let config = Config::default();
            assert_eq!(config.get_server(), None);
        }
    }

    // Warning capture lifecycle tests
    mod warn_capture_tests {
        use super::*;

        #[test]
        fn dropping_warn_capture_deactivates_global_capture() {
            let capture = capture_warnings();
            assert!(
                warn_capture_guard().is_some(),
                "capture_warnings must activate capture mode"
            );
            drop(capture);
            assert!(
                warn_capture_guard().is_none(),
                "dropping WarnCapture must clear the global capture buffer"
            );
        }
    }

    // Key retrieval tests
    mod key_retrieval_tests {
        use super::*;

        #[test]
        fn test_get_keys_for_cipher_user_keys() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys.clone()),
                ..Default::default()
            };

            let keys = anyhow::Context::context(config.get_keys_for_cipher(None), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *user_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_keys_for_cipher_org_keys() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let org_keys = CryptoKeys::from_key_bytes([3u8; 32], [4u8; 32]);

            let mut config = Config {
                crypto_keys: Some(user_keys),
                ..Default::default()
            };
            config.org_crypto_keys.insert(
                OrgId::new("org-123".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                org_keys.clone(),
            );

            let keys =
                anyhow::Context::context(config.get_keys_for_cipher(Some("org-123")), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *org_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_keys_for_cipher_org_not_found() {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys),
                ..Default::default()
            };

            // Requesting keys for an org that doesn't exist
            let keys = config.get_keys_for_cipher(Some("nonexistent-org"));
            assert!(keys.is_none());
        }

        #[test]
        fn test_get_keys_for_cipher_no_keys() {
            let config = Config::default();
            assert!(config.get_keys_for_cipher(None).is_none());
        }
    }

    // Serialization tests
    mod serialization_tests {
        use super::*;

        #[test]
        fn test_config_serialization_excludes_crypto_keys() -> anyhow::Result<()> {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
                ..Default::default()
            };

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;

            // crypto_keys should not be in the serialized output (marked with skip)
            assert!(!json.contains("enc_key"));
            assert!(!json.contains("mac_key"));
            // But server should be there
            assert!(json.contains("vault.example.com"));

            Ok(())
        }

        #[test]
        fn test_config_deserialization() -> anyhow::Result<()> {
            // access_token, refresh_token, and token_expiry use
            // #[serde(skip_serializing, default)]: they are NOT written to
            // config.json but ARE read back from legacy configs that still
            // contain them.  This lets upgrade code detect and migrate old
            // tokens into keyring / tokens.json storage.
            let json = r#"{
            "server": "https://vault.example.com",
            "client_id": "user.client-123",
            "email": "user@example.com",
            "access_token": "test-token",
            "refresh_token": "test-refresh",
            "token_expiry": 1234567890,
            "kdf_iterations": 600000
        }"#;

            let config: Config = anyhow::Context::context(serde_json::from_str(json), "unwrap")?;
            assert_eq!(config.server, Some("https://vault.example.com".to_string()));
            assert_eq!(config.client_id, Some("user.client-123".to_string()));
            assert_eq!(config.email, Some("user@example.com".to_string()));
            assert_eq!(config.kdf_iterations.map(KdfIterations::get), Some(600_000));
            // Legacy token values present in JSON are deserialized so callers
            // can detect and migrate them into keyring / tokens.json.
            assert_eq!(config.access_token, Some("test-token".to_string()));
            assert_eq!(config.refresh_token, Some("test-refresh".to_string()));
            assert_eq!(config.token_expiry, Some(1_234_567_890));
            // Pure in-memory fields are never present in JSON.
            assert!(config.crypto_keys.is_none());
            Ok(())
        }

        #[test]
        fn test_config_deserialization_maps_zero_and_invalid_kdf_iterations_to_none()
        -> anyhow::Result<()> {
            for kdf_json in ["\"kdf_iterations\": 0", "\"kdf_iterations\": \"invalid\""] {
                let json = format!(r#"{{ "server": "https://vault.example.com", {kdf_json} }}"#);
                let config: Config =
                    anyhow::Context::context(serde_json::from_str(&json), "unwrap")?;
                assert_eq!(
                    config.kdf_iterations, None,
                    "expected kdf_iterations to fall back to None for {kdf_json}"
                );
            }

            // A valid value is still preserved through the same deserializer.
            let config: Config = anyhow::Context::context(
                serde_json::from_str(r#"{ "server": "x", "kdf_iterations": 600000 }"#),
                "unwrap",
            )?;
            assert_eq!(config.kdf_iterations.map(KdfIterations::get), Some(600_000));
            Ok(())
        }

        #[test]
        fn test_config_serialization_excludes_tokens() -> anyhow::Result<()> {
            // Tokens held in memory must NOT be written back to config.json;
            // they are persisted separately via keyring / tokens.json.
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: Some("secret-access".to_string()),
                refresh_token: Some("secret-refresh".to_string()),
                token_expiry: Some(9_999_999_999),
                ..Default::default()
            };

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;

            assert!(
                !json.contains("access_token"),
                "access_token must not appear in config.json"
            );
            assert!(
                !json.contains("refresh_token"),
                "refresh_token must not appear in config.json"
            );
            assert!(
                !json.contains("token_expiry"),
                "token_expiry must not appear in config.json"
            );
            assert!(
                !json.contains("secret-access"),
                "token value must not appear in config.json"
            );
            assert!(json.contains("vault.example.com"));
            Ok(())
        }

        #[test]
        fn test_config_with_org_keys() -> anyhow::Result<()> {
            let mut config = Config::default();
            config.org_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "encrypted-key-1".to_string(),
            );
            config.org_keys.insert(
                OrgId::new("org-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "encrypted-key-2".to_string(),
            );

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;
            assert!(json.contains("org-1"));
            assert!(json.contains("encrypted-key-1"));

            let deserialized: Config =
                anyhow::Context::context(serde_json::from_str(&json), "unwrap")?;
            assert_eq!(deserialized.org_keys.len(), 2);
            assert_eq!(
                deserialized.org_keys.get("org-1"),
                Some(&"encrypted-key-1".to_string())
            );
            Ok(())
        }
    }

    // File I/O tests using tempdir
    // Note: These tests use direct file operations to avoid environment variable issues
    mod file_io_tests {
        use super::*;
        use std::fs;
        use tempfile::TempDir;

        #[test]
        fn test_config_dir_returns_path() {
            // Just verify it doesn't error
            let result = Config::config_dir();
            assert!(result.is_ok());
        }

        #[test]
        fn test_config_path_is_config_json() -> anyhow::Result<()> {
            let result = Config::config_path();
            assert!(result.is_ok());
            let path = anyhow::Context::context(result, "unwrap")?;
            assert!(path.ends_with("config.json"));
            Ok(())
        }

        #[test]
        fn test_keys_path_is_keys_json() -> anyhow::Result<()> {
            let result = Config::keys_path();
            assert!(result.is_ok());
            let path = anyhow::Context::context(result, "unwrap")?;
            assert!(path.ends_with("keys.json"));

            Ok(())
        }

        // Test direct serialization/deserialization without filesystem
        #[test]
        fn test_config_save_load_roundtrip() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let config_path = temp_dir.path().join("config.json");

            let config = Config {
                server: Some("https://test.example.com".to_string()),
                client_id: Some("test-client".to_string()),
                email: Some("test@example.com".to_string()),
                access_token: Some("test-token".to_string()),
                kdf_iterations: KdfIterations::new(100_000),
                ..Default::default()
            };

            // Save manually to temp location
            let content =
                anyhow::Context::context(serde_json::to_string_pretty(&config), "unwrap")?;
            anyhow::Context::context(fs::write(&config_path, &content), "unwrap")?;

            // Load manually from temp location
            let loaded_content =
                anyhow::Context::context(fs::read_to_string(&config_path), "unwrap")?;
            let loaded: Config =
                anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

            assert_eq!(loaded.server, config.server);
            assert_eq!(loaded.client_id, config.client_id);
            assert_eq!(loaded.email, config.email);
            assert_eq!(loaded.kdf_iterations, config.kdf_iterations);
            Ok(())
        }

        #[test]
        fn test_delete_keys_file() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("keys.json");

            // Create a file
            anyhow::Context::context(fs::write(&keys_path, "{}"), "unwrap")?;
            assert!(keys_path.exists());

            // Delete it
            anyhow::Context::context(fs::remove_file(&keys_path), "unwrap")?;
            assert!(!keys_path.exists());
            Ok(())
        }

        #[test]
        fn test_delete_nonexistent_keys_ok() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("nonexistent.json");

            // Should not panic when file doesn't exist
            if keys_path.exists() {
                anyhow::Context::context(fs::remove_file(&keys_path), "unwrap")?;
            }
            // No error expected
            Ok(())
        }

        #[test]
        fn test_clear_config_fields() -> anyhow::Result<()> {
            let mut config = Config {
                server: Some("https://test.example.com".to_string()),
                client_id: Some("test-client".to_string()),
                access_token: Some("test-token".to_string()),
                refresh_token: Some("refresh-token".to_string()),
                token_expiry: Some(1_234_567_890),
                encrypted_key: Some("encrypted-key".to_string()),
                encrypted_private_key: Some("private-key".to_string()),
                crypto_keys: Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32])),
                ..Default::default()
            };
            config.org_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "key".to_string(),
            );
            config.org_crypto_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]),
            );

            let _mock = MockKeyring::install()?;
            let temp = TempDir::new()?;
            let mut config = config.with_config_dir(temp.path());
            config.save()?;
            config.clear()?;

            assert!(config.access_token.is_none());
            assert!(config.refresh_token.is_none());
            assert!(config.token_expiry.is_none());
            assert!(config.crypto_keys.is_none());
            assert!(config.encrypted_key.is_none());
            assert!(config.encrypted_private_key.is_none());
            assert!(config.org_keys.is_empty());
            assert!(config.org_crypto_keys.is_empty());

            assert!(config.server.is_none());
            assert!(config.client_id.is_none());
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_never_writes_through_symlink() -> anyhow::Result<()> {
            use std::os::unix::fs::symlink;

            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let target_path = temp_dir.path().join("target.json");
            let link_path = temp_dir.path().join("config.json");

            // Target holds original content; a symlink sits where write_secure writes.
            anyhow::Context::context(fs::write(&target_path, "original"), "unwrap")?;
            anyhow::Context::context(symlink(&target_path, &link_path), "unwrap")?;

            anyhow::Context::context(write_secure(&link_path, b"malicious-overwrite"), "unwrap")?;

            // write_secure must never write THROUGH the symlink: the linked-to
            // target is untouched. The atomic temp-file+rename replaces the
            // symlink entry itself with a regular file holding the new content.
            assert_eq!(
                fs::read_to_string(&target_path).context("unwrap")?,
                "original"
            );
            assert_eq!(
                fs::read_to_string(&link_path).context("unwrap")?,
                "malicious-overwrite"
            );
            // The link has been replaced by a regular file (not followed).
            assert!(
                fs::symlink_metadata(&link_path)
                    .context("unwrap")?
                    .file_type()
                    .is_file()
            );
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_uses_atomic_temp_file_rename() -> anyhow::Result<()> {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("config.json");

            // First write establishes an inode; the second must replace it via
            // temp-file+rename (a brand-new inode), not truncate in place (which
            // would keep the same inode).
            anyhow::Context::context(write_secure(&path, b"first"), "unwrap")?;
            let original_ino = anyhow::Context::context(fs::metadata(&path), "unwrap")?.ino();

            anyhow::Context::context(write_secure(&path, b"second"), "unwrap")?;

            // Content is complete and correct.
            assert_eq!(fs::read_to_string(&path).context("unwrap")?, "second");
            // Atomic rename replaced the file with a new inode.
            let new_ino = anyhow::Context::context(fs::metadata(&path), "unwrap")?.ino();
            assert_ne!(
                new_ino, original_ino,
                "write_secure must rename a new temp file over the target, not truncate in place"
            );
            // No temp-file litter remains in the directory.
            let leftover: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".tmp"))
                    .collect();
            assert!(
                leftover.is_empty(),
                "temp files should be renamed away, found {leftover:?}"
            );
            // Permissions are exactly owner-only 0o600.
            assert_eq!(
                fs::metadata(&path).context("unwrap")?.permissions().mode() & 0o777,
                0o600
            );
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_cleans_temp_file_and_reports_first_error() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let target_dir = temp_dir.path().join("target-dir");
            anyhow::Context::context(fs::create_dir(&target_dir), "unwrap")?;

            let err = anyhow::Context::context(
                write_secure(&target_dir, b"content").err(),
                "renaming a temp file onto a directory must fail",
            )?;
            let message = err.to_string();

            // The failure is a rename error, not an exhausted retry loop: only
            // an AlreadyExists collision is retried.
            assert!(
                message.contains("Failed to rename onto"),
                "unexpected error: {message}"
            );
            assert!(
                !message.contains("Failed to create unique temporary file"),
                "a non-AlreadyExists error must not be retried 100 times: {message}"
            );
            // The failed attempt must remove its temp file, leaving no litter.
            let leftover: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".tmp"))
                    .collect();
            assert!(
                leftover.is_empty(),
                "failed writes must remove the temp file, found {leftover:?}"
            );
            Ok(())
        }
    }
}
