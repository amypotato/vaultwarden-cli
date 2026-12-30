//! Typed session states and transitions.
use super::{Config, SessionLock};
use anyhow::Result;
use std::collections::HashMap;

// ── Session lifecycle marker types ─────────────────────────────────────────
//
// These zero-sized types encode the Config session state at compile time,
// replacing runtime is_logged_in() / is_unlocked() checks with type-safe
// method dispatch.

/// Marker trait for session states (sealed).
pub trait SessionState: std::fmt::Debug + Clone + Send + 'static {}

/// Not logged in — no server or access token.
#[derive(Debug, Clone, Copy)]
pub struct LoggedOut;
impl SessionState for LoggedOut {}

/// Logged in but vault is locked — has access token but no decrypted keys.
#[derive(Debug, Clone, Copy)]
pub struct LoggedInLocked;
impl SessionState for LoggedInLocked {}

/// Logged in and vault is unlocked — has access token and decrypted keys.
#[derive(Debug, Clone, Copy)]
pub struct LoggedInUnlocked;
impl SessionState for LoggedInUnlocked {}

/// A typed wrapper over [`Config`] that encodes the session state at compile time.
///
/// `Session<S>` replaces runtime `is_logged_in()` / `is_unlocked()` checks
/// with compile-time type enforcement.  Methods that require a particular
/// session state only exist on the matching `Session<S>` variant.
///
/// # State transitions
///
/// | Operation | From → To |
/// |---|---|
/// | `login()` | `Session<LoggedOut>` → `Result<Session<LoggedInLocked>>` |
/// | `unlock()` | `Session<LoggedInLocked>` → `Result<Session<LoggedInUnlocked>>` |
/// | `lock()` | `Session<LoggedInUnlocked>` → `Session<LoggedInLocked>` |
/// | `logout()` | any logged-in state → `Session<LoggedOut>` |
#[derive(Debug, Clone)]
pub struct Session<S: SessionState> {
    pub config: Config,
    pub _state: std::marker::PhantomData<S>,
}

// ── Runtime-to-compile-time bridges ────────────────────────────────────────

impl Session<LoggedOut> {
    /// Check at runtime that the inner Config is logged in and return a
    /// `Session<LoggedInLocked>`.  This is the bridge between the dynamic
    /// disk state and compile-time type safety.
    ///
    /// # Errors
    ///
    /// Returns an error if the config is not logged in (no access token or
    /// server).
    pub fn require_logged_in(self) -> Result<Session<LoggedInLocked>> {
        if self.config.is_logged_in() {
            Ok(Session {
                config: self.config,
                _state: std::marker::PhantomData,
            })
        } else {
            anyhow::bail!("Not logged in. Please run 'vaultwarden-cli login' first.");
        }
    }

    /// Check at runtime that the inner Config is unlocked and return a
    /// `Session<LoggedInUnlocked>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is locked or the user is not logged in.
    pub fn require_unlocked(self) -> Result<Session<LoggedInUnlocked>> {
        let session = self.require_logged_in()?;
        anyhow::ensure!(
            session.is_unlocked(),
            "Vault is locked. Please run 'vaultwarden-cli unlock' first."
        );
        Ok(session.into_unlocked())
    }
}

impl<S: SessionState> std::ops::Deref for Session<S> {
    type Target = Config;
    fn deref(&self) -> &Config {
        &self.config
    }
}

// ── Session state transitions ──────────────────────────────────────────────

impl Config {
    /// Convenience: load from disk and wrap in `Session<LoggedOut>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the config cannot be loaded from disk.
    pub fn load_session() -> Result<Session<LoggedOut>> {
        Ok(Session {
            config: Self::load()?,
            _state: std::marker::PhantomData,
        })
    }
}

impl Session<LoggedOut> {
    /// Transition from logged-out to logged-in-locked after a successful login.
    /// This does NOT perform the login — it's a type-safe wrapper for code that
    /// has already populated the Config fields.
    #[must_use]
    pub fn into_logged_in_locked(self) -> Session<LoggedInLocked> {
        Session {
            config: self.config,
            _state: std::marker::PhantomData,
        }
    }
}

impl Session<LoggedInLocked> {
    /// Transition from logged-in-locked to logged-in-unlocked after a successful
    /// unlock.  This does NOT perform the unlock — it's a type-safe wrapper.
    #[must_use]
    pub fn into_unlocked(self) -> Session<LoggedInUnlocked> {
        Session {
            config: self.config,
            _state: std::marker::PhantomData,
        }
    }

    /// Logout: clear session state and return to logged-out.
    ///
    /// # Errors
    ///
    /// Returns an error if clearing the persisted session state fails.
    pub fn logout(mut self) -> Result<Session<LoggedOut>> {
        self.config.clear()?;
        Ok(Session {
            config: self.config,
            _state: std::marker::PhantomData,
        })
    }
}

impl Session<LoggedInUnlocked> {
    /// Lock: remove decrypted keys and return to locked state.
    ///
    /// # Errors
    ///
    /// Returns an error if the saved keys cannot be deleted.
    pub fn lock(self) -> Result<Session<LoggedInLocked>> {
        let mut config = self.config;
        let guard = SessionLock::for_sync_call(&config.token_refresh_lock_file_path()?)?;
        config.session_revision = guard.invalidate()?;
        config.delete_saved_keys()?;
        config.crypto_keys = None;
        config.org_crypto_keys = HashMap::new();
        Ok(Session {
            config,
            _state: std::marker::PhantomData,
        })
    }

    /// Logout: clear session state and return to logged-out.
    ///
    /// # Errors
    ///
    /// Returns an error if clearing the persisted session state fails.
    pub fn logout(mut self) -> Result<Session<LoggedOut>> {
        self.config.clear()?;
        Ok(Session {
            config: self.config,
            _state: std::marker::PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CryptoKeys;

    fn logged_out(config: Config) -> Session<LoggedOut> {
        Session {
            config,
            _state: std::marker::PhantomData,
        }
    }

    #[test]
    fn require_logged_in_accepts_both_token_and_server() -> anyhow::Result<()> {
        let session = logged_out(Config {
            access_token: Some("token".to_string()),
            server: Some("https://vault.example.com".to_string()),
            ..Default::default()
        });
        let locked = anyhow::Context::context(
            session.require_logged_in(),
            "token and server present should succeed",
        )?;
        assert_eq!(locked.access_token.as_deref(), Some("token"));
        assert_eq!(locked.server.as_deref(), Some("https://vault.example.com"));
        Ok(())
    }

    #[test]
    fn require_logged_in_rejects_token_without_server() -> anyhow::Result<()> {
        let session = logged_out(Config {
            access_token: Some("token".to_string()),
            server: None,
            ..Default::default()
        });
        let err = anyhow::Context::context(
            session.require_logged_in().err(),
            "token without server must be rejected",
        )?;
        assert!(
            err.to_string().contains("Not logged in"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn require_logged_in_rejects_server_without_token() -> anyhow::Result<()> {
        let session = logged_out(Config {
            access_token: None,
            server: Some("https://vault.example.com".to_string()),
            ..Default::default()
        });
        let err = anyhow::Context::context(
            session.require_logged_in().err(),
            "server without token must be rejected",
        )?;
        assert!(
            err.to_string().contains("Not logged in"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn require_unlocked_rejects_keys_without_login() -> Result<()> {
        let session = logged_out(Config {
            crypto_keys: Some(CryptoKeys::from_key_bytes([1; 32], [2; 32])),
            ..Default::default()
        });
        let err =
            anyhow::Context::context(session.require_unlocked().err(), "accepted orphan keys")?;
        assert!(err.to_string().contains("Not logged in"));
        Ok(())
    }

    #[test]
    fn require_unlocked_accepts_present_keys() -> anyhow::Result<()> {
        let session = logged_out(Config {
            server: Some("https://vault.example".into()),
            access_token: Some("test".into()),
            crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
            ..Default::default()
        });
        let unlocked =
            anyhow::Context::context(session.require_unlocked(), "present keys should unlock")?;
        assert!(unlocked.crypto_keys.is_some());
        Ok(())
    }

    #[test]
    fn require_unlocked_rejects_server_without_token_as_not_logged_in() -> anyhow::Result<()> {
        let session = logged_out(Config {
            crypto_keys: None,
            access_token: None,
            server: Some("https://vault.example.com".to_string()),
            ..Default::default()
        });
        let err = anyhow::Context::context(
            session.require_unlocked().err(),
            "server without token must report not logged in",
        )?;
        assert!(
            err.to_string().contains("Not logged in"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn require_unlocked_rejects_token_without_server_as_not_logged_in() -> anyhow::Result<()> {
        let session = logged_out(Config {
            crypto_keys: None,
            access_token: Some("token".to_string()),
            server: None,
            ..Default::default()
        });
        let err = anyhow::Context::context(
            session.require_unlocked().err(),
            "token without server must report not logged in",
        )?;
        assert!(
            err.to_string().contains("Not logged in"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn require_unlocked_reports_locked_vault_when_logged_in_without_keys() -> anyhow::Result<()> {
        let session = logged_out(Config {
            crypto_keys: None,
            access_token: Some("token".to_string()),
            server: Some("https://vault.example.com".to_string()),
            ..Default::default()
        });
        let err = anyhow::Context::context(
            session.require_unlocked().err(),
            "logged-in session without keys must report locked",
        )?;
        assert!(
            err.to_string().contains("Vault is locked"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn deref_exposes_inner_config_not_a_default() {
        let session = Session::<LoggedInLocked> {
            config: Config {
                access_token: Some("deref-token".to_string()),
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            },
            _state: std::marker::PhantomData,
        };
        assert_eq!(session.access_token.as_deref(), Some("deref-token"));
        assert_eq!(session.server.as_deref(), Some("https://vault.example.com"));
    }
}
