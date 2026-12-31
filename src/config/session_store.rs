//! Acquire the session lock before reading state for a change. The directory
//! is pinned so async tasks cannot accidentally use another thread's override.
use super::{
    Config, KeyLoading, KeyPersistenceOutcome, LoggedInLocked, LoggedInUnlocked, LoggedOut,
    SESSION_LOCK_FILE, Session, SessionRevision, delete_client_secret, session_lock::SessionLock,
};
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;

pub struct SessionStore {
    dir: PathBuf,
    guard: SessionLock,
}

pub enum LogoutOutcome {
    LoggedOut,
    AlreadyLoggedOut,
}

impl SessionStore {
    pub async fn open() -> Result<Self> {
        Self::acquire_in(Config::config_dir()?).await
    }

    pub async fn acquire(config: &Config) -> Result<Self> {
        Self::acquire_in(config.effective_config_dir()?).await
    }

    async fn acquire_in(dir: PathBuf) -> Result<Self> {
        let guard = SessionLock::acquire(dir.join(SESSION_LOCK_FILE)).await?;
        Ok(Self { dir, guard })
    }

    pub fn open_sync() -> Result<Self> {
        Self::sync_in(Config::config_dir()?)
    }

    pub(super) fn for_sync_call(config: &Config) -> Result<Self> {
        Self::sync_in(config.effective_config_dir()?)
    }

    fn sync_in(dir: PathBuf) -> Result<Self> {
        let guard = SessionLock::for_sync_call(&dir.join(SESSION_LOCK_FILE))?;
        Ok(Self { dir, guard })
    }

    fn load_auth(&self) -> Result<Config> {
        Config::read_config(self.dir.clone(), KeyLoading::Skip)
    }

    fn invalidate(&self) -> Result<SessionRevision> {
        self.guard.invalidate()
    }

    // Cleanup must work with missing tokens, but never on a replacement login.
    fn revalidate(&self, snapshot: &Config) -> Result<Config> {
        let current = self.load_auth()?;
        ensure!(
            current.session_revision == snapshot.session_revision
                && current.session_binding()? == snapshot.session_binding()?,
            "Session changed. Please try again."
        );
        Ok(current)
    }

    pub fn current_login(&self, snapshot: &Config) -> Result<Config> {
        let current = self.revalidate(snapshot)?;
        ensure!(current.is_logged_in(), "Session changed. Please try again.");
        Ok(current)
    }

    /// A server-reported change invalidates every local unlock method. Check
    /// the snapshot again so a delayed sync cannot revoke a newer login.
    pub fn reject_changed_vault<T>(&self, snapshot: &Config) -> Result<T> {
        let mut current = self.revalidate(snapshot)?;
        if let Err(error) = current.clear_locked(&self.guard) {
            // A keyring failure must not leave the old session usable.
            Config::default()
                .with_config_dir(&self.dir)
                .save()
                .context("Vault key changed and session revocation failed")?;
            return Err(error).context("Vault key changed. Local credential cleanup failed");
        }
        anyhow::bail!("Vault key or key derivation settings changed. Please login again.")
    }

    pub(super) fn clear_snapshot(&self, config: &mut Config) -> Result<()> {
        self.revalidate(config)?;
        config.clear_locked(&self.guard)
    }

    pub(super) fn lock_snapshot(&self, config: &Config) -> Result<Session<LoggedInLocked>> {
        self.lock_config(self.revalidate(config)?)
    }

    pub fn lock(&self) -> Result<Session<LoggedInLocked>> {
        self.lock_config(self.load_auth()?)
    }

    fn lock_config(&self, mut config: Config) -> Result<Session<LoggedInLocked>> {
        config.session_revision = self.invalidate()?;
        // Even a missing token must not prevent clearing the active keys.
        config.delete_saved_keys()?;
        Session::new(config).require_logged_in()
    }

    pub fn logout(&self) -> Result<(Session<LoggedOut>, LogoutOutcome)> {
        let mut config = self.load_auth()?;
        let outcome = if config.is_logged_in() || config.client_id.is_some() {
            if let Some(client_id) = &config.client_id {
                delete_client_secret(client_id)?;
            }
            config.clear_locked(&self.guard)?;
            LogoutOutcome::LoggedOut
        } else {
            // Cancel even a first login that is still in flight.
            config.session_revision = self.invalidate()?;
            LogoutOutcome::AlreadyLoggedOut
        };
        Ok((Session::new(config), outcome))
    }

    #[cfg(target_os = "macos")]
    pub fn disable_touch_id(&self) -> Result<()> {
        let config = self.load_auth()?;
        ensure!(config.client_id.is_some(), "Not logged in.");
        self.invalidate()?;
        config.delete_touch_id()
    }
}

impl Config {
    fn clear_locked(&mut self, guard: &SessionLock) -> Result<()> {
        self.session_revision = guard.invalidate()?;
        // All Keychain lookups need the original account identifier.
        self.delete_saved_keys()?;
        #[cfg(target_os = "macos")]
        self.delete_touch_id()?;
        self.delete_login_credentials()?;
        *self = Self {
            session_revision: self.session_revision,
            config_dir_override: self.config_dir_override.take(),
            ..Self::default()
        };
        self.save()
    }
}

/// No lock is held during the network requests. Keep the starting revision
/// separate from the account information replaced by the login response.
pub struct PendingLogin {
    pub config: Config,
    started_at: SessionRevision,
}

impl PendingLogin {
    pub fn begin() -> Result<Self> {
        let config = Config::load_auth_session()?.config;
        Ok(Self {
            started_at: config.session_revision,
            config,
        })
    }

    pub async fn commit(self, client_secret: &str) -> Result<Session<LoggedInLocked>> {
        let mut config = self.config;
        let store = SessionStore::acquire(&config).await?;
        let previous = store.load_auth()?;
        ensure!(
            previous.session_revision == self.started_at,
            "Session changed during login. Please try again."
        );
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("Failed to create login ID: {e}"))?;
        config.login_id = Some(id);
        config.session_revision = store.invalidate()?;
        // The incoming account can have orphaned keys even on a first login.
        config.remove_keys_for_login()?;
        if previous.client_id.is_some() && previous.client_id != config.client_id {
            previous.remove_keys_for_login()?;
        }
        let same_vault =
            previous.client_id.is_some() && previous.vault_binding()? == config.vault_binding()?;
        config.touch_id_reprompt = same_vault && previous.touch_id_reprompt;
        if previous.client_id.is_some() && !same_vault {
            #[cfg(target_os = "macos")]
            previous.delete_touch_id()?;
            previous.delete_login_credentials()?;
        }
        config.save()?;

        // Best-effort secure storage: some environments (headless/minimal Linux) don't provide
        // an activatable secret service over D-Bus.
        let server = config.server.as_deref().context("Missing login server")?;
        let client_id = config
            .client_id
            .as_deref()
            .context("Missing login client ID")?;
        if let Err(err) = super::server_secret_entry(server, client_id)
            .and_then(|entry| Ok(entry.set_password(client_secret)?))
        {
            eprintln!("Warning: Could not store client secret in system keyring: {err}");
            eprintln!(
                "You can keep using this session. If you need to login again later, pass --client-secret."
            );
        }

        Session::new(config).require_logged_in()
    }
}

pub enum KeySource {
    Password,
    #[cfg(target_os = "macos")]
    Enrollment(Vec<u8>),
    #[cfg(target_os = "macos")]
    TouchId(Vec<u8>),
}

/// Keys prepared outside the session lock, before the final account check.
pub struct PendingUnlock {
    pub config: Config,
    pub source: KeySource,
}

impl PendingUnlock {
    pub async fn commit(mut self) -> Result<Session<LoggedInUnlocked>> {
        let config = &mut self.config;
        let guard = SessionStore::acquire(config).await?;
        let current = guard.current_login(config)?;
        ensure!(
            current.access_token == config.access_token,
            "Token changed during unlock. Please try again."
        );
        ensure!(config.is_unlocked(), "Missing decrypted vault keys");
        match self.source {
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

        Session::new(self.config).require_unlocked()
    }
}

#[cfg(test)]
mod tests;
