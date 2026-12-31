//! Acquire the session lock before reading state for a change. The directory
//! is pinned so async tasks cannot accidentally use another thread's override.
use super::{
    Config, KeyLoading, LoggedInLocked, LoggedOut, Session, SessionLock, SessionRevision,
    delete_client_secret,
};
use anyhow::{Result, ensure};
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
    pub async fn acquire(config: &Config) -> Result<Self> {
        Ok(Self {
            dir: config.effective_config_dir()?,
            guard: SessionLock::acquire(config).await?,
        })
    }

    pub fn for_sync_call(config: &Config) -> Result<Self> {
        Ok(Self {
            dir: config.effective_config_dir()?,
            guard: SessionLock::for_sync_call(&config.token_refresh_lock_file_path()?)?,
        })
    }

    pub fn load_auth(&self) -> Result<Config> {
        Config::read_config(self.dir.clone(), KeyLoading::Skip)
    }

    pub fn invalidate(&self) -> Result<SessionRevision> {
        self.guard.invalidate()
    }

    pub fn current_login(&self, config: &Config) -> Result<Config> {
        let current = self.load_auth()?;
        ensure!(
            current.is_logged_in()
                && current.session_revision == config.session_revision
                && current.vault_binding()? == config.vault_binding()?,
            "Session changed. Please try again."
        );
        Ok(current)
    }

    pub fn lock(&self) -> Result<Session<LoggedInLocked>> {
        let mut config = self.load_auth()?;
        config.session_revision = self.invalidate()?;
        // Even a missing token must not prevent clearing the active keys.
        config.delete_saved_keys()?;
        Session {
            config,
            _state: std::marker::PhantomData,
        }
        .require_logged_in()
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
            LogoutOutcome::AlreadyLoggedOut
        };
        Ok((
            Session {
                config,
                _state: std::marker::PhantomData,
            },
            outcome,
        ))
    }

    #[cfg(target_os = "macos")]
    pub fn disable_touch_id(&self) -> Result<()> {
        let config = self.load_auth()?;
        ensure!(config.client_id.is_some(), "Not logged in.");
        self.invalidate()?;
        config.delete_touch_id()
    }
}
