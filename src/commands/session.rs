use super::{token_expiry_message, unix_now};
use crate::config::{self, Config, LoggedInLocked, LoggedOut, Session, SessionLock};
use anyhow::Result;

/// Remove the active session keys, preserving any biometric enrollment.
///
/// # Errors
///
/// Returns an error if not logged in or saved keys cannot be removed.
pub fn lock() -> Result<Session<LoggedInLocked>> {
    let guard = SessionLock::for_sync_call(&Config::token_refresh_lock_path()?)?;
    let mut session = Config::load_auth_session()?;
    session.config.session_revision = guard.invalidate()?;
    // Even an unavailable token must not prevent clearing the active keys.
    session.config.delete_saved_keys()?;
    let locked = session.require_logged_in()?;
    println!("Vault locked.");
    Ok(locked)
}

/// Log out of the current session, clearing stored credentials and config.
///
/// # Errors
///
/// Returns an error if the session cannot be loaded, the stored client
/// secret cannot be deleted, or the config cannot be cleared.
pub fn logout() -> Result<Session<LoggedOut>> {
    let guard = SessionLock::for_sync_call(&Config::token_refresh_lock_path()?)?;
    let session = Config::load_auth_session()?;
    let mut config = session.config;
    // Try logging out - if not logged in, just return success
    if config.is_logged_in() || config.client_id.is_some() {
        // Delete stored client secret
        if let Some(client_id) = &config.client_id {
            config::delete_client_secret(client_id)?;
        }
        config.clear_locked(&guard)?;
        println!("Logged out successfully.");
    } else {
        println!("Not currently logged in.");
    }
    Ok(Session {
        config,
        _state: std::marker::PhantomData,
    })
}

/// Print the current login status.
///
/// # Errors
///
/// Returns an error if the persisted config cannot be loaded.
pub fn status() -> Result<()> {
    let config = Config::load()?;

    if !config.is_logged_in() {
        println!("Status: Not logged in");
        return Ok(());
    }

    println!("Status: Logged in");
    if let Some(server) = &config.server {
        println!("Server: {server}");
    }
    if let Some(client_id) = &config.client_id {
        println!("Client ID: {client_id}");
    }
    if let Some(email) = &config.email {
        println!("Email: {email}");
    }

    // Check token expiry
    if let Some(expiry) = config.token_expiry {
        let now = unix_now()?;
        println!("{}", token_expiry_message(expiry, now));
    }

    if config.is_unlocked() {
        println!("Vault: Unlocked");
    } else {
        println!("Vault: Locked");
    }

    Ok(())
}

#[cfg(test)]
mod tests;
