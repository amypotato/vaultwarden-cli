use super::unix_now;
use crate::config::{Config, LoggedInLocked, LoggedOut, LogoutOutcome, Session, SessionStore};
use anyhow::Result;

/// Remove the active session keys, preserving any biometric enrollment.
///
/// # Errors
///
/// Returns an error if not logged in or saved keys cannot be removed.
pub fn lock() -> Result<Session<LoggedInLocked>> {
    finish_lock(&SessionStore::for_sync_call(&Config::default())?)
}

/// Wait asynchronously for any pending session write, then lock.
///
/// # Errors
/// Returns an error if acquiring the lock or updating session state fails.
pub async fn lock_async() -> Result<Session<LoggedInLocked>> {
    finish_lock(&SessionStore::acquire(&Config::default()).await?)
}

fn finish_lock(store: &SessionStore) -> Result<Session<LoggedInLocked>> {
    let locked = store.lock()?;
    println!("Vault locked.");
    Ok(locked)
}

impl std::fmt::Display for LogoutOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LoggedOut => "Logged out successfully.",
            Self::AlreadyLoggedOut => "Not currently logged in.",
        })
    }
}

/// Log out of the current session, clearing stored credentials and config.
///
/// # Errors
///
/// Returns an error if the session cannot be loaded, the stored client
/// secret cannot be deleted, or the config cannot be cleared.
pub fn logout() -> Result<Session<LoggedOut>> {
    finish_logout(&SessionStore::for_sync_call(&Config::default())?)
}

/// Wait asynchronously for any pending session write, then logout.
///
/// # Errors
/// Returns an error if acquiring the lock or updating session state fails.
pub async fn logout_async() -> Result<Session<LoggedOut>> {
    finish_logout(&SessionStore::acquire(&Config::default()).await?)
}

fn finish_logout(store: &SessionStore) -> Result<Session<LoggedOut>> {
    let (session, outcome) = store.logout()?;
    println!("{outcome}");
    Ok(session)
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

fn token_expiry_message(expiry: i64, now: i64) -> String {
    if expiry > now {
        let remaining = expiry - now;
        let hours = remaining / 3600;
        let minutes = (remaining % 3600) / 60;
        format!("Token expires in: {hours}h {minutes}m")
    } else {
        "Token: Expired (will refresh on next request)".to_string()
    }
}

#[cfg(test)]
mod tests;
