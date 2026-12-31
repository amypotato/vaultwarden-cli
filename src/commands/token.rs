//! Refresh only after reloading the current session under the writer lock.
use super::unix_now;
use crate::api::{ApiClient, HttpPolicy};
use crate::config::{Config, SessionStore};
use crate::models::{KdfType, TokenResponse};
use anyhow::{Context, Result};

pub(super) fn token_expiry_from_lifetime(now: i64, expires_in: i64) -> Result<i64> {
    if expires_in <= 0 {
        anyhow::bail!("Server returned invalid token lifetime: expires_in must be positive");
    }

    now.checked_add(expires_in)
        .context("Server returned invalid token lifetime: expires_in is too large")
}

fn changes_vault(response: &TokenResponse, config: &Config) -> bool {
    response
        .key
        .as_ref()
        .is_some_and(|key| config.encrypted_key.as_ref() != Some(key))
        || response.kdf.is_some_and(|kdf| kdf != KdfType::Pbkdf2)
        || response
            .kdf_iterations
            .is_some_and(|n| n != config.kdf_iterations.unwrap_or_default().get())
}

pub(super) async fn ensure_valid_token(
    config: &mut Config,
    http_policy: HttpPolicy,
) -> Result<&str> {
    if token_needs_refresh(config)? {
        refresh_token(config, http_policy).await?;
    }
    config
        .access_token
        .as_deref()
        .context("Not logged in. Please run 'vaultwarden-cli login' first.")
}

async fn refresh_token(config: &mut Config, http_policy: HttpPolicy) -> Result<()> {
    let store = SessionStore::acquire(config).await?;
    let mut current = store.current_login(config)?;
    if token_needs_refresh(&current)? {
        let refresh_token = current
            .refresh_token
            .take()
            .context("Token expired. Please login again.")?;
        let api = ApiClient::from_config_with_flags(&current, http_policy)?;
        let response = api
            .refresh_token(&refresh_token)
            .await
            .context("Token expired and refresh failed. Please login again.")?;
        if changes_vault(&response, &current) {
            return store.reject_changed_vault(&current);
        }
        current.token_expiry = Some(token_expiry_from_lifetime(
            unix_now()?,
            response.expires_in,
        )?);
        current.access_token = Some(response.access_token);
        current.refresh_token = response.refresh_token;
        current.save()?;
    }

    // Keep the caller's decrypted keys while adopting the latest credentials.
    config.access_token = current.access_token;
    config.refresh_token = current.refresh_token;
    config.token_expiry = current.token_expiry;
    Ok(())
}

fn token_needs_refresh(config: &Config) -> Result<bool> {
    let Some(expiry) = config.token_expiry else {
        return Ok(false);
    };
    Ok(unix_now()? >= expiry.saturating_sub(60))
}

#[cfg(test)]
mod tests;
