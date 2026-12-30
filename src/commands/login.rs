use super::{CommandOptions, login_org_summary, token_expiry_from_lifetime, unix_now};
use crate::api::ApiClient;
use crate::config::{self, Config, LoggedInLocked, Session, SessionLock};
use crate::crypto::KdfIterations;
use anyhow::{Context, Result};
use zeroize::Zeroizing;

/// Authenticate with the Bitwarden server and persist the resulting session.
///
/// # Errors
///
/// Returns an error if the server is unreachable, credentials are missing,
/// authentication or post-login sync fails, or the session cannot be saved.
pub async fn login(
    server: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    opts: &CommandOptions,
) -> Result<Session<LoggedInLocked>> {
    let mut session = Config::load_auth_session()?;
    let config = &mut session.config;

    // Use provided values or existing config
    let server = server
        .or_else(|| config.server.take())
        .context("Server URL is required. Use --server or set it previously.")?;
    let client_id = client_id
        .or_else(|| config.client_id.take())
        .context("Client ID is required. Use --client-id.")?;
    let client_secret = Zeroizing::new(match client_secret {
        Some(secret) => secret,
        None => config::server_secret_entry(&server, &client_id)?
            .get_password()
            .context("Client secret is required for this server. Use --client-secret.")?,
    });

    let api = ApiClient::new_with_flags(&server, opts.allow_insecure_http)?;

    // Check server is reachable
    println!("Connecting to {server}...");
    if !api.check_server().await? {
        anyhow::bail!("Server is not reachable");
    }

    // Perform login
    println!("Authenticating...");
    let token_response = api.login(&client_id, &client_secret).await?;

    // Calculate token expiry
    let expiry = token_expiry_from_lifetime(unix_now()?, token_response.expires_in)?;

    // Fetch the profile before staging configuration so the access token can
    // move into the config instead of being cloned for the sync request.
    let sync_response = api.sync(&token_response.access_token).await?;

    // Stage configuration in memory. Persist only after the post-login sync
    // succeeds, so a token success followed by sync failure cannot leave a
    // partially logged-in session on disk.
    config.server = Some(server);
    config.client_id = Some(client_id.clone());
    config.access_token = Some(token_response.access_token);
    config.refresh_token = token_response.refresh_token;
    config.token_expiry = Some(expiry);
    config.encrypted_key = token_response.key;
    config.kdf_iterations = token_response.kdf_iterations.and_then(KdfIterations::new);

    // Email and organization keys are owned by the profile, so move them
    // directly into the config.
    let profile = sync_response.profile;
    config.email = Some(profile.email);
    config
        .encrypted_private_key
        .clone_from(&profile.private_key);

    // Store organization keys
    config.org_keys.clear();
    for org in profile.organizations {
        if let Some(key) = org.key {
            config.org_keys.insert(org.id, key);
        }
    }
    let guard = SessionLock::acquire(config).await?;
    #[cfg(target_os = "macos")]
    let previous = config.reload_auth()?;
    config.session_revision = guard.invalidate()?;
    // Cleanup depends on the persisted identity, even when its tokens are gone.
    #[cfg(target_os = "macos")]
    if previous.client_id.is_some() {
        previous.delete_saved_keys()?;
        if previous.vault_binding()? != config.vault_binding()? {
            previous.delete_touch_id()?;
            previous.delete_login_credentials()?;
        }
    }
    config.save()?;

    // Best-effort secure storage: some environments (headless/minimal Linux) don't provide
    // an activatable secret service over D-Bus.
    let server = config.server.as_deref().context("Missing login server")?;
    if let Err(err) = config::server_secret_entry(server, &client_id)
        .and_then(|entry| Ok(entry.set_password(&client_secret)?))
    {
        eprintln!("Warning: Could not store client secret in system keyring: {err}");
        eprintln!(
            "You can keep using this session. If you need to login again later, pass --client-secret."
        );
    }

    println!("Login successful!");
    if let Some(summary) = login_org_summary(config.org_keys.len()) {
        println!("{summary}");
    }
    println!("Run 'vaultwarden-cli unlock' to unlock the vault.");
    Ok(session.into_logged_in_locked())
}

#[cfg(test)]
mod tests;
