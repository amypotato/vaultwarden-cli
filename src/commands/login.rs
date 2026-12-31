use super::{CommandOptions, token_expiry_from_lifetime, unix_now};
use crate::api::ApiClient;
use crate::config::{self, LoggedInLocked, PendingLogin, Session};
use crate::crypto::KdfIterations;
use crate::models::{KdfType, TokenResponse};
use anyhow::{Context, Result};
use zeroize::Zeroizing;

fn login_iterations(response: &TokenResponse) -> Result<Option<KdfIterations>> {
    anyhow::ensure!(
        matches!(response.kdf, None | Some(KdfType::Pbkdf2)),
        "This vault requires an unsupported key derivation method"
    );
    response
        .kdf_iterations
        .map(|n| KdfIterations::new(n).context("Invalid key derivation iteration count"))
        .transpose()
}

fn login_key(token: Option<String>, profile: Option<String>) -> Result<Option<String>> {
    if let (Some(a), Some(b)) = (&token, &profile) {
        anyhow::ensure!(a == b, "Vault key changed during login. Please try again.");
    }
    Ok(token.or(profile))
}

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
    let mut pending = PendingLogin::begin()?;
    let config = &mut pending.config;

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

    let iterations = login_iterations(&token_response)?;

    // Calculate token expiry
    let expiry = token_expiry_from_lifetime(unix_now()?, token_response.expires_in)?;

    // Fetch the profile before staging configuration so the access token can
    // move into the config instead of being cloned for the sync request.
    let sync_response = api.sync(&token_response.access_token).await?;

    // Stage configuration in memory. Persist only after the post-login sync
    // succeeds, so a token success followed by sync failure cannot leave a
    // partially logged-in session on disk.
    config.server = Some(server);
    config.client_id = Some(client_id);
    config.access_token = Some(token_response.access_token);
    config.refresh_token = token_response.refresh_token;
    config.token_expiry = Some(expiry);
    let profile = sync_response.profile;
    config.encrypted_key = login_key(token_response.key, profile.key)?;
    config.kdf_iterations = iterations;
    config.email = Some(profile.email);
    config.encrypted_private_key = profile.private_key;

    // Store organization keys
    config.org_keys.clear();
    for org in profile.organizations {
        if let Some(key) = org.key {
            config.org_keys.insert(org.id, key);
        }
    }
    let session = pending.commit(&client_secret).await?;
    println!("Login successful!");
    if let Some(summary) = login_org_summary(session.org_keys.len()) {
        println!("{summary}");
    }
    println!("Run 'vaultwarden-cli unlock' to unlock the vault.");
    Ok(session)
}

fn login_org_summary(org_count: usize) -> Option<String> {
    (org_count > 0).then(|| format!("Found {org_count} organization(s)."))
}

#[cfg(test)]
mod tests;
