// Clone-density rationale: the remaining `.clone()` calls in this module are
// owned-boundary copies required by borrowed inputs, owned output values, or
// names stored in more than one owner (env-var value and collision maps).
// See docs/clone-density.md for the audit and per-site justification.

use anyhow::{Context, Result};
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::process::{Command, ExitStatus};
use std::str::FromStr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::api::{ApiClient, HttpPolicy};
use crate::config::{Config, SessionStore};
use crate::crypto::CryptoKeys;

use crate::models::{
    Cipher, CipherData, CipherOutput, CipherType, CollectionId, FieldOutput, FolderId, OrgId,
    Reprompt,
};

mod login;
mod reprompt;
mod session;
mod token;
mod unlock;

pub use login::login;
pub use session::{lock, lock_async, logout, logout_async, status};
use token::{ensure_valid_token, token_expiry_from_lifetime};
pub use unlock::{
    UnlockMethod, disable_touch_id, disable_touch_id_async, unlock, unlock_with_method,
};

fn system_time_to_unix_seconds(time: SystemTime) -> Result<i64> {
    let duration = time
        .duration_since(UNIX_EPOCH)
        .context("System clock is before the Unix epoch")?;
    i64::try_from(duration.as_secs()).context("System time exceeds supported Unix timestamp range")
}

fn unix_now() -> Result<i64> {
    system_time_to_unix_seconds(SystemTime::now())
}

/// Policy for plaintext JSON output when stdout is not a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlaintextJsonPolicy {
    /// Permit plaintext JSON output.
    Allow,
    /// Reject plaintext JSON output unless stdout is a terminal.
    #[default]
    Deny,
}

impl PlaintextJsonPolicy {
    /// Return whether plaintext JSON output is permitted.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Whether list output should be JSON or plain env-var names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListOutputMode {
    /// Emit pretty-printed JSON.
    Json,
    /// Emit plain env-var names.
    #[default]
    Plain,
}

impl ListOutputMode {
    /// Return whether JSON output is requested.
    #[must_use]
    const fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Whether a cipher field appears in decrypted output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldInclusion {
    /// Include the field.
    Include,
    /// Omit the field.
    Omit,
}

impl FieldInclusion {
    /// Return whether the field is included.
    #[must_use]
    const fn is_included(self) -> bool {
        matches!(self, Self::Include)
    }
}

/// Whether ciphertext values are decrypted or preserved as empty placeholders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldDecryption {
    /// Decrypt the ciphertext.
    Decrypt,
    /// Preserve presence without decrypting.
    Preserve,
}

impl FieldDecryption {
    /// Return whether ciphertext is decrypted.
    #[must_use]
    const fn is_decrypted(self) -> bool {
        matches!(self, Self::Decrypt)
    }
}

/// Options controlling connection behaviour for commands that talk to Vaultwarden.
///
/// The [`Default`] implementation preserves the original secure-only behaviour
/// (HTTPS required). Callers that only need to set one field can use struct-update
/// syntax: `CommandOptions { allow_insecure_http: HttpPolicy::AllowInsecure, ..Default::default() }`.
#[derive(Debug, Default, Clone)]
pub struct CommandOptions {
    /// Permit `http://` server URLs. Has the same effect as
    /// `VAULTWARDEN_ALLOW_HTTP=1` but takes precedence over it.
    /// Defaults to [`HttpPolicy::RequireHttps`].
    pub allow_insecure_http: HttpPolicy,

    /// Permit plaintext JSON output when stdout is not a terminal.
    /// JSON output includes decrypted secret fields and is otherwise rejected
    /// for non-interactive stdout to avoid accidental capture.
    pub allow_plaintext_json: PlaintextJsonPolicy,

    /// Whether stdout should be treated as an interactive terminal for
    /// plaintext JSON output policy.
    pub json_stdout_is_terminal: bool,
}

#[derive(Debug)]
pub enum CommandOutcome {
    Success,
    ChildExit(ExitStatus),
}

impl CommandOutcome {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Success => 0,
            Self::ChildExit(status) => status.code().unwrap_or(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, argy::FromArgValue)]
pub enum OutputFormat {
    Json,
    Env,
    Value,
    Password,
    Username,
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json => write!(f, "json"),
            Self::Env => write!(f, "env"),
            Self::Value => write!(f, "value"),
            Self::Password => write!(f, "password"),
            Self::Username => write!(f, "username"),
        }
    }
}

impl CommandOptions {
    #[must_use]
    pub fn for_cli(http_policy: HttpPolicy, plaintext_json_policy: PlaintextJsonPolicy) -> Self {
        Self {
            allow_insecure_http: http_policy,
            allow_plaintext_json: plaintext_json_policy,
            json_stdout_is_terminal: io::stdout().is_terminal(),
        }
    }
}

fn ensure_plaintext_json_allowed(opts: &CommandOptions) -> Result<()> {
    if opts.allow_plaintext_json.is_allowed() || opts.json_stdout_is_terminal {
        return Ok(());
    }

    anyhow::bail!(
        "Plaintext JSON output includes decrypted secrets and is blocked when stdout is not a terminal. Pass --allow-plaintext-json or set VAULTWARDEN_ALLOW_PLAINTEXT_JSON=true to intentionally allow capture."
    )
}

struct SyncContext {
    config: Config,
    access_token: String,
    api: ApiClient,
    sync_response: crate::models::SyncResponse,
}

impl SyncContext {
    // A direct response may omit the re-prompt flag. Require a matching
    // synced item and honor protection reported by either endpoint.
    async fn lookup_id(&self, item: &str) -> Result<Option<Cipher>> {
        let mut cipher = match self.api.cipher_by_id(&self.access_token, item).await {
            Ok(cipher) => cipher,
            Err(err) if err.is::<serde_json::Error>() => return Err(err),
            Err(_) => return Ok(None),
        };
        anyhow::ensure!(cipher.id == item, "Cipher response has an unexpected ID");
        let synced = self
            .sync_response
            .ciphers
            .iter()
            .find(|c| c.id == cipher.id)
            .context("Requested item is missing from vault sync")?;
        if synced.reprompt == Reprompt::MasterPassword {
            cipher.reprompt = Reprompt::MasterPassword;
        }
        Ok(Some(cipher))
    }

    // The filtered endpoint can return a subset of the fields from sync.
    // Preserve a re-prompt requirement reported by either response.
    async fn filtered(
        &self,
        org: Option<&str>,
        collection: Option<&str>,
        kind: Option<CipherType>,
    ) -> Result<Vec<Cipher>> {
        let mut items = self
            .api
            .ciphers_filtered(&self.access_token, org, collection, kind)
            .await?
            .data;
        let protected: HashSet<_> = self
            .sync_response
            .ciphers
            .iter()
            .filter(|item| item.reprompt == Reprompt::MasterPassword)
            .map(|item| &item.id)
            .collect();
        for item in &mut items {
            if protected.contains(&item.id) {
                item.reprompt = Reprompt::MasterPassword;
            }
        }
        Ok(items)
    }
}

struct ApiContext {
    config: Config,
    access_token: String,
    api: ApiClient,
}

impl ApiContext {
    async fn sync(&self) -> Result<crate::models::SyncResponse> {
        let response = self.api.sync(&self.access_token).await?;
        if let Some(key) = &response.profile.key
            && self.config.encrypted_key.as_ref() != Some(key)
        {
            return SessionStore::acquire(&self.config)
                .await?
                .reject_changed_vault(&self.config);
        }
        Ok(response)
    }
}

async fn load_api_context(http_policy: HttpPolicy) -> Result<ApiContext> {
    let session = Config::load_session()?;
    let unlocked = session.require_unlocked()?;
    let mut config = unlocked.config;
    let access_token = ensure_valid_token(&mut config, http_policy)
        .await?
        .to_owned();
    let api = ApiClient::from_config_with_flags(&config, http_policy)?;
    Ok(ApiContext {
        config,
        access_token,
        api,
    })
}

async fn load_sync_context(http_policy: HttpPolicy) -> Result<SyncContext> {
    let ctx = load_api_context(http_policy).await?;
    let sync_response = ctx.sync().await?;
    Ok(SyncContext {
        config: ctx.config,
        access_token: ctx.access_token,
        api: ctx.api,
        sync_response,
    })
}

fn resolve_org_and_collection_filters(
    sync_response: &crate::models::SyncResponse,
    config: &Config,
    org_filter: Option<&str>,
    collection_filter: Option<&str>,
) -> Result<(Option<OrgId>, Option<CollectionId>)> {
    let org_id_filter = org_filter
        .map(|org| resolve_org_id(&sync_response.profile, org))
        .transpose()?;
    let collection_id_filter = collection_filter
        .map(|col| {
            resolve_collection_id(
                &sync_response.collections,
                col,
                org_id_filter.as_deref(),
                config,
            )
        })
        .transpose()?;
    Ok((org_id_filter, collection_id_filter))
}

fn cipher_matches_filters(
    cipher: &Cipher,
    org_id_filter: Option<&str>,
    collection_id_filter: Option<&str>,
    folder_id_filter: Option<&str>,
) -> bool {
    if let Some(oid) = org_id_filter
        && cipher.organization_id.as_deref() != Some(oid)
    {
        return false;
    }
    if let Some(fid) = folder_id_filter
        && cipher.folder_id.as_deref() != Some(fid)
    {
        return false;
    }
    if let Some(cid) = collection_id_filter
        && !cipher.collection_ids.iter().any(|id| id == cid)
    {
        return false;
    }
    true
}

#[cfg(test)]
fn find_cipher_output(
    ciphers: &[Cipher],
    config: &Config,
    mut predicate: impl FnMut(&CipherOutput) -> bool,
    matches_filters: impl Fn(&Cipher) -> bool,
) -> Option<CipherOutput> {
    for cipher in ciphers {
        if !matches_filters(cipher) {
            continue;
        }
        let Ok(keys) = get_cipher_keys(config, cipher) else {
            continue;
        };
        if let Ok(output) = decrypt_cipher(cipher, &keys)
            && predicate(&output)
        {
            return Some(output);
        }
    }
    None
}

/// Extract the hostname from a URI-like string, stripping scheme, userinfo,
/// port, path, query, and fragment. For a bare hostname (no `://`), the whole
/// trimmed string is treated as the host. Returns `None` for empty input.
fn uri_host(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Detect scheme: "scheme://host/...". Only treat `user@host` as userinfo
    // when a scheme is present, since a bare `user@host` is far more likely a
    // username/email search than a URI authority.
    let (has_scheme, no_scheme) = match raw.split_once("://") {
        Some((_, rest)) => (true, rest),
        None => (false, raw),
    };
    let no_userinfo = if has_scheme {
        no_scheme
            .rsplit_once('@')
            .map_or(no_scheme, |(_, rest)| rest)
    } else {
        no_scheme
    };
    // Strip path, query, and fragment, leaving the authority (host[:port]).
    let authority = no_userinfo
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(no_userinfo);
    // Strip the port, handling bracketed IPv6 literals.
    let host = if authority.starts_with('[') {
        authority
            .get(1..)
            .and_then(|rest| rest.split(']').next())
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let host = host.trim();
    if host.is_empty() { None } else { Some(host) }
}

/// Hostname/anchor-aware URI match: true when `cipher_uri`'s hostname equals
/// `query_host` or is a subdomain of it (a `.`-anchored suffix). This is a
/// strict replacement for unanchored substring matching: lookalike hosts such
/// as `example.com.evil.org` or `notexample.com` never match a search for
/// `example.com`.
fn hostname_matches(query_host: &str, cipher_uri: &str) -> bool {
    let Some(cipher_host) = uri_host(cipher_uri) else {
        return false;
    };
    let query = query_host.to_lowercase();
    let cipher = cipher_host.to_lowercase();
    cipher == query || cipher.ends_with(&format!(".{query}"))
}

fn cipher_uri_matches(uri: &str, keys: &CryptoKeys, cipher: &Cipher) -> bool {
    let query_host = uri_host(uri);

    let uri_matches = |cipher_uri: &str| -> bool {
        let Some(query_host) = query_host else {
            return false;
        };
        match try_decrypt(keys, Some(cipher_uri)) {
            Ok(Some(decrypted)) => hostname_matches(query_host, &decrypted),
            Ok(None) => false,
            Err(err) => {
                eprintln!(
                    "Warning: Failed to decrypt URI for cipher {}: {err}",
                    cipher.id
                );
                false
            }
        }
    };

    if let Some(login_uris) = cipher.cipher_data.as_ref().and_then(|cd| match cd {
        CipherData::Login(l) => l.uris.as_ref(),
        _ => None,
    }) {
        for uri_data in login_uris {
            if let Some(uri_value) = uri_data.uri.as_deref()
                && uri_matches(uri_value)
            {
                return true;
            }
        }
    }

    if let Some(data) = cipher.data.as_ref() {
        if let Some(data_uri) = data.uri.as_deref()
            && uri_matches(data_uri)
        {
            return true;
        }

        if let Some(data_uris) = data.uris.as_ref() {
            for uri_data in data_uris {
                if let Some(uri_value) = uri_data.uri.as_deref()
                    && uri_matches(uri_value)
                {
                    return true;
                }
            }
        }
    }

    false
}

fn cipher_has_usable_totp(cipher: &Cipher, keys: &CryptoKeys) -> bool {
    if !matches!(cipher.cipher_data, Some(CipherData::Login(_))) {
        return false;
    }
    let Some(encrypted_totp) = cipher
        .cipher_data
        .as_ref()
        .and_then(|data| match data {
            CipherData::Login(login) => login.totp.as_deref(),
            _ => None,
        })
        .or_else(|| cipher.data.as_ref().and_then(|data| data.totp.as_deref()))
        .filter(|totp| !totp.trim().is_empty())
    else {
        return false;
    };
    // Search only needs the presence of a seed until the item is verified.
    if cipher.reprompt == Reprompt::MasterPassword {
        return true;
    }
    match keys.decrypt_to_string(encrypted_totp) {
        Ok(totp) => !totp.trim().is_empty(),
        Err(err) => {
            eprintln!(
                "Warning: Failed to decrypt TOTP seed for cipher {}: {err}",
                cipher.id
            );
            false
        }
    }
}

fn cipher_matches_totp_search(
    cipher: &Cipher,
    keys: &CryptoKeys,
    query: &str,
    query_lower: &str,
) -> bool {
    if query.len() >= 8
        && cipher
            .id
            .as_str()
            .get(..query.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(query))
    {
        return true;
    }

    let username = (cipher.reprompt == Reprompt::None)
        .then(|| cipher.get_username())
        .flatten();
    for encrypted in [cipher.get_name(), username] {
        let Some(encrypted) = encrypted else {
            continue;
        };
        match keys.decrypt_to_string(encrypted) {
            Ok(value) => {
                if value.to_lowercase().contains(query_lower) {
                    return true;
                }
            }
            Err(err) => {
                eprintln!(
                    "Warning: Failed to decrypt search field for cipher {}: {err}",
                    cipher.id
                );
            }
        }
    }

    cipher_uri_matches(query, keys, cipher)
}

fn ambiguous_uri_message(uri: &str, count: usize) -> String {
    format!(
        "URI '{uri}' is ambiguous; {count} vault items match case-insensitively. Use an item id to disambiguate."
    )
}

fn find_cipher_by_uri<'a>(
    ciphers: &'a [Cipher],
    config: &Config,
    uri: &str,
    matches_filters: impl Fn(&Cipher) -> bool,
) -> Result<&'a Cipher> {
    let matches: Vec<&Cipher> = ciphers
        .iter()
        .filter(|cipher| matches_filters(cipher))
        .filter(|cipher| match get_cipher_keys(config, cipher) {
            Ok(keys) => cipher_uri_matches(uri, &keys, cipher),
            Err(err) => {
                eprintln!("Warning: No keys for cipher {}: {err}", cipher.id);
                false
            }
        })
        .collect();

    match matches.as_slice() {
        [cipher] => Ok(cipher),
        [] => anyhow::bail!("No item found with URI containing '{uri}'"),
        matches => anyhow::bail!("{}", ambiguous_uri_message(uri, matches.len())),
    }
}

fn ambiguous_item_name_message(raw_name: &str, count: usize) -> String {
    format!(
        "item name '{raw_name}' is ambiguous; {count} vault items match case-insensitively. Use an item id to disambiguate."
    )
}

fn find_cipher_by_name_or_id<'a>(
    ciphers: &'a [Cipher],
    config: &Config,
    name_or_id: &str,
    matches_filters: impl Fn(&Cipher) -> bool,
) -> Result<&'a Cipher> {
    if let Some(cipher) = ciphers
        .iter()
        .find(|c| c.id == name_or_id && matches_filters(c))
    {
        return Ok(cipher);
    }

    let name_lower = name_or_id.to_lowercase();
    let mut matching_ciphers = Vec::new();
    for cipher in ciphers {
        if !matches_filters(cipher) {
            continue;
        }
        let Ok(keys) = get_cipher_keys(config, cipher) else {
            continue;
        };
        if let Ok(Some(name)) = try_decrypt(&keys, cipher.get_name())
            && name.to_lowercase() == name_lower
        {
            matching_ciphers.push(cipher);
        }
    }

    match matching_ciphers.as_slice() {
        [cipher] => Ok(cipher),
        [] => anyhow::bail!("Item '{name_or_id}' not found"),
        matches => anyhow::bail!("{}", ambiguous_item_name_message(name_or_id, matches.len())),
    }
}

async fn decrypt_selected(
    cipher: &Cipher,
    config: &Config,
    profile: CipherDecryptionProfile,
) -> Result<CipherOutput> {
    reprompt::verify(config, cipher).await?;
    let keys = get_cipher_keys(config, cipher)?;
    decrypt_cipher_with_profile(cipher, &keys, profile)
}

fn get_cipher_keys<'a>(config: &'a Config, cipher: &Cipher) -> Result<Cow<'a, CryptoKeys>> {
    let Some(owner) = config.get_keys_for_cipher(cipher.organization_id.as_deref()) else {
        if let Some(org_id) = &cipher.organization_id {
            anyhow::bail!("Organization key not available for org {org_id}. Try re-logging in.");
        }
        anyhow::bail!("No decryption keys available");
    };
    let Some(key) = &cipher.encrypted_key else {
        return Ok(Cow::Borrowed(owner));
    };
    owner
        .decrypt_item_key(key)
        .map(Cow::Owned)
        .with_context(|| format!("failed to decrypt item key for cipher {}", cipher.id))
}

fn try_decrypt(keys: &CryptoKeys, encrypted: Option<&str>) -> Result<Option<String>> {
    encrypted.map(|e| keys.decrypt_to_string(e)).transpose()
}

#[cfg(test)]
fn decrypt_cipher(cipher: &Cipher, keys: &CryptoKeys) -> Result<CipherOutput> {
    decrypt_cipher_with_profile(cipher, keys, CipherDecryptionProfile::full())
}

#[derive(Debug, Clone, Copy)]
struct CipherDecryptionProfile {
    username: FieldInclusion,
    password: FieldInclusion,
    uri: FieldInclusion,
    notes: FieldInclusion,
    field_names: FieldInclusion,
    field_values: FieldDecryption,
    ssh_public_key: FieldInclusion,
    ssh_private_key: FieldInclusion,
    ssh_fingerprint: FieldInclusion,
    decrypt_present_standard_values: FieldDecryption,
    /// Private sentinel to prevent direct field construction.
    /// Use `CipherDecryptionProfile::full()`, `::run_env()`,
    /// `::list_env_names()`, or `::interpolation()` instead.
    _private: (),
}

impl CipherDecryptionProfile {
    const fn full() -> Self {
        Self {
            username: FieldInclusion::Include,
            password: FieldInclusion::Include,
            uri: FieldInclusion::Include,
            notes: FieldInclusion::Include,
            field_names: FieldInclusion::Include,
            field_values: FieldDecryption::Decrypt,
            ssh_public_key: FieldInclusion::Include,
            ssh_private_key: FieldInclusion::Include,
            ssh_fingerprint: FieldInclusion::Include,
            decrypt_present_standard_values: FieldDecryption::Decrypt,
            _private: (),
        }
    }

    const fn run_env() -> Self {
        Self {
            username: FieldInclusion::Include,
            password: FieldInclusion::Include,
            uri: FieldInclusion::Include,
            notes: FieldInclusion::Omit,
            field_names: FieldInclusion::Omit,
            field_values: FieldDecryption::Preserve,
            ssh_public_key: FieldInclusion::Include,
            ssh_private_key: FieldInclusion::Include,
            ssh_fingerprint: FieldInclusion::Include,
            decrypt_present_standard_values: FieldDecryption::Decrypt,
            _private: (),
        }
    }

    const fn list_env_names() -> Self {
        Self {
            username: FieldInclusion::Include,
            password: FieldInclusion::Include,
            uri: FieldInclusion::Include,
            notes: FieldInclusion::Omit,
            field_names: FieldInclusion::Include,
            field_values: FieldDecryption::Preserve,
            ssh_public_key: FieldInclusion::Include,
            ssh_private_key: FieldInclusion::Include,
            ssh_fingerprint: FieldInclusion::Include,
            decrypt_present_standard_values: FieldDecryption::Preserve,
            _private: (),
        }
    }

    const fn interpolation(component: &str) -> Self {
        let component = component.as_bytes();
        Self {
            username: match component {
                b"username" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            password: match component {
                b"password" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            uri: match component {
                b"uri" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            notes: match component {
                b"notes" | b"note" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            field_names: FieldInclusion::Include,
            field_values: FieldDecryption::Decrypt,
            ssh_public_key: match component {
                b"ssh_public_key" | b"public_key" | b"publickey" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            ssh_private_key: match component {
                b"ssh_private_key" | b"private_key" | b"privatekey" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            ssh_fingerprint: match component {
                b"ssh_fingerprint" | b"fingerprint" => FieldInclusion::Include,
                _ => FieldInclusion::Omit,
            },
            decrypt_present_standard_values: FieldDecryption::Decrypt,
            _private: (),
        }
    }
}

fn decrypt_optional_cipher_subfield(
    keys: &CryptoKeys,
    encrypted: Option<&str>,
    cipher_id: &str,
    field_name: &str,
    inclusion: FieldInclusion,
    decryption: FieldDecryption,
) -> Result<Option<String>> {
    if !inclusion.is_included() {
        return Ok(None);
    }
    if decryption.is_decrypted() {
        try_decrypt(keys, encrypted)
            .with_context(|| format!("failed to decrypt {field_name} for cipher {cipher_id}"))
    } else {
        Ok(encrypted.map(|_| String::new()))
    }
}

fn decrypt_cipher_with_profile(
    cipher: &Cipher,
    keys: &CryptoKeys,
    profile: CipherDecryptionProfile,
) -> Result<CipherOutput> {
    let name = cipher.get_name().context("Cipher has no name")?;
    let decrypted_name = keys
        .decrypt_to_string(name)
        .with_context(|| format!("failed to decrypt name for cipher {}", cipher.id))?;

    let decrypted_username = decrypt_optional_cipher_subfield(
        keys,
        cipher.get_username(),
        &cipher.id,
        "username",
        profile.username,
        profile.decrypt_present_standard_values,
    )?;
    let decrypted_password = decrypt_optional_cipher_subfield(
        keys,
        cipher.get_password(),
        &cipher.id,
        "password",
        profile.password,
        profile.decrypt_present_standard_values,
    )?;
    let decrypted_uri = decrypt_optional_cipher_subfield(
        keys,
        cipher.get_uri(),
        &cipher.id,
        "URI",
        profile.uri,
        profile.decrypt_present_standard_values,
    )?;
    let decrypted_notes = decrypt_optional_cipher_subfield(
        keys,
        cipher.get_notes(),
        &cipher.id,
        "notes",
        profile.notes,
        profile.decrypt_present_standard_values,
    )?;

    let decrypted_fields = decrypt_cipher_fields(cipher, keys, profile)?;

    let (ssh_public_key, ssh_private_key, ssh_fingerprint) =
        decrypt_cipher_ssh_keys(cipher, keys, profile)?;

    Ok(CipherOutput {
        id: cipher.id.to_string(),
        cipher_type: cipher
            .cipher_data
            .as_ref()
            .map_or(String::new(), |cd| cd.cipher_type().to_string()),
        name: decrypted_name,
        username: decrypted_username,
        password: decrypted_password, // secrets-ignore: derived test data
        uri: decrypted_uri,
        notes: decrypted_notes,
        fields: decrypted_fields,
        ssh_public_key,
        ssh_private_key,
        ssh_fingerprint,
    })
}

fn decrypt_cipher_fields(
    cipher: &Cipher,
    keys: &CryptoKeys,
    profile: CipherDecryptionProfile,
) -> Result<Option<Vec<FieldOutput>>> {
    if !profile.field_names.is_included() {
        return Ok(None);
    }
    cipher
        .get_fields()
        .map(|fields| {
            fields
                .iter()
                .enumerate()
                .filter_map(|(index, field)| {
                    let encrypted_name = field.name.as_ref()?;
                    Some((index, field, encrypted_name))
                })
                .map(|(index, field, encrypted_name)| {
                    let name = keys.decrypt_to_string(encrypted_name).with_context(|| {
                        format!(
                            "failed to decrypt custom field name at index {index} for cipher {}",
                            cipher.id
                        )
                    })?;
                    let value = field
                        .value
                        .as_ref()
                        .map(|encrypted_value| {
                            if !profile.field_values.is_decrypted() {
                                return Ok(String::new());
                            }
                            keys.decrypt_to_string(encrypted_value).with_context(|| {
                                format!(
                                    "failed to decrypt custom field '{name}' value for cipher {}",
                                    cipher.id
                                )
                            })
                        })
                        .transpose()?
                        .unwrap_or_else(String::new);
                    Ok(FieldOutput {
                        name,
                        value,
                        hidden: field.r#type.is_hidden(),
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()
}

fn decrypt_cipher_ssh_keys(
    cipher: &Cipher,
    keys: &CryptoKeys,
    profile: CipherDecryptionProfile,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let ssh_key_data = cipher.cipher_data.as_ref().and_then(|cd| {
        if let CipherData::SshKey(s) = cd {
            Some(s)
        } else {
            None
        }
    });
    let ssh_public_key = decrypt_optional_cipher_subfield(
        keys,
        ssh_key_data.and_then(|s| s.public_key.as_deref()),
        &cipher.id,
        "SSH public key",
        profile.ssh_public_key,
        profile.decrypt_present_standard_values,
    )?;
    let ssh_private_key = decrypt_optional_cipher_subfield(
        keys,
        ssh_key_data.and_then(|s| s.private_key.as_deref()),
        &cipher.id,
        "SSH private key",
        profile.ssh_private_key,
        profile.decrypt_present_standard_values,
    )?;
    let ssh_fingerprint = decrypt_optional_cipher_subfield(
        keys,
        ssh_key_data.and_then(|s| s.fingerprint.as_deref()),
        &cipher.id,
        "SSH fingerprint",
        profile.ssh_fingerprint,
        profile.decrypt_present_standard_values,
    )?;
    Ok((ssh_public_key, ssh_private_key, ssh_fingerprint))
}

fn resolve_org_id(profile: &crate::models::Profile, org_filter: &str) -> Result<OrgId> {
    let matched = profile.organizations.iter().find(|o| {
        o.id == org_filter
            || o.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(org_filter))
    });
    Ok(matched
        .with_context(|| format!("Organization '{org_filter}' not found"))?
        .id
        .clone())
}

fn resolve_collection_id(
    collections: &[crate::models::Collection],
    collection_filter: &str,
    org_id_filter: Option<&str>,
    config: &Config,
) -> Result<CollectionId> {
    // Try exact ID match first
    if let Some(c) = collections.iter().find(|c| c.id == collection_filter) {
        return Ok(c.id.clone());
    }

    // Try decrypted name match — collection names are encrypted with the org key.
    // A collection name can exist in multiple organizations, so unscoped name
    // matches must not depend on sync ordering.
    let mut matches = Vec::new();
    for col in collections {
        if let Some(oid) = org_id_filter
            && col.organization_id != oid
        {
            continue;
        }
        let Some(keys) = config.get_keys_for_cipher(Some(col.organization_id.as_str())) else {
            continue;
        };
        if let Ok(name) = keys.decrypt_to_string(&col.name)
            && name.eq_ignore_ascii_case(collection_filter)
        {
            matches.push(col);
        }
    }

    match matches.as_slice() {
        [col] => Ok(col.id.clone()),
        [] => anyhow::bail!("Collection '{collection_filter}' not found"),
        matches => anyhow::bail!(
            "Collection '{collection_filter}' is ambiguous; {} collections match case-insensitively. Use a collection id or --org to disambiguate.",
            matches.len()
        ),
    }
}

fn output_matches_search(output: &CipherOutput, search_lower: &str) -> bool {
    output.name.to_lowercase().contains(search_lower)
        || output
            .username
            .as_ref()
            .is_some_and(|u| u.to_lowercase().contains(search_lower))
        || output
            .uri
            .as_ref()
            .is_some_and(|u| u.to_lowercase().contains(search_lower))
        || output
            .ssh_public_key
            .as_ref()
            .is_some_and(|k| k.to_lowercase().contains(search_lower))
        || output
            .ssh_fingerprint
            .as_ref()
            .is_some_and(|f| f.to_lowercase().contains(search_lower))
}

/// Whether an empty JSON array should be emitted when no items match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyJsonArrayPolicy {
    /// Print `[]` when no items match.
    Emit,
    /// Print the plain-text empty result.
    Suppress,
}

impl EmptyJsonArrayPolicy {
    /// Return whether an empty JSON array is emitted.
    #[must_use]
    const fn is_emit(self) -> bool {
        matches!(self, Self::Emit)
    }
}

/// List cipher items matching the given filters.
///
/// # Errors
///
/// Returns an error if the vault data cannot be loaded or an item cannot be
/// decrypted.
pub async fn list(
    type_filter: Option<String>,
    search: Option<String>,
    org_filter: Option<String>,
    collection_filter: Option<String>,
    output_mode: ListOutputMode,
    opts: &CommandOptions,
) -> Result<()> {
    list_with_json_empty_array(
        type_filter,
        search,
        org_filter,
        collection_filter,
        output_mode,
        EmptyJsonArrayPolicy::Suppress,
        opts,
    )
    .await
}

/// List cipher items, outputting an empty JSON array when none match.
///
/// # Errors
///
/// Returns an error if the vault data cannot be loaded or an item cannot be
/// decrypted.
pub async fn list_items(
    type_filter: Option<String>,
    search: Option<String>,
    org_filter: Option<String>,
    collection_filter: Option<String>,
    opts: &CommandOptions,
) -> Result<()> {
    list_with_json_empty_array(
        type_filter,
        search,
        org_filter,
        collection_filter,
        ListOutputMode::Json,
        EmptyJsonArrayPolicy::Emit,
        opts,
    )
    .await
}

async fn list_with_json_empty_array(
    type_filter: Option<String>,
    search: Option<String>,
    org_filter: Option<String>,
    collection_filter: Option<String>,
    output_mode: ListOutputMode,
    empty_json_array: EmptyJsonArrayPolicy,
    opts: &CommandOptions,
) -> Result<()> {
    let ctx = load_sync_context(opts.allow_insecure_http).await?;
    let (org_id_filter, collection_id_filter) = resolve_org_and_collection_filters(
        &ctx.sync_response,
        &ctx.config,
        org_filter.as_deref(),
        collection_filter.as_deref(),
    )?;
    let cipher_type_filter = type_filter
        .as_deref()
        .map(CipherType::from_str)
        .transpose()
        .map_err(|_err| {
            anyhow::anyhow!(
                "Invalid type filter: {}. Use: login, note, card, identity, ssh",
                type_filter.as_deref().unwrap_or("")
            )
        })?;

    let filtered_ciphers;
    let ciphers_source = if org_id_filter.is_some()
        || collection_id_filter.is_some()
        || cipher_type_filter.is_some()
    {
        filtered_ciphers = ctx
            .filtered(
                org_id_filter.as_deref(),
                collection_id_filter.as_deref(),
                cipher_type_filter,
            )
            .await?;
        filtered_ciphers.as_slice()
    } else {
        ctx.sync_response.ciphers.as_slice()
    };

    if output_mode.is_json() {
        ensure_plaintext_json_allowed(opts)?;
    }
    let search_lower = search.as_ref().map(|s| s.to_lowercase());
    let mut outputs: Vec<CipherOutput> = Vec::new();
    for cipher in ciphers_source.iter().filter(|c| {
        cipher_matches_filters(
            c,
            org_id_filter.as_deref(),
            collection_id_filter.as_deref(),
            None,
        ) && cipher_type_filter.is_none_or(|cipher_type| {
            c.cipher_data
                .as_ref()
                .is_some_and(|cd| cd.cipher_type() == cipher_type)
        })
    }) {
        let keys = match get_cipher_keys(&ctx.config, cipher) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("Warning: No keys for cipher {}: {}", cipher.id, e);
                continue;
            }
        };

        // Protected items are discoverable by name. Never search their
        // decrypted values or turn a denied prompt into a skipped item.
        let protected = cipher.reprompt == Reprompt::MasterPassword;
        if protected
            && let Some(term) = &search_lower
            && !try_decrypt(&keys, cipher.get_name())?
                .is_some_and(|name| name.to_lowercase().contains(term))
        {
            continue;
        }
        let profile = if output_mode.is_json() {
            reprompt::verify(&ctx.config, cipher).await?;
            CipherDecryptionProfile::full()
        } else if search_lower.is_some() && !protected {
            CipherDecryptionProfile::full()
        } else {
            CipherDecryptionProfile::list_env_names()
        };
        match decrypt_cipher_with_profile(cipher, &keys, profile) {
            Ok(output) => {
                if let Some(ref term) = search_lower
                    && !output_matches_search(&output, term)
                {
                    continue;
                }
                outputs.push(output);
            }
            Err(e) => {
                eprintln!("Warning: Failed to decrypt cipher {}: {}", cipher.id, e);
            }
        }
    }

    if outputs.is_empty() && !empty_json_array.is_emit() {
        println!("No items found.");
        return Ok(());
    }

    for line in format_list_output(&outputs, output_mode)? {
        println!("{line}");
    }

    Ok(())
}

fn format_list_output(outputs: &[CipherOutput], mode: ListOutputMode) -> Result<Vec<String>> {
    if mode.is_json() {
        return Ok(vec![serde_json::to_string_pretty(outputs)?]);
    }

    let mut lines: Vec<String> = Vec::new();
    for (idx, output) in outputs.iter().enumerate() {
        let mut had_var = false;

        for name in cipher_env_var_names(output) {
            lines.push(name);
            had_var = true;
        }

        if had_var && idx + 1 < outputs.len() {
            lines.push(String::new());
        }
    }

    Ok(lines)
}

/// Fetch and print a single cipher item by ID, name, or URI.
///
/// # Errors
///
/// Returns an error if the vault data cannot be loaded, the item cannot be
/// found or decrypted, or plaintext JSON output is not permitted.
pub async fn get(
    item: &str,
    format: OutputFormat,
    org_filter: Option<String>,
    collection_filter: Option<String>,
    opts: &CommandOptions,
) -> Result<()> {
    let ctx = load_sync_context(opts.allow_insecure_http).await?;
    if org_filter.is_none()
        && collection_filter.is_none()
        && let Some(cipher) = ctx.lookup_id(item).await?
    {
        return print_selected(&cipher, &ctx.config, format, opts).await;
    }

    let (org_id_filter, collection_id_filter) = resolve_org_and_collection_filters(
        &ctx.sync_response,
        &ctx.config,
        org_filter.as_deref(),
        collection_filter.as_deref(),
    )?;

    let matches = |c: &Cipher| -> bool {
        cipher_matches_filters(
            c,
            org_id_filter.as_deref(),
            collection_id_filter.as_deref(),
            None,
        )
    };

    let filtered_ciphers;
    let ciphers = if org_id_filter.is_some() || collection_id_filter.is_some() {
        filtered_ciphers = ctx
            .filtered(
                org_id_filter.as_deref(),
                collection_id_filter.as_deref(),
                None,
            )
            .await?;
        filtered_ciphers.as_slice()
    } else {
        ctx.sync_response.ciphers.as_slice()
    };

    let cipher = find_cipher_by_name_or_id(ciphers, &ctx.config, item, matches)?;
    print_selected(cipher, &ctx.config, format, opts).await
}

async fn print_selected(
    cipher: &Cipher,
    config: &Config,
    format: OutputFormat,
    opts: &CommandOptions,
) -> Result<()> {
    if format == OutputFormat::Json {
        ensure_plaintext_json_allowed(opts)?;
    }
    let output = decrypt_selected(cipher, config, CipherDecryptionProfile::full()).await?;
    print_cipher_output(&output, format)
}

/// Fetch and print the TOTP code for the matching item.
///
/// # Errors
///
/// Returns an error if the search query is empty or the item cannot be
/// found or decrypted.
pub async fn get_totp(query: &str, opts: &CommandOptions) -> Result<()> {
    let query = query.trim();
    if query.is_empty() {
        anyhow::bail!("TOTP item search cannot be empty");
    }

    let ctx = load_sync_context(opts.allow_insecure_http).await?;
    let cipher = if let Some(cipher) = ctx
        .sync_response
        .ciphers
        .iter()
        .find(|cipher| cipher.id.as_str().eq_ignore_ascii_case(query))
    {
        cipher
    } else {
        let query_lower = query.to_lowercase();
        let mut matches = Vec::new();
        for cipher in ctx
            .sync_response
            .ciphers
            .iter()
            .filter(|cipher| cipher.deleted_date.is_none())
        {
            let Ok(keys) = get_cipher_keys(&ctx.config, cipher) else {
                continue;
            };
            if cipher_matches_totp_search(cipher, &keys, query, &query_lower)
                && cipher_has_usable_totp(cipher, &keys)
            {
                matches.push(cipher);
            }
        }
        match matches.as_slice() {
            [cipher] => *cipher,
            [] => anyhow::bail!("TOTP item '{query}' not found"),
            matches => anyhow::bail!(
                "TOTP search '{query}' is ambiguous; {} vault items match. Use an item id to disambiguate.",
                matches.len()
            ),
        }
    };

    match cipher.cipher_data.as_ref() {
        Some(CipherData::Login(_)) => {}
        _ => anyhow::bail!("Selected item is not a login"),
    }
    let encrypted_totp = cipher
        .cipher_data
        .as_ref()
        .and_then(|data| match data {
            CipherData::Login(login) => login.totp.as_deref(),
            _ => None,
        })
        .or_else(|| cipher.data.as_ref().and_then(|data| data.totp.as_deref()))
        .filter(|totp| !totp.trim().is_empty())
        .context("Selected login has no TOTP seed")?;
    reprompt::verify(&ctx.config, cipher).await?;
    let keys = get_cipher_keys(&ctx.config, cipher)?;
    let seed = keys
        .decrypt_to_string(encrypted_totp)
        .context("Failed to decrypt the selected login TOTP seed")?;
    if seed.trim().is_empty() {
        anyhow::bail!("Selected login has no TOTP seed");
    }
    let timestamp = u64::try_from(unix_now()?).context("System clock is before the Unix epoch")?;
    let code = crate::totp::generate(&seed, timestamp).context("Failed to generate TOTP code")?;
    println!("{code}");
    Ok(())
}

/// Fetch and print a cipher item matching the given URI.
///
/// # Errors
///
/// Returns an error if the vault data cannot be loaded, no matching item is
/// found or it cannot be decrypted, or plaintext JSON output is not
/// permitted.
pub async fn get_by_uri(
    uri: &str,
    format: OutputFormat,
    org_filter: Option<String>,
    collection_filter: Option<String>,
    opts: &CommandOptions,
) -> Result<()> {
    let ctx = load_sync_context(opts.allow_insecure_http).await?;
    let (org_id_filter, collection_id_filter) = resolve_org_and_collection_filters(
        &ctx.sync_response,
        &ctx.config,
        org_filter.as_deref(),
        collection_filter.as_deref(),
    )?;

    let cipher = find_cipher_by_uri(&ctx.sync_response.ciphers, &ctx.config, uri, |c| {
        cipher_matches_filters(
            c,
            org_id_filter.as_deref(),
            collection_id_filter.as_deref(),
            None,
        )
    })?;
    print_selected(cipher, &ctx.config, format, opts).await
}

fn parse_placeholder(placeholder: &str) -> Result<(&str, &str)> {
    let mut parts = placeholder.rsplitn(2, '.');
    let component = parts
        .next()
        .filter(|component| !component.is_empty())
        .context("Expected format name.component")?;
    let name = parts
        .next()
        .filter(|name| !name.is_empty())
        .context("Expected format name.component")?;
    Ok((name, component))
}

fn resolve_component(output: &CipherOutput, component: &str) -> Result<String> {
    match component.to_lowercase().as_str() {
        "username" => output.username.clone().context("Item has no username"),
        "password" => output.password.clone().context("Item has no password"),
        "uri" => output.uri.clone().context("Item has no uri"),
        "notes" | "note" => output.notes.clone().context("Item has no notes"),
        "ssh_public_key" | "public_key" | "publickey" => output
            .ssh_public_key
            .clone()
            .context("Item has no SSH public key"),
        "ssh_private_key" | "private_key" | "privatekey" => output
            .ssh_private_key
            .clone()
            .context("Item has no SSH private key"),
        "ssh_fingerprint" | "fingerprint" => output
            .ssh_fingerprint
            .clone()
            .context("Item has no SSH fingerprint"),
        _ => {
            if let Some(fields) = &output.fields
                && let Some(field) = fields
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(component))
            {
                return Ok(field.value.clone());
            }
            anyhow::bail!("Item has no component '{component}'");
        }
    }
}

/// How unresolved interpolation placeholders are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingPlaceholderPolicy {
    /// Leave unmatched placeholders unchanged and warn.
    Skip,
    /// Fail interpolation when any placeholder is unresolved.
    #[default]
    Fail,
}

impl MissingPlaceholderPolicy {
    /// Return whether missing placeholders are skipped.
    #[must_use]
    pub const fn is_skip(self) -> bool {
        matches!(self, Self::Skip)
    }
}

fn track_missing_placeholder(
    placeholder: &str,
    error: &str,
    full: &str,
    policy: MissingPlaceholderPolicy,
    missing: &mut Vec<String>,
    unmatched: &mut Vec<String>,
) -> String {
    unmatched.push(full.to_string());
    if !policy.is_skip() {
        missing.push(format!("{placeholder}: {error}"));
    }
    full.to_string()
}

fn build_interpolation_indexes<'a>(
    ciphers: &'a [Cipher],
    config: &Config,
) -> (
    HashMap<String, Vec<&'a Cipher>>,
    HashMap<String, &'a Cipher>,
) {
    let mut by_name: HashMap<String, Vec<&'a Cipher>> = HashMap::new();
    let mut by_id: HashMap<String, &'a Cipher> = HashMap::new();

    for cipher in ciphers {
        let Ok(keys) = get_cipher_keys(config, cipher) else {
            continue;
        };
        if let Ok(Some(name)) = try_decrypt(&keys, cipher.get_name()) {
            by_id.insert(cipher.id.to_string(), cipher);
            by_name.entry(name.to_lowercase()).or_default().push(cipher);
        }
    }

    (by_name, by_id)
}

fn interpolation_item<'a>(
    raw_name: &str,
    by_name: &HashMap<String, Vec<&'a Cipher>>,
    by_id: &HashMap<String, &'a Cipher>,
) -> Result<&'a Cipher> {
    if let Some(cipher) = by_id.get(raw_name) {
        return Ok(cipher);
    }
    match by_name.get(&raw_name.to_lowercase()).map(Vec::as_slice) {
        Some([cipher]) => Ok(cipher),
        Some(matches) => anyhow::bail!("{}", ambiguous_item_name_message(raw_name, matches.len())),
        None => anyhow::bail!("item '{raw_name}' not found"),
    }
}

/// Substitute placeholders in the given file with decrypted cipher values.
///
/// # Errors
///
/// Returns an error if the vault data cannot be loaded, the input file
/// cannot be read, or a placeholder cannot be resolved.
pub async fn interpolate(
    file: &str,
    output_file: Option<&str>,
    policy: MissingPlaceholderPolicy,
    opts: &CommandOptions,
) -> Result<()> {
    static PLACEHOLDER_RE: LazyLock<Result<Regex, regex::Error>> =
        LazyLock::new(|| Regex::new(r"\(\(([^\s()]+)\)\)"));
    let api_ctx = load_api_context(opts.allow_insecure_http).await?;
    let input =
        fs::read_to_string(file).with_context(|| format!("Failed to read file '{file}'"))?;
    let sync_response = api_ctx.sync().await?;
    let (by_name, by_id) = build_interpolation_indexes(&sync_response.ciphers, &api_ctx.config);
    let mut missing: Vec<String> = Vec::new();
    let mut unmatched_placeholders: Vec<String> = Vec::new();

    let placeholder_re = PLACEHOLDER_RE
        .as_ref()
        .map_err(|err| anyhow::anyhow!("invalid placeholder regex: {err}"))?;
    let mut output = String::with_capacity(input.len());
    let mut last = 0;
    let mut verified = HashSet::new();
    for caps in placeholder_re.captures_iter(&input) {
        let span = caps.get(0).context("Missing placeholder match")?;
        output.push_str(&input[last..span.start()]);
        last = span.end();
        let placeholder = &caps[1];
        let selected = parse_placeholder(placeholder).and_then(|(name, component)| {
            Ok((interpolation_item(name, &by_name, &by_id)?, component))
        });
        let value = match selected {
            Ok((cipher, component)) => {
                // A failed prompt must abort even with --skip-missing. Only
                // reuse approval for fields of the same item in this render.
                if cipher.reprompt == Reprompt::MasterPassword && verified.insert(&cipher.id) {
                    reprompt::verify(&api_ctx.config, cipher).await?;
                }
                let keys = get_cipher_keys(&api_ctx.config, cipher)?;
                decrypt_cipher_with_profile(
                    cipher,
                    &keys,
                    CipherDecryptionProfile::interpolation(&component.to_lowercase()),
                )
                .and_then(|item| resolve_component(&item, component))
            }
            Err(err) => Err(err),
        };
        match value {
            Ok(value) => output.push_str(&value),
            Err(err) => output.push_str(&track_missing_placeholder(
                placeholder,
                &err.to_string(),
                span.as_str(),
                policy,
                &mut missing,
                &mut unmatched_placeholders,
            )),
        }
    }
    output.push_str(&input[last..]);

    if !policy.is_skip() && !missing.is_empty() {
        anyhow::bail!("Interpolation failed:\n{}", missing.join("\n"));
    }

    if policy.is_skip()
        && let Some(warning) = format_unmatched_placeholder_warning(&unmatched_placeholders)
    {
        eprintln!("{warning}");
    }

    write_interpolated_output(&output, output_file)?;
    Ok(())
}

fn format_unmatched_placeholder_warning(placeholders: &[String]) -> Option<String> {
    let unique: BTreeSet<&str> = placeholders.iter().map(String::as_str).collect();
    if unique.is_empty() {
        return None;
    }

    Some(format!(
        "Unmatched placeholders left unchanged:\n{}",
        unique.into_iter().collect::<Vec<_>>().join("\n")
    ))
}

fn write_interpolated_output(output: &str, output_file: Option<&str>) -> Result<()> {
    if let Some(path) = output_file {
        let path = std::path::Path::new(path);
        write_atomic_owner_only(path, output.as_bytes()).with_context(|| {
            format!(
                "Failed to write interpolated output to '{}'",
                path.display()
            )
        })?;
    } else {
        print!("{output}");
    }
    Ok(())
}

fn write_atomic_owner_only(path: &std::path::Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .context("Interpolated output path must name a file")?
        .to_string_lossy();
    let process_id = std::process::id();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("System clock is before the Unix epoch")?
        .as_nanos();

    for attempt in 0..100u32 {
        let temp_path = parent.join(format!(".{file_name}.{process_id}.{nonce}.{attempt}.tmp"));
        match write_atomic_owner_only_once(path, &temp_path, content) {
            Ok(()) => return Ok(()),
            Err(err) => {
                drop(fs::remove_file(&temp_path));
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|io_err| io_err.kind() == io::ErrorKind::AlreadyExists)
                {
                    continue;
                }
                return Err(err);
            }
        }
    }

    anyhow::bail!(
        "Failed to create unique temporary output file in {}",
        parent.display()
    )
}

fn write_atomic_owner_only_once(
    path: &std::path::Path,
    temp_path: &std::path::Path,
    content: &[u8],
) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options.open(temp_path)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(content)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    fs::rename(temp_path, path)?;

    if let Ok(parent) = File::open(path.parent().unwrap_or_else(|| std::path::Path::new("."))) {
        drop(parent.sync_all());
    }

    Ok(())
}

fn cipher_to_env_vars(output: &CipherOutput) -> Vec<(String, String)> {
    let prefix = sanitize_env_name(&output.name);
    let mut vars: Vec<(String, String)> = Vec::with_capacity(6);
    if let Some(v) = &output.uri {
        vars.push((format!("{prefix}_URI"), v.clone()));
    }
    if let Some(v) = &output.username {
        vars.push((format!("{prefix}_USERNAME"), v.clone()));
    }
    if let Some(v) = &output.password {
        vars.push((format!("{prefix}_PASSWORD"), v.clone()));
    }
    if let Some(v) = &output.ssh_public_key {
        vars.push((format!("{prefix}_SSH_PUBLIC_KEY"), v.clone()));
    }
    if let Some(v) = &output.ssh_private_key {
        vars.push((format!("{prefix}_SSH_PRIVATE_KEY"), v.clone()));
    }
    if let Some(v) = &output.ssh_fingerprint {
        vars.push((format!("{prefix}_SSH_FINGERPRINT"), v.clone()));
    }
    if let Some(fields) = &output.fields {
        for field in fields {
            vars.push((
                format!("{}_{}", prefix, sanitize_env_name(&field.name)),
                field.value.clone(),
            ));
        }
    }
    vars
}

// Like cipher_to_env_vars, but each entry also carries a provenance label for
// the source field (e.g. "password", "field 'password'") so run can detect
// env-var name collisions across selected items or against reserved subfields
// instead of silently overwriting a secret. Keep in sync with cipher_to_env_vars.
fn cipher_env_vars_with_sources(output: CipherOutput) -> Vec<(String, String, String)> {
    let prefix = sanitize_env_name(&output.name);
    let mut vars = Vec::with_capacity(7);
    if let Some(v) = output.uri {
        vars.push((format!("{prefix}_URI"), v, "uri".to_string()));
    }
    if let Some(v) = output.username {
        vars.push((format!("{prefix}_USERNAME"), v, "username".to_string()));
    }
    if let Some(v) = output.password {
        vars.push((format!("{prefix}_PASSWORD"), v, "password".to_string()));
    }
    if let Some(v) = output.ssh_public_key {
        vars.push((
            format!("{prefix}_SSH_PUBLIC_KEY"),
            v,
            "ssh_public_key".to_string(),
        ));
    }
    if let Some(v) = output.ssh_private_key {
        vars.push((
            format!("{prefix}_SSH_PRIVATE_KEY"),
            v,
            "ssh_private_key".to_string(),
        ));
    }
    if let Some(v) = output.ssh_fingerprint {
        vars.push((
            format!("{prefix}_SSH_FINGERPRINT"),
            v,
            "ssh_fingerprint".to_string(),
        ));
    }
    if let Some(fields) = output.fields {
        for field in fields {
            vars.push((
                format!("{}_{}", prefix, sanitize_env_name(&field.name)),
                field.value,
                format!("field '{}'", field.name),
            ));
        }
    }
    vars
}

// Mirror the name set produced by cipher_to_env_vars, but build only names
// (no value clones). Keep in sync with cipher_to_env_vars.
fn cipher_env_var_names(output: &CipherOutput) -> Vec<String> {
    let prefix = sanitize_env_name(&output.name);
    let mut names = Vec::new();
    if output.uri.is_some() {
        names.push(format!("{prefix}_URI"));
    }
    if output.username.is_some() {
        names.push(format!("{prefix}_USERNAME"));
    }
    if output.password.is_some() {
        names.push(format!("{prefix}_PASSWORD"));
    }
    if output.ssh_public_key.is_some() {
        names.push(format!("{prefix}_SSH_PUBLIC_KEY"));
    }
    if output.ssh_private_key.is_some() {
        names.push(format!("{prefix}_SSH_PRIVATE_KEY"));
    }
    if output.ssh_fingerprint.is_some() {
        names.push(format!("{prefix}_SSH_FINGERPRINT"));
    }
    if let Some(fields) = &output.fields {
        for field in fields {
            names.push(format!("{}_{}", prefix, sanitize_env_name(&field.name)));
        }
    }
    names
}

fn get_field_string(field: Option<&str>, name: &str) -> Result<String> {
    field
        .with_context(|| format!("Item has no {name}"))
        .map(std::string::ToString::to_string)
}

fn format_cipher_output(output: &CipherOutput, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(output)?),
        OutputFormat::Env => {
            let lines = cipher_to_env_vars(output)
                .into_iter()
                .map(|(name, value)| {
                    Ok(format!(
                        "export {}={}\n",
                        name,
                        shell_quote_env_value(&value)?
                    ))
                })
                .collect::<Result<String>>()?;
            Ok(lines)
        }
        OutputFormat::Value | OutputFormat::Password => {
            get_field_string(output.password.as_deref(), "password")
        }
        OutputFormat::Username => get_field_string(output.username.as_deref(), "username"),
    }
}

fn print_cipher_output(output: &CipherOutput, format: OutputFormat) -> Result<()> {
    let text = format_cipher_output(output, format)?;
    match format {
        OutputFormat::Json => println!("{text}"),
        _ => print!("{text}"),
    }
    Ok(())
}

fn sanitize_env_name(name: &str) -> String {
    let mut sanitized = String::new();
    let mut last_was_separator = true;

    for byte in name.bytes() {
        match byte {
            b'a'..=b'z' => {
                sanitized.push(char::from(byte.to_ascii_uppercase()));
                last_was_separator = false;
            }
            b'A'..=b'Z' | b'0'..=b'9' => {
                sanitized.push(char::from(byte));
                last_was_separator = false;
            }
            _ if !last_was_separator => {
                sanitized.push('_');
                last_was_separator = true;
            }
            _ => {}
        }
    }

    while sanitized.ends_with('_') {
        sanitized.pop();
    }

    if sanitized.is_empty() {
        sanitized.push_str("ITEM");
    } else if sanitized.starts_with(|c: char| c.is_ascii_digit()) {
        sanitized.insert_str(0, "ITEM_");
    }

    sanitized
}

fn shell_quote_env_value(value: &str) -> Result<String> {
    if value.contains('\0') {
        anyhow::bail!("env output cannot represent values containing NUL bytes");
    }

    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for c in value.chars() {
        if c == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(c);
        }
    }
    quoted.push('\'');
    Ok(quoted)
}

/// Options controlling how `run_with_secrets` selects and runs items.
pub struct RunOptions<'a> {
    pub requested_items: &'a [String],
    pub search_by_uri: bool,
    pub org_filter: Option<&'a str>,
    pub folder_filter: Option<&'a str>,
    pub collection_filter: Option<&'a str>,
    pub info_only: bool,
    pub command: &'a [String],
    pub opts: &'a CommandOptions,
}

/// Run a command with secrets substituted from matched cipher items.
///
/// # Errors
///
/// Returns an error if no selection filter is given, the vault data cannot
/// be loaded, no matching item is found, or a selected item cannot be
/// decrypted.
pub async fn run_with_secrets(options: RunOptions<'_>) -> Result<CommandOutcome> {
    let RunOptions {
        requested_items,
        search_by_uri,
        org_filter,
        folder_filter,
        collection_filter,
        info_only,
        command,
        opts,
    } = options;
    let output_mode = if info_only {
        RunOutputMode::InfoOnly
    } else {
        RunOutputMode::Inject
    };
    let unfiltered = !search_by_uri
        && org_filter.is_none()
        && folder_filter.is_none()
        && collection_filter.is_none();
    if unfiltered && requested_items.is_empty() {
        anyhow::bail!(
            "At least one of --name, --org, --folder, or --collection must be specified."
        );
    }

    let ctx = load_sync_context(opts.allow_insecure_http).await?;
    if unfiltered
        && let [item] = requested_items
        && let Some(cipher) = ctx.lookup_id(item).await?
    {
        let output =
            decrypt_selected(&cipher, &ctx.config, CipherDecryptionProfile::run_env()).await?;
        return run_with_decrypted_outputs(vec![output], output_mode, command);
    }

    let (org_id_filter, collection_id_filter) = resolve_org_and_collection_filters(
        &ctx.sync_response,
        &ctx.config,
        org_filter,
        collection_filter,
    )?;
    let folder_id_filter = resolve_folder_filter(&ctx.sync_response, &ctx.config, folder_filter)?;
    let outputs = select_run_outputs(
        &ctx,
        &RunSelection {
            requested_items,
            search_by_uri,
            org_id: org_id_filter.as_deref(),
            collection_id: collection_id_filter.as_deref(),
            folder_id: folder_id_filter.as_deref(),
        },
    )
    .await?;

    run_with_decrypted_outputs(outputs, output_mode, command)
}

fn resolve_folder_filter(
    sync_response: &crate::models::SyncResponse,
    config: &Config,
    folder_filter: Option<&str>,
) -> Result<Option<FolderId>> {
    let Some(folder) = folder_filter else {
        return Ok(None);
    };
    if let Some(f) = sync_response.folders.iter().find(|f| f.id == folder) {
        return Ok(Some(f.id.clone()));
    }
    let user_keys = config.crypto_keys.as_ref().context("Vault locked")?;
    let matched = sync_response.folders.iter().find(|f| {
        user_keys
            .decrypt_to_string(&f.name)
            .is_ok_and(|n| n.eq_ignore_ascii_case(folder))
    });
    Ok(Some(
        matched
            .with_context(|| format!("Folder '{folder}' not found"))?
            .id
            .clone(),
    ))
}

struct RunSelection<'a> {
    requested_items: &'a [String],
    search_by_uri: bool,
    org_id: Option<&'a str>,
    collection_id: Option<&'a str>,
    folder_id: Option<&'a str>,
}

async fn select_run_outputs(
    ctx: &SyncContext,
    selection: &RunSelection<'_>,
) -> Result<Vec<CipherOutput>> {
    let RunSelection {
        requested_items,
        search_by_uri,
        org_id,
        collection_id,
        folder_id,
    } = *selection;

    let matches_filters = |cipher: &Cipher| -> bool {
        cipher_matches_filters(cipher, org_id, collection_id, folder_id)
    };
    let ciphers = &ctx.sync_response.ciphers;
    if search_by_uri {
        let uri = requested_items
            .first()
            .context("URI search requires a URI argument")?;
        let cipher = find_cipher_by_uri(ciphers, &ctx.config, uri, matches_filters)?;
        return Ok(vec![
            decrypt_selected(cipher, &ctx.config, CipherDecryptionProfile::run_env()).await?,
        ]);
    }
    if !requested_items.is_empty() {
        let mut outputs = Vec::with_capacity(requested_items.len());
        for item in requested_items {
            let cipher = find_cipher_by_name_or_id(ciphers, &ctx.config, item, matches_filters)?;
            outputs.push(
                decrypt_selected(cipher, &ctx.config, CipherDecryptionProfile::run_env()).await?,
            );
        }
        return Ok(outputs);
    }

    let filtered;
    let source = if folder_id.is_none() {
        filtered = ctx.filtered(org_id, collection_id, None).await?;
        &filtered
    } else {
        ciphers
    };
    let mut outputs = Vec::new();
    let mut failures = Vec::new();
    for cipher in source.iter().filter(|cipher| matches_filters(cipher)) {
        reprompt::verify(&ctx.config, cipher).await?;
        let output = get_cipher_keys(&ctx.config, cipher)
            .and_then(|keys| {
                decrypt_cipher_with_profile(cipher, &keys, CipherDecryptionProfile::run_env())
            })
            .with_context(|| {
                format!(
                    "selected filtered item '{}' could not be decrypted",
                    cipher.id
                )
            });
        match output {
            Ok(output) => outputs.push(output),
            Err(err) => failures.push(format!("{}: {err:#}", cipher.id)),
        }
    }

    if !failures.is_empty() {
        anyhow::bail!(
            "filtered run could not decrypt {} selected item(s): {}",
            failures.len(),
            failures.join("; ")
        );
    }
    if outputs.is_empty() {
        anyhow::bail!("No item found matching the specified filters");
    }
    Ok(outputs)
}

/// Whether decrypted outputs are printed for inspection or injected into a child command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunOutputMode {
    /// Print environment variable names only.
    InfoOnly,
    /// Inject values into the child command.
    Inject,
}

impl RunOutputMode {
    /// Return whether only variable names are printed.
    #[must_use]
    const fn is_info_only(self) -> bool {
        matches!(self, Self::InfoOnly)
    }
}

fn run_with_decrypted_outputs(
    outputs: Vec<CipherOutput>,
    output_mode: RunOutputMode,
    command: &[String],
) -> Result<CommandOutcome> {
    // Build environment variables from the ciphers, tracking each variable's
    // provenance so name collisions can be rejected instead of silently
    // overwriting one item's secret with another's.
    let mut env_vars = Vec::new();
    let mut sources: HashMap<String, Vec<String>> = HashMap::new();
    for output in outputs {
        let item_name = output.name.clone();
        for (name, value, field) in cipher_env_vars_with_sources(output) {
            let src = format!("item '{item_name}' ({field})");
            sources.entry(name.clone()).or_default().push(src);
            env_vars.push((name, value));
        }
    }

    // Reject collisions across selected items or against reserved subfields
    // (<PREFIX>_PASSWORD, <PREFIX>_USERNAME, etc.).
    let collisions: Vec<(&String, &Vec<String>)> =
        sources.iter().filter(|(_, srcs)| srcs.len() > 1).collect();
    if !collisions.is_empty() {
        let details = collisions
            .iter()
            .map(|(name, srcs)| format!("'{name}' produced by {}", srcs.join(" and ")))
            .collect::<Vec<_>>()
            .join("\n  ");
        anyhow::bail!(
            "Environment variable name collision(s) detected; refusing to run rather than silently overwrite a secret:\n  {details}\nUse distinct item names or rename a colliding field."
        );
    }

    // If --info flag, just print variable names
    if output_mode.is_info_only() {
        println!("Environment variables that would be injected:");
        for (name, _) in &env_vars {
            println!("  {name}");
        }
        return Ok(CommandOutcome::Success);
    }

    // Require a command if not info_only
    if command.is_empty() {
        anyhow::bail!("No command specified. Use -- followed by the command to run.");
    }

    // Spawn the command, inheriting the parent environment but stripping any
    // Vaultwarden credential variables so they are not visible to the child.
    // This is safer than env_clear() which breaks on Windows/macOS where child
    // processes rely on platform-specific variables (SYSTEMROOT, PATHEXT, etc.).
    let mut cmd = Command::new(&command[0]);
    if let Some(args) = command.get(1..) {
        cmd.args(args);
    }

    // Strip *all* VAULTWARDEN_* and BITWARDEN_* variables from the child
    // environment to prevent credential leakage, regardless of the specific
    // variable name.  Other inherited env vars (PATH, HOME, LANG, …) are kept
    // so the child process works correctly on all platforms.
    let vars_to_remove: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("VAULTWARDEN_") || k.starts_with("BITWARDEN_"))
        .collect();
    for name in vars_to_remove {
        cmd.env_remove(&name);
    }
    for (name, value) in &env_vars {
        cmd.env(name, value);
    }

    // Run the command and wait for it to complete
    let status = cmd
        .status()
        .with_context(|| format!("Failed to execute command: {}", command[0]))?;

    Ok(if status.success() {
        CommandOutcome::Success
    } else {
        CommandOutcome::ChildExit(status)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::models::{CipherId, LoginData, UserId};
    use std::time::Duration;
    use tokio::sync::Mutex;

    pub(super) static ENV_LOCK: Mutex<()> = Mutex::const_new(());

    fn make_encrypted_login_with_uris(
        id: &str,
        name: &str,
        username: &str,
        password: &str,
        uris: &[&str],
        keys: &CryptoKeys,
    ) -> anyhow::Result<serde_json::Value> {
        let enc_name = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
            name.as_bytes(),
            keys.enc_key_bytes(),
            keys.mac_key_bytes(),
        )?;
        let enc_user = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
            username.as_bytes(),
            keys.enc_key_bytes(),
            keys.mac_key_bytes(),
        )?;
        let enc_pass = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
            password.as_bytes(),
            keys.enc_key_bytes(),
            keys.mac_key_bytes(),
        )?;
        let encrypted_uris = uris
            .iter()
            .map(|uri| {
                crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                    uri.as_bytes(),
                    keys.enc_key_bytes(),
                    keys.mac_key_bytes(),
                )
                .map(|encrypted| {
                    serde_json::json!({
                        "uri": encrypted,
                        "match": 0
                    })
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        Ok(serde_json::json!({
            "id": id,
            "type": 1,
            "name": enc_name,
            "login": {
                "username": enc_user,
                "password": enc_pass,
                "uris": if encrypted_uris.is_empty() {
                    None::<Vec<serde_json::Value>>
                } else {
                    Some(encrypted_uris)
                },
                "totp": null
            },
            "collectionIds": [],
            "organizationId": null
        }))
    }

    mod time_tests {
        use super::*;

        #[test]
        fn system_time_to_unix_seconds_rejects_pre_epoch_time() -> anyhow::Result<()> {
            let err = anyhow::Context::context(
                system_time_to_unix_seconds(UNIX_EPOCH - Duration::from_secs(1)).err(),
                "expected error",
            )?;
            assert_eq!(err.to_string(), "System clock is before the Unix epoch");
            Ok(())
        }

        #[test]
        fn system_time_to_unix_seconds_returns_epoch_seconds() -> anyhow::Result<()> {
            let seconds = anyhow::Context::context(
                system_time_to_unix_seconds(UNIX_EPOCH + Duration::from_secs(1_234)),
                "unwrap",
            )?;
            assert_eq!(seconds, 1_234);
            Ok(())
        }

        #[test]
        fn unix_now_reports_current_epoch_seconds() -> anyhow::Result<()> {
            let wall_clock = anyhow::Context::context(
                i64::try_from(
                    anyhow::Context::context(
                        SystemTime::now().duration_since(UNIX_EPOCH),
                        "unwrap",
                    )?
                    .as_secs(),
                ),
                "unwrap",
            )?;
            let now = anyhow::Context::context(unix_now(), "unwrap")?;
            assert!(now > 1_700_000_000, "unix_now must report a real timestamp");
            assert!(now >= wall_clock - 1);
            assert!(now <= wall_clock + 1);
            Ok(())
        }
    }

    mod output_format_display_tests {
        use super::*;

        #[test]
        fn display_matches_cli_names() {
            assert_eq!(OutputFormat::Json.to_string(), "json");
            assert_eq!(OutputFormat::Env.to_string(), "env");
            assert_eq!(OutputFormat::Value.to_string(), "value");
            assert_eq!(OutputFormat::Password.to_string(), "password");
            assert_eq!(OutputFormat::Username.to_string(), "username");
        }
    }

    // Tests for sanitize_env_name
    mod sanitize_env_name_tests {
        use super::*;

        #[test]
        fn test_simple_name() {
            assert_eq!(sanitize_env_name("myapp"), "MYAPP");
        }

        #[test]
        fn test_lowercase_to_uppercase() {
            assert_eq!(sanitize_env_name("my_app"), "MY_APP");
        }

        #[test]
        fn test_spaces_to_underscores() {
            assert_eq!(sanitize_env_name("My App Name"), "MY_APP_NAME");
        }

        #[test]
        fn test_special_characters_to_underscores() {
            assert_eq!(sanitize_env_name("my-app.config"), "MY_APP_CONFIG");
            assert_eq!(sanitize_env_name("app@domain.com"), "APP_DOMAIN_COM");
        }

        #[test]
        fn test_numbers_preserved() {
            assert_eq!(sanitize_env_name("app123"), "APP123");
            assert_eq!(sanitize_env_name("123app"), "ITEM_123APP");
        }

        #[test]
        fn test_mixed_input() {
            assert_eq!(sanitize_env_name("My App-v2.0!"), "MY_APP_V2_0");
        }

        #[test]
        fn test_already_valid_env_name() {
            assert_eq!(sanitize_env_name("MY_APP_NAME"), "MY_APP_NAME");
        }

        #[test]
        fn test_empty_string() {
            assert_eq!(sanitize_env_name(""), "ITEM");
        }

        #[test]
        fn test_unicode_characters() {
            assert_eq!(sanitize_env_name("café"), "CAF");
            assert_eq!(sanitize_env_name("日本語"), "ITEM");
        }

        #[test]
        fn test_consecutive_special_chars() {
            assert_eq!(sanitize_env_name("my--app"), "MY_APP");
            assert_eq!(sanitize_env_name("app...name"), "APP_NAME");
        }

        #[test]
        fn test_edge_case_names_are_portable_identifiers() {
            let names = [
                sanitize_env_name("123 app"),
                sanitize_env_name("日本語"),
                sanitize_env_name("!!!"),
                sanitize_env_name(" café 9 "),
            ];

            for name in names {
                assert!(name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_'));
                assert!(
                    name.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                );
            }
        }
    }

    mod shell_quote_env_value_tests {
        use super::*;

        #[test]
        fn test_no_escaping_needed() -> anyhow::Result<()> {
            assert_eq!(
                shell_quote_env_value("simple").context("unwrap")?,
                "'simple'"
            );
            assert_eq!(
                shell_quote_env_value("hello world").context("unwrap")?,
                "'hello world'"
            );

            Ok(())
        }

        #[test]
        fn test_quotes_shell_sensitive_bytes_without_expansion() -> anyhow::Result<()> {
            assert_eq!(
                shell_quote_env_value("path\\to\\file \"$HOME\" `pwd`").context("unwrap")?,
                "'path\\to\\file \"$HOME\" `pwd`'"
            );
            Ok(())
        }

        #[test]
        fn test_escapes_single_quotes() -> anyhow::Result<()> {
            assert_eq!(
                shell_quote_env_value("can't stop").context("unwrap")?,
                "'can'\\''t stop'"
            );
            Ok(())
        }

        #[test]
        fn test_quote_followed_by_escaped_sequence() -> anyhow::Result<()> {
            // Regression: a single quote immediately followed by an escaped
            // sequence (backslash) must both be preserved exactly, with the
            // quote escaped and the backslash left intact.
            let value = "it's a \\'weird\\' path";
            assert_eq!(
                shell_quote_env_value(value).context("unwrap")?,
                "'it'\\''s a \\'\\''weird\\'\\'' path'"
            );
            Ok(())
        }

        #[test]
        #[cfg(unix)]
        fn test_quote_plus_escaped_sequence_round_trips_through_shell() -> anyhow::Result<()> {
            let value = "it's a \\'weird\\' path";
            let assignment = format!(
                "export SECRET={}",
                shell_quote_env_value(value).context("unwrap")?
            );
            let output = anyhow::Context::context(
                Command::new("sh")
                    .arg("-c")
                    .arg(format!("{assignment}; printf %s \"$SECRET\""))
                    .output(),
                "unwrap",
            )?;

            assert!(output.status.success());
            assert_eq!(output.stdout, value.as_bytes());
            Ok(())
        }

        #[test]
        fn test_preserves_multiline_and_carriage_return_values() -> anyhow::Result<()> {
            assert_eq!(
                shell_quote_env_value("line one\nline two\rline three").context("unwrap")?,
                "'line one\nline two\rline three'"
            );
            Ok(())
        }

        #[test]
        fn test_empty_string() -> anyhow::Result<()> {
            assert_eq!(shell_quote_env_value("").context("unwrap")?, "''");
            Ok(())
        }

        #[test]
        fn test_rejects_nul() -> anyhow::Result<()> {
            let err = anyhow::Context::context(
                shell_quote_env_value("before\0after").err(),
                "expected error",
            )?;
            assert!(
                err.to_string()
                    .contains("env output cannot represent values containing NUL bytes")
            );
            Ok(())
        }

        #[test]
        #[cfg(unix)]
        fn test_export_assignment_round_trips_through_shell() -> anyhow::Result<()> {
            let value = "quote ' dollar $HOME backslash \\ newline\ncarriage\r backtick `pwd`";
            let assignment = format!(
                "export SECRET={}",
                shell_quote_env_value(value).context("unwrap")?
            );
            let output = anyhow::Context::context(
                Command::new("sh")
                    .arg("-c")
                    .arg(format!("{assignment}; printf %s \"$SECRET\""))
                    .output(),
                "unwrap",
            )?;

            assert!(output.status.success());
            assert_eq!(output.stdout, value.as_bytes());
            Ok(())
        }
    }

    mod interpolate_helpers_tests {
        use super::*;

        #[test]
        fn test_parse_placeholder_valid() -> anyhow::Result<()> {
            let (name, component) =
                anyhow::Context::context(parse_placeholder("s3.username"), "unwrap")?;
            assert_eq!(name, "s3");
            assert_eq!(component, "username");
            Ok(())
        }

        #[test]
        fn test_parse_placeholder_uses_last_dot() -> anyhow::Result<()> {
            let (name, component) =
                anyhow::Context::context(parse_placeholder("path.to.s3.token"), "unwrap")?;
            assert_eq!(name, "path.to.s3");
            assert_eq!(component, "token");
            Ok(())
        }

        #[test]
        fn test_parse_placeholder_invalid() {
            assert!(parse_placeholder("s3").is_err());
            assert!(parse_placeholder("s3.").is_err());
            assert!(parse_placeholder(".username").is_err());
        }

        #[test]
        fn test_resolve_component() -> anyhow::Result<()> {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "login".to_string(),
                name: "S3".to_string(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                uri: Some("https://example.com".to_string()),
                notes: None,
                fields: Some(vec![FieldOutput {
                    name: "token".to_string(),
                    value: "tok-123".to_string(),
                    hidden: true,
                }]),
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            assert_eq!(
                resolve_component(&output, "username").context("unwrap")?,
                "user"
            );
            assert_eq!(
                resolve_component(&output, "password").context("unwrap")?,
                "pass"
            );
            assert_eq!(
                resolve_component(&output, "uri").context("unwrap")?,
                "https://example.com"
            );
            assert_eq!(
                resolve_component(&output, "token").context("unwrap")?,
                "tok-123"
            );
            assert_eq!(
                resolve_component(&output, "TOKEN").context("unwrap")?,
                "tok-123"
            );
            Ok(())
        }

        #[test]
        fn test_resolve_component_returns_notes_and_ssh_fields() -> anyhow::Result<()> {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "ssh".to_string(),
                name: "SSH".to_string(),
                username: None,
                password: None,
                uri: None,
                notes: Some("notes-value".to_string()),
                fields: None,
                ssh_public_key: Some("ssh-ed25519 AAAA".to_string()),
                ssh_private_key: Some("private-key-data".to_string()),
                ssh_fingerprint: Some("SHA256:abc123".to_string()),
            };

            assert_eq!(
                resolve_component(&output, "notes").context("unwrap")?,
                "notes-value"
            );
            assert_eq!(
                resolve_component(&output, "note").context("unwrap")?,
                "notes-value"
            );
            assert_eq!(
                resolve_component(&output, "ssh_public_key").context("unwrap")?,
                "ssh-ed25519 AAAA"
            );
            assert_eq!(
                resolve_component(&output, "public_key").context("unwrap")?,
                "ssh-ed25519 AAAA"
            );
            assert_eq!(
                resolve_component(&output, "publickey").context("unwrap")?,
                "ssh-ed25519 AAAA"
            );
            assert_eq!(
                resolve_component(&output, "ssh_private_key").context("unwrap")?,
                "private-key-data"
            );
            assert_eq!(
                resolve_component(&output, "private_key").context("unwrap")?,
                "private-key-data"
            );
            assert_eq!(
                resolve_component(&output, "privatekey").context("unwrap")?,
                "private-key-data"
            );
            assert_eq!(
                resolve_component(&output, "ssh_fingerprint").context("unwrap")?,
                "SHA256:abc123"
            );
            assert_eq!(
                resolve_component(&output, "fingerprint").context("unwrap")?,
                "SHA256:abc123"
            );

            Ok(())
        }
    }

    mod filter_resolution_tests {
        use super::*;
        use crate::models::{Collection, Organization, Profile};
        use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
        use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
        use cbc::Encryptor;
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;

        type Aes256CbcEnc = Encryptor<aes::Aes256>;

        fn make_profile(orgs: Vec<Organization>) -> anyhow::Result<Profile> {
            Ok(Profile {
                id: UserId::new("user-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                email: "user@example.com".to_string(),
                name: Some("Test User".to_string()),
                key: None,
                private_key: None,
                organizations: orgs,
            })
        }

        fn encrypt_for_test(plaintext: &str, keys: &CryptoKeys) -> anyhow::Result<String> {
            let iv: Vec<u8> = (64u8..80).collect();
            let mut buf = plaintext.as_bytes().to_vec();
            let msg_len = buf.len();
            buf.resize(msg_len + 16, 0);

            let ciphertext = anyhow::Context::context(
                anyhow::Context::context(
                    Aes256CbcEnc::new_from_slices(keys.enc_key_bytes(), &iv),
                    "unwrap",
                )?
                .encrypt_padded::<Pkcs7>(&mut buf, msg_len),
                "unwrap",
            )?
            .to_vec();

            let mut hmac = anyhow::Context::context(
                Hmac::<Sha256>::new_from_slice(keys.mac_key_bytes()),
                "unwrap",
            )?;
            hmac.update(&iv);
            hmac.update(&ciphertext);
            let mac = hmac.finalize().into_bytes();

            Ok(format!(
                "2.{}|{}|{}",
                BASE64.encode(&iv),
                BASE64.encode(&ciphertext),
                BASE64.encode(mac)
            ))
        }

        #[test]
        fn test_resolve_org_id_matches_exact_id() -> anyhow::Result<()> {
            let profile = make_profile(vec![Organization {
                id: OrgId::new("org-123".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: Some("Engineering".to_string()),
                key: None,
            }])?;

            let org_id = anyhow::Context::context(resolve_org_id(&profile, "org-123"), "unwrap")?;
            assert_eq!(org_id.as_str(), "org-123");
            Ok(())
        }

        #[test]
        fn test_resolve_org_id_matches_name_case_insensitively() -> anyhow::Result<()> {
            let profile = make_profile(vec![Organization {
                id: OrgId::new("org-123".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: Some("Engineering".to_string()),
                key: None,
            }])?;

            let org_id =
                anyhow::Context::context(resolve_org_id(&profile, "engineering"), "unwrap")?;
            assert_eq!(org_id.as_str(), "org-123");
            Ok(())
        }

        #[test]
        fn test_resolve_org_id_errors_when_missing() -> anyhow::Result<()> {
            let profile = make_profile(vec![Organization {
                id: OrgId::new("org-123".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: Some("Engineering".to_string()),
                key: None,
            }])?;

            let err = anyhow::Context::context(
                resolve_org_id(&profile, "sales").err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Organization 'sales' not found"));
            Ok(())
        }

        #[test]
        fn test_cipher_matches_filters_allows_no_filters() -> anyhow::Result<()> {
            let cipher = Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: Some(
                    OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                ),
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: vec![
                    CollectionId::new("col-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                ],
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            };

            assert!(cipher_matches_filters(&cipher, None, None, None));
            Ok(())
        }

        #[test]
        fn test_cipher_matches_filters_checks_org_and_collection() -> anyhow::Result<()> {
            let cipher = Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: Some(
                    OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                ),
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: vec![
                    CollectionId::new("col-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                    CollectionId::new("col-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                ],
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            };

            assert!(cipher_matches_filters(
                &cipher,
                Some("org-1"),
                Some("col-2"),
                None
            ));
            assert!(!cipher_matches_filters(
                &cipher,
                Some("org-2"),
                Some("col-2"),
                None
            ));
            assert!(!cipher_matches_filters(
                &cipher,
                Some("org-1"),
                Some("col-9"),
                None
            ));
            Ok(())
        }

        #[test]
        fn test_cipher_matches_filters_rejects_nonmatching_folder() -> anyhow::Result<()> {
            let cipher = Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: Some(
                    FolderId::new("folder-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                ),
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            };

            assert!(cipher_matches_filters(
                &cipher,
                None,
                None,
                Some("folder-1")
            ));
            assert!(!cipher_matches_filters(
                &cipher,
                None,
                None,
                Some("folder-2")
            ));
            Ok(())
        }

        #[test]
        fn test_resolve_collection_id_matches_exact_id() -> anyhow::Result<()> {
            let collection = Collection {
                id: CollectionId::new("col-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: "ignored".to_string(),
                organization_id: OrgId::new("org-1".to_string())
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            };

            let config = Config::default();
            let collection_id = anyhow::Context::context(
                resolve_collection_id(&[collection], "col-1", None, &config),
                "unwrap",
            )?;
            assert_eq!(collection_id, "col-1");
            Ok(())
        }

        #[test]
        fn test_resolve_collection_id_matches_decrypted_name_with_org_scope() -> anyhow::Result<()>
        {
            let org_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let mut config = Config::default();
            config.org_crypto_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                org_keys.clone(),
            );

            let collections = vec![
                Collection {
                    id: CollectionId::new("col-ignored".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                    name: encrypt_for_test("Shared", &org_keys)?,
                    organization_id: OrgId::new("org-2".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                },
                Collection {
                    id: CollectionId::new("col-1".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                    name: encrypt_for_test("Shared", &org_keys)?,
                    organization_id: OrgId::new("org-1".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                },
            ];

            let collection_id = anyhow::Context::context(
                resolve_collection_id(&collections, "shared", Some("org-1"), &config),
                "unwrap",
            )?;
            assert_eq!(collection_id, "col-1");
            Ok(())
        }

        #[test]
        fn test_resolve_collection_id_rejects_ambiguous_decrypted_name_without_org_scope()
        -> anyhow::Result<()> {
            let org_1_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let org_2_keys = CryptoKeys::from_key_bytes([3u8; 32], [4u8; 32]);
            let mut config = Config::default();
            config.org_crypto_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                org_1_keys.clone(),
            );
            config.org_crypto_keys.insert(
                OrgId::new("org-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                org_2_keys.clone(),
            );

            let collections = vec![
                Collection {
                    id: CollectionId::new("col-1".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                    name: encrypt_for_test("Shared", &org_1_keys)?,
                    organization_id: OrgId::new("org-1".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                },
                Collection {
                    id: CollectionId::new("col-2".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                    name: encrypt_for_test("shared", &org_2_keys)?,
                    organization_id: OrgId::new("org-2".to_string())
                        .map_err(|e| anyhow::anyhow!("{e}"))?,
                },
            ];

            let err = anyhow::Context::context(
                resolve_collection_id(&collections, "shared", None, &config).err(),
                "expected error",
            )?;
            let message = err.to_string();
            assert!(message.contains("Collection 'shared' is ambiguous"));
            assert!(message.contains("Use a collection id or --org to disambiguate"));
            Ok(())
        }

        #[test]
        fn test_resolve_collection_id_errors_without_matching_decrypted_name() -> anyhow::Result<()>
        {
            let config = Config::default();
            let collections = vec![Collection {
                id: CollectionId::new("col-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: "2.unreadable".to_string(),
                organization_id: OrgId::new("org-1".to_string())
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            }];

            let err = anyhow::Context::context(
                resolve_collection_id(&collections, "missing", None, &config).err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Collection 'missing' not found"));
            Ok(())
        }
    }

    // Tests for decrypt_cipher helper
    mod decrypt_cipher_tests {
        use super::*;
        use crate::models::{
            CardData, Cipher, CipherData, CipherType, FieldData, FieldType, IdentityData,
            LoginData, SecureNoteData, SshKeyData, UriData,
        };

        fn create_test_cipher(id: &str, cipher_type: CipherType) -> anyhow::Result<Cipher> {
            Ok(Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new(id.to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(match cipher_type {
                    CipherType::Login => CipherData::Login(LoginData {
                        username: None,
                        password: None,
                        totp: None,
                        uris: None,
                    }),
                    CipherType::SecureNote => {
                        CipherData::SecureNote(SecureNoteData { r#type: None })
                    }
                    CipherType::Card => CipherData::Card(CardData {
                        cardholder_name: None,
                        brand: None,
                        number: None,
                        exp_month: None,
                        exp_year: None,
                        code: None,
                    }),
                    CipherType::Identity => CipherData::Identity(IdentityData {
                        title: None,
                        first_name: None,
                        middle_name: None,
                        last_name: None,
                        email: None,
                        phone: None,
                        company: None,
                    }),
                    CipherType::SshKey => CipherData::SshKey(SshKeyData {
                        private_key: None,
                        public_key: None,
                        fingerprint: None,
                    }),
                }),
            })
        }

        fn test_crypto_keys() -> CryptoKeys {
            CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])
        }

        fn encrypt_for_decrypt_cipher_test(
            value: &str,
            crypto_keys: &CryptoKeys,
        ) -> anyhow::Result<String> {
            crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                value.as_bytes(),
                crypto_keys.enc_key_bytes(),
                crypto_keys.mac_key_bytes(),
            )
        }

        fn create_named_test_cipher(
            id: &str,
            cipher_type: CipherType,
            keys: &CryptoKeys,
        ) -> anyhow::Result<Cipher> {
            let mut cipher = create_test_cipher(id, cipher_type)?;
            cipher.name = Some(encrypt_for_decrypt_cipher_test("Test Item", keys)?);
            Ok(cipher)
        }

        #[test]
        fn test_list_env_name_profile_skips_secret_value_decryption() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("test-123", CipherType::Login, &keys)?;
            cipher.cipher_data = Some(CipherData::Login(LoginData {
                username: Some("not-encrypted".to_string()),
                password: Some("also-not-encrypted".to_string()),
                totp: None,
                uris: Some(vec![UriData {
                    uri: Some("bad-uri".to_string()),
                    r#match: None,
                }]),
            }));

            let output = anyhow::Context::context(
                decrypt_cipher_with_profile(
                    &cipher,
                    &keys,
                    CipherDecryptionProfile::list_env_names(),
                ),
                "list env-name profile should not decrypt present secret values",
            )?;

            assert_eq!(output.name, "Test Item");
            assert_eq!(output.username.as_deref(), Some(""));
            assert_eq!(output.password.as_deref(), Some(""));
            assert_eq!(output.uri.as_deref(), Some(""));
            Ok(())
        }

        #[test]
        fn test_run_env_profile_decrypts_first_uri() -> anyhow::Result<()> {
            // Regression: run/run-uri inject the login item's first URI as
            // {NAME}_URI, so run_env must decrypt (and keep only) the first URI.
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("test-123", CipherType::Login, &keys)?;
            cipher.cipher_data = Some(CipherData::Login(LoginData {
                username: Some(encrypt_for_decrypt_cipher_test("alice", &keys)?),
                password: Some(encrypt_for_decrypt_cipher_test("secret", &keys)?),
                totp: None,
                uris: Some(vec![
                    UriData {
                        uri: Some(encrypt_for_decrypt_cipher_test(
                            "https://first.example.com",
                            &keys,
                        )?),
                        r#match: None,
                    },
                    UriData {
                        uri: Some(encrypt_for_decrypt_cipher_test(
                            "https://second.example.com",
                            &keys,
                        )?),
                        r#match: None,
                    },
                ]),
            }));

            let output = anyhow::Context::context(
                decrypt_cipher_with_profile(&cipher, &keys, CipherDecryptionProfile::run_env()),
                "run env profile should decrypt the URI",
            )?;

            assert_eq!(output.username.as_deref(), Some("alice"));
            assert_eq!(output.password.as_deref(), Some("secret"));
            assert_eq!(output.uri.as_deref(), Some("https://first.example.com"));
            Ok(())
        }

        #[test]
        fn test_interpolation_profile_decrypts_only_requested_component() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("test-123", CipherType::Login, &keys)?;
            cipher.cipher_data = Some(CipherData::Login(LoginData {
                username: Some("not-encrypted".to_string()),
                password: Some(encrypt_for_decrypt_cipher_test("secret", &keys)?),
                totp: None,
                uris: None,
            }));

            let output = anyhow::Context::context(
                decrypt_cipher_with_profile(
                    &cipher,
                    &keys,
                    CipherDecryptionProfile::interpolation("password"),
                ),
                "password interpolation should not decrypt username",
            )?;

            assert_eq!(output.username, None);
            assert_eq!(output.password.as_deref(), Some("secret"));
            Ok(())
        }

        #[test]
        fn test_interpolation_profile_includes_notes_uri_and_ssh_fields() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut login = create_named_test_cipher("login-components", CipherType::Login, &keys)?;
            login.notes = Some(encrypt_for_decrypt_cipher_test("secret notes", &keys)?);
            login.cipher_data = Some(CipherData::Login(LoginData {
                username: None,
                password: None,
                totp: None,
                uris: Some(vec![UriData {
                    uri: Some(encrypt_for_decrypt_cipher_test(
                        "https://components.example.com",
                        &keys,
                    )?),
                    r#match: None,
                }]),
            }));

            let uri_output = anyhow::Context::context(
                decrypt_cipher_with_profile(
                    &login,
                    &keys,
                    CipherDecryptionProfile::interpolation("uri"),
                ),
                "unwrap",
            )?;
            assert_eq!(
                uri_output.uri.as_deref(),
                Some("https://components.example.com")
            );

            for component in ["notes", "note"] {
                let notes_output = anyhow::Context::context(
                    decrypt_cipher_with_profile(
                        &login,
                        &keys,
                        CipherDecryptionProfile::interpolation(component),
                    ),
                    "unwrap",
                )?;
                assert_eq!(notes_output.notes.as_deref(), Some("secret notes"));
            }

            let mut ssh = create_named_test_cipher("ssh-components", CipherType::SshKey, &keys)?;
            ssh.cipher_data = Some(CipherData::SshKey(SshKeyData {
                public_key: Some(encrypt_for_decrypt_cipher_test("ssh-ed25519 AAAA", &keys)?),
                private_key: Some(encrypt_for_decrypt_cipher_test("private-key-data", &keys)?),
                fingerprint: Some(encrypt_for_decrypt_cipher_test("SHA256:abc123", &keys)?),
            }));

            for component in ["ssh_public_key", "public_key", "publickey"] {
                let output = anyhow::Context::context(
                    decrypt_cipher_with_profile(
                        &ssh,
                        &keys,
                        CipherDecryptionProfile::interpolation(component),
                    ),
                    "unwrap",
                )?;
                assert_eq!(output.ssh_public_key.as_deref(), Some("ssh-ed25519 AAAA"));
            }

            for component in ["ssh_private_key", "private_key", "privatekey"] {
                let output = anyhow::Context::context(
                    decrypt_cipher_with_profile(
                        &ssh,
                        &keys,
                        CipherDecryptionProfile::interpolation(component),
                    ),
                    "unwrap",
                )?;
                assert_eq!(output.ssh_private_key.as_deref(), Some("private-key-data"));
            }

            for component in ["ssh_fingerprint", "fingerprint"] {
                let output = anyhow::Context::context(
                    decrypt_cipher_with_profile(
                        &ssh,
                        &keys,
                        CipherDecryptionProfile::interpolation(component),
                    ),
                    "unwrap",
                )?;
                assert_eq!(output.ssh_fingerprint.as_deref(), Some("SHA256:abc123"));
            }
            Ok(())
        }

        #[test]
        fn protected_note_body_failure_identifies_the_field_without_exposing_values()
        -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("note-1", CipherType::SecureNote, &keys)?;
            cipher.reprompt = Reprompt::MasterPassword;
            let other_keys = CryptoKeys::from_key_bytes([1; 32], [2; 32]);
            cipher.notes = Some(encrypt_for_decrypt_cipher_test(
                "private text",
                &other_keys,
            )?);

            let error = decrypt_cipher(&cipher, &keys)
                .err()
                .context("accepted unauthenticated note body")?;
            let message = format!("{error:#}");
            assert!(message.contains("failed to decrypt notes for cipher note-1"));
            assert!(message.contains("MAC verification failed"));
            assert!(!message.contains("Test Item"));
            assert!(!message.contains("private text"));
            assert!(!message.contains(cipher.get_notes().context("missing notes")?));
            Ok(())
        }

        #[test]
        fn test_decrypt_cipher_no_name_fails() -> anyhow::Result<()> {
            let cipher = create_test_cipher("test-123", CipherType::Login)?;
            let keys = CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]);

            let result = decrypt_cipher(&cipher, &keys);
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("no name")
            );
            Ok(())
        }

        #[test]
        fn test_cipher_type_to_string() {
            assert_eq!(CipherType::Login.to_string(), "login");
            assert_eq!(CipherType::SecureNote.to_string(), "note");
            assert_eq!(CipherType::Card.to_string(), "card");
            assert_eq!(CipherType::Identity.to_string(), "identity");
            assert_eq!(CipherType::SshKey.to_string(), "ssh");
        }

        #[test]
        fn test_decrypt_cipher_errors_on_invalid_custom_field_name() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("cipher-1", CipherType::Login, &keys)?;
            cipher.fields = Some(vec![FieldData {
                name: Some("not encrypted".to_string()),
                value: Some(encrypt_for_decrypt_cipher_test("secret", &keys)?),
                r#type: FieldType::Hidden,
            }]);

            let err =
                anyhow::Context::context(decrypt_cipher(&cipher, &keys).err(), "expected error")?;
            let message = format!("{err:#}");
            assert!(message.contains("failed to decrypt custom field name at index 0"));
            assert!(message.contains("cipher-1"));
            Ok(())
        }

        #[test]
        fn test_decrypt_cipher_errors_on_invalid_custom_field_value() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("cipher-1", CipherType::Login, &keys)?;
            cipher.fields = Some(vec![FieldData {
                name: Some(encrypt_for_decrypt_cipher_test("api token", &keys)?),
                value: Some("not encrypted".to_string()),
                r#type: FieldType::Hidden,
            }]);

            let err =
                anyhow::Context::context(decrypt_cipher(&cipher, &keys).err(), "expected error")?;
            let message = format!("{err:#}");
            assert!(message.contains("failed to decrypt custom field 'api token' value"));
            assert!(message.contains("cipher-1"));

            Ok(())
        }

        #[test]
        fn test_decrypt_cipher_errors_on_invalid_ssh_public_key() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("cipher-ssh", CipherType::SshKey, &keys)?;
            cipher.cipher_data = Some(CipherData::SshKey(SshKeyData {
                public_key: Some("not encrypted".to_string()),
                private_key: Some(encrypt_for_decrypt_cipher_test("private", &keys)?),
                fingerprint: Some(encrypt_for_decrypt_cipher_test("fingerprint", &keys)?),
            }));

            let err =
                anyhow::Context::context(decrypt_cipher(&cipher, &keys).err(), "expected error")?;
            let message = format!("{err:#}");
            assert!(message.contains("failed to decrypt SSH public key"));
            assert!(message.contains("cipher-ssh"));
            Ok(())
        }

        #[test]
        fn test_decrypt_cipher_errors_on_invalid_ssh_private_key() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("cipher-ssh", CipherType::SshKey, &keys)?;
            cipher.cipher_data = Some(CipherData::SshKey(SshKeyData {
                public_key: Some(encrypt_for_decrypt_cipher_test("public", &keys)?),
                private_key: Some("not encrypted".to_string()),
                fingerprint: Some(encrypt_for_decrypt_cipher_test("fingerprint", &keys)?),
            }));

            let err =
                anyhow::Context::context(decrypt_cipher(&cipher, &keys).err(), "expected error")?;
            let message = format!("{err:#}");
            assert!(message.contains("failed to decrypt SSH private key"));
            assert!(message.contains("cipher-ssh"));
            Ok(())
        }

        #[test]
        fn test_decrypt_cipher_errors_on_invalid_ssh_fingerprint() -> anyhow::Result<()> {
            let keys = test_crypto_keys();
            let mut cipher = create_named_test_cipher("cipher-ssh", CipherType::SshKey, &keys)?;
            cipher.cipher_data = Some(CipherData::SshKey(SshKeyData {
                public_key: Some(encrypt_for_decrypt_cipher_test("public", &keys)?),
                private_key: Some(encrypt_for_decrypt_cipher_test("private", &keys)?),
                fingerprint: Some("not encrypted".to_string()),
            }));

            let err =
                anyhow::Context::context(decrypt_cipher(&cipher, &keys).err(), "expected error")?;
            let message = format!("{err:#}");
            assert!(message.contains("failed to decrypt SSH fingerprint"));
            assert!(message.contains("cipher-ssh"));
            Ok(())
        }
    }

    mod query_helpers_tests {
        use super::*;

        #[test]
        fn test_try_decrypt_some() -> anyhow::Result<()> {
            let keys = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test;
            let crypto_keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let encrypted = keys(
                b"secret",
                crypto_keys.enc_key_bytes(),
                crypto_keys.mac_key_bytes(),
            )?;
            let result =
                anyhow::Context::context(try_decrypt(&crypto_keys, Some(&encrypted)), "unwrap")?;
            assert_eq!(result, Some("secret".to_string()));
            Ok(())
        }

        #[test]
        fn test_try_decrypt_none() -> anyhow::Result<()> {
            let crypto_keys = CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]);
            let result = anyhow::Context::context(try_decrypt(&crypto_keys, None), "unwrap")?;
            assert_eq!(result, None);
            Ok(())
        }

        #[test]
        fn test_get_field_string_some() -> anyhow::Result<()> {
            assert_eq!(
                get_field_string(Some("value"), "username").context("unwrap")?,
                "value"
            );
            Ok(())
        }

        #[test]
        fn test_get_field_string_none() -> anyhow::Result<()> {
            let err = anyhow::Context::context(
                get_field_string(None, "password").err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Item has no password"));
            Ok(())
        }

        #[test]
        fn test_output_matches_search_name() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "login".to_string(),
                name: "My Secret App".to_string(),
                username: None,
                password: None,
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };
            assert!(output_matches_search(&output, "secret"));
        }

        #[test]
        fn test_output_matches_search_username() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "login".to_string(),
                name: "App".to_string(),
                username: Some("admin@example.com".to_string()),
                password: None,
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };
            assert!(output_matches_search(&output, "admin"));
        }

        #[test]
        fn test_output_matches_search_uri() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "login".to_string(),
                name: "App".to_string(),
                username: None,
                password: None,
                uri: Some("https://github.com".to_string()),
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };
            assert!(output_matches_search(&output, "github"));
        }

        #[test]
        fn test_output_matches_search_no_match() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "login".to_string(),
                name: "App".to_string(),
                username: Some("user".to_string()),
                password: None,
                uri: Some("https://example.com".to_string()),
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };
            assert!(!output_matches_search(&output, "missing"));
        }

        #[test]
        fn test_output_matches_search_ssh_public_key() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "ssh".to_string(),
                name: "App".to_string(),
                username: None,
                password: None,
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: Some("ssh-ed25519 AAAA".to_string()),
                ssh_private_key: None,
                ssh_fingerprint: None,
            };
            assert!(output_matches_search(&output, "ed25519"));
        }

        #[test]
        fn test_output_matches_search_ssh_fingerprint() {
            let output = CipherOutput {
                id: "1".to_string(),
                cipher_type: "ssh".to_string(),
                name: "App".to_string(),
                username: None,
                password: None,
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: Some("SHA256:abc123".to_string()),
            };
            assert!(output_matches_search(&output, "abc123"));
        }

        #[test]
        fn test_find_cipher_output_finds_match() -> anyhow::Result<()> {
            use crate::models::Cipher;

            let crypto_keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let config = Config {
                crypto_keys: Some(crypto_keys.clone()),
                ..Default::default()
            };

            let encrypted_name =
                crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                    b"Target",
                    crypto_keys.enc_key_bytes(),
                    crypto_keys.mac_key_bytes(),
                )?;

            let ciphers = vec![Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: Some(encrypted_name),
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            }];

            let result = find_cipher_output(&ciphers, &config, |o| o.name == "Target", |_c| true);
            assert!(result.is_some());
            assert_eq!(result.context("unwrap")?.name, "Target");

            Ok(())
        }

        #[test]
        fn test_find_cipher_output_no_match() -> anyhow::Result<()> {
            use crate::models::Cipher;

            let crypto_keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let config = Config {
                crypto_keys: Some(crypto_keys.clone()),
                ..Default::default()
            };

            let encrypted_name =
                crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                    b"Other",
                    crypto_keys.enc_key_bytes(),
                    crypto_keys.mac_key_bytes(),
                )?;

            let ciphers = vec![Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: Some(encrypted_name),
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            }];

            let result = find_cipher_output(&ciphers, &config, |o| o.name == "Target", |_c| true);
            assert!(result.is_none());

            Ok(())
        }
    }

    // Tests for interpolate command
    mod interpolate_tests {
        use super::*;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
            Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
        }

        fn encrypt_for_interpolate_test(
            value: &str,
            crypto_keys: &CryptoKeys,
        ) -> anyhow::Result<String> {
            crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                value.as_bytes(),
                crypto_keys.enc_key_bytes(),
                crypto_keys.mac_key_bytes(),
            )
        }

        fn make_sync_response_with_logins(
            logins: &[(&str, &str, &str, &str)],
        ) -> anyhow::Result<serde_json::Value> {
            let crypto_keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let ciphers = logins
                .iter()
                .map(|(id, name, username, password)| {
                    let encrypted_name = encrypt_for_interpolate_test(name, &crypto_keys)?;
                    let encrypted_user = encrypt_for_interpolate_test(username, &crypto_keys)?;
                    let encrypted_pass = encrypt_for_interpolate_test(password, &crypto_keys)?;

                    Ok(serde_json::json!({
                        "id": id,
                        "type": 1,
                        "name": encrypted_name,
                        "login": {
                            "username": encrypted_user,
                            "password": encrypted_pass,
                            "uris": null,
                            "totp": null
                        },
                        "collectionIds": [],
                        "organizationId": null
                    }))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;

            Ok(serde_json::json!({
                "ciphers": ciphers,
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            }))
        }

        fn make_sync_response_with_one_login() -> anyhow::Result<serde_json::Value> {
            make_sync_response_with_logins(&[("cipher-1", "MyLogin", "myuser", "mypass")])
        }

        fn make_collection_response_with_missing_org_key() -> anyhow::Result<serde_json::Value> {
            let crypto_keys = test_crypto_keys();

            Ok(serde_json::json!({
                "ciphers": [
                    {
                        "id": "cipher-1",
                        "type": 1,
                        "name": encrypt_for_interpolate_test("GoodLogin", &crypto_keys)?,
                        "login": {
                            "username": encrypt_for_interpolate_test("good-user", &crypto_keys)?,
                            "password": encrypt_for_interpolate_test("good-pass", &crypto_keys)?,
                            "uris": null,
                            "totp": null
                        },
                        "collectionIds": ["DZ1"],
                        "organizationId": null
                    },
                    {
                        "id": "cipher-2",
                        "type": 1,
                        "name": encrypt_for_interpolate_test("MissingOrgKey", &crypto_keys)?,
                        "login": {
                            "username": encrypt_for_interpolate_test("bad-user", &crypto_keys)?,
                            "password": encrypt_for_interpolate_test("bad-pass", &crypto_keys)?,
                            "uris": null,
                            "totp": null
                        },
                        "collectionIds": ["DZ1"],
                        "organizationId": "org-1"
                    }
                ],
                "folders": [],
                "collections": [
                    {
                        "id": "DZ1",
                        "name": "collection-name-not-needed-for-id-match",
                        "organizationId": "org-1"
                    }
                ],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            }))
        }

        fn test_crypto_keys() -> CryptoKeys {
            CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])
        }

        async fn mount_sync_response(mock_server: &MockServer, sync_response: serde_json::Value) {
            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(mock_server)
                .await;
        }

        fn save_unlocked_test_config(mock_server: &MockServer) -> anyhow::Result<()> {
            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(test_crypto_keys()),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_returns_child_exit_without_terminating_caller()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            mount_sync_response(&mock_server, make_sync_response_with_one_login()?).await;
            save_unlocked_test_config(&mock_server)?;

            let outcome = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[String::from("MyLogin")],
                    search_by_uri: false,
                    org_filter: None,
                    folder_filter: None,
                    collection_filter: None,
                    info_only: false,
                    command: &[String::from("false")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await,
                "run_with_secrets should return child status",
            )?;

            match outcome {
                CommandOutcome::ChildExit(status) => assert_eq!(status.code(), Some(1)),
                CommandOutcome::Success => {
                    return Err(anyhow::anyhow!("expected child failure status"));
                }
            }
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_errors_on_empty_uri_search_input() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            mount_sync_response(&mock_server, make_sync_response_with_one_login()?).await;
            save_unlocked_test_config(&mock_server)?;

            let err = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[],
                    search_by_uri: true,
                    org_filter: None,
                    folder_filter: None,
                    collection_filter: None,
                    info_only: false,
                    command: &[String::from("true")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await
                .err(),
                "empty URI search should return an error",
            )?;

            assert!(
                err.to_string()
                    .contains("URI search requires a URI argument")
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_fails_on_duplicate_item_names() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            mount_sync_response(
                &mock_server,
                make_sync_response_with_logins(&[
                    ("cipher-1", "MyLogin", "first-user", "first-pass"),
                    ("cipher-2", "mylogin", "second-user", "second-pass"),
                ])?,
            )
            .await;
            save_unlocked_test_config(&mock_server)?;

            let err = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[String::from("MyLogin")],
                    search_by_uri: false,
                    org_filter: None,
                    folder_filter: None,
                    collection_filter: None,
                    info_only: false,
                    command: &[String::from("true")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await
                .err(),
                "duplicate item names should be ambiguous",
            )?;

            let message = err.to_string();
            assert!(message.contains("item name 'MyLogin' is ambiguous"));
            assert!(message.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_matches_secondary_uri() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login_with_uris(
                        "cipher-1",
                        "MyLogin",
                        "user",
                        "pass",
                        &["https://example.net/login", "https://example.com/login"],
                        &keys
                    )?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = run_with_secrets(RunOptions {
                requested_items: &[String::from("example.com/login")],
                search_by_uri: true,
                org_filter: None,
                folder_filter: None,
                collection_filter: None,
                info_only: false,
                command: &[String::from("true")],
                opts: &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            })
            .await;
            assert!(matches!(result, Ok(CommandOutcome::Success)));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_reports_ambiguous_uri_matches() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login_with_uris(
                        "cipher-1",
                        "Primary App",
                        "user",
                        "pass",
                        &["https://example.com/login"],
                        &keys
                    )?,
                    make_encrypted_login_with_uris(
                        "cipher-2",
                        "Secondary App",
                        "other-user",
                        "other-pass",
                        &["https://backup.example.com", "https://example.com/help"],
                        &keys
                    )?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[String::from("example.com")],
                    search_by_uri: true,
                    org_filter: None,
                    folder_filter: None,
                    collection_filter: None,
                    info_only: false,
                    command: &[String::from("true")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await
                .err(),
                "ambiguous URI search should return an error",
            )?;

            let message = err.to_string();
            assert!(message.contains("URI 'example.com' is ambiguous"));
            assert!(message.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_allows_id_to_disambiguate_duplicate_names()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let sync_response = make_sync_response_with_logins(&[
                ("cipher-1", "MyLogin", "first-user", "first-pass"),
                ("cipher-2", "mylogin", "second-user", "second-pass"),
            ])?;
            Mock::given(method("GET"))
                .and(path("/api/ciphers/cipher-2"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(sync_response["ciphers"][1].clone()),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            save_unlocked_test_config(&mock_server)?;

            let result = run_with_secrets(RunOptions {
                requested_items: &[String::from("cipher-2")],
                search_by_uri: false,
                org_filter: None,
                folder_filter: None,
                collection_filter: None,
                info_only: false,
                command: &[String::from("true")],
                opts: &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            })
            .await;

            assert!(matches!(result, Ok(CommandOutcome::Success)));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_collection_filter_fails_on_selected_missing_org_key()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let full_response = make_collection_response_with_missing_org_key()?;
            let mut sync_response = full_response.clone();
            sync_response["ciphers"] = serde_json::json!([]);
            mount_sync_response(&mock_server, sync_response).await;
            let ciphers_response = serde_json::json!({
                "object": "list",
                "data": full_response["ciphers"].clone()
            });
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("collectionId", "DZ1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            save_unlocked_test_config(&mock_server)?;

            let err = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[],
                    search_by_uri: false,
                    org_filter: None,
                    folder_filter: None,
                    collection_filter: Some("DZ1"),
                    info_only: false,
                    command: &[String::from("true")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await
                .err(),
                "selected filtered item without keys should fail the run",
            )?;

            let message = err.to_string();
            assert!(message.contains("filtered run could not decrypt 1 selected item(s)"));
            assert!(message.contains("cipher-2"));
            assert!(message.contains("Organization key not available for org org-1"));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_secrets_decrypts_filtered_collection_items() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = test_crypto_keys();
            let cipher = serde_json::json!({
                "id": "cipher-1",
                "type": 1,
                "name": encrypt_for_interpolate_test("MyLogin", &keys)?,
                "login": {
                    "username": encrypt_for_interpolate_test("myuser", &keys)?,
                    "password": encrypt_for_interpolate_test("mypass", &keys)?,
                    "uris": null,
                    "totp": null
                },
                "collectionIds": ["DZ1"],
                "organizationId": null
            });
            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [{
                    "id": "DZ1",
                    "name": encrypt_for_interpolate_test("Col", &keys)?,
                    "organizationId": "org-1"
                }],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            mount_sync_response(&mock_server, sync_response).await;
            let ciphers_response = serde_json::json!({
                "object": "list",
                "data": [cipher]
            });
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("collectionId", "DZ1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            save_unlocked_test_config(&mock_server)?;

            let result = run_with_secrets(RunOptions {
                requested_items: &[],
                search_by_uri: false,
                org_filter: None,
                folder_filter: None,
                collection_filter: Some("DZ1"),
                info_only: false,
                command: &[String::from("true")],
                opts: &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            })
            .await;

            assert!(matches!(result, Ok(CommandOutcome::Success)));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_folder_filter_resolves_encrypted_folder_name() -> anyhow::Result<()>
        {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = test_crypto_keys();
            let cipher = serde_json::json!({
                "id": "cipher-1",
                "type": 1,
                "name": encrypt_for_interpolate_test("FolderItem", &keys)?,
                "login": {
                    "username": encrypt_for_interpolate_test("folder-user", &keys)?,
                    "password": encrypt_for_interpolate_test("folder-pass", &keys)?,
                    "uris": null,
                    "totp": null
                },
                "folderId": "folder-2",
                "collectionIds": [],
                "organizationId": null
            });
            let sync_response = serde_json::json!({
                "ciphers": [cipher],
                "folders": [
                    {
                        "id": "folder-1",
                        "name": encrypt_for_interpolate_test("Other", &keys)?
                    },
                    {
                        "id": "folder-2",
                        "name": encrypt_for_interpolate_test("Projects", &keys)?
                    }
                ],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let result = run_with_secrets(RunOptions {
                requested_items: &[],
                search_by_uri: false,
                org_filter: None,
                folder_filter: Some("Projects"),
                collection_filter: None,
                info_only: false,
                command: &[String::from("true")],
                opts: &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            })
            .await;

            assert!(matches!(result, Ok(CommandOutcome::Success)));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_folder_filter_reports_undecryptable_items() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = test_crypto_keys();
            let good = serde_json::json!({
                "id": "cipher-good",
                "type": 1,
                "name": encrypt_for_interpolate_test("GoodItem", &keys)?,
                "login": {
                    "username": encrypt_for_interpolate_test("good-user", &keys)?,
                    "password": encrypt_for_interpolate_test("good-pass", &keys)?,
                    "uris": null,
                    "totp": null
                },
                "folderId": "folder-1",
                "collectionIds": [],
                "organizationId": null
            });
            let bad = serde_json::json!({
                "id": "cipher-bad",
                "type": 1,
                "name": encrypt_for_interpolate_test("BadItem", &keys)?,
                "login": {
                    "username": encrypt_for_interpolate_test("bad-user", &keys)?,
                    "password": encrypt_for_interpolate_test("bad-pass", &keys)?,
                    "uris": null,
                    "totp": null
                },
                "folderId": "folder-1",
                "collectionIds": [],
                "organizationId": "org-1"
            });
            let sync_response = serde_json::json!({
                "ciphers": [good, bad],
                "folders": [{
                    "id": "folder-1",
                    "name": "ignored-for-id-match"
                }],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let err = anyhow::Context::context(
                run_with_secrets(RunOptions {
                    requested_items: &[],
                    search_by_uri: false,
                    org_filter: None,
                    folder_filter: Some("folder-1"),
                    collection_filter: None,
                    info_only: false,
                    command: &[String::from("true")],
                    opts: &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                })
                .await
                .err(),
                "folder-filtered run must report undecryptable items",
            )?;

            let message = err.to_string();
            assert!(message.contains("filtered run could not decrypt 1 selected item(s)"));
            assert!(message.contains("cipher-bad"));
            assert!(message.contains("Organization key not available for org org-1"));
            Ok(())
        }

        #[tokio::test]
        async fn test_run_with_folder_filter_succeeds_when_all_items_decrypt() -> anyhow::Result<()>
        {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = test_crypto_keys();
            let cipher = serde_json::json!({
                "id": "cipher-1",
                "type": 1,
                "name": encrypt_for_interpolate_test("FolderItem", &keys)?,
                "login": {
                    "username": encrypt_for_interpolate_test("folder-user", &keys)?,
                    "password": encrypt_for_interpolate_test("folder-pass", &keys)?,
                    "uris": null,
                    "totp": null
                },
                "folderId": "folder-1",
                "collectionIds": [],
                "organizationId": null
            });
            let sync_response = serde_json::json!({
                "ciphers": [cipher],
                "folders": [{
                    "id": "folder-1",
                    "name": "ignored-for-id-match"
                }],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let result = run_with_secrets(RunOptions {
                requested_items: &[],
                search_by_uri: false,
                org_filter: None,
                folder_filter: Some("folder-1"),
                collection_filter: None,
                info_only: false,
                command: &[String::from("true")],
                opts: &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            })
            .await;

            assert!(matches!(result, Ok(CommandOutcome::Success)));
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_replaces_placeholders() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;

            let sync_response = make_sync_response_with_one_login()?;

            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(
                    &input_path,
                    "user: ((MyLogin.username))\npass: ((MyLogin.password))\n",
                ),
                "unwrap",
            )?;

            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                None,
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_writes_to_output_file() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;

            let sync_response = make_sync_response_with_one_login()?;

            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((MyLogin.username))\n"),
                "unwrap",
            )?;

            let output_path = temp_dir.path().join("output.yml");
            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                Some(anyhow::Context::context(output_path.to_str(), "unwrap")?),
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());

            let output = anyhow::Context::context(std::fs::read_to_string(&output_path), "unwrap")?;
            assert_eq!(output, "user: myuser\n");
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_fails_on_missing_placeholder() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;

            let sync_response = make_sync_response_with_one_login()?;

            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "missing: ((Unknown.item))\n"),
                "unwrap",
            )?;

            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                None,
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("Interpolation failed")
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_skips_missing_placeholders() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;

            let sync_response = make_sync_response_with_one_login()?;

            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "keep: ((Missing.item))\n"),
                "unwrap",
            )?;

            let output_path = temp_dir.path().join("output.yml");
            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                Some(anyhow::Context::context(output_path.to_str(), "unwrap")?),
                MissingPlaceholderPolicy::Skip,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());

            let output = anyhow::Context::context(std::fs::read_to_string(&output_path), "unwrap")?;
            assert_eq!(output, "keep: ((Missing.item))\n");
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_fails_on_duplicate_item_names() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let sync_response = make_sync_response_with_logins(&[
                ("cipher-1", "MyLogin", "first-user", "first-pass"),
                ("cipher-2", "MyLogin", "second-user", "second-pass"),
            ])?;
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((MyLogin.username))\n"),
                "unwrap",
            )?;

            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                None,
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;

            let err = anyhow::Context::context(result.err(), "expected error")?.to_string();
            assert!(err.contains("Interpolation failed"));
            assert!(err.contains("MyLogin.username"));
            assert!(err.contains("item name 'MyLogin' is ambiguous"));
            assert!(err.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_fails_on_case_insensitive_duplicate_item_names()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let sync_response = make_sync_response_with_logins(&[
                ("cipher-1", "MyLogin", "first-user", "first-pass"),
                ("cipher-2", "mylogin", "second-user", "second-pass"),
            ])?;
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((MYLOGIN.username))\n"),
                "unwrap",
            )?;

            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                None,
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;

            let err = anyhow::Context::context(result.err(), "expected error")?.to_string();
            assert!(err.contains("item name 'MYLOGIN' is ambiguous"));
            assert!(err.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_allows_item_id_to_disambiguate_duplicate_names()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let sync_response = make_sync_response_with_logins(&[
                ("cipher-1", "MyLogin", "first-user", "first-pass"),
                ("cipher-2", "MyLogin", "second-user", "second-pass"),
            ])?;
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((cipher-2.username))\n"),
                "unwrap",
            )?;

            let output_path = temp_dir.path().join("output.yml");
            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                Some(anyhow::Context::context(output_path.to_str(), "unwrap")?),
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;

            assert!(result.is_ok());
            let output = anyhow::Context::context(std::fs::read_to_string(&output_path), "unwrap")?;
            assert_eq!(output, "user: second-user\n");
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_resolves_placeholder_by_id_with_many_ciphers()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;

            // Build many ciphers; the id-resolved target sits deep in the list so
            // the &Cipher index path must resolve it without scanning the whole slice.
            let logins: Vec<(String, String, String, String)> = (0..500)
                .map(|i| {
                    (
                        format!("cipher-{i:03}"),
                        format!("Login{i:03}"),
                        format!("user{i:03}"),
                        format!("pass{i:03}"),
                    )
                })
                .collect();
            let login_refs: Vec<(&str, &str, &str, &str)> = logins
                .iter()
                .map(|(id, name, user, pass)| {
                    (id.as_str(), name.as_str(), user.as_str(), pass.as_str())
                })
                .collect();
            let sync_response = make_sync_response_with_logins(&login_refs)?;
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            // Resolve a placeholder by cipher id (not name), deep in the index.
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((cipher-487.username))\n"),
                "unwrap",
            )?;

            let output_path = temp_dir.path().join("output.yml");
            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                Some(anyhow::Context::context(output_path.to_str(), "unwrap")?),
                MissingPlaceholderPolicy::Fail,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;

            assert!(result.is_ok());
            let output = anyhow::Context::context(std::fs::read_to_string(&output_path), "unwrap")?;
            assert_eq!(output, "user: user487\n");
            Ok(())
        }

        #[tokio::test]
        async fn test_interpolate_skip_missing_leaves_ambiguous_placeholder_unchanged()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let sync_response = make_sync_response_with_logins(&[
                ("cipher-1", "MyLogin", "first-user", "first-pass"),
                ("cipher-2", "MyLogin", "second-user", "second-pass"),
            ])?;
            mount_sync_response(&mock_server, sync_response).await;
            save_unlocked_test_config(&mock_server)?;

            let input_path = temp_dir.path().join("input.yml");
            anyhow::Context::context(
                std::fs::write(&input_path, "user: ((MyLogin.username))\n"),
                "unwrap",
            )?;

            let output_path = temp_dir.path().join("output.yml");
            let result = interpolate(
                anyhow::Context::context(input_path.to_str(), "unwrap")?,
                Some(anyhow::Context::context(output_path.to_str(), "unwrap")?),
                MissingPlaceholderPolicy::Skip,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;

            assert!(result.is_ok());
            let output = anyhow::Context::context(std::fs::read_to_string(&output_path), "unwrap")?;
            assert_eq!(output, "user: ((MyLogin.username))\n");
            Ok(())
        }
    }

    // Tests for list command
    mod list_tests {
        use super::*;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
            Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
        }

        fn make_encrypted_login(
            id: &str,
            name: &str,
            username: &str,
            password: &str,
            uri: &str,
            keys: &CryptoKeys,
        ) -> anyhow::Result<serde_json::Value> {
            let enc_name = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                name.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_user = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                username.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_pass = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                password.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_uri = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                uri.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;

            Ok(serde_json::json!({
                "id": id,
                "type": 1,
                "name": enc_name,
                "login": {
                    "username": enc_user,
                    "password": enc_pass,
                    "uris": [{"uri": enc_uri, "match": 0}],
                    "totp": null
                },
                "collectionIds": [],
                "organizationId": null
            }))
        }

        fn make_encrypted_note(
            id: &str,
            name: &str,
            keys: &CryptoKeys,
        ) -> anyhow::Result<serde_json::Value> {
            let enc_name = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                name.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;

            Ok(serde_json::json!({
                "id": id,
                "type": 2,
                "name": enc_name,
                "secureNote": {},
                "collectionIds": [],
                "organizationId": null
            }))
        }

        #[tokio::test]
        async fn test_list_no_filters_shows_all_items() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                    make_encrypted_note("cipher-2", "MyNote", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("type", "1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": "list",
                    "data": sync_response["ciphers"].clone()
                })))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = list(
                None,
                None,
                None,
                None,
                ListOutputMode::Plain,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_list_with_type_filter() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                    make_encrypted_note("cipher-2", "MyNote", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("type", "1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": "list",
                    "data": sync_response["ciphers"].clone()
                })))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = list(
                Some("login".to_string()),
                None,
                None,
                None,
                ListOutputMode::Plain,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_list_with_search_filter() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                    make_encrypted_login("cipher-2", "GitLab", "admin", "secret", "https://gitlab.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("type", "2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": "list",
                    "data": sync_response["ciphers"].clone()
                })))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = list(
                None,
                Some("hub".to_string()),
                None,
                None,
                ListOutputMode::Plain,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_list_no_matches() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("type", "2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": "list",
                    "data": sync_response["ciphers"].clone()
                })))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = list(
                Some("note".to_string()),
                None,
                None,
                None,
                ListOutputMode::Plain,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_list_invalid_type_filter_errors() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = list(
                Some("invalid".to_string()),
                None,
                None,
                None,
                ListOutputMode::Plain,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("Invalid type filter")
            );
            Ok(())
        }
    }

    // Tests for get command
    mod get_tests {
        use super::*;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
            Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
        }

        fn make_encrypted_login(
            id: &str,
            name: &str,
            username: &str,
            password: &str,
            uri: &str,
            keys: &CryptoKeys,
        ) -> anyhow::Result<serde_json::Value> {
            let enc_name = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                name.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_user = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                username.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_pass = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                password.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;
            let enc_uri = crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                uri.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )?;

            Ok(serde_json::json!({
                "id": id,
                "type": 1,
                "name": enc_name,
                "login": {
                    "username": enc_user,
                    "password": enc_pass,
                    "uris": [{"uri": enc_uri, "match": 0}],
                    "totp": null
                },
                "collectionIds": [],
                "organizationId": null
            }))
        }

        #[tokio::test]
        async fn test_get_by_id() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/ciphers/cipher-1"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(sync_response["ciphers"][0].clone()),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "cipher-1",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_json_by_id_requires_plaintext_opt_in() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers/cipher-1"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(sync_response["ciphers"][0].clone()),
                )
                .expect(1)
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                get(
                    "cipher-1",
                    OutputFormat::Json,
                    None,
                    None,
                    &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                )
                .await
                .err(),
                "JSON output without opt-in must be rejected",
            )?;

            assert!(err.to_string().contains("Plaintext JSON output"));
            Ok(())
        }

        #[tokio::test]
        async fn test_get_json_by_name_requires_plaintext_opt_in() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                get(
                    "GitHub",
                    OutputFormat::Json,
                    None,
                    None,
                    &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                )
                .await
                .err(),
                "JSON output without opt-in must be rejected",
            )?;

            assert!(err.to_string().contains("Plaintext JSON output"));
            Ok(())
        }

        #[tokio::test]
        async fn test_get_with_collection_filter_does_not_fetch_api_by_id() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let mut filtered_cipher = make_encrypted_login(
                "cipher-1",
                "GitHub",
                "user",
                "pass",
                "https://github.com",
                &keys,
            )?;
            filtered_cipher["collectionIds"] = serde_json::json!(["collection-1"]);
            let api_only_cipher = make_encrypted_login(
                "cipher-2",
                "ApiOnly",
                "api-user",
                "api-pass",
                "https://api.example.com",
                &keys,
            )?;
            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [
                    {
                        "id": "collection-1",
                        "name": "ignored-for-id-match",
                        "organizationId": "org-1"
                    }
                ],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            let ciphers_response = serde_json::json!({
                "object": "list",
                "data": [filtered_cipher]
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers/cipher-2"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&api_only_cipher))
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("collectionId", "collection-1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
                .expect(1)
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                get(
                    "cipher-2",
                    OutputFormat::Env,
                    None,
                    Some("collection-1".to_string()),
                    &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        ..Default::default()
                    },
                )
                .await
                .err(),
                "collection-filtered get must not use the API id lookup",
            )?;

            assert!(err.to_string().contains("not found"));
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_name() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "github",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_name_with_collection_filter_uses_filtered_ciphers()
        -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let mut filtered_cipher = make_encrypted_login(
                "cipher-1",
                "GitHub",
                "user",
                "pass",
                "https://github.com",
                &keys,
            )?;
            filtered_cipher["collectionIds"] = serde_json::json!(["collection-1"]);
            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [
                    {
                        "id": "collection-1",
                        "name": "ignored-for-id-match",
                        "organizationId": "org-1"
                    }
                ],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });
            let ciphers_response = serde_json::json!({
                "object": "list",
                "data": [filtered_cipher]
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/api/ciphers"))
                .and(query_param("collectionId", "collection-1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
                .expect(1)
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "github",
                OutputFormat::Json,
                None,
                Some("collection-1".to_string()),
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok(), "{result:?}");
            Ok(())
        }

        #[tokio::test]
        async fn test_get_does_not_fall_back_to_uri_match() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "Work Login", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "github.com",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;

            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("not found")
            );
            Ok(())
        }

        #[tokio::test]
        async fn test_get_fails_on_duplicate_item_names() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user-1", "pass-1", "https://github.com/one", &keys)?,
                    make_encrypted_login("cipher-2", "github", "user-2", "pass-2", "https://github.com/two", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                get(
                    "github",
                    OutputFormat::Json,
                    None,
                    None,
                    &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        allow_plaintext_json: PlaintextJsonPolicy::Allow,
                        ..Default::default()
                    },
                )
                .await
                .err(),
                "duplicate item names should be ambiguous",
            )?;

            let message = err.to_string();
            assert!(message.contains("item name 'github' is ambiguous"));
            assert!(message.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_get_allows_id_to_disambiguate_duplicate_names() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user-1", "pass-1", "https://github.com/one", &keys)?,
                    make_encrypted_login("cipher-2", "github", "user-2", "pass-2", "https://github.com/two", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "cipher-2",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;

            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_not_found() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get(
                "missing",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("not found")
            );
            Ok(())
        }
    }

    // Tests for get_by_uri command
    mod get_by_uri_tests {
        use super::*;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn set_temp_config_dir(temp_dir: &tempfile::TempDir) -> config::ConfigDirOverride {
            Config::scoped_config_dir_override_for_thread(temp_dir.path().join("vaultwarden-cli"))
        }

        fn make_encrypted_login(
            id: &str,
            name: &str,
            username: &str,
            password: &str,
            uri: &str,
            keys: &CryptoKeys,
        ) -> anyhow::Result<serde_json::Value> {
            make_encrypted_login_with_uris(id, name, username, password, &[uri], keys)
        }

        #[tokio::test]
        async fn test_get_by_uri_matches_secondary_uri() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login_with_uris(
                        "cipher-1",
                        "GitHub",
                        "user",
                        "pass",
                        &["https://example.net/login", "https://github.com/login"],
                        &keys
                    )?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get_by_uri(
                "github.com/login",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_uri_reports_ambiguous_when_multiple_items_match() -> anyhow::Result<()>
        {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login_with_uris(
                        "cipher-1",
                        "GitHub",
                        "user",
                        "pass",
                        &["https://github.com/login", "https://help.example.com"],
                        &keys
                    )?,
                    make_encrypted_login_with_uris(
                        "cipher-2",
                        "Other App",
                        "other-user",
                        "other-pass",
                        &["https://backup.example.com", "https://github.com/help"],
                        &keys
                    )?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let err = anyhow::Context::context(
                get_by_uri(
                    "github.com",
                    OutputFormat::Json,
                    None,
                    None,
                    &CommandOptions {
                        allow_insecure_http: HttpPolicy::AllowInsecure,
                        allow_plaintext_json: PlaintextJsonPolicy::Allow,
                        ..Default::default()
                    },
                )
                .await
                .err(),
                "ambiguous URI match should return an error",
            )?;

            let message = err.to_string();
            assert!(message.contains("URI 'github.com' is ambiguous"));
            assert!(message.contains("2 vault items match case-insensitively"));
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_uri_match() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get_by_uri(
                "github.com",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    allow_plaintext_json: PlaintextJsonPolicy::Allow,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_uri_env_format_skips_plaintext_json_check() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [
                    make_encrypted_login("cipher-1", "GitHub", "user", "pass", "https://github.com", &keys)?,
                ],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get_by_uri(
                "github.com",
                OutputFormat::Env,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_ok());
            Ok(())
        }

        #[tokio::test]
        async fn test_get_by_uri_not_found() -> anyhow::Result<()> {
            let _guard = ENV_LOCK.lock().await;
            let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
            let _config_dir_override = set_temp_config_dir(&temp_dir);

            let mock_server = MockServer::start().await;
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);

            let sync_response = serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            });

            Mock::given(method("GET"))
                .and(path("/api/sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
                .mount(&mock_server)
                .await;

            let config = Config {
                server: Some(mock_server.uri()),
                access_token: Some("token".to_string()),
                token_expiry: Some(i64::MAX),
                email: Some("user@example.com".to_string()),
                crypto_keys: Some(keys),
                ..Default::default()
            };
            anyhow::Context::context(config.save(), "unwrap")?;
            anyhow::Context::context(config.save_keys(), "unwrap")?;

            let result = get_by_uri(
                "missing.com",
                OutputFormat::Json,
                None,
                None,
                &CommandOptions {
                    allow_insecure_http: HttpPolicy::AllowInsecure,
                    ..Default::default()
                },
            )
            .await;
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("No item found with URI containing")
            );
            Ok(())
        }
    }

    // Tests for get_cipher_keys helper
    mod get_cipher_keys_tests {
        use super::*;
        use crate::models::Cipher;

        fn create_minimal_cipher(org_id: Option<&str>) -> anyhow::Result<Cipher> {
            Ok(Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("test".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: org_id
                    .map(|s| OrgId::new(s.to_string()))
                    .transpose()
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            })
        }

        #[test]
        fn test_get_cipher_keys_user_cipher() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys.clone()),
                ..Default::default()
            };

            let cipher = create_minimal_cipher(None)?;
            let keys = anyhow::Context::context(get_cipher_keys(&config, &cipher), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *user_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_cipher_keys_org_cipher() -> anyhow::Result<()> {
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

            let cipher = create_minimal_cipher(Some("org-123"))?;
            let keys = anyhow::Context::context(get_cipher_keys(&config, &cipher), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *org_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_cipher_keys_missing_org_keys() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys),
                ..Default::default()
            };

            let cipher = create_minimal_cipher(Some("nonexistent-org"))?;
            let result = get_cipher_keys(&config, &cipher);
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("Organization key not available")
            );
            Ok(())
        }

        #[test]
        fn test_get_cipher_keys_no_keys_at_all() -> anyhow::Result<()> {
            let config = Config::default();

            let cipher = create_minimal_cipher(None)?;
            let result = get_cipher_keys(&config, &cipher);
            assert!(result.is_err());
            assert!(
                result
                    .err()
                    .context("expected error")?
                    .to_string()
                    .contains("No decryption keys")
            );
            Ok(())
        }
    }

    mod output_helper_tests {
        use super::*;
        use tempfile::TempDir;

        fn sample_output() -> CipherOutput {
            CipherOutput {
                id: "cipher-1".to_string(),
                cipher_type: "login".to_string(),
                name: "My App".to_string(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                uri: Some("https://example.com".to_string()),
                notes: None,
                fields: Some(vec![
                    FieldOutput {
                        name: "api token".to_string(),
                        value: "tok-123".to_string(),
                        hidden: true,
                    },
                    FieldOutput {
                        name: "region".to_string(),
                        value: "us-east-1".to_string(),
                        hidden: false,
                    },
                ]),
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            }
        }

        #[test]
        fn test_resolve_component_errors_for_missing_standard_field() -> anyhow::Result<()> {
            let output = CipherOutput {
                username: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
                ..sample_output()
            };

            let err = anyhow::Context::context(
                resolve_component(&output, "username").err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Item has no username"));
            Ok(())
        }

        #[test]
        fn test_resolve_component_errors_for_unknown_custom_field() -> anyhow::Result<()> {
            let err = anyhow::Context::context(
                resolve_component(&sample_output(), "missing-field").err(),
                "expected error",
            )?;
            assert!(
                err.to_string()
                    .contains("Item has no component 'missing-field'")
            );
            Ok(())
        }

        #[test]
        fn test_format_list_output_json() -> anyhow::Result<()> {
            let output = sample_output();
            let out = anyhow::Context::context(
                format_list_output(&[output], ListOutputMode::Json),
                "unwrap",
            )?;

            assert_eq!(out.len(), 1);
            assert!(out[0].starts_with('['));
            assert!(out[0].contains("\"id\": \"cipher-1\""));
            assert!(out[0].contains("\"type\": \"login\""));
            assert!(out[0].contains("\"name\": \"My App\""));
            Ok(())
        }

        #[test]
        fn test_format_list_output_json_empty_array() -> anyhow::Result<()> {
            let out =
                anyhow::Context::context(format_list_output(&[], ListOutputMode::Json), "unwrap")?;

            assert_eq!(out, vec!["[]"]);
            Ok(())
        }

        #[test]
        fn test_format_list_output_plain_env_vars() -> anyhow::Result<()> {
            let output = sample_output();
            let out = anyhow::Context::context(
                format_list_output(&[output], ListOutputMode::Plain),
                "unwrap",
            )?;

            assert_eq!(
                out,
                vec![
                    "MY_APP_URI".to_string(),
                    "MY_APP_USERNAME".to_string(),
                    "MY_APP_PASSWORD".to_string(),
                    "MY_APP_API_TOKEN".to_string(),
                    "MY_APP_REGION".to_string(),
                ]
            );
            Ok(())
        }

        #[test]
        fn test_format_list_output_plain_env_vars_with_grouped_parents() -> anyhow::Result<()> {
            let mut first = sample_output();
            first.name = "GitHub".to_string();
            let mut second = sample_output();
            second.name = "my_note".to_string();
            second.uri = None;
            second.password = None;
            second.fields = None;

            let out = anyhow::Context::context(
                format_list_output(&[first, second], ListOutputMode::Plain),
                "unwrap",
            )?;

            assert_eq!(
                out,
                vec![
                    "GITHUB_URI".to_string(),
                    "GITHUB_USERNAME".to_string(),
                    "GITHUB_PASSWORD".to_string(),
                    "GITHUB_API_TOKEN".to_string(),
                    "GITHUB_REGION".to_string(),
                    String::new(),
                    "MY_NOTE_USERNAME".to_string(),
                ]
            );
            Ok(())
        }

        #[test]
        fn test_format_list_output_plain_env_vars_includes_ssh_fields() -> anyhow::Result<()> {
            let output = CipherOutput {
                username: None,
                password: None,
                uri: None,
                fields: None,
                ssh_public_key: Some("ssh-rsa AAAA".to_string()),
                ssh_private_key: Some(
                    concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----").to_string(),
                ),
                ssh_fingerprint: Some("SHA256:abc123".to_string()),
                ..sample_output()
            };

            let out = anyhow::Context::context(
                format_list_output(&[output], ListOutputMode::Plain),
                "unwrap",
            )?;

            assert_eq!(
                out,
                vec![
                    "MY_APP_SSH_PUBLIC_KEY".to_string(),
                    "MY_APP_SSH_PRIVATE_KEY".to_string(),
                    "MY_APP_SSH_FINGERPRINT".to_string(),
                ]
            );
            Ok(())
        }

        #[test]
        fn test_format_list_output_plain_env_names_match_cipher_to_env_vars() -> anyhow::Result<()>
        {
            // Regression: list env output must print only the env-var NAMES in the
            // exact order cipher_to_env_vars produces them, with blank-line
            // separators between ciphers. Guards name ordering/presence if
            // cipher_to_env_vars is later edited.
            let first = sample_output();
            let mut second = sample_output();
            second.name = "Another".to_string();
            second.uri = None;
            second.password = None;
            second.fields = Some(vec![FieldOutput {
                name: "token".to_string(),
                value: "secret".to_string(),
                hidden: true,
            }]);

            let out = anyhow::Context::context(
                format_list_output(&[first.clone(), second.clone()], ListOutputMode::Plain),
                "unwrap",
            )?;

            let mut expected: Vec<String> = Vec::new();
            for (idx, output) in [&first, &second].iter().enumerate() {
                let names: Vec<String> = cipher_to_env_vars(output)
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect();
                assert_ne!(names, [] as [String; 0]);
                expected.extend(names);
                if idx + 1 < 2 {
                    expected.push(String::new());
                }
            }
            assert_eq!(out, expected);
            Ok(())
        }

        #[test]
        fn test_cipher_to_env_vars_includes_standard_and_custom_fields() {
            let vars = cipher_to_env_vars(&sample_output());

            assert_eq!(
                vars,
                vec![
                    ("MY_APP_URI".to_string(), "https://example.com".to_string()),
                    ("MY_APP_USERNAME".to_string(), "user".to_string()),
                    ("MY_APP_PASSWORD".to_string(), "pass".to_string()),
                    ("MY_APP_API_TOKEN".to_string(), "tok-123".to_string()),
                    ("MY_APP_REGION".to_string(), "us-east-1".to_string()),
                ]
            );
        }

        #[test]
        fn test_run_uri_env_and_info_names_for_login_item() {
            // Regression: `run` injects {NAME}_URI and `run -i` lists it for a
            // login item that carries a URI, using the first URI only.
            let single = CipherOutput {
                uri: Some("https://example.com".to_string()),
                ..sample_output()
            };
            let multi = CipherOutput {
                uri: Some("https://first.example.com".to_string()),
                ..sample_output()
            };

            // Injected env var value is the (first) URI.
            let vars = cipher_to_env_vars(&single);
            assert_eq!(
                vars.iter().find(|(name, _)| name == "MY_APP_URI"),
                Some(&("MY_APP_URI".to_string(), "https://example.com".to_string()))
            );
            let vars_multi = cipher_to_env_vars(&multi);
            assert_eq!(
                vars_multi.iter().find(|(name, _)| name == "MY_APP_URI"),
                Some(&(
                    "MY_APP_URI".to_string(),
                    "https://first.example.com".to_string()
                ))
            );

            // Info-name output lists {NAME}_URI too.
            let names = cipher_env_var_names(&single);
            assert!(names.contains(&"MY_APP_URI".to_string()));
            let names_multi = cipher_env_var_names(&multi);
            assert!(names_multi.contains(&"MY_APP_URI".to_string()));
        }

        #[test]
        fn test_run_uri_env_omitted_when_login_item_has_no_uri() {
            // Regression: items without a URI omit {NAME}_URI from both injection
            // and info-name output.
            let no_uri = CipherOutput {
                uri: None,
                ..sample_output()
            };

            let vars = cipher_to_env_vars(&no_uri);
            assert!(!vars.iter().any(|(name, _)| name == "MY_APP_URI"));
            assert!(vars.iter().any(|(name, _)| name == "MY_APP_USERNAME"));

            let names = cipher_env_var_names(&no_uri);
            assert!(!names.contains(&"MY_APP_URI".to_string()));
        }
        #[test]
        fn test_cipher_to_env_vars_includes_ssh_fields() {
            let output = CipherOutput {
                username: None,
                password: None,
                uri: None,
                fields: None,
                ssh_public_key: Some("ssh-rsa AAAA".to_string()),
                ssh_private_key: Some(
                    concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----").to_string(),
                ),
                ssh_fingerprint: Some("SHA256:abc123".to_string()),
                ..sample_output()
            };

            let vars = cipher_to_env_vars(&output);

            assert_eq!(
                vars,
                vec![
                    (
                        "MY_APP_SSH_PUBLIC_KEY".to_string(),
                        "ssh-rsa AAAA".to_string()
                    ),
                    (
                        "MY_APP_SSH_PRIVATE_KEY".to_string(),
                        concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----").to_string()
                    ),
                    (
                        "MY_APP_SSH_FINGERPRINT".to_string(),
                        "SHA256:abc123".to_string()
                    ),
                ]
            );
        }

        #[test]
        fn test_cipher_to_env_vars_skips_absent_standard_fields() {
            let output = CipherOutput {
                username: None,
                password: None,
                uri: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
                ..sample_output()
            };

            let vars = cipher_to_env_vars(&output);
            assert_eq!(vars, [] as [(String, String); 0]);
        }

        #[test]
        fn test_write_interpolated_output_writes_to_file() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("config.yml");

            write_interpolated_output(
                "rendered: true\n",
                Some(anyhow::Context::context(path.to_str(), "utf8 path")?),
            )?;

            assert_eq!(
                fs::read_to_string(path).context("unwrap")?,
                "rendered: true\n"
            );
            Ok(())
        }

        #[test]
        fn test_write_interpolated_output_replaces_existing_file_atomically() -> anyhow::Result<()>
        {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("config.yml");
            anyhow::Context::context(fs::write(&path, "rendered: false\n"), "unwrap")?;

            write_interpolated_output(
                "rendered: true\n",
                Some(anyhow::Context::context(path.to_str(), "utf8 path")?),
            )?;

            assert_eq!(
                fs::read_to_string(&path).context("unwrap")?,
                "rendered: true\n"
            );
            let leftovers: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(std::result::Result::ok)
                    .map(|entry| entry.file_name())
                    .filter(|name| name.to_string_lossy().contains(".tmp"))
                    .collect();
            assert!(
                leftovers.is_empty(),
                "temporary files left behind: {leftovers:?}"
            );

            Ok(())
        }

        #[test]
        fn test_write_interpolated_output_can_replace_input_path_after_read() -> anyhow::Result<()>
        {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("config.yml");
            anyhow::Context::context(fs::write(&path, "source: ((MyLogin.username))\n"), "unwrap")?;
            let rendered = anyhow::Context::context(fs::read_to_string(&path), "unwrap")?
                .replace("((MyLogin.username))", "myuser");

            write_interpolated_output(
                &rendered,
                Some(anyhow::Context::context(path.to_str(), "utf8 path")?),
            )?;

            assert_eq!(
                fs::read_to_string(&path).context("unwrap")?,
                "source: myuser\n"
            );
            Ok(())
        }

        #[test]
        fn test_write_interpolated_output_reports_write_failure_context() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("missing").join("config.yml");

            let err = anyhow::Context::context(
                write_interpolated_output(
                    "rendered: true\n",
                    Some(anyhow::Context::context(path.to_str(), "unwrap")?),
                )
                .err(),
                "write should fail when parent directory is absent",
            )?;

            assert!(
                err.to_string()
                    .contains("Failed to write interpolated output to")
            );
            assert!(err.to_string().contains("missing/config.yml"));
            Ok(())
        }

        #[test]
        fn test_write_interpolated_output_cleans_temp_file_and_reports_rename_error()
        -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("existing-directory");
            anyhow::Context::context(fs::create_dir(&path), "unwrap")?;

            let err = anyhow::Context::context(
                write_interpolated_output(
                    "rendered: true\n",
                    Some(anyhow::Context::context(path.to_str(), "unwrap")?),
                )
                .err(),
                "rename onto an existing directory must fail",
            )?;

            assert!(
                err.to_string()
                    .contains("Failed to write interpolated output")
            );
            assert!(
                !format!("{err:#}").contains("Failed to create unique temporary output file"),
                "rename failure must not retry as a temp-file collision: {err:#}"
            );

            let leftovers: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(std::result::Result::ok)
                    .map(|entry| entry.file_name())
                    .filter(|name| name.to_string_lossy().contains(".tmp"))
                    .collect();
            assert!(
                leftovers.is_empty(),
                "temporary files left behind after failed rename: {leftovers:?}"
            );
            Ok(())
        }

        #[test]
        fn test_format_unmatched_placeholder_warning_deduplicates_and_sorts() -> anyhow::Result<()>
        {
            let warning = anyhow::Context::context(
                format_unmatched_placeholder_warning(&[
                    "((beta.password))".to_string(),
                    "((alpha.username))".to_string(),
                    "((beta.password))".to_string(),
                ]),
                "unwrap",
            )?;

            assert_eq!(
                warning,
                "Unmatched placeholders left unchanged:\n((alpha.username))\n((beta.password))"
            );
            Ok(())
        }

        #[test]
        fn test_format_unmatched_placeholder_warning_returns_none_when_empty() {
            assert!(format_unmatched_placeholder_warning(&[]).is_none());
        }
    }

    mod print_cipher_output_tests {
        use super::*;

        fn sample_output() -> CipherOutput {
            CipherOutput {
                id: "cipher-1".to_string(),
                cipher_type: "login".to_string(),
                name: "My App".to_string(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                uri: Some("https://example.com".to_string()),
                notes: Some("notes".to_string()),
                fields: Some(vec![FieldOutput {
                    name: "api token".to_string(),
                    value: "tok-123".to_string(),
                    hidden: true,
                }]),
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            }
        }

        #[test]
        fn test_format_cipher_output_json() -> anyhow::Result<()> {
            let output = sample_output();
            let json = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Json),
                "unwrap",
            )?;
            assert!(json.contains("\"id\": \"cipher-1\""));
            assert!(json.contains("\"type\": \"login\""));
            assert!(json.contains("\"name\": \"My App\""));
            assert!(json.contains("\"username\": \"user\""));

            Ok(())
        }

        #[test]
        fn test_format_cipher_output_env() -> anyhow::Result<()> {
            let output = sample_output();
            let env = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Env),
                "unwrap",
            )?;
            assert!(env.contains("export MY_APP_URI='https://example.com'\n"));
            assert!(env.contains("export MY_APP_USERNAME='user'\n"));
            assert!(env.contains("export MY_APP_PASSWORD='pass'\n"));
            assert!(env.contains("export MY_APP_API_TOKEN='tok-123'\n"));
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_env_uses_portable_names_for_edge_cases() -> anyhow::Result<()>
        {
            let output = CipherOutput {
                name: "123 café !!!".to_string(),
                fields: Some(vec![FieldOutput {
                    name: "9 token".to_string(),
                    value: "tok-123".to_string(),
                    hidden: true,
                }]),
                ..sample_output()
            };

            let env = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Env),
                "unwrap",
            )?;

            assert!(env.contains("export ITEM_123_CAF_USERNAME='user'\n"));
            assert!(env.contains("export ITEM_123_CAF_ITEM_9_TOKEN='tok-123'\n"));
            Ok(())
        }

        #[test]
        #[cfg(unix)]
        fn test_format_cipher_output_env_edge_names_round_trip_through_shell() -> anyhow::Result<()>
        {
            let cases = [
                ("123 app", "ITEM_123_APP_PASSWORD"),
                ("日本語", "ITEM_PASSWORD"),
                ("!!!", "ITEM_PASSWORD"),
            ];

            for (item_name, env_name) in cases {
                let output = CipherOutput {
                    name: item_name.to_string(),
                    password: Some(format!("{item_name} secret")),
                    uri: None,
                    username: None,
                    fields: None,
                    ..sample_output()
                };
                let env = anyhow::Context::context(
                    format_cipher_output(&output, OutputFormat::Env),
                    "unwrap",
                )?;
                let script = format!("{env}\nprintf %s \"${env_name}\"");

                let output = anyhow::Context::context(
                    Command::new("sh").arg("-c").arg(script).output(),
                    "unwrap",
                )?;

                assert!(output.status.success());
                assert_eq!(output.stdout, format!("{item_name} secret").as_bytes());
            }
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_env_shell_quotes_sensitive_values() -> anyhow::Result<()> {
            let output = CipherOutput {
                password: Some("double \" dollar $ backslash \\ backtick `".to_string()),
                notes: Some("line one\nline two\rline three".to_string()),
                fields: Some(vec![FieldOutput {
                    name: "quote".to_string(),
                    value: "can't stop".to_string(),
                    hidden: true,
                }]),
                ..sample_output()
            };

            let env = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Env),
                "unwrap",
            )?;

            assert!(
                env.contains(
                    "export MY_APP_PASSWORD='double \" dollar $ backslash \\ backtick `'\n"
                )
            );
            assert!(env.contains("export MY_APP_QUOTE='can'\\''t stop'\n"));
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_env_preserves_multiline_values() -> anyhow::Result<()> {
            let output = CipherOutput {
                password: Some("line one\nline two\rline three".to_string()),
                fields: None,
                ..sample_output()
            };

            let env = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Env),
                "unwrap",
            )?;

            assert!(env.contains("export MY_APP_PASSWORD='line one\nline two\rline three'\n"));
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_env_rejects_nul_values() -> anyhow::Result<()> {
            let output = CipherOutput {
                password: Some("before\0after".to_string()),
                fields: None,
                ..sample_output()
            };

            let err = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Env).err(),
                "expected error",
            )?;

            assert!(
                err.to_string()
                    .contains("env output cannot represent values containing NUL bytes")
            );
            Ok(())
        }

        #[test]
        fn test_cipher_to_env_vars_keeps_raw_values_for_direct_injection() {
            let raw = "line one\nline two\rquote ' dollar $ backslash \\ NUL \0 end";
            let output = CipherOutput {
                password: Some(raw.to_string()),
                fields: None,
                ..sample_output()
            };

            let vars = cipher_to_env_vars(&output);

            assert!(vars.contains(&("MY_APP_PASSWORD".to_string(), raw.to_string())));
        }

        #[test]
        fn test_format_cipher_output_value() -> anyhow::Result<()> {
            let output = sample_output();
            let value = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Value),
                "unwrap",
            )?;
            assert_eq!(value, "pass");
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_password_alias() -> anyhow::Result<()> {
            let output = sample_output();
            let value = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Password),
                "unwrap",
            )?;
            assert_eq!(value, "pass");
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_username() -> anyhow::Result<()> {
            let output = sample_output();
            let value = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Username),
                "unwrap",
            )?;
            assert_eq!(value, "user");

            Ok(())
        }

        #[test]
        fn test_format_cipher_output_missing_password() -> anyhow::Result<()> {
            let output = CipherOutput {
                password: None,
                ..sample_output()
            };
            let err = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Value).err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Item has no password"));
            Ok(())
        }

        #[test]
        fn test_format_cipher_output_missing_username() -> anyhow::Result<()> {
            let output = CipherOutput {
                username: None,
                ..sample_output()
            };
            let err = anyhow::Context::context(
                format_cipher_output(&output, OutputFormat::Username).err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("Item has no username"));
            Ok(())
        }
    }

    mod plaintext_json_policy_tests {
        use super::*;

        #[test]
        fn allows_plaintext_json_when_stdout_is_terminal() -> anyhow::Result<()> {
            let opts = CommandOptions {
                json_stdout_is_terminal: true,
                ..Default::default()
            };

            anyhow::Context::context(ensure_plaintext_json_allowed(&opts), "unwrap")?;
            Ok(())
        }

        #[test]
        fn rejects_plaintext_json_when_stdout_is_captured_without_opt_in() -> anyhow::Result<()> {
            let err = anyhow::Context::context(
                ensure_plaintext_json_allowed(&CommandOptions::default()).err(),
                "expected error",
            )?;

            assert!(err.to_string().contains("Plaintext JSON output"));
            assert!(err.to_string().contains("--allow-plaintext-json"));
            Ok(())
        }

        #[test]
        fn allows_plaintext_json_when_non_interactive_output_is_explicitly_enabled()
        -> anyhow::Result<()> {
            let opts = CommandOptions {
                allow_plaintext_json: PlaintextJsonPolicy::Allow,
                ..Default::default()
            };

            anyhow::Context::context(ensure_plaintext_json_allowed(&opts), "unwrap")?;
            Ok(())
        }
    }

    mod find_cipher_output_tests {
        use super::*;
        use crate::models::Cipher;

        fn minimal_cipher(id: &str) -> anyhow::Result<Cipher> {
            Ok(Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new(id.to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            })
        }

        #[test]
        fn returns_none_when_no_ciphers() {
            let config = Config::default();
            let result = find_cipher_output(&[], &config, |_| true, |_| true);
            assert!(result.is_none());
        }

        #[test]
        fn returns_none_when_predicate_never_matches() -> anyhow::Result<()> {
            let keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let config = Config {
                crypto_keys: Some(keys),
                ..Default::default()
            };

            let cipher = minimal_cipher("test-id")?;
            let result = find_cipher_output(&[cipher], &config, |_| false, |_| true);
            assert!(result.is_none());
            Ok(())
        }

        #[test]
        fn returns_some_when_cipher_matches() -> anyhow::Result<()> {
            let keys = CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32]);
            let encrypted_name =
                crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                    b"Test App",
                    keys.enc_key_bytes(),
                    keys.mac_key_bytes(),
                )?;
            let config = Config {
                crypto_keys: Some(keys),
                ..Default::default()
            };

            let cipher = Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("test-id".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: Some(encrypted_name),
                organization_id: None,
                deleted_date: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            };
            let result = find_cipher_output(&[cipher], &config, |_output| true, |_c| true);
            assert!(result.is_some());
            assert_eq!(result.context("unwrap")?.name, "Test App");
            Ok(())
        }

        #[test]
        fn skips_ciphers_that_fail_filter() -> anyhow::Result<()> {
            let keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let config = Config {
                crypto_keys: Some(keys),
                ..Default::default()
            };

            let cipher = minimal_cipher("test-id")?;
            let result = find_cipher_output(&[cipher], &config, |_| true, |_| false);
            assert!(result.is_none());

            Ok(())
        }

        #[test]
        fn skips_ciphers_whose_keys_cannot_be_resolved() -> anyhow::Result<()> {
            let config = Config::default();
            let mut cipher = minimal_cipher("org-cipher")?;
            cipher.organization_id =
                Some(OrgId::new("missing-org".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?);

            let result = find_cipher_output(&[cipher], &config, |_| true, |_| true);
            assert!(result.is_none());
            Ok(())
        }
    }

    mod cipher_uri_matches_tests {
        use super::*;
        use crate::models::{Cipher, LoginData, UriData};

        fn keys() -> CryptoKeys {
            CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])
        }

        fn encrypted_uri(keys: &CryptoKeys, uri: &str) -> anyhow::Result<String> {
            crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                uri.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )
        }

        fn cipher_with_login_uris(keys: &CryptoKeys, uris: &[&str]) -> anyhow::Result<Cipher> {
            Ok(Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Some(
                        uris.iter()
                            .map(|u| {
                                Ok(UriData {
                                    uri: Some(encrypted_uri(keys, u)?),
                                    r#match: None,
                                })
                            })
                            .collect::<anyhow::Result<Vec<_>>>()?,
                    ),
                })),
            })
        }

        #[test]
        fn matches_uri_through_login_uris() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://example.com/login"])?;
            assert!(cipher_uri_matches("example.com", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn returns_false_when_no_uris_present() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new("cipher-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: None,
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                })),
            };
            assert!(!cipher_uri_matches("anything", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn uri_match_is_case_insensitive() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://EXAMPLE.COM/Login"])?;
            assert!(cipher_uri_matches("example.com", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn does_not_match_suffix_lookalike_host() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://example.com.evil.org/login"])?;
            assert!(!cipher_uri_matches("example.com", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn does_not_match_embedded_lookalike_host() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://notexample.com/login"])?;
            assert!(!cipher_uri_matches("example.com", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn matches_subdomain_of_query_host() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://api.example.com/login"])?;
            assert!(cipher_uri_matches("example.com", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn matches_query_with_path_when_host_equals() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://example.com/login"])?;
            assert!(cipher_uri_matches("example.com/login", &keys, &cipher));
            Ok(())
        }

        #[test]
        fn query_with_username_at_host_is_not_treated_as_lookalike_match() -> anyhow::Result<()> {
            let keys = keys();
            let cipher = cipher_with_login_uris(&keys, &["https://Second.Example.com/login"])?;
            // A bare `user@host` (no scheme) is a username-style search, not a
            // URI, so it must not be parsed down to `example.com` and match a
            // subdomain host.
            assert!(!cipher_uri_matches("CASEUSER@EXAMPLE.COM", &keys, &cipher));
            Ok(())
        }
    }

    mod find_cipher_by_uri_tests {
        use super::*;
        use crate::models::{Cipher, CipherData, CipherId, LoginData, UriData};

        fn keys() -> CryptoKeys {
            CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])
        }

        fn encrypted_uri(keys: &CryptoKeys, uri: &str) -> anyhow::Result<String> {
            crate::crypto::crypto_keys::tests::test_helpers::encrypt_bytes_for_test(
                uri.as_bytes(),
                keys.enc_key_bytes(),
                keys.mac_key_bytes(),
            )
        }

        fn login_cipher_with_uri(id: &str, uri: &str, keys: &CryptoKeys) -> anyhow::Result<Cipher> {
            Ok(Cipher {
                encrypted_key: None,
                reprompt: crate::models::Reprompt::None,
                id: CipherId::new(id.to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                organization_id: None,
                deleted_date: None,
                name: Some(encrypted_uri(keys, "Real Host")?),
                notes: None,
                folder_id: None,
                collection_ids: Vec::new(),
                fields: None,
                data: None,
                cipher_data: Some(CipherData::Login(LoginData {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Some(vec![UriData {
                        uri: Some(encrypted_uri(keys, uri)?),
                        r#match: None,
                    }]),
                })),
            })
        }

        #[test]
        fn errors_when_no_ciphers_match_uri() -> anyhow::Result<()> {
            let config = Config::default();
            let ciphers: Vec<Cipher> = vec![];
            let err = anyhow::Context::context(
                find_cipher_by_uri(&ciphers, &config, "missing.com", |_| true).err(),
                "expected error",
            )?;
            assert!(
                err.to_string()
                    .contains("No item found with URI containing")
            );
            Ok(())
        }

        #[test]
        fn does_not_select_lookalike_uri_cipher() -> anyhow::Result<()> {
            let keys = keys();
            let config = Config {
                crypto_keys: Some(keys.clone()),
                ..Default::default()
            };
            // The only matching candidate is a substring lookalike of the query.
            let lookalike = login_cipher_with_uri(
                "cipher-lookalike",
                "https://example.com.evil.org/login",
                &keys,
            )?;

            let err = anyhow::Context::context(
                find_cipher_by_uri(&[lookalike], &config, "example.com", |_| true).err(),
                "expected error",
            )?;
            assert!(
                err.to_string()
                    .contains("No item found with URI containing"),
                "lookalike host should not be selected: {err}"
            );
            Ok(())
        }

        #[test]
        fn selects_exact_host_cipher() -> anyhow::Result<()> {
            let keys = keys();
            let config = Config {
                crypto_keys: Some(keys.clone()),
                ..Default::default()
            };
            let cipher = login_cipher_with_uri("cipher-real", "https://example.com/login", &keys)?;

            let result = find_cipher_by_uri(
                std::slice::from_ref(&cipher),
                &config,
                "example.com",
                |_| true,
            );
            assert!(result.is_ok());
            Ok(())
        }
    }

    mod resolve_collection_id_missing_keys_tests {
        use super::*;
        use crate::models::Collection;

        #[test]
        fn errors_when_org_keys_unavailable_for_decrypted_name() -> anyhow::Result<()> {
            let config = Config::default();
            let collection = Collection {
                id: CollectionId::new("col-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                name: "2.encrypted-data".to_string(),
                organization_id: OrgId::new("org-missing".to_string())
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
            };

            let err = anyhow::Context::context(
                resolve_collection_id(&[collection], "display-name", None, &config).err(),
                "expected error",
            )?;
            assert!(
                err.to_string()
                    .contains("Collection 'display-name' not found")
            );
            Ok(())
        }
    }

    mod run_with_decrypted_outputs_tests {
        use super::*;

        #[test]
        fn info_only_prints_env_var_names() -> anyhow::Result<()> {
            let output = CipherOutput {
                id: "cipher-1".to_string(),
                cipher_type: "login".to_string(),
                name: "My App".to_string(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                uri: Some("https://example.com".to_string()),
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            let result = run_with_decrypted_outputs(vec![output], RunOutputMode::InfoOnly, &[]);
            assert!(result.is_ok());
            assert_eq!(result.context("unwrap")?.exit_code(), 0);
            Ok(())
        }

        #[test]
        fn errors_when_no_command_and_not_info_only() -> anyhow::Result<()> {
            let output = CipherOutput {
                id: "cipher-1".to_string(),
                cipher_type: "login".to_string(),
                name: "My App".to_string(),
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            let err = anyhow::Context::context(
                run_with_decrypted_outputs(vec![output], RunOutputMode::Inject, &[]).err(),
                "expected error",
            )?;
            assert!(err.to_string().contains("No command specified"));
            Ok(())
        }

        #[test]
        fn info_only_with_empty_env_vars_still_succeeds() {
            let output = CipherOutput {
                id: "cipher-1".to_string(),
                cipher_type: "login".to_string(),
                name: "Empty".to_string(),
                username: None,
                password: None,
                uri: None,
                notes: None,
                fields: None,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            };

            let result = run_with_decrypted_outputs(vec![output], RunOutputMode::InfoOnly, &[]);
            assert!(result.is_ok());
        }

        fn login_output(
            name: &str,
            password: Option<&str>,
            fields: Option<Vec<FieldOutput>>,
        ) -> CipherOutput {
            CipherOutput {
                id: format!("cipher-{name}"),
                cipher_type: "login".to_string(),
                name: name.to_string(),
                username: None,
                password: password.map(str::to_string),
                uri: None,
                notes: None,
                fields,
                ssh_public_key: None,
                ssh_private_key: None,
                ssh_fingerprint: None,
            }
        }

        #[test]
        fn rejects_collision_across_items_sanitizing_to_same_prefix() -> anyhow::Result<()> {
            // "My App" and "my_app" both sanitize to MY_APP, so both produce
            // MY_APP_PASSWORD. run must refuse rather than let the child see
            // the wrong item's secret.
            let a = login_output("My App", Some("secret-a"), None);
            let b = login_output("my_app", Some("secret-b"), None);

            let err = anyhow::Context::context(
                run_with_decrypted_outputs(vec![a, b], RunOutputMode::InfoOnly, &[]).err(),
                "expected error",
            )?
            .to_string();

            assert!(
                err.contains("Environment variable name collision"),
                "unexpected error: {err}"
            );
            assert!(err.contains("MY_APP_PASSWORD"), "unexpected error: {err}");

            Ok(())
        }

        #[test]
        fn rejects_custom_field_colliding_with_reserved_subfield() -> anyhow::Result<()> {
            // A custom field named "password" produces MY_APP_PASSWORD, which
            // collides with the reserved password subfield of the same item.
            let output = login_output(
                "My App",
                Some("real-pass"),
                Some(vec![FieldOutput {
                    name: "password".to_string(),
                    value: "field-pass".to_string(),
                    hidden: true,
                }]),
            );

            let err = anyhow::Context::context(
                run_with_decrypted_outputs(vec![output], RunOutputMode::InfoOnly, &[]).err(),
                "expected error",
            )?
            .to_string();

            assert!(
                err.contains("Environment variable name collision"),
                "unexpected error: {err}"
            );
            assert!(err.contains("MY_APP_PASSWORD"), "unexpected error: {err}");
            Ok(())
        }

        #[test]
        fn distinct_items_do_not_collide() {
            let a = login_output("My App", Some("secret-a"), None);
            let b = login_output("Other App", Some("secret-b"), None);

            let result = run_with_decrypted_outputs(vec![a, b], RunOutputMode::InfoOnly, &[]);
            assert!(result.is_ok());
        }
    }
}
