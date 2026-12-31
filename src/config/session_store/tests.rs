use super::*;
use crate::config::mock_keyring::MockKeyring;

fn pending_login(client: &str) -> Result<PendingLogin> {
    let mut pending = PendingLogin::begin()?;
    pending.config.server = Some("https://vault.example".into());
    pending.config.client_id = Some(client.into());
    pending.config.access_token = Some("fixture".into());
    Ok(pending)
}

#[test]
fn logout_cancels_pending_first_login() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    let pending = pending_login("late")?;
    SessionStore::for_sync_call(&pending.config)?.logout()?;
    assert!(tokio_test::block_on(pending.commit("fixture")).is_err());
    assert!(!Config::load()?.is_logged_in());
    Ok(())
}

#[test]
fn delayed_login_cannot_replace_a_newer_login() -> Result<()> {
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    let late = pending_login("late")?;
    let fresh = pending_login("fresh")?;
    let saved = tokio_test::block_on(fresh.commit("fixture"))?;
    assert!(tokio_test::block_on(late.commit("fixture")).is_err());
    let current = Config::load()?;
    assert_eq!(current.session_revision, saved.session_revision);
    assert_eq!(current.client_id.as_deref(), Some("fresh"));
    assert!(current.is_logged_in());
    Ok(())
}

#[test]
fn login_clears_orphan_keys_and_rejects_restored_records() -> Result<()> {
    use crate::{config::mock_keyring::mock_entry, crypto::CryptoKeys};
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    let mut old = tokio_test::block_on(pending_login("orphan")?.commit("fixture"))?.config;
    old.crypto_keys = Some(CryptoKeys::from_key_bytes([1; 32], [2; 32]));
    old.save_keys()?;
    let entry = mock_entry("orphan:keys")?;
    let saved = entry.get_secret()?;
    std::fs::write(Config::keys_path()?, &saved)?;
    std::fs::remove_file(Config::config_path()?)?;
    let current = tokio_test::block_on(pending_login("orphan")?.commit("fixture"))?;
    assert_eq!(current.vault_binding()?, old.vault_binding()?);
    assert_ne!(current.login_id, old.login_id);
    assert!(!Config::keys_path()?.exists());
    assert!(matches!(
        entry.get_secret(),
        Err(keyring_core::Error::NoEntry)
    ));
    entry.set_secret(&saved)?;
    assert!(!Config::load()?.is_unlocked());
    Ok(())
}

#[test]
fn switching_accounts_removes_both_active_key_entries() -> Result<()> {
    use crate::config::mock_keyring::mock_entry;
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    tokio_test::block_on(pending_login("first")?.commit("fixture"))?;
    let entries = [mock_entry("first:keys")?, mock_entry("second:keys")?];
    for entry in &entries {
        entry.set_secret(b"stale")?;
    }
    tokio_test::block_on(pending_login("second")?.commit("fixture"))?;
    for entry in entries {
        assert!(matches!(
            entry.get_secret(),
            Err(keyring_core::Error::NoEntry)
        ));
    }
    Ok(())
}

#[test]
fn stale_library_handles_cannot_lock_or_clear_a_replacement_session() -> Result<()> {
    use crate::crypto::CryptoKeys;
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    tokio_test::block_on(pending_login("same")?.commit("fixture"))?;
    let keys = || CryptoKeys::from_key_bytes([1; 32], [2; 32]);
    let mut stale = Config::load()?;
    stale.crypto_keys = Some(keys());
    stale.save_keys()?;
    let handle = Config::load_session()?.require_unlocked()?;
    let mut replacement = tokio_test::block_on(pending_login("same")?.commit("fixture"))?.config;
    replacement.crypto_keys = Some(keys());
    replacement.save_keys()?;
    assert!(handle.clone().lock().is_err());
    assert!(handle.logout().is_err());
    assert!(stale.clear().is_err());
    let active = Config::load_session()?.require_unlocked()?;
    assert_eq!(active.session_revision, replacement.session_revision);
    active.lock()?.logout()?;
    assert!(!Config::load()?.is_logged_in());
    Ok(())
}

#[test]
fn vault_change_fails_closed_even_when_keyring_cleanup_fails() -> Result<()> {
    use crate::config::mock_keyring::{fail_next_keyring_call, mock_entry};
    let _mock = MockKeyring::install()?;
    let temp = tempfile::tempdir()?;
    let _dir = Config::scoped_config_dir_override_for_thread(temp.path());
    let active = tokio_test::block_on(pending_login("rotation")?.commit("fixture"))?;
    fail_next_keyring_call(&mock_entry("rotation:keys")?)?;
    let store = SessionStore::for_sync_call(&active)?;
    let err = store
        .reject_changed_vault::<()>(&active)
        .err()
        .context("unexpected success")?;
    assert!(err.to_string().contains("cleanup failed"));
    assert!(!Config::load()?.is_logged_in());
    Ok(())
}
