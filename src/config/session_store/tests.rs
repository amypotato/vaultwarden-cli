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
