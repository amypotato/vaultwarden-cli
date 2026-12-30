//! Serialize access to the process-wide test keyring and restore it on drop.
use keyring_core::{Entry, Error as KeyringError};

pub struct MockKeyring {
    _guard: std::sync::MutexGuard<'static, ()>,
    previous: Option<std::sync::Arc<keyring_core::CredentialStore>>,
}

impl MockKeyring {
    pub fn install() -> anyhow::Result<Self> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = keyring_core::mock::Store::new()?;
        let previous = keyring_core::unset_default_store();
        keyring_core::set_default_store(store);
        Ok(Self {
            _guard: guard,
            previous,
        })
    }
}

impl Drop for MockKeyring {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            keyring_core::set_default_store(previous);
        } else {
            keyring_core::unset_default_store();
        }
    }
}

pub fn mock_entry(user: &str) -> anyhow::Result<Entry> {
    anyhow::Context::context(
        Entry::new("vaultwarden-cli", user),
        "mock keyring entry should be created",
    )
}

pub fn fail_next_keyring_call(entry: &Entry) -> anyhow::Result<()> {
    let mock = anyhow::Context::context(
        entry.as_any().downcast_ref::<keyring_core::mock::Cred>(),
        "entry should come from mock keyring",
    )?;
    mock.set_error(KeyringError::Invalid(
        "delete".to_string(),
        "simulated failure".to_string(),
    ));
    Ok(())
}
