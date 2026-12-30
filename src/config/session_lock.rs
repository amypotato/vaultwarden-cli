//! Serialize changes to the persisted session. Keep the existing lock filename
//! so token refreshes and older clients still contend for the same file.
use super::{Config, write_secure};
use anyhow::{Context, Result};
use fs4::FileExt as Fs4FileExt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use tokio::runtime::Handle;

const REVISION: &str = "session-revision";

/// Generation of the persisted session, independent of token refresh.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionRevision(u64);

impl SessionRevision {
    fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .context("Session revision exhausted")
    }
}

fn read_revision(path: &Path) -> Result<SessionRevision> {
    match fs::read_to_string(path) {
        Ok(value) => value
            .parse()
            .map(SessionRevision)
            .context("Invalid session revision"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(SessionRevision::default()),
        Err(err) => Err(err).context("Failed to read session revision"),
    }
}

pub(super) fn revision(dir: &Path) -> Result<SessionRevision> {
    read_revision(&dir.join(REVISION))
}

pub struct SessionLock {
    revision_path: PathBuf,
    _file: File,
}

impl SessionLock {
    pub async fn acquire(config: &Config) -> Result<Self> {
        let path = config.token_refresh_lock_file_path()?;
        tokio::task::spawn_blocking(move || Self::wait(&path))
            .await
            .context("Session lock task failed")?
    }

    pub fn for_sync_call(path: &Path) -> Result<Self> {
        // Even a multi-threaded runtime can poll cleanup and a pending
        // refresh in the same task (join!). Never block that task.
        if Handle::try_current().is_err() {
            return Self::wait(path);
        }
        let file = Self::open(path)?;
        Fs4FileExt::try_lock(&file).context("Session is busy. Please try again.")?;
        Ok(Self {
            _file: file,
            revision_path: path.with_file_name(REVISION),
        })
    }

    fn open(path: &Path) -> Result<File> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
        }
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open session lock at {}", path.display()))
    }

    fn wait(path: &Path) -> Result<Self> {
        let file = Self::open(path)?;
        Fs4FileExt::lock(&file)
            .with_context(|| format!("Failed to lock session state at {}", path.display()))?;
        Ok(Self {
            _file: file,
            revision_path: path.with_file_name(REVISION),
        })
    }

    // This counter survives logout and never rewrites credentials. A prompt
    // started before a lock or account change must not restore session keys.
    pub fn invalidate(&self) -> Result<SessionRevision> {
        let next = read_revision(&self.revision_path)?.next()?;
        write_secure(&self.revision_path, next.0.to_string())?;
        Ok(next)
    }
}

#[cfg(test)]
mod token_refresh_lock_tests {
    use super::*;

    #[test]
    fn invalid_or_exhausted_revision_cannot_wrap() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let guard = SessionLock::for_sync_call(&temp.path().join("lock"))?;
        assert_eq!(revision(temp.path())?, SessionRevision::default());
        for value in ["invalid".to_owned(), u64::MAX.to_string()] {
            fs::write(&guard.revision_path, &value)?;
            assert!(guard.invalidate().is_err());
            assert_eq!(fs::read_to_string(&guard.revision_path)?, value);
        }
        Ok(())
    }

    #[tokio::test]
    async fn sync_cleanup_cannot_block_a_single_threaded_refresh() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let config = Config::default().with_config_dir(temp.path());
        let refresh = SessionLock::acquire(&config).await?;
        let path = config.token_refresh_lock_file_path()?;
        assert!(SessionLock::for_sync_call(&path).is_err());
        drop(refresh);
        drop(SessionLock::for_sync_call(&path)?);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sync_cleanup_cannot_stall_a_joined_refresh() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let config = Config::default().with_config_dir(temp.path());
        let refresh = SessionLock::acquire(&config).await?;
        let path = config.token_refresh_lock_file_path()?;
        let (attempt, ()) = tokio::join!(async { SessionLock::for_sync_call(&path) }, async {
            tokio::task::yield_now().await;
            drop(refresh);
        });
        assert!(attempt.is_err());
        drop(SessionLock::for_sync_call(&path)?);
        Ok(())
    }

    #[test]
    fn dropping_lock_releases_exclusive_flock() -> anyhow::Result<()> {
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let path = temp_dir.path().join("refresh.lock");
        let lock = anyhow::Context::context(SessionLock::for_sync_call(&path), "unwrap")?;
        let probe = anyhow::Context::context(
            OpenOptions::new().read(true).write(true).open(&path),
            "unwrap",
        )?;

        assert!(
            Fs4FileExt::try_lock(&probe).is_err(),
            "lock must stay held while SessionLock lives"
        );

        drop(lock);

        assert!(
            Fs4FileExt::try_lock(&probe).is_ok(),
            "dropping SessionLock must release the flock"
        );
        Ok(())
    }
}
