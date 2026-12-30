//! Serialize changes to the persisted session. Keep the existing lock filename
//! so token refreshes and older clients still contend for the same file.
use super::{Config, write_secure};
use anyhow::{Context, Result};
use fs4::FileExt as Fs4FileExt;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

const REVISION: &str = "session-revision";

fn read_revision(path: &Path) -> Result<u64> {
    match fs::read_to_string(path) {
        Ok(value) => value.parse().context("Invalid session revision"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(err).context("Failed to read session revision"),
    }
}

pub(super) fn revision(dir: &Path) -> Result<u64> {
    read_revision(&dir.join(REVISION))
}

pub struct SessionLock {
    revision_path: PathBuf,
    _file: File,
}

impl SessionLock {
    pub async fn acquire(config: &Config) -> Result<Self> {
        let path = config.token_refresh_lock_file_path()?;
        tokio::task::spawn_blocking(move || Self::blocking(&path))
            .await
            .context("Session lock task failed")?
    }

    pub fn blocking(path: &Path) -> Result<Self> {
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
        let file = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .with_context(|| format!("Failed to open session lock at {}", path.display()))?;
        Fs4FileExt::lock(&file)
            .with_context(|| format!("Failed to lock session state at {}", path.display()))?;
        Ok(Self {
            _file: file,
            revision_path: path.with_file_name(REVISION),
        })
    }

    // This counter survives logout and never rewrites credentials. A prompt
    // started before a lock or account change must not restore session keys.
    pub fn invalidate(&self) -> Result<u64> {
        let next = read_revision(&self.revision_path)?
            .checked_add(1)
            .context("Session revision exhausted")?;
        write_secure(&self.revision_path, next.to_string())?;
        Ok(next)
    }
}

#[cfg(test)]
mod token_refresh_lock_tests {
    use super::*;

    #[test]
    fn dropping_lock_releases_exclusive_flock() -> anyhow::Result<()> {
        let temp_dir = anyhow::Context::context(tempfile::TempDir::new(), "unwrap")?;
        let path = temp_dir.path().join("refresh.lock");
        let lock = anyhow::Context::context(SessionLock::blocking(&path), "unwrap")?;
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
