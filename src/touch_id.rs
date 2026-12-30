//! Device-bound quick unlock. The login Keychain holds only a sealed enrollment
//! in a separate service. Reading it never performs a Secure Enclave operation.

use crate::config::Config;
use crate::crypto::CryptoKeys;
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_RECORD: usize = 8192;
const RECOVERY: &str = "Use 'unlock --password-prompt' to unlock with your master password.";

// Bind to the exact login and password-protected key, including its integrity
// tag. A new encrypted key, even for the same account, requires re-enrollment.
fn binding(config: &Config) -> Result<[u8; 32]> {
    let encrypted = config
        .encrypted_key
        .as_deref()
        .context("Missing encrypted vault key")?;
    ensure!(
        encrypted.split('|').count() == 3,
        "Touch ID requires an authenticated vault key"
    );
    let identity = (
        "vaultwarden-cli/touch-id/v1",
        config.server.as_deref().context("Missing server")?,
        config.client_id.as_deref().context("Missing client ID")?,
        config.email.as_deref().context("Missing email")?,
        config.kdf_iterations.unwrap_or_default(),
        encrypted,
    );
    Ok(Sha256::digest(serde_json::to_vec(&identity)?).into())
}

pub fn enroll(config: &Config, keys: &CryptoKeys) -> Result<Vec<u8>> {
    let digest = binding(config)?;
    let mut raw = Zeroizing::new([0u8; 64]);
    raw[..32].copy_from_slice(keys.enc_key_bytes());
    raw[32..].copy_from_slice(keys.mac_key_bytes());
    let mut record = vec![0; MAX_RECORD];
    record[..32].copy_from_slice(&digest);
    let len = native(Operation::Enroll, &digest, &raw[..], &mut record[32..])?;
    record.truncate(32 + len);
    Ok(record)
}

pub fn unlock(config: &Config, record: &[u8]) -> Result<CryptoKeys> {
    let digest = binding(config)?;
    ensure!(
        (33..=MAX_RECORD).contains(&record.len()) && record.starts_with(&digest),
        "Touch ID enrollment is invalid or out of date. {RECOVERY}"
    );
    let mut raw = Zeroizing::new([0u8; 64]);
    let len = native(Operation::Unlock, &digest, &record[32..], &mut raw[..])?;
    CryptoKeys::from_symmetric_key(&raw[..len])
}

#[derive(Clone, Copy)]
enum Operation {
    Enroll,
    Unlock,
}

#[allow(
    unsafe_code,
    reason = "Narrow C ABI to the statically linked CryptoKit implementation"
)]
fn native(
    operation: Operation,
    binding: &[u8; 32],
    input: &[u8],
    output: &mut [u8],
) -> Result<usize> {
    unsafe extern "C" {
        fn vw_touch_id(
            enroll: bool,
            binding: *const u8,
            input: *const u8,
            count: isize,
            output: *mut u8,
            capacity: isize,
        ) -> isize;
    }

    // SAFETY: Swift borrows these non-overlapping slices synchronously, reads
    // exactly 32 binding bytes, and checks capacity before writing. Swift Int
    // maps to isize and the caller owns every buffer for the entire call.
    let result = unsafe {
        vw_touch_id(
            matches!(operation, Operation::Enroll),
            binding.as_ptr(),
            input.as_ptr(),
            input.len().try_into()?,
            output.as_mut_ptr(),
            output.len().try_into()?,
        )
    };
    match result {
        -1 => bail!(
            "Touch ID unavailable. Requires macOS 14+, Secure Enclave and enrolled fingerprints. {RECOVERY}"
        ),
        -4 => bail!("Touch ID is locked out. Unlock your Mac with its login password. {RECOVERY}"),
        -2 => bail!("Invalid Touch ID enrollment. {RECOVERY}"),
        n if n > 0 && n.unsigned_abs() <= output.len() => Ok(n.unsigned_abs()),
        _ => bail!("Touch ID cancelled, denied or enrollment invalidated. {RECOVERY}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfIterations;

    fn account() -> Config {
        Config {
            server: Some("https://vault.example".into()),
            client_id: Some("user.test".into()),
            email: Some("test@example.com".into()),
            encrypted_key: Some("2.iv|ciphertext|tag".into()),
            ..Config::default()
        }
    }

    #[test]
    fn enrollment_is_bound_to_login_and_key_but_survives_token_refresh() -> Result<()> {
        let config = account();
        let original = binding(&config)?;
        let mut refreshed = config;
        refreshed.access_token = Some("new-token".into());
        assert_eq!(binding(&refreshed)?, original);

        for changed in [
            Config {
                server: Some("https://other.example".into()),
                ..account()
            },
            Config {
                email: Some("other@example.com".into()),
                ..account()
            },
            Config {
                client_id: Some("user.other".into()),
                ..account()
            },
            Config {
                encrypted_key: Some("2.new|ciphertext|tag".into()),
                ..account()
            },
            Config {
                kdf_iterations: KdfIterations::new(1),
                ..account()
            },
        ] {
            assert_ne!(binding(&changed)?, original);
            let mut record = original.to_vec();
            record.push(0);
            let err = unlock(&changed, &record).err().context("wrong account")?;
            assert!(err.to_string().contains("out of date"));
        }
        Ok(())
    }

    #[test]
    fn invalid_enrollments_do_not_prompt() -> Result<()> {
        let mut config = account();
        let digest = binding(&config)?;
        for size in [0, 32, MAX_RECORD + 1] {
            let mut record = digest.to_vec();
            record.resize(size, 0);
            assert!(unlock(&config, &record).is_err());
        }
        config.encrypted_key = Some("2.iv|ciphertext".into());
        assert!(binding(&config).is_err());
        Ok(())
    }
}
