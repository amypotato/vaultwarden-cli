//! Device-bound quick unlock. The login Keychain holds only a sealed enrollment
//! in a separate service. Reading it never performs a Secure Enclave operation.

use crate::config::Config;
use crate::crypto::CryptoKeys;
use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

const BINDING_BYTES: usize = 32;
const KEY_BYTES: usize = 64;
const MAX_RECORD: usize = 8192;

// Bind to the exact login and password-protected key, including its integrity
// tag. A new encrypted key, even for the same account, requires re-enrollment.
fn binding(config: &Config) -> Result<[u8; BINDING_BYTES]> {
    let encrypted = config
        .encrypted_key
        .as_deref()
        .context("Missing encrypted vault key")?;
    ensure!(
        encrypted.split('|').count() == 3,
        "Touch ID requires an authenticated vault key"
    );
    config.server.as_deref().context("Missing server")?;
    config.client_id.as_deref().context("Missing client ID")?;
    config.email.as_deref().context("Missing email")?;
    Ok(*config.vault_binding()?.as_bytes())
}

pub fn enroll(config: &Config, keys: &CryptoKeys) -> Result<Vec<u8>> {
    let digest = binding(config)?;
    let mut raw = Zeroizing::new([0u8; KEY_BYTES]);
    raw[..KEY_BYTES / 2].copy_from_slice(keys.enc_key_bytes());
    raw[KEY_BYTES / 2..].copy_from_slice(keys.mac_key_bytes());
    let mut record = vec![0; MAX_RECORD];
    record[..BINDING_BYTES].copy_from_slice(&digest);
    let len = native(
        Operation::Enroll,
        &digest,
        &raw[..],
        &mut record[BINDING_BYTES..],
    )?;
    record.truncate(BINDING_BYTES + len);
    Ok(record)
}

pub fn unlock(config: &Config, record: &[u8]) -> Result<CryptoKeys> {
    open(config, record, Operation::Unlock)
}

pub fn verify_item(config: &Config, record: &[u8]) -> Result<CryptoKeys> {
    open(config, record, Operation::Reprompt)
}

fn open(config: &Config, record: &[u8], operation: Operation) -> Result<CryptoKeys> {
    let digest = binding(config)?;
    let recovery = operation.recovery();
    ensure!(
        (BINDING_BYTES + 1..=MAX_RECORD).contains(&record.len()) && record.starts_with(&digest),
        "Touch ID enrollment is invalid or out of date. {recovery}"
    );
    let mut raw = Zeroizing::new([0u8; KEY_BYTES]);
    let len = native(operation, &digest, &record[BINDING_BYTES..], &mut raw[..])?;
    CryptoKeys::from_symmetric_key(&raw[..len])
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Operation {
    Unlock = 0,
    Enroll = 1,
    Reprompt = 2,
}

impl Operation {
    const fn recovery(self) -> &'static str {
        match self {
            Self::Reprompt => {
                "Set touch_id_reprompt to false in config.json to use your master password for protected items."
            }
            Self::Unlock | Self::Enroll => {
                "Use 'unlock --password-prompt' to unlock with your master password."
            }
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Narrow C ABI to the statically linked CryptoKit implementation"
)]
fn native(
    operation: Operation,
    binding: &[u8; BINDING_BYTES],
    input: &[u8],
    output: &mut [u8],
) -> Result<usize> {
    unsafe extern "C" {
        fn vw_touch_id(
            operation: u8,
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
            operation as u8,
            binding.as_ptr(),
            input.as_ptr(),
            input.len().try_into()?,
            output.as_mut_ptr(),
            output.len().try_into()?,
        )
    };
    native_result(result, output.len(), operation)
}

// Negative values are the raw values of Failure in touch_id.swift.
fn native_result(result: isize, capacity: usize, operation: Operation) -> Result<usize> {
    const UNAVAILABLE: isize = -1;
    const INVALID: isize = -2;
    const DENIED: isize = -3;
    const LOCKED_OUT: isize = -4;
    const CANCELLED: isize = -5;

    let recovery = operation.recovery();
    match result {
        UNAVAILABLE => bail!(
            "Touch ID unavailable. Requires macOS 14+, Secure Enclave and enrolled fingerprints. {recovery}"
        ),
        INVALID => bail!("Invalid Touch ID enrollment. {recovery}"),
        DENIED => bail!("Touch ID denied or enrollment invalidated. {recovery}"),
        LOCKED_OUT => {
            bail!("Touch ID is locked out. Unlock your Mac with its login password. {recovery}")
        }
        CANCELLED => bail!("Touch ID cancelled. {recovery}"),
        n if n > 0 && n.unsigned_abs() <= capacity => Ok(n.unsigned_abs()),
        _ => bail!("Unexpected Touch ID response. {recovery}"),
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
    fn native_errors_and_invalid_lengths_fail_closed() -> Result<()> {
        for (code, message) in [
            (-1, "unavailable"),
            (-2, "Invalid"),
            (-3, "denied"),
            (-4, "locked out"),
            (-5, "cancelled"),
            (isize::MIN, "Unexpected"),
            (0, "Unexpected"),
            (65, "Unexpected"),
        ] {
            let error = native_result(code, KEY_BYTES, Operation::Unlock)
                .err()
                .context("unexpected success")?;
            assert!(error.to_string().contains(message));
            assert!(error.to_string().contains("--password-prompt"));
            let item_error = native_result(code, KEY_BYTES, Operation::Reprompt)
                .err()
                .context("unexpected approval")?;
            assert!(item_error.to_string().contains("touch_id_reprompt"));
            assert!(!item_error.to_string().contains("--password-prompt"));
        }
        assert_eq!(native_result(64, KEY_BYTES, Operation::Unlock)?, KEY_BYTES);
        Ok(())
    }

    #[test]
    fn invalid_enrollments_do_not_prompt() -> Result<()> {
        let mut config = account();
        let digest = binding(&config)?;
        for size in [0, BINDING_BYTES, MAX_RECORD + 1] {
            let mut record = digest.to_vec();
            record.resize(size, 0);
            assert!(unlock(&config, &record).is_err());
        }
        config.encrypted_key = Some("2.iv|ciphertext".into());
        assert!(binding(&config).is_err());
        Ok(())
    }
}
