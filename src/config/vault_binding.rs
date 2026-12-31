//! Stable vault identity shared by session credentials and Touch ID.
use super::Config;
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VaultBinding([u8; 32]);

impl VaultBinding {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Config {
    // A login replaces active credentials but preserves the enrollment for
    // the same vault. Old configurations retain their original binding.
    pub(super) fn session_binding(&self) -> Result<VaultBinding> {
        use sha2::{Digest, Sha256};
        let vault = self.vault_binding()?;
        let Some(id) = self.login_id else {
            return Ok(vault);
        };
        let digest = Sha256::new()
            .chain_update(b"vaultwarden-cli/session/v1")
            .chain_update(vault.as_bytes())
            .chain_update(id)
            .finalize();
        Ok(VaultBinding(digest.into()))
    }

    /// Identify the vault whose keys may be reused across token refreshes.
    /// The domain is part of the original Touch ID enrollment format.
    ///
    /// # Errors
    /// Returns an error if the identity cannot be serialized.
    pub fn vault_binding(&self) -> Result<VaultBinding> {
        use sha2::{Digest, Sha256};

        let identity = (
            "vaultwarden-cli/touch-id/v1",
            &self.server,
            &self.client_id,
            &self.email,
            self.kdf_iterations.unwrap_or_default(),
            &self.encrypted_key,
        );
        Ok(VaultBinding(
            Sha256::digest(serde_json::to_vec(&identity)?).into(),
        ))
    }
}

// Keep the JSON overhead fixed and small even on size-limited keyrings.
impl Serialize for VaultBinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for VaultBinding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Encoding {
            Compact(String),
            Legacy([u8; 32]),
        }

        match Encoding::deserialize(deserializer)? {
            Encoding::Legacy(bytes) => Ok(Self(bytes)),
            Encoding::Compact(text) => {
                let mut bytes = [0; 32];
                let len = BASE64
                    .decode_slice(text, &mut bytes)
                    .map_err(D::Error::custom)?;
                if len != bytes.len() {
                    return Err(D::Error::custom("Invalid vault binding length"));
                }
                Ok(Self(bytes))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_compact_bindings_match_the_original_enrollment() -> Result<()> {
        use sha2::{Digest, Sha256};
        let identity = br#"["vaultwarden-cli/touch-id/v1",null,null,null,600000,null]"#;
        let bytes: [u8; 32] = Sha256::digest(identity).into();
        let binding = Config::default().vault_binding()?;
        assert_eq!(binding.as_bytes(), &bytes);
        let legacy = serde_json::to_string(&bytes)?;
        let compact = serde_json::to_string(&binding)?;
        assert_eq!(compact.len(), 46);
        for encoded in [legacy, compact] {
            assert_eq!(serde_json::from_str::<VaultBinding>(&encoded)?, binding);
        }
        Ok(())
    }

    #[test]
    fn invalid_bindings_fail_closed() {
        for encoded in ["[1,2]", r#""AAAA""#, r#""!invalid!""#] {
            assert!(serde_json::from_str::<VaultBinding>(encoded).is_err());
        }
    }
}
