use std::collections::BTreeMap;

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MASTER_KEY_BYTES: usize = 32;
pub const CURRENT_KEY_VERSION: u8 = 1;
const NONCE_BYTES: usize = 12;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("master key must be exactly {MASTER_KEY_BYTES} bytes")]
    InvalidMasterKey,
    #[error("master key must be valid base64")]
    InvalidMasterKeyEncoding,
    #[error("unsupported sealed value key version {0}")]
    UnsupportedKeyVersion(u8),
    #[error("master key ring is empty")]
    EmptyKeyRing,
    #[error("active master key version {0} is missing")]
    MissingActiveKey(u8),
    #[error("invalid sealed value encoding")]
    InvalidSealedValueEncoding,
    #[error("invalid sealed value nonce")]
    InvalidNonce,
    #[error("sealed value authentication failed")]
    AuthenticationFailed,
}

/// A server-side envelope key used for defense in depth around client ciphertext.
///
/// This key is not a user master key. It cannot decrypt the user's plaintext
/// password data because the client already encrypts that data before upload.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_BYTES]);

impl MasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0_u8; MASTER_KEY_BYTES];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_base64(value: &str) -> Result<Self, CryptoError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(value.trim())
            .map_err(|_| CryptoError::InvalidMasterKeyEncoding)?;
        if decoded.len() != MASTER_KEY_BYTES {
            return Err(CryptoError::InvalidMasterKey);
        }
        let mut bytes = [0_u8; MASTER_KEY_BYTES];
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }

    /// Only intended for operational tooling that initializes or rotates a key.
    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedValue, CryptoError> {
        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|_| CryptoError::InvalidMasterKey)?;
        let mut nonce_bytes = [0_u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;

        Ok(SealedValue {
            key_version: CURRENT_KEY_VERSION,
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    pub fn open(&self, sealed: &SealedValue, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.key_version != CURRENT_KEY_VERSION {
            return Err(CryptoError::UnsupportedKeyVersion(sealed.key_version));
        }
        self.open_for_version(sealed, aad)
    }

    /// Used by a key ring after it has selected the key matching the sealed
    /// value's version. Direct callers should prefer `open`.
    pub fn open_for_version(
        &self,
        sealed: &SealedValue,
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce_bytes = URL_SAFE_NO_PAD
            .decode(sealed.nonce.trim())
            .map_err(|_| CryptoError::InvalidSealedValueEncoding)?;
        if nonce_bytes.len() != NONCE_BYTES {
            return Err(CryptoError::InvalidNonce);
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(sealed.ciphertext.trim())
            .map_err(|_| CryptoError::InvalidSealedValueEncoding)?;

        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|_| CryptoError::InvalidMasterKey)?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedValue {
    pub key_version: u8,
    pub nonce: String,
    pub ciphertext: String,
}

/// A versioned set of server-side envelope keys.
///
/// New writes use the active version. Existing values can still be opened as
/// long as their version remains in the ring, enabling staged key rotation.
#[derive(Clone)]
pub struct MasterKeyRing {
    keys: BTreeMap<u8, MasterKey>,
    active_version: u8,
}

impl MasterKeyRing {
    pub fn single(key: MasterKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(CURRENT_KEY_VERSION, key);
        Self {
            keys,
            active_version: CURRENT_KEY_VERSION,
        }
    }

    pub fn from_keys(
        keys: BTreeMap<u8, MasterKey>,
        active_version: Option<u8>,
    ) -> Result<Self, CryptoError> {
        if keys.is_empty() {
            return Err(CryptoError::EmptyKeyRing);
        }
        let active_version = active_version.unwrap_or_else(|| {
            *keys
                .keys()
                .next_back()
                .expect("key ring is checked to be non-empty")
        });
        if !keys.contains_key(&active_version) {
            return Err(CryptoError::MissingActiveKey(active_version));
        }
        Ok(Self {
            keys,
            active_version,
        })
    }

    pub fn from_base64_entries(
        entries: impl IntoIterator<Item = (u8, String)>,
        active_version: Option<u8>,
    ) -> Result<Self, CryptoError> {
        let mut keys = BTreeMap::new();
        for (version, encoded) in entries {
            keys.insert(version, MasterKey::from_base64(&encoded)?);
        }
        Self::from_keys(keys, active_version)
    }

    pub fn active_version(&self) -> u8 {
        self.active_version
    }

    pub fn versions(&self) -> impl Iterator<Item = u8> + '_ {
        self.keys.keys().copied()
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<SealedValue, CryptoError> {
        let key = self
            .keys
            .get(&self.active_version)
            .ok_or(CryptoError::MissingActiveKey(self.active_version))?;
        let mut sealed = key.seal(plaintext, aad)?;
        sealed.key_version = self.active_version;
        Ok(sealed)
    }

    pub fn open(&self, sealed: &SealedValue, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = self
            .keys
            .get(&sealed.key_version)
            .ok_or(CryptoError::UnsupportedKeyVersion(sealed.key_version))?;
        key.open_for_version(sealed, aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_opens_with_aad() {
        let key = MasterKey::generate();
        let sealed = key
            .seal(b"secret client ciphertext", b"vault:1:item:2")
            .unwrap();
        let opened = key.open(&sealed, b"vault:1:item:2").unwrap();
        assert_eq!(opened, b"secret client ciphertext");
    }

    #[test]
    fn rejects_wrong_aad() {
        let key = MasterKey::generate();
        let sealed = key.seal(b"secret", b"item-a").unwrap();
        assert!(matches!(
            key.open(&sealed, b"item-b"),
            Err(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn round_trips_base64_key() {
        let key = MasterKey::generate();
        let encoded = key.to_base64();
        let restored = MasterKey::from_base64(&encoded).unwrap();
        let sealed = restored.seal(b"value", b"aad").unwrap();
        assert_eq!(key.open(&sealed, b"aad").unwrap(), b"value");
    }

    #[test]
    fn rotates_active_key_while_reading_old_versions() {
        let old_key = MasterKey::generate();
        let new_key = MasterKey::generate();
        let old_ring = MasterKeyRing::single(old_key);
        let old_sealed = old_ring.seal(b"old value", b"aad").unwrap();
        assert_eq!(old_sealed.key_version, 1);

        let mut keys = BTreeMap::new();
        keys.insert(1, old_ring.keys.get(&1).unwrap().clone());
        keys.insert(2, new_key);
        let new_ring = MasterKeyRing::from_keys(keys, Some(2)).unwrap();

        assert_eq!(new_ring.open(&old_sealed, b"aad").unwrap(), b"old value");
        let new_sealed = new_ring.seal(b"new value", b"aad").unwrap();
        assert_eq!(new_sealed.key_version, 2);
        assert!(matches!(
            old_ring.open(&new_sealed, b"aad"),
            Err(CryptoError::UnsupportedKeyVersion(2))
        ));
    }
}
