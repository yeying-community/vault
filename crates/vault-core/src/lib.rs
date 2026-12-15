//! Domain types and cryptographic helpers for the YeYing Vault service.
//!
//! The service stores client-encrypted values. This crate intentionally does
//! not know how to derive a user's master key or decrypt user content.

pub mod crypto;
pub mod model;

pub use crypto::{CryptoError, MasterKey, MasterKeyRing, SealedValue};
pub use model::{ChangePage, Device, RecoveryEnvelope, Vault, VaultExport, VaultItem, VaultShare};
