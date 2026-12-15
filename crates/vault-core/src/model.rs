use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub device_id: Uuid,
    pub subject: String,
    pub name: String,
    pub platform: String,
    pub public_key: String,
    pub public_key_algorithm: String,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vault {
    pub vault_id: Uuid,
    pub owner_subject: String,
    pub name_ciphertext: String,
    pub name_nonce: String,
    pub name_aad: String,
    /// `owner`, `read`, or `write` for the requesting subject.
    pub access: String,
    pub key_epoch: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub item_id: String,
    pub item_type: String,
    pub ciphertext: Option<String>,
    pub nonce: Option<String>,
    pub aad: Option<String>,
    pub revision: i64,
    pub server_seq: i64,
    pub key_epoch: i64,
    pub deleted: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePage {
    pub changes: Vec<VaultItem>,
    pub next_cursor: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultShare {
    pub share_id: Uuid,
    pub vault_id: Uuid,
    pub owner_subject: String,
    pub recipient_subject: String,
    pub permission: String,
    pub status: String,
    pub key_epoch: i64,
    pub envelope_ciphertext: String,
    pub envelope_nonce: String,
    pub envelope_aad: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEnvelope {
    pub recovery_id: Uuid,
    pub vault_id: Uuid,
    pub owner_subject: String,
    pub key_epoch: i64,
    pub envelope_ciphertext: String,
    pub envelope_nonce: String,
    pub envelope_aad: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultExport {
    pub format_version: u32,
    pub exported_at: DateTime<Utc>,
    pub vault: Vault,
    pub items: Vec<VaultItem>,
}
