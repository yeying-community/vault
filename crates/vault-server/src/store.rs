use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;
use yeying_vault_core::{
    CryptoError, Device, MasterKeyRing, RecoveryEnvelope, SealedValue, Vault, VaultItem, VaultShare,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultAccess {
    Owner,
    Read,
    Write,
}

impl VaultAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub fn can_read(self) -> bool {
        true
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Write)
    }

    pub fn is_owner(self) -> bool {
        matches!(self, Self::Owner)
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

pub async fn ensure_account(conn: &mut PgConnection, subject: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO vault_accounts(subject) VALUES ($1) ON CONFLICT (subject) DO NOTHING")
        .bind(subject)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn account_exists(conn: &mut PgConnection, subject: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM vault_accounts WHERE subject = $1)")
        .bind(subject)
        .fetch_one(conn)
        .await
}

pub async fn vault_access(
    conn: &mut PgConnection,
    subject: &str,
    vault_id: Uuid,
) -> Result<Option<VaultAccess>, sqlx::Error> {
    let access = sqlx::query_scalar::<_, String>(
        "SELECT CASE
                    WHEN v.owner_subject = $2 THEN 'owner'
                    ELSE s.permission
                END AS access
         FROM vaults v
         LEFT JOIN vault_shares s
           ON s.vault_id = v.vault_id
          AND s.recipient_subject = $2
          AND s.status = 'active'
          AND s.revoked_at IS NULL
         WHERE v.vault_id = $1
           AND v.deleted_at IS NULL
           AND (v.owner_subject = $2 OR s.share_id IS NOT NULL)",
    )
    .bind(vault_id)
    .bind(subject)
    .fetch_optional(conn)
    .await?;

    Ok(access.as_deref().and_then(VaultAccess::parse))
}

pub async fn owns_vault(
    conn: &mut PgConnection,
    subject: &str,
    vault_id: Uuid,
) -> Result<bool, sqlx::Error> {
    Ok(vault_access(conn, subject, vault_id)
        .await?
        .is_some_and(VaultAccess::is_owner))
}

pub fn vault_from_row(row: &PgRow, master_key: &MasterKeyRing) -> Result<Vault, CryptoError> {
    let vault_id: Uuid = row.get("vault_id");
    let sealed = SealedValue {
        key_version: row.get::<i16, _>("name_key_version") as u8,
        nonce: row.get("name_nonce"),
        ciphertext: row.get("name_ciphertext"),
    };
    let aad = vault_name_aad(vault_id);
    let name_ciphertext = String::from_utf8(master_key.open(&sealed, aad.as_bytes())?)
        .map_err(|_| CryptoError::InvalidSealedValueEncoding)?;

    Ok(Vault {
        vault_id,
        owner_subject: row.get("owner_subject"),
        name_ciphertext,
        name_nonce: row.get("client_name_nonce"),
        name_aad: row.get("client_name_aad"),
        access: row.get("access"),
        key_epoch: row.get("key_epoch"),
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
        updated_at: row.get::<DateTime<Utc>, _>("updated_at"),
    })
}

pub fn item_from_row(row: &PgRow, master_key: &MasterKeyRing) -> Result<VaultItem, CryptoError> {
    let vault_id: Uuid = row.get("vault_id");
    let item_id: String = row.get("item_id");
    let deleted: bool = row.get("deleted");

    let (ciphertext, nonce, aad) = if deleted {
        (None, None, None)
    } else {
        let sealed = SealedValue {
            key_version: row.get::<i16, _>("key_version") as u8,
            nonce: row.get("sealed_nonce"),
            ciphertext: row.get("sealed_ciphertext"),
        };
        let aad = item_aad(vault_id, &item_id);
        let plaintext = master_key.open(&sealed, aad.as_bytes())?;
        let ciphertext =
            String::from_utf8(plaintext).map_err(|_| CryptoError::InvalidSealedValueEncoding)?;
        (
            Some(ciphertext),
            Some(row.get::<String, _>("client_nonce")),
            Some(row.get::<String, _>("client_aad")),
        )
    };

    Ok(VaultItem {
        item_id,
        item_type: row.get("item_type"),
        ciphertext,
        nonce,
        aad,
        revision: row.get("revision"),
        server_seq: row.get("server_seq"),
        key_epoch: row.get("key_epoch"),
        deleted,
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
        updated_at: row.get::<DateTime<Utc>, _>("updated_at"),
    })
}

pub fn share_from_row(row: &PgRow, master_key: &MasterKeyRing) -> Result<VaultShare, CryptoError> {
    let share_id: Uuid = row.get("share_id");
    let sealed = SealedValue {
        key_version: row.get::<i16, _>("envelope_key_version") as u8,
        nonce: row.get("envelope_nonce"),
        ciphertext: row.get("sealed_envelope"),
    };
    let aad = share_aad(share_id);
    let envelope_ciphertext = String::from_utf8(master_key.open(&sealed, aad.as_bytes())?)
        .map_err(|_| CryptoError::InvalidSealedValueEncoding)?;

    Ok(VaultShare {
        share_id,
        vault_id: row.get("vault_id"),
        owner_subject: row.get("owner_subject"),
        recipient_subject: row.get("recipient_subject"),
        permission: row.get("permission"),
        status: row.get("status"),
        key_epoch: row.get("key_epoch"),
        envelope_ciphertext,
        envelope_nonce: row.get("client_envelope_nonce"),
        envelope_aad: row.get("client_envelope_aad"),
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
        updated_at: row.get::<DateTime<Utc>, _>("updated_at"),
        accepted_at: row.get::<Option<DateTime<Utc>>, _>("accepted_at"),
        revoked_at: row.get::<Option<DateTime<Utc>>, _>("revoked_at"),
    })
}

pub fn recovery_from_row(
    row: &PgRow,
    master_key: &MasterKeyRing,
) -> Result<RecoveryEnvelope, CryptoError> {
    let recovery_id: Uuid = row.get("recovery_id");
    let sealed = SealedValue {
        key_version: row.get::<i16, _>("envelope_key_version") as u8,
        nonce: row.get("envelope_nonce"),
        ciphertext: row.get("sealed_envelope"),
    };
    let aad = recovery_aad(recovery_id);
    let envelope_ciphertext = String::from_utf8(master_key.open(&sealed, aad.as_bytes())?)
        .map_err(|_| CryptoError::InvalidSealedValueEncoding)?;

    Ok(RecoveryEnvelope {
        recovery_id,
        vault_id: row.get("vault_id"),
        owner_subject: row.get("owner_subject"),
        key_epoch: row.get("key_epoch"),
        envelope_ciphertext,
        envelope_nonce: row.get("client_envelope_nonce"),
        envelope_aad: row.get("client_envelope_aad"),
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
        updated_at: row.get::<DateTime<Utc>, _>("updated_at"),
    })
}

pub fn device_from_row(row: &PgRow) -> Device {
    Device {
        device_id: row.get("device_id"),
        subject: row.get("subject"),
        name: row.get("name"),
        platform: row.get("platform"),
        public_key: row.get("public_key"),
        public_key_algorithm: row.get("public_key_algorithm"),
        created_at: row.get::<DateTime<Utc>, _>("created_at"),
        last_seen_at: row.get::<Option<DateTime<Utc>>, _>("last_seen_at"),
        revoked_at: row.get::<Option<DateTime<Utc>>, _>("revoked_at"),
    }
}

pub async fn write_audit(
    conn: &mut PgConnection,
    subject: &str,
    action: &str,
    vault_id: Option<Uuid>,
    item_id: Option<&str>,
    metadata: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO vault_audit_events(subject, action, vault_id, item_id, metadata_json)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(subject)
    .bind(action)
    .bind(vault_id)
    .bind(item_id)
    .bind(metadata)
    .execute(conn)
    .await?;
    tracing::info!(
        target: "vault_audit",
        service = "yeying-vault",
        operator = %subject,
        action = %action,
        target_vault = ?vault_id,
        target_item = ?item_id,
        result = "success",
        "vault audit event"
    );
    Ok(())
}

pub fn vault_name_aad(vault_id: Uuid) -> String {
    format!("yeying-vault:name:{vault_id}")
}

pub fn item_aad(vault_id: Uuid, item_id: &str) -> String {
    format!("yeying-vault:item:{vault_id}:{item_id}")
}

pub fn share_aad(share_id: Uuid) -> String {
    format!("yeying-vault:share:{share_id}")
}

pub fn recovery_aad(recovery_id: Uuid) -> String {
    format!("yeying-vault:recovery:{recovery_id}")
}
