use anyhow::{Context, Result};
use sqlx::{PgPool, Row};
use yeying_vault_core::{MasterKeyRing, SealedValue};

use crate::store::{item_aad, recovery_aad, share_aad, vault_name_aad};

#[derive(Debug, Default)]
pub struct RewrapStats {
    pub vaults: u64,
    pub items: u64,
    pub shares: u64,
    pub recoveries: u64,
}

impl RewrapStats {
    pub fn total(&self) -> u64 {
        self.vaults + self.items + self.shares + self.recoveries
    }
}

/// Re-encrypt all server-side envelope values to the active key version.
///
/// This function never exposes plaintext user content: it opens the server
/// envelope, immediately reseals the same client ciphertext with the active
/// key, and updates the row with an optimistic key-version condition.
pub async fn rewrap_all(
    pool: &PgPool,
    ring: &MasterKeyRing,
    batch_size: i64,
) -> Result<RewrapStats> {
    let active = ring.active_version();
    let batch_size = batch_size.clamp(1, 10_000);
    let mut stats = RewrapStats::default();

    loop {
        let rows = sqlx::query(
            "SELECT vault_id, name_ciphertext, name_nonce, name_key_version
             FROM vaults
             WHERE name_key_version <> $1
             ORDER BY vault_id
             LIMIT $2",
        )
        .bind(active as i16)
        .bind(batch_size)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        for row in &rows {
            let vault_id = row.get::<uuid::Uuid, _>("vault_id");
            let old_version = row.get::<i16, _>("name_key_version") as u8;
            let sealed = SealedValue {
                key_version: old_version,
                nonce: row.get("name_nonce"),
                ciphertext: row.get("name_ciphertext"),
            };
            let aad = vault_name_aad(vault_id);
            let plaintext = ring
                .open(&sealed, aad.as_bytes())
                .with_context(|| format!("failed to open vault name envelope {vault_id}"))?;
            let resealed = ring.seal(&plaintext, aad.as_bytes())?;
            sqlx::query(
                "UPDATE vaults
                 SET name_ciphertext = $3, name_nonce = $4, name_key_version = $5, updated_at = now()
                 WHERE vault_id = $1 AND name_key_version = $2",
            )
            .bind(vault_id)
            .bind(old_version as i16)
            .bind(&resealed.ciphertext)
            .bind(&resealed.nonce)
            .bind(resealed.key_version as i16)
            .execute(pool)
            .await?;
        }
        stats.vaults += count as u64;
        if count < batch_size as usize {
            break;
        }
    }

    loop {
        let rows = sqlx::query(
            "SELECT vault_id, item_id, sealed_ciphertext, sealed_nonce, key_version
             FROM vault_items
             WHERE deleted = false AND key_version <> $1
             ORDER BY server_seq
             LIMIT $2",
        )
        .bind(active as i16)
        .bind(batch_size)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        for row in &rows {
            let vault_id = row.get::<uuid::Uuid, _>("vault_id");
            let item_id = row.get::<String, _>("item_id");
            let old_version = row.get::<i16, _>("key_version") as u8;
            let sealed = SealedValue {
                key_version: old_version,
                nonce: row.get("sealed_nonce"),
                ciphertext: row.get("sealed_ciphertext"),
            };
            let aad = item_aad(vault_id, &item_id);
            let plaintext = ring
                .open(&sealed, aad.as_bytes())
                .with_context(|| format!("failed to open item envelope {vault_id}/{item_id}"))?;
            let resealed = ring.seal(&plaintext, aad.as_bytes())?;
            sqlx::query(
                "UPDATE vault_items
                 SET sealed_ciphertext = $4, sealed_nonce = $5, key_version = $6, updated_at = now()
                 WHERE vault_id = $1 AND item_id = $2 AND key_version = $3",
            )
            .bind(vault_id)
            .bind(&item_id)
            .bind(old_version as i16)
            .bind(&resealed.ciphertext)
            .bind(&resealed.nonce)
            .bind(resealed.key_version as i16)
            .execute(pool)
            .await?;
        }
        stats.items += count as u64;
        if count < batch_size as usize {
            break;
        }
    }

    loop {
        let rows = sqlx::query(
            "SELECT share_id, sealed_envelope, envelope_nonce, envelope_key_version
             FROM vault_shares
             WHERE envelope_key_version <> $1
             ORDER BY created_at
             LIMIT $2",
        )
        .bind(active as i16)
        .bind(batch_size)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        for row in &rows {
            let share_id = row.get::<uuid::Uuid, _>("share_id");
            let old_version = row.get::<i16, _>("envelope_key_version") as u8;
            let sealed = SealedValue {
                key_version: old_version,
                nonce: row.get("envelope_nonce"),
                ciphertext: row.get("sealed_envelope"),
            };
            let aad = share_aad(share_id);
            let plaintext = ring
                .open(&sealed, aad.as_bytes())
                .with_context(|| format!("failed to open share envelope {share_id}"))?;
            let resealed = ring.seal(&plaintext, aad.as_bytes())?;
            sqlx::query(
                "UPDATE vault_shares
                 SET sealed_envelope = $3, envelope_nonce = $4, envelope_key_version = $5,
                     updated_at = now()
                 WHERE share_id = $1 AND envelope_key_version = $2",
            )
            .bind(share_id)
            .bind(old_version as i16)
            .bind(&resealed.ciphertext)
            .bind(&resealed.nonce)
            .bind(resealed.key_version as i16)
            .execute(pool)
            .await?;
        }
        stats.shares += count as u64;
        if count < batch_size as usize {
            break;
        }
    }

    loop {
        let rows = sqlx::query(
            "SELECT recovery_id, sealed_envelope, envelope_nonce, envelope_key_version
             FROM vault_recovery_envelopes
             WHERE envelope_key_version <> $1
             ORDER BY created_at
             LIMIT $2",
        )
        .bind(active as i16)
        .bind(batch_size)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        let count = rows.len();
        for row in &rows {
            let recovery_id = row.get::<uuid::Uuid, _>("recovery_id");
            let old_version = row.get::<i16, _>("envelope_key_version") as u8;
            let sealed = SealedValue {
                key_version: old_version,
                nonce: row.get("envelope_nonce"),
                ciphertext: row.get("sealed_envelope"),
            };
            let aad = recovery_aad(recovery_id);
            let plaintext = ring
                .open(&sealed, aad.as_bytes())
                .with_context(|| format!("failed to open recovery envelope {recovery_id}"))?;
            let resealed = ring.seal(&plaintext, aad.as_bytes())?;
            sqlx::query(
                "UPDATE vault_recovery_envelopes
                 SET sealed_envelope = $3, envelope_nonce = $4, envelope_key_version = $5,
                     updated_at = now()
                 WHERE recovery_id = $1 AND envelope_key_version = $2",
            )
            .bind(recovery_id)
            .bind(old_version as i16)
            .bind(&resealed.ciphertext)
            .bind(&resealed.nonce)
            .bind(resealed.key_version as i16)
            .execute(pool)
            .await?;
        }
        stats.recoveries += count as u64;
        if count < batch_size as usize {
            break;
        }
    }

    sqlx::query(
        "UPDATE vault_items SET key_version = $1 WHERE deleted = true AND key_version <> $1",
    )
    .bind(active as i16)
    .execute(pool)
    .await?;

    Ok(stats)
}
