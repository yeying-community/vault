use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use yeying_vault_core::Vault;

use crate::{
    AppState,
    auth::AuthSubject,
    error::ApiError,
    response::{ApiEnvelope, ok},
    store,
};

use super::{SCOPE_WRITE, optional_text, require_scope, required_text};

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/public/vaults/{vaultId}/rotations",
        post(rotate_vault_key),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyRotationRequest {
    key_epoch: i64,
    #[serde(default)]
    shares: Vec<ShareEnvelopeInput>,
    #[serde(default)]
    recovery_envelope: Option<RecoveryEnvelopeInput>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareEnvelopeInput {
    share_id: Uuid,
    envelope_ciphertext: String,
    envelope_nonce: String,
    #[serde(default)]
    envelope_aad: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryEnvelopeInput {
    envelope_ciphertext: String,
    envelope_nonce: String,
    #[serde(default)]
    envelope_aad: String,
}

async fn rotate_vault_key(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
    Json(request): Json<KeyRotationRequest>,
) -> Result<Json<ApiEnvelope<Vault>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;
    if request.key_epoch < 2 {
        return Err(ApiError::bad_request("keyEpoch must be >= 2"));
    }

    let mut tx = state.pool.begin().await?;
    let access = store::vault_access(&mut tx, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.is_owner() {
        return Err(ApiError::forbidden(
            "only the vault owner can rotate the vault key",
        ));
    }

    let current_epoch =
        sqlx::query_scalar::<_, i64>("SELECT key_epoch FROM vaults WHERE vault_id = $1 FOR UPDATE")
            .bind(vault_id)
            .fetch_one(&mut *tx)
            .await?;
    if request.key_epoch != current_epoch + 1 {
        return Err(ApiError::bad_request(format!(
            "keyEpoch must be exactly {}",
            current_epoch + 1
        )));
    }

    let existing_share_ids = sqlx::query_scalar::<_, Uuid>(
        "SELECT share_id FROM vault_shares
         WHERE vault_id = $1 AND status <> 'revoked'
         ORDER BY share_id",
    )
    .bind(vault_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut inputs = HashMap::with_capacity(request.shares.len());
    for share in request.shares {
        if inputs.insert(share.share_id, share).is_some() {
            return Err(ApiError::bad_request("duplicate shareId in key rotation"));
        }
    }
    if inputs.len() != existing_share_ids.len()
        || existing_share_ids
            .iter()
            .any(|share_id| !inputs.contains_key(share_id))
    {
        return Err(ApiError::bad_request(
            "key rotation must include a new envelope for every non-revoked share",
        ));
    }

    for share_id in existing_share_ids {
        let share = inputs
            .remove(&share_id)
            .ok_or_else(|| ApiError::bad_request("missing share envelope"))?;
        let ciphertext = required_text(
            &share.envelope_ciphertext,
            "shares[].envelopeCiphertext",
            2 * 1024 * 1024,
        )?;
        let nonce = required_text(&share.envelope_nonce, "shares[].envelopeNonce", 512)?;
        let aad = optional_text(&share.envelope_aad, "shares[].envelopeAad", 8_192)?;
        let seal_aad = store::share_aad(share_id);
        let sealed = state
            .config
            .master_keys
            .seal(ciphertext.as_bytes(), seal_aad.as_bytes())?;
        let updated = sqlx::query(
            "UPDATE vault_shares
             SET sealed_envelope = $2, envelope_nonce = $3, envelope_key_version = $4,
                 client_envelope_nonce = $5, client_envelope_aad = $6,
                 key_epoch = $7, updated_at = now()
             WHERE share_id = $1 AND vault_id = $8 AND status <> 'revoked'",
        )
        .bind(share_id)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .bind(sealed.key_version as i16)
        .bind(nonce)
        .bind(aad)
        .bind(request.key_epoch)
        .bind(vault_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated != 1 {
            return Err(ApiError::conflict(
                "share changed during key rotation",
                json!({ "shareId": share_id }),
            ));
        }
    }

    let existing_recovery_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT recovery_id FROM vault_recovery_envelopes
         WHERE vault_id = $1 FOR UPDATE",
    )
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;

    match (existing_recovery_id, request.recovery_envelope) {
        (Some(recovery_id), Some(recovery)) => {
            write_recovery_envelope(
                &state,
                &mut tx,
                vault_id,
                recovery_id,
                &auth.subject,
                request.key_epoch,
                recovery,
            )
            .await?;
        }
        (Some(_), None) => {
            return Err(ApiError::bad_request(
                "key rotation must include a new recoveryEnvelope when recovery is configured",
            ));
        }
        (None, Some(recovery)) => {
            let recovery_id = Uuid::new_v4();
            write_recovery_envelope(
                &state,
                &mut tx,
                vault_id,
                recovery_id,
                &auth.subject,
                request.key_epoch,
                recovery,
            )
            .await?;
        }
        (None, None) => {}
    }

    sqlx::query("UPDATE vaults SET key_epoch = $2, updated_at = now() WHERE vault_id = $1")
        .bind(vault_id)
        .bind(request.key_epoch)
        .execute(&mut *tx)
        .await?;

    store::write_audit(
        &mut tx,
        &auth.subject,
        "vault.key_rotation",
        Some(vault_id),
        None,
        json!({ "keyEpoch": request.key_epoch }),
    )
    .await?;

    let row = sqlx::query(
        "SELECT vault_id, owner_subject, name_ciphertext, name_nonce, name_key_version,
                client_name_nonce, client_name_aad, 'owner'::text AS access,
                key_epoch, created_at, updated_at
         FROM vaults
         WHERE vault_id = $1",
    )
    .bind(vault_id)
    .fetch_one(&mut *tx)
    .await?;
    let vault = store::vault_from_row(&row, &state.config.master_keys)?;
    tx.commit().await?;
    Ok(ok(vault))
}

async fn write_recovery_envelope(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    vault_id: Uuid,
    recovery_id: Uuid,
    owner_subject: &str,
    key_epoch: i64,
    recovery: RecoveryEnvelopeInput,
) -> Result<(), ApiError> {
    let ciphertext = required_text(
        &recovery.envelope_ciphertext,
        "recoveryEnvelope.envelopeCiphertext",
        2 * 1024 * 1024,
    )?;
    let nonce = required_text(
        &recovery.envelope_nonce,
        "recoveryEnvelope.envelopeNonce",
        512,
    )?;
    let aad = optional_text(
        &recovery.envelope_aad,
        "recoveryEnvelope.envelopeAad",
        8_192,
    )?;
    let seal_aad = store::recovery_aad(recovery_id);
    let sealed = state
        .config
        .master_keys
        .seal(ciphertext.as_bytes(), seal_aad.as_bytes())?;
    sqlx::query(
        "INSERT INTO vault_recovery_envelopes(
            recovery_id, vault_id, owner_subject, sealed_envelope, envelope_nonce,
            envelope_key_version, client_envelope_nonce, client_envelope_aad, key_epoch
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (vault_id) DO UPDATE SET
            sealed_envelope = EXCLUDED.sealed_envelope,
            envelope_nonce = EXCLUDED.envelope_nonce,
            envelope_key_version = EXCLUDED.envelope_key_version,
            client_envelope_nonce = EXCLUDED.client_envelope_nonce,
            client_envelope_aad = EXCLUDED.client_envelope_aad,
            key_epoch = EXCLUDED.key_epoch,
            updated_at = now()",
    )
    .bind(recovery_id)
    .bind(vault_id)
    .bind(owner_subject)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(sealed.key_version as i16)
    .bind(nonce)
    .bind(aad)
    .bind(key_epoch)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
