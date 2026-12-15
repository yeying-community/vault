use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use yeying_vault_core::RecoveryEnvelope;

use crate::{
    AppState,
    auth::AuthSubject,
    error::ApiError,
    response::{ApiEnvelope, ok},
    store,
};

use super::{SCOPE_READ, SCOPE_WRITE, optional_text, require_scope, required_text};

const RECOVERY_COLUMNS: &str =
    "recovery_id, vault_id, owner_subject, sealed_envelope, envelope_nonce,
     envelope_key_version, client_envelope_nonce, client_envelope_aad,
     key_epoch, created_at, updated_at";

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/public/vaults/{vaultId}/recovery",
        get(get_recovery).put(put_recovery).delete(delete_recovery),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutRecoveryRequest {
    envelope_ciphertext: String,
    envelope_nonce: String,
    #[serde(default)]
    envelope_aad: String,
}

async fn put_recovery(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
    Json(request): Json<PutRecoveryRequest>,
) -> Result<Json<ApiEnvelope<RecoveryEnvelope>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let envelope_ciphertext = required_text(
        &request.envelope_ciphertext,
        "envelopeCiphertext",
        2 * 1024 * 1024,
    )?;
    let envelope_nonce = required_text(&request.envelope_nonce, "envelopeNonce", 512)?;
    let envelope_aad = optional_text(&request.envelope_aad, "envelopeAad", 8_192)?;

    let mut tx = state.pool.begin().await?;
    let access = store::vault_access(&mut tx, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.is_owner() {
        return Err(ApiError::forbidden(
            "only the vault owner can manage recovery",
        ));
    }
    let key_epoch =
        sqlx::query_scalar::<_, i64>("SELECT key_epoch FROM vaults WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_one(&mut *tx)
            .await?;

    let existing_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT recovery_id FROM vault_recovery_envelopes WHERE vault_id = $1",
    )
    .bind(vault_id)
    .fetch_optional(&mut *tx)
    .await?;
    let recovery_id = existing_id.unwrap_or_else(Uuid::new_v4);

    let seal_aad = store::recovery_aad(recovery_id);
    let sealed = state
        .config
        .master_keys
        .seal(envelope_ciphertext.as_bytes(), seal_aad.as_bytes())?;

    sqlx::query(
        "INSERT INTO vault_recovery_envelopes(
            recovery_id, vault_id, owner_subject, sealed_envelope, envelope_nonce,
            envelope_key_version, client_envelope_nonce, client_envelope_aad, key_epoch
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (vault_id) DO UPDATE SET
            owner_subject = EXCLUDED.owner_subject,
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
    .bind(&auth.subject)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(sealed.key_version as i16)
    .bind(envelope_nonce)
    .bind(envelope_aad)
    .bind(key_epoch)
    .execute(&mut *tx)
    .await?;

    store::write_audit(
        &mut tx,
        &auth.subject,
        "recovery.upsert",
        Some(vault_id),
        None,
        json!({ "recoveryId": recovery_id }),
    )
    .await?;

    let sql =
        format!("SELECT {RECOVERY_COLUMNS} FROM vault_recovery_envelopes WHERE vault_id = $1");
    let row = sqlx::query(&sql).bind(vault_id).fetch_one(&mut *tx).await?;
    let recovery = store::recovery_from_row(&row, &state.config.master_keys)?;
    tx.commit().await?;
    Ok(ok(recovery))
}

async fn get_recovery(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<RecoveryEnvelope>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let access = store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.is_owner() {
        return Err(ApiError::forbidden(
            "only the vault owner can read recovery material",
        ));
    }

    let sql =
        format!("SELECT {RECOVERY_COLUMNS} FROM vault_recovery_envelopes WHERE vault_id = $1");
    let row = sqlx::query(&sql)
        .bind(vault_id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("recovery envelope not found"))?;

    Ok(ok(store::recovery_from_row(
        &row,
        &state.config.master_keys,
    )?))
}

async fn delete_recovery(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<serde_json::Value>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let mut conn = state.pool.acquire().await?;
    let access = store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.is_owner() {
        return Err(ApiError::forbidden(
            "only the vault owner can delete recovery material",
        ));
    }

    let affected = sqlx::query("DELETE FROM vault_recovery_envelopes WHERE vault_id = $1")
        .bind(vault_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(ApiError::not_found("recovery envelope not found"));
    }

    store::write_audit(
        &mut conn,
        &auth.subject,
        "recovery.delete",
        Some(vault_id),
        None,
        json!({ "vaultId": vault_id }),
    )
    .await?;

    Ok(ok(json!({ "vaultId": vault_id, "deleted": true })))
}
