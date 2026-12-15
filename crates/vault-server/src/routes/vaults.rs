use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::get,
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

use super::{SCOPE_READ, SCOPE_WRITE, optional_text, require_scope, required_text};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/public/vaults", get(list_vaults).post(create_vault))
        .route(
            "/api/v1/public/vaults/{vaultId}",
            get(get_vault).delete(delete_vault),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateVaultRequest {
    name_ciphertext: String,
    name_nonce: String,
    #[serde(default)]
    name_aad: String,
}

async fn list_vaults(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
) -> Result<Json<ApiEnvelope<Vec<Vault>>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(
        "SELECT vault_id, owner_subject, name_ciphertext, name_nonce, name_key_version,
                client_name_nonce, client_name_aad, 'owner'::text AS access,
                key_epoch, created_at, updated_at
         FROM vaults
         WHERE owner_subject = $1 AND deleted_at IS NULL
         UNION ALL
         SELECT v.vault_id, v.owner_subject, v.name_ciphertext, v.name_nonce, v.name_key_version,
                v.client_name_nonce, v.client_name_aad, s.permission AS access,
                v.key_epoch, v.created_at, v.updated_at
         FROM vaults v
         JOIN vault_shares s ON s.vault_id = v.vault_id
         WHERE s.recipient_subject = $1
           AND s.status = 'active'
           AND s.revoked_at IS NULL
           AND v.deleted_at IS NULL
         ORDER BY created_at DESC",
    )
    .bind(&auth.subject)
    .fetch_all(&mut *conn)
    .await?;

    let vaults = rows
        .iter()
        .map(|row| store::vault_from_row(row, &state.config.master_keys))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ok(vaults))
}

async fn create_vault(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Json(request): Json<CreateVaultRequest>,
) -> Result<Json<ApiEnvelope<Vault>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let name_ciphertext =
        required_text(&request.name_ciphertext, "nameCiphertext", 2 * 1024 * 1024)?;
    let name_nonce = required_text(&request.name_nonce, "nameNonce", 512)?;
    let name_aad = optional_text(&request.name_aad, "nameAad", 8_192)?;

    let vault_id = Uuid::new_v4();
    let aad = store::vault_name_aad(vault_id);
    let sealed = state
        .config
        .master_keys
        .seal(name_ciphertext.as_bytes(), aad.as_bytes())?;

    let mut conn = state.pool.acquire().await?;
    store::ensure_account(&mut conn, &auth.subject).await?;
    let existing_vaults = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM vaults
         WHERE owner_subject = $1 AND deleted_at IS NULL",
    )
    .bind(&auth.subject)
    .fetch_one(&mut *conn)
    .await?;
    if existing_vaults >= state.config.max_vaults_per_subject {
        return Err(ApiError::forbidden("vault quota exceeded"));
    }

    let row = sqlx::query(
        "INSERT INTO vaults(
            vault_id, owner_subject, name_ciphertext, name_nonce, name_key_version,
            client_name_nonce, client_name_aad
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING vault_id, owner_subject, name_ciphertext, name_nonce, name_key_version,
                   client_name_nonce, client_name_aad, 'owner'::text AS access,
                   key_epoch, created_at, updated_at",
    )
    .bind(vault_id)
    .bind(&auth.subject)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(sealed.key_version as i16)
    .bind(name_nonce)
    .bind(name_aad)
    .fetch_one(&mut *conn)
    .await?;

    store::write_audit(
        &mut conn,
        &auth.subject,
        "vault.create",
        Some(vault_id),
        None,
        json!({ "vaultId": vault_id }),
    )
    .await?;

    Ok(ok(store::vault_from_row(&row, &state.config.master_keys)?))
}

async fn get_vault(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<Vault>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let access = store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    let row = sqlx::query(
        "SELECT vault_id, owner_subject, name_ciphertext, name_nonce, name_key_version,
                client_name_nonce, client_name_aad, $2::text AS access,
                key_epoch, created_at, updated_at
         FROM vaults
         WHERE vault_id = $1 AND deleted_at IS NULL",
    )
    .bind(vault_id)
    .bind(access.as_str())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("vault not found"))?;

    Ok(ok(store::vault_from_row(&row, &state.config.master_keys)?))
}

async fn delete_vault(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<serde_json::Value>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let mut conn = state.pool.acquire().await?;
    let affected = sqlx::query(
        "UPDATE vaults
         SET deleted_at = COALESCE(deleted_at, now()), updated_at = now()
         WHERE vault_id = $1 AND owner_subject = $2 AND deleted_at IS NULL",
    )
    .bind(vault_id)
    .bind(&auth.subject)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::not_found("vault not found"));
    }

    store::write_audit(
        &mut conn,
        &auth.subject,
        "vault.delete",
        Some(vault_id),
        None,
        json!({ "vaultId": vault_id }),
    )
    .await?;

    Ok(ok(json!({ "vaultId": vault_id, "deleted": true })))
}
