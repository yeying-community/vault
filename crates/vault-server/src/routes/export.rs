use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::get,
};
use chrono::Utc;
use uuid::Uuid;
use yeying_vault_core::VaultExport;

use crate::{
    AppState,
    auth::AuthSubject,
    error::ApiError,
    response::{ApiEnvelope, ok},
    store,
};

use super::{SCOPE_READ, require_scope};

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/public/vaults/{vaultId}/export", get(export_vault))
}

async fn export_vault(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<VaultExport>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let access = store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;

    let vault_row = sqlx::query(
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

    let rows = sqlx::query(
        "SELECT vault_id, item_id, item_type, sealed_ciphertext, sealed_nonce, key_version,
                client_nonce, client_aad, revision, server_seq, key_epoch, deleted, created_at, updated_at
         FROM vault_items
         WHERE vault_id = $1 AND deleted = false
         ORDER BY item_id",
    )
    .bind(vault_id)
    .fetch_all(&mut *conn)
    .await?;

    let items = rows
        .iter()
        .map(|row| store::item_from_row(row, &state.config.master_keys))
        .collect::<Result<Vec<_>, _>>()?;
    store::write_audit(
        &mut conn,
        &auth.subject,
        "vault.export",
        Some(vault_id),
        None,
        serde_json::json!({ "itemCount": items.len() }),
    )
    .await?;

    Ok(ok(VaultExport {
        format_version: 1,
        exported_at: Utc::now(),
        vault: store::vault_from_row(&vault_row, &state.config.master_keys)?,
        items,
    }))
}
