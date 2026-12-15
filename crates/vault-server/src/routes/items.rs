use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use yeying_vault_core::{ChangePage, VaultItem};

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
        .route(
            "/api/v1/public/vaults/{vaultId}/items/{itemId}",
            get(get_item).put(put_item).delete(delete_item),
        )
        .route("/api/v1/public/vaults/{vaultId}/changes", get(changes))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutItemRequest {
    item_type: String,
    ciphertext: String,
    nonce: String,
    #[serde(default)]
    aad: String,
    #[serde(default)]
    expected_revision: Option<i64>,
    #[serde(default)]
    key_epoch: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangesQuery {
    since: Option<i64>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteItemQuery {
    expected_revision: Option<i64>,
}

async fn put_item(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path((vault_id, item_id)): Path<(Uuid, String)>,
    Json(request): Json<PutItemRequest>,
) -> Result<Json<ApiEnvelope<VaultItem>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let item_id = required_text(&item_id, "itemId", 128)?.to_string();
    let item_type = required_text(&request.item_type, "itemType", 64)?;
    let ciphertext = required_text(&request.ciphertext, "ciphertext", 2 * 1024 * 1024)?;
    let nonce = required_text(&request.nonce, "nonce", 512)?;
    let aad = optional_text(&request.aad, "aad", 8_192)?;
    let expected_revision = request.expected_revision.unwrap_or(0);
    if expected_revision < 0 {
        return Err(ApiError::bad_request("expectedRevision must be >= 0"));
    }
    if request.key_epoch.is_some_and(|epoch| epoch < 1) {
        return Err(ApiError::bad_request("keyEpoch must be >= 1"));
    }

    let seal_aad = store::item_aad(vault_id, &item_id);
    let sealed = state
        .config
        .master_keys
        .seal(ciphertext.as_bytes(), seal_aad.as_bytes())?;

    let mut tx = state.pool.begin().await?;
    store::ensure_account(&mut tx, &auth.subject).await?;
    let access = store::vault_access(&mut tx, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.can_write() {
        return Err(ApiError::forbidden("vault share is read-only"));
    }
    let current_epoch =
        sqlx::query_scalar::<_, i64>("SELECT key_epoch FROM vaults WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_one(&mut *tx)
            .await?;
    let key_epoch = request.key_epoch.unwrap_or(current_epoch);
    if key_epoch > current_epoch {
        return Err(ApiError::bad_request(
            "keyEpoch cannot be ahead of the vault key epoch",
        ));
    }

    let existing = sqlx::query(
        "SELECT revision, server_seq FROM vault_items
         WHERE vault_id = $1 AND item_id = $2
         FOR UPDATE",
    )
    .bind(vault_id)
    .bind(&item_id)
    .fetch_optional(&mut *tx)
    .await?;

    let action = if let Some(row) = existing {
        let current_revision: i64 = row.get("revision");
        let current_server_seq: i64 = row.get("server_seq");
        if expected_revision != current_revision {
            return Err(ApiError::conflict(
                "item revision conflict",
                json!({
                    "currentRevision": current_revision,
                    "currentServerSeq": current_server_seq
                }),
            ));
        }

        sqlx::query(
            "UPDATE vault_items
             SET item_type = $3,
                 sealed_ciphertext = $4,
                 sealed_nonce = $5,
                 key_version = $6,
                 client_nonce = $7,
                 client_aad = $8,
                 key_epoch = $9,
                 revision = revision + 1,
                 server_seq = nextval('vault_item_seq'),
                 deleted = false,
                 updated_at = now()
             WHERE vault_id = $1 AND item_id = $2",
        )
        .bind(vault_id)
        .bind(&item_id)
        .bind(item_type)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .bind(sealed.key_version as i16)
        .bind(nonce)
        .bind(aad)
        .bind(key_epoch)
        .execute(&mut *tx)
        .await?;
        "item.update"
    } else {
        if expected_revision != 0 {
            return Err(ApiError::conflict(
                "item revision conflict",
                json!({ "currentRevision": 0, "currentServerSeq": 0 }),
            ));
        }
        let existing_items = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM vault_items
             WHERE vault_id = $1 AND deleted = false",
        )
        .bind(vault_id)
        .fetch_one(&mut *tx)
        .await?;
        if existing_items >= state.config.max_items_per_vault {
            return Err(ApiError::forbidden("item quota exceeded"));
        }

        sqlx::query(
            "INSERT INTO vault_items(
                vault_id, item_id, item_type, sealed_ciphertext, sealed_nonce, key_version,
                client_nonce, client_aad, key_epoch, revision
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1)",
        )
        .bind(vault_id)
        .bind(&item_id)
        .bind(item_type)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .bind(sealed.key_version as i16)
        .bind(nonce)
        .bind(aad)
        .bind(key_epoch)
        .execute(&mut *tx)
        .await?;
        "item.create"
    };

    store::write_audit(
        &mut tx,
        &auth.subject,
        action,
        Some(vault_id),
        Some(&item_id),
        json!({ "revision": expected_revision + 1 }),
    )
    .await?;

    let row = fetch_item_row(&mut tx, vault_id, &item_id).await?;
    let item = store::item_from_row(&row, &state.config.master_keys)?;
    tx.commit().await?;

    Ok(ok(item))
}

async fn get_item(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path((vault_id, item_id)): Path<(Uuid, String)>,
) -> Result<Json<ApiEnvelope<VaultItem>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let item_id = required_text(&item_id, "itemId", 128)?;
    let mut conn = state.pool.acquire().await?;
    if store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("vault not found"));
    }

    let row = sqlx::query(
        "SELECT vault_id, item_id, item_type, sealed_ciphertext, sealed_nonce, key_version,
                client_nonce, client_aad, revision, server_seq, key_epoch, deleted, created_at, updated_at
         FROM vault_items
         WHERE vault_id = $1 AND item_id = $2 AND deleted = false",
    )
    .bind(vault_id)
    .bind(item_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("item not found"))?;

    Ok(ok(store::item_from_row(&row, &state.config.master_keys)?))
}

async fn delete_item(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path((vault_id, item_id)): Path<(Uuid, String)>,
    Query(query): Query<DeleteItemQuery>,
) -> Result<Json<ApiEnvelope<VaultItem>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let item_id = required_text(&item_id, "itemId", 128)?.to_string();
    let mut tx = state.pool.begin().await?;
    let access = store::vault_access(&mut tx, &auth.subject, vault_id)
        .await?
        .ok_or_else(|| ApiError::not_found("vault not found"))?;
    if !access.can_write() {
        return Err(ApiError::forbidden("vault share is read-only"));
    }
    let existing = sqlx::query(
        "SELECT revision, server_seq, deleted FROM vault_items
         WHERE vault_id = $1 AND item_id = $2
         FOR UPDATE",
    )
    .bind(vault_id)
    .bind(&item_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("item not found"))?;

    let current_revision: i64 = existing.get("revision");
    let current_server_seq: i64 = existing.get("server_seq");
    let already_deleted: bool = existing.get("deleted");

    if let Some(expected_revision) = query.expected_revision {
        if expected_revision != current_revision {
            return Err(ApiError::conflict(
                "item revision conflict",
                json!({
                    "currentRevision": current_revision,
                    "currentServerSeq": current_server_seq
                }),
            ));
        }
    }

    if !already_deleted {
        sqlx::query(
            "UPDATE vault_items
             SET deleted = true,
                 item_type = 'deleted',
                 sealed_ciphertext = '',
                 sealed_nonce = '',
                 client_nonce = '',
                 client_aad = '',
                 revision = revision + 1,
                 server_seq = nextval('vault_item_seq'),
                 updated_at = now()
             WHERE vault_id = $1 AND item_id = $2",
        )
        .bind(vault_id)
        .bind(&item_id)
        .execute(&mut *tx)
        .await?;

        store::write_audit(
            &mut tx,
            &auth.subject,
            "item.delete",
            Some(vault_id),
            Some(&item_id),
            json!({ "revision": current_revision + 1 }),
        )
        .await?;
    }

    let row = fetch_item_row(&mut tx, vault_id, &item_id).await?;
    let item = store::item_from_row(&row, &state.config.master_keys)?;
    tx.commit().await?;

    Ok(ok(item))
}

async fn changes(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
    Query(query): Query<ChangesQuery>,
) -> Result<Json<ApiEnvelope<ChangePage>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let since = query.since.unwrap_or(0);
    if since < 0 {
        return Err(ApiError::bad_request("since must be >= 0"));
    }
    let limit = query
        .limit
        .unwrap_or(state.config.max_change_page)
        .clamp(1, state.config.max_change_page);

    let mut conn = state.pool.acquire().await?;
    if store::vault_access(&mut conn, &auth.subject, vault_id)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("vault not found"));
    }

    let rows = sqlx::query(
        "SELECT vault_id, item_id, item_type, sealed_ciphertext, sealed_nonce, key_version,
                client_nonce, client_aad, revision, server_seq, key_epoch, deleted, created_at, updated_at
         FROM vault_items
         WHERE vault_id = $1 AND server_seq > $2
         ORDER BY server_seq ASC
         LIMIT $3",
    )
    .bind(vault_id)
    .bind(since)
    .bind(limit + 1)
    .fetch_all(&mut *conn)
    .await?;

    let has_more = rows.len() as i64 > limit;
    let page_rows = if has_more {
        &rows[..limit as usize]
    } else {
        &rows[..]
    };

    let next_cursor = page_rows
        .last()
        .map(|row| row.get::<i64, _>("server_seq"))
        .unwrap_or(since);

    let changes = page_rows
        .iter()
        .map(|row| store::item_from_row(row, &state.config.master_keys))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ok(ChangePage {
        changes,
        next_cursor,
        has_more,
    }))
}

async fn fetch_item_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    vault_id: Uuid,
    item_id: &str,
) -> Result<sqlx::postgres::PgRow, ApiError> {
    sqlx::query(
        "SELECT vault_id, item_id, item_type, sealed_ciphertext, sealed_nonce, key_version,
                client_nonce, client_aad, revision, server_seq, key_epoch, deleted, created_at, updated_at
         FROM vault_items
         WHERE vault_id = $1 AND item_id = $2",
    )
    .bind(vault_id)
    .bind(item_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(ApiError::from)
}
