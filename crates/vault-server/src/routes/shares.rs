use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use yeying_vault_core::VaultShare;

use crate::{
    AppState,
    auth::AuthSubject,
    error::ApiError,
    response::{ApiEnvelope, ok},
    store,
};

use super::{SCOPE_READ, SCOPE_WRITE, optional_text, require_scope, required_text};

const SHARE_COLUMNS: &str =
    "share_id, vault_id, owner_subject, recipient_subject, permission, status,
     sealed_envelope, envelope_nonce, envelope_key_version,
     client_envelope_nonce, client_envelope_aad,
     key_epoch, created_at, updated_at, accepted_at, revoked_at";

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/public/vaults/{vaultId}/shares",
            get(list_vault_shares).post(create_share),
        )
        .route(
            "/api/v1/public/vaults/{vaultId}/shares/{shareId}",
            axum::routing::delete(revoke_share),
        )
        .route("/api/v1/public/shares", get(list_received_shares))
        .route("/api/v1/public/shares/{shareId}", get(get_share))
        .route(
            "/api/v1/public/shares/{shareId}/acceptances",
            post(accept_share),
        )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateShareRequest {
    recipient_subject: String,
    permission: String,
    envelope_ciphertext: String,
    envelope_nonce: String,
    #[serde(default)]
    envelope_aad: String,
}

async fn create_share(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
    Json(request): Json<CreateShareRequest>,
) -> Result<Json<ApiEnvelope<VaultShare>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let recipient_subject =
        required_text(&request.recipient_subject, "recipientSubject", 128)?.to_string();
    if recipient_subject == auth.subject {
        return Err(ApiError::bad_request("cannot share a vault with yourself"));
    }
    let permission = required_text(&request.permission, "permission", 16)?.to_lowercase();
    if permission != "read" && permission != "write" {
        return Err(ApiError::bad_request("permission must be read or write"));
    }
    let envelope_ciphertext = required_text(
        &request.envelope_ciphertext,
        "envelopeCiphertext",
        2 * 1024 * 1024,
    )?;
    let envelope_nonce = required_text(&request.envelope_nonce, "envelopeNonce", 512)?;
    let envelope_aad = optional_text(&request.envelope_aad, "envelopeAad", 8_192)?;

    let share_id = Uuid::new_v4();
    let seal_aad = store::share_aad(share_id);
    let sealed = state
        .config
        .master_keys
        .seal(envelope_ciphertext.as_bytes(), seal_aad.as_bytes())?;

    let mut conn = state.pool.acquire().await?;
    if !store::owns_vault(&mut conn, &auth.subject, vault_id).await? {
        return Err(ApiError::not_found("vault not found"));
    }
    if !store::account_exists(&mut conn, &recipient_subject).await? {
        return Err(ApiError::not_found("recipient account not found"));
    }
    let key_epoch =
        sqlx::query_scalar::<_, i64>("SELECT key_epoch FROM vaults WHERE vault_id = $1")
            .bind(vault_id)
            .fetch_one(&mut *conn)
            .await?;

    let inserted = sqlx::query(
        "INSERT INTO vault_shares(
            share_id, vault_id, owner_subject, recipient_subject, permission, status,
            sealed_envelope, envelope_nonce, envelope_key_version,
            client_envelope_nonce, client_envelope_aad, key_epoch
         )
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, $9, $10, $11)
         ON CONFLICT (vault_id, recipient_subject) DO NOTHING",
    )
    .bind(share_id)
    .bind(vault_id)
    .bind(&auth.subject)
    .bind(&recipient_subject)
    .bind(&permission)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(sealed.key_version as i16)
    .bind(envelope_nonce)
    .bind(envelope_aad)
    .bind(key_epoch)
    .execute(&mut *conn)
    .await?;

    if inserted.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "share already exists for this recipient",
            json!({ "vaultId": vault_id, "recipientSubject": recipient_subject }),
        ));
    }

    store::write_audit(
        &mut conn,
        &auth.subject,
        "share.create",
        Some(vault_id),
        None,
        json!({ "shareId": share_id, "recipientSubject": recipient_subject, "permission": permission }),
    )
    .await?;

    let row = fetch_share_row(&mut conn, share_id).await?;
    Ok(ok(store::share_from_row(&row, &state.config.master_keys)?))
}

async fn list_vault_shares(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(vault_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<Vec<VaultShare>>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    if !store::owns_vault(&mut conn, &auth.subject, vault_id).await? {
        return Err(ApiError::not_found("vault not found"));
    }

    let rows = sqlx::query(&format!(
        "SELECT {SHARE_COLUMNS} FROM vault_shares WHERE vault_id = $1 ORDER BY created_at DESC"
    ))
    .bind(vault_id)
    .fetch_all(&mut *conn)
    .await?;

    let shares = rows
        .iter()
        .map(|row| store::share_from_row(row, &state.config.master_keys))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ok(shares))
}

async fn list_received_shares(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
) -> Result<Json<ApiEnvelope<Vec<VaultShare>>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(&format!(
        "SELECT {SHARE_COLUMNS}
         FROM vault_shares
         WHERE recipient_subject = $1 AND status <> 'revoked'
         ORDER BY created_at DESC"
    ))
    .bind(&auth.subject)
    .fetch_all(&mut *conn)
    .await?;

    let shares = rows
        .iter()
        .map(|row| store::share_from_row(row, &state.config.master_keys))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ok(shares))
}

async fn get_share(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(share_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<VaultShare>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let row = sqlx::query(&format!(
        "SELECT {SHARE_COLUMNS}
         FROM vault_shares
         WHERE share_id = $1
           AND (recipient_subject = $2 OR owner_subject = $2)
           AND status <> 'revoked'"
    ))
    .bind(share_id)
    .bind(&auth.subject)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| ApiError::not_found("share not found"))?;

    Ok(ok(store::share_from_row(&row, &state.config.master_keys)?))
}

async fn accept_share(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(share_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<VaultShare>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let mut conn = state.pool.acquire().await?;
    let affected = sqlx::query(
        "UPDATE vault_shares
         SET status = 'active',
             accepted_at = COALESCE(accepted_at, now()),
             updated_at = now()
         WHERE share_id = $1
           AND recipient_subject = $2
           AND status IN ('pending', 'active')
           AND revoked_at IS NULL",
    )
    .bind(share_id)
    .bind(&auth.subject)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::not_found("share not found"));
    }

    store::write_audit(
        &mut conn,
        &auth.subject,
        "share.accept",
        None,
        None,
        json!({ "shareId": share_id }),
    )
    .await?;

    let row = fetch_share_row(&mut conn, share_id).await?;
    Ok(ok(store::share_from_row(&row, &state.config.master_keys)?))
}

async fn revoke_share(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path((vault_id, share_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ApiEnvelope<VaultShare>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let mut conn = state.pool.acquire().await?;
    let affected = sqlx::query(
        "UPDATE vault_shares
         SET status = 'revoked',
             revoked_at = COALESCE(revoked_at, now()),
             updated_at = now()
         WHERE share_id = $1
           AND vault_id = $2
           AND owner_subject = $3
           AND status <> 'revoked'",
    )
    .bind(share_id)
    .bind(vault_id)
    .bind(&auth.subject)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::not_found("share not found"));
    }

    store::write_audit(
        &mut conn,
        &auth.subject,
        "share.revoke",
        Some(vault_id),
        None,
        json!({ "shareId": share_id }),
    )
    .await?;

    let row = fetch_share_row(&mut conn, share_id).await?;
    Ok(ok(store::share_from_row(&row, &state.config.master_keys)?))
}

async fn fetch_share_row(
    conn: &mut sqlx::PgConnection,
    share_id: Uuid,
) -> Result<sqlx::postgres::PgRow, ApiError> {
    sqlx::query(&format!(
        "SELECT {SHARE_COLUMNS} FROM vault_shares WHERE share_id = $1"
    ))
    .bind(share_id)
    .fetch_one(conn)
    .await
    .map_err(ApiError::from)
}
