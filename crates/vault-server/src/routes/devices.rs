use axum::{
    Json, Router,
    extract::{Extension, Path, State},
    routing::{delete, get},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use yeying_vault_core::Device;

use crate::{
    AppState,
    auth::AuthSubject,
    error::ApiError,
    response::{ApiEnvelope, ok},
    store,
};

use super::{SCOPE_READ, SCOPE_WRITE, require_scope, required_text};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/public/devices",
            get(list_devices).post(create_device),
        )
        .route("/api/v1/public/devices/{deviceId}", delete(revoke_device))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDeviceRequest {
    name: String,
    platform: String,
    public_key: String,
    #[serde(default)]
    public_key_algorithm: Option<String>,
}

async fn list_devices(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
) -> Result<Json<ApiEnvelope<Vec<Device>>>, ApiError> {
    require_scope(&auth, SCOPE_READ)?;

    let mut conn = state.pool.acquire().await?;
    let rows = sqlx::query(
        "SELECT device_id, subject, name, platform, public_key, public_key_algorithm,
                created_at, last_seen_at, revoked_at
         FROM vault_devices
         WHERE subject = $1
         ORDER BY created_at DESC",
    )
    .bind(&auth.subject)
    .fetch_all(&mut *conn)
    .await?;

    let devices = rows.iter().map(store::device_from_row).collect();
    Ok(ok(devices))
}

async fn create_device(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Json(request): Json<CreateDeviceRequest>,
) -> Result<Json<ApiEnvelope<Device>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let name = required_text(&request.name, "name", 128)?;
    let platform = required_text(&request.platform, "platform", 64)?;
    let public_key = required_text(&request.public_key, "publicKey", 16_384)?;
    let public_key_algorithm = request
        .public_key_algorithm
        .as_deref()
        .unwrap_or("ed25519")
        .trim()
        .to_ascii_lowercase();
    if public_key_algorithm != "ed25519" {
        return Err(ApiError::bad_request("publicKeyAlgorithm must be ed25519"));
    }
    let decoded_key = URL_SAFE_NO_PAD
        .decode(public_key)
        .map_err(|_| ApiError::bad_request("publicKey must be URL-safe base64"))?;
    if decoded_key.len() != 32 {
        return Err(ApiError::bad_request(
            "publicKey must decode to exactly 32 bytes",
        ));
    }

    let mut conn = state.pool.acquire().await?;
    store::ensure_account(&mut conn, &auth.subject).await?;

    let row = sqlx::query(
        "INSERT INTO vault_devices(
            device_id, subject, name, platform, public_key, public_key_algorithm, last_seen_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, now())
         RETURNING device_id, subject, name, platform, public_key, public_key_algorithm,
                   created_at, last_seen_at, revoked_at",
    )
    .bind(Uuid::new_v4())
    .bind(&auth.subject)
    .bind(name)
    .bind(platform)
    .bind(public_key)
    .bind(&public_key_algorithm)
    .fetch_one(&mut *conn)
    .await?;

    store::write_audit(
        &mut conn,
        &auth.subject,
        "device.create",
        None,
        None,
        json!({ "deviceId": row.get::<Uuid, _>("device_id") }),
    )
    .await?;

    Ok(ok(store::device_from_row(&row)))
}

async fn revoke_device(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthSubject>,
    Path(device_id): Path<Uuid>,
) -> Result<Json<ApiEnvelope<serde_json::Value>>, ApiError> {
    require_scope(&auth, SCOPE_WRITE)?;

    let mut conn = state.pool.acquire().await?;
    let revoked_at = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "UPDATE vault_devices
         SET revoked_at = COALESCE(revoked_at, now())
         WHERE device_id = $1 AND subject = $2
         RETURNING revoked_at",
    )
    .bind(device_id)
    .bind(&auth.subject)
    .fetch_optional(&mut *conn)
    .await?
    .flatten()
    .ok_or_else(|| ApiError::not_found("device not found"))?;

    store::write_audit(
        &mut conn,
        &auth.subject,
        "device.revoke",
        None,
        None,
        json!({ "deviceId": device_id }),
    )
    .await?;

    Ok(ok(json!({
        "deviceId": device_id,
        "revokedAt": revoked_at
    })))
}
