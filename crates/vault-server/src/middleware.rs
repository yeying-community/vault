use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method},
    middleware::Next,
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{AppState, MAX_REQUEST_BODY_BYTES, error::ApiError, routes::authenticate};

const DEVICE_ID_HEADER: &str = "x-vault-device-id";
const TIMESTAMP_HEADER: &str = "x-vault-timestamp";
const NONCE_HEADER: &str = "x-vault-nonce";
const SIGNATURE_HEADER: &str = "x-vault-signature";

pub async fn require_auth_and_device_proof(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let (mut parts, body) = request.into_parts();
    let body_bytes = to_bytes(body, MAX_REQUEST_BODY_BYTES)
        .await
        .map_err(|_| ApiError::bad_request("request body is too large"))?;
    let body_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(&body_bytes));
    let auth = authenticate(&state, &parts.headers).await?;
    if !state.rate_limiter.check(&auth.subject).await {
        return Err(ApiError::too_many_requests("request rate limit exceeded"));
    }

    let method = parts.method.clone();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| parts.uri.path().to_string());
    let has_proof = has_any_proof_header(&parts.headers);
    let is_device_bootstrap =
        method == Method::POST && parts.uri.path() == "/api/v1/public/devices";

    if state.config.require_device_proof {
        if is_device_bootstrap && !has_proof {
            let active_devices = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM vault_devices
                 WHERE subject = $1 AND revoked_at IS NULL",
            )
            .bind(&auth.subject)
            .fetch_one(&state.pool)
            .await?;
            if active_devices > 0 {
                return Err(ApiError::unauthorized(
                    "device proof is required to register additional devices",
                ));
            }
        } else {
            verify_device_proof(
                &state,
                &parts.headers,
                &auth.subject,
                method.as_str(),
                &path_and_query,
                &body_hash,
            )
            .await?;
        }
    } else if has_proof {
        verify_device_proof(
            &state,
            &parts.headers,
            &auth.subject,
            method.as_str(),
            &path_and_query,
            &body_hash,
        )
        .await?;
    }

    parts.extensions.insert(auth);
    Ok(next
        .run(Request::from_parts(parts, Body::from(body_bytes)))
        .await)
}

fn has_any_proof_header(headers: &HeaderMap) -> bool {
    [
        DEVICE_ID_HEADER,
        TIMESTAMP_HEADER,
        NONCE_HEADER,
        SIGNATURE_HEADER,
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

async fn verify_device_proof(
    state: &AppState,
    headers: &HeaderMap,
    subject: &str,
    method: &str,
    path_and_query: &str,
    body_hash: &str,
) -> Result<(), ApiError> {
    let device_id_raw = header(headers, DEVICE_ID_HEADER)
        .ok_or_else(|| ApiError::unauthorized("missing device id proof header"))?;
    let timestamp_raw = header(headers, TIMESTAMP_HEADER)
        .ok_or_else(|| ApiError::unauthorized("missing device timestamp proof header"))?;
    let nonce = header(headers, NONCE_HEADER)
        .ok_or_else(|| ApiError::unauthorized("missing device nonce proof header"))?;
    let signature_raw = header(headers, SIGNATURE_HEADER)
        .ok_or_else(|| ApiError::unauthorized("missing device signature proof header"))?;

    let device_id =
        Uuid::parse_str(device_id_raw).map_err(|_| ApiError::unauthorized("invalid device id"))?;
    let timestamp = timestamp_raw
        .parse::<i64>()
        .map_err(|_| ApiError::unauthorized("invalid device timestamp"))?;
    let now = Utc::now().timestamp();
    if (now - timestamp).abs() > state.config.device_proof_skew_seconds {
        return Err(ApiError::unauthorized(
            "device proof timestamp is outside allowed skew",
        ));
    }
    if nonce.len() < 16 || nonce.len() > 128 {
        return Err(ApiError::unauthorized(
            "device proof nonce length is invalid",
        ));
    }

    let device = sqlx::query_as::<_, (String, String)>(
        "SELECT public_key, public_key_algorithm
         FROM vault_devices
         WHERE device_id = $1 AND subject = $2 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(subject)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::unauthorized("device is not registered for this subject"))?;

    if device.1 != "ed25519" {
        return Err(ApiError::unauthorized(
            "unsupported device public key algorithm",
        ));
    }

    let public_key_bytes = URL_SAFE_NO_PAD
        .decode(device.0.trim())
        .map_err(|_| ApiError::unauthorized("invalid device public key encoding"))?;
    let public_key_bytes: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|_| ApiError::unauthorized("invalid device public key length"))?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
        .map_err(|_| ApiError::unauthorized("invalid device public key"))?;

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature_raw)
        .map_err(|_| ApiError::unauthorized("invalid device signature encoding"))?;
    let signature_bytes: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| ApiError::unauthorized("invalid device signature length"))?;
    let signature = Signature::from_bytes(&signature_bytes);

    let canonical = format!("{method}\n{path_and_query}\n{timestamp}\n{nonce}\n{body_hash}");
    verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|_| ApiError::unauthorized("invalid device signature"))?;

    let nonce_inserted = sqlx::query(
        "INSERT INTO vault_device_nonces(device_id, nonce, expires_at)
         VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (device_id, nonce) DO NOTHING",
    )
    .bind(device_id)
    .bind(nonce)
    .bind(state.config.device_proof_skew_seconds)
    .execute(&state.pool)
    .await?
    .rows_affected();

    if nonce_inserted == 0 {
        return Err(ApiError::unauthorized(
            "device proof nonce has already been used",
        ));
    }

    sqlx::query("UPDATE vault_devices SET last_seen_at = now() WHERE device_id = $1")
        .bind(device_id)
        .execute(&state.pool)
        .await?;
    sqlx::query("DELETE FROM vault_device_nonces WHERE expires_at < now() - interval '1 hour'")
        .execute(&state.pool)
        .await?;

    Ok(())
}
