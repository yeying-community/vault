pub mod devices;
pub mod export;
pub mod health;
pub mod items;
pub mod key_rotation;
pub mod recovery;
pub mod shares;
pub mod vaults;

use axum::http::{HeaderMap, header::AUTHORIZATION};

use crate::{AppState, auth::AuthSubject, error::ApiError};

pub const SCOPE_READ: &str = "vault.read";
pub const SCOPE_WRITE: &str = "vault.write";

pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<AuthSubject, ApiError> {
    let token = bearer_token(headers)?;
    state
        .verifier
        .verify(token)
        .await
        .map_err(|error| ApiError::unauthorized(error.to_string()))
}

pub fn require_scope(subject: &AuthSubject, scope: &str) -> Result<(), ApiError> {
    if subject.allows(scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "token scope does not allow {scope}"
        )))
    }
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::unauthorized("missing Authorization header"))?;

    let token = raw
        .split_once(' ')
        .map(|(scheme, token)| {
            if scheme.eq_ignore_ascii_case("bearer") {
                token.trim()
            } else {
                ""
            }
        })
        .unwrap_or(raw);

    if token.is_empty() {
        return Err(ApiError::unauthorized("invalid Authorization header"));
    }
    Ok(token)
}

pub fn required_text<'a>(value: &'a str, field: &str, max_len: usize) -> Result<&'a str, ApiError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ApiError::bad_request(format!("{field} is required")));
    }
    if value.len() > max_len {
        return Err(ApiError::bad_request(format!(
            "{field} must be at most {max_len} bytes"
        )));
    }
    Ok(value)
}

pub fn optional_text<'a>(value: &'a str, field: &str, max_len: usize) -> Result<&'a str, ApiError> {
    if value.len() > max_len {
        return Err(ApiError::bad_request(format!(
            "{field} must be at most {max_len} bytes"
        )));
    }
    Ok(value)
}
