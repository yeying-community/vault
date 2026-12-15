use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;
use yeying_vault_core::CryptoError;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
    pub request_id: String,
}

impl ApiError {
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "FORBIDDEN", message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", message)
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "TOO_MANY_REQUESTS", message)
    }

    pub fn conflict(message: impl Into<String>, details: Value) -> Self {
        let mut error = Self::new(StatusCode::CONFLICT, "CONFLICT", message);
        error.details = Some(details);
        error
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", message)
    }

    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
            request_id: Uuid::new_v4().simple().to_string(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope {
    code: &'static str,
    message: String,
    request_id: String,
    data: Value,
    timestamp: i64,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(
                event = "VAULT_REQUEST_FAILED",
                schema_version = 1,
                service = "yeying-vault",
                operation = "vault_request",
                source = "service",
                outcome = "failed",
                error_code = self.code,
                retryable = false,
                http_status = self.status.as_u16(),
                request_id = %self.request_id,
                error_message = %self.message,
                "vault request failed"
            );
        }
        let mut response = (
            self.status,
            Json(ErrorEnvelope {
                code: self.code,
                message: self.message,
                request_id: self.request_id.clone(),
                data: self.details.unwrap_or(Value::Null),
                timestamp: Utc::now().timestamp_millis(),
            }),
        )
            .into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str(&self.request_id) {
            response.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-request-id"),
                value,
            );
        }
        response
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(
            event = "DB_QUERY",
            schema_version = 1,
            service = "yeying-vault",
            operation = "database_operation",
            source = "database",
            outcome = "failed",
            error_code = "db_query_failed",
            retryable = true,
            error = ?error,
            "database operation failed"
        );
        Self::internal("database operation failed")
    }
}

impl From<CryptoError> for ApiError {
    fn from(error: CryptoError) -> Self {
        tracing::error!(
            event = "VAULT_ENCRYPTION",
            schema_version = 1,
            service = "yeying-vault",
            operation = "server_envelope_encryption",
            source = "service",
            outcome = "failed",
            error_code = "vault_encryption_failed",
            retryable = false,
            error = ?error,
            "server envelope encryption failed"
        );
        Self::internal("server envelope encryption failed")
    }
}
