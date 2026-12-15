use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header::CONTENT_TYPE},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};

use crate::{AppState, OPENAPI_YAML};

const SERVICE_VERSION: &str = match option_env!("VAULT_RELEASE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health/live", get(health))
        .route("/health/ready", get(ready))
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/api/v1/public/openapi", get(openapi))
}

async fn openapi() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "application/yaml; charset=utf-8")],
        OPENAPI_YAML,
    )
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "yeying-vault",
        "version": SERVICE_VERSION
    }))
}

async fn ready(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .map_err(|error| {
            tracing::error!(
                event = "HEALTH_PROBE",
                schema_version = 1,
                service = "yeying-vault",
                operation = "readiness_check",
                source = "database",
                outcome = "failed",
                error_code = "db_query_failed",
                retryable = true,
                health_probe = true,
                error = ?error,
                "vault readiness database check failed"
            );
            StatusCode::SERVICE_UNAVAILABLE
        })?;

    Ok(Json(json!({
        "status": "ready",
        "service": "yeying-vault",
        "version": SERVICE_VERSION
    })))
}
