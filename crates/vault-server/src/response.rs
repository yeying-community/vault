use axum::Json;
use chrono::Utc;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ApiEnvelope<T> {
    pub code: &'static str,
    pub message: &'static str,
    pub data: T,
    pub timestamp: i64,
}

pub fn ok<T: Serialize>(data: T) -> Json<ApiEnvelope<T>> {
    Json(ApiEnvelope {
        code: "OK",
        message: "ok",
        data,
        timestamp: Utc::now().timestamp_millis(),
    })
}
