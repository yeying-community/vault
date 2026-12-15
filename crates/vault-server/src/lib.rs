pub mod access_log;
pub mod auth;
pub mod config;
pub mod error;
pub mod file_security;
pub mod kms;
pub mod middleware;
pub mod rate_limit;
pub mod response;
pub mod rewrap;
pub mod routes;
pub mod store;

use std::sync::Arc;

use axum::{Router, extract::DefaultBodyLimit};
use sqlx::PgPool;

use crate::{auth::TokenVerifier, config::Config, rate_limit::RateLimiter};

pub const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const OPENAPI_YAML: &str = include_str!("../../../openapi.yaml");

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub verifier: Arc<TokenVerifier>,
    pub rate_limiter: Arc<RateLimiter>,
}

impl AppState {
    pub fn new(pool: PgPool, config: Config) -> Self {
        let verifier = Arc::new(match config.jwks_url.clone() {
            Some(jwks_url) => TokenVerifier::new_jwks(
                jwks_url,
                config.jwt_issuer.clone(),
                config.jwt_audience.clone(),
            ),
            None => TokenVerifier::new_hs256(
                config.jwt_secret.clone(),
                config.jwt_issuer.clone(),
                config.jwt_audience.clone(),
            ),
        });
        let rate_limiter = Arc::new(RateLimiter::new(
            config.rate_limit_per_minute,
            config.rate_limit_burst,
        ));
        Self {
            pool,
            config: Arc::new(config),
            verifier,
            rate_limiter,
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .merge(routes::devices::router())
        .merge(routes::vaults::router())
        .merge(routes::items::router())
        .merge(routes::export::router())
        .merge(routes::key_rotation::router())
        .merge(routes::shares::router())
        .merge(routes::recovery::router())
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::require_auth_and_device_proof,
        ));

    Router::new()
        .merge(routes::health::router())
        .merge(protected)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(axum::middleware::from_fn(access_log::access_log))
        .with_state(state)
}
