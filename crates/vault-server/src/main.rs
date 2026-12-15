use std::{env, fs, time::Duration};

use anyhow::Context;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing::Level;
use tracing_appender::{non_blocking, non_blocking::WorkerGuard, rolling};
use tracing_subscriber::{
    EnvFilter, Layer, filter::filter_fn, layer::SubscriberExt, util::SubscriberInitExt,
};
use yeying_vault_core::MasterKey;
use yeying_vault_server::{AppState, build_router, config::Config, rewrap::rewrap_all};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    match env::args().nth(1).as_deref() {
        Some("generate-master-key") => {
            println!("{}", MasterKey::generate().to_base64());
            Ok(())
        }
        Some("generate-keyring") => {
            let version = env::args()
                .nth(2)
                .unwrap_or_else(|| "1".to_string())
                .parse::<u8>()
                .context("key version must be between 1 and 255")?;
            if version == 0 {
                anyhow::bail!("key version must be between 1 and 255");
            }
            println!(
                "{{\"{version}\":\"{}\"}}",
                MasterKey::generate().to_base64()
            );
            Ok(())
        }
        Some("rewrap-keys") => {
            let _guards = init_tracing();
            rewrap_keys().await
        }
        _ => {
            let _guards = init_tracing();
            serve().await
        }
    }
}

fn init_tracing() -> Vec<WorkerGuard> {
    let log_dir = env::var("VAULT_LOG_DIR").unwrap_or_else(|_| "logs".to_string());
    let _ = fs::create_dir_all(&log_dir);
    let (api_writer, api_guard) = non_blocking(rolling::daily(&log_dir, "api.log"));
    let (service_writer, service_guard) = non_blocking(rolling::daily(&log_dir, "vault.log"));
    let (error_writer, error_guard) = non_blocking(rolling::daily(&log_dir, "error.log"));
    let (audit_writer, audit_guard) = non_blocking(rolling::daily(&log_dir, "audit.log"));
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(api_writer)
                .with_filter(filter_fn(|meta| meta.target().starts_with("vault_api"))),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(audit_writer)
                .with_filter(filter_fn(|meta| meta.target().starts_with("vault_audit"))),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(error_writer)
                .with_filter(filter_fn(|meta| meta.level() == &Level::ERROR)),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(service_writer)
                .with_filter(filter_fn(|meta| {
                    !meta.target().starts_with("vault_api")
                        && !meta.target().starts_with("vault_audit")
                        && meta.level() != &Level::ERROR
                })),
        )
        .init();

    vec![api_guard, service_guard, error_guard, audit_guard]
}

async fn connect(config: &Config) -> anyhow::Result<sqlx::PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .context("failed to run vault migrations")?;
    Ok(pool)
}

async fn rewrap_keys() -> anyhow::Result<()> {
    let config = Config::from_env()
        .await
        .context("invalid vault configuration")?;
    let batch_size = env::var("VAULT_REWRAP_BATCH_SIZE")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(500)
        .clamp(1, 10_000);
    let pool = connect(&config).await?;
    tracing::info!(
        service = "yeying-vault",
        key_source = %config.key_source,
        active_version = config.master_keys.active_version(),
        batch_size,
        "starting vault master-key rewrap"
    );
    let stats = rewrap_all(&pool, &config.master_keys, batch_size).await?;
    tracing::info!(
        active_version = config.master_keys.active_version(),
        vaults = stats.vaults,
        items = stats.items,
        shares = stats.shares,
        recoveries = stats.recoveries,
        total = stats.total(),
        "vault master-key rewrap completed"
    );
    Ok(())
}

async fn serve() -> anyhow::Result<()> {
    let config = Config::from_env()
        .await
        .context("invalid vault configuration")?;
    let pool = connect(&config).await?;

    tracing::info!(
        service = "yeying-vault",
        key_source = %config.key_source,
        active_key_version = config.master_keys.active_version(),
        "vault master key ring loaded"
    );
    let bind_addr = config.bind_addr;
    let state = AppState::new(pool, config);
    let app = build_router(state);
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    tracing::info!(service = "yeying-vault", %bind_addr, "yeying vault listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("vault server failed")?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
