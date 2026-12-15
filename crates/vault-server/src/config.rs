use std::{collections::BTreeMap, env, net::SocketAddr, time::Duration};

use anyhow::{Context, bail};
use yeying_vault_core::{MasterKey, MasterKeyRing};

#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub jwt_secret: String,
    pub jwks_url: Option<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_audience: Option<String>,
    pub master_keys: MasterKeyRing,
    pub key_source: String,
    pub max_change_page: i64,
    pub require_device_proof: bool,
    pub device_proof_skew_seconds: i64,
    pub rate_limit_per_minute: u32,
    pub rate_limit_burst: u32,
    pub max_vaults_per_subject: i64,
    pub max_items_per_vault: i64,
}

impl Config {
    pub async fn from_env() -> anyhow::Result<Self> {
        let bind_addr = env::var("VAULT_BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8200".to_string())
            .parse()
            .context("VAULT_BIND_ADDR must be a valid socket address")?;

        let database_url = required("DATABASE_URL")?;
        let jwks_url = optional("VAULT_JWKS_URL");
        let jwt_secret = if jwks_url.is_some() {
            optional("VAULT_JWT_SECRET").unwrap_or_default()
        } else {
            secret("VAULT_JWT_SECRET", "VAULT_JWT_SECRET_FILE")?
        };
        if !jwt_secret.is_empty() && jwt_secret.len() < 32 {
            bail!("VAULT_JWT_SECRET must contain at least 32 characters");
        }
        if jwks_url.is_none() && jwt_secret.is_empty() {
            bail!("VAULT_JWKS_URL or VAULT_JWT_SECRET is required");
        }

        let (master_keys, key_source) = load_master_keys().await?;

        let jwt_issuer = optional("VAULT_JWT_ISSUER");
        let jwt_audience = optional("VAULT_JWT_AUDIENCE");
        let max_change_page = optional("VAULT_MAX_CHANGE_PAGE")
            .map(|value| value.parse::<i64>())
            .transpose()
            .context("VAULT_MAX_CHANGE_PAGE must be an integer")?
            .unwrap_or(500)
            .clamp(1, 5_000);

        let require_device_proof = optional("VAULT_REQUIRE_DEVICE_PROOF")
            .map(|value| match value.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" => Ok(false),
                _ => bail!("VAULT_REQUIRE_DEVICE_PROOF must be true or false"),
            })
            .transpose()?
            .unwrap_or(false);
        let device_proof_skew_seconds = optional("VAULT_DEVICE_PROOF_SKEW_SECONDS")
            .map(|value| value.parse::<i64>())
            .transpose()
            .context("VAULT_DEVICE_PROOF_SKEW_SECONDS must be an integer")?
            .unwrap_or(300)
            .clamp(1, 3_600);
        let rate_limit_per_minute = optional("VAULT_RATE_LIMIT_PER_MINUTE")
            .map(|value| value.parse::<u32>())
            .transpose()
            .context("VAULT_RATE_LIMIT_PER_MINUTE must be an integer")?
            .unwrap_or(600);
        let rate_limit_burst = optional("VAULT_RATE_LIMIT_BURST")
            .map(|value| value.parse::<u32>())
            .transpose()
            .context("VAULT_RATE_LIMIT_BURST must be an integer")?
            .unwrap_or(60)
            .max(1);
        let max_vaults_per_subject = optional("VAULT_MAX_VAULTS_PER_SUBJECT")
            .map(|value| value.parse::<i64>())
            .transpose()
            .context("VAULT_MAX_VAULTS_PER_SUBJECT must be an integer")?
            .unwrap_or(100)
            .max(1);
        let max_items_per_vault = optional("VAULT_MAX_ITEMS_PER_VAULT")
            .map(|value| value.parse::<i64>())
            .transpose()
            .context("VAULT_MAX_ITEMS_PER_VAULT must be an integer")?
            .unwrap_or(10_000)
            .max(1);

        Ok(Self {
            bind_addr,
            database_url,
            jwt_secret,
            jwks_url,
            jwt_issuer,
            jwt_audience,
            master_keys,
            key_source,
            max_change_page,
            require_device_proof,
            device_proof_skew_seconds,
            rate_limit_per_minute,
            rate_limit_burst,
            max_vaults_per_subject,
            max_items_per_vault,
        })
    }
}

async fn load_master_keys() -> anyhow::Result<(MasterKeyRing, String)> {
    if let Some(url) = optional("VAULT_KMS_URL") {
        let token = optional_secret("VAULT_KMS_TOKEN", "VAULT_KMS_TOKEN_FILE")?;
        let key_id = optional("VAULT_KMS_KEY_ID");
        let timeout_seconds = optional("VAULT_KMS_TIMEOUT_SECONDS")
            .map(|value| value.parse::<u64>())
            .transpose()
            .context("VAULT_KMS_TIMEOUT_SECONDS must be an integer")?
            .unwrap_or(5)
            .clamp(1, 60);
        let tls = crate::kms::KmsTlsConfig {
            ca_file: optional("VAULT_KMS_CA_FILE"),
            client_cert_file: optional("VAULT_KMS_CLIENT_CERT_FILE"),
            client_key_file: optional("VAULT_KMS_CLIENT_KEY_FILE"),
        };
        let ring = crate::kms::fetch_key_ring(
            &url,
            token.as_deref(),
            key_id.as_deref(),
            Duration::from_secs(timeout_seconds),
            &tls,
        )
        .await
        .context("failed to load key ring from KMS/HSM gateway")?;
        return Ok((ring, "http-kms".to_string()));
    }

    parse_local_master_keys()
}

fn parse_local_master_keys() -> anyhow::Result<(MasterKeyRing, String)> {
    let active_version = optional("VAULT_ACTIVE_MASTER_KEY_VERSION")
        .map(|value| value.parse::<u8>())
        .transpose()
        .context("VAULT_ACTIVE_MASTER_KEY_VERSION must be an integer between 1 and 255")?;

    if let Some(raw) = optional_secret("VAULT_MASTER_KEYS", "VAULT_MASTER_KEYS_FILE")? {
        let values: BTreeMap<String, String> =
            serde_json::from_str(&raw).context("VAULT_MASTER_KEYS must be a JSON object")?;
        let entries = values
            .into_iter()
            .map(|(version, encoded)| {
                let version = version
                    .parse::<u8>()
                    .with_context(|| format!("invalid master key version {version}"))?;
                if version == 0 {
                    bail!("master key version must be between 1 and 255");
                }
                Ok((version, encoded))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let ring = MasterKeyRing::from_base64_entries(entries, active_version)
            .context("VAULT_MASTER_KEYS contains an invalid envelope key")?;
        return Ok((ring, "local-multi".to_string()));
    }

    let raw = secret("VAULT_MASTER_KEY", "VAULT_MASTER_KEY_FILE")?;
    let key = MasterKey::from_base64(&raw)
        .context("VAULT_MASTER_KEY must be URL-safe base64 for exactly 32 bytes")?;
    let version = active_version.unwrap_or(1);
    if version == 0 {
        bail!("master key version must be between 1 and 255");
    }
    let mut keys = BTreeMap::new();
    keys.insert(version, key);
    let ring = MasterKeyRing::from_keys(keys, Some(version))
        .context("VAULT_MASTER_KEY could not be loaded")?;
    Ok((ring, "local-single".to_string()))
}

fn optional_secret(name: &str, file_name: &str) -> anyhow::Result<Option<String>> {
    if let Ok(value) = env::var(name) {
        let value = value.trim().to_string();
        if !value.is_empty() {
            return Ok(Some(value));
        }
    }

    if let Ok(file) = env::var(file_name) {
        let file = file.trim();
        if file.is_empty() {
            bail!("{file_name} is empty");
        }
        return crate::file_security::read_sensitive_file(file, file_name).map(Some);
    }

    Ok(None)
}

fn required(name: &str) -> anyhow::Result<String> {
    let value = env::var(name).unwrap_or_default().trim().to_string();
    if value.is_empty() {
        bail!("{name} is required");
    }
    Ok(value)
}

fn optional(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn secret(name: &str, file_name: &str) -> anyhow::Result<String> {
    if let Ok(value) = env::var(name) {
        let value = value.trim().to_string();
        if !value.is_empty() {
            return Ok(value);
        }
    }

    if let Ok(file) = env::var(file_name) {
        let file = file.trim();
        if file.is_empty() {
            bail!("{file_name} is empty");
        }
        return crate::file_security::read_sensitive_file(file, file_name);
    }

    bail!("{name} or {file_name} is required")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_empty_is_none() {
        unsafe {
            env::remove_var("VAULT_JWT_ISSUER");
        }
        assert!(optional("VAULT_JWT_ISSUER").is_none());
    }
}
