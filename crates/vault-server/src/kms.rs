use std::{collections::BTreeMap, fs, time::Duration};

use anyhow::{Context, bail};
use reqwest::{Certificate, Client, Identity};
use serde::Deserialize;
use serde_json::json;
use yeying_vault_core::MasterKeyRing;

#[derive(Debug, Clone, Default)]
pub struct KmsTlsConfig {
    pub ca_file: Option<String>,
    pub client_cert_file: Option<String>,
    pub client_key_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KmsKeyRingResponse {
    active_version: u8,
    keys: BTreeMap<String, String>,
}

/// Fetch an unwrapped key ring from an HTTP KMS/HSM gateway.
///
/// The gateway is expected to return:
///
/// ```json
/// {
///   "activeVersion": 2,
///   "keys": {
///     "1": "base64-32-byte-key",
///     "2": "base64-32-byte-key"
///   }
/// }
/// ```
///
/// The plaintext key material is kept only in process memory and is never
/// logged. Production gateways should be reached over TLS or a local trusted
/// sidecar channel.
pub async fn fetch_key_ring(
    url: &str,
    token: Option<&str>,
    key_id: Option<&str>,
    timeout: Duration,
    tls: &KmsTlsConfig,
) -> anyhow::Result<MasterKeyRing> {
    let mut builder = Client::builder().timeout(timeout);
    if let Some(ca_file) = &tls.ca_file {
        let pem = fs::read(ca_file)
            .with_context(|| format!("failed to read VAULT_KMS_CA_FILE {ca_file}"))?;
        let certificate = Certificate::from_pem(&pem).context("invalid VAULT_KMS_CA_FILE PEM")?;
        builder = builder.add_root_certificate(certificate);
    }
    match (&tls.client_cert_file, &tls.client_key_file) {
        (Some(cert_file), Some(key_file)) => {
            let mut pem = fs::read(cert_file).with_context(|| {
                format!("failed to read VAULT_KMS_CLIENT_CERT_FILE {cert_file}")
            })?;
            pem.extend(
                fs::read(key_file).with_context(|| {
                    format!("failed to read VAULT_KMS_CLIENT_KEY_FILE {key_file}")
                })?,
            );
            let identity =
                Identity::from_pem(&pem).context("invalid KMS client certificate/key PEM")?;
            builder = builder.identity(identity);
        }
        (None, None) => {}
        _ => bail!("VAULT_KMS_CLIENT_CERT_FILE and VAULT_KMS_CLIENT_KEY_FILE must be set together"),
    }
    let client = builder.build().context("failed to build KMS HTTP client")?;
    let mut request = client.post(url).json(&json!({ "keyId": key_id }));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .context("failed to call KMS key ring endpoint")?;
    if !response.status().is_success() {
        bail!("KMS key ring endpoint returned HTTP {}", response.status());
    }
    let body: KmsKeyRingResponse = response
        .json()
        .await
        .context("invalid KMS key ring response")?;
    let entries = body
        .keys
        .into_iter()
        .map(|(version, encoded)| {
            let version = version
                .parse::<u8>()
                .with_context(|| format!("invalid KMS key version {version}"))?;
            Ok((version, encoded))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    MasterKeyRing::from_base64_entries(entries, Some(body.active_version))
        .context("KMS returned an invalid key ring")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const TEST_KEY_2: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    use axum::{Json, Router, routing::post};
    use serde_json::json;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fetches_key_ring_from_http_gateway() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/internal/kms/keys:unwrap",
                post(|| async {
                    Json(json!({
                        "activeVersion": 2,
                        "keys": {
                            "1": TEST_KEY_1,
                            "2": TEST_KEY_2
                        }
                    }))
                }),
            );
            axum::serve(listener, app).await.unwrap();
        });

        let ring = fetch_key_ring(
            &format!("http://{addr}/api/v1/internal/kms/keys:unwrap"),
            Some("test-token"),
            Some("test-key"),
            Duration::from_secs(3),
            &KmsTlsConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(ring.active_version(), 2);
        let sealed = ring.seal(b"value", b"aad").unwrap();
        assert_eq!(sealed.key_version, 2);
        assert_eq!(ring.open(&sealed, b"aad").unwrap(), b"value");
    }

    #[tokio::test]
    async fn rejects_non_success_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new().route(
                "/api/v1/internal/kms/keys:unwrap",
                post(|| async { (axum::http::StatusCode::BAD_GATEWAY, "nope") }),
            );
            axum::serve(listener, app).await.unwrap();
        });

        let result = fetch_key_ring(
            &format!("http://{addr}/api/v1/internal/kms/keys:unwrap"),
            None,
            None,
            Duration::from_secs(3),
            &KmsTlsConfig::default(),
        )
        .await;
        assert!(result.is_err());
    }
}
