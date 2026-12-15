use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use jsonwebtoken::{EncodingKey, Header, encode};
use rand_core::OsRng;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;
use yeying_vault_core::MasterKeyRing;
use yeying_vault_server::{AppState, build_router, config::Config, rewrap::rewrap_all};

const JWT_SECRET: &str = "01234567890123456789012345678901";
const TEST_KEY_V1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TEST_KEY_V2: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

#[derive(Serialize)]
struct TestClaims {
    address: String,
    typ: &'static str,
    exp: usize,
}

fn token(address: &str) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as usize
        + 3_600;
    encode(
        &Header::default(),
        &TestClaims {
            address: address.to_string(),
            typ: "access",
            exp,
        },
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()),
    )
    .unwrap()
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    address: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {}", token(address)));
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let request = builder
        .body(Body::from(
            body.map(|value| value.to_string()).unwrap_or_default(),
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn signed_call(
    app: &Router,
    method: Method,
    uri: &str,
    address: &str,
    body: Option<Value>,
    device_id: Uuid,
    signing_key: &SigningKey,
) -> (StatusCode, Value) {
    let body_text = body
        .as_ref()
        .map(|value| value.to_string())
        .unwrap_or_default();
    let body_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(body_text.as_bytes()));
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce = Uuid::new_v4().simple().to_string();
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        uri,
        timestamp,
        nonce,
        body_hash
    );
    let signature = signing_key.sign(canonical.as_bytes());

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {}", token(address)))
        .header("x-vault-device-id", device_id.to_string())
        .header("x-vault-timestamp", timestamp.to_string())
        .header("x-vault-nonce", nonce)
        .header(
            "x-vault-signature",
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        );
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let request = builder.body(Body::from(body_text)).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn test_app() -> Option<(Router, PgPool, Config)> {
    let database_url = std::env::var("TEST_DATABASE_URL").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .ok()?;

    sqlx::migrate!("../../migrations").run(&pool).await.unwrap();
    sqlx::query(
        "TRUNCATE vault_device_nonces, vault_recovery_envelopes, vault_shares,
         vault_audit_events, vault_items, vaults, vault_devices, vault_accounts CASCADE",
    )
    .execute(&pool)
    .await
    .unwrap();

    let config = Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        database_url,
        jwt_secret: JWT_SECRET.to_string(),
        jwks_url: None,
        jwt_issuer: None,
        jwt_audience: None,
        master_keys: MasterKeyRing::from_base64_entries(
            vec![(1, TEST_KEY_V1.to_string()), (2, TEST_KEY_V2.to_string())],
            Some(1),
        )
        .unwrap(),
        key_source: "test".to_string(),
        max_change_page: 500,
        require_device_proof: false,
        device_proof_skew_seconds: 300,
        rate_limit_per_minute: 10_000,
        rate_limit_burst: 1_000,
        max_vaults_per_subject: 1,
        max_items_per_vault: 10_000,
    };

    Some((
        build_router(AppState::new(pool.clone(), config.clone())),
        pool,
        config,
    ))
}

#[tokio::test]
async fn device_vault_and_item_sync_flow() {
    let Some((app, pool, config)) = test_app().await else {
        eprintln!("skipping integration test: TEST_DATABASE_URL is not set");
        return;
    };
    let owner = "did:yeying:wid_owner";

    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/public/devices",
        owner,
        Some(json!({
            "name": "Test browser",
            "platform": "macos",
            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["subject"], owner);

    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/public/vaults",
        owner,
        Some(json!({
            "nameCiphertext": "ZW5jcnlwdGVkLW5hbWU",
            "nameNonce": "name-nonce",
            "nameAad": "name-aad"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let vault_id = body["data"]["vaultId"].as_str().unwrap().to_string();
    assert_eq!(body["data"]["nameCiphertext"], "ZW5jcnlwdGVkLW5hbWU");
    assert_eq!(body["data"]["access"], "owner");
    assert_eq!(body["data"]["keyEpoch"], 1);

    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/public/vaults",
        owner,
        Some(json!({
            "nameCiphertext": "c2Vjb25kLXZhdWx0",
            "nameNonce": "second-nonce",
            "nameAad": "second-aad"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let item_uri = format!("/api/v1/public/vaults/{vault_id}/items/item-1");
    let (status, body) = call(
        &app,
        Method::PUT,
        &item_uri,
        owner,
        Some(json!({
            "itemType": "login",
            "ciphertext": "Y2xpZW50LWNpcGhlcnRleHQ=",
            "nonce": "client-nonce",
            "aad": "client-aad",
            "expectedRevision": 0
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["revision"], 1);
    assert_eq!(body["data"]["keyEpoch"], 1);
    assert_eq!(body["data"]["ciphertext"], "Y2xpZW50LWNpcGhlcnRleHQ=");
    let first_seq = body["data"]["serverSeq"].as_i64().unwrap();

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/export"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["formatVersion"], 1);
    assert_eq!(body["data"]["vault"]["keyEpoch"], 1);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/changes?since=0"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["changes"].as_array().unwrap().len(), 1);

    let (status, body) = call(
        &app,
        Method::PUT,
        &item_uri,
        owner,
        Some(json!({
            "itemType": "login",
            "ciphertext": "c3RhbGU=",
            "nonce": "client-nonce",
            "aad": "client-aad",
            "expectedRevision": 0
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["data"]["currentRevision"], 1);

    let (status, body) = call(
        &app,
        Method::PUT,
        &item_uri,
        owner,
        Some(json!({
            "itemType": "login",
            "ciphertext": "dXBkYXRlZA==",
            "nonce": "client-nonce-2",
            "aad": "client-aad",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["revision"], 2);

    let (status, body) = call(
        &app,
        Method::DELETE,
        &format!("{item_uri}?expectedRevision=2"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["deleted"], true);
    assert!(body["data"]["ciphertext"].is_null());

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/changes?since={first_seq}"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let changes = body["data"]["changes"].as_array().unwrap();
    assert!(changes.iter().any(|item| item["deleted"] == true));

    let recipient = "did:yeying:wid_recipient";
    let (status, body) = call(
        &app,
        Method::POST,
        "/api/v1/public/devices",
        recipient,
        Some(json!({
            "name": "Recipient device",
            "platform": "ios",
            "publicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/public/vaults/{vault_id}/shares"),
        owner,
        Some(json!({
            "recipientSubject": recipient,
            "permission": "read",
            "envelopeCiphertext": "c2hhcmVkLWVudmVsb3Bl",
            "envelopeNonce": "share-nonce",
            "envelopeAad": "share-aad"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "pending");
    let share_id = body["data"]["shareId"].as_str().unwrap().to_string();

    let (status, body) = call(&app, Method::GET, "/api/v1/public/shares", recipient, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);

    let (status, body) = call(&app, Method::GET, "/api/v1/public/vaults", recipient, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 0);

    let (status, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/public/shares/{share_id}/acceptances"),
        recipient,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "active");

    let (status, body) = call(&app, Method::GET, "/api/v1/public/vaults", recipient, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"][0]["access"], "read");

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/changes?since=0"),
        recipient,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body["data"]["changes"].as_array().unwrap().is_empty());

    let (status, body) = call(
        &app,
        Method::PUT,
        &item_uri,
        recipient,
        Some(json!({
            "itemType": "login",
            "ciphertext": "bm90LWF1dGhvcml6ZWQ=",
            "nonce": "client-nonce",
            "aad": "client-aad",
            "expectedRevision": 3
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = call(
        &app,
        Method::PUT,
        &format!("/api/v1/public/vaults/{vault_id}/recovery"),
        owner,
        Some(json!({
            "envelopeCiphertext": "cmVjb3ZlcnktZW52ZWxvcGU=",
            "envelopeNonce": "recovery-nonce",
            "envelopeAad": "recovery-aad"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["envelopeCiphertext"],
        "cmVjb3ZlcnktZW52ZWxvcGU="
    );

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/recovery"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/recovery"),
        recipient,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/public/vaults/{vault_id}/rotations"),
        owner,
        Some(json!({
            "keyEpoch": 2,
            "shares": [{
                "shareId": share_id,
                "envelopeCiphertext": "bmV3LXNoYXJlLWVudmVsb3Bl",
                "envelopeNonce": "new-share-nonce",
                "envelopeAad": "new-share-aad"
            }],
            "recoveryEnvelope": {
                "envelopeCiphertext": "bmV3LXJlY292ZXJ5LWVudmVsb3Bl",
                "envelopeNonce": "new-recovery-nonce",
                "envelopeAad": "new-recovery-aad"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["keyEpoch"], 2);

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/shares/{share_id}"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["keyEpoch"], 2);
    assert_eq!(
        body["data"]["envelopeCiphertext"],
        "bmV3LXNoYXJlLWVudmVsb3Bl"
    );

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/recovery"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["keyEpoch"], 2);
    assert_eq!(
        body["data"]["envelopeCiphertext"],
        "bmV3LXJlY292ZXJ5LWVudmVsb3Bl"
    );

    let (status, body) = call(
        &app,
        Method::DELETE,
        &format!("/api/v1/public/vaults/{vault_id}/shares/{share_id}"),
        owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "revoked");

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}/changes?since=0"),
        recipient,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/public/vaults/{vault_id}"),
        "did:yeying:wid_other",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Device proof middleware: first device enrollment is bootstrap, then all
    // protected requests must be signed by the registered device key.
    let proof_config = Config {
        require_device_proof: true,
        ..config
    };
    let proof_app = build_router(AppState::new(pool.clone(), proof_config));
    let proof_subject = "did:yeying:wid_proof";
    let signing_key = SigningKey::generate(&mut OsRng);
    let public_key = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());

    let (status, body) = call(
        &proof_app,
        Method::POST,
        "/api/v1/public/devices",
        proof_subject,
        Some(json!({
            "name": "Proof device",
            "platform": "macos",
            "publicKey": public_key,
            "publicKeyAlgorithm": "ed25519"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let proof_device_id = Uuid::parse_str(body["data"]["deviceId"].as_str().unwrap()).unwrap();

    let (status, body) = call(
        &proof_app,
        Method::GET,
        "/api/v1/public/devices",
        proof_subject,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = signed_call(
        &proof_app,
        Method::GET,
        "/api/v1/public/devices",
        proof_subject,
        None,
        proof_device_id,
        &signing_key,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);

    let (status, body) = call(
        &proof_app,
        Method::POST,
        "/api/v1/public/devices",
        proof_subject,
        Some(json!({
            "name": "Unproven second device",
            "platform": "linux",
            "publicKey": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
            "publicKeyAlgorithm": "ed25519"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // Rewrap all server envelopes to key version 2, then verify no data remains
    // encrypted under version 1.
    let ring_v2 = MasterKeyRing::from_base64_entries(
        vec![(1, TEST_KEY_V1.to_string()), (2, TEST_KEY_V2.to_string())],
        Some(2),
    )
    .unwrap();
    let stats = rewrap_all(&pool, &ring_v2, 100).await.unwrap();
    assert!(stats.total() > 0);

    for sql in [
        "SELECT COUNT(*) FROM vaults WHERE name_key_version <> 2",
        "SELECT COUNT(*) FROM vault_items WHERE deleted = false AND key_version <> 2",
        "SELECT COUNT(*) FROM vault_shares WHERE envelope_key_version <> 2",
        "SELECT COUNT(*) FROM vault_recovery_envelopes WHERE envelope_key_version <> 2",
    ] {
        let remaining: i64 = sqlx::query_scalar(sql).fetch_one(&pool).await.unwrap();
        assert_eq!(remaining, 0, "remaining old key rows for {sql}");
    }
}
