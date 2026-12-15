use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet},
};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::RwLock;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("invalid or expired access token")]
    InvalidToken,
    #[error("token is not an access token")]
    NotAccessToken,
    #[error("token does not contain a subject")]
    MissingSubject,
    #[error("token scope does not allow {0}")]
    ScopeDenied(String),
    #[error("unsupported token signing algorithm")]
    UnsupportedAlgorithm,
    #[error("token does not contain a key id")]
    MissingKeyId,
    #[error("JWKS fetch failed")]
    JwksFetch,
    #[error("token signing key is not published by the issuer")]
    UnknownSigningKey,
}

#[derive(Debug, Clone)]
pub struct AuthSubject {
    pub subject: String,
    pub scopes: Vec<String>,
}

impl AuthSubject {
    /// Tokens minted by the current Node access-token path do not carry scopes.
    /// They are allowed for compatibility; tokens with an explicit scope must
    /// include the requested scope.
    pub fn allows(&self, scope: &str) -> bool {
        self.scopes.is_empty() || self.scopes.iter().any(|item| item == scope)
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct TokenClaims {
    sub: Option<String>,
    address: Option<String>,
    typ: Option<String>,
    exp: usize,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Clone)]
pub enum TokenVerifier {
    Hs256(Hs256Verifier),
    Jwks(JwksVerifier),
}

impl TokenVerifier {
    pub fn new_hs256(secret: String, issuer: Option<String>, audience: Option<String>) -> Self {
        Self::Hs256(Hs256Verifier {
            secret,
            issuer,
            audience,
        })
    }

    pub fn new_jwks(jwks_url: String, issuer: Option<String>, audience: Option<String>) -> Self {
        Self::Jwks(JwksVerifier::new(jwks_url, issuer, audience))
    }

    pub async fn verify(&self, token: &str) -> Result<AuthSubject, AuthError> {
        match self {
            Self::Hs256(verifier) => verifier.verify(token),
            Self::Jwks(verifier) => verifier.verify(token).await,
        }
    }
}

#[derive(Clone)]
pub struct Hs256Verifier {
    secret: String,
    issuer: Option<String>,
    audience: Option<String>,
}

impl Hs256Verifier {
    pub fn verify(&self, token: &str) -> Result<AuthSubject, AuthError> {
        let validation = validation_for(Algorithm::HS256, &self.issuer, &self.audience);
        let data = decode::<TokenClaims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &validation,
        )
        .map_err(|_| AuthError::InvalidToken)?;
        subject_from_claims(data.claims)
    }
}

#[derive(Clone)]
pub struct JwksVerifier {
    jwks_url: String,
    issuer: Option<String>,
    audience: Option<String>,
    client: reqwest::Client,
    cache: Arc<RwLock<JwksCache>>,
}

#[derive(Default)]
struct JwksCache {
    keys: Option<JwkSet>,
    fetched_at: Option<Instant>,
}

impl JwksVerifier {
    pub fn new(jwks_url: String, issuer: Option<String>, audience: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(JWKS_FETCH_TIMEOUT)
            .build()
            .unwrap_or_default();
        Self {
            jwks_url,
            issuer,
            audience,
            client,
            cache: Arc::new(RwLock::new(JwksCache::default())),
        }
    }

    pub async fn verify(&self, token: &str) -> Result<AuthSubject, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::InvalidToken)?;
        if header.alg != Algorithm::EdDSA {
            return Err(AuthError::UnsupportedAlgorithm);
        }
        let kid = header.kid.ok_or(AuthError::MissingKeyId)?;
        let jwk = self.find_jwk(&kid).await?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::InvalidToken)?;
        let validation = validation_for(Algorithm::EdDSA, &self.issuer, &self.audience);
        let data =
            decode::<TokenClaims>(token, &key, &validation).map_err(|_| AuthError::InvalidToken)?;
        subject_from_claims(data.claims)
    }

    async fn find_jwk(&self, kid: &str) -> Result<Jwk, AuthError> {
        {
            let cache = self.cache.read().await;
            if let (Some(keys), Some(fetched_at)) = (&cache.keys, cache.fetched_at) {
                if fetched_at.elapsed() < JWKS_CACHE_TTL {
                    if let Some(key) = keys.find(kid) {
                        return Ok(key.clone());
                    }
                }
            }
        }

        let keys = self.fetch_jwks().await?;
        let result = keys.find(kid).cloned();
        let mut cache = self.cache.write().await;
        cache.keys = Some(keys);
        cache.fetched_at = Some(Instant::now());
        result.ok_or(AuthError::UnknownSigningKey)
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, AuthError> {
        let response = self
            .client
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|_| AuthError::JwksFetch)?;
        if !response.status().is_success() {
            return Err(AuthError::JwksFetch);
        }
        response
            .json::<JwkSet>()
            .await
            .map_err(|_| AuthError::JwksFetch)
    }
}

fn validation_for(
    algorithm: Algorithm,
    issuer: &Option<String>,
    audience: &Option<String>,
) -> Validation {
    let mut validation = Validation::new(algorithm);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    if let Some(audience) = audience {
        validation.set_audience(&[audience]);
    } else {
        validation.validate_aud = false;
    }
    if let Some(issuer) = issuer {
        validation.set_issuer(&[issuer]);
    }
    validation
}

fn subject_from_claims(claims: TokenClaims) -> Result<AuthSubject, AuthError> {
    if claims.typ.as_deref() != Some("access") {
        return Err(AuthError::NotAccessToken);
    }
    let subject = claims
        .sub
        .or(claims.address)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or(AuthError::MissingSubject)?;
    let scopes = claims
        .scope
        .unwrap_or_default()
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect();
    Ok(AuthSubject { subject, scopes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signer, SigningKey};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use rand_core::OsRng;
    use serde_json::{Value, json};

    const SECRET: &str = "01234567890123456789012345678901";

    fn hs_token(payload: serde_json::Value) -> String {
        encode(
            &Header::default(),
            &payload,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    fn ed_token(signing_key: &SigningKey, kid: &str, payload: Value) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header}.{payload}");
        let signature = signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    #[tokio::test]
    async fn accepts_node_style_access_token() {
        let token = hs_token(json!({
            "address": "0xabc",
            "typ": "access",
            "exp": 4_000_000_000_u64
        }));
        let subject = TokenVerifier::new_hs256(SECRET.to_string(), None, None)
            .verify(&token)
            .await
            .unwrap();
        assert_eq!(subject.subject, "0xabc");
        assert!(subject.allows("vault.read"));
    }

    #[tokio::test]
    async fn rejects_refresh_token() {
        let token = hs_token(json!({
            "address": "0xabc",
            "typ": "refresh",
            "exp": 4_000_000_000_u64
        }));
        let result = TokenVerifier::new_hs256(SECRET.to_string(), None, None)
            .verify(&token)
            .await;
        assert!(matches!(result, Err(AuthError::NotAccessToken)));
    }

    #[tokio::test]
    async fn enforces_explicit_scope() {
        let token = hs_token(json!({
            "sub": "did:yeying:wid_test",
            "typ": "access",
            "scope": "vault.read",
            "exp": 4_000_000_000_u64
        }));
        let subject = TokenVerifier::new_hs256(SECRET.to_string(), None, None)
            .verify(&token)
            .await
            .unwrap();
        assert!(subject.allows("vault.read"));
        assert!(!subject.allows("vault.write"));
    }

    #[tokio::test]
    async fn verifies_eddsa_token_against_remote_jwks() {
        use axum::{Json, Router, routing::get};
        use tokio::net::TcpListener;

        let signing_key = SigningKey::generate(&mut OsRng);
        let kid = "ed25519-test";
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA"
            }]
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let jwks_for_server = jwks.clone();
        tokio::spawn(async move {
            let app = Router::new().route(
                "/.well-known/jwks.json",
                get(move || {
                    let body = jwks_for_server.clone();
                    async move { Json(body) }
                }),
            );
            axum::serve(listener, app).await.unwrap();
        });

        let token = ed_token(
            &signing_key,
            kid,
            json!({
                "sub": "did:yeying:wid_test",
                "typ": "access",
                "scope": "vault.read",
                "aud": "yeying-vault",
                "exp": 4_000_000_000_u64
            }),
        );
        let verifier = TokenVerifier::new_jwks(
            format!("http://{addr}/.well-known/jwks.json"),
            None,
            Some("yeying-vault".to_string()),
        );
        let subject = verifier.verify(&token).await.unwrap();
        assert_eq!(subject.subject, "did:yeying:wid_test");
        assert!(subject.allows("vault.read"));
    }
}
