//! OIDC ID-token verification (JWKS + claims).
//!
//! This is the "prove Google/Keycloak identity" building block. It does **not**
//! establish a Buzz session — it only returns a trusted subject.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{Result, SsoError};

/// Claims we care about from an OIDC ID token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Audience,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
}

/// `aud` may be a string or array of strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Audience::Single(a) => a == expected,
            Audience::Many(list) => list.iter().any(|a| a == expected),
        }
    }
}

/// Configuration for verifying tokens from one OIDC issuer.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Expected issuer (`iss`), e.g. `http://localhost:8180/realms/buzz-sso`.
    pub issuer: String,
    /// Expected audience (`aud`) — OAuth client id.
    pub audience: String,
    /// JWKS URL for RS256 (real Google / Keycloak).
    ///
    /// Defaults:
    /// - Keycloak-style: `{issuer}/protocol/openid-connect/certs`
    /// - Google / emulate Google: `{issuer}/oauth2/v3/certs` when
    ///   [`Self::google_like`] is used.
    pub jwks_url: String,
    /// How long to cache JWKS (default 1 hour in production use).
    pub jwks_cache_ttl: Duration,
    /// If set, accept **HS256** ID tokens signed with this secret.
    ///
    /// Used by [vercel-labs/emulate](https://github.com/vercel-labs/emulate)
    /// Google, which signs with the fixed secret `emulate-google-jwt-secret`
    /// and publishes an empty JWKS. Real Google uses RS256 + JWKS instead.
    pub hmac_secret: Option<String>,
}

/// HMAC secret used by `npx emulate --service google` (v0.9.x).
pub const EMULATE_GOOGLE_JWT_SECRET: &str = "emulate-google-jwt-secret";

impl OidcConfig {
    /// Keycloak-style issuer + JWKS path.
    pub fn from_issuer(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        let issuer = issuer.into().trim_end_matches('/').to_string();
        let jwks_url = format!("{issuer}/protocol/openid-connect/certs");
        Self {
            issuer,
            audience: audience.into(),
            jwks_url,
            jwks_cache_ttl: Duration::from_secs(3600),
            hmac_secret: None,
        }
    }

    /// Google OIDC shape (real or [emulate](https://github.com/vercel-labs/emulate)).
    ///
    /// - JWKS: `{issuer}/oauth2/v3/certs`
    /// - When `use_emulate_hmac` is true, also accept HS256 with
    ///   [`EMULATE_GOOGLE_JWT_SECRET`].
    pub fn google_like(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        use_emulate_hmac: bool,
    ) -> Self {
        let issuer = issuer.into().trim_end_matches('/').to_string();
        let jwks_url = format!("{issuer}/oauth2/v3/certs");
        Self {
            issuer,
            audience: audience.into(),
            jwks_url,
            jwks_cache_ttl: Duration::from_secs(3600),
            hmac_secret: if use_emulate_hmac {
                Some(EMULATE_GOOGLE_JWT_SECRET.to_string())
            } else {
                None
            },
        }
    }
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
}

struct CachedJwks {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Instant,
}

/// Fetches and caches JWKS, verifies ID tokens.
pub struct OidcVerifier {
    config: OidcConfig,
    http: reqwest::Client,
    cache: RwLock<Option<CachedJwks>>,
}

impl OidcVerifier {
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
            cache: RwLock::new(None),
        }
    }

    /// Verify an OIDC ID token and return trusted claims.
    pub async fn verify_id_token(&self, id_token: &str) -> Result<OidcClaims> {
        let header = decode_header(id_token)
            .map_err(|e| SsoError::InvalidToken(format!("header: {e}")))?;

        let decoding_key = match header.alg {
            Algorithm::RS256 => {
                let kid = header
                    .kid
                    .ok_or_else(|| SsoError::InvalidToken("missing kid".into()))?;
                self.decoding_key_for_kid(&kid).await?
            }
            Algorithm::HS256 => {
                let secret = self.config.hmac_secret.as_deref().ok_or_else(|| {
                    SsoError::InvalidToken(
                        "HS256 token but no hmac_secret configured (emulate Google needs EMULATE_GOOGLE_JWT_SECRET)".into(),
                    )
                })?;
                DecodingKey::from_secret(secret.as_bytes())
            }
            other => {
                return Err(SsoError::InvalidToken(format!(
                    "unsupported alg {other:?}, only RS256 or HS256"
                )));
            }
        };

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        // We validate audience manually so both string/array forms work.
        validation.validate_aud = false;
        validation.leeway = 0;
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        let data = decode::<OidcClaims>(id_token, &decoding_key, &validation).map_err(|e| {
            let msg = e.to_string();
            if msg.to_lowercase().contains("expired") {
                SsoError::TokenExpired
            } else {
                SsoError::InvalidToken(msg)
            }
        })?;

        if !data.claims.aud.contains(&self.config.audience) {
            return Err(SsoError::AudienceMismatch);
        }

        if data.claims.iss != self.config.issuer {
            return Err(SsoError::IssuerMismatch);
        }

        Ok(data.claims)
    }

    async fn decoding_key_for_kid(&self, kid: &str) -> Result<DecodingKey> {
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.fetched_at.elapsed() < self.config.jwks_cache_ttl {
                    if let Some(key) = cached.keys.get(kid) {
                        return Ok(key.clone());
                    }
                }
            }
        }

        self.refresh_jwks().await?;

        let guard = self.cache.read().await;
        guard
            .as_ref()
            .and_then(|c| c.keys.get(kid).cloned())
            .ok_or_else(|| SsoError::Jwks(format!("kid {kid} not found in JWKS")))
    }

    async fn refresh_jwks(&self) -> Result<()> {
        let resp = self
            .http
            .get(&self.config.jwks_url)
            .send()
            .await
            .map_err(|e| SsoError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(SsoError::Jwks(format!(
                "JWKS HTTP {}",
                resp.status()
            )));
        }

        let jwks: Jwks = resp
            .json()
            .await
            .map_err(|e| SsoError::Jwks(e.to_string()))?;

        let mut keys = HashMap::new();
        for jwk in jwks.keys {
            if jwk.kty != "RSA" {
                continue;
            }
            let (Some(n), Some(e), Some(kid)) = (jwk.n, jwk.e, jwk.kid) else {
                continue;
            };
            if let Ok(key) = DecodingKey::from_rsa_components(&n, &e) {
                keys.insert(kid, key);
            }
        }

        if keys.is_empty() {
            return Err(SsoError::Jwks("no usable RSA keys in JWKS".into()));
        }

        let mut guard = self.cache.write().await;
        *guard = Some(CachedJwks {
            keys,
            fetched_at: Instant::now(),
        });
        Ok(())
    }
}

/// Local RSA keypair for **unit tests** (no Keycloak required).
///
/// Signs ID tokens that [`OidcVerifier`] can verify when pointed at a static JWKS.
#[cfg(test)]
pub mod test_keys {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
    use rsa::traits::PublicKeyParts;
    use rsa::{RsaPrivateKey, RsaPublicKey};

    pub struct TestOidc {
        pub private_pem: String,
        pub public_pem: String,
        pub n_b64: String,
        pub e_b64: String,
        pub kid: String,
        pub issuer: String,
        pub audience: String,
    }

    impl TestOidc {
        pub fn generate() -> Self {
            let mut rng = rand::thread_rng();
            let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
            let public = RsaPublicKey::from(&private);

            let private_pem = private
                .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                .expect("pem")
                .to_string();
            let public_pem = public
                .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                .expect("pem")
                .to_string();

            let n_b64 = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                public.n().to_bytes_be(),
            );
            let e_b64 = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                public.e().to_bytes_be(),
            );

            Self {
                private_pem,
                public_pem,
                n_b64,
                e_b64,
                kid: "test-key-1".into(),
                issuer: "http://localhost/test-issuer".into(),
                audience: "buzz-sso-poc".into(),
            }
        }

        pub fn jwks_json(&self) -> serde_json::Value {
            serde_json::json!({
                "keys": [{
                    "kty": "RSA",
                    "alg": "RS256",
                    "use": "sig",
                    "kid": self.kid,
                    "n": self.n_b64,
                    "e": self.e_b64,
                }]
            })
        }

        pub fn mint_id_token(&self, sub: &str, email: Option<&str>, exp_secs_from_now: i64) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(self.kid.clone());

            let exp = chrono::Utc::now().timestamp() + exp_secs_from_now;
            let claims = serde_json::json!({
                "sub": sub,
                "iss": self.issuer,
                "aud": self.audience,
                "exp": exp,
                "iat": chrono::Utc::now().timestamp(),
                "email": email,
                "email_verified": email.is_some(),
            });

            let key = EncodingKey::from_rsa_pem(self.private_pem.as_bytes()).expect("encoding key");
            encode(&header, &claims, &key).expect("encode jwt")
        }

        /// Build a verifier that uses an in-memory JWKS (no HTTP).
        pub fn verifier_with_static_jwks(&self) -> OidcVerifierWithStaticJwks {
            OidcVerifierWithStaticJwks {
                config: OidcConfig {
                    issuer: self.issuer.clone(),
                    audience: self.audience.clone(),
                    jwks_url: "static://test".into(),
                    jwks_cache_ttl: Duration::from_secs(3600),
                    hmac_secret: None,
                },
                jwks: self.jwks_json(),
            }
        }
    }

    /// Test-only verifier that does not fetch JWKS over HTTP.
    pub struct OidcVerifierWithStaticJwks {
        pub config: OidcConfig,
        pub jwks: serde_json::Value,
    }

    impl OidcVerifierWithStaticJwks {
        pub fn verify_id_token(&self, id_token: &str) -> Result<OidcClaims> {
            let header = decode_header(id_token)
                .map_err(|e| SsoError::InvalidToken(format!("header: {e}")))?;
            let kid = header
                .kid
                .ok_or_else(|| SsoError::InvalidToken("missing kid".into()))?;

            let keys = self.jwks["keys"]
                .as_array()
                .ok_or_else(|| SsoError::Jwks("bad jwks".into()))?;

            let jwk = keys
                .iter()
                .find(|k| k["kid"] == kid)
                .ok_or_else(|| SsoError::Jwks(format!("kid {kid} missing")))?;

            let n = jwk["n"].as_str().ok_or_else(|| SsoError::Jwks("n".into()))?;
            let e = jwk["e"].as_str().ok_or_else(|| SsoError::Jwks("e".into()))?;
            let decoding_key = DecodingKey::from_rsa_components(n, e)
                .map_err(|err| SsoError::Jwks(err.to_string()))?;

            let mut validation = Validation::new(Algorithm::RS256);
            validation.set_issuer(&[&self.config.issuer]);
            validation.validate_aud = false;
            validation.leeway = 0;
            validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

            let data = decode::<OidcClaims>(id_token, &decoding_key, &validation).map_err(|e| {
                let msg = e.to_string();
                if msg.to_lowercase().contains("expired") {
                    SsoError::TokenExpired
                } else {
                    SsoError::InvalidToken(msg)
                }
            })?;

            if !data.claims.aud.contains(&self.config.audience) {
                return Err(SsoError::AudienceMismatch);
            }
            Ok(data.claims)
        }
    }
}
