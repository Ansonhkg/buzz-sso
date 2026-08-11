//! Minimal SSO bind server.
//!
//! ```text
//! POST /auth/oidc/verify  { "id_token": "..." }
//! POST /auth/oidc/bind    { "bind_ticket": "...", "event": { ...signed... } }
//! GET  /auth/oidc/links   ?community=default
//! POST /auth/nip42/challenge
//! POST /auth/nip42/verify { "challenge": "...", "event": { ... } }
//! GET  /health
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use buzz_sso_core::bind::{verify_bind_event, TicketStore, DEFAULT_TICKET_TTL};
use buzz_sso_core::nip42::{generate_challenge, verify_auth_event};
use buzz_sso_core::oidc::{OidcConfig, OidcVerifier};
use buzz_sso_core::store::IdentityStore;
use buzz_sso_core::{DEFAULT_COMMUNITY, PROVIDER_OIDC, SsoError};
use clap::Parser;
use nostr::Event;
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "buzz-sso-server", about = "OIDC → Nostr bind POC server")]
struct Args {
    /// Listen address
    #[arg(long, env = "BUZZ_SSO_BIND", default_value = "127.0.0.1:8799")]
    bind: String,

    /// SQLite URL
    #[arg(long, env = "BUZZ_SSO_DATABASE", default_value = "sqlite:buzz-sso.db")]
    database: String,

    /// OIDC issuer. Empty = demo-only mode (use /demo/mint).
    /// Examples:
    /// - Keycloak: `http://127.0.0.1:8180/realms/buzz-sso`
    /// - emulate Google: `http://127.0.0.1:4002`
    #[arg(long, env = "BUZZ_SSO_ISSUER", default_value = "")]
    issuer: String,

    /// OIDC audience / client id
    #[arg(long, env = "BUZZ_SSO_AUDIENCE", default_value = "buzz-sso-poc")]
    audience: String,

    /// JWKS URL override
    #[arg(long, env = "BUZZ_SSO_JWKS_URL", default_value = "")]
    jwks_url: String,

    /// Issuer profile: `keycloak` | `google` | `emulate-google`
    ///
    /// - keycloak: JWKS at `{issuer}/protocol/openid-connect/certs`
    /// - google: JWKS at `{issuer}/oauth2/v3/certs` (RS256)
    /// - emulate-google: Google paths + HS256 secret for vercel-labs/emulate
    #[arg(long, env = "BUZZ_SSO_PROFILE", default_value = "keycloak")]
    profile: String,

    /// HMAC secret for HS256 ID tokens (emulate Google default if empty and profile=emulate-google)
    #[arg(long, env = "BUZZ_SSO_HMAC_SECRET", default_value = "")]
    hmac_secret: String,

    /// Community id for single-tenant POC
    #[arg(long, env = "BUZZ_SSO_COMMUNITY", default_value = DEFAULT_COMMUNITY)]
    community: String,

    /// Enable /demo/* endpoints that mint local RS256 tokens (dev only)
    #[arg(long, env = "BUZZ_SSO_DEMO", default_value_t = true)]
    demo: bool,
}

struct AppState {
    store: IdentityStore,
    tickets: TicketStore,
    oidc: Option<OidcVerifier>,
    community: String,
    demo: Option<DemoKeys>,
    relay_url: String,
}

struct DemoKeys {
    issuer: String,
    audience: String,
    private_pem: String,
    public_n: String,
    public_e: String,
    kid: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "buzz_sso_server=info,tower_http=info".into()),
        )
        .init();

    let args = Args::parse();

    let store = IdentityStore::open(&args.database).await?;
    let tickets = TicketStore::new(DEFAULT_TICKET_TTL);

    let oidc = if args.issuer.is_empty() {
        info!("no OIDC issuer configured — use /demo/mint for local tokens");
        None
    } else {
        let mut cfg = match args.profile.as_str() {
            "google" => OidcConfig::google_like(&args.issuer, &args.audience, false),
            "emulate-google" => OidcConfig::google_like(&args.issuer, &args.audience, true),
            _ => OidcConfig::from_issuer(&args.issuer, &args.audience),
        };
        if !args.jwks_url.is_empty() {
            cfg.jwks_url = args.jwks_url.clone();
        }
        if !args.hmac_secret.is_empty() {
            cfg.hmac_secret = Some(args.hmac_secret.clone());
        }
        info!(
            issuer = %cfg.issuer,
            audience = %cfg.audience,
            jwks = %cfg.jwks_url,
            profile = %args.profile,
            hmac = cfg.hmac_secret.is_some(),
            "OIDC configured"
        );
        Some(OidcVerifier::new(cfg))
    };

    let demo = if args.demo {
        Some(generate_demo_keys(&args.audience)?)
    } else {
        None
    };

    let state = Arc::new(AppState {
        store,
        tickets,
        oidc,
        community: args.community.clone(),
        demo,
        relay_url: format!("ws://{}", args.bind),
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/auth/oidc/verify", post(oidc_verify))
        .route("/auth/oidc/bind", post(oidc_bind))
        .route("/auth/oidc/links", get(list_links))
        .route("/auth/nip42/challenge", post(nip42_challenge))
        .route("/auth/nip42/verify", post(nip42_verify))
        .route("/demo/mint", post(demo_mint))
        .route("/demo/jwks", get(demo_jwks))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = args.bind.parse()?;
    info!(%addr, "buzz-sso-server listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true, "service": "buzz-sso-server" }))
}

#[derive(Deserialize)]
struct VerifyRequest {
    id_token: String,
    #[serde(default)]
    community_id: Option<String>,
}

#[derive(Serialize)]
struct VerifyResponse {
    bind_ticket: String,
    challenge: String,
    subject: String,
    email: Option<String>,
    community_id: String,
    expires_at_unix: i64,
}

async fn oidc_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let claims = if let Some(oidc) = &state.oidc {
        oidc.verify_id_token(&req.id_token).await?
    } else if let Some(demo) = &state.demo {
        verify_demo_token(demo, &req.id_token)?
    } else {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "no OIDC issuer and demo disabled".into(),
        ));
    };

    let community = req
        .community_id
        .unwrap_or_else(|| state.community.clone());

    let ticket = state
        .tickets
        .issue(&community, PROVIDER_OIDC, &claims)
        .await;

    Ok(Json(VerifyResponse {
        bind_ticket: ticket.ticket_id,
        challenge: ticket.challenge,
        subject: ticket.subject,
        email: ticket.email,
        community_id: ticket.community_id,
        expires_at_unix: ticket.expires_at_unix,
    }))
}

#[derive(Deserialize)]
struct BindRequest {
    bind_ticket: String,
    event: Event,
}

#[derive(Serialize)]
struct BindResponse {
    ok: bool,
    pubkey: String,
    subject: String,
    community_id: String,
    provider: String,
}

async fn oidc_bind(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BindRequest>,
) -> Result<Json<BindResponse>, ApiError> {
    // Peek first so we can verify signature before consuming — then consume.
    let ticket = state
        .tickets
        .get(&req.bind_ticket)
        .await
        .ok_or(SsoError::TicketInvalid)?;

    verify_bind_event(&req.event, &ticket)?;
    let ticket = state.tickets.consume(&req.bind_ticket).await?;

    let pubkey = req.event.pubkey.to_hex();
    let link = state
        .store
        .link(
            &ticket.community_id,
            &ticket.provider,
            &ticket.subject,
            &pubkey,
            ticket.email.as_deref(),
        )
        .await?;

    info!(
        pubkey = %link.pubkey,
        subject = %link.subject,
        community = %link.community_id,
        "identity linked"
    );

    Ok(Json(BindResponse {
        ok: true,
        pubkey: link.pubkey,
        subject: link.subject,
        community_id: link.community_id,
        provider: link.provider,
    }))
}

#[derive(Deserialize)]
struct LinksQuery {
    community: Option<String>,
}

async fn list_links(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LinksQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let community = q.community.unwrap_or_else(|| state.community.clone());
    let links = state.store.list_community(&community).await?;
    Ok(Json(serde_json::json!({ "community_id": community, "links": links })))
}

#[derive(Serialize)]
struct ChallengeResponse {
    challenge: String,
    relay_url: String,
}

async fn nip42_challenge(State(state): State<Arc<AppState>>) -> Json<ChallengeResponse> {
    Json(ChallengeResponse {
        challenge: generate_challenge(),
        relay_url: state.relay_url.clone(),
    })
}

#[derive(Deserialize)]
struct Nip42VerifyRequest {
    challenge: String,
    event: Event,
}

async fn nip42_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<Nip42VerifyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    verify_auth_event(&req.event, &req.challenge, &state.relay_url)?;
    let pubkey = req.event.pubkey.to_hex();
    let links = state
        .store
        .get_by_pubkey(&state.community, &pubkey)
        .await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "pubkey": pubkey,
        "linked_identities": links,
    })))
}

// ── Demo mode: local RS256 ID tokens (no Keycloak) ─────────────────────────

#[derive(Deserialize)]
struct DemoMintRequest {
    sub: String,
    email: Option<String>,
}

async fn demo_mint(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DemoMintRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let demo = state.demo.as_ref().ok_or_else(|| {
        ApiError(StatusCode::NOT_FOUND, "demo mode disabled".into())
    })?;
    let token = mint_demo_token(demo, &req.sub, req.email.as_deref())?;
    Ok(Json(serde_json::json!({
        "id_token": token,
        "issuer": demo.issuer,
        "audience": demo.audience,
        "hint": "POST this id_token to /auth/oidc/verify",
    })))
}

async fn demo_jwks(State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, ApiError> {
    let demo = state.demo.as_ref().ok_or_else(|| {
        ApiError(StatusCode::NOT_FOUND, "demo mode disabled".into())
    })?;
    Ok(Json(serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": demo.kid,
            "n": demo.public_n,
            "e": demo.public_e,
        }]
    })))
}

fn generate_demo_keys(audience: &str) -> anyhow::Result<DemoKeys> {
    use base64::Engine;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::{RsaPrivateKey, RsaPublicKey};

    let mut rng = rand::thread_rng();
    let private = RsaPrivateKey::new(&mut rng, 2048)?;
    let public = RsaPublicKey::from(&private);
    let private_pem = private.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)?.to_string();
    let n = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());

    Ok(DemoKeys {
        issuer: "http://127.0.0.1:8799/demo".into(),
        audience: audience.to_string(),
        private_pem,
        public_n: n,
        public_e: e,
        kid: "demo-key-1".into(),
    })
}

fn mint_demo_token(demo: &DemoKeys, sub: &str, email: Option<&str>) -> Result<String, ApiError> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(demo.kid.clone());
    let exp = chrono::Utc::now().timestamp() + 600;
    let claims = serde_json::json!({
        "sub": sub,
        "iss": demo.issuer,
        "aud": demo.audience,
        "exp": exp,
        "iat": chrono::Utc::now().timestamp(),
        "email": email,
        "email_verified": email.is_some(),
    });
    let key = EncodingKey::from_rsa_pem(demo.private_pem.as_bytes())
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    encode(&header, &claims, &key)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn verify_demo_token(
    demo: &DemoKeys,
    id_token: &str,
) -> Result<buzz_sso_core::OidcClaims, SsoError> {
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
    use buzz_sso_core::OidcClaims;

    let header = decode_header(id_token)
        .map_err(|e| SsoError::InvalidToken(e.to_string()))?;
    if header.kid.as_deref() != Some(demo.kid.as_str()) {
        return Err(SsoError::InvalidToken("unknown kid".into()));
    }
    let key = DecodingKey::from_rsa_components(&demo.public_n, &demo.public_e)
        .map_err(|e| SsoError::Jwks(e.to_string()))?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&demo.issuer]);
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

    let data = decode::<OidcClaims>(id_token, &key, &validation)
        .map_err(|e| SsoError::InvalidToken(e.to_string()))?;

    if !data.claims.aud.contains(&demo.audience) {
        return Err(SsoError::AudienceMismatch);
    }
    Ok(data.claims)
}

// ── Error mapping ──────────────────────────────────────────────────────────

struct ApiError(StatusCode, String);

impl From<SsoError> for ApiError {
    fn from(e: SsoError) -> Self {
        let status = match &e {
            SsoError::InvalidToken(_)
            | SsoError::TokenExpired
            | SsoError::AudienceMismatch
            | SsoError::IssuerMismatch
            | SsoError::TicketInvalid
            | SsoError::TicketExpired
            | SsoError::BindEventInvalid(_)
            | SsoError::InvalidSignature
            | SsoError::ChallengeMismatch
            | SsoError::RelayUrlMismatch
            | SsoError::EventExpired => StatusCode::BAD_REQUEST,
            SsoError::IdentityConflict => StatusCode::CONFLICT,
            SsoError::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if status.is_server_error() {
            warn!(error = %e, "server error");
        }
        ApiError(status, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(serde_json::json!({ "error": self.1 }));
        (self.0, body).into_response()
    }
}
