use thiserror::Error;

/// Errors produced by SSO verification, binding, storage, or NIP-42 checks.
#[derive(Debug, Error)]
pub enum SsoError {
    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("token expired")]
    TokenExpired,

    #[error("audience mismatch")]
    AudienceMismatch,

    #[error("issuer mismatch")]
    IssuerMismatch,

    #[error("jwks error: {0}")]
    Jwks(String),

    #[error("bind ticket not found or already used")]
    TicketInvalid,

    #[error("bind ticket expired")]
    TicketExpired,

    #[error("bind event invalid: {0}")]
    BindEventInvalid(String),

    #[error("signature invalid")]
    InvalidSignature,

    #[error("challenge mismatch")]
    ChallengeMismatch,

    #[error("relay url mismatch")]
    RelayUrlMismatch,

    #[error("event expired")]
    EventExpired,

    #[error("identity already linked to a different pubkey")]
    IdentityConflict,

    #[error("not found")]
    NotFound,

    #[error("storage error: {0}")]
    Storage(String),

    #[error("http error: {0}")]
    Http(String),

    #[error("config error: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, SsoError>;
