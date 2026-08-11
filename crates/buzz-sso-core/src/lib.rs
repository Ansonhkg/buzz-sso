//! # buzz-sso-core
//!
//! Isolated building blocks for **OIDC → Nostr key binding**, extracted as a
//! stand-alone package so the approach can be proven without the full Buzz
//! monorepo.
//!
//! ## Flow
//!
//! 1. [`oidc`] — verify an OIDC ID token (JWKS, `iss`/`aud`/`exp`/`sub`)
//! 2. [`bind`] — issue a single-use ticket; client signs a bind event
//! 3. [`store`] — persist `(community, provider, subject) → pubkey`
//! 4. [`nip42`] — prove the same key still does normal challenge/response auth
//!
//! Google tokens and Keycloak tokens are the same shape once you have a JWT +
//! JWKS; the POC defaults to local Keycloak or synthetic RS256 keys in tests.

pub mod bind;
pub mod error;
pub mod nip42;
pub mod oidc;
pub mod store;

pub use bind::{
    sign_bind_event, verify_bind_event, BindTicket, SharedTicketStore, TicketStore, KIND_SSO_BIND,
    DEFAULT_TICKET_TTL,
};
pub use error::{Result, SsoError};
pub use nip42::{generate_challenge, sign_auth_event, verify_auth_event};
pub use oidc::{OidcClaims, OidcConfig, OidcVerifier, EMULATE_GOOGLE_JWT_SECRET};
pub use store::{IdentityLink, IdentityStore};

/// Default community id for single-tenant POC runs.
pub const DEFAULT_COMMUNITY: &str = "default";

/// Provider string used for generic OIDC (Keycloak / Google via same path).
pub const PROVIDER_OIDC: &str = "oidc";

#[cfg(test)]
mod tests;
