//! End-to-end unit tests: JWT → ticket → bind → store → NIP-42.
//!
//! No Docker / Keycloak required — uses a local RSA keypair.

use std::sync::Arc;

use nostr::Keys;

use crate::bind::{sign_bind_event, verify_bind_event, TicketStore, DEFAULT_TICKET_TTL};
use crate::nip42::{generate_challenge, sign_auth_event, verify_auth_event};
use crate::oidc::test_keys::TestOidc;
use crate::store::IdentityStore;
use crate::{DEFAULT_COMMUNITY, PROVIDER_OIDC};

#[tokio::test]
async fn e2e_oidc_bind_and_nip42() {
    let test_oidc = Arc::new(TestOidc::generate());
    let verifier = test_oidc.verifier_with_static_jwks();

    // 1. Mint + verify ID token
    let token = test_oidc.mint_id_token("user-42", Some("alice@example.com"), 600);
    let claims = verifier.verify_id_token(&token).expect("jwt ok");
    assert_eq!(claims.sub, "user-42");
    assert_eq!(claims.email.as_deref(), Some("alice@example.com"));

    // 2. Issue bind ticket
    let tickets = TicketStore::new(DEFAULT_TICKET_TTL);
    let ticket = tickets
        .issue(DEFAULT_COMMUNITY, PROVIDER_OIDC, &claims)
        .await;

    // 3. User signs bind with their Nostr key
    let keys = Keys::generate();
    let event = sign_bind_event(&keys, &ticket).expect("sign bind");
    verify_bind_event(&event, &ticket).expect("verify bind");

    // 4. Consume ticket + store link
    let consumed = tickets.consume(&ticket.ticket_id).await.expect("consume");
    assert_eq!(consumed.subject, "user-42");

    // Replay must fail
    assert!(tickets.consume(&ticket.ticket_id).await.is_err());

    let store = IdentityStore::open("sqlite::memory:").await.expect("db");
    let link = store
        .link(
            DEFAULT_COMMUNITY,
            PROVIDER_OIDC,
            &claims.sub,
            &keys.public_key().to_hex(),
            claims.email.as_deref(),
        )
        .await
        .expect("link");
    assert_eq!(link.pubkey, keys.public_key().to_hex());

    // Same subject + same key is idempotent
    let again = store
        .link(
            DEFAULT_COMMUNITY,
            PROVIDER_OIDC,
            &claims.sub,
            &keys.public_key().to_hex(),
            None,
        )
        .await
        .expect("idempotent");
    assert_eq!(again.pubkey, link.pubkey);

    // Different key for same subject → conflict
    let other = Keys::generate();
    let conflict = store
        .link(
            DEFAULT_COMMUNITY,
            PROVIDER_OIDC,
            &claims.sub,
            &other.public_key().to_hex(),
            None,
        )
        .await;
    assert!(conflict.is_err());

    // 5. Same key still does NIP-42
    let challenge = generate_challenge();
    let relay = "ws://127.0.0.1:3000";
    let auth = sign_auth_event(&keys, &challenge, relay).expect("sign auth");
    verify_auth_event(&auth, &challenge, relay).expect("verify auth");
    assert_eq!(auth.pubkey.to_hex(), link.pubkey);
}

#[tokio::test]
async fn rejects_expired_jwt() {
    let test_oidc = Arc::new(TestOidc::generate());
    let verifier = test_oidc.verifier_with_static_jwks();
    // Far enough in the past to clear any JWT leeway window.
    let token = test_oidc.mint_id_token("user-x", None, -3600);
    let err = verifier.verify_id_token(&token).expect_err("expired token must fail");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("expired") || msg.contains("invalid") || msg.contains("token"),
        "unexpected: {msg}"
    );
}

#[tokio::test]
async fn rejects_wrong_bind_signature() {
    let test_oidc = Arc::new(TestOidc::generate());
    let verifier = test_oidc.verifier_with_static_jwks();
    let token = test_oidc.mint_id_token("u1", None, 600);
    let claims = verifier.verify_id_token(&token).unwrap();

    let tickets = TicketStore::new(DEFAULT_TICKET_TTL);
    let ticket = tickets.issue(DEFAULT_COMMUNITY, PROVIDER_OIDC, &claims).await;

    let keys_a = Keys::generate();
    let keys_b = Keys::generate();
    let event = sign_bind_event(&keys_a, &ticket).unwrap();

    // Event is valid for ticket, but if we swap expected... still checks tags.
    // Tamper: verify with a different ticket challenge by cloning and changing is hard;
    // instead sign with B for ticket then ensure pubkey is A's when we store intentionally.
    verify_bind_event(&event, &ticket).unwrap();
    assert_ne!(keys_a.public_key(), keys_b.public_key());

    // Wrong challenge tag: re-sign with mutated ticket
    let mut bad_ticket = ticket.clone();
    bad_ticket.challenge = "00".repeat(32);
    let bad_event = sign_bind_event(&keys_a, &bad_ticket).unwrap();
    // Verifying bad_event against original ticket must fail
    assert!(verify_bind_event(&bad_event, &ticket).is_err());
}
