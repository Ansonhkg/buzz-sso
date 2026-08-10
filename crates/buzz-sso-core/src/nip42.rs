//! Minimal NIP-42 challenge/response (adapted from Buzz `buzz-auth`).
//!
//! Proves that after SSO bind, the **same key** still authenticates the normal way.

use nostr::{Event, EventBuilder, Keys, Kind, TagKind, Timestamp};
use url::Url;

use crate::error::{Result, SsoError};

const TIMESTAMP_TOLERANCE_SECS: u64 = 60;

/// Generate a random NIP-42 challenge (32 bytes hex).
pub fn generate_challenge() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn normalize_relay_url(raw: &str) -> String {
    let mut parsed = match Url::parse(raw) {
        Ok(u) => u,
        Err(_) => return raw.to_string(),
    };
    if let Some(host) = parsed.host_str() {
        if host == "localhost" || host == "::1" {
            let _ = parsed.set_host(Some("127.0.0.1"));
        }
    }
    let path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&path);
    parsed.to_string()
}

/// Sign a NIP-42 AUTH event (kind 22242).
pub fn sign_auth_event(keys: &Keys, challenge: &str, relay_url: &str) -> Result<Event> {
    let tags = vec![
        nostr::Tag::parse(vec!["relay", relay_url])
            .map_err(|e| SsoError::Config(e.to_string()))?,
        nostr::Tag::parse(vec!["challenge", challenge])
            .map_err(|e| SsoError::Config(e.to_string()))?,
    ];
    EventBuilder::new(Kind::Authentication, "")
        .tags(tags)
        .sign_with_keys(keys)
        .map_err(|e| SsoError::BindEventInvalid(e.to_string()))
}

/// Verify a NIP-42 AUTH event.
pub fn verify_auth_event(
    event: &Event,
    expected_challenge: &str,
    relay_url: &str,
) -> Result<()> {
    if event.kind != Kind::Authentication {
        return Err(SsoError::InvalidSignature);
    }

    event.verify().map_err(|_| SsoError::InvalidSignature)?;

    let challenge = event
        .tags
        .find(TagKind::Challenge)
        .and_then(|t| t.content())
        .ok_or(SsoError::ChallengeMismatch)?;

    if challenge != expected_challenge {
        return Err(SsoError::ChallengeMismatch);
    }

    let relay = event
        .tags
        .find(TagKind::Relay)
        .and_then(|t| t.content())
        .ok_or(SsoError::RelayUrlMismatch)?;

    if normalize_relay_url(relay) != normalize_relay_url(relay_url) {
        return Err(SsoError::RelayUrlMismatch);
    }

    let now = Timestamp::now().as_secs();
    let event_ts = event.created_at.as_secs();
    if now.abs_diff(event_ts) > TIMESTAMP_TOLERANCE_SECS {
        return Err(SsoError::EventExpired);
    }

    Ok(())
}
