//! Bind tickets + signed Nostr bind events.
//!
//! After OIDC proves `sub`, the client must prove control of a Nostr key by
//! signing a short-lived challenge. That is the entire "social login → key"
//! bridge for this POC.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nostr::{Event, EventBuilder, Keys, Kind, Tag};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{Result, SsoError};
use crate::oidc::OidcClaims;

/// POC bind event kind (ephemeral custom). Not registered with Buzz mainline.
pub const KIND_SSO_BIND: u16 = 24250;

/// How long a bind ticket lives.
pub const DEFAULT_TICKET_TTL: Duration = Duration::from_secs(300);

/// Issued after successful OIDC verification. Single-use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindTicket {
    pub ticket_id: String,
    pub challenge: String,
    pub community_id: String,
    pub provider: String,
    pub subject: String,
    pub email: Option<String>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone)]
struct TicketRecord {
    ticket: BindTicket,
    created: Instant,
    used: bool,
}

/// In-memory single-use ticket store (swap for Redis/DB in production).
#[derive(Default)]
pub struct TicketStore {
    inner: Mutex<HashMap<String, TicketRecord>>,
    ttl: Duration,
}

impl TicketStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    pub async fn issue(
        &self,
        community_id: impl Into<String>,
        provider: impl Into<String>,
        claims: &OidcClaims,
    ) -> BindTicket {
        let challenge = random_hex(32);
        let ticket = BindTicket {
            ticket_id: Uuid::new_v4().to_string(),
            challenge,
            community_id: community_id.into(),
            provider: provider.into(),
            subject: claims.sub.clone(),
            email: claims.email.clone(),
            expires_at_unix: chrono::Utc::now().timestamp() + self.ttl.as_secs() as i64,
        };

        let mut guard = self.inner.lock().await;
        guard.insert(
            ticket.ticket_id.clone(),
            TicketRecord {
                ticket: ticket.clone(),
                created: Instant::now(),
                used: false,
            },
        );
        ticket
    }

    /// Consume a ticket if valid and unused.
    pub async fn consume(&self, ticket_id: &str) -> Result<BindTicket> {
        let mut guard = self.inner.lock().await;
        // Drop expired
        guard.retain(|_, r| r.created.elapsed() < self.ttl && !r.used);

        let record = guard.get_mut(ticket_id).ok_or(SsoError::TicketInvalid)?;
        if record.used {
            return Err(SsoError::TicketInvalid);
        }
        if record.created.elapsed() >= self.ttl {
            return Err(SsoError::TicketExpired);
        }
        if chrono::Utc::now().timestamp() > record.ticket.expires_at_unix {
            return Err(SsoError::TicketExpired);
        }
        record.used = true;
        Ok(record.ticket.clone())
    }

    /// Peek without consuming (for tests).
    pub async fn get(&self, ticket_id: &str) -> Option<BindTicket> {
        let guard = self.inner.lock().await;
        guard.get(ticket_id).map(|r| r.ticket.clone())
    }
}

/// Build a signed bind event for a ticket.
pub fn sign_bind_event(keys: &Keys, ticket: &BindTicket) -> Result<Event> {
    let tags = vec![
        tag("ticket", &ticket.ticket_id)?,
        tag("challenge", &ticket.challenge)?,
        tag("provider", &ticket.provider)?,
        tag("sub", &ticket.subject)?,
        tag("community", &ticket.community_id)?,
    ];

    EventBuilder::new(Kind::Custom(KIND_SSO_BIND), "")
        .tags(tags)
        .sign_with_keys(keys)
        .map_err(|e| SsoError::BindEventInvalid(e.to_string()))
}

/// Verify a bind event matches the ticket and has a valid signature.
pub fn verify_bind_event(event: &Event, ticket: &BindTicket) -> Result<()> {
    if event.kind != Kind::Custom(KIND_SSO_BIND) {
        return Err(SsoError::BindEventInvalid(format!(
            "expected kind {KIND_SSO_BIND}, got {}",
            event.kind
        )));
    }

    event
        .verify()
        .map_err(|_| SsoError::InvalidSignature)?;

    let ticket_tag = tag_value(event, "ticket")?;
    let challenge_tag = tag_value(event, "challenge")?;
    let provider_tag = tag_value(event, "provider")?;
    let sub_tag = tag_value(event, "sub")?;

    if ticket_tag != ticket.ticket_id {
        return Err(SsoError::BindEventInvalid("ticket tag mismatch".into()));
    }
    if challenge_tag != ticket.challenge {
        return Err(SsoError::ChallengeMismatch);
    }
    if provider_tag != ticket.provider {
        return Err(SsoError::BindEventInvalid("provider mismatch".into()));
    }
    if sub_tag != ticket.subject {
        return Err(SsoError::BindEventInvalid("sub mismatch".into()));
    }

    // Timestamp freshness (±5 min for POC)
    let now = chrono::Utc::now().timestamp() as u64;
    let created = event.created_at.as_secs();
    if now.abs_diff(created) > 300 {
        return Err(SsoError::EventExpired);
    }

    Ok(())
}

fn tag(name: &str, value: &str) -> Result<Tag> {
    Tag::parse(vec![name, value]).map_err(|e| SsoError::BindEventInvalid(e.to_string()))
}

fn tag_value(event: &Event, name: &str) -> Result<String> {
    for t in event.tags.iter() {
        let s = t.clone().to_vec();
        if s.first().map(|x| x.as_str()) == Some(name) {
            return s
                .get(1)
                .cloned()
                .ok_or_else(|| SsoError::BindEventInvalid(format!("empty tag {name}")));
        }
    }
    Err(SsoError::BindEventInvalid(format!("missing tag {name}")))
}

fn random_hex(nbytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Shared ticket store handle.
pub type SharedTicketStore = Arc<TicketStore>;
