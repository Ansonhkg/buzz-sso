//! Identity link storage: (community, provider, subject) → pubkey.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;

use crate::error::{Result, SsoError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityLink {
    pub community_id: String,
    pub provider: String,
    pub subject: String,
    pub pubkey: String,
    pub email: Option<String>,
    pub linked_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct IdentityStore {
    pool: SqlitePool,
}

impl IdentityStore {
    /// Open (or create) a SQLite database and run migrations.
    pub async fn open(database_url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| SsoError::Storage(e.to_string()))?
            .create_if_missing(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .map_err(|e| SsoError::Storage(e.to_string()))?;

        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS identity_links (
                community_id TEXT NOT NULL,
                provider     TEXT NOT NULL,
                subject      TEXT NOT NULL,
                pubkey       TEXT NOT NULL,
                email        TEXT,
                linked_at    TEXT NOT NULL,
                PRIMARY KEY (community_id, provider, subject)
            );
            CREATE INDEX IF NOT EXISTS idx_identity_links_pubkey
                ON identity_links (community_id, pubkey);
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| SsoError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Insert a link. Fails if subject is already bound to a *different* pubkey.
    pub async fn link(
        &self,
        community_id: &str,
        provider: &str,
        subject: &str,
        pubkey: &str,
        email: Option<&str>,
    ) -> Result<IdentityLink> {
        if let Some(existing) = self
            .get_by_subject(community_id, provider, subject)
            .await?
        {
            if existing.pubkey != pubkey {
                return Err(SsoError::IdentityConflict);
            }
            return Ok(existing);
        }

        let linked_at = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO identity_links (community_id, provider, subject, pubkey, email, linked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(community_id)
        .bind(provider)
        .bind(subject)
        .bind(pubkey)
        .bind(email)
        .bind(linked_at.to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| SsoError::Storage(e.to_string()))?;

        Ok(IdentityLink {
            community_id: community_id.to_string(),
            provider: provider.to_string(),
            subject: subject.to_string(),
            pubkey: pubkey.to_string(),
            email: email.map(|s| s.to_string()),
            linked_at,
        })
    }

    pub async fn get_by_subject(
        &self,
        community_id: &str,
        provider: &str,
        subject: &str,
    ) -> Result<Option<IdentityLink>> {
        let row = sqlx::query(
            r#"
            SELECT community_id, provider, subject, pubkey, email, linked_at
            FROM identity_links
            WHERE community_id = ? AND provider = ? AND subject = ?
            "#,
        )
        .bind(community_id)
        .bind(provider)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SsoError::Storage(e.to_string()))?;

        Ok(row.map(|r| row_to_link(r)).transpose()?)
    }

    pub async fn get_by_pubkey(
        &self,
        community_id: &str,
        pubkey: &str,
    ) -> Result<Vec<IdentityLink>> {
        let rows = sqlx::query(
            r#"
            SELECT community_id, provider, subject, pubkey, email, linked_at
            FROM identity_links
            WHERE community_id = ? AND pubkey = ?
            "#,
        )
        .bind(community_id)
        .bind(pubkey)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SsoError::Storage(e.to_string()))?;

        rows.into_iter().map(row_to_link).collect()
    }

    pub async fn list_community(&self, community_id: &str) -> Result<Vec<IdentityLink>> {
        let rows = sqlx::query(
            r#"
            SELECT community_id, provider, subject, pubkey, email, linked_at
            FROM identity_links
            WHERE community_id = ?
            ORDER BY linked_at ASC
            "#,
        )
        .bind(community_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SsoError::Storage(e.to_string()))?;

        rows.into_iter().map(row_to_link).collect()
    }
}

fn row_to_link(row: sqlx::sqlite::SqliteRow) -> Result<IdentityLink> {
    let linked_at_s: String = row.get("linked_at");
    let linked_at = DateTime::parse_from_rfc3339(&linked_at_s)
        .map_err(|e| SsoError::Storage(e.to_string()))?
        .with_timezone(&Utc);

    Ok(IdentityLink {
        community_id: row.get("community_id"),
        provider: row.get("provider"),
        subject: row.get("subject"),
        pubkey: row.get("pubkey"),
        email: row.get("email"),
        linked_at,
    })
}
