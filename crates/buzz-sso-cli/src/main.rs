//! End-to-end POC client (no desktop UI).
//!
//! ```text
//! buzz-sso poc              # demo mint → bind → NIP-42
//! buzz-sso google-poc --id-token …  # external OIDC token → bind → NIP-42
//! ```

use anyhow::{bail, Context, Result};
use buzz_sso_core::bind::{sign_bind_event, BindTicket, KIND_SSO_BIND};
use buzz_sso_core::nip42::sign_auth_event;
use clap::{Parser, Subcommand};
use nostr::{Keys, Kind};
use serde::Deserialize;
use serde_json::json;

#[derive(Parser, Debug)]
#[command(name = "buzz-sso", about = "Buzz SSO POC CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Demo-mint path: mint → verify → bind → NIP-42.
    Poc {
        #[arg(long, default_value = "http://127.0.0.1:8799")]
        base_url: String,
        #[arg(long, default_value = "poc-user-1")]
        sub: String,
        #[arg(long, default_value = "alice@example.com")]
        email: String,
        #[arg(long, env = "BUZZ_SSO_NSEC_HEX")]
        secret_key_hex: Option<String>,
    },
    /// Google / emulate path: given an ID token, verify → bind → NIP-42.
    GooglePoc {
        #[arg(long, default_value = "http://127.0.0.1:8799")]
        base_url: String,
        /// OIDC ID token from Google or vercel-labs/emulate.
        #[arg(long, env = "BUZZ_SSO_ID_TOKEN")]
        id_token: String,
        #[arg(long, env = "BUZZ_SSO_NSEC_HEX")]
        secret_key_hex: Option<String>,
    },
    /// Generate a new Nostr keypair and print hex pubkey + secret.
    Keygen,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Commands::Keygen => {
            let keys = Keys::generate();
            println!("pubkey={}", keys.public_key().to_hex());
            println!("secret={}", keys.secret_key().to_secret_hex());
        }
        Commands::Poc {
            base_url,
            sub,
            email,
            secret_key_hex,
        } => run_demo_poc(&base_url, &sub, &email, secret_key_hex).await?,
        Commands::GooglePoc {
            base_url,
            id_token,
            secret_key_hex,
        } => run_token_poc(&base_url, &id_token, secret_key_hex).await?,
    }
    Ok(())
}

fn load_keys(secret_key_hex: Option<String>) -> Result<Keys> {
    if let Some(hex_sk) = secret_key_hex {
        Keys::parse(&hex_sk).context("parse secret key")
    } else {
        Ok(Keys::generate())
    }
}

async fn run_demo_poc(
    base_url: &str,
    sub: &str,
    email: &str,
    secret_key_hex: Option<String>,
) -> Result<()> {
    let http = reqwest::Client::new();
    let base = base_url.trim_end_matches('/');
    let keys = load_keys(secret_key_hex)?;

    println!("== buzz-sso POC (demo mint) ==");
    println!("pubkey={}", keys.public_key().to_hex());

    println!("\n[1/5] POST /demo/mint");
    let mint: serde_json::Value = http
        .post(format!("{base}/demo/mint"))
        .json(&json!({ "sub": sub, "email": email }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id_token = mint["id_token"]
        .as_str()
        .context("id_token missing")?
        .to_string();
    println!("  id_token length={}", id_token.len());

    complete_bind_and_nip42(&http, base, &keys, &id_token).await
}

async fn run_token_poc(
    base_url: &str,
    id_token: &str,
    secret_key_hex: Option<String>,
) -> Result<()> {
    let http = reqwest::Client::new();
    let base = base_url.trim_end_matches('/');
    let keys = load_keys(secret_key_hex)?;

    println!("== buzz-sso POC (external ID token / Google shape) ==");
    println!("pubkey={}", keys.public_key().to_hex());
    println!("id_token length={}", id_token.len());

    complete_bind_and_nip42(&http, base, &keys, id_token).await
}

async fn complete_bind_and_nip42(
    http: &reqwest::Client,
    base: &str,
    keys: &Keys,
    id_token: &str,
) -> Result<()> {
    println!("\n[2/5] POST /auth/oidc/verify");
    let verify: VerifyResponse = http
        .post(format!("{base}/auth/oidc/verify"))
        .json(&json!({ "id_token": id_token }))
        .send()
        .await?
        .error_for_status()
        .context("verify failed — check issuer/audience/profile (emulate-google needs HS256 hmac)")?
        .json()
        .await?;
    println!(
        "  ticket={} subject={} email={:?} challenge_len={}",
        verify.bind_ticket,
        verify.subject,
        verify.email,
        verify.challenge.len()
    );

    println!("\n[3/5] sign bind event (kind {KIND_SSO_BIND})");
    let ticket = BindTicket {
        ticket_id: verify.bind_ticket.clone(),
        challenge: verify.challenge.clone(),
        community_id: verify.community_id.clone(),
        provider: "oidc".into(),
        subject: verify.subject.clone(),
        email: verify.email.clone(),
        expires_at_unix: verify.expires_at_unix,
    };
    let bind_event = sign_bind_event(keys, &ticket)?;
    println!("  event_id={}", bind_event.id);

    println!("\n[4/5] POST /auth/oidc/bind");
    let bind: BindResponse = http
        .post(format!("{base}/auth/oidc/bind"))
        .json(&json!({
            "bind_ticket": verify.bind_ticket,
            "event": bind_event,
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if !bind.ok {
        bail!("bind failed");
    }
    println!("  linked pubkey={}", bind.pubkey);
    assert_eq!(bind.pubkey, keys.public_key().to_hex());

    println!("\n[5/5] NIP-42 challenge + AUTH");
    let ch: ChallengeResponse = http
        .post(format!("{base}/auth/nip42/challenge"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let auth = sign_auth_event(keys, &ch.challenge, &ch.relay_url)?;
    assert_eq!(auth.kind, Kind::Authentication);

    let nip42: serde_json::Value = http
        .post(format!("{base}/auth/nip42/verify"))
        .json(&json!({
            "challenge": ch.challenge,
            "event": auth,
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    println!("  nip42={}", nip42);
    if nip42["ok"] != true {
        bail!("NIP-42 verify failed");
    }

    let links: serde_json::Value = http
        .get(format!("{base}/auth/oidc/links"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("\n== SUCCESS ==");
    println!("{}", serde_json::to_string_pretty(&links)?);
    Ok(())
}

#[derive(Debug, Deserialize)]
struct VerifyResponse {
    bind_ticket: String,
    challenge: String,
    subject: String,
    email: Option<String>,
    community_id: String,
    expires_at_unix: i64,
}

#[derive(Debug, Deserialize)]
struct BindResponse {
    ok: bool,
    pubkey: String,
}

#[derive(Debug, Deserialize)]
struct ChallengeResponse {
    challenge: String,
    relay_url: String,
}
