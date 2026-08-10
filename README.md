# buzz-sso

**Isolated POC:** OIDC social/SSO login → bind to a Nostr key → normal NIP-42 auth.

This repo is **not** the Buzz monorepo. It extracts the minimum building blocks so
the approach can be proven, packaged, and tested without dragging in relay,
desktop, or agent code.

Google (or Keycloak / any OIDC IdP) is the same once you have an ID token:
**JWT + JWKS**. The IdP never becomes the session for the relay.

---

## Does it work?

**Yes.** Re-run anytime:

```bash
cargo test -p buzz-sso-core   # offline, no Docker
./scripts/poc.sh              # full HTTP path (demo tokens)
```

Last verified: unit tests **3/3 pass**; `poc.sh` completes mint → verify → bind → NIP-42 with `ok: true`.

---

## What did we prove?

| # | Claim | Proven by |
|---|--------|-----------|
| 1 | An OIDC **ID token** can be verified locally (JWKS, `iss` / `aud` / `exp` / `sub`) without trusting the client | `oidc` + unit tests |
| 2 | Verification alone is not enough — the user must **prove control of a Nostr key** (signed bind event) | `bind` + unit tests |
| 3 | A single-use **bind ticket** prevents replay of the OIDC proof | ticket consume + unit tests |
| 4 | `(community, provider, subject) → pubkey` can be **persisted** and looked up | SQLite `identity_links` |
| 5 | Linking the same subject to a **different** pubkey is rejected (no silent takeover) | conflict test |
| 6 | After bind, the **same key** still does normal **NIP-42** AUTH — OIDC is not a second session protocol | NIP-42 step in tests + `poc.sh` |
| 7 | The whole chain works over **HTTP** (not only in-process) | `./scripts/poc.sh` |

### Explicitly **not** proven (out of scope for this POC)

- Real Google OAuth UI / mobile deep links  
- Production membership / invite policy  
- Key recovery if the user loses `nsec`  
- Multi-tenant isolation under a full Buzz relay  
- Custodial keys or “login without ever seeing a key”

---

## Diagrams

### End-to-end flow

```mermaid
sequenceDiagram
    autonumber
    participant U as User / CLI
    participant IdP as OIDC IdP<br/>(demo / Keycloak / Google)
    participant S as buzz-sso-server
    participant DB as identity_links<br/>(SQLite)

    U->>IdP: Sign in (or POST /demo/mint)
    IdP-->>U: ID token (JWT)

    U->>S: POST /auth/oidc/verify { id_token }
    S->>S: Verify JWT via JWKS<br/>iss, aud, exp, sub
    S-->>U: bind_ticket + challenge

    U->>U: Sign kind:24250 bind event<br/>with local Nostr key
    U->>S: POST /auth/oidc/bind { ticket, event }
    S->>S: Verify sig + tags match ticket
    S->>S: Consume ticket (single-use)
    S->>DB: INSERT (community, oidc, sub) → pubkey
    S-->>U: { ok, pubkey, subject }

    U->>S: POST /auth/nip42/challenge
    S-->>U: challenge + relay_url
    U->>U: Sign kind:22242 AUTH event
    U->>S: POST /auth/nip42/verify { challenge, event }
    S->>DB: Lookup links by pubkey
    S-->>U: { ok, pubkey, linked_identities }
```

### Building blocks (package)

```mermaid
flowchart LR
    subgraph core["buzz-sso-core"]
        OIDC["oidc<br/>JWT + JWKS"]
        TICKET["bind<br/>ticket + challenge"]
        EVENT["bind<br/>signed Nostr event"]
        STORE["store<br/>identity_links"]
        NIP42["nip42<br/>AUTH challenge"]
    end

    JWT["OIDC ID token"] --> OIDC
    OIDC --> TICKET
    TICKET --> EVENT
    EVENT --> STORE
    STORE --> NIP42
    NIP42 --> OK["Session still = Nostr key"]
```

### What is *not* the model

```mermaid
flowchart TB
    subgraph wrong["❌ Do not do this"]
        G1[Google / OIDC token] --> R1[Relay AUTH / every request]
    end

    subgraph right["✅ What this POC does"]
        G2[Google / OIDC token] --> B[One-time bind]
        B --> K[Nostr keypair]
        K --> R2[NIP-42 + signed events]
    end
```

### Data model

```mermaid
erDiagram
    IDENTITY_LINKS {
        text community_id PK
        text provider PK
        text subject PK
        text pubkey
        text email
        text linked_at
    }
```

```text
PRIMARY KEY (community_id, provider, subject)
→ one OIDC subject maps to one pubkey per community
```

### Component map

```mermaid
flowchart TB
    subgraph workspace["~/Projects/buzz-sso"]
        CORE["buzz-sso-core<br/>library package"]
        SRV["buzz-sso-server<br/>Axum HTTP"]
        CLI["buzz-sso-cli<br/>poc client"]
        SRV --> CORE
        CLI --> CORE
    end

    CLI -->|HTTP| SRV
    SRV --> SQLITE[(SQLite)]
    SRV -.->|optional| KC[Keycloak]
```

---

## Workspace

| Crate | Role |
|-------|------|
| [`buzz-sso-core`](crates/buzz-sso-core) | **Package** — OIDC verify, tickets, bind, store, NIP-42 |
| [`buzz-sso-server`](crates/buzz-sso-server) | Tiny Axum HTTP surface for the POC |
| [`buzz-sso-cli`](crates/buzz-sso-cli) | One-command end-to-end client |

---

## Quick proof (no Docker)

```bash
cd ~/Projects/buzz-sso

# unit tests (local RSA JWT, in-memory SQLite)
cargo test -p buzz-sso-core

# full HTTP path with demo tokens
./scripts/poc.sh
```

`poc.sh` starts the server in **demo mode** (mints RS256 ID tokens itself),
runs `buzz-sso poc`, and exits. That is the entire success criterion.

### Manual two-terminal flow

```bash
# terminal 1
cargo run -p buzz-sso-server
# listens on http://127.0.0.1:8799

# terminal 2
cargo run -p buzz-sso-cli -- poc
```

---

## HTTP API

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/demo/mint` | Dev-only: mint ID token `{ sub, email? }` |
| `POST` | `/auth/oidc/verify` | Body `{ id_token }` → bind ticket + challenge |
| `POST` | `/auth/oidc/bind` | Body `{ bind_ticket, event }` → identity link |
| `GET`  | `/auth/oidc/links` | List links for community |
| `POST` | `/auth/nip42/challenge` | Issue NIP-42 challenge |
| `POST` | `/auth/nip42/verify` | Verify AUTH event for same key |
| `GET`  | `/health` | Liveness |

---

## Optional: real Keycloak OIDC

```bash
docker compose up -d
# admin UI: http://127.0.0.1:8180  (admin / admin)
# realm: buzz-sso, client: buzz-sso-poc, user: alice / alice
```

```bash
export BUZZ_SSO_ISSUER=http://127.0.0.1:8180/realms/buzz-sso
export BUZZ_SSO_AUDIENCE=buzz-sso-poc
export BUZZ_SSO_DEMO=false
cargo run -p buzz-sso-server
```

Then obtain an ID token from Keycloak (password grant for local only):

```bash
curl -s -X POST \
  'http://127.0.0.1:8180/realms/buzz-sso/protocol/openid-connect/token' \
  -d 'client_id=buzz-sso-poc' \
  -d 'grant_type=password' \
  -d 'username=alice' \
  -d 'password=alice' \
  -d 'scope=openid email' | jq -r .id_token
```

POST that token to `/auth/oidc/verify` and continue the bind flow with the CLI
or curl + a signed event.

---

## What this maps to in Buzz later

| Here | Buzz home |
|------|-----------|
| `oidc` module | New thin crate or `buzz-auth` |
| `bind` ticket + event | Relay HTTP + kind (or extend binding) |
| `identity_links` | Migration (generalize `okta_user_id`) |
| `nip42` | Existing `buzz-auth` NIP-42 (keep as-is) |
| demo mint | Delete; use real Google/Keycloak only |

**Do not** replace NIP-42 with OIDC sessions. Port only: verify → bind → store.

---

## Success criteria (POC done)

1. Invalid JWT rejected  
2. Valid JWT + valid bind → row in SQLite  
3. Ticket replay rejected  
4. Subject already linked to another pubkey → conflict  
5. Same key passes NIP-42 after bind  

`cargo test -p buzz-sso-core` covers 1–5 without a server.  
`./scripts/poc.sh` covers them over HTTP.

---

## License

Apache-2.0 (aligned with Buzz).
