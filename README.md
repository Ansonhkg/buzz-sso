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
    subgraph workspace["~/Projects/buzz-fork/buzz-sso"]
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
cd ~/Projects/buzz-fork/buzz-sso

# unit tests (local RSA JWT, in-memory SQLite)
cargo test -p buzz-sso-core

# full HTTP path with demo tokens
./scripts/poc.sh
```

`poc.sh` starts the server in **demo mode** (mints RS256 ID tokens itself),
runs `buzz-sso poc`, and exits.

### Google-shaped OIDC (vercel-labs/emulate)

Uses [vercel-labs/emulate](https://github.com/vercel-labs/emulate) as a **local Google OIDC**
IdP (authorization UI + ID tokens). No Google Cloud project, no network.

```bash
# one shot (starts emulate + server, runs OAuth → bind → NIP-42)
./scripts/poc-google.sh

# interactive: open the emulate "Sign in to Google" picker in a browser
OPEN_BROWSER=1 ./scripts/poc-google.sh
```

| Piece | Value |
|-------|--------|
| Emulate | `http://localhost:4002` (`npx emulate@0.9.0 --service google`) |
| Seed | [`emulate.config.yaml`](./emulate.config.yaml) |
| Client id | `buzz-sso-poc.apps.googleusercontent.com` |
| ID token alg | **HS256** with secret `emulate-google-jwt-secret` (empty JWKS) |
| Server profile | `BUZZ_SSO_PROFILE=emulate-google` |

Important: real Google uses **RS256 + JWKS**. Emulate Google uses **HS256** with a
fixed secret and publishes `jwks_uri` with `keys: []`. The server’s `emulate-google`
profile enables that HMAC path so the **same verify → bind → NIP-42** code runs.

Manual two-process flow:

```bash
# terminal 1 — IdP
./scripts/start-emulate-google.sh

# terminal 2 — SSO server
export BUZZ_SSO_ISSUER=http://localhost:4002
export BUZZ_SSO_AUDIENCE=buzz-sso-poc.apps.googleusercontent.com
export BUZZ_SSO_PROFILE=emulate-google
export BUZZ_SSO_DEMO=false
cargo run -p buzz-sso-server

# terminal 3 — or just use ./scripts/poc-google.sh
```

### Demo mint (no IdP)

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

## Integrating into Buzz

Yes — this repo is meant as a **portable design + library sketch** for Buzz, not a
permanent side product. The rule stays the same in production:

> OIDC proves the human once. **NIP-42 / NIP-98 + Nostr keys** remain the only
> way to talk to the relay.

### Mapping (POC → Buzz monorepo)

| This package | Buzz home | Notes |
|--------------|-----------|--------|
| `buzz-sso-core::oidc` | New `buzz-oidc` crate **or** module under `buzz-auth` | JWKS cache, claim checks; host-scoped config |
| `buzz-sso-core::bind` | Relay HTTP + signed bind event | Prefer a real kind in `buzz-core/src/kind.rs` (or extend identity-binding) |
| `buzz-sso-core::store` | `buzz-db` + migration | Generalize unused `users.okta_user_id` → `identity_links` |
| `buzz-sso-core::nip42` | **Already exists** in `buzz-auth` | Do **not** reimplement; delete POC copy on merge |
| `buzz-sso-server` routes | `buzz-relay` HTTP surface | Host = community (same tenant rule as everything else) |
| `buzz-sso-cli` | Temporary | Desktop onboarding + maybe `buzz-cli` later |
| Demo `/demo/mint` | Delete | Real Google / Okta / Keycloak only |

### Suggested integration shape

```mermaid
flowchart TB
    subgraph desktop["desktop / mobile"]
      UI["Continue with Google"]
      KEY["Local nsec<br/>keyring + backup"]
      WS["NIP-42 WebSocket"]
    end

    subgraph relay["buzz-relay"]
      OIDC["OIDC verify + bind ticket"]
      BIND["Verify bind event"]
      DB["identity_links + membership"]
      N42["Existing NIP-42 AUTH"]
    end

    UI --> OIDC
    OIDC --> KEY
    KEY --> BIND
    BIND --> DB
    KEY --> WS
    WS --> N42
    N42 --> DB
```

### Concrete PR slices (recommended order)

1. **Schema** — migration: `identity_links(community_id, provider, subject, pubkey, email, linked_at)`; stop using bare `okta_user_id` long-term.
2. **Library** — land `oidc` + ticket logic in `buzz-auth` (or `buzz-oidc`); unit tests with synthetic RS256 (as here).
3. **Relay HTTP** — host-scoped `POST /auth/oidc/verify` + `POST /auth/oidc/bind` (narrow surface; no cookie session for EVENT/REQ).
4. **Membership policy hook** (optional same PR or next) — after successful bind, apply invite / domain / SSO rules (see below).
5. **Desktop** — onboarding button: system browser OIDC → deep link → sign bind → existing NIP-42 connect.
6. **Delete** demo mint; enable Google/Okta only via operator config.

### What *not* to merge from this POC

- SQLite as production store (Buzz uses Postgres).
- In-process ticket map without Redis/DB if multi-node.
- Hard-coded community `"default"` — always take community from **request host**.
- Replacing `buzz-auth` NIP-42 with the POC copy.

### Upstream references (Buzz)

- NIP-42: `crates/buzz-auth/src/nip42.rs`
- Kind registry: `crates/buzz-core/src/kind.rs`
- Tenant/host: multi-tenant docs + relay host resolution
- Schema stub: `users.okta_user_id` in `migrations/0001_initial_schema.sql`
- Membership enforcement: `BUZZ_REQUIRE_RELAY_MEMBERSHIP` / NIP-43
- Invites: `buzz-relay` `invite_token` module

---

## Next proofs (not done here)

This POC stopped at **crypto + link + NIP-42**. Three common follow-ons:

### 1. Google UI (real social login UX)

**Goal:** User clicks “Continue with Google” in desktop/mobile and ends with a bound key — no curl, no demo mint.

| Work | Why |
|------|-----|
| Google Cloud OAuth client (Web + desktop redirect / loopback or custom scheme) | Real IdP |
| Authorization Code + **PKCE** in desktop (Tauri) / mobile | No password grant |
| Deep link or loopback callback into the app | Return `code` / tokens to client |
| Server-side code exchange **or** pure public client + ID token to `/auth/oidc/verify` | Same verify path as POC |
| UX: loading, cancel, error, “wrong Google account” | Product polish |
| E2E: Playwright or manual checklist against a test Google project | Proof |

**POC expansion (still isolated):** keep `buzz-sso-server`; add a tiny static page or Tauri shell that runs Google OIDC and calls the existing verify/bind APIs. Success = same DB row + NIP-42 without `/demo/mint`.

**Effort (order of magnitude):** days for desktop loopback path; longer for polished mobile + multi-community client ids.

---

### 2. Recovery (lost device / reinstall)

**Goal:** User can get back into their **same** npub (or a controlled rebind) using Google again — without the server holding the raw nsec forever.

| Approach | What you prove | Cost / tradeoff |
|----------|----------------|-----------------|
| **A. Encrypted backup only** | User has NIP-49 / password backup; Google only re-proves `sub` for account linking UI | Lowest risk; recovery = restore backup, not Google alone |
| **B. Server-assisted re-wrap** | After Google re-auth, server helps unlock a blob only that `sub` can re-request | Needs KMS design; threat model: IdP + server collusion |
| **C. Custodial signing** | Server holds nsec; Google session ⇒ server signs NIP-42 | Easy UX, breaks Buzz sovereignty story |

**Minimum recovery POC (recommended):**

1. On first bind: client encrypts nsec (password or device key) → user saves backup file.
2. On new machine: user restores backup **or** generates new key and **admin/old-key** rebind (no silent takeover — already enforced).
3. Optional: Google re-auth shows “this Google is linked to pubkey X” so UX can guide restore.

**Not a one-liner** — recovery is a product + threat-model decision, not just another HTTP route.

---

### 3. Full Buzz membership policy

**Goal:** After bind, the user is (or is not) a **relay / community member** under real Buzz rules — not only a row in `identity_links`.

Buzz already has separate concepts:

| Mechanism | Role today |
|-----------|------------|
| NIP-42 AUTH | “I control this key” |
| NIP-43 / `BUZZ_REQUIRE_RELAY_MEMBERSHIP` | “This key is on the relay membership list” |
| Invites (`invite_token`, redeem flows) | How humans join closed communities |
| Channel membership (NIP-29) | Access to a channel after relay admit |
| `users.okta_user_id` stub | Intended enterprise link (unused in app code) |

**What to build to *prove* policy:**

```text
OIDC bind succeeds
    → policy engine decides:
         - open community: auto-admit pubkey
         - invite required: only if invite token matches email/sub
         - SSO domain: only if email ends with @company.com
         - deny: linked but not member (read-only wall / MembershipDenied UI)
    → write NIP-43 membership / internal membership row as Buzz already does
    → desktop can open community (same path as invite redeem)
```

| Work item | Proof |
|-----------|--------|
| Policy config per community (open / invite / domain allowlist) | Table or relay config |
| Hook after `identity_links` insert | Calls existing membership admit API |
| Integration test with membership **enforced** | Unlinked key cannot post; linked+admitted can |
| Invite + SSO | Redeem invite only if Google email matches invitee |
| Desktop `MembershipDenied` / pending states | UX matches current onboarding gates |

**Isolated POC path:** extend `buzz-sso-server` with a fake `members` table + “require membership” flag that NIP-42 verify checks. **Buzz path:** call real membership after bind inside `buzz-relay` — don’t reimplement NIP-43 here long-term.

**Effort:** medium — mostly wiring to existing Buzz admission, not inventing a new ACL system.

---

### Suggested sequencing

```mermaid
flowchart LR
  A["✅ Done<br/>verify → bind → NIP-42"] --> B["Google UI<br/>real OIDC UX"]
  A --> C["Membership policy<br/>admit after bind"]
  B --> D["Desktop onboarding<br/>in Buzz monorepo"]
  C --> D
  D --> E["Recovery<br/>backup + re-link rules"]
```

1. **Membership hook** (high value for enterprise SSO; uses existing Buzz primitives).  
2. **Google UI** (proves product path humans will use).  
3. **Recovery** (only after key custody product choice is fixed).

---

## Success criteria (this POC — done)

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
