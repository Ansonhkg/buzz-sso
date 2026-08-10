# buzz-sso-core

Extractable library for **OIDC identity → Nostr key binding**.

This package is intentionally **not** part of the Buzz monorepo. It mirrors the
smallest Buzz-relevant auth ideas (NIP-42 challenge shape, signed events) so the
SSO approach can be proven in isolation and later ported back as a thin layer
in `buzz-relay` / `buzz-auth`.

## Modules

| Module | Responsibility |
|--------|----------------|
| `oidc` | Verify OIDC ID tokens via JWKS (`iss` / `aud` / `exp` / `sub`) |
| `bind` | Single-use tickets + signed bind events (kind `24250`) |
| `store` | SQLite `identity_links` table |
| `nip42` | Challenge/response AUTH to prove the key still works |

## Not included (on purpose)

- Full Buzz relay, channels, membership policy
- Desktop / mobile UI
- Custodial key storage
- Google-specific code (any OIDC issuer works)

## Tests

```bash
cargo test -p buzz-sso-core
```

Unit tests mint local RS256 JWTs — no Docker required.
