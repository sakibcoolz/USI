# Configuration reference

Configuration is supplied through environment variables or an approved secret manager. `internal/config` loads and validates it at startup. Startup fails with a message that names every invalid setting, and the message never includes secret values. `.env.example` contains safe placeholders only. Copy it to the git-ignored `.env` for local Docker Compose.

| Setting | Purpose | Default | Secret | Available from |
|---|---|---|---|---|
| `APP_ENV` | `local`, `test`, `staging` or `production` | `local` | No | Phase 1 |
| `HTTP_ADDR` | server listen address, `host:port` or `:port` | `:8080` | No | Phase 1 |
| `DATABASE_URL` | PostgreSQL `postgres://` URL | none, required | Yes | Phase 1 |
| `DB_MAX_OPEN_CONNS` | process connection ceiling, at least 1 | `10` | No | Phase 1 |
| `DB_MAX_IDLE_CONNS` | idle connection ceiling, at most `DB_MAX_OPEN_CONNS` | `5` | No | Phase 1 |
| `DB_CONN_MAX_LIFETIME` | connection recycling period, a Go duration | `30m` | No | Phase 1 |
| `LOG_LEVEL` | `debug`, `info`, `warn` or `error` | `info` | No | Phase 1 |
| `SHUTDOWN_TIMEOUT` | graceful shutdown budget, a Go duration | `15s` | No | Phase 1 |
| `BCRYPT_COST` | bcrypt work factor for passwords, 4 to 15; at least 12 in `staging` and `production` | `12` | No | Phase 3 |
| `JWT_SIGNING_KEY` | base64 of a 32-byte Ed25519 seed that signs access tokens; generate with `make jwt-key` | none, required by the API | Yes | Phase 4 |
| `JWT_ISSUER` | `iss` claim issued and required; no spaces | `usi` | No | Phase 4 |
| `JWT_AUDIENCE` | `aud` claim issued and required; no spaces | `usi-api` | No | Phase 4 |
| `ACCESS_TOKEN_TTL` | access-token lifetime, 1m to 15m | `10m` | No | Phase 4 |
| `REFRESH_TOKEN_TTL` | absolute session lifetime from login, 1h to 720h; rotation does not extend it | `168h` | No | Phase 4 |
| `AUTHZ_CACHE_SIZE` | per-replica permission cache, in memberships, 0 to 1000000; `0` disables it | `10000` | No | Phase 7 |
| `RATE_LIMIT_LOGIN_IP` | login attempts per client address, as `N/window` such as `20/1m`; `0` disables | `20/1m` | No | Phase 7 |
| `RATE_LIMIT_LOGIN_ACCOUNT` | login attempts per tenant code and email, or per platform email | `10/15m` | No | Phase 7 |
| `RATE_LIMIT_REFRESH_IP` | refresh attempts per client address | `60/1m` | No | Phase 7 |
| `DOCS_ENABLED` | serve the API reference at `GET /docs` and the contract at `GET /openapi.yaml`; `true` or `false` | `true` | No | Phase 8 |

## Rules

- In `staging` and `production`, `DATABASE_URL` must set `sslmode` to `require`, `verify-ca` or `verify-full`. It must also carry credentials, unless `PGPASSWORD` is set.
- Durations use Go syntax such as `30s`, `5m` or `1h`.
- Production rejects missing secrets, unsafe defaults and invalid durations.
- Secret values are held in `config.Secret`. Formatting, logging or JSON-encoding one prints `[REDACTED]`. Call `Reveal()` only at the point of use, such as when opening the database pool.
- The JWT settings are loaded by `config.LoadAuth`, only in the API; `usi-migrate` does not need them. The signing key is parsed into an Ed25519 key and never appears in errors or formatted output. See [ADR 0004](adr/0004-access-tokens-and-sessions.md).
- Changing `JWT_SIGNING_KEY` invalidates outstanding access tokens (at most `ACCESS_TOKEN_TTL` old); clients recover with one refresh.

Configuration changes that affect security or compatibility require documentation and tests.
- Rate-limit windows are between `1s` and `24h`, and `N` is at least 1. The counters are shared by every replica through PostgreSQL, so each limit applies to the whole deployment, not per replica. See [ADR 0007](adr/0007-audit-trail-permission-cache-and-rate-limits.md).
- The permission cache is always correct, at any size: every request reads the tenant's `authz_version` and only an entry for that version is used. The size bounds memory, about 100 bytes plus the permission keys per cached membership. Size it at about the number of memberships active at once on one replica.
- `DOCS_ENABLED=false` removes both documentation routes; they then return `404`. The contract is public either way, since it describes no secrets. See [ADR 0008](adr/0008-published-api-reference.md).
- Size `DB_MAX_OPEN_CONNS` against the database connection budget across all replicas (`docs/deployment.md`).
