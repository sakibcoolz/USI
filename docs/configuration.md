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
| `JWT_ISSUER` | expected token issuer | | No | Phase 4 |
| `JWT_AUDIENCE` | expected token audience | | No | Phase 4 |
| `JWT_SIGNING_KEY` or key source | token signing material | | Yes | Phase 4 |
| `ACCESS_TOKEN_TTL` | short access-token lifetime | | No | Phase 4 |
| `REFRESH_TOKEN_TTL` | refresh-session lifetime | | No | Phase 4 |

## Rules

- In `staging` and `production`, `DATABASE_URL` must set `sslmode` to `require`, `verify-ca` or `verify-full`. It must also carry credentials, unless `PGPASSWORD` is set.
- Durations use Go syntax such as `30s`, `5m` or `1h`.
- Production rejects missing secrets, unsafe defaults and invalid durations.
- Secret values are held in `config.Secret`. Formatting, logging or JSON-encoding one prints `[REDACTED]`. Call `Reveal()` only at the point of use, such as when opening the database pool.
- Phase 4 adds the JWT settings, with their own validation and tests.

Configuration changes that affect security or compatibility require documentation and tests.
