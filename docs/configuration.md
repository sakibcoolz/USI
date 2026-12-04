# Configuration reference

Configuration is supplied through environment variables or an approved secret manager and validated at startup. The eventual `.env.example` contains safe placeholders only.

| Setting | Purpose | Secret |
|---|---|---|
| `APP_ENV` | local, test, staging or production | No |
| `HTTP_ADDR` | server listen address | No |
| `DATABASE_URL` | PostgreSQL connection string | Yes |
| `DB_MAX_OPEN_CONNS` | process connection ceiling | No |
| `DB_MAX_IDLE_CONNS` | idle connection ceiling | No |
| `DB_CONN_MAX_LIFETIME` | connection recycling period | No |
| `JWT_ISSUER` | expected token issuer | No |
| `JWT_AUDIENCE` | expected token audience | No |
| `JWT_SIGNING_KEY` or key source | token signing material | Yes |
| `ACCESS_TOKEN_TTL` | short access-token lifetime | No |
| `REFRESH_TOKEN_TTL` | refresh-session lifetime | No |
| `LOG_LEVEL` | structured logging threshold | No |
| `SHUTDOWN_TIMEOUT` | graceful shutdown budget | No |

Production rejects missing secrets, unsafe defaults and invalid durations. Secret values are never printed. Configuration changes that affect security or compatibility require documentation and tests.
