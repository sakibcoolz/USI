# ADR 0004: Access tokens, sessions and platform login

- Status: Accepted (2026-12-06)
- Date: 2026-12-04
- Deciders: USI maintainers
- Supersedes:
- Superseded by:
- Amended by: [ADR 0005](0005-roles-and-effective-permissions.md) (tenant requests also resolve effective permissions); [ADR 0007](0007-audit-trail-permission-cache-and-rate-limits.md) (login and refresh rate limits; the session check returns `authz_version`)

## Context

Phase 4 authenticates email/password identities and issues credentials valid for one active organization. `docs/security.md` and `docs/design.md` set the general rules:

- short-lived access JWTs with issuer, audience, subject, tenant, session, type, issued-at and expiry;
- opaque refresh tokens stored only as digests;
- atomic rotation with reuse detection;
- status checks on login and refresh.

Four questions remained open:

1. The signing algorithm and key handling.
2. How platform administrators sign in. ADR 0003 created `platform_admins`, but the schema's sessions are tenant-bound.
3. What happens to access tokens already issued when a session is revoked or a user, membership or organization is disabled.
4. What concurrent refreshes of one token do.

## Decision

**Signing.** Access tokens are JWTs signed with EdDSA (Ed25519).

- `JWT_SIGNING_KEY` holds the base64 encoding of a 32-byte seed. Only the API loads it, through `config.LoadAuth`. `usi-migrate` never sees it.
- The header carries `kid`: the first 12 bytes of SHA-256 over the public key, in base64url.
- Verification accepts only `EdDSA` with the known `kid`. `none`, HMAC algorithms and unknown keys are rejected.
- Verification checks `iss` (`JWT_ISSUER`), `aud` (`JWT_AUDIENCE`), `exp` (required) and `iat`, with 30 seconds of clock-skew leeway.
- Signature verification happens before any claim check, so an expired forgery is reported as invalid, not as expired.
- The library is `github.com/golang-jwt/jwt/v5`.

**Claims.**

| Claim | Value |
|---|---|
| `iss`, `aud` | Configured issuer and audience |
| `sub` | Global user ID |
| `iat`, `exp` | Issue time and expiry. `ACCESS_TOKEN_TTL` defaults to 10 minutes and may be 1 to 15 minutes |
| `sid` | Session ID |
| `tid` | Tenant ID. Present only on tenant tokens |
| `token_type` | `tenant_access` or `platform_access` |

Membership and permissions are not in the token. The per-request check reads the membership. Phase 5 resolves permissions.

**Refresh tokens.**

- Each refresh token is 32 random bytes in base64url, with a kind prefix: `usi_rt_` for tenant tokens and `usi_prt_` for platform tokens. The prefix helps secret scanners. A token of the wrong kind is rejected before any database lookup.
- Only SHA-256 of the whole string is stored.
- A session lives for `REFRESH_TOKEN_TTL` (default 7 days, 1 to 720 hours) from login. That is an absolute lifetime: rotation issues a new token with the same expiry.

**Login.**

- `POST /api/v1/auth/login` takes `tenant_code`, `email` and `password`. The code only selects the caller's verified, active membership.
- The user, membership and tenant must all be active.
- Every failure returns the same `401 invalid_credentials`. The cases include an unknown email, a wrong password, an unknown tenant, no membership, an inactive membership, a suspended tenant, a disabled user and a password over 72 bytes.
- Each failure path performs exactly one bcrypt comparison. When no identity exists, the comparison runs against a dummy hash made at startup with `BCRYPT_COST`. Response timing therefore does not reveal which emails exist.

**Refresh** (`POST /api/v1/auth/refresh`). One transaction:

1. Lock the refresh token row and its session (`SELECT … FOR UPDATE OF rt, s`).
2. Refuse when:
   - the token was already rotated (reuse): the session is revoked with `refresh_reuse` and that revocation commits; the call returns `session_revoked`;
   - the session is revoked: `session_revoked`;
   - the token has expired: `token_expired`;
   - the user, membership or tenant is inactive: `session_revoked`.
3. Otherwise, mark the token rotated and insert its replacement.

The tenant always comes from the stored session. The request body has only `refresh_token`, and unknown fields are rejected. A refresh credential therefore cannot mint credentials for another tenant.

**Concurrent refresh.** Two requests with the same token serialize on the row lock. Under PostgreSQL's READ COMMITTED isolation the waiting transaction re-reads the row, finds it rotated and treats it as reuse. One request succeeds, the others get `session_revoked`, and the session is revoked, including the winner's new tokens. Clients must not refresh one token in parallel. This is strict by design: a replayed refresh token is indistinguishable from theft.

**Logout.**

- `POST /api/v1/auth/logout` revokes the access token's session with reason `logout`.
- It uses a new access class, `tenant_session`: an authenticated tenant member with no catalog permission. `tenant_member` routes must still declare a permission.

**Revocation of issued access tokens.**

- Every authenticated request runs one indexed query. For tenant tokens it confirms that the session exists, matches the token's tenant and user, is not revoked or expired, and that the user, membership and tenant are active. For platform tokens it confirms the platform session is live, the user is active and the user still holds a platform grant.
- Revocation, suspension, member removal, disabling a user and revoking a grant therefore apply on the next request, not at token expiry. A failed check returns `401 session_revoked`.
- The cost is one primary-key lookup with three or four joins per request. Phase 7 may cache it, keyed on `authz_version` and session state, if measurements require it.

**Platform login.**

- `POST /api/v1/platform/auth/login|refresh|logout` handles platform administrators.
- Migration 0006 adds `platform_sessions` and `platform_refresh_tokens`. They follow the same rotation, reuse and digest rules, without a tenant.
- Platform tokens (`platform_access`, no `tid`) are refused (`403`) on tenant routes. Tenant tokens are refused on platform routes. Refresh tokens of one kind are invalid at the other kind's endpoint.
- `usi-migrate platform-admin revoke` now also revokes the user's platform sessions (reason `grant_revoked`), in the same statement that removes the grant.

**Errors.** `401` responses carry `WWW-Authenticate: Bearer realm="usi"`. The codes, all of them already in the catalog:

| Code | When |
|---|---|
| `authentication_required` | No `Authorization` header |
| `invalid_credentials` | Failed login, or a malformed, wrongly signed or wrong-type token |
| `token_expired` | Expired access or refresh token |
| `session_revoked` | Revoked session, reuse, or an inactive user, membership, tenant or grant |

Token responses carry `Cache-Control: no-store` and `Pragma: no-cache`. Access tokens are accepted only in the `Authorization` header, never in query strings, so they never reach access logs.

## Consequences

- **Immediate revocation:** every protected request costs one database round trip. Accepted, because suspension and removal must take effect immediately.
- **Phase boundary:** tenant principals carry no permissions until Phase 5 resolves roles and Phase 6 adds route permission middleware. Until then every `tenant_member` route answers `403` to real tokens. Logout and all platform routes work end to end.
- **Key rotation:** deploying a new key invalidates outstanding access tokens, which live at most 15 minutes. Refresh tokens are opaque and unaffected, so clients recover with one refresh. A verification-key list can be added later without changing the token format.
- **Strict reuse detection:** a client that refreshes twice in parallel loses its session. This is documented in OpenAPI.
- **Dummy-hash cost:** if `BCRYPT_COST` changes, older stored hashes keep their old cost while the dummy hash uses the new one. Login timing for known and unknown emails then differs until users' hashes are upgraded. Rehash-on-login can be added later.
- **Rate limiting:** the login and refresh rate limits required by `docs/security.md` are not part of this phase. They need state shared across replicas, and are left to Phase 7. Until then, the bcrypt cost and the generic error are the only brute-force defense, and failed logins appear only in access logs.

## Alternatives considered

- **HS256 shared secret.** Rejected. Every verifier could mint tokens, and HMAC keys invite algorithm-confusion bugs.
- **Hand-written JWT code.** Rejected in favor of a widely used library with an explicit algorithm allow-list.
- **Short TTL only, with no per-request check.** Rejected. Suspension and removal would take up to one token lifetime to apply.
- **A grace window for concurrent refresh.** Rejected for now. It weakens reuse detection, and nothing yet needs parallel refresh.
- **A platform pseudo-tenant in `sessions`.** Rejected for the same reasons as in ADR 0003. Platform sessions must never satisfy tenant foreign keys.
- **Deferring platform login.** Rejected. Platform routes would stay unreachable, and ADR 0003 committed to platform tokens in Phase 4.

## Validation

- **Unit tests (`internal/session`):**
  - token issue and verify; expiry with and without skew; `alg: none`; HS256 signed with the public key; foreign keys; tampering; unknown or missing `kid`; wrong `iss` or `aud`; missing `exp`; type and claim-shape mismatches;
  - refresh-token format and kind separation;
  - the login failure matrix, checking for exactly one password comparison per path;
  - refresh refusals, including reuse revocation that commits;
  - logout, and verification of both token types;
  - `Authorization` header parsing.
- **PostgreSQL integration tests (`tests/integration/auth_test.go`):**
  - incorrect credentials; expired and invalid access tokens; expired refresh tokens;
  - a suspended tenant, an inactive membership and a disabled user;
  - concurrent refresh: exactly one winner, and the session ends revoked with `refresh_reuse`;
  - rotation and reuse;
  - refresh never crossing tenants;
  - platform sessions, grant revocation, and token-type separation.
- `config` tests cover key parsing and bounds, and check that the key never appears in errors or formatted output.
