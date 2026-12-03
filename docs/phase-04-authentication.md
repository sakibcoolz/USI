# Phase 4 — Authentication and tenant-scoped sessions

Authenticate an email/password identity and issue credentials valid for one active organization.

## Implementation

- Verify bcrypt password hashes. At login, use the requested organization code only to select a verified active membership. Issue a short-lived signed access JWT and a tenant-bound refresh credential. Document token type, subject, tenant, expiry, issuer, audience and session identifier.
- Rotate refresh credentials atomically, persist only their digests, and revoke sessions on logout. Check tenant and membership status before login and refresh. Keep secrets out of responses and logs.
- Define expiry and revocation behavior for access tokens already issued when an account or organization is disabled.

## Acceptance criteria

Test incorrect credentials, expired tokens, invalid signatures, suspended tenants and concurrent refresh attempts. A refresh credential for one tenant must never mint credentials for another.
