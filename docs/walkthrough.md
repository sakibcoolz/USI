# API walkthrough

This walkthrough runs the main API flow against a running service loaded with the development seeds. You sign in to one organization and call protected routes. Then you see the `401`, `403` and `404` rules, refresh and log out, and use platform administration.

There are three ways to run it:

- **Scripted:** `make walkthrough` (or `scripts/walkthrough.sh`) runs every step below with `curl` and `jq`, checks each status code, and stops at the first unexpected answer. Set `BASE_URL` for a service that is not at `http://localhost:8080`.
- **In a browser:** open <http://localhost:8080/docs>. The specification's *Getting started* section describes the same steps with **Try it out** and **Authorize**.
- **By hand:** follow the commands below.

## Before you start

Start the stack and load the seeds, as described in the [README](../README.md#quick-start):

```sh
make up && make seed
B=http://localhost:8080
```

Every seeded user's password is the development-only value `usi-dev-password`.

| User | Tenant `acme` | Tenant `globex` |
|---|---|---|
| `alice@example.com` | Administrator | auditor |
| `bob@example.com` | viewer (`tenant:read`, `role:read`, `role:list`) | none |
| `carol@example.com` | none | Administrator, member_manager |
| `ops@example.com` | Platform administrator, no memberships | |

## 1. Sign in to one organization

```sh
curl -s $B/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"tenant_code":"acme","email":"alice@example.com","password":"usi-dev-password"}' | tee login.json
ALICE=$(jq -r .data.access_token login.json)
REFRESH=$(jq -r .data.refresh_token login.json)
```

The response holds a 10-minute access token and a refresh token, both bound to acme. A wrong password, an unknown email, or a tenant the user does not belong to all return the same `401 invalid_credentials`.

## 2. Call protected routes

```sh
curl -s $B/api/v1/tenant                                  # 401 authentication_required: no token
curl -s $B/api/v1/tenant -H "Authorization: Bearer $ALICE" # 200: acme, chosen by the token
curl -s "$B/api/v1/users?page_size=1" -H "Authorization: Bearer $ALICE"
# 200, with meta.next_cursor: pass it back as ?cursor=... for the next page
```

Create a role, grant it a permission, and read the audit history the two changes wrote:

```sh
ROLE=$(curl -s $B/api/v1/roles -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
  -d '{"name":"walkthrough"}' | jq -r .data.id)                                  # 201
curl -s $B/api/v1/roles/$ROLE/permissions -H "Authorization: Bearer $ALICE" \
  -H 'Content-Type: application/json' -d '{"permission":"role:read"}'           # 201
curl -s "$B/api/v1/audit-logs?target_type=role&target_id=$ROLE" -H "Authorization: Bearer $ALICE"
# 200: role.permission_granted, then role.created, newest first
```

## 3. Isolation and authorization

```sh
# carol's globex membership: 404, exactly as for an ID that does not exist
curl -s $B/api/v1/users/30000000-0000-7000-8000-000000000004 -H "Authorization: Bearer $ALICE"

BOB=$(curl -s $B/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"tenant_code":"acme","email":"bob@example.com","password":"usi-dev-password"}' | jq -r .data.access_token)
curl -s $B/api/v1/users -H "Authorization: Bearer $BOB"   # 403 permission_denied: bob lacks user:list

curl -s -X DELETE $B/api/v1/roles/$ROLE -H "Authorization: Bearer $ALICE"   # 204: clean up
```

## 4. Refresh and log out

```sh
ALICE=$(curl -s $B/api/v1/auth/refresh -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}" | jq -r .data.access_token)   # 200: a new pair; the old refresh token is spent
curl -s -X POST $B/api/v1/auth/logout -H "Authorization: Bearer $ALICE"   # 204
curl -s $B/api/v1/tenant -H "Authorization: Bearer $ALICE"   # 401 session_revoked: immediately, not at expiry
```

Presenting a refresh token that was already used revokes its whole session.

## 5. Platform administration

```sh
OPS=$(curl -s $B/api/v1/platform/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ops@example.com","password":"usi-dev-password"}' | jq -r .data.access_token)
curl -s $B/api/v1/platform/tenants -H "Authorization: Bearer $OPS"   # 200: every organization
curl -s $B/api/v1/users -H "Authorization: Bearer $OPS"              # 403: platform tokens cannot act inside a tenant
```

## Rate limits

Login is limited to 20 attempts a minute per client address and 10 per 15 minutes per account. Each scripted run makes four login attempts, two of them for alice (one fails on purpose), so a sixth run within 15 minutes reaches alice's account limit. The answer is then `429 rate_limited` with `Retry-After`. Wait, or reset the local counters with `docker compose exec postgres psql -U usi -d usi -c 'DELETE FROM rate_limits'`.
