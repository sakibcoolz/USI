# Glossary

- **Tenant:** An organization whose managed data and authorization are isolated from other organizations.
- **Global user:** A login identity identified across the platform, typically by normalized email.
- **Membership:** The relationship between a global user and one tenant, including tenant-specific status.
- **Role:** A tenant-owned named collection of permissions.
- **Permission:** A stable `resource:action` capability.
- **Effective permissions:** The union of permissions granted by all active roles assigned to a membership.
- **Access token:** A short-lived signed JWT bound to a user, tenant and session.
- **Refresh token:** A high-entropy rotating credential used to obtain new tokens; only its digest is stored.
- **Session:** Server-side tenant-bound authentication state supporting rotation and revocation.
- **Platform administrator:** A separately governed actor performing platform-level tenant operations.
- **Tenant administrator:** A member authorized through tenant RBAC to manage resources within one tenant.
- **Soft delete:** Marking a record deleted without physically removing it.
- **Audit log:** Append-only evidence of authentication and privileged changes.
- **Authorization version:** Tenant-scoped value incremented when grants change to invalidate cached decisions.
- **Graphify:** A generated code-navigation index used to locate dependencies; source remains authoritative.
