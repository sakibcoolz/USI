-- Development fixtures. Local and explicitly approved non-production use only;
-- the seed command refuses to run when APP_ENV is staging or production.
--
-- Repeatable: fixed IDs and ON CONFLICT DO NOTHING make a second run a no-op.
--
-- Every user's password is the documented development value
-- "usi-dev-password" (bcrypt, cost 12). It is not a secret and must never be
-- used outside local development.
--
-- Fixture map:
--
--   tenant acme   (active)    alice: admin          bob:   viewer
--   tenant globex (active)    alice: auditor        carol: member_manager
--   platform administrator    ops (no tenant memberships)
--
-- alice is the shared user. The two tenants' roles grant non-overlapping
-- permission sets: acme roles cover tenant, role and grant management;
-- globex roles cover member and audit access.

INSERT INTO tenants (id, code, name, status) VALUES
    ('10000000-0000-7000-8000-000000000001', 'acme',   'Acme Corporation', 'active'),
    ('10000000-0000-7000-8000-000000000002', 'globex', 'Globex Inc.',      'active')
ON CONFLICT DO NOTHING;

INSERT INTO users (id, email, password_hash) VALUES
    ('20000000-0000-7000-8000-000000000001', 'alice@example.com', '$2a$12$PmNJTZv9AorSqNnyhCdB7OgWUs/CrzLxBVtY7EnhOr30XrbjS06y2'),
    ('20000000-0000-7000-8000-000000000002', 'bob@example.com',   '$2a$12$PmNJTZv9AorSqNnyhCdB7OgWUs/CrzLxBVtY7EnhOr30XrbjS06y2'),
    ('20000000-0000-7000-8000-000000000003', 'carol@example.com', '$2a$12$PmNJTZv9AorSqNnyhCdB7OgWUs/CrzLxBVtY7EnhOr30XrbjS06y2'),
    ('20000000-0000-7000-8000-000000000004', 'ops@example.com',   '$2a$12$PmNJTZv9AorSqNnyhCdB7OgWUs/CrzLxBVtY7EnhOr30XrbjS06y2')
ON CONFLICT DO NOTHING;

INSERT INTO platform_admins (user_id, note) VALUES
    ('20000000-0000-7000-8000-000000000004', 'development fixture')
ON CONFLICT DO NOTHING;

INSERT INTO tenant_users (id, tenant_id, user_id) VALUES
    -- acme
    ('30000000-0000-7000-8000-000000000001', '10000000-0000-7000-8000-000000000001', '20000000-0000-7000-8000-000000000001'),
    ('30000000-0000-7000-8000-000000000002', '10000000-0000-7000-8000-000000000001', '20000000-0000-7000-8000-000000000002'),
    -- globex
    ('30000000-0000-7000-8000-000000000003', '10000000-0000-7000-8000-000000000002', '20000000-0000-7000-8000-000000000001'),
    ('30000000-0000-7000-8000-000000000004', '10000000-0000-7000-8000-000000000002', '20000000-0000-7000-8000-000000000003')
ON CONFLICT DO NOTHING;

INSERT INTO roles (id, tenant_id, name, description) VALUES
    ('40000000-0000-7000-8000-000000000001', '10000000-0000-7000-8000-000000000001', 'admin',          'Manages the tenant profile, roles and grants'),
    ('40000000-0000-7000-8000-000000000002', '10000000-0000-7000-8000-000000000001', 'viewer',         'Reads the tenant profile and roles'),
    ('40000000-0000-7000-8000-000000000003', '10000000-0000-7000-8000-000000000002', 'auditor',        'Reads audit history'),
    ('40000000-0000-7000-8000-000000000004', '10000000-0000-7000-8000-000000000002', 'member_manager', 'Manages members and their roles')
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id
FROM (VALUES
    -- acme admin
    ('40000000-0000-7000-8000-000000000001'::uuid, 'tenant:read'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'tenant:update'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role:create'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role:read'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role:list'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role:update'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role:delete'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role_permission:read'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role_permission:grant'),
    ('40000000-0000-7000-8000-000000000001'::uuid, 'role_permission:revoke'),
    -- acme viewer
    ('40000000-0000-7000-8000-000000000002'::uuid, 'tenant:read'),
    ('40000000-0000-7000-8000-000000000002'::uuid, 'role:read'),
    ('40000000-0000-7000-8000-000000000002'::uuid, 'role:list'),
    -- globex auditor
    ('40000000-0000-7000-8000-000000000003'::uuid, 'audit:read'),
    ('40000000-0000-7000-8000-000000000003'::uuid, 'audit:list'),
    -- globex member_manager
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user:create'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user:read'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user:list'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user:update'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user:delete'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user_role:read'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user_role:assign'),
    ('40000000-0000-7000-8000-000000000004'::uuid, 'user_role:revoke')
) AS grant_spec (role_id, permission_key)
JOIN roles r ON r.id = grant_spec.role_id
JOIN permissions p ON p.key = grant_spec.permission_key
ON CONFLICT DO NOTHING;

INSERT INTO user_roles (tenant_id, tenant_user_id, role_id) VALUES
    ('10000000-0000-7000-8000-000000000001', '30000000-0000-7000-8000-000000000001', '40000000-0000-7000-8000-000000000001'), -- alice: acme admin
    ('10000000-0000-7000-8000-000000000001', '30000000-0000-7000-8000-000000000002', '40000000-0000-7000-8000-000000000002'), -- bob: acme viewer
    ('10000000-0000-7000-8000-000000000002', '30000000-0000-7000-8000-000000000003', '40000000-0000-7000-8000-000000000003'), -- alice: globex auditor
    ('10000000-0000-7000-8000-000000000002', '30000000-0000-7000-8000-000000000004', '40000000-0000-7000-8000-000000000004')  -- carol: globex member_manager
ON CONFLICT DO NOTHING;
