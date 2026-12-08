# User management

Attestra has no open sign-up. People join through an **admin invite** or through SSO (OIDC/Keycloak).

## Users page (`/users`)
Admins and leads see users in their tenants with role, status, tenant, source (local or SSO) and last login.
Admins can change roles, disable or enable users, and issue password-reset links. Leads can invite and can disable or enable tester, reviewer, and client_viewer accounts in their tenants. Role changes and password-reset links stay admin-only.

| Who   | May invite                         | Disable / enable (tester, reviewer, client_viewer) | Change role / reset |
|-------|------------------------------------|----------------------------------------------------|---------------------|
| admin | any role                           | yes (any role; not the last admin)                 | yes                 |
| lead  | tester, reviewer, client_viewer    | yes (own tenant scope only)                        | no                  |

Rules:
- The last active admin cannot be demoted or disabled.
- Disabled users cannot sign in. Their session cookies and API keys are rejected on the next request.
- Users created by SSO show in the list with source `sso`; their passwords are managed in the identity provider.

## Invites and resets
- An invite has an email, a role, and an optional tenant. For `client_viewer`/`auditor` an engagement can be chosen,
  which sets the tenant. `client_viewer` invites need a tenant.
- Accepting an invite (or self-service registration) stores that address on `users.email`. Admin password reset
  emails that address (with a best-effort backfill from the accepted invite when `users.email` was empty).
- Each link carries a random single-use token. Only its SHA-256 hash is stored (`user_invites`).
  Invites expire after 72 hours (`ATTESTRA_INVITE_TTL_HOURS`), resets after 24 hours (`ATTESTRA_RESET_TTL_HOURS`).
- The link is shown once to copy. Branded HTML invite/reset mail is sent when `ATTESTRA_SMTP_HOST` is set
  (also `ATTESTRA_SMTP_PORT`, `_USER`, `_PASSWORD`, `_FROM`, `_STARTTLS`) and an address is known.
  It is off by default. Link origins prefer `ATTESTRA_PUBLIC_URL` over the request Host header.
  If SMTP is on but the user has no email on file, the admin still gets the copyable link.
- Accepting (`/invite/<token>`) sets a username and password; resetting (`/reset/<token>`) sets a new password.
  Passwords need at least 12 characters, at least 4 distinct characters, and must not equal the username.
  They are hashed with scrypt like all local passwords.
- Accept and reset are limited to 10 attempts per minute per IP.
- Issuing a new reset revokes older unused resets for that user. Disabling a user revokes their pending links.

## API
| Method | Path | Who |
|--------|------|-----|
| GET | `/api/users?tenant_id=` | admin, lead |
| GET | `/api/users/invites` | admin, lead |
| POST | `/api/users/invites` `{email, role, tenant_id?, engagement_id?, ttl_hours?}` | admin, lead |
| DELETE | `/api/users/invites/{id}` | admin, lead |
| POST | `/api/users/{id}/role` `{role}` | admin |
| POST | `/api/users/{id}/disable`, `/enable` | admin; lead (tester/reviewer/client_viewer in scope) |
| POST | `/api/users/{id}/reset-password` | admin |
| POST | `/api/invites/accept` `{token, username, password, display_name?}` | public, rate-limited |
| POST | `/api/password-reset` `{token, password}` | public, rate-limited |

## Audit
Events: `user.invite`, `user.invite_revoke`, `user.invite_accept`, `user.password_reset_issued`,
`user.password_reset`, `user.role_change`, `user.disable`, `user.enable`. Tokens are never logged.

## Storage
Migration `0014_user_invites` adds `user_invites` (Postgres RLS: tenant isolation) and `users.last_login_at`.
