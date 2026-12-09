# Design Report: Secure Authentication API

## Scope and identity model

This project demonstrates authentication and basic role based authorization for a small training API. Django's custom `User` model uses a unique email address as `USERNAME_FIELD`, stores a role (`ADMIN` or `SPECIALIST`), and retains the usual active and staff flags. The manager normalizes email consistently and calls `set_password`, so the database stores Django's encoded password hash rather than the supplied password. The API never serializes passwords back to clients.

The custom model is selected in `AUTH_USER_MODEL` before the first migration because Django's built in auth tables, foreign keys, permissions, and migrations refer to the configured user model. Swapping it after the project has migrated requires data migration and schema surgery. This project makes the decision at the start and has one initial accounts migration.

The first administrator is created with an interactive management command. The password is read through a hidden prompt, confirmed, checked against the configured validators, hashed, and never printed. New accounts can only be created by an authenticated ADMIN, and the registration serializer always assigns SPECIALIST. It rejects fields such as `role`, `is_staff`, and `is_superuser`, preventing mass assignment from becoming privilege escalation. This policy fits the assignment's invitation style; it does not provide public self-service onboarding or recovery.

## Password and token choices

All four standard Django password validators are enabled: minimum length, common-password rejection, numeric-only rejection, and user-attribute similarity. These checks improve password selection but do not make a reused or phished password safe. Deployments should add monitoring, secure recovery and stronger risk controls appropriate to their users.

Access tokens last ten minutes, limiting the normal period in which a stolen access token can be replayed. Refresh tokens last seven days to avoid frequent reauthentication. Rotation issues a new refresh token when a refresh is used, and SimpleJWT's blacklist app marks the old token unusable. Reuse of the old refresh credential is rejected. Logout blacklists the refresh token presented by the authenticated user and refuses a token for another user.

JWTs contain a subject/user identifier, role snapshot, expiration (`exp`), and standard token metadata. SimpleJWT validates the signature and loads the user from the database for authenticated API calls; custom permissions compare the database role. Refresh rotation explicitly replaces the inherited role snapshot with the current database role in both newly returned tokens. The role claim remains informational, not the authorization source. An inactive account is rejected for login, refresh, and authenticated requests.

## Threats and mitigations

**Brute force:** Login is throttled by anonymous client address, with a configurable default of five attempts per minute. Registration has a configurable authenticated-user rate. Throttles slow basic automation but are not a complete defense: distributed sources, shared NATs, proxy misconfiguration, and cache behavior can weaken them. Production deployments should configure trusted proxy handling, centralized throttling, monitoring, and incident response.

**User enumeration and timing:** Unknown email and incorrect password follow the same generic 401 response. The implementation calls Django's authentication backend, whose password hasher behavior reduces obvious timing differences, but database lookups and operational effects can still differ. The API does not claim perfect timing indistinguishability. Password reset and registration responses need similar review if added later.

**Token theft and replay:** TLS is required in deployment to protect credentials in transit. Short access lifetime constrains the access-token replay window. Refresh rotation plus blacklisting makes a used refresh token unusable. A stolen, not-yet-used refresh token can still be used by its thief; rotation can help detect later reuse but this demo does not implement family-wide revocation or alerts. Do not place bearer tokens in logs, URLs, browser local storage by default, or source control.

**Logout and revocation:** JWT access tokens are self-contained. Logout revokes refresh capability but does not make an already issued access token disappear. It can remain usable until expiration, at most ten minutes under the configured lifetime, unless the user is deactivated or another server-side control intervenes. Immediate access-token revocation would require additional state such as a denylist or a different session design, with availability and storage tradeoffs.

**Privilege escalation and stale roles:** Registration accepts only the intended input fields and explicitly rejects attempted privileged fields. Role permission checks use the database-backed user loaded by SimpleJWT, so a role change takes effect on the next request even if an older access token still contains a stale role claim. Database administrators and management interfaces remain privileged trust boundaries.

## Secrets, dependencies, and deployment boundaries

The project separates the Django secret from the JWT signing key, reads them from environment variables, keeps `.env` out of Git, uses explicit CORS origins, and defaults to local SQLite. On first startup with DEBUG enabled, missing or placeholder values are replaced with independent random keys written to the ignored `.env` file. They remain stable across restarts and are never printed. Production rejects missing, short, placeholder, and identical keys. Production must use secret-managed keys and `DEBUG=False`, a real deployment database, HTTPS, restrictive hosts and origins, secure proxy settings, logging that redacts credentials, key rotation, backups, and operational monitoring.

The pins were reviewed on December 9, 2026 using official release pages and maintainer advisories. Django 5.2.20 includes the December 2026 security release fixes. DRF 3.18.3 is newer than the 2026 advisories affecting older releases; the October parser advisory lists 3.18.2 as patched. SimpleJWT 5.5.1 had no published maintainer advisories at the time checked, but PyPI does not report build provenance for it. Absence of advisories or provenance is not proof that a package is free of defects or that a pin attests artifact origin. This review is time-bounded and does not replace recurring dependency updates and vulnerability scanning. SQLite and this sample authorization policy are not a complete production identity service.

