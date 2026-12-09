# Secure Authentication API with JWT and Role Based Access

A small Django REST Framework training project. It demonstrates email based login, short lived JWT access tokens, rotated and revocable refresh tokens, administrator controlled specialist registration, and role checked sample endpoints.

## Stack

Python 3.12, Django 5.2 LTS, Django REST Framework, SimpleJWT with blacklist support, django-cors-headers, drf-spectacular, SQLite, and Django's built in test framework.

## Project layout

```text
config/                 Django settings, root URLs, ASGI and WSGI
accounts/               Custom user, serializers, permissions, API and tests
accounts/migrations/    Initial custom-user migration
accounts/management/    Interactive first-admin command
docs/design-report.md   Security design discussion
requirements.txt        Pinned direct dependencies
```

## Windows setup

From PowerShell in this directory:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

When Django first starts with `DEBUG=True`, it silently replaces missing or placeholder signing keys in `.env` with stable, independent random values. The generated values are not printed, and `.env` is ignored by Git. Do not replace them with `.env.example` placeholders. The two keys must be at least 32 characters and must differ. If `DEBUG=False`, missing, short, placeholder, or identical signing keys stop startup.

```powershell
python manage.py check
python manage.py migrate
python manage.py create_first_admin
python manage.py runserver
```

The admin command prompts for the password without displaying it. It refuses to create another ADMIN after one already exists. Passwords must pass Django's four configured validators.

Run tests with:

```powershell
python manage.py test accounts -v 2
```

## Environment variables

See `.env.example`. `DJANGO_SECRET_KEY` signs Django sessions and related framework data. `JWT_SIGNING_KEY` separately signs JWTs. `DEBUG` defaults to true for local learning; production must set it false. `ALLOWED_HOSTS` and `CORS_ALLOWED_ORIGINS` are comma separated explicit lists. Throttling defaults to five login attempts per minute per IP and ten registrations per hour per authenticated user.

## Dependency security review

Direct dependencies are pinned in `requirements.txt`. Versions were reviewed on December 9, 2026 against project release information and security advisories. Django is pinned to the current 5.2 LTS security release (5.2.20); DRF is pinned to 3.18.3, after 2026 request-parsing and content-negotiation advisories affecting earlier releases (the relevant fixes start at 3.18.2). SimpleJWT 5.5.1 remains its latest published release, and its maintainer advisory page showed no published advisories at review time. PyPI reports no build provenance for that SimpleJWT release, so the version pin does not independently attest to the artifact's origin; review the upstream release and checksum before production use. django-cors-headers 4.9.0, drf-spectacular 0.30.0, python-dotenv 1.2.4, and PyJWT 2.15.1 are pinned to current compatible releases. Django-facing package metadata includes Python 3.12 and Django 5.2 support; Python-only dependencies support Python 3.12. This is a point-in-time review, not a guarantee that dependencies are vulnerability-free; update pins and rerun security checks regularly.

Sources: [Django 5.2.20 security release](https://www.djangoproject.com/weblog/2026/dec/02/security-releases/), [Django supported releases](https://www.djangoproject.com/download/#supported-versions), [DRF security advisories](https://github.com/encode/django-rest-framework/security/advisories) including [the October 2026 parser advisory](https://github.com/encode/django-rest-framework/security/advisories/GHSA-3547-9m27-7rxg), [SimpleJWT release](https://pypi.org/project/djangorestframework-simplejwt/), [SimpleJWT advisories](https://github.com/jazzband/djangorestframework-simplejwt/security/advisories), [django-cors-headers](https://pypi.org/project/django-cors-headers/), [drf-spectacular](https://pypi.org/project/drf-spectacular/), [python-dotenv](https://pypi.org/project/python-dotenv/), and [PyJWT](https://pypi.org/project/PyJWT/).

## API

Swagger UI: <http://127.0.0.1:8000/api/docs/>  
OpenAPI JSON: <http://127.0.0.1:8000/api/schema/>

All protected endpoints use `Authorization: Bearer <access-token>`.

| Method | Endpoint | Access | Purpose |
| --- | --- | --- | --- |
| POST | `/api/auth/register/` | ADMIN | Create a SPECIALIST |
| POST | `/api/auth/login/` | Anonymous | Obtain access and refresh JWTs |
| POST | `/api/auth/token/refresh/` | Anonymous | Rotate a refresh token |
| POST | `/api/auth/logout/` | Authenticated | Blacklist caller's refresh token |
| GET | `/api/admin/ping/` | ADMIN | Admin role sample |
| GET | `/api/specialist/ping/` | SPECIALIST | Specialist role sample |

### PowerShell requests

PowerShell's `curl` alias can differ from curl; use `curl.exe` explicitly:

```powershell
$login = curl.exe -s -X POST http://127.0.0.1:8000/api/auth/login/ -H "Content-Type: application/json" -d '{"email":"admin@example.test","password":"replace-me"}' | ConvertFrom-Json
$access = $login.access
curl.exe -i -X GET http://127.0.0.1:8000/api/admin/ping/ -H "Authorization: Bearer $access"
curl.exe -i -X POST http://127.0.0.1:8000/api/auth/register/ -H "Authorization: Bearer $access" -H "Content-Type: application/json" -d '{"email":"specialist@example.test","password":"replace-with-strong-password"}'
curl.exe -i -X POST http://127.0.0.1:8000/api/auth/token/refresh/ -H "Content-Type: application/json" -d '{"refresh":"paste-refresh-token"}'
curl.exe -i -X POST http://127.0.0.1:8000/api/auth/logout/ -H "Authorization: Bearer $access" -H "Content-Type: application/json" -d '{"refresh":"paste-refresh-token"}'
```

Login returns `access` and `refresh`. Access expires after 10 minutes; refresh after 7 days, with refresh rotation and blacklist enabled. Unknown email and wrong password produce the same generic 401 response. An inactive user's refresh is rejected. Logout requires a valid access token and a refresh token belonging to that same user.

API errors use `{ "error": { "code": "...", "message": "...", "fields": {} } }`. Validation detail appears in `fields`; messages intentionally avoid exposing exception internals.

## Security notes and limitations

The custom user is set in `AUTH_USER_MODEL` before the first migration. Passwords use Django's password hashers and are write-only in API input. Roles are read from the authenticated database user, rather than trusting the JWT's role claim. Registration cannot set privileged flags or role. CORS has an explicit origin allowlist. Development fallback secrets are random per process and appropriate only for local use; set strong independent environment secrets for any persistent deployment. Use HTTPS, production secret storage, DEBUG=False, restricted ALLOWED_HOSTS and CORS origins, a production database, secure cookie/proxy configuration, monitoring, backup, and operational key rotation before deployment.

Refresh token rotation replaces the role claim using the current database role. Authorization still uses the database-backed user. Logout blacklists refresh credentials. JWT access tokens are self-contained and may remain accepted until their 10-minute expiry; this is a bounded risk window, not immediate revocation. IP based anonymous throttling can be affected by proxies and distributed attackers. SQLite and the local configuration are for training, not a production deployment recipe. See `docs/design-report.md`.

