# Accounts and authentication

This app provides email-based authentication, OTP verification, role-aware
profiles, and password recovery. Seller reviews and manager endpoints are
implemented in the separate `manager` app.

## Roles

| Role | Capabilities |
| --- | --- |
| `CUSTOMER` | Shop and manage personal contact/delivery details. |
| `SELLER` | Maintain seller details and sign in while the application is pending or rejected. Product-selling APIs should require `IsApprovedSeller`. |
| `MANAGER` | Review seller applications through `/api/manager/`. Managers are created only from the Django admin and never receive admin-site privileges. |
| `ADMIN` | Access the Django admin at the configured `ADMIN_URL`; create manager accounts and manage platform accounts. |

All API role permissions require an authenticated, active, email-verified user.
Only active users whose role is exactly `ADMIN` can access the Django admin.
`is_admin` is derived from the role on every model save; `MANAGER` never maps
to Django staff/admin access.

## Registration and authentication flows

### Customer

```mermaid
sequenceDiagram
    participant C as Customer
    participant API as ShareBondhon API
    participant Mail as Email
    C->>API: POST /api/auth/register/customer/
    API->>Mail: Send six-digit OTP
    API-->>C: 201 Created (no JWT)
    C->>API: POST /api/auth/verify-otp/
    API-->>C: Verified account + access/refresh JWTs
    C->>API: POST /api/auth/login/ (later sign-ins)
    API-->>C: Role-aware JWT response
```

### Seller

```mermaid
sequenceDiagram
    participant S as Seller
    participant API as ShareBondhon API
    participant Mail as Email
    participant M as Manager
    S->>API: POST /api/auth/register/seller/ + shop details
    API->>API: Create unverified user + pending SellerProfile atomically
    API->>Mail: Send six-digit OTP
    API-->>S: 201 Created (no JWT)
    S->>API: POST /api/auth/verify-otp/
    API-->>S: Verified account + JWT (seller_status=pending)
    M->>API: Approve or reject seller application
    API->>Mail: Notify seller of review decision
```

OTP codes are generated with `secrets`, stored only as Django password hashes,
expire after five minutes, permit at most five incorrect attempts, and are
invalidated when a new code is issued. Resending has a 60-second cooldown.
Password reset uses a reset-purpose OTP followed by a five-minute signed reset
token and a separate confirmation request.

## Endpoint reference

| Method | Path | Access / purpose |
| --- | --- | --- |
| `POST` | `/api/auth/register/customer/` | Public; create a customer and email an OTP. |
| `POST` | `/api/auth/register/seller/` | Public; create a pending seller and email an OTP. |
| `POST` | `/api/auth/verify-otp/` | Public; verify registration OTP and return JWTs. |
| `POST` | `/api/auth/resend-otp/` | Public; resend a registration OTP with generic response. |
| `POST` | `/api/auth/login/` | Public; log in any verified role with email/password. |
| `POST` | `/api/auth/token/refresh/` | Public; rotate/refresh JWTs. |
| `POST` | `/api/auth/logout/` | Authenticated; blacklist the user's refresh token. |
| `GET`, `PATCH` | `/api/auth/profile/` | Verified user; read/update name and role-specific profile. |
| `POST` | `/api/auth/change-password/` | Verified user; validate old and new passwords. |
| `POST` | `/api/auth/password-reset/request/` | Public; request a reset OTP (generic response). |
| `POST` | `/api/auth/password-reset/verify-otp/` | Public; verify reset OTP and obtain reset token. |
| `POST` | `/api/auth/password-reset/confirm/` | Public; set a new password with reset token. |
| `GET` | `/api/manager/sellers/?status=pending` | Manager; paginated seller list, optionally filtered by status. |
| `GET` | `/api/manager/sellers/{id}/` | Manager; seller application detail. |
| `PATCH` | `/api/manager/sellers/{id}/approve/` | Manager; approve and email the seller. |
| `PATCH` | `/api/manager/sellers/{id}/reject/` | Manager; reject with a required reason and email the seller. |
| `GET` | `/api/schema/` | OpenAPI schema. |
| `GET` | `/api/docs/` | Swagger UI. |
| `GET` | `/api/redoc/` | ReDoc UI. |

The login and successful registration-OTP verification response contains
`access`, `refresh`, and `role`. Seller responses also contain `seller_status`.
Send access tokens using `Authorization: Bearer <access>`.

## Environment configuration

Install dependencies and create a local environment file:

```powershell
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Set a unique `SECRET_KEY` before deployment. `DEBUG=True` selects Django's
console email backend; `DEBUG=False` uses SMTP configuration. `ADMIN_URL`
defaults to `manage-portal/`; set it to a private, non-default path in each
environment. `FRONTEND_URL` is available for frontend-facing email links.
`CORS_ALLOWED_ORIGINS` is a comma-separated list.

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | Required Django signing secret. |
| `DEBUG` | Select development console email or production SMTP. |
| `ALLOWED_HOSTS` | Comma-separated allowed host names. |
| `FRONTEND_URL` | Frontend base URL for links in future email templates. |
| `ADMIN_URL` | Non-default Django admin path. |
| `CORS_ALLOWED_ORIGINS` | Allowed browser origins. |
| `EMAIL_HOST`, `EMAIL_PORT` | SMTP server and port in production. |
| `EMAIL_USE_TLS` | Enable SMTP TLS. |
| `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` | SMTP credentials. |
| `DEFAULT_FROM_EMAIL` | Sender address for account and review emails. |

Never commit `.env`; `.env.example` contains placeholders only.

## Creating administrators and managers

After installing dependencies and applying migrations, create the initial
administrator using Django's custom-user command:

```powershell
python manage.py migrate
python manage.py createsuperuser
```

`create_superuser` always creates a verified `ADMIN` role. Sign in at the path
configured by `ADMIN_URL`. From the Django admin's Users form, create a user
with role `MANAGER`; managers have no Django admin access and cannot create
other managers. Set their verification state from that form before they use
manager API endpoints.

## Tests and checks

```powershell
python -m pytest
python manage.py check
python manage.py makemigrations --check --dry-run
```

The test suite covers customer/seller registration, OTP expiry and attempt
limits, role isolation, admin access, login, password changes/resets, and
account-enumeration-safe reset responses.
