# Self-Hosting Guide

This guide covers environment configuration, database modes, the required Supabase RPC contract, and security considerations for running `go-log-management-system`.

## Prerequisites

- **Go `1.25.0`** or newer (see `go.mod`)
- **CGO enabled** with a working C compiler (required by `github.com/mattn/go-sqlite3`)
- Optional external services for Supabase Cloud signup:
  - A **Supabase** project with the unified `supabase/schema.sql` applied
  - A **Cloudflare Turnstile** widget (site key + secret key)
  - A **Resend** account with a verified sender domain

## Build and Run

```bash
go build -o log-server .
./log-server
```

Default listen address is `:8080`. Override with `-addr :9090` (or `127.0.0.1:8080` behind a reverse proxy).

## Environment Variables (`.env`)

`loadDotEnv` in `main.go` loads `.env` at startup without overwriting already-exported shell variables. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

| Variable | Scope | Purpose |
|---|---|---|
| `DATABASE_URL` | Server | Supabase/PostgreSQL Session Pooler URL (IPv4 compatible). |
| `SUPABASE_URL` | Server | Supabase project URL (`https://<project-ref>.supabase.co`). |
| `SUPABASE_ANON_KEY` | Server | Public anon key used for `lb_login` and `lb_verify_email`. |
| `SUPABASE_SERVICE_ROLE_KEY` | Server-only | Privileged key used exclusively by the Go backend for `lb_register_pending_user` and `lb_issue_email_otp`. |
| `TURNSTILE_SITE_KEY` | Public | Passed to the login page via `GET /api/config`. |
| `TURNSTILE_SECRET_KEY` | Server-only | Used server-side with Cloudflare `siteverify`. |
| `RESEND_API_KEY` | Server-only | Used server-side to send 6-digit OTP verification emails via Resend. |
| `RESEND_FROM_EMAIL` | Server | Sender header, e.g. `"LogBook <noreply@yourdomain.com>"`. |
| `NO_COLOR` | Server | If non-empty, disables colored terminal output. |
| `TERM` | Server | Setting `TERM=dumb` disables colored terminal output. |

> **Shell quoting warning:** Wrap any value containing `<` or `>` (especially `RESEND_FROM_EMAIL`) in double quotes so Zsh and Bash do not interpret them as redirection operators if you source `.env`.

## Storage Modes

### Local SQLite Mode

- Runs with no `.env` required using `logs.db` (WAL mode with `_foreign_keys=on&_busy_timeout=5000`).
- Supports Turso (`libsql://` or `libsqls://`) via `-db` and `-db-token` or `-turso`.
- Public signup (`POST /api/signup` with `"db_type": "local"`) is always enabled.
- Rate limiting uses the local `lb_rate_limits` table.

### Supabase (PostgreSQL) Mode

- Activated when `DATABASE_URL` and/or `SUPABASE_URL` + keys are configured.
- Cloud signup (`cloud_signup_enabled` in `GET /api/config`) is enabled only when **all** of the following are set:
  - `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`
  - `TURNSTILE_SECRET_KEY`
  - `RESEND_API_KEY` and `RESEND_FROM_EMAIL`
- When cloud signup is enabled:
  1. The browser loads `turnstile_site_key` from `GET /api/config`.
  2. `POST /api/signup` verifies the Turnstile token, generates a 6-digit OTP, hashes it with SHA-256 hex, calls `lb_register_pending_user`, and emails the plaintext 6-digit code via Resend.
  3. `POST /api/verify-email` submits the code to `lb_verify_email`.
  4. `POST /api/resend-otp` verifies Turnstile, generates and hashes a new OTP, calls `lb_issue_email_otp`, and sends the email only if `should_send` is `true` (preventing account enumeration).

## Supabase Setup & RPC Contract

Apply your unified `supabase/schema.sql` to the Supabase project. The Go backend calls the following `SECURITY DEFINER` RPCs over `POST /rest/v1/rpc/<name>` and expects these exact parameter names and JSON payloads (no direct table REST calls are used):

### `lb_register_pending_user` (`service_role`)

Called by `SupabaseClient.RegisterPendingUser`:

- `p_username` (`text`)
- `p_email` (`text`)
- `p_password` (`text`)
- `p_code_hash` (`text`) — 64-character lowercase SHA-256 hex digest of the 6-digit OTP
- `p_ttl_minutes` (`integer`) — Go sends `10` by default

Expected error codes in RPC message/details: `INVALID_USERNAME`, `INVALID_EMAIL`, `INVALID_PASSWORD`, `EMAIL_TAKEN`, `EMAIL_PENDING_VERIFICATION`, `USERNAME_TAKEN`, `RATE_LIMITED`.

### `lb_issue_email_otp` (`service_role`)

Called by `SupabaseClient.IssueEmailOTP`:

- `p_email` (`text`)
- `p_code_hash` (`text`) — 64-character lowercase SHA-256 hex digest of the 6-digit OTP
- `p_ttl_minutes` (`integer`) — Go sends `10` by default

Expected JSON response:

```json
{
  "ok": true,
  "should_send": true,
  "username": "alice",
  "email": "alice@example.com",
  "expires_at": "2026-01-01T00:10:00Z"
}
```

Expected error codes: `OTP_COOLDOWN`, `RATE_LIMITED`.

### `lb_login` (`anon`, with `service_role` fallback if anon key is unset)

Called by `SupabaseClient.Login`:

- `p_username` (`text`) — username or email
- `p_password` (`text`)

Expected JSON response:

```json
{
  "token": "lbs_...",
  "user": {
    "id": "uuid",
    "username": "alice",
    "must_change_password": false
  }
}
```

Expected error codes: `EMAIL_NOT_VERIFIED`, `RATE_LIMITED`, `INVALID_CREDENTIALS`.

### `lb_verify_email` (`anon`, with `service_role` fallback if anon key is unset)

Called by `SupabaseClient.VerifyEmail`:

- `p_email` (`text`)
- `p_code` (`text`) — raw 6-digit OTP entered by the user

Expected JSON response:

```json
{
  "ok": true,
  "verified": true,
  "code": "",
  "message": "Email verified"
}
```

Expected failure codes in JSON `code`: `INVALID_OTP`, `OTP_EXPIRED`, `OTP_LOCKED`, `RATE_LIMITED`.

## Security Model

- **Secret isolation:** `SUPABASE_SERVICE_ROLE_KEY`, `TURNSTILE_SECRET_KEY`, and `RESEND_API_KEY` are read exclusively by the Go process from `.env` or environment variables. They are never passed to HTML templates or returned by `/api/config`.
- **RLS & RPC-only access:** Client code never calls Supabase table endpoints (`.from(...)`). All Supabase authentication and verification calls go through locked-down `lb_*` RPCs.
- **No plaintext passwords on disk:** Passwords use `v2:` (SHA-256 + bcrypt) or standard bcrypt hashes. Session tokens and OTP codes are stored as SHA-256 hex hashes.
- **Git hygiene:** `.env` and `.env.*` are gitignored (only `.env.example` is tracked).

## Turnstile Hostname Note (`localhost` vs. LAN IPs)

Cloudflare Turnstile validates the browser hostname against the widget's configured allowlist:

- Access via `http://localhost:8080` works when `localhost` is listed in your Turnstile widget domains.
- Accessing the server over a private LAN IP (such as `http://192.168.x.x:8080`) will typically fail Turnstile hostname verification unless you serve it through a domain in your allowlist or use Cloudflare's dummy test keys during local testing.
