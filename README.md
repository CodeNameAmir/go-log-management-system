# Logbook — Structured Log Management System

A self-hosted Go backend and web UI for managing, searching, tagging, and visualizing structured log entries, supporting **Local SQLite**, **Supabase (PostgreSQL)**, and **Arianet (PostgreSQL/BaaS)** modes.

## Features

- **Multi-Provider Storage Modes**: Run offline with **Local SQLite** (`logs.db`) or connect to a shared **Supabase** or **Arianet** PostgreSQL/BaaS backend (`CLOUD_PROVIDER=supabase|arianet` + identical `/rest/v1/rpc/lb_*` auth contract).
- **Cloud Signup & Verification**: Optional email-verified signup powered by **Cloudflare Turnstile** CAPTCHA, **Resend** 6-digit OTP emails, and locked-down `SECURITY DEFINER` RPCs. Automatically degrades cleanly to login-only mode if Turnstile or Resend keys are unset (e.g., national-intranet offline fallback).
- **Tag & Category Organization**: Organize logs with color-coded categories and `#tags` with filtering and inline creation.
- **Modern Web UI**: Dark/Light theme, English & Persian (RTL) support, responsive desktop table and mobile cards, and Log Details modal.
- **Sessions & Rate Limiting**: Per-user data isolation, `v2:` (SHA-256 + bcrypt) and standard bcrypt password verification, persistent database sessions, and rate limiting (`lb_rate_limits`).
- **API Tokens & Webhooks**: Generate `lbk_...` API tokens in Workspace Settings and ingest logs via `POST /api/ingest`.
- **Analytics, Attachments & Import/Export**: 30-day activity charts, file attachments, JSON/CSV import and export, real-time SSE updates, and optional system tray icon.

## Architecture Overview

- **Local SQLite Mode**: Stores users, sessions, logs, categories, tags, API tokens, and rate limits in a local SQLite file (`logs.db`, WAL mode with foreign keys enabled) or a Turso `libsql://` database. Public registration is always enabled for Local SQLite.
- **Supabase / Arianet (PostgreSQL) Mode**: Uses `CLOUD_PROVIDER` (`supabase` default, or `arianet`) to route `/rest/v1/rpc/lb_*` auth/signup calls and the optional direct PostgreSQL connection (`DATABASE_URL` or `ARIANET_DATABASE_URL`) to the selected backend using the exact same RPC payloads and schema contract.
- **Runtime Configuration (`GET /api/config`)**: Exposes non-secret feature flags and the active storage state to the login UI (`dialect`, `storage_label`, `cloud_provider`, `postgres_connected`, `postgres_status`, `postgres_error`, `local_signup_enabled`, `cloud_signup_enabled`, `public_signup_enabled`, `supabase_auth_enabled`, `turnstile_enabled`, and public `turnstile_site_key`).
- **Cloud Signup Flow**: By default, `/api/signup` and `/api/resend-otp` delegate to the selected provider's `POST {URL}/functions/v1/public-auth` Edge Function using only the public `ANON_KEY` (and `TURNSTILE_SITE_KEY` on the login page). `SUPABASE_SERVICE_ROLE_KEY`, `ARIANET_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, and `TURNSTILE_SECRET_KEY` are **not required** in `.env` when using the `public-auth` Edge Function. If all three server-side secrets are explicitly configured, the Go server can still handle signup/OTP directly as an optional fallback. If `TURNSTILE_SITE_KEY` is left empty, `/api/config` reports `public_signup_enabled: false` and `turnstile_enabled: false`, while login and workspace operations continue to work cleanly.

For full deployment instructions, Supabase RPC contracts, and Turnstile hostname notes, see [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Prerequisites

- **Go `1.25.0`** or newer (matching `go.mod`)
- **CGO enabled** with a C compiler (required by `github.com/mattn/go-sqlite3`)
- Optional: A **Supabase** project, **Cloudflare Turnstile** widget, and **Resend** verified sender domain for cloud signup and email OTP verification.

## Quick Start

### 1. Local SQLite (Default)

```bash
go build -o log-server .
./log-server
```

Open `http://localhost:8080`, select **Local SQLite**, and create an account via **Sign Up** (or via CLI `--add-user username:password`).

### 2. Supabase or Arianet (PostgreSQL/BaaS) Mode

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

For Arianet, set:

```bash
CLOUD_PROVIDER="arianet"
ARIANET_URL="https://<project-ref>.baas.arianet.app"
ARIANET_ANON_KEY=""
TURNSTILE_SITE_KEY=""
# Optional direct PostgreSQL URL (if used):
ARIANET_DATABASE_URL=""
```

`ARIANET_SERVICE_ROLE_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, and `TURNSTILE_SECRET_KEY` are **not required** when using the `public-auth` Edge Function.

> `.env` is ignored by `.gitignore`. Always wrap values containing `<` or `>` (such as `RESEND_FROM_EMAIL="LogBook <noreply@yourdomain.com>"`) in double quotes for Zsh/Bash compatibility.

Run the server:

```bash
./log-server
```

Open `http://localhost:8080`, select **Supabase Postgres** (or **Arianet Postgres** when `CLOUD_PROVIDER=arianet`), and sign in or complete email-verified signup.

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-addr` | `:8080` | HTTP listen address |
| `-db-url` | `$DATABASE_URL` | PostgreSQL connection URL (overrides `.env` / `config.json`) |
| `-db` | `logs.db` | Local SQLite file path (or `libsql://` Turso URL) |
| `-db-token` | `""` | Turso authentication token |
| `-turso` | `false` | Use Turso URL/token from `config.json` |
| `-add-user` | `""` | Create a user (`username:password`) and exit |
| `-uploads` | `uploads` | Upload directory |
| `-max-upload` | `1073741824` | Max upload size in bytes (1 GiB) |
| `-debug` | `false` | Enable debug logging |
| `-no-color` | `false` | Disable colored terminal output |
| `-version` | `false` | Print version and exit |

## Webhook Ingestion

Generate an API token in **Settings & Webhooks**, then send logs programmatically:

```bash
curl -X POST "http://localhost:8080/api/ingest" \
  -H "Authorization: Bearer lbk_YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"message":"Deploy completed","category":"Deployment","tags":["prod","nginx"]}'
```

## Security Summary

- **Secret Isolation**: `SUPABASE_SERVICE_ROLE_KEY`, `ARIANET_SERVICE_ROLE_KEY`, `TURNSTILE_SECRET_KEY`, `RESEND_API_KEY`, `DATABASE_URL`, and `ARIANET_DATABASE_URL` stay strictly in `.env` and server memory. None are returned by `/api/config` or embedded in frontend templates.
- **RPC-Only Supabase Auth**: No direct table REST calls (`.from(...)`) are used from client code; all Supabase auth/signup requests go through `/rest/v1/rpc/lb_*`.
- **Password & Token Hygiene**: Passwords are hashed (`v2:` SHA-256 + bcrypt or standard bcrypt), sessions are stored by SHA-256 hash, and OTP codes are stored as SHA-256 hex digests.
- **Turnstile Hostnames**: For local testing, `localhost` works in Cloudflare Turnstile widget allowlists, while LAN IPs (e.g., `192.168.x.x`) are not matched by default and must be replaced by a domain or tested on `localhost` / Cloudflare test keys.

## Development & Verification

```bash
go vet ./...
go test ./...
go build -o log-server .
```

## Releases & Publishing

Pre-built binaries and archives for **Windows (`amd64`)**, **Linux (`amd64`)**, and **macOS (`arm64`)** are published on the [GitHub Releases](https://github.com/CodeNameAmir/go-log-management-system/releases) page.

To publish a new release, push a semantic version tag starting with `v`:

```bash
git tag v1.3.2
git push origin v1.3.2
```

This triggers the [Release workflow](.github/workflows/release.yml), which runs tests, builds native CGO-enabled binaries with embedded assets, and publishes the release.

## License

MIT
