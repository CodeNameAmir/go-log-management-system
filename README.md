# Logbook — Structured Log Management System

A self-hosted web application for managing, searching, tagging, and visualizing structured log entries with support for **Supabase PostgreSQL** (shared cloud database) and **Local SQLite**.

## Features

- **Dual Database Support**: Connect to a shared **Supabase PostgreSQL** database (via `.env` `DATABASE_URL`) and/or use **Local SQLite** (`logs.db`).
- **Tag & Category Organization**: Organize logs with color-coded categories and `#tags` (with inline tag creation and filtering).
- **Modern Logbook UI**: Dark/Light theme, English & Persian (RTL) support, collapsible sidebar, desktop table + mobile cards, and Log Details modal.
- **Persistent Sessions & Security**: Per-user isolated data, `v2:` (SHA-256 + bcrypt) & standard bcrypt password verification, persistent database sessions, and rate limiting (`lb_rate_limits`).
- **Access Control**: Public registration is enabled for **Local SQLite** and disabled for **Supabase PostgreSQL** (accounts are created by an administrator or via `--add-user`).
- **API Tokens & Webhooks**: Generate `lbk_...` API tokens in Workspace Settings and ingest logs via `POST /api/ingest`.
- **Analytics Dashboard**: 30-day activity bar chart, logs by category, and tag distribution.
- **File Attachments & Import/Export**: Attach files to logs and import/export via JSON or CSV.
- **Real-time Updates**: Live updates via Server-Sent Events (SSE) and optional system tray icon.

## Quick Start

### 1. Local SQLite (Default)
```bash
go build -o log-server .
./log-server
```
Open `http://localhost:8080`, select **Local SQLite**, and create a local account via **Sign Up** (or via CLI `--add-user username:password`).

### 2. Shared Supabase PostgreSQL (`.env`)
Copy `.env.example` to `.env` and set your Supabase **Session Pooler** connection string (IPv4 compatible):
```env
DATABASE_URL=postgresql://postgres.<project-ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres
```
> `.env` is ignored by `.gitignore` so your database credentials stay private on the server.

Then run:
```bash
./log-server
```
Open `http://localhost:8080`, select **Supabase Postgres**, and sign in with your existing account.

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
| `-max-upload` | `1073741824` | Max upload size (bytes) |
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

## Development & Tests

```bash
go test -v ./...
go vet ./...
go build -o log-server .
```

## Releases & Publishing

Pre-built binaries and archives for **Windows (`amd64`)**, **Linux (`amd64`)**, and **macOS (`arm64`)** are published on the [GitHub Releases](https://github.com/CodeNameAmir/go-log-management-system/releases) page.

To publish a new release, create and push a semantic version tag starting with `v`:

```bash
git tag v1.3.2
git push origin v1.3.2
```

Pushing a `v*` tag automatically triggers the [Release workflow](.github/workflows/release.yml) in GitHub Actions, which runs tests, builds native binaries with CGO enabled and embedded assets, injects the tag version into the binary, and publishes the GitHub Release once all platform builds succeed.

## License

MIT
