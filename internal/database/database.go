package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/mattn/go-sqlite3"
	_ "github.com/tursodatabase/libsql-client-go/libsql"

	"log-server/internal/models"
)

// Storer is the contract every backing store must satisfy.
type Storer interface {
	Close() error
	Dialect() string

	// Users
	CreateUser(ctx context.Context, username, passwordHash string) (models.User, error)
	GetUserByUsername(ctx context.Context, username string) (models.User, error)
	GetUserByID(ctx context.Context, id string) (models.User, error)
	UpdatePassword(ctx context.Context, id, passwordHash string, clearMustChange bool) error
	UpdateUsername(ctx context.Context, id, newUsername string) error

	// Sessions
	CreateSession(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (models.Session, error)
	DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error
	PruneExpiredSessions(ctx context.Context) error

	// Rate limiting
	CheckRateLimit(ctx context.Context, scope, keyHash string, maxAttempts int, window time.Duration) (bool, error)
	ResetRateLimit(ctx context.Context, scope, keyHash string) error

	// Categories
	ListCategories(ctx context.Context, userID string) ([]models.Category, error)
	GetCategory(ctx context.Context, userID, id string) (models.Category, error)
	CreateCategory(ctx context.Context, userID, name, color string) (models.Category, error)
	UpdateCategory(ctx context.Context, userID, id, name, color string) (models.Category, error)
	DeleteCategory(ctx context.Context, userID, id string) error

	// Tags
	ListTags(ctx context.Context, userID string) ([]models.Tag, error)
	GetTag(ctx context.Context, userID, id string) (models.Tag, error)
	GetOrCreateTagByName(ctx context.Context, userID, name, color string) (models.Tag, error)
	CreateTag(ctx context.Context, userID, name, color string) (models.Tag, error)
	UpdateTag(ctx context.Context, userID, id, name, color string) (models.Tag, error)
	DeleteTag(ctx context.Context, userID, id string) error

	// Logs
	CreateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error)
	UpdateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error)
	DeleteLog(ctx context.Context, userID, id string) (string, error)
	TogglePinAndGet(ctx context.Context, userID, id string) (bool, models.Log, error)
	GetLog(ctx context.Context, userID, id string) (models.Log, error)
	ListLogs(ctx context.Context, f models.Filter) ([]models.Log, int, error)
	SetAttachment(ctx context.Context, userID, logID, name, path string, size int64) error
	ClearAttachment(ctx context.Context, userID, logID string) (string, error)
	AddAttachment(ctx context.Context, userID, logID, name, path string, size int64) (models.LogAttachment, error)
	ListAttachments(ctx context.Context, userID, logID string) ([]models.LogAttachment, error)
	DeleteAttachment(ctx context.Context, userID, logID, attachmentID string) (string, error)
	ClearAllAttachments(ctx context.Context, userID, logID string) ([]string, error)

	// Stats
	StatsWithFilter(ctx context.Context, userID string, since *time.Time) (models.Stats, error)

	// API Tokens
	ListAPITokens(ctx context.Context, userID string) ([]models.APIToken, error)
	CreateAPIToken(ctx context.Context, userID, name, prefix, tokenHash string) (models.APIToken, error)
	DeleteAPIToken(ctx context.Context, userID, id string) error
	GetAPITokenByHash(ctx context.Context, tokenHash string) (models.APIToken, error)
	TouchAPIToken(ctx context.Context, id string) error
}

var _ Storer = (*DB)(nil)

// DB wraps a *sql.DB supporting PostgreSQL (pgx) and SQLite/libSQL.
type DB struct {
	conn              *sql.DB
	dialect           string // "postgres" or "sqlite"
	hasAttachmentCols bool
	sessionsTable     string // "sessions" or "lb_sessions"
	apiTokensTable    string // "api_tokens" or "lb_api_tokens"
}

func (db *DB) sessionTable() string {
	if db.sessionsTable == "lb_sessions" {
		return "lb_sessions"
	}
	return "sessions"
}

func (db *DB) apiTokenTable() string {
	if db.apiTokensTable == "lb_api_tokens" {
		return "lb_api_tokens"
	}
	return "api_tokens"
}

func (db *DB) attachmentSelectSQL() string {
	if db.hasAttachmentCols {
		return "l.attachment_name, l.attachment_path, l.attachment_size"
	}
	if db.dialect == "postgres" {
		return "NULL::text, NULL::text, NULL::bigint"
	}
	return "NULL, NULL, NULL"
}

// Open opens a PostgreSQL (postgres:// or postgresql://), Turso (libsql://), or local SQLite database.
func Open(dsnOrPath string) (*DB, error) {
	var driverName, dsn, dialect string

	switch {
	case strings.HasPrefix(dsnOrPath, "postgres://") || strings.HasPrefix(dsnOrPath, "postgresql://"):
		driverName = "pgx"
		dsn = sanitizePostgresDSN(dsnOrPath)
		dialect = "postgres"
	case strings.HasPrefix(dsnOrPath, "libsql://") || strings.HasPrefix(dsnOrPath, "libsqls://"):
		driverName = "libsql"
		dsn = dsnOrPath
		dialect = "sqlite"
	case strings.HasPrefix(dsnOrPath, "file:"):
		driverName = "sqlite3"
		dsn = dsnOrPath
		dialect = "sqlite"
	default:
		driverName = "sqlite3"
		dsn = fmt.Sprintf("file:%s?_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000", dsnOrPath)
		dialect = "sqlite"
	}

	conn, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	if dialect == "postgres" || strings.HasPrefix(dsnOrPath, "libsql") {
		conn.SetMaxOpenConns(15)
		conn.SetMaxIdleConns(5)
		conn.SetConnMaxLifetime(5 * time.Minute)
		conn.SetConnMaxIdleTime(2 * time.Minute)
	} else {
		conn.SetMaxOpenConns(4)
		conn.SetMaxIdleConns(4)
		conn.SetConnMaxLifetime(0)
		conn.SetConnMaxIdleTime(5 * time.Minute)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := conn.PingContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	db := &DB{
		conn:              conn,
		dialect:           dialect,
		hasAttachmentCols: true,
		sessionsTable:     "sessions",
		apiTokensTable:    "api_tokens",
	}
	if err := db.migrate(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	slog.Info("database ready", "dialect", dialect)
	return db, nil
}

func (db *DB) Close() error    { return db.conn.Close() }
func (db *DB) Dialect() string { return db.dialect }

// rebind converts '?' placeholders to '$1, $2, ...' for PostgreSQL.
func (db *DB) rebind(query string) string {
	if db.dialect != "postgres" {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			fmt.Fprintf(&b, "$%d", idx)
			idx++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (db *DB) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.conn.ExecContext(ctx, db.rebind(query), args...)
}

func (db *DB) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return db.conn.QueryRowContext(ctx, db.rebind(query), args...)
}

func (db *DB) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.conn.QueryContext(ctx, db.rebind(query), args...)
}

func (db *DB) migrate(ctx context.Context) error {
	if db.dialect == "postgres" {
		// Fast path: if core tables already exist in the shared database, skip DDL round-trips.
		var one int
		if err := db.conn.QueryRowContext(ctx, `SELECT 1 FROM public.users LIMIT 1`).Scan(&one); err == nil || errors.Is(err, sql.ErrNoRows) {
			var attCount int
			if colErr := db.conn.QueryRowContext(ctx, `
				SELECT COUNT(*)
				FROM information_schema.columns
				WHERE table_schema = 'public'
				  AND table_name = 'logs'
				  AND column_name IN ('attachment_name', 'attachment_path', 'attachment_size')
			`).Scan(&attCount); colErr == nil {
				db.hasAttachmentCols = attCount == 3
				if !db.hasAttachmentCols {
					slog.Info("logs table has no legacy attachment columns; querying without them", "dialect", db.dialect)
				}
			}
			var hasLBSessions, hasLBAPITokens bool
			_ = db.conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='lb_sessions')`).Scan(&hasLBSessions)
			if hasLBSessions {
				db.sessionsTable = "lb_sessions"
				slog.Info("using lb_sessions table", "dialect", db.dialect)
			}
			_ = db.conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='lb_api_tokens')`).Scan(&hasLBAPITokens)
			if hasLBAPITokens {
				db.apiTokensTable = "lb_api_tokens"
				slog.Info("using lb_api_tokens table", "dialect", db.dialect)
			}
			return nil
		}
		// Ensure tables exist with the shared schema (idempotent if already created).
		stmts := []string{
			`CREATE TABLE IF NOT EXISTS public.users (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				username text NOT NULL UNIQUE,
				email text UNIQUE,
				password_hash text NOT NULL,
				has_password boolean NOT NULL DEFAULT true,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				must_change_password boolean NOT NULL DEFAULT false,
				CONSTRAINT users_pkey PRIMARY KEY (id)
			)`,
			`CREATE TABLE IF NOT EXISTS public.categories (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				user_id uuid NOT NULL,
				name text NOT NULL,
				color text NOT NULL DEFAULT '#3b82f6'::text,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				CONSTRAINT categories_pkey PRIMARY KEY (id),
				CONSTRAINT categories_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS public.tags (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				user_id uuid NOT NULL,
				name text NOT NULL,
				color text NOT NULL DEFAULT '#64748b'::text,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				CONSTRAINT tags_pkey PRIMARY KEY (id),
				CONSTRAINT tags_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS public.logs (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				user_id uuid NOT NULL,
				message text NOT NULL,
				category_id uuid,
				pinned boolean NOT NULL DEFAULT false,
				attachment_name text,
				attachment_path text,
				attachment_size bigint,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				updated_at timestamp with time zone NOT NULL DEFAULT now(),
				CONSTRAINT logs_pkey PRIMARY KEY (id),
				CONSTRAINT logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE,
				CONSTRAINT logs_category_id_fkey FOREIGN KEY (category_id) REFERENCES public.categories(id) ON DELETE SET NULL
			)`,
			`CREATE TABLE IF NOT EXISTS public.log_tags (
				log_id uuid NOT NULL,
				tag_id uuid NOT NULL,
				user_id uuid NOT NULL,
				CONSTRAINT log_tags_pkey PRIMARY KEY (log_id, tag_id),
				CONSTRAINT log_tags_log_id_fkey FOREIGN KEY (log_id) REFERENCES public.logs(id) ON DELETE CASCADE,
				CONSTRAINT log_tags_tag_id_fkey FOREIGN KEY (tag_id) REFERENCES public.tags(id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS public.api_tokens (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				user_id uuid NOT NULL,
				name text NOT NULL,
				token_prefix text NOT NULL,
				token_hash text NOT NULL UNIQUE,
				last_used_at timestamp with time zone,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				CONSTRAINT api_tokens_pkey PRIMARY KEY (id),
				CONSTRAINT api_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE
			)`,
			`CREATE TABLE IF NOT EXISTS public.sessions (
				id uuid NOT NULL DEFAULT gen_random_uuid(),
				user_id uuid NOT NULL,
				token_hash text NOT NULL UNIQUE,
				expires_at timestamp with time zone NOT NULL,
				created_at timestamp with time zone NOT NULL DEFAULT now(),
				CONSTRAINT sessions_pkey PRIMARY KEY (id),
				CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE
			)`,
			`DO $$
			BEGIN
				IF EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public' AND table_name = 'lb_rate_limits' AND column_name = 'scope'
				) THEN
					DROP TABLE public.lb_rate_limits;
				END IF;
			END $$`,
			`CREATE TABLE IF NOT EXISTS public.lb_rate_limits (
				bucket_key text NOT NULL,
				attempt_count integer NOT NULL DEFAULT 1,
				window_started_at timestamp with time zone NOT NULL DEFAULT now(),
				blocked_until timestamp with time zone,
				CONSTRAINT lb_rate_limits_pkey PRIMARY KEY (bucket_key)
			)`,
			`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS has_password boolean NOT NULL DEFAULT true`,
			`ALTER TABLE public.users ADD COLUMN IF NOT EXISTS email text`,
		}
		for _, s := range stmts {
			if _, err := db.conn.ExecContext(ctx, s); err != nil {
				return err
			}
		}
		return nil
	}

	// SQLite: check if legacy schema (with 'level' column on logs) exists; if so, archive legacy tables.
	if err := db.archiveLegacySQLiteIfNeeded(ctx); err != nil {
		return err
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			email TEXT,
			password_hash TEXT NOT NULL,
			has_password INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			must_change_password INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS categories (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			color TEXT NOT NULL DEFAULT '#3b82f6',
			created_at DATETIME NOT NULL,
			UNIQUE(user_id, name)
		)`,
		`CREATE TABLE IF NOT EXISTS tags (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			color TEXT NOT NULL DEFAULT '#64748b',
			created_at DATETIME NOT NULL,
			UNIQUE(user_id, name)
		)`,
		`CREATE TABLE IF NOT EXISTS logs (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			message TEXT NOT NULL,
			category_id TEXT REFERENCES categories(id) ON DELETE SET NULL,
			pinned INTEGER NOT NULL DEFAULT 0,
			attachment_name TEXT,
			attachment_path TEXT,
			attachment_size INTEGER,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS log_tags (
			log_id TEXT NOT NULL REFERENCES logs(id) ON DELETE CASCADE,
			tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			PRIMARY KEY (log_id, tag_id)
		)`,
		`CREATE TABLE IF NOT EXISTS log_attachments (
			id TEXT PRIMARY KEY,
			log_id TEXT NOT NULL REFERENCES logs(id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			path TEXT NOT NULL,
			size INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL
		)`,
		`INSERT INTO log_attachments (id, log_id, user_id, name, path, size, created_at)
			SELECT l.id || '-legacy', l.id, l.user_id, l.attachment_name, l.attachment_path, COALESCE(l.attachment_size, 0), l.created_at
			FROM logs l
			WHERE l.attachment_path IS NOT NULL AND l.attachment_path <> ''
			  AND NOT EXISTS (SELECT 1 FROM log_attachments a WHERE a.log_id = l.id AND a.path = l.attachment_path)`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			last_used_at DATETIME,
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			expires_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS lb_rate_limits (
			bucket_key TEXT PRIMARY KEY,
			attempt_count INTEGER NOT NULL DEFAULT 1,
			window_started_at DATETIME NOT NULL,
			blocked_until DATETIME
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_user_created ON logs(user_id, pinned DESC, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_category ON logs(category_id)`,
		`CREATE INDEX IF NOT EXISTS idx_log_tags_tag ON log_tags(tag_id)`,
		`CREATE INDEX IF NOT EXISTS idx_log_attachments_log ON log_attachments(log_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash)`,
	}
	for _, s := range stmts {
		if _, err := db.conn.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	// Ensure SQLite users table has email and has_password columns on existing DBs.
	_, _ = db.conn.ExecContext(ctx, `ALTER TABLE users ADD COLUMN email TEXT`)
	_, _ = db.conn.ExecContext(ctx, `ALTER TABLE users ADD COLUMN has_password INTEGER NOT NULL DEFAULT 1`)
	// Ensure SQLite lb_rate_limits uses canonical columns (drop/recreate ephemeral legacy table).
	var legacyRL int
	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('lb_rate_limits') WHERE name = 'scope'`).Scan(&legacyRL); err == nil && legacyRL > 0 {
		_, _ = db.conn.ExecContext(ctx, `DROP TABLE lb_rate_limits`)
		_, _ = db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS lb_rate_limits (
			bucket_key TEXT PRIMARY KEY,
			attempt_count INTEGER NOT NULL DEFAULT 1,
			window_started_at DATETIME NOT NULL,
			blocked_until DATETIME
		)`)
	}
	return nil
}

func (db *DB) archiveLegacySQLiteIfNeeded(ctx context.Context) error {
	rows, err := db.conn.QueryContext(ctx, `PRAGMA table_info(logs)`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	hasLevel := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil {
			if name == "level" {
				hasLevel = true
			}
		}
	}
	if !hasLevel {
		return nil
	}

	ts := time.Now().UTC().Format("20060102150405")
	slog.Warn("legacy sqlite schema detected; archiving old tables", "suffix", ts)
	for _, tbl := range []string{"logs", "categories", "users", "attachments"} {
		_, _ = db.conn.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s RENAME TO %s_legacy_%s`, tbl, tbl, ts))
	}
	return nil
}

// ---- Users ----

func (db *DB) CreateUser(ctx context.Context, username, passwordHash string) (models.User, error) {
	u := models.User{
		ID:           uuid.NewString(),
		Username:     strings.TrimSpace(username),
		PasswordHash: passwordHash,
		HasPassword:  true,
		CreatedAt:    time.Now().UTC(),
	}
	_, err := db.exec(ctx,
		`INSERT INTO users (id, username, password_hash, has_password, created_at, must_change_password) VALUES (?, ?, ?, TRUE, ?, FALSE)`,
		u.ID, u.Username, u.PasswordHash, u.CreatedAt,
	)
	if err != nil {
		if isDuplicateErr(err) {
			return models.User{}, ErrDuplicate
		}
		return models.User{}, err
	}
	return u, nil
}

func (db *DB) GetUserByUsername(ctx context.Context, username string) (models.User, error) {
	var u models.User
	var email sql.NullString
	err := db.queryRow(ctx,
		`SELECT id, username, email, password_hash, has_password, must_change_password, created_at FROM users WHERE username = ?`,
		strings.TrimSpace(username),
	).Scan(&u.ID, &u.Username, &email, &u.PasswordHash, &u.HasPassword, &u.MustChangePassword, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.User{}, ErrNotFound
	}
	if email.Valid {
		u.Email = email.String
	}
	return u, err
}

func (db *DB) GetUserByID(ctx context.Context, id string) (models.User, error) {
	var u models.User
	var email sql.NullString
	err := db.queryRow(ctx,
		`SELECT id, username, email, password_hash, has_password, must_change_password, created_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Username, &email, &u.PasswordHash, &u.HasPassword, &u.MustChangePassword, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.User{}, ErrNotFound
	}
	if email.Valid {
		u.Email = email.String
	}
	return u, err
}

func (db *DB) UpdatePassword(ctx context.Context, id, passwordHash string, clearMustChange bool) error {
	res, err := db.exec(ctx,
		`UPDATE users SET password_hash = ?, has_password = TRUE, must_change_password = ? WHERE id = ?`,
		passwordHash, !clearMustChange, id,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (db *DB) UpdateUsername(ctx context.Context, id, newUsername string) error {
	res, err := db.exec(ctx,
		`UPDATE users SET username = ? WHERE id = ?`,
		strings.ToLower(strings.TrimSpace(newUsername)), id,
	)
	if err != nil {
		if isDuplicateErr(err) {
			return ErrDuplicate
		}
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Sessions ----

func (db *DB) CreateSession(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error {
	now := time.Now().UTC()
	if db.sessionTable() == "lb_sessions" {
		_, err := db.exec(ctx,
			`INSERT INTO lb_sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`,
			tokenHash, userID, expiresAt.UTC(), now,
		)
		return err
	}
	_, err := db.exec(ctx,
		`INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		uuid.NewString(), userID, tokenHash, expiresAt.UTC(), now,
	)
	return err
}

func (db *DB) GetSessionByTokenHash(ctx context.Context, tokenHash string) (models.Session, error) {
	var s models.Session
	var err error
	if db.sessionTable() == "lb_sessions" {
		err = db.queryRow(ctx,
			`SELECT user_id, token_hash, expires_at, created_at FROM lb_sessions WHERE token_hash = ?`,
			tokenHash,
		).Scan(&s.UserID, &s.TokenHash, &s.ExpiresAt, &s.CreatedAt)
	} else {
		err = db.queryRow(ctx,
			`SELECT id, user_id, token_hash, expires_at, created_at FROM sessions WHERE token_hash = ?`,
			tokenHash,
		).Scan(&s.ID, &s.UserID, &s.TokenHash, &s.ExpiresAt, &s.CreatedAt)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return models.Session{}, ErrNotFound
	}
	if err != nil {
		return models.Session{}, err
	}
	if time.Now().UTC().After(s.ExpiresAt) {
		_ = db.DeleteSessionByTokenHash(ctx, tokenHash)
		return models.Session{}, ErrNotFound
	}
	return s, nil
}

func (db *DB) DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := db.exec(ctx, `DELETE FROM `+db.sessionTable()+` WHERE token_hash = ?`, tokenHash)
	return err
}

func (db *DB) PruneExpiredSessions(ctx context.Context) error {
	_, err := db.exec(ctx, `DELETE FROM `+db.sessionTable()+` WHERE expires_at < ?`, time.Now().UTC())
	return err
}

// ---- Rate Limits ----

func (db *DB) CheckRateLimit(ctx context.Context, scope, keyHash string, maxAttempts int, window time.Duration) (bool, error) {
	bucketKey := scope + ":" + keyHash
	var windowStart time.Time
	var attempts int
	var blockedUntil sql.NullTime
	err := db.queryRow(ctx,
		`SELECT window_started_at, attempt_count, blocked_until FROM lb_rate_limits WHERE bucket_key = ?`,
		bucketKey,
	).Scan(&windowStart, &attempts, &blockedUntil)
	now := time.Now().UTC()

	if errors.Is(err, sql.ErrNoRows) {
		_, insErr := db.exec(ctx,
			`INSERT INTO lb_rate_limits (bucket_key, attempt_count, window_started_at, blocked_until) VALUES (?, 1, ?, NULL)`,
			bucketKey, now,
		)
		return true, insErr
	}
	if err != nil {
		return true, err
	}

	if blockedUntil.Valid && now.Before(blockedUntil.Time) {
		return false, nil
	}

	if now.Sub(windowStart) > window {
		_, updErr := db.exec(ctx,
			`UPDATE lb_rate_limits SET window_started_at = ?, attempt_count = 1, blocked_until = NULL WHERE bucket_key = ?`,
			now, bucketKey,
		)
		return true, updErr
	}

	if attempts >= maxAttempts {
		until := now.Add(window)
		_, _ = db.exec(ctx,
			`UPDATE lb_rate_limits SET blocked_until = ? WHERE bucket_key = ?`,
			until, bucketKey,
		)
		return false, nil
	}

	_, updErr := db.exec(ctx,
		`UPDATE lb_rate_limits SET attempt_count = attempt_count + 1 WHERE bucket_key = ?`,
		bucketKey,
	)
	return true, updErr
}

func (db *DB) ResetRateLimit(ctx context.Context, scope, keyHash string) error {
	bucketKey := scope + ":" + keyHash
	_, err := db.exec(ctx, `DELETE FROM lb_rate_limits WHERE bucket_key = ?`, bucketKey)
	return err
}

// ---- Categories ----

func (db *DB) ListCategories(ctx context.Context, userID string) ([]models.Category, error) {
	rows, err := db.query(ctx, `
		SELECT c.id, c.user_id, c.name, c.color, c.created_at, COUNT(l.id) AS log_count
		FROM categories c
		LEFT JOIN logs l ON l.category_id = c.id AND l.user_id = c.user_id
		WHERE c.user_id = ?
		GROUP BY c.id, c.user_id, c.name, c.color, c.created_at
		ORDER BY LOWER(c.name) ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cats []models.Category
	for rows.Next() {
		var c models.Category
		if err := rows.Scan(&c.ID, &c.UserID, &c.Name, &c.Color, &c.CreatedAt, &c.LogCount); err != nil {
			return nil, err
		}
		cats = append(cats, c)
	}
	return cats, rows.Err()
}

func (db *DB) GetCategory(ctx context.Context, userID, id string) (models.Category, error) {
	var c models.Category
	err := db.queryRow(ctx,
		`SELECT id, user_id, name, color, created_at FROM categories WHERE id = ? AND user_id = ?`,
		id, userID,
	).Scan(&c.ID, &c.UserID, &c.Name, &c.Color, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.Category{}, ErrNotFound
	}
	return c, err
}

func (db *DB) CreateCategory(ctx context.Context, userID, name, color string) (models.Category, error) {
	// Enforce per-user uniqueness cleanly even if Postgres table lacks unique constraint on (user_id, name).
	var existingID string
	err := db.queryRow(ctx,
		`SELECT id FROM categories WHERE user_id = ? AND LOWER(name) = LOWER(?)`,
		userID, name,
	).Scan(&existingID)
	if err == nil {
		return models.Category{}, ErrDuplicate
	}

	c := models.Category{
		ID:        uuid.NewString(),
		UserID:    userID,
		Name:      name,
		Color:     color,
		CreatedAt: time.Now().UTC(),
	}
	_, err = db.exec(ctx,
		`INSERT INTO categories (id, user_id, name, color, created_at) VALUES (?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.Name, c.Color, c.CreatedAt,
	)
	if err != nil {
		if isDuplicateErr(err) {
			return models.Category{}, ErrDuplicate
		}
		return models.Category{}, err
	}
	return c, nil
}

func (db *DB) UpdateCategory(ctx context.Context, userID, id, name, color string) (models.Category, error) {
	var dupID string
	err := db.queryRow(ctx,
		`SELECT id FROM categories WHERE user_id = ? AND LOWER(name) = LOWER(?) AND id <> ?`,
		userID, name, id,
	).Scan(&dupID)
	if err == nil {
		return models.Category{}, ErrDuplicate
	}

	res, err := db.exec(ctx,
		`UPDATE categories SET name = ?, color = ? WHERE id = ? AND user_id = ?`,
		name, color, id, userID,
	)
	if err != nil {
		if isDuplicateErr(err) {
			return models.Category{}, ErrDuplicate
		}
		return models.Category{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return models.Category{}, ErrNotFound
	}
	return db.GetCategory(ctx, userID, id)
}

func (db *DB) DeleteCategory(ctx context.Context, userID, id string) error {
	// Detach logs from this category (category_id is nullable) so deletion never fails on FK.
	_, _ = db.exec(ctx, `UPDATE logs SET category_id = NULL WHERE category_id = ? AND user_id = ?`, id, userID)
	res, err := db.exec(ctx, `DELETE FROM categories WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Tags ----

func (db *DB) ListTags(ctx context.Context, userID string) ([]models.Tag, error) {
	rows, err := db.query(ctx, `
		SELECT t.id, t.user_id, t.name, t.color, t.created_at, COUNT(lt.log_id) AS log_count
		FROM tags t
		LEFT JOIN log_tags lt ON lt.tag_id = t.id AND lt.user_id = t.user_id
		WHERE t.user_id = ?
		GROUP BY t.id, t.user_id, t.name, t.color, t.created_at
		ORDER BY LOWER(t.name) ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tags []models.Tag
	for rows.Next() {
		var t models.Tag
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.Color, &t.CreatedAt, &t.LogCount); err != nil {
			return nil, err
		}
		tags = append(tags, t)
	}
	return tags, rows.Err()
}

func (db *DB) GetTag(ctx context.Context, userID, id string) (models.Tag, error) {
	var t models.Tag
	err := db.queryRow(ctx,
		`SELECT id, user_id, name, color, created_at FROM tags WHERE id = ? AND user_id = ?`,
		id, userID,
	).Scan(&t.ID, &t.UserID, &t.Name, &t.Color, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.Tag{}, ErrNotFound
	}
	return t, err
}

func (db *DB) GetOrCreateTagByName(ctx context.Context, userID, name, color string) (models.Tag, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(name), "#")
	var t models.Tag
	err := db.queryRow(ctx,
		`SELECT id, user_id, name, color, created_at FROM tags WHERE user_id = ? AND LOWER(name) = LOWER(?)`,
		userID, clean,
	).Scan(&t.ID, &t.UserID, &t.Name, &t.Color, &t.CreatedAt)
	if err == nil {
		return t, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return models.Tag{}, err
	}
	if color == "" {
		color = "#64748b"
	}
	return db.CreateTag(ctx, userID, clean, color)
}

func (db *DB) CreateTag(ctx context.Context, userID, name, color string) (models.Tag, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(name), "#")
	var existingID string
	err := db.queryRow(ctx,
		`SELECT id FROM tags WHERE user_id = ? AND LOWER(name) = LOWER(?)`,
		userID, clean,
	).Scan(&existingID)
	if err == nil {
		return models.Tag{}, ErrDuplicate
	}
	if color == "" {
		color = "#64748b"
	}
	t := models.Tag{
		ID:        uuid.NewString(),
		UserID:    userID,
		Name:      clean,
		Color:     color,
		CreatedAt: time.Now().UTC(),
	}
	_, err = db.exec(ctx,
		`INSERT INTO tags (id, user_id, name, color, created_at) VALUES (?, ?, ?, ?, ?)`,
		t.ID, t.UserID, t.Name, t.Color, t.CreatedAt,
	)
	if err != nil {
		if isDuplicateErr(err) {
			return models.Tag{}, ErrDuplicate
		}
		return models.Tag{}, err
	}
	return t, nil
}

func (db *DB) UpdateTag(ctx context.Context, userID, id, name, color string) (models.Tag, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(name), "#")
	var dupID string
	err := db.queryRow(ctx,
		`SELECT id FROM tags WHERE user_id = ? AND LOWER(name) = LOWER(?) AND id <> ?`,
		userID, clean, id,
	).Scan(&dupID)
	if err == nil {
		return models.Tag{}, ErrDuplicate
	}

	res, err := db.exec(ctx,
		`UPDATE tags SET name = ?, color = ? WHERE id = ? AND user_id = ?`,
		clean, color, id, userID,
	)
	if err != nil {
		return models.Tag{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return models.Tag{}, ErrNotFound
	}
	return db.GetTag(ctx, userID, id)
}

func (db *DB) DeleteTag(ctx context.Context, userID, id string) error {
	_, _ = db.exec(ctx, `DELETE FROM log_tags WHERE tag_id = ? AND user_id = ?`, id, userID)
	res, err := db.exec(ctx, `DELETE FROM tags WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Logs ----

func (db *DB) CreateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error) {
	now := time.Now().UTC()
	createdAt := now
	if !l.CreatedAt.IsZero() {
		createdAt = l.CreatedAt.UTC()
	}
	updatedAt := createdAt
	if !l.UpdatedAt.IsZero() {
		updatedAt = l.UpdatedAt.UTC()
	}
	if l.ID == "" {
		l.ID = uuid.NewString()
	}
	var catID any
	if l.CategoryID != nil && *l.CategoryID != "" {
		catID = *l.CategoryID
	}

	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return models.Log{}, err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, db.rebind(
		`INSERT INTO logs (id, user_id, message, category_id, pinned, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`),
		l.ID, l.UserID, l.Message, catID, l.Pinned, createdAt, updatedAt,
	)
	if err != nil {
		return models.Log{}, err
	}

	if err := db.replaceLogTagsTx(ctx, tx, l.UserID, l.ID, tagIDs); err != nil {
		return models.Log{}, err
	}

	if err := tx.Commit(); err != nil {
		return models.Log{}, err
	}
	return db.GetLog(ctx, l.UserID, l.ID)
}

func (db *DB) UpdateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error) {
	now := time.Now().UTC()
	var catID any
	if l.CategoryID != nil && *l.CategoryID != "" {
		catID = *l.CategoryID
	}

	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return models.Log{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, db.rebind(
		`UPDATE logs SET message = ?, category_id = ?, pinned = ?, updated_at = ? WHERE id = ? AND user_id = ?`),
		l.Message, catID, l.Pinned, now, l.ID, l.UserID,
	)
	if err != nil {
		return models.Log{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return models.Log{}, ErrNotFound
	}

	if tagIDs != nil {
		if err := db.replaceLogTagsTx(ctx, tx, l.UserID, l.ID, tagIDs); err != nil {
			return models.Log{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return models.Log{}, err
	}
	return db.GetLog(ctx, l.UserID, l.ID)
}

func (db *DB) replaceLogTagsTx(ctx context.Context, tx *sql.Tx, userID, logID string, tagIDs []string) error {
	if _, err := tx.ExecContext(ctx, db.rebind(`DELETE FROM log_tags WHERE log_id = ? AND user_id = ?`), logID, userID); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(tagIDs))
	for _, tid := range tagIDs {
		if tid == "" {
			continue
		}
		if _, ok := seen[tid]; ok {
			continue
		}
		seen[tid] = struct{}{}
		if _, err := tx.ExecContext(ctx, db.rebind(
			`INSERT INTO log_tags (log_id, tag_id, user_id) VALUES (?, ?, ?)`),
			logID, tid, userID,
		); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) DeleteLog(ctx context.Context, userID, id string) (string, error) {
	var attPath sql.NullString
	if db.hasAttachmentCols {
		err := db.queryRow(ctx, `SELECT attachment_path FROM logs WHERE id = ? AND user_id = ?`, id, userID).Scan(&attPath)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
	} else {
		var exists int
		err := db.queryRow(ctx, `SELECT 1 FROM logs WHERE id = ? AND user_id = ?`, id, userID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
	}

	_, _ = db.exec(ctx, `DELETE FROM log_tags WHERE log_id = ? AND user_id = ?`, id, userID)
	res, err := db.exec(ctx, `DELETE FROM logs WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return "", ErrNotFound
	}
	return attPath.String, nil
}

func (db *DB) TogglePinAndGet(ctx context.Context, userID, id string) (bool, models.Log, error) {
	var current bool
	err := db.queryRow(ctx, `SELECT pinned FROM logs WHERE id = ? AND user_id = ?`, id, userID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, models.Log{}, ErrNotFound
	}
	if err != nil {
		return false, models.Log{}, err
	}
	next := !current
	if _, err := db.exec(ctx,
		`UPDATE logs SET pinned = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
		next, time.Now().UTC(), id, userID,
	); err != nil {
		return false, models.Log{}, err
	}
	full, err := db.GetLog(ctx, userID, id)
	return next, full, err
}

func (db *DB) GetLog(ctx context.Context, userID, id string) (models.Log, error) {
	var l models.Log
	var catID, catName, catColor, attName, attPath sql.NullString
	var attSize sql.NullInt64

	attCols := db.attachmentSelectSQL()
	err := db.queryRow(ctx, `
		SELECT l.id, l.user_id, l.message, l.category_id, COALESCE(c.name, ''), COALESCE(c.color, ''),
		       l.pinned, `+attCols+`, l.created_at, l.updated_at
		FROM logs l
		LEFT JOIN categories c ON l.category_id = c.id
		WHERE l.id = ? AND l.user_id = ?`, id, userID,
	).Scan(
		&l.ID, &l.UserID, &l.Message, &catID, &catName, &catColor,
		&l.Pinned, &attName, &attPath, &attSize, &l.CreatedAt, &l.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return models.Log{}, ErrNotFound
	}
	if err != nil {
		return models.Log{}, err
	}
	if catID.Valid {
		v := catID.String
		l.CategoryID = &v
	}
	l.CategoryName = catName.String
	l.CategoryColor = catColor.String
	if attName.Valid {
		v := attName.String
		l.AttachmentName = &v
	}
	if attPath.Valid {
		v := attPath.String
		l.AttachmentPath = &v
	}
	if attSize.Valid {
		v := attSize.Int64
		l.AttachmentSize = &v
	}
	l.Tags = []models.Tag{}
	tagsMap, err := db.fetchTagsForLogIDs(ctx, userID, []string{l.ID})
	if err == nil {
		if ts, ok := tagsMap[l.ID]; ok {
			l.Tags = ts
		}
	}
	if db.dialect == "sqlite" {
		attsMap, err := db.fetchAttachmentsForLogIDs(ctx, userID, []string{l.ID})
		if err == nil {
			if as, ok := attsMap[l.ID]; ok {
				l.Attachments = as
			}
		}
	}
	return l, nil
}

func (db *DB) ListLogs(ctx context.Context, f models.Filter) ([]models.Log, int, error) {
	where, args := db.buildWhere(f)

	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	if db.dialect == "postgres" {
		attCols := db.attachmentSelectSQL()
		listQuery := `
			SELECT l.id, l.user_id, l.message, l.category_id, COALESCE(c.name, ''), COALESCE(c.color, ''),
			       l.pinned, ` + attCols + `, l.created_at, l.updated_at,
			       COUNT(*) OVER() AS total_count,
			       COALESCE((
			         SELECT json_agg(json_build_object(
			           'id', t.id, 'user_id', t.user_id, 'name', t.name, 'color', t.color, 'created_at', t.created_at
			         ) ORDER BY LOWER(t.name) ASC)
			         FROM log_tags lt
			         JOIN tags t ON lt.tag_id = t.id
			         WHERE lt.log_id = l.id
			       ), '[]'::json) AS tags_json
			FROM logs l
			LEFT JOIN categories c ON l.category_id = c.id` + where + `
			ORDER BY l.pinned DESC, l.created_at DESC
			LIMIT ? OFFSET ?`

		listArgs := append(append([]any{}, args...), limit, offset)
		rows, err := db.query(ctx, listQuery, listArgs...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()

		var logs []models.Log
		total := 0
		for rows.Next() {
			var l models.Log
			var catID, catName, catColor, attName, attPath sql.NullString
			var attSize sql.NullInt64
			var tagsJSON []byte
			if err := rows.Scan(
				&l.ID, &l.UserID, &l.Message, &catID, &catName, &catColor,
				&l.Pinned, &attName, &attPath, &attSize, &l.CreatedAt, &l.UpdatedAt,
				&total, &tagsJSON,
			); err != nil {
				return nil, 0, err
			}
			if catID.Valid {
				v := catID.String
				l.CategoryID = &v
			}
			l.CategoryName = catName.String
			l.CategoryColor = catColor.String
			if attName.Valid {
				v := attName.String
				l.AttachmentName = &v
			}
			if attPath.Valid {
				v := attPath.String
				l.AttachmentPath = &v
			}
			if attSize.Valid {
				v := attSize.Int64
				l.AttachmentSize = &v
			}
			l.Tags = []models.Tag{}
			if len(tagsJSON) > 0 {
				_ = json.Unmarshal(tagsJSON, &l.Tags)
			}
			logs = append(logs, l)
		}
		return logs, total, rows.Err()
	}

	var total int
	countQuery := `SELECT COUNT(DISTINCT l.id) FROM logs l LEFT JOIN categories c ON l.category_id = c.id` + where
	if err := db.queryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	attCols := db.attachmentSelectSQL()
	listQuery := `
		SELECT DISTINCT l.id, l.user_id, l.message, l.category_id, COALESCE(c.name, ''), COALESCE(c.color, ''),
		       l.pinned, ` + attCols + `, l.created_at, l.updated_at
		FROM logs l
		LEFT JOIN categories c ON l.category_id = c.id` + where + `
		ORDER BY l.pinned DESC, l.created_at DESC
		LIMIT ? OFFSET ?`

	listArgs := append(append([]any{}, args...), limit, offset)
	rows, err := db.query(ctx, listQuery, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []models.Log
	var logIDs []string
	for rows.Next() {
		var l models.Log
		var catID, catName, catColor, attName, attPath sql.NullString
		var attSize sql.NullInt64
		if err := rows.Scan(
			&l.ID, &l.UserID, &l.Message, &catID, &catName, &catColor,
			&l.Pinned, &attName, &attPath, &attSize, &l.CreatedAt, &l.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		if catID.Valid {
			v := catID.String
			l.CategoryID = &v
		}
		l.CategoryName = catName.String
		l.CategoryColor = catColor.String
		if attName.Valid {
			v := attName.String
			l.AttachmentName = &v
		}
		if attPath.Valid {
			v := attPath.String
			l.AttachmentPath = &v
		}
		if attSize.Valid {
			v := attSize.Int64
			l.AttachmentSize = &v
		}
		l.Tags = []models.Tag{}
		logs = append(logs, l)
		logIDs = append(logIDs, l.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	if len(logIDs) > 0 {
		tagsMap, err := db.fetchTagsForLogIDs(ctx, f.UserID, logIDs)
		if err != nil {
			return nil, 0, err
		}
		for i := range logs {
			if ts, ok := tagsMap[logs[i].ID]; ok {
				logs[i].Tags = ts
			}
		}
		if db.dialect == "sqlite" {
			attsMap, err := db.fetchAttachmentsForLogIDs(ctx, f.UserID, logIDs)
			if err == nil {
				for i := range logs {
					if as, ok := attsMap[logs[i].ID]; ok {
						logs[i].Attachments = as
					}
				}
			}
		}
	}

	return logs, total, nil
}

func (db *DB) buildWhere(f models.Filter) (string, []any) {
	var conds []string
	var args []any

	if f.UserID != "" {
		conds = append(conds, "l.user_id = ?")
		args = append(args, f.UserID)
	}
	if f.CategoryID == "uncategorized" {
		conds = append(conds, "l.category_id IS NULL")
	} else if f.CategoryID != "" {
		conds = append(conds, "l.category_id = ?")
		args = append(args, f.CategoryID)
	}
	if f.TagID != "" {
		conds = append(conds, "EXISTS (SELECT 1 FROM log_tags lt WHERE lt.log_id = l.id AND lt.tag_id = ?)")
		args = append(args, f.TagID)
	}
	if f.Pinned != nil {
		conds = append(conds, "l.pinned = ?")
		args = append(args, *f.Pinned)
	}
	if f.HasFile {
		if db.hasAttachmentCols {
			conds = append(conds, "l.attachment_path IS NOT NULL AND l.attachment_path <> ''")
		} else {
			conds = append(conds, "1 = 0")
		}
	}
	if f.Since != nil {
		conds = append(conds, "l.created_at >= ?")
		args = append(args, f.Since.UTC())
	}
	if f.Date != "" {
		if t, err := time.Parse("2006-01-02", f.Date); err == nil {
			conds = append(conds, "l.created_at >= ? AND l.created_at < ?")
			args = append(args, t.UTC(), t.Add(24*time.Hour).UTC())
		}
	}
	if f.Search != "" {
		likeOp := "LIKE"
		if db.dialect == "postgres" {
			likeOp = "ILIKE"
		}
		q := strings.TrimSpace(f.Search)
		tagQ := strings.TrimPrefix(q, "#")
		pat := "%" + q + "%"
		tagPat := "%" + tagQ + "%"
		conds = append(conds, fmt.Sprintf(
			"(l.message %s ? OR COALESCE(c.name, '') %s ? OR EXISTS (SELECT 1 FROM log_tags lt2 JOIN tags t2 ON lt2.tag_id = t2.id WHERE lt2.log_id = l.id AND t2.name %s ?))",
			likeOp, likeOp, likeOp,
		))
		args = append(args, pat, pat, tagPat)
	}

	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (db *DB) fetchTagsForLogIDs(ctx context.Context, userID string, logIDs []string) (map[string][]models.Tag, error) {
	placeholders := make([]string, len(logIDs))
	args := make([]any, 0, len(logIDs)+1)
	for i, id := range logIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := fmt.Sprintf(`
		SELECT lt.log_id, t.id, t.user_id, t.name, t.color, t.created_at
		FROM log_tags lt
		JOIN tags t ON lt.tag_id = t.id
		WHERE lt.log_id IN (%s)`, strings.Join(placeholders, ","))
	if userID != "" {
		query += " AND lt.user_id = ?"
		args = append(args, userID)
	}
	query += " ORDER BY LOWER(t.name) ASC"

	rows, err := db.query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := make(map[string][]models.Tag, len(logIDs))
	for rows.Next() {
		var logID string
		var t models.Tag
		if err := rows.Scan(&logID, &t.ID, &t.UserID, &t.Name, &t.Color, &t.CreatedAt); err != nil {
			return nil, err
		}
		res[logID] = append(res[logID], t)
	}
	return res, rows.Err()
}

func (db *DB) SetAttachment(ctx context.Context, userID, logID, name, path string, size int64) error {
	if !db.hasAttachmentCols {
		return errors.New("attachments are not supported by this database schema")
	}
	res, err := db.exec(ctx,
		`UPDATE logs SET attachment_name = ?, attachment_path = ?, attachment_size = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
		name, path, size, time.Now().UTC(), logID, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (db *DB) ClearAttachment(ctx context.Context, userID, logID string) (string, error) {
	if !db.hasAttachmentCols {
		return "", errors.New("attachments are not supported by this database schema")
	}
	var attPath sql.NullString
	err := db.queryRow(ctx, `SELECT attachment_path FROM logs WHERE id = ? AND user_id = ?`, logID, userID).Scan(&attPath)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	_, err = db.exec(ctx,
		`UPDATE logs SET attachment_name = NULL, attachment_path = NULL, attachment_size = NULL, updated_at = ? WHERE id = ? AND user_id = ?`,
		time.Now().UTC(), logID, userID,
	)
	return attPath.String, err
}

func (db *DB) syncLegacyAttachmentCols(ctx context.Context, userID, logID string) {
	if db.dialect != "sqlite" {
		return
	}
	var name, path string
	var size int64
	err := db.queryRow(ctx,
		`SELECT name, path, size FROM log_attachments WHERE log_id = ? AND user_id = ? ORDER BY created_at ASC LIMIT 1`,
		logID, userID,
	).Scan(&name, &path, &size)
	if err != nil {
		_, _ = db.exec(ctx,
			`UPDATE logs SET attachment_name = NULL, attachment_path = NULL, attachment_size = NULL, updated_at = ? WHERE id = ? AND user_id = ?`,
			time.Now().UTC(), logID, userID,
		)
		return
	}
	_, _ = db.exec(ctx,
		`UPDATE logs SET attachment_name = ?, attachment_path = ?, attachment_size = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
		name, path, size, time.Now().UTC(), logID, userID,
	)
}

func (db *DB) AddAttachment(ctx context.Context, userID, logID, name, path string, size int64) (models.LogAttachment, error) {
	if db.dialect != "sqlite" {
		return models.LogAttachment{}, errors.New("multiple attachments are only supported on local sqlite")
	}
	att := models.LogAttachment{
		ID:        uuid.NewString(),
		LogID:     logID,
		Name:      name,
		Path:      path,
		Size:      size,
		CreatedAt: time.Now().UTC(),
	}
	_, err := db.exec(ctx,
		`INSERT INTO log_attachments (id, log_id, user_id, name, path, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		att.ID, att.LogID, userID, att.Name, att.Path, att.Size, att.CreatedAt,
	)
	if err != nil {
		return models.LogAttachment{}, err
	}
	db.syncLegacyAttachmentCols(ctx, userID, logID)
	return att, nil
}

func (db *DB) ListAttachments(ctx context.Context, userID, logID string) ([]models.LogAttachment, error) {
	if db.dialect != "sqlite" {
		return nil, nil
	}
	rows, err := db.query(ctx,
		`SELECT id, log_id, name, path, size, created_at FROM log_attachments WHERE log_id = ? AND user_id = ? ORDER BY created_at ASC`,
		logID, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []models.LogAttachment
	for rows.Next() {
		var a models.LogAttachment
		if err := rows.Scan(&a.ID, &a.LogID, &a.Name, &a.Path, &a.Size, &a.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

func (db *DB) DeleteAttachment(ctx context.Context, userID, logID, attachmentID string) (string, error) {
	if db.dialect != "sqlite" {
		return "", ErrNotFound
	}
	var path string
	err := db.queryRow(ctx,
		`SELECT path FROM log_attachments WHERE id = ? AND log_id = ? AND user_id = ?`,
		attachmentID, logID, userID,
	).Scan(&path)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := db.exec(ctx,
		`DELETE FROM log_attachments WHERE id = ? AND log_id = ? AND user_id = ?`,
		attachmentID, logID, userID,
	); err != nil {
		return "", err
	}
	db.syncLegacyAttachmentCols(ctx, userID, logID)
	return path, nil
}

func (db *DB) ClearAllAttachments(ctx context.Context, userID, logID string) ([]string, error) {
	var paths []string
	if db.dialect == "sqlite" {
		atts, err := db.ListAttachments(ctx, userID, logID)
		if err == nil {
			for _, a := range atts {
				if a.Path != "" {
					paths = append(paths, a.Path)
				}
			}
		}
		_, _ = db.exec(ctx, `DELETE FROM log_attachments WHERE log_id = ? AND user_id = ?`, logID, userID)
	}
	oldPath, err := db.ClearAttachment(ctx, userID, logID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return paths, err
	}
	if oldPath != "" {
		found := false
		for _, p := range paths {
			if p == oldPath {
				found = true
				break
			}
		}
		if !found {
			paths = append(paths, oldPath)
		}
	}
	return paths, nil
}

func (db *DB) fetchAttachmentsForLogIDs(ctx context.Context, userID string, logIDs []string) (map[string][]models.LogAttachment, error) {
	res := make(map[string][]models.LogAttachment, len(logIDs))
	if len(logIDs) == 0 || db.dialect != "sqlite" {
		return res, nil
	}
	placeholders := make([]string, len(logIDs))
	args := make([]any, 0, len(logIDs)+1)
	args = append(args, userID)
	for i, id := range logIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	q := `SELECT id, log_id, name, path, size, created_at
		FROM log_attachments
		WHERE user_id = ? AND log_id IN (` + strings.Join(placeholders, ",") + `)
		ORDER BY created_at ASC`
	rows, err := db.query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a models.LogAttachment
		if err := rows.Scan(&a.ID, &a.LogID, &a.Name, &a.Path, &a.Size, &a.CreatedAt); err != nil {
			return nil, err
		}
		res[a.LogID] = append(res[a.LogID], a)
	}
	return res, rows.Err()
}

// ---- Stats ----

func (db *DB) StatsWithFilter(ctx context.Context, userID string, since *time.Time) (models.Stats, error) {
	var s models.Stats
	thirtyDaysAgo := time.Now().UTC().AddDate(0, 0, -29).Truncate(24 * time.Hour)

	if db.dialect == "postgres" {
		sinceVal := time.Time{}
		hasSince := false
		if since != nil {
			sinceVal = since.UTC()
			hasSince = true
		}
		var raw []byte
		err := db.queryRow(ctx, `
			SELECT json_build_object(
				'total_logs', (SELECT COUNT(*) FROM logs WHERE user_id = ? AND (? = FALSE OR created_at >= ?)),
				'pinned_logs', (SELECT COUNT(*) FROM logs WHERE user_id = ? AND pinned = TRUE AND (? = FALSE OR created_at >= ?)),
				'total_categories', (SELECT COUNT(*) FROM categories WHERE user_id = ?),
				'active_tags', (SELECT COUNT(DISTINCT tag_id) FROM log_tags WHERE user_id = ?),
				'by_category', COALESCE((
					SELECT json_agg(row_to_json(t)) FROM (
						SELECT COALESCE(c.id::text, '') AS category_id,
						       COALESCE(c.name, 'Uncategorized') AS category_name,
						       COALESCE(c.color, '#64748b') AS category_color,
						       COUNT(l.id) AS count
						FROM logs l
						LEFT JOIN categories c ON l.category_id = c.id
						WHERE l.user_id = ?
						GROUP BY c.id, c.name, c.color
						ORDER BY COUNT(l.id) DESC
					) t
				), '[]'::json),
				'by_tag', COALESCE((
					SELECT json_agg(row_to_json(t)) FROM (
						SELECT tg.id AS tag_id, tg.name AS tag_name, tg.color AS tag_color, COUNT(lt.log_id) AS count
						FROM tags tg
						JOIN log_tags lt ON lt.tag_id = tg.id
						WHERE tg.user_id = ?
						GROUP BY tg.id, tg.name, tg.color
						ORDER BY COUNT(lt.log_id) DESC, LOWER(tg.name) ASC
					) t
				), '[]'::json),
				'by_day_raw', COALESCE((
					SELECT json_agg(row_to_json(t)) FROM (
						SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, COUNT(*) AS count
						FROM logs
						WHERE user_id = ? AND created_at >= ?
						GROUP BY 1
						ORDER BY 1 ASC
					) t
				), '[]'::json)
			)`,
			userID, hasSince, sinceVal,
			userID, hasSince, sinceVal,
			userID,
			userID,
			userID,
			userID,
			userID, thirtyDaysAgo,
		).Scan(&raw)
		if err != nil {
			return s, err
		}
		var tmp struct {
			TotalLogs       int64                  `json:"total_logs"`
			PinnedLogs      int64                  `json:"pinned_logs"`
			TotalCategories int64                  `json:"total_categories"`
			ActiveTags      int64                  `json:"active_tags"`
			ByCategory      []models.CategoryCount `json:"by_category"`
			ByTag           []models.TagCount      `json:"by_tag"`
			ByDayRaw        []models.DayCount      `json:"by_day_raw"`
		}
		if err := json.Unmarshal(raw, &tmp); err != nil {
			return s, err
		}
		s.TotalLogs = tmp.TotalLogs
		s.PinnedLogs = tmp.PinnedLogs
		s.TotalCategories = tmp.TotalCategories
		s.ActiveTags = tmp.ActiveTags
		s.ByCategory = tmp.ByCategory
		s.ByTag = tmp.ByTag
		dayCounts := make(map[string]int64, len(tmp.ByDayRaw))
		for _, dc := range tmp.ByDayRaw {
			dayCounts[dc.Day] = dc.Count
		}
		for i := 0; i < 30; i++ {
			d := thirtyDaysAgo.AddDate(0, 0, i).Format("2006-01-02")
			s.ByDay = append(s.ByDay, models.DayCount{Day: d, Count: dayCounts[d]})
		}
		return s, nil
	}

	where := " WHERE user_id = ?"
	args := []any{userID}
	if since != nil {
		where += " AND created_at >= ?"
		args = append(args, since.UTC())
	}

	if err := db.queryRow(ctx, `SELECT COUNT(*) FROM logs`+where, args...).Scan(&s.TotalLogs); err != nil {
		return s, err
	}
	if err := db.queryRow(ctx, `SELECT COUNT(*) FROM logs`+where+` AND pinned = TRUE`, args...).Scan(&s.PinnedLogs); err != nil {
		return s, err
	}
	if err := db.queryRow(ctx, `SELECT COUNT(*) FROM categories WHERE user_id = ?`, userID).Scan(&s.TotalCategories); err != nil {
		return s, err
	}
	if err := db.queryRow(ctx, `SELECT COUNT(DISTINCT tag_id) FROM log_tags WHERE user_id = ?`, userID).Scan(&s.ActiveTags); err != nil {
		return s, err
	}

	// ByCategory
	catRows, err := db.query(ctx, `
		SELECT COALESCE(c.id::text, ''), COALESCE(c.name, 'Uncategorized'), COALESCE(c.color, '#64748b'), COUNT(l.id)
		FROM logs l
		LEFT JOIN categories c ON l.category_id = c.id
		WHERE l.user_id = ?
		GROUP BY c.id, c.name, c.color
		ORDER BY COUNT(l.id) DESC`, userID)
	if db.dialect == "sqlite" {
		if catRows != nil {
			catRows.Close()
		}
		catRows, err = db.query(ctx, `
			SELECT COALESCE(c.id, ''), COALESCE(c.name, 'Uncategorized'), COALESCE(c.color, '#64748b'), COUNT(l.id)
			FROM logs l
			LEFT JOIN categories c ON l.category_id = c.id
			WHERE l.user_id = ?
			GROUP BY c.id, c.name, c.color
			ORDER BY COUNT(l.id) DESC`, userID)
	}
	if err != nil {
		return s, err
	}
	defer catRows.Close()
	for catRows.Next() {
		var cc models.CategoryCount
		if err := catRows.Scan(&cc.CategoryID, &cc.CategoryName, &cc.CategoryColor, &cc.Count); err != nil {
			return s, err
		}
		s.ByCategory = append(s.ByCategory, cc)
	}

	// ByTag
	tagRows, err := db.query(ctx, `
		SELECT t.id, t.name, t.color, COUNT(lt.log_id)
		FROM tags t
		JOIN log_tags lt ON lt.tag_id = t.id
		WHERE t.user_id = ?
		GROUP BY t.id, t.name, t.color
		ORDER BY COUNT(lt.log_id) DESC, LOWER(t.name) ASC`, userID)
	if err != nil {
		return s, err
	}
	defer tagRows.Close()
	for tagRows.Next() {
		var tc models.TagCount
		if err := tagRows.Scan(&tc.TagID, &tc.TagName, &tc.TagColor, &tc.Count); err != nil {
			return s, err
		}
		s.ByTag = append(s.ByTag, tc)
	}

	// ByDay (last 30 days)
	dayExpr := `strftime('%Y-%m-%d', created_at)`
	if db.dialect == "postgres" {
		dayExpr = `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')`
	}
	dayRows, err := db.query(ctx, fmt.Sprintf(`
		SELECT %s AS d, COUNT(*)
		FROM logs
		WHERE user_id = ? AND created_at >= ?
		GROUP BY d
		ORDER BY d ASC`, dayExpr), userID, thirtyDaysAgo)
	if err != nil {
		return s, err
	}
	defer dayRows.Close()

	dayCounts := make(map[string]int64)
	for dayRows.Next() {
		var d string
		var cnt int64
		if err := dayRows.Scan(&d, &cnt); err != nil {
			return s, err
		}
		dayCounts[d] = cnt
	}
	for i := 0; i < 30; i++ {
		d := thirtyDaysAgo.AddDate(0, 0, i).Format("2006-01-02")
		s.ByDay = append(s.ByDay, models.DayCount{Day: d, Count: dayCounts[d]})
	}

	return s, nil
}

// ---- API Tokens ----

func (db *DB) ListAPITokens(ctx context.Context, userID string) ([]models.APIToken, error) {
	rows, err := db.query(ctx, `
		SELECT id, user_id, name, token_prefix, token_hash, last_used_at, created_at
		FROM `+db.apiTokenTable()+`
		WHERE user_id = ?
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []models.APIToken
	for rows.Next() {
		var t models.APIToken
		var lastUsed sql.NullTime
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenPrefix, &t.TokenHash, &lastUsed, &t.CreatedAt); err != nil {
			return nil, err
		}
		if lastUsed.Valid {
			v := lastUsed.Time
			t.LastUsedAt = &v
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (db *DB) CreateAPIToken(ctx context.Context, userID, name, prefix, tokenHash string) (models.APIToken, error) {
	t := models.APIToken{
		ID:          uuid.NewString(),
		UserID:      userID,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   tokenHash,
		CreatedAt:   time.Now().UTC(),
	}
	_, err := db.exec(ctx,
		`INSERT INTO `+db.apiTokenTable()+` (id, user_id, name, token_prefix, token_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.UserID, t.Name, t.TokenPrefix, t.TokenHash, t.CreatedAt,
	)
	if err != nil {
		return models.APIToken{}, err
	}
	return t, nil
}

func (db *DB) DeleteAPIToken(ctx context.Context, userID, id string) error {
	res, err := db.exec(ctx, `DELETE FROM `+db.apiTokenTable()+` WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (db *DB) GetAPITokenByHash(ctx context.Context, tokenHash string) (models.APIToken, error) {
	var t models.APIToken
	var lastUsed sql.NullTime
	err := db.queryRow(ctx,
		`SELECT id, user_id, name, token_prefix, token_hash, last_used_at, created_at FROM `+db.apiTokenTable()+` WHERE token_hash = ?`,
		tokenHash,
	).Scan(&t.ID, &t.UserID, &t.Name, &t.TokenPrefix, &t.TokenHash, &lastUsed, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.APIToken{}, ErrNotFound
	}
	if lastUsed.Valid {
		v := lastUsed.Time
		t.LastUsedAt = &v
	}
	return t, err
}

func (db *DB) TouchAPIToken(ctx context.Context, id string) error {
	_, err := db.exec(ctx, `UPDATE `+db.apiTokenTable()+` SET last_used_at = ? WHERE id = ?`, time.Now().UTC(), id)
	return err
}

// ---- Helpers ----

func isDuplicateErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") || strings.Contains(msg, "23505")
}

// sanitizePostgresDSN safely percent-encodes unescaped special characters
// (such as '@', '[', ']', '#') in the password portion of a Postgres URL.
func sanitizePostgresDSN(raw string) string {
	idx := strings.Index(raw, "://")
	if idx == -1 {
		return raw
	}
	scheme := raw[:idx+3]
	rest := raw[idx+3:]
	at := strings.LastIndex(rest, "@")
	if at == -1 {
		return raw
	}
	userinfo := rest[:at]
	hostpart := rest[at+1:]
	colon := strings.Index(userinfo, ":")
	if colon == -1 {
		return raw
	}
	user := userinfo[:colon]
	pass := userinfo[colon+1:]
	// If the password contains unescaped characters that break URL parsing, encode it.
	if strings.ContainsAny(pass, "@[]#/:? ") {
		raw = scheme + url.UserPassword(user, pass).String() + "@" + hostpart
	}
	if !strings.Contains(raw, "default_query_exec_mode=") {
		if strings.Contains(raw, "?") {
			raw += "&default_query_exec_mode=simple_protocol"
		} else {
			raw += "?default_query_exec_mode=simple_protocol"
		}
	}
	return raw
}

// SafeFileName returns a sanitized base name suitable for storage.
func SafeFileName(name string) string {
	return filepath.Base(strings.ReplaceAll(strings.ReplaceAll(name, "\\", "_"), "/", "_"))
}

var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("duplicate")
	ErrInUse     = errors.New("in use")
)
