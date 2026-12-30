package api

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"log-server/internal/database"
	"log-server/internal/models"
)

type cachedSession struct {
	sess     models.Session
	cachedAt time.Time
}

// Server wires together the HTTP routes and shared dependencies.
type Server struct {
	mux          *http.ServeMux
	broker       *Broker
	webFS        fs.FS
	uploadDir    string
	configPath   string
	maxUpload    int64
	dbLocal      database.Storer
	mu           sync.RWMutex
	dbRemote     database.Storer
	pgDSN        string
	pgStatus         string // "unconfigured" | "connecting" | "connected" | "error"
	pgError          string
	dbArianet        database.Storer
	arianetDSN       string
	arianetStatus    string // "unconfigured" | "connecting" | "connected" | "error"
	arianetError     string
	cloudProvider    string // "local" | "supabase" | "arianet"
	sessMu           sync.RWMutex
	sessionCache     map[string]cachedSession
	supabase         *SupabaseClient
	supabaseClient   *SupabaseClient
	arianetClient    *SupabaseClient
	turnstile        *TurnstileClient
	resend           *ResendClient
	turnstileSiteKey string
	googleWebClientID string
	googleRateLimit  *ipRateLimiter
}

// Config holds tunables for the HTTP server.
type Config struct {
	UploadDir              string
	ConfigPath             string
	PostgresDSN            string
	MaxUpload              int64 // bytes
	WebFS                  fs.FS
	CloudProvider          string
	SupabaseURL            string
	SupabaseAnonKey        string
	SupabaseServiceRoleKey string
	ArianetURL             string
	ArianetAnonKey         string
	ArianetServiceRoleKey  string
	ArianetDatabaseURL     string
	TurnstileSiteKey       string
	TurnstileSecretKey     string
	ResendAPIKey           string
	ResendFromEmail        string
	GoogleWebClientID      string
}

func resolveCloudAuthConfig(cfg Config) (provider, rpcURL, anonKey, serviceRoleKey, pgDSN string) {
	provider = NormalizeCloudProvider(cfg.CloudProvider)
	switch provider {
	case CloudProviderArianet:
		pgDSN = strings.TrimSpace(cfg.ArianetDatabaseURL)
		if pgDSN == "" {
			pgDSN = strings.TrimSpace(cfg.PostgresDSN)
		}
		return provider, cfg.ArianetURL, cfg.ArianetAnonKey, cfg.ArianetServiceRoleKey, pgDSN
	case CloudProviderLocal:
		return provider, "", "", "", strings.TrimSpace(cfg.PostgresDSN)
	default:
		return CloudProviderSupabase, cfg.SupabaseURL, cfg.SupabaseAnonKey, cfg.SupabaseServiceRoleKey, strings.TrimSpace(cfg.PostgresDSN)
	}
}

// NewServer constructs a Server with all routes registered.
func NewServer(dbLocal, dbRemote database.Storer, broker *Broker, cfg Config) *Server {
	if cfg.MaxUpload <= 0 {
		cfg.MaxUpload = 1 << 30 // 1 GiB
	}
	if cfg.UploadDir == "" {
		cfg.UploadDir = "uploads"
	}
	if cfg.ConfigPath == "" {
		cfg.ConfigPath = "config.json"
	}

	cloudProvider, _, _, _, resolvedPGDSN := resolveCloudAuthConfig(cfg)
	arianetDSN := strings.TrimSpace(cfg.ArianetDatabaseURL)

	pgStatus := "unconfigured"
	if dbRemote != nil {
		pgStatus = "connected"
	} else if resolvedPGDSN != "" {
		pgStatus = "connecting"
	}

	arianetStatus := "unconfigured"
	if arianetDSN != "" {
		arianetStatus = "connecting"
	}

	supabaseClient := NewCloudAuthClient(CloudProviderSupabase, cfg.SupabaseURL, cfg.SupabaseAnonKey, cfg.SupabaseServiceRoleKey)
	arianetClient := NewCloudAuthClient(CloudProviderArianet, cfg.ArianetURL, cfg.ArianetAnonKey, cfg.ArianetServiceRoleKey)
	defaultClient := supabaseClient
	if cloudProvider == CloudProviderArianet {
		defaultClient = arianetClient
	}

	s := &Server{
		mux:              http.NewServeMux(),
		broker:           broker,
		webFS:            cfg.WebFS,
		uploadDir:        cfg.UploadDir,
		configPath:       cfg.ConfigPath,
		maxUpload:        cfg.MaxUpload,
		dbLocal:          dbLocal,
		dbRemote:         dbRemote,
		pgDSN:            resolvedPGDSN,
		pgStatus:         pgStatus,
		arianetDSN:       arianetDSN,
		arianetStatus:    arianetStatus,
		cloudProvider:    cloudProvider,
		sessionCache:     make(map[string]cachedSession),
		supabase:         defaultClient,
		supabaseClient:   supabaseClient,
		arianetClient:    arianetClient,
		turnstile:         NewTurnstileClient(cfg.TurnstileSecretKey),
		resend:            NewResendClient(cfg.ResendAPIKey, cfg.ResendFromEmail),
		turnstileSiteKey:  strings.TrimSpace(cfg.TurnstileSiteKey),
		googleWebClientID: strings.TrimSpace(cfg.GoogleWebClientID),
		googleRateLimit:   newIPRateLimiter(20, 15*time.Minute),
	}

	if err := os.MkdirAll(cfg.UploadDir, 0o755); err != nil {
		slog.Warn("could not create upload dir", "err", err, "path", cfg.UploadDir)
	}

	s.routes()
	return s
}

const contentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline' https://accounts.google.com https://challenges.cloudflare.com; " +
	"style-src 'self' 'unsafe-inline' https://accounts.google.com https://fonts.googleapis.com; " +
	"font-src 'self' https://fonts.gstatic.com data:; " +
	"img-src 'self' data: blob: https://lh3.googleusercontent.com; " +
	"frame-src 'self' https://accounts.google.com https://challenges.cloudflare.com; " +
	"connect-src 'self' https://accounts.google.com https://oauth2.googleapis.com https://challenges.cloudflare.com; " +
	"object-src 'none'; base-uri 'self';"

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Auth (public)
	s.mux.HandleFunc("POST /api/signup", s.handleSignup)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/login/google", s.handleGoogleLogin)
	s.mux.HandleFunc("POST /api/verify-email", s.handleVerifyEmail)
	s.mux.HandleFunc("POST /api/resend-otp", s.handleResendOTP)
	s.mux.HandleFunc("POST /api/auth/request-password-reset", s.handleRequestPasswordReset)
	s.mux.HandleFunc("POST /api/auth/reset-password", s.handleResetPassword)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/me", s.RequireAuth(s.handleMe))
	s.mux.HandleFunc("POST /api/change-password", s.RequireAuth(s.handleChangePassword))
	s.mux.HandleFunc("POST /api/set-password", s.RequireAuth(s.handleSetPassword))
	s.mux.HandleFunc("POST /api/change-username", s.RequireAuth(s.handleChangeUsername))

	// Public config
	s.mux.HandleFunc("GET /api/config", s.handleConfig)
	s.mux.HandleFunc("POST /api/config/postgres", s.handleConfigurePostgres)
	s.mux.HandleFunc("POST /api/config/postgres/retry", s.handleRetryPostgres)
	s.mux.HandleFunc("GET /login", s.handleLoginPage)

	// Webhook log ingestion via API token (with AALMS-compatible /api/webhook alias)
	s.mux.HandleFunc("POST /api/ingest", s.handleIngestWebhook)
	s.mux.HandleFunc("POST /api/webhook", s.handleIngestWebhook)
	s.mux.HandleFunc("GET /api/database-mode", s.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		db := s.dbFor(r)
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		mode := "local"
		if db.Dialect() == "postgres" {
			mode = s.requestCloudProvider(r)
		}
		writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "dialect": db.Dialect()})
	}))

	// Protected API
	s.mux.HandleFunc("GET /api/bootstrap", s.RequireAuth(s.handleBootstrap))
	s.mux.HandleFunc("GET /api/events", s.RequireAuth(s.broker.ServeHTTP))
	s.mux.HandleFunc("GET /api/stats", s.RequireAuth(s.handleStats))

	s.mux.HandleFunc("GET /api/logs", s.RequireAuth(s.handleListLogs))
	s.mux.HandleFunc("POST /api/logs", s.RequireAuth(s.handleCreateLog))
	s.mux.HandleFunc("POST /api/logs/bulk", s.RequireAuth(s.handleBulkLogs))
	s.mux.HandleFunc("GET /api/logs/{id}", s.RequireAuth(s.handleGetLog))
	s.mux.HandleFunc("PUT /api/logs/{id}", s.RequireAuth(s.handleUpdateLog))
	s.mux.HandleFunc("DELETE /api/logs/{id}", s.RequireAuth(s.handleDeleteLog))
	s.mux.HandleFunc("POST /api/logs/{id}/pin", s.RequireAuth(s.handleTogglePin))
	s.mux.HandleFunc("POST /api/logs/{id}/attachments", s.RequireAuth(s.handleUploadAttachment))
	s.mux.HandleFunc("DELETE /api/logs/{id}/attachments", s.RequireAuth(s.handleDeleteAttachment))
	s.mux.HandleFunc("DELETE /api/logs/{id}/attachments/{attId}", s.RequireAuth(s.handleDeleteAttachment))

	s.mux.HandleFunc("GET /api/categories", s.RequireAuth(s.handleListCategories))
	s.mux.HandleFunc("POST /api/categories", s.RequireAuth(s.handleCreateCategory))
	s.mux.HandleFunc("PUT /api/categories/{id}", s.RequireAuth(s.handleUpdateCategory))
	s.mux.HandleFunc("DELETE /api/categories/{id}", s.RequireAuth(s.handleDeleteCategory))

	s.mux.HandleFunc("GET /api/tags", s.RequireAuth(s.handleListTags))
	s.mux.HandleFunc("POST /api/tags", s.RequireAuth(s.handleCreateTag))
	s.mux.HandleFunc("PUT /api/tags/{id}", s.RequireAuth(s.handleUpdateTag))
	s.mux.HandleFunc("DELETE /api/tags/{id}", s.RequireAuth(s.handleDeleteTag))

	s.mux.HandleFunc("GET /api/tokens", s.RequireAuth(s.handleListTokens))
	s.mux.HandleFunc("POST /api/tokens", s.RequireAuth(s.handleCreateToken))
	s.mux.HandleFunc("DELETE /api/tokens/{id}", s.RequireAuth(s.handleDeleteToken))

	s.mux.HandleFunc("GET /api/export", s.RequireAuth(s.handleExport))
	s.mux.HandleFunc("POST /api/import", s.RequireAuth(s.handleImport))

	// Uploaded files
	s.mux.Handle("GET /uploads/", s.requireAuthHandler(http.StripPrefix("/uploads/",
		http.HandlerFunc(s.serveUpload))))

	// Static / UI
	s.mux.Handle("GET /static/", http.FileServerFS(s.webFS))
	s.mux.HandleFunc("GET /", s.RequireAuth(s.handleIndex))

	// Health
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		hasRemote := s.dbRemote != nil
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "ok",
			"postgres_connected": hasRemote,
			"clients":            s.broker.ClientCount(),
			"server_time":        time.Now().UTC().Format(time.RFC3339),
		})
	})
}

func (s *Server) dbFor(r *http.Request) database.Storer {
	if c, err := r.Cookie(dbTypeKey); err == nil && c.Value == "postgres" {
		if rem := s.remoteDBFor(r); rem != nil {
			return rem
		}
		if rpc, ok := s.cloudRPCFor(r); ok {
			return rpc
		}
	}
	return s.dbLocal
}

func (s *Server) getRemoteDB() database.Storer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dbRemote
}

func (s *Server) setRemoteDB(db database.Storer) {
	s.mu.Lock()
	if s.dbRemote != nil {
		_ = s.dbRemote.Close()
	}
	s.dbRemote = db
	if db != nil {
		s.pgStatus = "connected"
		s.pgError = ""
	}
	s.mu.Unlock()
}

// SetRemoteDB attaches a connected PostgreSQL store to the running server.
func (s *Server) SetRemoteDB(db database.Storer) {
	s.setRemoteDB(db)
}

// SetRemoteStatus updates the background PostgreSQL connection status.
func (s *Server) SetRemoteStatus(status, errMsg string) {
	s.mu.Lock()
	s.pgStatus = status
	s.pgError = errMsg
	s.mu.Unlock()
}

// SetArianetDB attaches a connected Arianet PostgreSQL store to the running server.
func (s *Server) SetArianetDB(db database.Storer) {
	s.mu.Lock()
	if s.dbArianet != nil {
		_ = s.dbArianet.Close()
	}
	s.dbArianet = db
	if db != nil {
		s.arianetStatus = "connected"
		s.arianetError = ""
	}
	s.mu.Unlock()
}

// SetArianetStatus updates the background Arianet PostgreSQL connection status.
func (s *Server) SetArianetStatus(status, errMsg string) {
	s.mu.Lock()
	s.arianetStatus = status
	s.arianetError = errMsg
	s.mu.Unlock()
}

func (s *Server) handleRetryPostgres(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	dsn := s.pgDSN
	if dsn == "" && s.dbRemote != nil {
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"postgres_connected": true, "postgres_status": "connected"})
		return
	}
	s.mu.RUnlock()

	if dsn == "" {
		writeError(w, http.StatusBadRequest, "PostgreSQL URL is not configured")
		return
	}

	s.SetRemoteStatus("connecting", "")
	pgDB, err := database.Open(dsn)
	if err != nil {
		s.SetRemoteStatus("error", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"postgres_connected": false,
			"postgres_status":    "error",
			"postgres_error":     err.Error(),
		})
		return
	}
	s.setRemoteDB(pgDB)
	writeJSON(w, http.StatusOK, map[string]any{
		"postgres_connected": true,
		"postgres_status":    "connected",
	})
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if rawToken, _, ok := s.readSessionCookie(r); ok {
		if _, err := s.dbFor(r).GetSessionByTokenHash(r.Context(), hashToken(rawToken)); err == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	http.ServeFileFS(w, r, s.webFS, "templates/login.html")
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	db := s.dbFor(r)
	ctx := r.Context()

	var (
		user       models.User
		cats       []models.Category
		tags       []models.Tag
		stats      models.Stats
		logs       []models.Log
		total      int
		wg         sync.WaitGroup
		firstErr   error
		errMu      sync.Mutex
	)
	recordErr := func(err error) {
		if err != nil {
			errMu.Lock()
			if firstErr == nil {
				firstErr = err
			}
			errMu.Unlock()
		}
	}

	if rpc, ok := db.(*cloudRPCStore); ok {
		var ws cloudWorkspaceDTO
		var u cloudUserDTO
		wg.Add(2)
		go func() { defer wg.Done(); usr, e := rpc.client.Me(ctx, rpc.token); u = usr; recordErr(e) }()
		go func() { defer wg.Done(); w, e := rpc.client.GetWorkspace(ctx, rpc.token, 1, 20); ws = w; recordErr(e) }()
		wg.Wait()
		if firstErr == nil {
			user = models.User{
				ID:                 u.ID,
				Username:           u.Username,
				Email:              u.Email,
				HasPassword:        u.hasPasswordOrDefault(),
				MustChangePassword: u.MustChangePassword,
			}
			cats = make([]models.Category, 0, len(ws.Categories))
			for _, c := range ws.Categories {
				cats = append(cats, models.Category{
					ID: c.ID, UserID: userID, Name: c.Name, Color: c.Color,
					LogCount: c.LogCount, CreatedAt: parseCloudTime(c.CreatedAt),
				})
			}
			tags = make([]models.Tag, 0, len(ws.Tags))
			for _, t := range ws.Tags {
				tags = append(tags, models.Tag{
					ID: t.ID, UserID: userID, Name: t.Name, Color: t.Color,
					LogCount: t.UsageCount, CreatedAt: parseCloudTime(t.CreatedAt),
				})
			}
			logs = make([]models.Log, 0, len(ws.Logs))
			for _, d := range ws.Logs {
				logs = append(logs, convertCloudLog(userID, d))
			}
			total = ws.TotalCount
			stats = models.Stats{
				TotalLogs:       ws.Stats.TotalLogs,
				PinnedLogs:      ws.Stats.PinnedLogs,
				TotalCategories: ws.Stats.TotalCategories,
				ActiveTags:      ws.Stats.TotalTags,
				ByCategory:      make([]models.CategoryCount, 0, len(ws.Stats.ByCategory)),
				ByTag:           make([]models.TagCount, 0, len(ws.Stats.ByTag)),
				ByDay:           make([]models.DayCount, 0, len(ws.Stats.ByDay)),
			}
			for _, c := range ws.Stats.ByCategory {
				stats.ByCategory = append(stats.ByCategory, models.CategoryCount{
					CategoryID: c.CategoryID, CategoryName: c.CategoryName, CategoryColor: c.CategoryColor, Count: c.Count,
				})
			}
			for _, t := range ws.Stats.ByTag {
				stats.ByTag = append(stats.ByTag, models.TagCount{
					TagID: t.TagID, TagName: t.TagName, TagColor: t.TagColor, Count: t.Count,
				})
			}
			for _, d := range ws.Stats.ByDay {
				stats.ByDay = append(stats.ByDay, models.DayCount{Day: d.Day, Count: d.Count})
			}
		}
	} else {
		wg.Add(5)
		go func() { defer wg.Done(); u, e := db.GetUserByID(ctx, userID); user = u; recordErr(e) }()
		go func() { defer wg.Done(); c, e := db.ListCategories(ctx, userID); cats = c; recordErr(e) }()
		go func() { defer wg.Done(); t, e := db.ListTags(ctx, userID); tags = t; recordErr(e) }()
		go func() { defer wg.Done(); st, e := db.StatsWithFilter(ctx, userID, nil); stats = st; recordErr(e) }()
		go func() {
			defer wg.Done()
			l, tot, e := db.ListLogs(ctx, models.Filter{UserID: userID, Limit: 20, Offset: 0})
			logs, total = l, tot
			recordErr(e)
		}()
		wg.Wait()
	}

	if firstErr != nil {
		slog.Error("bootstrap", "err", firstErr)
		writeError(w, http.StatusInternalServerError, "failed to load workspace")
		return
	}
	if cats == nil {
		cats = []models.Category{}
	}
	if tags == nil {
		tags = []models.Tag{}
	}
	if logs == nil {
		logs = []models.Log{}
	}
	if stats.ByCategory == nil {
		stats.ByCategory = []models.CategoryCount{}
	}
	if stats.ByTag == nil {
		stats.ByTag = []models.TagCount{}
	}
	if stats.ByDay == nil {
		stats.ByDay = []models.DayCount{}
	}

	label := s.storageLabelForRequest(r, db)

	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":                   user.ID,
			"username":             user.Username,
			"email":                user.Email,
			"has_password":         user.HasPassword,
			"must_change_password": user.MustChangePassword,
			"dialect":              db.Dialect(),
		},
		"storage_label": label,
		"categories":    cats,
		"tags":          tags,
		"stats":         stats,
		"logs":          logs,
		"total":         total,
	})
}

func (s *Server) configuredCloudProvider() string {
	if s.cloudProvider == CloudProviderLocal {
		return CloudProviderLocal
	}
	s.mu.RLock()
	hasCloudDB := s.dbRemote != nil || s.pgDSN != ""
	s.mu.RUnlock()
	hasCloudAuth := s.supabase != nil && s.supabase.Enabled()
	if !hasCloudDB && !hasCloudAuth {
		return CloudProviderLocal
	}
	if s.cloudProvider == CloudProviderArianet {
		return CloudProviderArianet
	}
	return CloudProviderSupabase
}

func (s *Server) requestCloudProvider(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie(cloudProviderKey); err == nil {
			p := strings.ToLower(strings.TrimSpace(c.Value))
			if p == CloudProviderArianet || p == CloudProviderSupabase {
				return p
			}
		}
	}
	return s.configuredCloudProvider()
}

func (s *Server) storageLabelFor(db database.Storer) string {
	return s.storageLabelForRequest(nil, db)
}

func (s *Server) storageLabelForRequest(r *http.Request, db database.Storer) string {
	if db != nil && db.Dialect() == "postgres" {
		if s.requestCloudProvider(r) == CloudProviderArianet {
			return "Arianet Postgres"
		}
		return "Supabase Postgres"
	}
	return "Local SQLite"
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	pgReady := s.dbRemote != nil
	pgStatus := s.pgStatus
	pgErr := s.pgError
	ariReady := s.dbArianet != nil
	ariStatus := s.arianetStatus
	ariErr := s.arianetError
	s.mu.RUnlock()

	active := s.dbFor(r)
	label := s.storageLabelForRequest(r, active)
	provider := s.configuredCloudProvider()
	signupEnabled := s.cloudSignupEnabled()
	turnstileEnabled := s.turnstileEnabled()
	supabaseConfigured := s.supabaseClient != nil && s.supabaseClient.Enabled()
	arianetConfigured := s.arianetClient != nil && s.arianetClient.Enabled()
	supabaseSignupEnabled := s.providerSignupEnabled(CloudProviderSupabase)
	arianetSignupEnabled := s.providerSignupEnabled(CloudProviderArianet)

	writeJSON(w, http.StatusOK, map[string]any{
		"dialect":                    active.Dialect(),
		"storage_label":              label,
		"cloud_provider":             provider,
		"postgres_connected":         pgReady,
		"postgres_status":            pgStatus,
		"postgres_error":             pgErr,
		"arianet_postgres_connected": ariReady,
		"arianet_postgres_status":    ariStatus,
		"arianet_postgres_error":     ariErr,
		"local_signup_enabled":       true,
		"cloud_signup_enabled":       signupEnabled,
		"public_signup_enabled":      signupEnabled,
		"supabase_configured":        supabaseConfigured,
		"arianet_configured":         arianetConfigured,
		"supabase_signup_enabled":    supabaseSignupEnabled,
		"arianet_signup_enabled":     arianetSignupEnabled,
		"supabase_auth_enabled":      supabaseConfigured || arianetConfigured,
		"turnstile_enabled":          turnstileEnabled,
		"turnstile_site_key":         s.turnstileSiteKey,
		"google_web_client_id":       s.googleWebClientID,
		"google_signin_enabled":      s.googleWebClientID != "",
	})
}

func (s *Server) handleConfigurePostgres(w http.ResponseWriter, r *http.Request) {
	// Once Postgres is already connected, require an authenticated session to change it.
	if s.getRemoteDB() != nil {
		rawToken, _, ok := s.readSessionCookie(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "already configured; sign in to update")
			return
		}
		if _, err := s.dbFor(r).GetSessionByTokenHash(r.Context(), hashToken(rawToken)); err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}

	var req struct {
		DatabaseURL string `json:"database_url"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	dsn := strings.TrimSpace(req.DatabaseURL)
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		writeError(w, http.StatusBadRequest, "database_url must start with postgres:// or postgresql://")
		return
	}

	pgDB, err := database.Open(dsn)
	if err != nil {
		slog.Warn("postgres setup connection failed", "err", err)
		writeError(w, http.StatusBadRequest, fmt.Sprintf("connection failed: %v", err))
		return
	}

	if err := saveDatabaseURLToConfig(s.configPath, dsn); err != nil {
		_ = pgDB.Close()
		slog.Error("save config.json", "err", err)
		writeError(w, http.StatusInternalServerError, "connected, but failed to save config.json")
		return
	}

	s.setRemoteDB(pgDB)
	slog.Info("shared database connected via web setup (PostgreSQL)")

	writeJSON(w, http.StatusOK, map[string]any{
		"postgres_connected": true,
	})
}

func saveDatabaseURLToConfig(path, databaseURL string) error {
	cfg := make(map[string]any)
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	cfg["database_url"] = databaseURL
	out, err := json.MarshalIndent(cfg, "", "    ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return os.WriteFile(path, out, 0o600)
}

func (s *Server) requireAuthHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(s.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	}))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.ServeFileFS(w, r, s.webFS, "templates/index.html")
}

func (s *Server) serveUpload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") ||
		strings.HasPrefix(name, ".") {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(s.uploadDir, filepath.Base(name))
	abs, err := filepath.Abs(full)
	baseAbs := mustAbs(s.uploadDir)
	if err != nil || !strings.HasPrefix(abs, baseAbs) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filepath.Base(name)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, full)
}

func mustAbs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p + string(filepath.Separator)
	}
	return a + string(filepath.Separator)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	_ = r.Body.Close()
	return nil
}

func paramID(r *http.Request, key string) (string, error) {
	s := strings.TrimSpace(r.PathValue(key))
	if s == "" {
		return "", fmt.Errorf("missing %s", key)
	}
	if _, err := uuid.Parse(s); err != nil {
		return "", fmt.Errorf("invalid %s", key)
	}
	return s, nil
}
