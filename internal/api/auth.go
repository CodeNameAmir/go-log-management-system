package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"log-server/internal/database"
	"log-server/internal/models"
)

const (
	sessionKey         = "lb_session"
	sessionKeyArianet  = "lb_session_arianet"
	rememberKey        = "lb_remember"
	rememberKeyArianet = "lb_remember_arianet"
	dbTypeKey          = "db_type"
	cloudProviderKey   = "cloud_provider"
	rememberSessionTTL = 30 * 24 * time.Hour // 2592000s (30 days)
	shortSessionTTL    = 12 * time.Hour      // 43200s (12 hours)
	sessionDuration    = rememberSessionTTL
	maxGoogleIDTokLen  = 8192
)

var (
	usernamePatternRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
	sixDigitOTPRe     = regexp.MustCompile(`^[0-9]{6}$`)
)

func boolPtrOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func validatePasswordLen(pw string) bool {
	return len(pw) >= 6 && len(pw) <= 128
}

func validateNewUsername(raw string) (string, string, string) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePatternRe.MatchString(u) {
		return "", "INVALID_USERNAME", "Username must be 2-64 characters, start with a letter or digit, and contain only lowercase letters, digits, dots, underscores, or hyphens."
	}
	if u == "admin" {
		return "", "USERNAME_RESERVED", "This username is reserved."
	}
	return u, "", ""
}

func sessionCookieName(provider string) string {
	if strings.EqualFold(strings.TrimSpace(provider), CloudProviderArianet) {
		return sessionKeyArianet
	}
	return sessionKey
}

func rememberCookieName(provider string) string {
	if strings.EqualFold(strings.TrimSpace(provider), CloudProviderArianet) {
		return rememberKeyArianet
	}
	return rememberKey
}

func sessionTTL(rememberMe bool) time.Duration {
	if rememberMe {
		return rememberSessionTTL
	}
	return shortSessionTTL
}

func sessionCacheKey(provider, tokHash string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = CloudProviderLocal
	}
	return p + ":" + tokHash
}

func parseStrictOptionalBool(raw json.RawMessage, defaultVal bool) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return defaultVal, nil
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return true, nil
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, nil
	}
	return false, errors.New("rememberMe must be a boolean")
}

func isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func isJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func verifySameOriginCSRF(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

type ipRateWindow struct {
	count int
	reset time.Time
}

type ipRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]ipRateWindow
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]ipRateWindow),
	}
}

func (l *ipRateLimiter) Allow(ip string) bool {
	if l == nil {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	ent, ok := l.entries[ip]
	if !ok || now.After(ent.reset) {
		l.entries[ip] = ipRateWindow{count: 1, reset: now.Add(l.window)}
		return true
	}
	if ent.count >= l.limit {
		return false
	}
	ent.count++
	l.entries[ip] = ent
	return true
}

func (s *Server) activeSessionProvider(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie(dbTypeKey); err == nil && c.Value == "local" {
			return CloudProviderLocal
		}
		if c, err := r.Cookie(cloudProviderKey); err == nil {
			p := strings.ToLower(strings.TrimSpace(c.Value))
			if p == CloudProviderArianet || p == CloudProviderSupabase {
				return p
			}
		}
	}
	return s.configuredCloudProvider()
}

// readSessionCookie returns the session token strictly from the active provider's cookie.
// Tokens from one provider (e.g. supabase) are never read when the active provider is another (e.g. arianet).
func (s *Server) readSessionCookie(r *http.Request) (string, string, bool) {
	provider := s.activeSessionProvider(r)
	name := sessionCookieName(provider)
	c, err := r.Cookie(name)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return "", provider, false
	}
	return strings.TrimSpace(c.Value), provider, true
}

func (s *Server) readRememberPreference(r *http.Request, provider string) bool {
	if r == nil {
		return true
	}
	c, err := r.Cookie(rememberCookieName(provider))
	if err != nil {
		return true
	}
	val := strings.ToLower(strings.TrimSpace(c.Value))
	if val == "0" || val == "false" {
		return false
	}
	return true
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func verifyPassword(storedHash, password string) error {
	if strings.HasPrefix(storedHash, "v2:") {
		sum := sha256.Sum256([]byte(password))
		digestHex := hex.EncodeToString(sum[:])
		return bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(storedHash, "v2:")), []byte(digestHex))
	}
	return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password))
}

func hashPasswordV2(password string) (string, error) {
	sum := sha256.Sum256([]byte(password))
	digestHex := hex.EncodeToString(sum[:])
	h, err := bcrypt.GenerateFromPassword([]byte(digestHex), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return "v2:" + string(h), nil
}

func randomHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RequireAuth verifies the persistent session cookie against the active database's sessions table,
// using a short-lived in-memory cache keyed by provider + token hash to avoid cross-provider collisions.
func (s *Server) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawToken, provider, ok := s.readSessionCookie(r)
		if !ok {
			respondUnauthorized(w, r)
			return
		}

		tokHash := hashToken(rawToken)
		cacheKey := sessionCacheKey(provider, tokHash)
		now := time.Now().UTC()

		s.sessMu.RLock()
		cached, hit := s.sessionCache[cacheKey]
		s.sessMu.RUnlock()

		var sess models.Session
		if hit && now.Sub(cached.cachedAt) < 2*time.Minute && now.Before(cached.sess.ExpiresAt) {
			sess = cached.sess
		} else {
			db := s.dbFor(r)
			var err error
			sess, err = db.GetSessionByTokenHash(r.Context(), tokHash)
			if err != nil {
				var rpcErr *RPCError
				isAuthReject := errors.Is(err, database.ErrNotFound) ||
					(errors.As(err, &rpcErr) && (rpcErr.StatusCode == http.StatusUnauthorized || rpcErr.StatusCode == http.StatusForbidden || rpcErr.Code == "42501"))
				if !isAuthReject {
					slog.Warn("session lookup transient error (keeping cookie)", "provider", provider, "path", r.URL.Path, "err", err)
					writeError(w, http.StatusServiceUnavailable, "temporary session verification error")
					return
				}
				slog.Warn("session rejected", "provider", provider, "path", r.URL.Path, "err", err)
				s.sessMu.Lock()
				delete(s.sessionCache, cacheKey)
				s.sessMu.Unlock()
				http.SetCookie(w, &http.Cookie{
					Name:     sessionCookieName(provider),
					Value:    "",
					Path:     "/",
					MaxAge:   -1,
					HttpOnly: true,
					SameSite: http.SameSiteLaxMode,
					Secure:   isSecureRequest(r),
				})
				respondUnauthorized(w, r)
				return
			}
			s.sessMu.Lock()
			s.sessionCache[cacheKey] = cachedSession{sess: sess, cachedAt: now}
			s.sessMu.Unlock()
		}

		r.Header.Set("X-User-ID", sess.UserID)
		next(w, r)
	}
}

func respondUnauthorized(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Accept") == "application/json" || strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func getUserID(r *http.Request) string {
	return r.Header.Get("X-User-ID")
}

func (s *Server) authClientFor(requested string) (*SupabaseClient, string) {
	switch strings.ToLower(strings.TrimSpace(requested)) {
	case CloudProviderArianet:
		return s.arianetClient, CloudProviderArianet
	case CloudProviderSupabase:
		return s.supabaseClient, CloudProviderSupabase
	default:
		if s.cloudProvider == CloudProviderArianet {
			return s.arianetClient, CloudProviderArianet
		}
		return s.supabaseClient, CloudProviderSupabase
	}
}

func (s *Server) directSignupEnabled(provider string) bool {
	client, _ := s.authClientFor(provider)
	return client != nil && client.CanSignup() &&
		s.turnstile != nil && s.turnstile.Enabled() &&
		s.resend != nil && s.resend.Enabled()
}

func (s *Server) edgePublicAuthEnabled(provider string) bool {
	client, _ := s.authClientFor(provider)
	return client != nil && client.CanPublicAuth() && s.turnstileSiteKey != ""
}

func (s *Server) providerSignupEnabled(provider string) bool {
	return s.edgePublicAuthEnabled(provider) || s.directSignupEnabled(provider)
}

func (s *Server) cloudSignupEnabled() bool {
	return s.providerSignupEnabled(s.cloudProvider)
}

func (s *Server) turnstileEnabled() bool {
	return s.turnstileSiteKey != ""
}

func clientIPFromRequest(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return xff
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeCodeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
		"code":  code,
	})
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username       string `json:"username"`
		Email          string `json:"email"`
		Password       string `json:"password"`
		DBType         string `json:"db_type"`
		CloudProvider  string `json:"cloud_provider"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	dbType := strings.ToLower(strings.TrimSpace(req.DBType))
	if dbType == "local" {
		s.handleLocalSignup(w, r, req.Username, req.Password)
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	useDirect := s.directSignupEnabled(provider)
	useEdge := !useDirect && s.edgePublicAuthEnabled(provider)
	if !useDirect && !useEdge {
		writeCodeError(w, http.StatusForbidden, "PUBLIC_SIGNUP_DISABLED", "public registration is disabled for "+provider+" (URL, ANON_KEY, or TURNSTILE_SITE_KEY not configured)")
		return
	}

	username := strings.TrimSpace(req.Username)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	password := req.Password
	if len(username) < 3 {
		writeCodeError(w, http.StatusBadRequest, "INVALID_USERNAME", "username must be at least 3 characters")
		return
	}
	if email == "" || !strings.Contains(email, "@") || !strings.Contains(email, ".") {
		writeCodeError(w, http.StatusBadRequest, "INVALID_EMAIL", "valid email address is required")
		return
	}
	if !validatePasswordLen(password) {
		writeCodeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be between 6 and 128 characters")
		return
	}

	if useEdge {
		status, body, err := client.CallPublicAuth(r.Context(), map[string]any{
			"action":          "signup",
			"username":        username,
			"email":           email,
			"password":        password,
			"turnstile_token": strings.TrimSpace(req.TurnstileToken),
		})
		if err != nil {
			slog.Error("public-auth signup proxy failed", "provider", provider, "err", err)
			writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "authentication service error")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	if err := s.turnstile.Verify(r.Context(), req.TurnstileToken, clientIPFromRequest(r)); err != nil {
		slog.Warn("signup turnstile failed", "err", err)
		writeCodeError(w, http.StatusBadRequest, "TURNSTILE_FAILED", "CAPTCHA verification failed. Please try again.")
		return
	}

	otp, err := generateSixDigitOTP()
	if err != nil {
		slog.Error("generate otp", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to generate verification code")
		return
	}
	codeHash := hashToken(otp)

	if err := client.RegisterPendingUser(r.Context(), username, email, password, codeHash, defaultOTPTTLMinutes); err != nil {
		s.handleRegisterRPCError(w, err)
		return
	}

	if err := s.resend.SendOTPEmail(r.Context(), email, username, otp, defaultOTPTTLMinutes); err != nil {
		slog.Error("send signup otp email", "err", err, "email", email)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":                "Account was created, but we could not send the verification email. Please resend the code.",
			"code":                 "EMAIL_DELIVERY_FAILED",
			"verification_pending": true,
			"email":                email,
			"cloud_provider":       provider,
		})
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":                    true,
		"verification_pending":  true,
		"verification_required": true,
		"email":                 email,
		"username":              username,
		"db_type":               "postgres",
		"cloud_provider":        provider,
		"message":               "Account created. Please enter the 6-digit verification code sent to your email.",
	})
}

func (s *Server) handleRegisterRPCError(w http.ResponseWriter, err error) {
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		switch rpcErr.Code {
		case "INVALID_USERNAME":
			writeCodeError(w, http.StatusBadRequest, rpcErr.Code, "Invalid username format.")
		case "INVALID_EMAIL":
			writeCodeError(w, http.StatusBadRequest, rpcErr.Code, "Invalid email address.")
		case "INVALID_PASSWORD":
			writeCodeError(w, http.StatusBadRequest, rpcErr.Code, "Password does not meet requirements.")
		case "EMAIL_TAKEN":
			writeCodeError(w, http.StatusConflict, rpcErr.Code, "An account with this email already exists.")
		case "EMAIL_PENDING_VERIFICATION":
			writeCodeError(w, http.StatusConflict, rpcErr.Code, "This email is already registered and awaiting verification. Please enter your code or request a new one.")
		case "USERNAME_TAKEN":
			writeCodeError(w, http.StatusConflict, rpcErr.Code, "This username is already taken.")
		case "RATE_LIMITED":
			writeCodeError(w, http.StatusTooManyRequests, rpcErr.Code, "Too many signup attempts. Please try again later.")
		default:
			slog.Error("cloud register rpc error", "provider", s.configuredCloudProvider(), "code", rpcErr.Code, "msg", rpcErr.Message)
			writeError(w, http.StatusBadGateway, "failed to create account")
		}
		return
	}
	slog.Error("cloud register failed", "provider", s.configuredCloudProvider(), "err", err)
	writeError(w, http.StatusBadGateway, "failed to create account")
}

func (s *Server) handleLocalSignup(w http.ResponseWriter, r *http.Request, rawUsername, password string) {
	username := strings.TrimSpace(rawUsername)
	if len(username) < 3 {
		writeError(w, http.StatusBadRequest, "username must be at least 3 characters")
		return
	}
	if len(password) < 6 {
		writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}

	u, err := s.dbLocal.CreateUser(r.Context(), username, string(hash))
	if err != nil {
		if errors.Is(err, database.ErrDuplicate) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		slog.Error("local signup", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}

	rawToken, err := randomHexToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session generation failed")
		return
	}
	expiresAt := time.Now().UTC().Add(sessionDuration)
	if err := s.dbLocal.CreateSession(r.Context(), u.ID, hashToken(rawToken), expiresAt); err != nil {
		slog.Error("local signup create session", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setAuthCookies(w, rawToken, "local", expiresAt)

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":       u.ID,
		"username": u.Username,
		"db_type":  "local",
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username      string          `json:"username"`
		Password      string          `json:"password"`
		DBType        string          `json:"db_type"`        // "postgres" or "local"
		CloudProvider string          `json:"cloud_provider"` // "supabase" or "arianet"
		RememberMe    json.RawMessage `json:"rememberMe"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	rememberMe, err := parseStrictOptionalBool(req.RememberMe, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	username := strings.TrimSpace(req.Username)
	password := req.Password
	if username == "" || password == "" {
		writeError(w, http.StatusBadRequest, "username/email and password required")
		return
	}

	authClient, selectedProvider := s.authClientFor(req.CloudProvider)

	dbType := strings.ToLower(strings.TrimSpace(req.DBType))
	if dbType != "postgres" && dbType != "local" {
		if s.getRemoteDB() != nil || (authClient != nil && authClient.Enabled()) {
			dbType = "postgres"
		} else {
			dbType = "local"
		}
	}

	if dbType == "postgres" && strings.TrimSpace(req.CloudProvider) != "" {
		if authClient == nil || !authClient.Enabled() {
			writeError(w, http.StatusServiceUnavailable, selectedProvider+" is not configured on the server.")
			return
		}
		s.handleCloudLogin(w, r, authClient, selectedProvider, username, password, rememberMe)
		return
	}

	if dbType == "postgres" && authClient != nil && authClient.Enabled() {
		s.handleCloudLogin(w, r, authClient, selectedProvider, username, password, rememberMe)
		return
	}

	var db database.Storer
	if dbType == "postgres" {
		db = s.getRemoteDB()
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "PostgreSQL is not configured. Set DATABASE_URL (or ARIANET_DATABASE_URL for Arianet) in .env on the server.")
			return
		}
	} else {
		db = s.dbLocal
	}

	clientIP := clientIPFromRequest(r)
	rateKey := hashToken(clientIP + ":" + strings.ToLower(username))
	allowed, err := db.CheckRateLimit(r.Context(), "login", rateKey, 10, 15*time.Minute)
	if err == nil && !allowed {
		writeError(w, http.StatusTooManyRequests, "too many login attempts, please try again later")
		return
	}

	u, err := db.GetUserByUsername(r.Context(), username)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		slog.Error("login lookup", "err", err)
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	if err := verifyPassword(u.PasswordHash, password); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	_ = db.ResetRateLimit(r.Context(), "login", rateKey)

	rawToken, err := randomHexToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session generation failed")
		return
	}
	ttl := sessionTTL(rememberMe)
	expiresAt := time.Now().UTC().Add(ttl)
	if err := db.CreateSession(r.Context(), u.ID, hashToken(rawToken), expiresAt); err != nil {
		slog.Error("create session", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setAuthCookiesFull(w, r, rawToken, dbType, "", rememberMe, expiresAt)

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   u.ID,
		"username":             u.Username,
		"db_type":              dbType,
		"must_change_password": u.MustChangePassword,
	})
}

func (s *Server) handleSupabaseLogin(w http.ResponseWriter, r *http.Request, identifier, password string) {
	client, provider := s.authClientFor("")
	s.handleCloudLogin(w, r, client, provider, identifier, password, true)
}

func (s *Server) handleCloudLogin(w http.ResponseWriter, r *http.Request, client *SupabaseClient, provider, identifier, password string, rememberMe bool) {
	res, err := client.Login(r.Context(), identifier, password)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			switch rpcErr.Code {
			case "EMAIL_NOT_VERIFIED":
				payload := map[string]any{
					"error":                       "Email address is not verified. Please verify your email with the 6-digit code.",
					"code":                        "EMAIL_NOT_VERIFIED",
					"email_verification_required": true,
					"cloud_provider":              provider,
				}
				if strings.Contains(identifier, "@") {
					payload["email"] = strings.ToLower(identifier)
				}
				writeJSON(w, http.StatusForbidden, payload)
				return
			case "RATE_LIMITED":
				writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many login attempts, please try again later.")
				return
			default:
				if rpcErr.StatusCode == http.StatusBadRequest || rpcErr.StatusCode == http.StatusUnauthorized {
					writeError(w, http.StatusUnauthorized, "invalid username/email or password")
					return
				}
				slog.Error("cloud login rpc error", "provider", provider, "code", rpcErr.Code, "status", rpcErr.StatusCode, "msg", rpcErr.Message)
				writeError(w, http.StatusBadGateway, "authentication service error")
				return
			}
		}
		slog.Error("cloud login failed", "provider", provider, "err", err)
		writeError(w, http.StatusBadGateway, "authentication service unavailable")
		return
	}

	if res.Token == "" || res.User.ID == "" {
		writeError(w, http.StatusBadGateway, "invalid authentication response")
		return
	}

	ttl := sessionTTL(rememberMe)
	expiresAt := time.Now().UTC().Add(ttl)
	tokHash := hashToken(res.Token)
	cacheKey := sessionCacheKey(provider, tokHash)
	s.sessMu.Lock()
	s.sessionCache[cacheKey] = cachedSession{
		sess: models.Session{
			UserID:    res.User.ID,
			TokenHash: tokHash,
			ExpiresAt: expiresAt,
		},
		cachedAt: time.Now().UTC(),
	}
	s.sessMu.Unlock()

	s.setAuthCookiesFull(w, r, res.Token, "postgres", provider, rememberMe, expiresAt)

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   res.User.ID,
		"username":             res.User.Username,
		"email":                res.User.Email,
		"has_password":         boolPtrOrDefault(res.User.HasPassword, true),
		"db_type":              "postgres",
		"cloud_provider":       provider,
		"must_change_password": res.User.MustChangePassword,
	})
}

func (s *Server) handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	if !verifySameOriginCSRF(r) {
		writeError(w, http.StatusForbidden, "cross-site request rejected")
		return
	}
	if s.googleRateLimit != nil && !s.googleRateLimit.Allow(clientIPFromRequest(r)) {
		writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many Google sign-in attempts. Please try again later.")
		return
	}

	var req struct {
		IDToken       string          `json:"id_token"`
		CloudProvider string          `json:"cloud_provider"`
		RememberMe    json.RawMessage `json:"rememberMe"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	rememberMe, err := parseStrictOptionalBool(req.RememberMe, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	idToken := strings.TrimSpace(req.IDToken)
	if idToken == "" {
		writeCodeError(w, http.StatusBadRequest, "INVALID_ID_TOKEN", "Google ID token is required")
		return
	}
	if len(idToken) > maxGoogleIDTokLen {
		writeCodeError(w, http.StatusBadRequest, "INVALID_ID_TOKEN", "Google ID token exceeds maximum length")
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	if client == nil || !client.CanPublicAuth() {
		writeError(w, http.StatusServiceUnavailable, providerDisplayName(provider)+" public-auth is not configured on the server.")
		return
	}

	status, body, err := client.CallPublicAuth(r.Context(), map[string]any{
		"action":   "google_login",
		"id_token": idToken,
	})
	if err != nil {
		slog.Error("public-auth google_login failed", "provider", provider, "err", err)
		provName := providerDisplayName(provider)
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			writeCodeError(w, http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "Google authentication timed out for "+provName+". Please try again.")
			return
		}
		errMsg := cleanErrorMessage(err.Error())
		if strings.Contains(errMsg, "non-JSON response") {
			writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Google authentication service error for "+provName+" ("+errMsg+")")
			return
		}
		writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Google authentication service error for "+provName+": "+errMsg)
		return
	}

	var upstream struct {
		OK      bool   `json:"ok"`
		Token   string `json:"token"`
		Error   string `json:"error"`
		Message string `json:"message"`
		Code    string `json:"code"`
		User    struct {
			ID                 string `json:"id"`
			Username           string `json:"username"`
			Email              string `json:"email"`
			MustChangePassword bool   `json:"must_change_password"`
			HasPassword        *bool  `json:"has_password"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &upstream); err != nil {
		writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Invalid authentication response from "+providerDisplayName(provider))
		return
	}

	if status < 200 || status >= 300 || !upstream.OK {
		msg := upstream.Error
		if msg == "" {
			msg = upstream.Message
		}
		cleaned := cleanErrorMessage(msg)
		if status >= 400 && status < 500 {
			writeCodeError(w, status, upstream.Code, cleaned)
			return
		}
		writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", cleaned)
		return
	}

	if strings.TrimSpace(upstream.Token) == "" || strings.TrimSpace(upstream.User.ID) == "" {
		writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Incomplete authentication response from "+providerDisplayName(provider))
		return
	}

	ttl := sessionTTL(rememberMe)
	expiresAt := time.Now().UTC().Add(ttl)
	tokHash := hashToken(upstream.Token)
	cacheKey := sessionCacheKey(provider, tokHash)
	s.sessMu.Lock()
	s.sessionCache[cacheKey] = cachedSession{
		sess: models.Session{
			UserID:    upstream.User.ID,
			TokenHash: tokHash,
			ExpiresAt: expiresAt,
		},
		cachedAt: time.Now().UTC(),
	}
	s.sessMu.Unlock()

	s.setAuthCookiesFull(w, r, upstream.Token, "postgres", provider, rememberMe, expiresAt)

	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":                   upstream.User.ID,
			"username":             upstream.User.Username,
			"email":                upstream.User.Email,
			"has_password":         boolPtrOrDefault(upstream.User.HasPassword, true),
			"must_change_password": upstream.User.MustChangePassword,
			"db_type":              "postgres",
			"cloud_provider":       provider,
		},
	})
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email         string `json:"email"`
		Code          string `json:"code"`
		CloudProvider string `json:"cloud_provider"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	if client == nil || !client.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "email verification is not configured for "+provider)
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	code := strings.TrimSpace(req.Code)
	if email == "" || !strings.Contains(email, "@") {
		writeCodeError(w, http.StatusBadRequest, "INVALID_EMAIL", "valid email address is required")
		return
	}
	if len(code) != 6 {
		writeCodeError(w, http.StatusBadRequest, "INVALID_OTP", "a 6-digit verification code is required")
		return
	}

	res, err := client.VerifyEmail(r.Context(), email, code)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr.Code == "RATE_LIMITED" {
			writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many verification attempts. Please try again later.")
			return
		}
		slog.Error("verify email rpc failed", "err", err)
		writeError(w, http.StatusBadGateway, "failed to verify email")
		return
	}

	if !res.OK || !res.Verified {
		status := http.StatusBadRequest
		if res.Code == "OTP_LOCKED" || res.Code == "RATE_LIMITED" {
			status = http.StatusTooManyRequests
		}
		msg := res.Message
		if msg == "" {
			msg = "Invalid or expired verification code."
		}
		writeCodeError(w, status, res.Code, msg)
		return
	}

	msg := res.Message
	if msg == "" {
		msg = "Email verified successfully. You can now sign in."
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"verified": true,
		"message":  msg,
	})
}

func (s *Server) handleResendOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email          string `json:"email"`
		CloudProvider  string `json:"cloud_provider"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	useDirect := s.directSignupEnabled(provider)
	useEdge := !useDirect && s.edgePublicAuthEnabled(provider)
	if !useDirect && !useEdge {
		writeCodeError(w, http.StatusServiceUnavailable, "PUBLIC_SIGNUP_DISABLED", "email verification resend is disabled for "+provider+" (URL, ANON_KEY, or TURNSTILE_SITE_KEY not configured)")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeCodeError(w, http.StatusBadRequest, "INVALID_EMAIL", "valid email address is required")
		return
	}

	if useEdge {
		status, body, err := client.CallPublicAuth(r.Context(), map[string]any{
			"action":          "resend_otp",
			"email":           email,
			"turnstile_token": strings.TrimSpace(req.TurnstileToken),
		})
		if err != nil {
			slog.Error("public-auth resend_otp proxy failed", "provider", provider, "err", err)
			writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "authentication service error")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	if err := s.turnstile.Verify(r.Context(), req.TurnstileToken, clientIPFromRequest(r)); err != nil {
		slog.Warn("resend otp turnstile failed", "err", err)
		writeCodeError(w, http.StatusBadRequest, "TURNSTILE_FAILED", "CAPTCHA verification failed. Please try again.")
		return
	}

	otp, err := generateSixDigitOTP()
	if err != nil {
		slog.Error("generate resend otp", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to generate verification code")
		return
	}
	codeHash := hashToken(otp)

	res, err := client.IssueEmailOTP(r.Context(), email, codeHash, defaultOTPTTLMinutes)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			switch rpcErr.Code {
			case "OTP_COOLDOWN":
				writeCodeError(w, http.StatusTooManyRequests, "OTP_COOLDOWN", "Please wait 60 seconds before requesting another verification code.")
				return
			case "RATE_LIMITED":
				writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many verification requests. Please try again later.")
				return
			}
		}
		slog.Error("issue email otp rpc failed", "err", err)
		writeError(w, http.StatusBadGateway, "failed to issue verification code")
		return
	}

	if res.ShouldSend {
		targetEmail := strings.TrimSpace(res.Email)
		if targetEmail == "" {
			targetEmail = email
		}
		if err := s.resend.SendOTPEmail(r.Context(), targetEmail, res.Username, otp, defaultOTPTTLMinutes); err != nil {
			slog.Error("resend otp email delivery failed", "err", err, "email", targetEmail)
			writeCodeError(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "Failed to send verification email. Please try again.")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "If an unverified account exists for that email, a new 6-digit verification code has been sent.",
	})
}

func (s *Server) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email          string `json:"email"`
		CloudProvider  string `json:"cloud_provider"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	useDirect := s.directSignupEnabled(provider)
	useEdge := !useDirect && s.edgePublicAuthEnabled(provider)
	if !useDirect && !useEdge {
		writeCodeError(w, http.StatusServiceUnavailable, "PUBLIC_SIGNUP_DISABLED", "password reset is not configured for "+provider)
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") || !strings.Contains(email, ".") {
		writeCodeError(w, http.StatusBadRequest, "INVALID_EMAIL", "valid email address is required")
		return
	}

	if useEdge {
		status, body, err := client.CallPublicAuth(r.Context(), map[string]any{
			"action":          "request_password_reset",
			"email":           email,
			"turnstile_token": strings.TrimSpace(req.TurnstileToken),
		})
		if err != nil {
			slog.Error("public-auth request_password_reset proxy failed", "provider", provider, "err", err)
			writeCodeError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "authentication service error")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	if err := s.turnstile.Verify(r.Context(), req.TurnstileToken, clientIPFromRequest(r)); err != nil {
		slog.Warn("password reset turnstile failed", "err", err)
		writeCodeError(w, http.StatusBadRequest, "CAPTCHA_FAILED", "CAPTCHA verification failed. Please try again.")
		return
	}

	otp, err := generateSixDigitOTP()
	if err != nil {
		slog.Error("generate password reset otp", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to generate reset code")
		return
	}
	codeHash := hashToken(otp)

	res, err := client.RequestPasswordResetOTP(r.Context(), email, codeHash, defaultOTPTTLMinutes)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			switch rpcErr.Code {
			case "OTP_COOLDOWN":
				writeCodeError(w, http.StatusTooManyRequests, "OTP_COOLDOWN", "Please wait 60 seconds before requesting another reset code.")
				return
			case "RATE_LIMITED":
				writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many password reset requests. Please try again later.")
				return
			}
		}
		slog.Error("request password reset rpc failed", "provider", provider, "err", err)
		writeError(w, http.StatusBadGateway, "failed to issue reset code")
		return
	}

	if res.ShouldSend {
		targetEmail := strings.TrimSpace(res.Email)
		if targetEmail == "" {
			targetEmail = email
		}
		if err := s.resend.SendPasswordResetOTPEmail(r.Context(), targetEmail, res.Username, otp, defaultOTPTTLMinutes); err != nil {
			slog.Error("password reset email delivery failed", "err", err, "email", targetEmail)
			_ = client.ClearResetCooldown(r.Context(), targetEmail)
			writeCodeError(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "Failed to send password reset email. Please try again.")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "If an account exists for that email, a password reset code has been sent.",
	})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email         string `json:"email"`
		Code          string `json:"code"`
		NewPassword   string `json:"new_password"`
		CloudProvider string `json:"cloud_provider"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	client, provider := s.authClientFor(req.CloudProvider)
	if client == nil || !client.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "password reset is not configured for "+provider)
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	code := strings.TrimSpace(req.Code)
	if email == "" || !strings.Contains(email, "@") || !strings.Contains(email, ".") {
		writeCodeError(w, http.StatusBadRequest, "INVALID_EMAIL", "valid email address is required")
		return
	}
	if !sixDigitOTPRe.MatchString(code) {
		writeCodeError(w, http.StatusBadRequest, "INVALID_OTP", "a 6-digit reset code is required")
		return
	}
	if !validatePasswordLen(req.NewPassword) {
		writeCodeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be between 6 and 128 characters")
		return
	}

	res, err := client.ResetPassword(r.Context(), email, code, req.NewPassword)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			switch rpcErr.Code {
			case "RATE_LIMITED":
				writeCodeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many password reset attempts. Please try again later.")
				return
			case "OTP_LOCKED":
				writeCodeError(w, http.StatusTooManyRequests, "OTP_LOCKED", "Too many failed attempts. Please request a new reset code.")
				return
			case "INVALID_OTP", "OTP_EXPIRED", "INVALID_PASSWORD":
				writeCodeError(w, http.StatusBadRequest, rpcErr.Code, cleanErrorMessage(rpcErr.Message))
				return
			}
		}
		slog.Error("reset password rpc failed", "provider", provider, "err", err)
		writeError(w, http.StatusBadGateway, "failed to reset password")
		return
	}

	if !res.OK {
		status := http.StatusBadRequest
		if res.Code == "OTP_LOCKED" || res.Code == "RATE_LIMITED" {
			status = http.StatusTooManyRequests
		}
		msg := res.Message
		if msg == "" {
			msg = "Invalid or expired reset code."
		}
		writeCodeError(w, status, res.Code, msg)
		return
	}

	msg := res.Message
	if msg == "" {
		msg = "Password reset successfully. You can now sign in."
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"code":    "PASSWORD_RESET",
		"message": msg,
	})
}

func (s *Server) setAuthCookies(w http.ResponseWriter, rawToken, dbType string, expiresAt time.Time) {
	s.setAuthCookiesFull(w, nil, rawToken, dbType, "", true, expiresAt)
}

func (s *Server) setAuthCookiesWithProvider(w http.ResponseWriter, rawToken, dbType, provider string, expiresAt time.Time) {
	s.setAuthCookiesFull(w, nil, rawToken, dbType, provider, true, expiresAt)
}

func (s *Server) setAuthCookiesFull(w http.ResponseWriter, r *http.Request, rawToken, dbType, provider string, rememberMe bool, expiresAt time.Time) {
	secure := isSecureRequest(r)
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	remVal := "0"
	if rememberMe {
		remVal = "1"
	}

	sessName := sessionCookieName(provider)
	remName := rememberCookieName(provider)

	http.SetCookie(w, &http.Cookie{
		Name:     sessName,
		Value:    rawToken,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     remName,
		Value:    remVal,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     dbTypeKey,
		Value:    dbType,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	if provider != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cloudProviderKey,
			Value:    provider,
			Path:     "/",
			MaxAge:   maxAge,
			Expires:  expiresAt,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	} else {
		http.SetCookie(w, &http.Cookie{
			Name:     cloudProviderKey,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if rawToken, provider, ok := s.readSessionCookie(r); ok {
		tokHash := hashToken(rawToken)
		cacheKey := sessionCacheKey(provider, tokHash)
		s.sessMu.Lock()
		delete(s.sessionCache, cacheKey)
		s.sessMu.Unlock()
		_ = s.dbFor(r).DeleteSessionByTokenHash(r.Context(), tokHash)
	}

	secure := isSecureRequest(r)
	for _, name := range []string{sessionKey, sessionKeyArianet, rememberKey, rememberKeyArianet, dbTypeKey, cloudProviderKey} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	db := s.dbFor(r)
	u, err := db.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   u.ID,
		"username":             u.Username,
		"email":                u.Email,
		"has_password":         u.HasPassword,
		"must_change_password": u.MustChangePassword,
		"dialect":              db.Dialect(),
	})
}

func (s *Server) rotateCloudSessionCookie(w http.ResponseWriter, r *http.Request, provider, userID, oldToken, newToken string) {
	if strings.TrimSpace(newToken) == "" {
		return
	}
	rememberMe := s.readRememberPreference(r, provider)
	ttl := sessionTTL(rememberMe)
	expiresAt := time.Now().UTC().Add(ttl)
	tokHash := hashToken(newToken)
	oldKey := sessionCacheKey(provider, hashToken(oldToken))
	newKey := sessionCacheKey(provider, tokHash)
	s.sessMu.Lock()
	delete(s.sessionCache, oldKey)
	s.sessionCache[newKey] = cachedSession{
		sess:     models.Session{UserID: userID, TokenHash: tokHash, ExpiresAt: expiresAt},
		cachedAt: time.Now().UTC(),
	}
	s.sessMu.Unlock()
	s.setAuthCookiesFull(w, r, newToken, "postgres", provider, rememberMe, expiresAt)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !validatePasswordLen(req.NewPassword) {
		writeCodeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be between 6 and 128 characters")
		return
	}

	userID := getUserID(r)
	if client, provider, rawToken, ok := s.cloudAuthRPCFor(r); ok {
		res, err := client.ChangePassword(r.Context(), rawToken, req.CurrentPassword, req.NewPassword)
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) && (rpcErr.StatusCode == http.StatusUnauthorized || rpcErr.StatusCode == http.StatusBadRequest || rpcErr.StatusCode == http.StatusForbidden) {
				writeError(w, http.StatusUnauthorized, cleanErrorMessage(rpcErr.Message))
				return
			}
			slog.Error("cloud rpc change password failed", "err", err)
			writeError(w, http.StatusBadGateway, "failed to update password")
			return
		}
		s.rotateCloudSessionCookie(w, r, provider, userID, rawToken, res.Token)
		resp := map[string]any{"ok": true}
		if res.User != nil {
			resp["user"] = map[string]any{
				"id":                   res.User.ID,
				"username":             res.User.Username,
				"email":                res.User.Email,
				"has_password":         boolPtrOrDefault(res.User.HasPassword, true),
				"must_change_password": res.User.MustChangePassword,
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	db := s.dbFor(r)
	u, err := db.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	if err := verifyPassword(u.PasswordHash, req.CurrentPassword); err != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}

	var newHash string
	if strings.HasPrefix(u.PasswordHash, "v2:") || db.Dialect() == "postgres" {
		newHash, err = hashPasswordV2(req.NewPassword)
	} else {
		var hash []byte
		hash, err = bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		newHash = string(hash)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}

	if err := db.UpdatePassword(r.Context(), userID, newHash, true); err != nil {
		slog.Error("failed to update password", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !validatePasswordLen(req.NewPassword) {
		writeCodeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be between 6 and 128 characters")
		return
	}

	userID := getUserID(r)
	if client, provider, rawToken, ok := s.cloudAuthRPCFor(r); ok {
		res, err := client.SetPassword(r.Context(), rawToken, req.NewPassword)
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) {
				if rpcErr.Code == "PASSWORD_ALREADY_SET" {
					writeCodeError(w, http.StatusConflict, "PASSWORD_ALREADY_SET", "This account already has a password. Use Change Password instead.")
					return
				}
				if rpcErr.StatusCode == http.StatusUnauthorized || rpcErr.StatusCode == http.StatusForbidden {
					writeCodeError(w, http.StatusUnauthorized, rpcErr.Code, cleanErrorMessage(rpcErr.Message))
					return
				}
				if rpcErr.StatusCode == http.StatusBadRequest {
					writeCodeError(w, http.StatusBadRequest, rpcErr.Code, cleanErrorMessage(rpcErr.Message))
					return
				}
			}
			slog.Error("cloud rpc set password failed", "err", err)
			writeError(w, http.StatusBadGateway, "failed to set password")
			return
		}
		s.rotateCloudSessionCookie(w, r, provider, userID, rawToken, res.Token)
		resp := map[string]any{"ok": true}
		if res.User != nil {
			resp["user"] = map[string]any{
				"id":                   res.User.ID,
				"username":             res.User.Username,
				"email":                res.User.Email,
				"has_password":         boolPtrOrDefault(res.User.HasPassword, true),
				"must_change_password": res.User.MustChangePassword,
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	db := s.dbFor(r)
	u, err := db.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	if u.HasPassword {
		writeCodeError(w, http.StatusConflict, "PASSWORD_ALREADY_SET", "This account already has a password. Use Change Password instead.")
		return
	}
	var newHash string
	if db.Dialect() == "postgres" {
		newHash, err = hashPasswordV2(req.NewPassword)
	} else {
		var hash []byte
		hash, err = bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		newHash = string(hash)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed")
		return
	}
	if err := db.UpdatePassword(r.Context(), userID, newHash, true); err != nil {
		slog.Error("failed to set password", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to set password")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"user": map[string]any{
			"id":                   u.ID,
			"username":             u.Username,
			"email":                u.Email,
			"has_password":         true,
			"must_change_password": false,
		},
	})
}

func (s *Server) handleChangeUsername(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewUsername string `json:"new_username"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	newUsername, errCode, errMsg := validateNewUsername(req.NewUsername)
	if errCode != "" {
		writeCodeError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	userID := getUserID(r)
	if client, _, rawToken, ok := s.cloudAuthRPCFor(r); ok {
		res, err := client.ChangeUsername(r.Context(), rawToken, newUsername)
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) {
				switch rpcErr.Code {
				case "USERNAME_TAKEN":
					writeCodeError(w, http.StatusConflict, "USERNAME_TAKEN", "This username is already taken.")
					return
				case "INVALID_USERNAME", "USERNAME_RESERVED":
					writeCodeError(w, http.StatusBadRequest, rpcErr.Code, cleanErrorMessage(rpcErr.Message))
					return
				}
				if rpcErr.StatusCode == http.StatusUnauthorized || rpcErr.StatusCode == http.StatusForbidden {
					writeCodeError(w, http.StatusUnauthorized, rpcErr.Code, cleanErrorMessage(rpcErr.Message))
					return
				}
			}
			slog.Error("cloud rpc change username failed", "err", err)
			writeError(w, http.StatusBadGateway, "failed to change username")
			return
		}
		if !res.OK {
			status := http.StatusBadRequest
			if res.Code == "USERNAME_TAKEN" {
				status = http.StatusConflict
			}
			msg := res.Message
			if msg == "" {
				msg = "Could not update username."
			}
			writeCodeError(w, status, res.Code, msg)
			return
		}
		resp := map[string]any{"ok": true}
		if res.User != nil {
			resp["user"] = map[string]any{
				"id":                   res.User.ID,
				"username":             res.User.Username,
				"email":                res.User.Email,
				"has_password":         boolPtrOrDefault(res.User.HasPassword, true),
				"must_change_password": res.User.MustChangePassword,
			}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	db := s.dbFor(r)
	if err := db.UpdateUsername(r.Context(), userID, newUsername); err != nil {
		if errors.Is(err, database.ErrDuplicate) {
			writeCodeError(w, http.StatusConflict, "USERNAME_TAKEN", "This username is already taken.")
			return
		}
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		slog.Error("update username failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to update username")
		return
	}
	u, err := db.GetUserByID(r.Context(), userID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":   true,
			"user": map[string]any{"id": userID, "username": newUsername},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"user": map[string]any{
			"id":                   u.ID,
			"username":             u.Username,
			"email":                u.Email,
			"has_password":         u.HasPassword,
			"must_change_password": u.MustChangePassword,
		},
	})
}
