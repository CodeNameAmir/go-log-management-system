package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"log-server/internal/database"
	"log-server/internal/models"
)

const (
	sessionKey       = "session_token"
	dbTypeKey        = "db_type"
	cloudProviderKey = "cloud_provider"
	sessionDuration  = 7 * 24 * time.Hour
)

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
// using a short-lived in-memory cache to avoid a remote DB round-trip on every request.
func (s *Server) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionKey)
		if err != nil || cookie.Value == "" {
			respondUnauthorized(w, r)
			return
		}

		tokHash := hashToken(cookie.Value)
		now := time.Now().UTC()

		s.sessMu.RLock()
		cached, ok := s.sessionCache[tokHash]
		s.sessMu.RUnlock()

		var sess models.Session
		if ok && now.Sub(cached.cachedAt) < 2*time.Minute && now.Before(cached.sess.ExpiresAt) {
			sess = cached.sess
		} else {
			db := s.dbFor(r)
			var err error
			sess, err = db.GetSessionByTokenHash(r.Context(), tokHash)
			if err != nil {
				s.sessMu.Lock()
				delete(s.sessionCache, tokHash)
				s.sessMu.Unlock()
				http.SetCookie(w, &http.Cookie{
					Name:     sessionKey,
					Value:    "",
					Path:     "/",
					MaxAge:   -1,
					HttpOnly: true,
				})
				respondUnauthorized(w, r)
				return
			}
			s.sessMu.Lock()
			s.sessionCache[tokHash] = cachedSession{sess: sess, cachedAt: now}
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
	if len(password) < 6 {
		writeCodeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "password must be at least 6 characters")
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
		Username      string `json:"username"`
		Password      string `json:"password"`
		DBType        string `json:"db_type"`        // "postgres" or "local"
		CloudProvider string `json:"cloud_provider"` // "supabase" or "arianet"
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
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
		s.handleCloudLogin(w, r, authClient, selectedProvider, username, password)
		return
	}

	if dbType == "postgres" && authClient != nil && authClient.Enabled() {
		s.handleCloudLogin(w, r, authClient, selectedProvider, username, password)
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
	expiresAt := time.Now().UTC().Add(sessionDuration)
	if err := db.CreateSession(r.Context(), u.ID, hashToken(rawToken), expiresAt); err != nil {
		slog.Error("create session", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.setAuthCookies(w, rawToken, dbType, expiresAt)

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   u.ID,
		"username":             u.Username,
		"db_type":              dbType,
		"must_change_password": u.MustChangePassword,
	})
}

func (s *Server) handleSupabaseLogin(w http.ResponseWriter, r *http.Request, identifier, password string) {
	client, provider := s.authClientFor("")
	s.handleCloudLogin(w, r, client, provider, identifier, password)
}

func (s *Server) handleCloudLogin(w http.ResponseWriter, r *http.Request, client *SupabaseClient, provider, identifier, password string) {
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

	expiresAt := time.Now().UTC().Add(sessionDuration)
	tokHash := hashToken(res.Token)
	s.sessMu.Lock()
	s.sessionCache[tokHash] = cachedSession{
		sess: models.Session{
			UserID:    res.User.ID,
			TokenHash: tokHash,
			ExpiresAt: expiresAt,
		},
		cachedAt: time.Now().UTC(),
	}
	s.sessMu.Unlock()

	s.setAuthCookiesWithProvider(w, res.Token, "postgres", provider, expiresAt)

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   res.User.ID,
		"username":             res.User.Username,
		"db_type":              "postgres",
		"cloud_provider":       provider,
		"must_change_password": res.User.MustChangePassword,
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

func (s *Server) setAuthCookies(w http.ResponseWriter, rawToken, dbType string, expiresAt time.Time) {
	s.setAuthCookiesWithProvider(w, rawToken, dbType, "", expiresAt)
}

func (s *Server) setAuthCookiesWithProvider(w http.ResponseWriter, rawToken, dbType, provider string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionKey,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     dbTypeKey,
		Value:    dbType,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	if provider != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cloudProviderKey,
			Value:    provider,
			Path:     "/",
			Expires:  expiresAt,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	} else {
		http.SetCookie(w, &http.Cookie{
			Name:     cloudProviderKey,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionKey); err == nil && cookie.Value != "" {
		tokHash := hashToken(cookie.Value)
		s.sessMu.Lock()
		delete(s.sessionCache, tokHash)
		s.sessMu.Unlock()
		_ = s.dbFor(r).DeleteSessionByTokenHash(r.Context(), tokHash)
	}

	for _, name := range []string{sessionKey, dbTypeKey, cloudProviderKey} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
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
		"must_change_password": u.MustChangePassword,
		"dialect":              db.Dialect(),
	})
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
	if len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "password must be at least 6 characters")
		return
	}

	userID := getUserID(r)
	db := s.dbFor(r)
	if rpc, ok := db.(*cloudRPCStore); ok {
		res, err := rpc.client.ChangePassword(r.Context(), rpc.token, req.CurrentPassword, req.NewPassword)
		if err != nil {
			var rpcErr *RPCError
			if errors.As(err, &rpcErr) && (rpcErr.StatusCode == http.StatusUnauthorized || rpcErr.StatusCode == http.StatusBadRequest || rpcErr.StatusCode == http.StatusForbidden) {
				writeError(w, http.StatusUnauthorized, rpcErr.Message)
				return
			}
			slog.Error("cloud rpc change password failed", "err", err)
			writeError(w, http.StatusBadGateway, "failed to update password")
			return
		}
		if strings.TrimSpace(res.Token) != "" {
			expiresAt := time.Now().UTC().Add(sessionDuration)
			tokHash := hashToken(res.Token)
			s.sessMu.Lock()
			delete(s.sessionCache, hashToken(rpc.token))
			s.sessionCache[tokHash] = cachedSession{
				sess: models.Session{UserID: userID, TokenHash: tokHash, ExpiresAt: expiresAt},
				cachedAt: time.Now().UTC(),
			}
			s.sessMu.Unlock()
			s.setAuthCookies(w, res.Token, "postgres", expiresAt)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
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
