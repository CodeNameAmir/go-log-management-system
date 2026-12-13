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
	sessionKey      = "session_token"
	dbTypeKey       = "db_type"
	sessionDuration = 7 * 24 * time.Hour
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

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		DBType   string `json:"db_type"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	dbType := strings.ToLower(strings.TrimSpace(req.DBType))
	if dbType != "local" {
		writeError(w, http.StatusForbidden, "public registration is disabled for cloud database")
		return
	}

	username := strings.TrimSpace(req.Username)
	password := req.Password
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

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":       u.ID,
		"username": u.Username,
		"db_type":  "local",
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		DBType   string `json:"db_type"` // "postgres" or "local"
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	username := strings.TrimSpace(req.Username)
	password := req.Password
	if username == "" || password == "" {
		writeError(w, http.StatusBadRequest, "username and password required")
		return
	}

	dbType := strings.ToLower(strings.TrimSpace(req.DBType))
	if dbType != "postgres" && dbType != "local" {
		if s.getRemoteDB() != nil {
			dbType = "postgres"
		} else {
			dbType = "local"
		}
	}

	var db database.Storer
	if dbType == "postgres" {
		db = s.getRemoteDB()
		if db == nil {
			writeError(w, http.StatusServiceUnavailable, "PostgreSQL is not configured. Set DATABASE_URL in .env on the server.")
			return
		}
	} else {
		db = s.dbLocal
	}

	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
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

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   u.ID,
		"username":             u.Username,
		"db_type":              dbType,
		"must_change_password": u.MustChangePassword,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionKey); err == nil && cookie.Value != "" {
		tokHash := hashToken(cookie.Value)
		s.sessMu.Lock()
		delete(s.sessionCache, tokHash)
		s.sessMu.Unlock()
		_ = s.dbFor(r).DeleteSessionByTokenHash(r.Context(), tokHash)
	}

	for _, name := range []string{sessionKey, dbTypeKey} {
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
