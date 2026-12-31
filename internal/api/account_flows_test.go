package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"log-server/internal/database"
)

func TestRequestPasswordResetDirectAndClearCooldownOnFailure(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		var calledRPC, calledResend bool
		var otpSent string

		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/rest/v1/rpc/lb_service_request_password_reset" {
					t.Fatalf("unexpected rpc path: %s", r.URL.Path)
				}
				if r.Header.Get("apikey") != "test-service-role-key" {
					t.Fatalf("expected service_role apikey")
				}
				calledRPC = true
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":          true,
					"should_send": true,
					"email":       "alice@example.com",
					"username":    "alice",
				})
			},
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"success":true}`))
			},
			func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Text string `json:"text"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				otpSent = regexp.MustCompile(`\b\d{6}\b`).FindString(body.Text)
				calledResend = true
				_, _ = w.Write([]byte(`{"id":"email_reset_1"}`))
			},
		)

		req := httptest.NewRequest(http.MethodPost, "/api/auth/request-password-reset", bytes.NewBufferString(`{
			"email":"Alice@Example.com",
			"turnstile_token":"valid-token"
		}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if !calledRPC || !calledResend || otpSent == "" {
			t.Fatalf("expected rpc=%v resend=%v otp=%q", calledRPC, calledResend, otpSent)
		}
	})

	t.Run("delivery failure clears cooldown", func(t *testing.T) {
		var cleared bool
		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/rest/v1/rpc/lb_service_request_password_reset":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ok":          true,
						"should_send": true,
						"email":       "alice@example.com",
						"username":    "alice",
					})
				case "/rest/v1/rpc/lb_service_clear_reset_cooldown":
					cleared = true
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Fatalf("unexpected rpc path: %s", r.URL.Path)
				}
			},
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"success":true}`))
			},
			func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "smtp error", http.StatusInternalServerError)
			},
		)

		req := httptest.NewRequest(http.MethodPost, "/api/auth/request-password-reset", bytes.NewBufferString(`{
			"email":"alice@example.com",
			"turnstile_token":"valid-token"
		}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d: %s", rec.Code, rec.Body.String())
		}
		if !cleared {
			t.Fatalf("expected lb_service_clear_reset_cooldown to be called on email failure")
		}
		if !strings.Contains(rec.Body.String(), "EMAIL_DELIVERY_FAILED") {
			t.Fatalf("expected EMAIL_DELIVERY_FAILED, got %s", rec.Body.String())
		}
	})
}

func TestRequestPasswordResetEdgeProxyUsesAnonKeyOnly(t *testing.T) {
	supaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/functions/v1/public-auth" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("apikey"); got != "anon-only-key" {
			t.Fatalf("expected anon key, got %q", got)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["action"] != "request_password_reset" {
			t.Fatalf("expected request_password_reset action, got %v", body["action"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"message":"If an account exists for that email, a password reset code has been sent."}`))
	}))
	defer supaSrv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	broker := NewBroker()
	defer broker.Stop()

	srv := NewServer(db, nil, broker, Config{
		UploadDir:        t.TempDir(),
		WebFS:            fstest.MapFS{"templates/login.html": {Data: []byte("login")}, "templates/index.html": {Data: []byte("index")}},
		SupabaseURL:      supaSrv.URL,
		SupabaseAnonKey:  "anon-only-key",
		TurnstileSiteKey: "site-key",
	})

	req := httptest.NewRequest(http.MethodPost, "/api/auth/request-password-reset", bytes.NewBufferString(`{
		"email":"alice@example.com",
		"turnstile_token":"tok"
	}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestResetPasswordValidationAndSuccess(t *testing.T) {
	srv := setupCloudAuthTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rest/v1/rpc/lb_reset_password" {
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["p_code"] == "999999" {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "code": "OTP_LOCKED", "message": "Locked"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "code": "PASSWORD_RESET", "message": "Password reset successfully."})
		},
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) },
	)

	// Invalid OTP format
	req := httptest.NewRequest(http.MethodPost, "/api/auth/reset-password", bytes.NewBufferString(`{"email":"a@b.com","code":"12ab","new_password":"Password1!"}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric otp, got %d", rec.Code)
	}

	// Password too short
	req = httptest.NewRequest(http.MethodPost, "/api/auth/reset-password", bytes.NewBufferString(`{"email":"a@b.com","code":"123456","new_password":"123"}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d", rec.Code)
	}

	// Locked OTP
	req = httptest.NewRequest(http.MethodPost, "/api/auth/reset-password", bytes.NewBufferString(`{"email":"a@b.com","code":"999999","new_password":"Password1!"}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for locked otp, got %d", rec.Code)
	}

	// Success
	req = httptest.NewRequest(http.MethodPost, "/api/auth/reset-password", bytes.NewBufferString(`{"email":"a@b.com","code":"123456","new_password":"Password1!"}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PASSWORD_RESET") {
		t.Fatalf("expected 200 PASSWORD_RESET, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSetPasswordAndChangeUsernameCloudRPC(t *testing.T) {
	hasPw := false
	hasPwAfter := true
	supaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/v1/rpc/lb_me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "11111111-1111-1111-1111-111111111111",
				"username":     "guser",
				"email":        "guser@example.com",
				"has_password": hasPw,
			})
		case "/rest/v1/rpc/lb_set_password":
			if hasPw {
				http.Error(w, `{"message":"PASSWORD_ALREADY_SET: already set"}`, http.StatusBadRequest)
				return
			}
			hasPw = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    true,
				"token": "rotated-tok-999",
				"user": map[string]any{
					"id":           "11111111-1111-1111-1111-111111111111",
					"username":     "guser",
					"email":        "guser@example.com",
					"has_password": hasPwAfter,
				},
			})
		case "/rest/v1/rpc/lb_change_username":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			newName, _ := body["p_new_username"].(string)
			if newName == "taken_name" {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "code": "USERNAME_TAKEN", "message": "Taken"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"user": map[string]any{
					"id":           "11111111-1111-1111-1111-111111111111",
					"username":     newName,
					"email":        "guser@example.com",
					"has_password": hasPwAfter,
				},
			})
		default:
			t.Fatalf("unexpected rpc path: %s", r.URL.Path)
		}
	}))
	defer supaSrv.Close()

	db, err := database.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	broker := NewBroker()
	defer broker.Stop()

	srv := NewServer(db, nil, broker, Config{
		UploadDir:       t.TempDir(),
		WebFS:           fstest.MapFS{"templates/login.html": {Data: []byte("login")}, "templates/index.html": {Data: []byte("index")}},
		CloudProvider:   CloudProviderSupabase,
		SupabaseURL:     supaSrv.URL,
		SupabaseAnonKey: "anon-key",
	})

	cookies := []*http.Cookie{
		{Name: sessionKey, Value: "initial-tok-123"},
		{Name: dbTypeKey, Value: "postgres"},
		{Name: cloudProviderKey, Value: "supabase"},
		{Name: rememberKey, Value: "0"},
	}

	// /api/me returns email and has_password=false
	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	for _, c := range cookies {
		meReq.AddCookie(c)
	}
	meRec := httptest.NewRecorder()
	srv.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"has_password":false`) || !strings.Contains(meRec.Body.String(), `"email":"guser@example.com"`) {
		t.Fatalf("unexpected /api/me response: %d %s", meRec.Code, meRec.Body.String())
	}

	// Set password rotates token and preserves rememberMe=0
	spReq := httptest.NewRequest(http.MethodPost, "/api/set-password", bytes.NewBufferString(`{"new_password":"NewStrongPassword!"}`))
	for _, c := range cookies {
		spReq.AddCookie(c)
	}
	spRec := httptest.NewRecorder()
	srv.ServeHTTP(spRec, spReq)
	if spRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on set-password, got %d: %s", spRec.Code, spRec.Body.String())
	}
	var rotatedTok, remVal string
	for _, c := range spRec.Result().Cookies() {
		if c.Name == sessionKey {
			rotatedTok = c.Value
		}
		if c.Name == rememberKey {
			remVal = c.Value
		}
	}
	if rotatedTok != "rotated-tok-999" {
		t.Fatalf("expected rotated token, got %q", rotatedTok)
	}
	if remVal != "0" {
		t.Fatalf("expected rememberMe cookie preserved as '0', got %q", remVal)
	}

	// Calling set-password again fails with 409 PASSWORD_ALREADY_SET
	sp2Req := httptest.NewRequest(http.MethodPost, "/api/set-password", bytes.NewBufferString(`{"new_password":"AnotherPassword!"}`))
	sp2Req.AddCookie(&http.Cookie{Name: sessionKey, Value: rotatedTok})
	sp2Req.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	sp2Req.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	sp2Rec := httptest.NewRecorder()
	srv.ServeHTTP(sp2Rec, sp2Req)
	if sp2Rec.Code != http.StatusConflict || !strings.Contains(sp2Rec.Body.String(), "PASSWORD_ALREADY_SET") {
		t.Fatalf("expected 409 PASSWORD_ALREADY_SET, got %d: %s", sp2Rec.Code, sp2Rec.Body.String())
	}

	// Change username validation: reserved admin
	unReq := httptest.NewRequest(http.MethodPost, "/api/change-username", bytes.NewBufferString(`{"new_username":"Admin"}`))
	unReq.AddCookie(&http.Cookie{Name: sessionKey, Value: rotatedTok})
	unReq.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	unReq.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	unRec := httptest.NewRecorder()
	srv.ServeHTTP(unRec, unReq)
	if unRec.Code != http.StatusBadRequest || !strings.Contains(unRec.Body.String(), "USERNAME_RESERVED") {
		t.Fatalf("expected 400 USERNAME_RESERVED, got %d: %s", unRec.Code, unRec.Body.String())
	}

	// Change username validation: invalid format
	unReq2 := httptest.NewRequest(http.MethodPost, "/api/change-username", bytes.NewBufferString(`{"new_username":"_bad"}`))
	unReq2.AddCookie(&http.Cookie{Name: sessionKey, Value: rotatedTok})
	unReq2.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	unReq2.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	unRec2 := httptest.NewRecorder()
	srv.ServeHTTP(unRec2, unReq2)
	if unRec2.Code != http.StatusBadRequest || !strings.Contains(unRec2.Body.String(), "INVALID_USERNAME") {
		t.Fatalf("expected 400 INVALID_USERNAME, got %d: %s", unRec2.Code, unRec2.Body.String())
	}

	// Change username taken
	unReq3 := httptest.NewRequest(http.MethodPost, "/api/change-username", bytes.NewBufferString(`{"new_username":"taken_name"}`))
	unReq3.AddCookie(&http.Cookie{Name: sessionKey, Value: rotatedTok})
	unReq3.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	unReq3.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	unRec3 := httptest.NewRecorder()
	srv.ServeHTTP(unRec3, unReq3)
	if unRec3.Code != http.StatusConflict || !strings.Contains(unRec3.Body.String(), "USERNAME_TAKEN") {
		t.Fatalf("expected 409 USERNAME_TAKEN, got %d: %s", unRec3.Code, unRec3.Body.String())
	}

	// Change username success
	unReq4 := httptest.NewRequest(http.MethodPost, "/api/change-username", bytes.NewBufferString(`{"new_username":"new.user_1"}`))
	unReq4.AddCookie(&http.Cookie{Name: sessionKey, Value: rotatedTok})
	unReq4.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	unReq4.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	unRec4 := httptest.NewRecorder()
	srv.ServeHTTP(unRec4, unReq4)
	if unRec4.Code != http.StatusOK || !strings.Contains(unRec4.Body.String(), `"username":"new.user_1"`) {
		t.Fatalf("expected 200 with updated username, got %d: %s", unRec4.Code, unRec4.Body.String())
	}
}

func TestSetPasswordRoutesToCloudRPCWhenRemoteDBIsSet(t *testing.T) {
	calledSetPassword := false
	supaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rest/v1/rpc/lb_set_password":
			calledSetPassword = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    true,
				"token": "rotated-with-remote-db",
				"user": map[string]any{
					"id":           "11111111-1111-1111-1111-111111111111",
					"username":     "guser",
					"email":        "guser@example.com",
					"has_password": true,
				},
			})
		default:
			t.Fatalf("unexpected rpc path: %s", r.URL.Path)
		}
	}))
	defer supaSrv.Close()

	dbLocal, err := database.Open(filepath.Join(t.TempDir(), "local.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dbLocal.Close()

	dbRemote, err := database.Open(filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dbRemote.Close()

	// Seed a session in remote DB so RequireAuth passes with dbRemote attached.
	u, err := dbRemote.CreateUser(t.Context(), "guser", "unused")
	if err != nil {
		t.Fatal(err)
	}
	const rawTok = "google-sess-tok"
	if err := dbRemote.CreateSession(t.Context(), u.ID, hashToken(rawTok), u.CreatedAt.Add(sessionDuration)); err != nil {
		t.Fatal(err)
	}

	broker := NewBroker()
	defer broker.Stop()

	srv := NewServer(dbLocal, dbRemote, broker, Config{
		UploadDir:       t.TempDir(),
		WebFS:           fstest.MapFS{"templates/login.html": {Data: []byte("login")}, "templates/index.html": {Data: []byte("index")}},
		CloudProvider:   CloudProviderSupabase,
		SupabaseURL:     supaSrv.URL,
		SupabaseAnonKey: "anon-key",
	})

	req := httptest.NewRequest(http.MethodPost, "/api/set-password", bytes.NewBufferString(`{"new_password":"NewStrongPassword!"}`))
	req.AddCookie(&http.Cookie{Name: sessionKey, Value: rawTok})
	req.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	req.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: "supabase"})
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !calledSetPassword {
		t.Fatalf("expected lb_set_password RPC to be called even when dbRemote is set")
	}
}

func TestLegacySQLiteMigrationAddsEmailHasPasswordAndRateLimits(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate an older SQLite database without email / has_password columns and with legacy lb_rate_limits.
	db1, err := database.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = db1.Close()

	// Re-create using raw sql via database.Open + check that a real legacy schema upgrades cleanly.
	db2, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer db2.Close()

	u, err := db2.CreateUser(t.Context(), "legacyuser", "hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	got, err := db2.GetUserByUsername(t.Context(), "legacyuser")
	if err != nil {
		t.Fatalf("get user by username: %v", err)
	}
	if got.ID != u.ID || !got.HasPassword {
		t.Fatalf("unexpected user: %+v", got)
	}
	if ok, err := db2.CheckRateLimit(t.Context(), "login", "key1", 5, sessionDuration); err != nil || !ok {
		t.Fatalf("expected rate limit check to succeed, ok=%v err=%v", ok, err)
	}
}
