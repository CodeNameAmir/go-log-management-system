package api

import (
	"bytes"
	"context"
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

func setupArianetTestServer(t *testing.T, cfgMutator func(*Config), arianetHandler, supaHandler, turnstileHandler, resendHandler http.HandlerFunc) *Server {
	t.Helper()

	arianetSrv := httptest.NewServer(arianetHandler)
	t.Cleanup(arianetSrv.Close)

	supaSrv := httptest.NewServer(supaHandler)
	t.Cleanup(supaSrv.Close)

	turnstileSrv := httptest.NewServer(turnstileHandler)
	t.Cleanup(turnstileSrv.Close)

	resendSrv := httptest.NewServer(resendHandler)
	t.Cleanup(resendSrv.Close)

	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	broker := NewBroker()
	t.Cleanup(broker.Stop)

	webFS := fstest.MapFS{
		"templates/login.html": {Data: []byte("<html>login</html>")},
		"templates/index.html": {Data: []byte("<html>index</html>")},
	}

	cfg := Config{
		UploadDir:              t.TempDir(),
		WebFS:                  webFS,
		CloudProvider:          CloudProviderArianet,
		PostgresDSN:            "postgresql://supa-user:supa-secret@supa.example.invalid:5432/postgres",
		SupabaseURL:            supaSrv.URL,
		SupabaseAnonKey:        "supa-anon-secret-should-not-leak",
		SupabaseServiceRoleKey: "supa-service-role-secret-should-not-leak",
		ArianetURL:             arianetSrv.URL,
		ArianetAnonKey:         "arianet-anon-key-secret",
		ArianetServiceRoleKey:  "arianet-service-role-secret",
		ArianetDatabaseURL:     "postgresql://arianet-user:arianet-secret@arianet.example.invalid:5432/postgres",
		TurnstileSiteKey:       "public-turnstile-site-key",
		TurnstileSecretKey:     "turnstile-secret-should-not-leak",
		ResendAPIKey:           "resend-api-key-should-not-leak",
		ResendFromEmail:        "Logbook <noreply@example.com>",
	}
	if cfgMutator != nil {
		cfgMutator(&cfg)
	}

	srv := NewServer(db, nil, broker, cfg)
	srv.turnstile.verifyURL = turnstileSrv.URL
	srv.resend.apiURL = resendSrv.URL
	return srv
}

func TestResolveCloudAuthConfig(t *testing.T) {
	t.Run("arianet_uses_arianet_endpoint_and_db_url", func(t *testing.T) {
		p, u, anon, sr, dsn := resolveCloudAuthConfig(Config{
			CloudProvider:          "ARIANET",
			PostgresDSN:            "postgresql://supa",
			SupabaseURL:            "https://supa.example.invalid",
			SupabaseAnonKey:        "supa-anon",
			SupabaseServiceRoleKey: "supa-sr",
			ArianetURL:             "https://proj.baas.arianet.app",
			ArianetAnonKey:         "ari-anon",
			ArianetServiceRoleKey:  "ari-sr",
			ArianetDatabaseURL:     "postgresql://ari",
		})
		if p != CloudProviderArianet || u != "https://proj.baas.arianet.app" || anon != "ari-anon" || sr != "ari-sr" || dsn != "postgresql://ari" {
			t.Fatalf("unexpected arianet resolution: p=%q u=%q anon=%q sr=%q dsn=%q", p, u, anon, sr, dsn)
		}
	})

	t.Run("arianet_falls_back_to_postgres_dsn_when_arianet_db_url_empty", func(t *testing.T) {
		_, _, _, _, dsn := resolveCloudAuthConfig(Config{
			CloudProvider: "arianet",
			PostgresDSN:   "postgresql://shared-fallback",
			ArianetURL:    "https://proj.baas.arianet.app",
		})
		if dsn != "postgresql://shared-fallback" {
			t.Fatalf("expected fallback dsn postgresql://shared-fallback, got %q", dsn)
		}
	})

	t.Run("default_is_supabase", func(t *testing.T) {
		p, u, anon, sr, dsn := resolveCloudAuthConfig(Config{
			PostgresDSN:            "postgresql://supa",
			SupabaseURL:            "https://supa.example.invalid",
			SupabaseAnonKey:        "supa-anon",
			SupabaseServiceRoleKey: "supa-sr",
			ArianetURL:             "https://proj.baas.arianet.app",
			ArianetAnonKey:         "ari-anon",
			ArianetServiceRoleKey:  "ari-sr",
			ArianetDatabaseURL:     "postgresql://ari",
		})
		if p != CloudProviderSupabase || u != "https://supa.example.invalid" || anon != "supa-anon" || sr != "supa-sr" || dsn != "postgresql://supa" {
			t.Fatalf("unexpected supabase resolution: p=%q u=%q anon=%q sr=%q dsn=%q", p, u, anon, sr, dsn)
		}
	})
}

func TestArianetFullSignupTurnstileResendOTPAndLoginFlow(t *testing.T) {
	var calledRegister, calledVerify, calledResendOTP, calledLogin, calledResendEmail, calledClearCooldown bool
	var capturedCodeHash, capturedOTP string

	srv := setupArianetTestServer(t, nil,
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/rest/v1/rpc/lb_register_pending_user":
				if got := r.Header.Get("apikey"); got != "arianet-service-role-secret" {
					t.Fatalf("expected arianet service_role apikey, got %q", got)
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				capturedCodeHash, _ = body["p_code_hash"].(string)
				if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(capturedCodeHash) {
					t.Fatalf("expected 64-char sha256 hex, got %q", capturedCodeHash)
				}
				calledRegister = true
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			case "/rest/v1/rpc/lb_verify_email":
				if got := r.Header.Get("apikey"); got != "arianet-anon-key-secret" {
					t.Fatalf("expected arianet anon apikey, got %q", got)
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["p_code"] != capturedOTP {
					t.Fatalf("expected otp %q, got %v", capturedOTP, body["p_code"])
				}
				calledVerify = true
				_, _ = w.Write([]byte(`{"ok":true,"verified":true,"message":"Email verified"}`))
			case "/rest/v1/rpc/lb_issue_email_otp":
				if got := r.Header.Get("apikey"); got != "arianet-service-role-secret" {
					t.Fatalf("expected arianet service_role apikey, got %q", got)
				}
				calledResendOTP = true
				_, _ = w.Write([]byte(`{"ok":true,"should_send":true,"username":"bob","email":"bob@example.com"}`))
			case "/rest/v1/rpc/lb_service_clear_otp_cooldown":
				if got := r.Header.Get("apikey"); got != "arianet-service-role-secret" {
					t.Fatalf("expected arianet service_role apikey, got %q", got)
				}
				calledClearCooldown = true
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			case "/rest/v1/rpc/lb_login":
				if got := r.Header.Get("apikey"); got != "arianet-anon-key-secret" {
					t.Fatalf("expected arianet anon apikey, got %q", got)
				}
				calledLogin = true
				_, _ = w.Write([]byte(`{"token":"lbs_arianet_tok_1","user":{"id":"22222222-2222-2222-2222-222222222222","username":"bob","must_change_password":false}}`))
			default:
				t.Fatalf("unexpected arianet rpc path: %s", r.URL.Path)
			}
		},
		func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("supabase endpoint must not be called when CLOUD_PROVIDER=arianet (path=%s)", r.URL.Path)
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":true}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			capturedOTP = regexp.MustCompile(`\b\d{6}\b`).FindString(body.Text)
			calledResendEmail = true
			_, _ = w.Write([]byte(`{"id":"email_ari_1"}`))
		},
	)

	// 1. Signup
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
		"username":"bob",
		"email":"Bob@Example.com",
		"password":"Password123!",
		"db_type":"postgres",
		"turnstile_token":"valid-token"
	}`))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("signup expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if !calledRegister || !calledResendEmail || hashToken(capturedOTP) != capturedCodeHash {
		t.Fatalf("signup did not execute expected RPC/email flow: reg=%v email=%v otp=%q", calledRegister, calledResendEmail, capturedOTP)
	}

	// 2. Clear cooldown RPC (service_role)
	if err := srv.supabase.ClearOTPCooldown(context.Background(), "Bob@Example.com"); err != nil {
		t.Fatalf("clear otp cooldown failed: %v", err)
	}
	if !calledClearCooldown {
		t.Fatal("expected lb_service_clear_otp_cooldown to be called")
	}

	// 3. Resend OTP
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/resend-otp", bytes.NewBufferString(`{"email":"bob@example.com","turnstile_token":"valid-token"}`))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !calledResendOTP {
		t.Fatalf("resend-otp expected 200 and called=true, got %d called=%v: %s", rec.Code, calledResendOTP, rec.Body.String())
	}

	// 4. Verify Email
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/verify-email", bytes.NewBufferString(`{"email":"bob@example.com","code":"`+capturedOTP+`"}`))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !calledVerify {
		t.Fatalf("verify-email expected 200 and called=true, got %d called=%v: %s", rec.Code, calledVerify, rec.Body.String())
	}

	// 5. Login
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"bob","password":"Password123!","db_type":"postgres"}`))
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !calledLogin {
		t.Fatalf("login expected 200 and called=true, got %d called=%v: %s", rec.Code, calledLogin, rec.Body.String())
	}
	var gotCookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionKeyArianet {
			gotCookie = c.Value
		}
	}
	if gotCookie != "lbs_arianet_tok_1" {
		t.Fatalf("expected session cookie lbs_arianet_tok_1, got %q", gotCookie)
	}
}

func TestArianetGracefulFallbackWithoutTurnstileOrResend(t *testing.T) {
	srv := setupArianetTestServer(t,
		func(cfg *Config) {
			cfg.TurnstileSiteKey = ""
			cfg.TurnstileSecretKey = ""
			cfg.ResendAPIKey = ""
			cfg.ResendFromEmail = ""
		},
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rest/v1/rpc/lb_login" {
				t.Fatalf("unexpected rpc path during login-only fallback: %s", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"token":"lbs_fallback_ok","user":{"id":"33333333-3333-3333-3333-333333333333","username":"alice","must_change_password":false}}`))
		},
		func(w http.ResponseWriter, r *http.Request) { t.Fatal("supabase must not be called") },
		func(w http.ResponseWriter, r *http.Request) { t.Fatal("turnstile must not be called") },
		func(w http.ResponseWriter, r *http.Request) { t.Fatal("resend must not be called") },
	)

	// /api/config reports login-only fallback flags
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/config, got %d", rec.Code)
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode /api/config: %v", err)
	}
	if cfgResp["cloud_provider"] != "arianet" {
		t.Fatalf("expected cloud_provider=arianet, got %v", cfgResp["cloud_provider"])
	}
	if cfgResp["public_signup_enabled"] != false {
		t.Fatalf("expected public_signup_enabled=false, got %v", cfgResp["public_signup_enabled"])
	}
	if cfgResp["turnstile_enabled"] != false {
		t.Fatalf("expected turnstile_enabled=false, got %v", cfgResp["turnstile_enabled"])
	}

	// /api/signup returns clear JSON error
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{"username":"alice","email":"a@example.com","password":"Password123!","db_type":"postgres"}`)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "PUBLIC_SIGNUP_DISABLED") {
		t.Fatalf("expected 403 PUBLIC_SIGNUP_DISABLED, got %d: %s", rec.Code, rec.Body.String())
	}

	// /api/resend-otp returns clear JSON error
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/resend-otp", bytes.NewBufferString(`{"email":"a@example.com"}`)))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "PUBLIC_SIGNUP_DISABLED") {
		t.Fatalf("expected 503 PUBLIC_SIGNUP_DISABLED, got %d: %s", rec.Code, rec.Body.String())
	}

	// /api/login still succeeds cleanly
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"alice","password":"Password123!","db_type":"postgres"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login during offline fallback, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConfigSecretRedaction(t *testing.T) {
	srv := setupArianetTestServer(t, nil,
		func(w http.ResponseWriter, r *http.Request) {},
		func(w http.ResponseWriter, r *http.Request) {},
		func(w http.ResponseWriter, r *http.Request) {},
		func(w http.ResponseWriter, r *http.Request) {},
	)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()

	forbidden := []string{
		"supa-anon-secret-should-not-leak",
		"supa-service-role-secret-should-not-leak",
		"arianet-anon-key-secret",
		"arianet-service-role-secret",
		"turnstile-secret-should-not-leak",
		"resend-api-key-should-not-leak",
		"supa-secret",
		"arianet-secret",
		"postgresql://",
		"postgres://",
	}
	for _, s := range forbidden {
		if strings.Contains(body, s) {
			t.Fatalf("/api/config leaked sensitive value %q in response: %s", s, body)
		}
	}

	var cfgResp map[string]any
	if err := json.Unmarshal([]byte(body), &cfgResp); err != nil {
		t.Fatalf("decode /api/config: %v", err)
	}
	if cfgResp["cloud_provider"] != "arianet" {
		t.Fatalf("expected cloud_provider=arianet, got %v", cfgResp["cloud_provider"])
	}
	if cfgResp["public_signup_enabled"] != true || cfgResp["turnstile_enabled"] != true {
		t.Fatalf("expected signup and turnstile enabled, got %+v", cfgResp)
	}
	if cfgResp["turnstile_site_key"] != "public-turnstile-site-key" {
		t.Fatalf("expected public turnstile_site_key, got %v", cfgResp["turnstile_site_key"])
	}
}

func TestEdgePublicAuthProxyWithoutServerSecrets(t *testing.T) {
	for _, provider := range []string{CloudProviderArianet, CloudProviderSupabase} {
		t.Run(provider, func(t *testing.T) {
			var gotSignupAction, gotResendAction bool
			expectedAnon := provider + "-public-anon-key"

			edgeHandler := func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/functions/v1/public-auth" {
					t.Fatalf("unexpected edge request: %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("apikey"); got != expectedAnon {
					t.Fatalf("expected apikey %q, got %q", expectedAnon, got)
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Fatalf("decode edge payload: %v", err)
				}
				switch payload["action"] {
				case "signup":
					if payload["username"] != "alice" || payload["email"] != "alice@example.com" || payload["turnstile_token"] != "tok-123" {
						t.Fatalf("unexpected signup payload: %+v", payload)
					}
					gotSignupAction = true
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"ok":true,"verification_required":true,"email":"alice@example.com","message":"Code sent"}`))
				case "resend_otp":
					if payload["email"] != "alice@example.com" || payload["turnstile_token"] != "tok-456" {
						t.Fatalf("unexpected resend payload: %+v", payload)
					}
					gotResendAction = true
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true,"message":"Verification code resent"}`))
				default:
					t.Fatalf("unexpected action: %v", payload["action"])
				}
			}

			srv := setupArianetTestServer(t,
				func(cfg *Config) {
					cfg.CloudProvider = provider
					cfg.SupabaseAnonKey = "supabase-public-anon-key"
					cfg.SupabaseServiceRoleKey = ""
					cfg.ArianetAnonKey = "arianet-public-anon-key"
					cfg.ArianetServiceRoleKey = ""
					cfg.TurnstileSiteKey = "public-site-key-only"
					cfg.TurnstileSecretKey = ""
					cfg.ResendAPIKey = ""
					cfg.ResendFromEmail = ""
				},
				edgeHandler,
				edgeHandler,
				func(w http.ResponseWriter, r *http.Request) { t.Fatal("turnstile siteverify must not be called in edge mode") },
				func(w http.ResponseWriter, r *http.Request) { t.Fatal("resend API must not be called in edge mode") },
			)

			// /api/config reports public_signup_enabled & turnstile_enabled true without server secrets
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
			var cfgResp map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &cfgResp)
			if cfgResp["public_signup_enabled"] != true || cfgResp["turnstile_enabled"] != true {
				t.Fatalf("expected public_signup_enabled=true and turnstile_enabled=true, got %+v", cfgResp)
			}
			if strings.Contains(rec.Body.String(), expectedAnon) {
				t.Fatalf("/api/config leaked anon key for %s", provider)
			}

			// Signup proxied to /functions/v1/public-auth
			rec = httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
				"username":"alice",
				"email":"Alice@Example.com",
				"password":"Password123!",
				"db_type":"postgres",
				"cloud_provider":"`+provider+`",
				"turnstile_token":"tok-123"
			}`)))
			if rec.Code != http.StatusCreated || !gotSignupAction {
				t.Fatalf("signup expected 201 and action=signup, got %d action=%v body=%s", rec.Code, gotSignupAction, rec.Body.String())
			}

			// Resend OTP proxied to /functions/v1/public-auth
			rec = httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/resend-otp", bytes.NewBufferString(`{
				"email":"alice@example.com",
				"cloud_provider":"`+provider+`",
				"turnstile_token":"tok-456"
			}`)))
			if rec.Code != http.StatusOK || !gotResendAction {
				t.Fatalf("resend expected 200 and action=resend_otp, got %d action=%v body=%s", rec.Code, gotResendAction, rec.Body.String())
			}
		})
	}
}

func TestEdgePublicAuthNonJSONResponseGuard(t *testing.T) {
	srv := setupArianetTestServer(t,
		func(cfg *Config) {
			cfg.ArianetServiceRoleKey = ""
			cfg.TurnstileSecretKey = ""
			cfg.ResendAPIKey = ""
			cfg.ResendFromEmail = ""
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>Bad Gateway</html>"))
		},
		func(w http.ResponseWriter, r *http.Request) {},
		func(w http.ResponseWriter, r *http.Request) {},
		func(w http.ResponseWriter, r *http.Request) {},
	)

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
		"username":"alice",
		"email":"alice@example.com",
		"password":"Password123!",
		"db_type":"postgres",
		"cloud_provider":"arianet",
		"turnstile_token":"tok"
	}`)))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "UPSTREAM_ERROR") || strings.Contains(rec.Body.String(), "<html>") {
		t.Fatalf("expected sanitized 502 UPSTREAM_ERROR, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConfigProviderModesNonRegression(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	broker := NewBroker()
	t.Cleanup(broker.Stop)

	t.Run("pure_local_sqlite", func(t *testing.T) {
		srv := NewServer(db, nil, broker, Config{UploadDir: t.TempDir()})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["cloud_provider"] != "local" {
			t.Fatalf("expected cloud_provider=local, got %v", resp["cloud_provider"])
		}
		if resp["public_signup_enabled"] != false {
			t.Fatalf("expected public_signup_enabled=false, got %v", resp["public_signup_enabled"])
		}
	})

	t.Run("supabase_default", func(t *testing.T) {
		srv := NewServer(db, nil, broker, Config{
			UploadDir:       t.TempDir(),
			SupabaseURL:     "https://supa.example.invalid",
			SupabaseAnonKey: "supa-anon",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp["cloud_provider"] != "supabase" {
			t.Fatalf("expected cloud_provider=supabase, got %v", resp["cloud_provider"])
		}
		if resp["supabase_auth_enabled"] != true {
			t.Fatalf("expected supabase_auth_enabled=true, got %v", resp["supabase_auth_enabled"])
		}
	})
}

func TestPerRequestProviderSwitchingFromLoginUI(t *testing.T) {
	var hitSupa, hitArianet int
	srv := setupArianetTestServer(t,
		func(cfg *Config) {
			cfg.CloudProvider = CloudProviderSupabase // server default is supabase
		},
		func(w http.ResponseWriter, r *http.Request) {
			hitArianet++
			if got := r.Header.Get("apikey"); got != "arianet-anon-key-secret" {
				t.Fatalf("expected arianet anon key, got %q", got)
			}
			_, _ = w.Write([]byte(`{"token":"lbs_ari_ui","user":{"id":"11111111-1111-1111-1111-111111111111","username":"ari_user","must_change_password":false}}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			hitSupa++
			if got := r.Header.Get("apikey"); got != "supa-anon-secret-should-not-leak" {
				t.Fatalf("expected supabase anon key, got %q", got)
			}
			_, _ = w.Write([]byte(`{"token":"lbs_supa_ui","user":{"id":"22222222-2222-2222-2222-222222222222","username":"supa_user","must_change_password":false}}`))
		},
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"id":"1"}`)) },
	)

	// /api/config exposes both providers as configured for the 3-tab login UI
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	var cfgResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &cfgResp)
	if cfgResp["supabase_configured"] != true || cfgResp["arianet_configured"] != true {
		t.Fatalf("expected both providers configured, got %+v", cfgResp)
	}
	if cfgResp["supabase_signup_enabled"] != true || cfgResp["arianet_signup_enabled"] != true {
		t.Fatalf("expected both signup flags true, got %+v", cfgResp)
	}

	// User picks Arianet tab on login page
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"ari_user","password":"Password123!","db_type":"postgres","cloud_provider":"arianet"}`)))
	if rec.Code != http.StatusOK || hitArianet != 1 || hitSupa != 0 {
		t.Fatalf("expected arianet login only, code=%d hitArianet=%d hitSupa=%d body=%s", rec.Code, hitArianet, hitSupa, rec.Body.String())
	}

	// User picks Supabase tab on login page
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"supa_user","password":"Password123!","db_type":"postgres","cloud_provider":"supabase"}`)))
	if rec.Code != http.StatusOK || hitArianet != 1 || hitSupa != 1 {
		t.Fatalf("expected supabase login, code=%d hitArianet=%d hitSupa=%d body=%s", rec.Code, hitArianet, hitSupa, rec.Body.String())
	}
}

func TestDualDatabaseRoutingByCloudProviderCookie(t *testing.T) {
	openTemp := func(name string) *database.DB {
		t.Helper()
		db, err := database.Open(filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}

	localDB := openTemp("local.db")
	supaDB := openTemp("supa.db")
	ariDB := openTemp("arianet.db")

	broker := NewBroker()
	t.Cleanup(broker.Stop)

	srv := NewServer(localDB, supaDB, broker, Config{UploadDir: t.TempDir()})
	srv.SetArianetDB(ariDB)

	reqAri := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	reqAri.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	reqAri.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: CloudProviderArianet})
	if got := srv.dbFor(reqAri); got != ariDB {
		t.Fatal("expected dbFor to return Arianet DB for cloud_provider=arianet cookie")
	}

	reqSupa := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	reqSupa.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	reqSupa.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: CloudProviderSupabase})
	if got := srv.dbFor(reqSupa); got != supaDB {
		t.Fatal("expected dbFor to return Supabase DB for cloud_provider=supabase cookie")
	}

	reqLocal := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	reqLocal.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "local"})
	if got := srv.dbFor(reqLocal); got != localDB {
		t.Fatal("expected dbFor to return Local DB for db_type=local cookie")
	}
}
