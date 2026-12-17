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

func setupCloudAuthTestServer(t *testing.T, supaHandler, turnstileHandler, resendHandler http.HandlerFunc) *Server {
	t.Helper()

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

	srv := NewServer(db, nil, broker, Config{
		UploadDir:              t.TempDir(),
		WebFS:                  webFS,
		SupabaseURL:            supaSrv.URL,
		SupabaseAnonKey:        "test-anon-key",
		SupabaseServiceRoleKey: "test-service-role-key",
		TurnstileSiteKey:       "test-site-key",
		TurnstileSecretKey:     "test-turnstile-secret",
		ResendAPIKey:           "test-resend-key",
		ResendFromEmail:        "Logbook <noreply@example.com>",
	})
	srv.turnstile.verifyURL = turnstileSrv.URL
	srv.resend.apiURL = resendSrv.URL
	return srv
}

func TestCloudSignupSuccess(t *testing.T) {
	var calledRegister, calledResend bool
	var capturedCodeHash, capturedOTP string

	srv := setupCloudAuthTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rest/v1/rpc/lb_register_pending_user" {
				t.Fatalf("unexpected rpc path: %s", r.URL.Path)
			}
			if got := r.Header.Get("apikey"); got != "test-service-role-key" {
				t.Fatalf("expected service_role apikey, got %q", got)
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			capturedCodeHash, _ = body["p_code_hash"].(string)
			if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(capturedCodeHash) {
				t.Fatalf("expected 64-char lowercase sha256 hex, got %q", capturedCodeHash)
			}
			calledRegister = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("response") != "valid-turnstile-token" {
				t.Fatalf("unexpected turnstile token: %s", r.FormValue("response"))
			}
			_, _ = w.Write([]byte(`{"success":true}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "Bearer test-resend-key" {
				t.Fatalf("unexpected resend auth header: %q", got)
			}
			var body struct {
				To   []string `json:"to"`
				Text string   `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.To) != 1 || body.To[0] != "alice@example.com" {
				t.Fatalf("unexpected resend recipient: %+v", body.To)
			}
			m := regexp.MustCompile(`\b\d{6}\b`).FindString(body.Text)
			if m == "" {
				t.Fatalf("expected 6-digit OTP in email text: %s", body.Text)
			}
			capturedOTP = m
			calledResend = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"email_123"}`))
		},
	)

	req := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
		"username":"alice",
		"email":"Alice@Example.com",
		"password":"Password123!",
		"db_type":"postgres",
		"turnstile_token":"valid-turnstile-token"
	}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if !calledRegister || !calledResend {
		t.Fatalf("expected register=%v and resend=%v", calledRegister, calledResend)
	}
	if hashToken(capturedOTP) != capturedCodeHash {
		t.Fatalf("OTP hash mismatch: hashToken(%q)=%q != %q", capturedOTP, hashToken(capturedOTP), capturedCodeHash)
	}
}

func TestCloudSignupTurnstileFailure(t *testing.T) {
	srv := setupCloudAuthTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("supabase must not be called when turnstile fails")
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("resend must not be called when turnstile fails")
		},
	)

	req := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
		"username":"alice",
		"email":"alice@example.com",
		"password":"Password123!",
		"db_type":"postgres",
		"turnstile_token":"bad-token"
	}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "TURNSTILE_FAILED") {
		t.Fatalf("expected TURNSTILE_FAILED in body: %s", rec.Body.String())
	}
}

func TestCloudSignupResendFailureHandledGracefully(t *testing.T) {
	srv := setupCloudAuthTestServer(t,
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"success":true}`))
		},
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"smtp down"}`))
		},
	)

	req := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{
		"username":"alice",
		"email":"alice@example.com",
		"password":"Password123!",
		"db_type":"postgres",
		"turnstile_token":"ok-token"
	}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "EMAIL_DELIVERY_FAILED") {
		t.Fatalf("expected EMAIL_DELIVERY_FAILED, got %s", rec.Body.String())
	}
}

func TestVerifyEmailFlows(t *testing.T) {
	cases := []struct {
		name       string
		rpcResp    string
		wantStatus int
		wantSubstr string
	}{
		{
			name:       "verified",
			rpcResp:    `{"ok":true,"verified":true,"message":"Email verified"}`,
			wantStatus: http.StatusOK,
			wantSubstr: `"verified":true`,
		},
		{
			name:       "invalid_otp",
			rpcResp:    `{"ok":false,"code":"INVALID_OTP","message":"Invalid code"}`,
			wantStatus: http.StatusBadRequest,
			wantSubstr: `"code":"INVALID_OTP"`,
		},
		{
			name:       "otp_expired",
			rpcResp:    `{"ok":false,"code":"OTP_EXPIRED","message":"Code expired"}`,
			wantStatus: http.StatusBadRequest,
			wantSubstr: `"code":"OTP_EXPIRED"`,
		},
		{
			name:       "otp_locked",
			rpcResp:    `{"ok":false,"code":"OTP_LOCKED","message":"Too many failed attempts"}`,
			wantStatus: http.StatusTooManyRequests,
			wantSubstr: `"code":"OTP_LOCKED"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := setupCloudAuthTestServer(t,
				func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/rest/v1/rpc/lb_verify_email" {
						t.Fatalf("unexpected rpc path: %s", r.URL.Path)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.rpcResp))
				},
				func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
				func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"id":"1"}`)) },
			)

			req := httptest.NewRequest(http.MethodPost, "/api/verify-email", bytes.NewBufferString(`{"email":"alice@example.com","code":"123456"}`))
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("expected %d, got %d: %s", tc.wantStatus, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantSubstr) {
				t.Fatalf("expected %q in %s", tc.wantSubstr, rec.Body.String())
			}
		})
	}
}

func TestResendOTPFlow(t *testing.T) {
	t.Run("should_send_true", func(t *testing.T) {
		var sent bool
		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/rest/v1/rpc/lb_issue_email_otp" {
					t.Fatalf("unexpected rpc path: %s", r.URL.Path)
				}
				if got := r.Header.Get("apikey"); got != "test-service-role-key" {
					t.Fatalf("expected service_role apikey, got %q", got)
				}
				_, _ = w.Write([]byte(`{"ok":true,"should_send":true,"username":"alice","email":"alice@example.com"}`))
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
			func(w http.ResponseWriter, r *http.Request) {
				sent = true
				_, _ = w.Write([]byte(`{"id":"email_456"}`))
			},
		)

		req := httptest.NewRequest(http.MethodPost, "/api/resend-otp", bytes.NewBufferString(`{"email":"alice@example.com","turnstile_token":"ok"}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !sent {
			t.Fatalf("expected 200 and sent=true, got %d sent=%v: %s", rec.Code, sent, rec.Body.String())
		}
	})

	t.Run("should_send_false_prevents_enumeration", func(t *testing.T) {
		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"ok":true,"should_send":false}`))
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
			func(w http.ResponseWriter, r *http.Request) {
				t.Fatal("resend must not be called when should_send is false")
			},
		)

		req := httptest.NewRequest(http.MethodPost, "/api/resend-otp", bytes.NewBufferString(`{"email":"unknown@example.com","turnstile_token":"ok"}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected generic 200, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestSupabaseLoginAndEmailNotVerified(t *testing.T) {
	t.Run("email_not_verified", func(t *testing.T) {
		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/rest/v1/rpc/lb_login" {
					t.Fatalf("unexpected rpc path: %s", r.URL.Path)
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["p_username"] != "alice@example.com" {
					t.Fatalf("expected p_username=alice@example.com, got %v", body["p_username"])
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"code":"P0001","message":"EMAIL_NOT_VERIFIED: please verify your email"}`))
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"id":"1"}`)) },
		)

		req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"alice@example.com","password":"Password123!","db_type":"postgres"}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"code":"EMAIL_NOT_VERIFIED"`) {
			t.Fatalf("expected EMAIL_NOT_VERIFIED code, got %s", rec.Body.String())
		}
	})

	t.Run("login_success_sets_session_cookie", func(t *testing.T) {
		srv := setupCloudAuthTestServer(t,
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"token":"lbs_test_token_123","user":{"id":"11111111-1111-1111-1111-111111111111","username":"alice","must_change_password":false}}`))
			},
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"success":true}`)) },
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"id":"1"}`)) },
		)

		req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"alice","password":"Password123!","db_type":"postgres"}`))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var gotCookie string
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionKey {
				gotCookie = c.Value
			}
		}
		if gotCookie != "lbs_test_token_123" {
			t.Fatalf("expected session cookie lbs_test_token_123, got %q", gotCookie)
		}
	})
}
