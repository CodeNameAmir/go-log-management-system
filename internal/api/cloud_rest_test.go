package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"log-server/internal/database"
)

func TestCloudRPCModeWithoutDatabaseURL(t *testing.T) {
	const (
		userID = "11111111-1111-1111-1111-111111111111"
		catID  = "22222222-2222-2222-2222-222222222222"
		tagID  = "33333333-3333-3333-3333-333333333333"
		logID  = "44444444-4444-4444-4444-444444444444"
		tokVal = "cloud-session-token-123"
	)

	var seenRPCs []string
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fn := strings.TrimPrefix(r.URL.Path, "/rest/v1/rpc/")
		seenRPCs = append(seenRPCs, fn)

		switch fn {
		case "lb_login":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token": tokVal,
				"user": map[string]any{
					"id":                   userID,
					"username":             "clouduser",
					"must_change_password": false,
				},
			})
		case "lb_me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   userID,
				"username":             "clouduser",
				"must_change_password": false,
			})
		case "lb_get_workspace":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"categories": []map[string]any{
					{"id": catID, "name": "General", "color": "#3b82f6", "log_count": 1, "created_at": "2026-12-01T10:00:00Z"},
				},
				"tags": []map[string]any{
					{"id": tagID, "name": "ops", "color": "#10b981", "usage_count": 1, "created_at": "2026-12-01T10:00:00Z"},
				},
				"logs": []map[string]any{
					{
						"id":             logID,
						"message":        "hello from cloud rpc",
						"category_id":    catID,
						"category_name":  "General",
						"category_color": "#3b82f6",
						"tags":           []map[string]any{{"id": tagID, "name": "ops", "color": "#10b981"}},
						"pinned":         true,
						"created_at":     "2026-12-02T10:00:00Z",
						"updated_at":     "2026-12-02T10:00:00Z",
					},
				},
				"total_count": 1,
				"page":        1,
				"page_size":   20,
				"stats": map[string]any{
					"total_logs":       1,
					"pinned_logs":      1,
					"total_categories": 1,
					"total_tags":       1,
					"by_category":      []map[string]any{{"category_id": catID, "category_name": "General", "category_color": "#3b82f6", "count": 1}},
					"by_tag":           []map[string]any{{"tag_id": tagID, "tag_name": "ops", "tag_color": "#10b981", "count": 1}},
					"by_day":           []map[string]any{{"day": "2026-12-02", "count": 1}},
				},
			})
		case "lb_create_api_token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "55555555-5555-5555-5555-555555555555",
				"name":         "ci-bot",
				"token_prefix": "lbk_12345678",
				"token":        "lbk_1234567890abcdef",
				"created_at":   "2026-12-02T10:00:00Z",
			})
		case "lb_logout":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.Error(w, `{"message":"unexpected rpc `+fn+`"}`, http.StatusNotFound)
		}
	}))
	defer mock.Close()

	dbPath := filepath.Join(t.TempDir(), "local.db")
	dbLocal, err := database.Open("file:" + dbPath + "?_journal_mode=WAL&_foreign_keys=on")
	if err != nil {
		t.Fatalf("open local sqlite: %v", err)
	}
	defer dbLocal.Close()

	broker := NewBroker()
	defer broker.Stop()

	srv := NewServer(dbLocal, nil, broker, Config{
		UploadDir:        t.TempDir(),
		ConfigPath:       filepath.Join(t.TempDir(), "config.json"),
		CloudProvider:    CloudProviderSupabase,
		SupabaseURL:      mock.URL,
		SupabaseAnonKey:  "anon-test-key",
		TurnstileSiteKey: "turnstile-site-key",
	})

	// 1. Login via lb_login (no DATABASE_URL configured -> dbRemote is nil)
	loginBody := `{"username":"clouduser","password":"secret","db_type":"postgres"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(loginBody))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected auth cookies from login")
	}

	// 2. Bootstrap must succeed via REST/RPC instead of falling back to empty local SQLite (500 not found)
	req = httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap status=%d body=%s", rec.Code, rec.Body.String())
	}
	var boot struct {
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
			Dialect  string `json:"dialect"`
		} `json:"user"`
		Logs  []map[string]any `json:"logs"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	if boot.User.Username != "clouduser" || boot.User.Dialect != "postgres" {
		t.Fatalf("unexpected boot user: %+v", boot.User)
	}
	if boot.Total != 1 || len(boot.Logs) != 1 || boot.Logs[0]["message"] != "hello from cloud rpc" {
		t.Fatalf("expected 1 cloud log in bootstrap, got total=%d logs=%+v", boot.Total, boot.Logs)
	}

	// 3. GET /api/logs with filter uses REST/RPC store
	req = httptest.NewRequest(http.MethodGet, "/api/logs?q=cloud&pinned=true", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list logs status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Total int              `json:"total"`
		Logs  []map[string]any `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if listResp.Total != 1 || len(listResp.Logs) != 1 {
		t.Fatalf("expected 1 filtered log, got %+v", listResp)
	}

	// 4. Create API token via lb_create_api_token
	req = httptest.NewRequest(http.MethodPost, "/api/tokens", bytes.NewBufferString(`{"name":"ci-bot"}`))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		RawToken string `json:"raw_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil || tokResp.RawToken != "lbk_1234567890abcdef" {
		t.Fatalf("unexpected token response: %s (err=%v)", rec.Body.String(), err)
	}
}
