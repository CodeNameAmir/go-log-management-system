package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/bcrypt"

	"log-server/internal/database"
	"log-server/internal/models"
)

func setupTestServer(t *testing.T) (*Server, *database.DB, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	hash, err := bcrypt.GenerateFromPassword([]byte("Temporary123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	u, err := db.CreateUser(context.Background(), "testuser", string(hash))
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	broker := NewBroker()
	t.Cleanup(broker.Stop)

	webFS := fstest.MapFS{
		"templates/login.html": {Data: []byte("<html>login</html>")},
		"templates/index.html": {Data: []byte("<html>index</html>")},
	}
	srv := NewServer(db, nil, broker, Config{
		UploadDir: t.TempDir(),
		WebFS:     webFS,
	})
	return srv, db, u.ID
}

func loginTestUser(t *testing.T, srv *Server) *http.Cookie {
	t.Helper()
	body := bytes.NewBufferString(`{"username":"testuser","password":"Temporary123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/login", body)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionKey {
			return c
		}
	}
	t.Fatal("session cookie not set")
	return nil
}

func TestSignupRules(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// Cloud (postgres) signup must be disabled (403)
	req := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{"username":"clouduser","password":"password123","db_type":"postgres"}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cloud signup, got %d", rec.Code)
	}

	// Local (sqlite) signup must be allowed (201)
	lreq := httptest.NewRequest(http.MethodPost, "/api/signup", bytes.NewBufferString(`{"username":"localuser","password":"password123","db_type":"local"}`))
	lrec := httptest.NewRecorder()
	srv.ServeHTTP(lrec, lreq)
	if lrec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for local signup, got %d: %s", lrec.Code, lrec.Body.String())
	}
}

func TestLogsTagsAndStatsFlow(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	cookie := loginTestUser(t, srv)

	// Create category
	catReq := httptest.NewRequest(http.MethodPost, "/api/categories", bytes.NewBufferString(`{"name":"Deployment","color":"#3b82f6"}`))
	catReq.AddCookie(cookie)
	catRec := httptest.NewRecorder()
	srv.ServeHTTP(catRec, catReq)
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create category: %d %s", catRec.Code, catRec.Body.String())
	}
	var cat models.Category
	_ = json.Unmarshal(catRec.Body.Bytes(), &cat)

	// Create log with inline tag names
	logBody, _ := json.Marshal(map[string]any{
		"message":     "Deployed v2.4.1 to production cluster",
		"category_id": cat.ID,
		"pinned":      true,
		"tags":        []string{"nginx", "prod"},
	})
	logReq := httptest.NewRequest(http.MethodPost, "/api/logs", bytes.NewReader(logBody))
	logReq.AddCookie(cookie)
	logRec := httptest.NewRecorder()
	srv.ServeHTTP(logRec, logReq)
	if logRec.Code != http.StatusCreated {
		t.Fatalf("create log: %d %s", logRec.Code, logRec.Body.String())
	}
	var created models.Log
	_ = json.Unmarshal(logRec.Body.Bytes(), &created)
	if len(created.Tags) != 2 || !created.Pinned {
		t.Fatalf("expected 2 tags and pinned=true, got tags=%d pinned=%v", len(created.Tags), created.Pinned)
	}

	// Filter by tag_id
	listReq := httptest.NewRequest(http.MethodGet, "/api/logs?tag_id="+created.Tags[0].ID, nil)
	listReq.AddCookie(cookie)
	listRec := httptest.NewRecorder()
	srv.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list logs: %d %s", listRec.Code, listRec.Body.String())
	}
	var listRes struct {
		Logs  []models.Log `json:"logs"`
		Total int          `json:"total"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listRes)
	if listRes.Total != 1 || len(listRes.Logs) != 1 {
		t.Fatalf("expected 1 log for tag filter, got total=%d len=%d", listRes.Total, len(listRes.Logs))
	}

	// Check stats
	stReq := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	stReq.AddCookie(cookie)
	stRec := httptest.NewRecorder()
	srv.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("stats: %d %s", stRec.Code, stRec.Body.String())
	}
	var st models.Stats
	_ = json.Unmarshal(stRec.Body.Bytes(), &st)
	if st.TotalLogs != 1 || st.PinnedLogs != 1 || st.TotalCategories != 1 || st.ActiveTags != 2 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestAPITokenIngest(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	cookie := loginTestUser(t, srv)

	tokReq := httptest.NewRequest(http.MethodPost, "/api/tokens", bytes.NewBufferString(`{"name":"CI Runner"}`))
	tokReq.AddCookie(cookie)
	tokRec := httptest.NewRecorder()
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokRes struct {
		RawToken string `json:"raw_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokRes)
	if tokRes.RawToken == "" {
		t.Fatal("expected raw_token")
	}

	ingReq := httptest.NewRequest(http.MethodPost, "/api/ingest", bytes.NewBufferString(`{"message":"Webhook log","category":"CI","tags":["deploy"]}`))
	ingReq.Header.Set("Authorization", "Bearer "+tokRes.RawToken)
	ingRec := httptest.NewRecorder()
	srv.ServeHTTP(ingRec, ingReq)
	if ingRec.Code != http.StatusCreated {
		t.Fatalf("ingest: %d %s", ingRec.Code, ingRec.Body.String())
	}
}

func TestVerifyV2PasswordHash(t *testing.T) {
	v2Hash, err := hashPasswordV2("Temporary123")
	if err != nil {
		t.Fatalf("v2 hash: %v", err)
	}
	if err := verifyPassword(v2Hash, "Temporary123"); err != nil {
		t.Fatalf("expected v2: hash to verify, got: %v", err)
	}

	raw, err := bcrypt.GenerateFromPassword([]byte("Temporary123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := verifyPassword(string(raw), "Temporary123"); err != nil {
		t.Fatalf("expected plain bcrypt hash to verify, got: %v", err)
	}
}

func TestConfigurePostgresValidation(t *testing.T) {
	srv, db, _ := setupTestServer(t)

	// Invalid URL scheme must be rejected with 400.
	req := httptest.NewRequest(http.MethodPost, "/api/config/postgres", bytes.NewBufferString(`{"database_url":"mysql://localhost/db"}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid scheme, got %d: %s", rec.Code, rec.Body.String())
	}

	// Once a remote DB is configured, unauthenticated updates must be rejected with 401.
	srv.setRemoteDB(db)
	req2 := httptest.NewRequest(http.MethodPost, "/api/config/postgres", bytes.NewBufferString(`{"database_url":"postgresql://user:pass@localhost:5432/db"}`))
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when already configured, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestMultipleAttachmentsLocalSQLite(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	cookie := loginTestUser(t, srv)

	// Create a category first (required for log creation).
	catReq := httptest.NewRequest(http.MethodPost, "/api/categories", bytes.NewBufferString(`{"name":"Files","color":"#3b82f6"}`))
	catReq.AddCookie(cookie)
	catRec := httptest.NewRecorder()
	srv.ServeHTTP(catRec, catReq)
	if catRec.Code != http.StatusCreated {
		t.Fatalf("create category: %d %s", catRec.Code, catRec.Body.String())
	}
	var cat models.Category
	_ = json.Unmarshal(catRec.Body.Bytes(), &cat)

	// Create a log.
	logReq := httptest.NewRequest(http.MethodPost, "/api/logs", bytes.NewBufferString(`{"message":"multi file log","category_id":"`+cat.ID+`"}`))
	logReq.AddCookie(cookie)
	logRec := httptest.NewRecorder()
	srv.ServeHTTP(logRec, logReq)
	if logRec.Code != http.StatusCreated {
		t.Fatalf("create log: %d %s", logRec.Code, logRec.Body.String())
	}
	var created models.Log
	if err := json.Unmarshal(logRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal log: %v", err)
	}

	// Upload two files in a single multipart request.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, f := range []struct{ name, content string }{
		{"first.txt", "hello world"},
		{"second.txt", "second file content"},
	} {
		part, err := mw.CreateFormFile("files", f.name)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		_, _ = part.Write([]byte(f.content))
	}
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/logs/"+created.ID+"/attachments", &body)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.AddCookie(cookie)
	upRec := httptest.NewRecorder()
	srv.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("upload attachments: %d %s", upRec.Code, upRec.Body.String())
	}

	var upResp struct {
		OK          bool                   `json:"ok"`
		Attachments []models.LogAttachment `json:"attachments"`
		Log         models.Log             `json:"log"`
	}
	if err := json.Unmarshal(upRec.Body.Bytes(), &upResp); err != nil {
		t.Fatalf("unmarshal upload response: %v", err)
	}
	if len(upResp.Attachments) != 2 || len(upResp.Log.Attachments) != 2 {
		t.Fatalf("expected 2 attachments, got resp=%d log=%d", len(upResp.Attachments), len(upResp.Log.Attachments))
	}

	// Delete only the first attachment.
	firstID := upResp.Log.Attachments[0].ID
	delReq := httptest.NewRequest(http.MethodDelete, "/api/logs/"+created.ID+"/attachments/"+firstID, nil)
	delReq.AddCookie(cookie)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete single attachment: %d %s", delRec.Code, delRec.Body.String())
	}
	var delResp struct {
		Log models.Log `json:"log"`
	}
	_ = json.Unmarshal(delRec.Body.Bytes(), &delResp)
	if len(delResp.Log.Attachments) != 1 {
		t.Fatalf("expected 1 attachment remaining, got %d", len(delResp.Log.Attachments))
	}

	// Clear all remaining attachments.
	clrReq := httptest.NewRequest(http.MethodDelete, "/api/logs/"+created.ID+"/attachments", nil)
	clrReq.AddCookie(cookie)
	clrRec := httptest.NewRecorder()
	srv.ServeHTTP(clrRec, clrReq)
	if clrRec.Code != http.StatusOK {
		t.Fatalf("clear attachments: %d %s", clrRec.Code, clrRec.Body.String())
	}
	var clrResp struct {
		Log models.Log `json:"log"`
	}
	_ = json.Unmarshal(clrRec.Body.Bytes(), &clrResp)
	if len(clrResp.Log.Attachments) != 0 {
		t.Fatalf("expected 0 attachments remaining, got %d", len(clrResp.Log.Attachments))
	}
}
