package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestGoogleLoginValidationAndIsolation(t *testing.T) {
	var calledProvider string
	supaHandler := func(w http.ResponseWriter, r *http.Request) {
		calledProvider = CloudProviderSupabase
		if r.URL.Path != "/functions/v1/public-auth" {
			t.Fatalf("unexpected supabase path: %s", r.URL.Path)
		}
		if r.Header.Get("apikey") != "supa-anon-secret-should-not-leak" {
			t.Fatalf("unexpected supabase apikey: %q", r.Header.Get("apikey"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["action"] != "google_login" || body["id_token"] != "valid-google-token-supa" {
			t.Fatalf("unexpected supabase google payload: %+v", body)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"token":"lbs_supa_google_tok","user":{"id":"11111111-1111-1111-1111-111111111111","username":"g_supa","must_change_password":false}}`))
	}
	ariHandler := func(w http.ResponseWriter, r *http.Request) {
		calledProvider = CloudProviderArianet
		if r.URL.Path != "/functions/v1/public-auth" {
			t.Fatalf("unexpected arianet path: %s", r.URL.Path)
		}
		if r.Header.Get("apikey") != "arianet-anon-key-secret" {
			t.Fatalf("unexpected arianet apikey: %q", r.Header.Get("apikey"))
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["action"] != "google_login" || body["id_token"] != "valid-google-token-ari" {
			t.Fatalf("unexpected arianet google payload: %+v", body)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"token":"lbs_ari_google_tok","user":{"id":"22222222-2222-2222-2222-222222222222","username":"g_ari","must_change_password":false}}`))
	}
	nop := func(w http.ResponseWriter, r *http.Request) {}

	srv := setupArianetTestServer(t, func(cfg *Config) {
		cfg.GoogleWebClientID = "123456.apps.googleusercontent.com"
	}, ariHandler, supaHandler, nop, nop)

	// 1. /api/config exposes public google_web_client_id only
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("config expected 200, got %d", rec.Code)
	}
	var cfgResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &cfgResp)
	if cfgResp["google_web_client_id"] != "123456.apps.googleusercontent.com" || cfgResp["google_signin_enabled"] != true {
		t.Fatalf("unexpected google config fields: %+v", cfgResp)
	}

	// 2. Rejects non-JSON Content-Type
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`id_token=abc`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for non-JSON Content-Type, got %d", rec.Code)
	}

	// 3. Rejects cross-site CSRF
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"abc"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin CSRF, got %d", rec.Code)
	}

	// 4. Rejects oversized id_token (>8192)
	oversized := strings.Repeat("a", 8193)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"`+oversized+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized id_token, got %d", rec.Code)
	}

	// 5. Rejects non-boolean rememberMe
	for _, bad := range []string{`"true"`, `1`, `0`} {
		req = httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"abc","rememberMe":`+bad+`}`))
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for non-boolean rememberMe=%s, got %d: %s", bad, rec.Code, rec.Body.String())
		}
	}

	// 6. Supabase Google login with rememberMe: true (30d TTL, isolated lb_session cookie, no raw token in JSON)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"valid-google-token-supa","cloud_provider":"supabase","rememberMe":true}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || calledProvider != CloudProviderSupabase {
		t.Fatalf("supabase google login failed: code=%d provider=%s body=%s", rec.Code, calledProvider, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "lbs_supa_google_tok") || strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("google login JSON leaked raw token: %s", rec.Body.String())
	}
	supaCookie := findCookie(rec.Result().Cookies(), sessionKey)
	supaRem := findCookie(rec.Result().Cookies(), rememberKey)
	if supaCookie == nil || supaCookie.Value != "lbs_supa_google_tok" || !supaCookie.HttpOnly {
		t.Fatalf("expected HttpOnly lb_session cookie, got %+v", supaCookie)
	}
	if supaCookie.MaxAge < 2591990 || supaCookie.MaxAge > 2592000 {
		t.Fatalf("expected ~30d MaxAge (2592000s), got %d", supaCookie.MaxAge)
	}
	if supaRem == nil || supaRem.Value != "1" {
		t.Fatalf("expected lb_remember=1, got %+v", supaRem)
	}

	// 7. Arianet Google login with rememberMe: false (12h TTL, isolated lb_session_arianet cookie, no raw token in JSON)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"valid-google-token-ari","cloud_provider":"arianet","rememberMe":false}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || calledProvider != CloudProviderArianet {
		t.Fatalf("arianet google login failed: code=%d provider=%s body=%s", rec.Code, calledProvider, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "lbs_ari_google_tok") || strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("arianet google login JSON leaked raw token: %s", rec.Body.String())
	}
	ariCookie := findCookie(rec.Result().Cookies(), sessionKeyArianet)
	ariRem := findCookie(rec.Result().Cookies(), rememberKeyArianet)
	if ariCookie == nil || ariCookie.Value != "lbs_ari_google_tok" || !ariCookie.HttpOnly {
		t.Fatalf("expected HttpOnly lb_session_arianet cookie, got %+v", ariCookie)
	}
	if ariCookie.MaxAge < 43190 || ariCookie.MaxAge > 43200 {
		t.Fatalf("expected ~12h MaxAge (43200s), got %d", ariCookie.MaxAge)
	}
	if ariRem == nil || ariRem.Value != "0" {
		t.Fatalf("expected lb_remember_arianet=0, got %+v", ariRem)
	}

	// 8. Cross-provider cookie isolation: Supabase cookie must NOT authenticate when cloud_provider=arianet
	isoReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	isoReq.AddCookie(&http.Cookie{Name: dbTypeKey, Value: "postgres"})
	isoReq.AddCookie(&http.Cookie{Name: cloudProviderKey, Value: CloudProviderArianet})
	isoReq.AddCookie(&http.Cookie{Name: sessionKey, Value: "lbs_supa_google_tok"})
	isoRec := httptest.NewRecorder()
	srv.ServeHTTP(isoRec, isoReq)
	if isoRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when sending supabase cookie to arianet provider, got %d", isoRec.Code)
	}
}

func TestGoogleLoginRateLimit(t *testing.T) {
	nop := func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false,"error":"bad token"}`))
	}
	srv := setupArianetTestServer(t, nil, nop, nop, nop, nop)
	srv.googleRateLimit = newIPRateLimiter(2, 60*1e9)

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login/google", bytes.NewBufferString(`{"id_token":"tok"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.10:5555"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if i < 2 && rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited", i+1)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on request 3, got %d", rec.Code)
		}
	}
}

func TestPasswordRotationPreservesRememberPreference(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/v1/rpc/lb_login":
			_, _ = w.Write([]byte(`{"token":"old_tok","user":{"id":"11111111-1111-1111-1111-111111111111","username":"alice","must_change_password":false}}`))
		case "/rest/v1/rpc/lb_me":
			_, _ = w.Write([]byte(`{"id":"11111111-1111-1111-1111-111111111111","username":"alice","must_change_password":false}`))
		case "/rest/v1/rpc/lb_change_password":
			_, _ = w.Write([]byte(`{"ok":true,"token":"rotated_tok","user":{"id":"11111111-1111-1111-1111-111111111111","username":"alice","must_change_password":false}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
	nop := func(w http.ResponseWriter, r *http.Request) {}
	srv := setupCloudAuthTestServer(t, handler, nop, nop)

	// Login with rememberMe: false (12h)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"alice","password":"OldPassword1","db_type":"postgres","rememberMe":false}`))
	loginRec := httptest.NewRecorder()
	srv.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	sessC := findCookie(cookies, sessionKey)
	remC := findCookie(cookies, rememberKey)
	if sessC == nil || sessC.MaxAge < 43190 || sessC.MaxAge > 43200 {
		t.Fatalf("expected 12h login cookie, got %+v", sessC)
	}
	if remC == nil || remC.Value != "0" {
		t.Fatalf("expected lb_remember=0, got %+v", remC)
	}

	// Rotate password; 12h preference must be preserved
	chgReq := httptest.NewRequest(http.MethodPost, "/api/change-password", bytes.NewBufferString(`{"current_password":"OldPassword1","new_password":"NewPassword2"}`))
	for _, c := range cookies {
		chgReq.AddCookie(c)
	}
	chgRec := httptest.NewRecorder()
	srv.ServeHTTP(chgRec, chgReq)
	if chgRec.Code != http.StatusOK {
		t.Fatalf("change-password failed: %d %s", chgRec.Code, chgRec.Body.String())
	}
	newSess := findCookie(chgRec.Result().Cookies(), sessionKey)
	newRem := findCookie(chgRec.Result().Cookies(), rememberKey)
	if newSess == nil || newSess.Value != "rotated_tok" {
		t.Fatalf("expected rotated session cookie, got %+v", newSess)
	}
	if newSess.MaxAge < 43190 || newSess.MaxAge > 43200 {
		t.Fatalf("expected rotated cookie to preserve 12h TTL, got MaxAge=%d", newSess.MaxAge)
	}
	if newRem == nil || newRem.Value != "0" {
		t.Fatalf("expected lb_remember=0 preserved, got %+v", newRem)
	}
}

func TestCSPHeadersIncludeGoogleHosts(t *testing.T) {
	srv, _, _ := setupTestServer(t)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	for _, host := range []string{
		"https://accounts.google.com",
		"https://oauth2.googleapis.com",
		"https://lh3.googleusercontent.com",
	} {
		if !strings.Contains(csp, host) {
			t.Fatalf("CSP header missing %s: %s", host, csp)
		}
	}
}

func TestCleanErrorMessageStripsVerboseMetadata(t *testing.T) {
	raw := "Invalid credentials\nURL: https://proj.supabase.co/rest/v1/rpc/lb_login\nHeaders: {\"apikey\":\"secret\"}\nCode: P0001\nHint: check password\nDetails: row not found"
	got := cleanErrorMessage(raw)
	if got != "Invalid credentials" {
		t.Fatalf("expected 'Invalid credentials', got %q", got)
	}

	inline := "Session expired (Code: 401, Hint: sign in again)"
	if got2 := cleanErrorMessage(inline); got2 != "Session expired" {
		t.Fatalf("expected 'Session expired', got %q", got2)
	}
}

func TestLoginTemplateContractAndI18nParity(t *testing.T) {
	path := filepath.Join("..", "..", "web", "templates", "login.html")
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read login.html: %v", err)
	}
	html := string(rawBytes)

	// Required attributes and security/UX markers
	required := []string{
		`name="username"`,
		`autocomplete="username"`,
		`name="password"`,
		`autocomplete="current-password"`,
		`id="rememberMe"`,
		`checked`,
		`replaceChildren()`,
		`color-scheme: light`,
		`ResizeObserver`,
		`isUnsupportedGoogleHttpOrigin`,
		`https://accounts.google.com/gsi/client`,
		`/api/auth/login/google`,
		`ALLOWED_ORIGINS`,
	}
	for _, needle := range required {
		if !strings.Contains(html, needle) {
			t.Fatalf("login.html missing required contract string: %s", needle)
		}
	}

	// Verify EN and FA i18n key sets are strictly identical
	reI18n := regexp.MustCompile(`(?s)const i18n = \{\s*en:\s*\{(.*?)\},\s*fa:\s*\{(.*?)\}\s*\};`)
	m := reI18n.FindStringSubmatch(html)
	if len(m) != 3 {
		t.Fatal("could not parse i18n blocks from login.html")
	}
	extractKeys := func(block string) map[string]bool {
		keys := map[string]bool{}
		reKey := regexp.MustCompile(`(?m)^\s*([a-zA-Z0-9_]+)\s*:`)
		for _, km := range reKey.FindAllStringSubmatch(block, -1) {
			keys[km[1]] = true
		}
		return keys
	}
	enKeys := extractKeys(m[1])
	faKeys := extractKeys(m[2])
	for k := range enKeys {
		if !faKeys[k] {
			t.Fatalf("i18n key %q present in en but missing in fa", k)
		}
	}
	for k := range faKeys {
		if !enKeys[k] {
			t.Fatalf("i18n key %q present in fa but missing in en", k)
		}
	}

	// Run JS check for isUnsupportedGoogleHttpOrigin if node is available
	if nodePath, err := exec.LookPath("node"); err == nil {
		reFn := regexp.MustCompile(`(?s)(function isUnsupportedGoogleHttpOrigin\(.*?\n    \})`)
		fm := reFn.FindStringSubmatch(html)
		if len(fm) != 2 {
			t.Fatal("could not extract isUnsupportedGoogleHttpOrigin from login.html")
		}
		script := fm[1] + `
const assert = require('assert');
assert.strictEqual(isUnsupportedGoogleHttpOrigin('http:', '192.168.1.50'), true);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('http:', '10.0.0.12'), true);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('http:', '172.16.0.5'), true);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('http:', 'localhost'), false);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('http:', '127.0.0.1'), false);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('https:', '192.168.1.50'), false);
assert.strictEqual(isUnsupportedGoogleHttpOrigin('https:', 'logbook.example.com'), false);
`
		cmd := exec.Command(nodePath, "-e", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("node origin check failed: %v\n%s", err, string(out))
		}
	}
}
