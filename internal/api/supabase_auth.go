package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var verboseMetaLineRe = regexp.MustCompile(`(?i)^\s*(url|headers|code|hint|details)\s*:`)
var verboseMetaSuffixRe = regexp.MustCompile(`(?i)(?:^|[\s;|,(]+)(url|headers|code|hint|details)\s*:\s*.*$`)

// cleanErrorMessage removes verbose Supabase/PostgREST metadata lines and suffixes
// (URL:, Headers:, Code:, Hint:, Details:) from user-facing error strings.
func cleanErrorMessage(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if verboseMetaLineRe.MatchString(trimmed) {
			continue
		}
		trimmed = strings.TrimSpace(verboseMetaSuffixRe.ReplaceAllString(trimmed, ""))
		if trimmed != "" {
			kept = append(kept, trimmed)
		}
	}
	cleaned := strings.Join(kept, " ")
	cleaned = strings.TrimSpace(strings.Trim(cleaned, ".;|-"))
	if cleaned == "" {
		return "Authentication error"
	}
	return cleaned
}

func providerDisplayName(provider string) string {
	if NormalizeCloudProvider(provider) == CloudProviderArianet {
		return "Arianet"
	}
	return "Supabase"
}

const (
	defaultTurnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	defaultResendAPIURL       = "https://api.resend.com/emails"
	defaultOTPTTLMinutes      = 10
)

var knownRPCCodes = []string{
	"EMAIL_NOT_VERIFIED",
	"INVALID_USERNAME",
	"USERNAME_RESERVED",
	"INVALID_EMAIL",
	"INVALID_PASSWORD",
	"EMAIL_TAKEN",
	"EMAIL_PENDING_VERIFICATION",
	"EMAIL_DELIVERY_FAILED",
	"USERNAME_TAKEN",
	"RATE_LIMITED",
	"OTP_COOLDOWN",
	"INVALID_OTP",
	"OTP_EXPIRED",
	"OTP_LOCKED",
	"INVALID_CREDENTIALS",
	"PASSWORD_RESET",
	"PASSWORD_ALREADY_SET",
	"CAPTCHA_FAILED",
	"UNAUTHORIZED",
}

const (
	CloudProviderLocal    = "local"
	CloudProviderSupabase = "supabase"
	CloudProviderArianet  = "arianet"
)

// NormalizeCloudProvider normalizes a configured cloud provider name.
func NormalizeCloudProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case CloudProviderArianet:
		return CloudProviderArianet
	case CloudProviderLocal:
		return CloudProviderLocal
	case "", CloudProviderSupabase:
		return CloudProviderSupabase
	default:
		return CloudProviderSupabase
	}
}

// RPCError represents a structured error returned by a PostgREST RPC call (Supabase or Arianet).
type RPCError struct {
	StatusCode int
	Code       string
	Message    string
	Details    string
	Hint       string
}

func (e *RPCError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("cloud rpc failed with status %d", e.StatusCode)
}

func extractRPCCode(msg string) string {
	upper := strings.ToUpper(strings.TrimSpace(msg))
	for _, code := range knownRPCCodes {
		if upper == code || strings.HasPrefix(upper, code+":") || strings.Contains(upper, code) {
			return code
		}
	}
	return ""
}

// LoginRPCResult is the JSON payload returned by lb_login.
type LoginRPCResult struct {
	Token string `json:"token"`
	User  struct {
		ID                 string `json:"id"`
		Username           string `json:"username"`
		Email              string `json:"email"`
		MustChangePassword bool   `json:"must_change_password"`
		HasPassword        *bool  `json:"has_password"`
	} `json:"user"`
}

// ResetPasswordResult is the JSON payload returned by lb_reset_password.
type ResetPasswordResult struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// IssueOTPResult is the JSON payload returned by lb_issue_email_otp.
type IssueOTPResult struct {
	OK         bool   `json:"ok"`
	ShouldSend bool   `json:"should_send"`
	Username   string `json:"username"`
	Email      string `json:"email"`
	ExpiresAt  string `json:"expires_at"`
}

// VerifyEmailResult is the JSON payload returned by lb_verify_email.
type VerifyEmailResult struct {
	OK       bool   `json:"ok"`
	Verified bool   `json:"verified"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// SupabaseClient calls locked-down PostgREST SECURITY DEFINER RPCs over HTTP
// for either Supabase or Arianet cloud backends.
type SupabaseClient struct {
	provider       string
	baseURL        string
	anonKey        string
	serviceRoleKey string
	httpClient     *http.Client
}

// NewSupabaseClient constructs a SupabaseClient from environment configuration.
func NewSupabaseClient(baseURL, anonKey, serviceRoleKey string) *SupabaseClient {
	return NewCloudAuthClient(CloudProviderSupabase, baseURL, anonKey, serviceRoleKey)
}

// NewCloudAuthClient constructs a PostgREST RPC client for the given provider ("supabase" or "arianet").
func NewCloudAuthClient(provider, baseURL, anonKey, serviceRoleKey string) *SupabaseClient {
	p := NormalizeCloudProvider(provider)
	return &SupabaseClient{
		provider:       p,
		baseURL:        strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		anonKey:        strings.TrimSpace(anonKey),
		serviceRoleKey: strings.TrimSpace(serviceRoleKey),
		httpClient:     &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *SupabaseClient) providerName() string {
	if c == nil || c.provider == "" {
		return CloudProviderSupabase
	}
	return c.provider
}

// Enabled reports whether public Supabase RPC calls can be made.
func (c *SupabaseClient) Enabled() bool {
	return c != nil && c.baseURL != "" && (c.anonKey != "" || c.serviceRoleKey != "")
}

// CanPublicAuth reports whether the public-auth Edge Function can be called with the anon key.
func (c *SupabaseClient) CanPublicAuth() bool {
	return c != nil && c.baseURL != "" && c.anonKey != ""
}

// CanSignup reports whether privileged service_role RPC calls can be made.
func (c *SupabaseClient) CanSignup() bool {
	return c != nil && c.baseURL != "" && c.serviceRoleKey != ""
}

// CallPublicAuth proxies a signup or resend_otp request to POST {URL}/functions/v1/public-auth
// using only the public anon key. It guards against oversized or non-JSON responses.
func (c *SupabaseClient) CallPublicAuth(ctx context.Context, payload map[string]any) (int, []byte, error) {
	if !c.CanPublicAuth() {
		return 0, nil, fmt.Errorf("%s public-auth client is not configured", c.providerName())
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("marshal public-auth payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/functions/v1/public-auth", c.baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("create public-auth request: %w", err)
	}
	req.Header.Set("apikey", c.anonKey)
	req.Header.Set("Authorization", "Bearer "+c.anonKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s public-auth request: %w", c.providerName(), err)
	}
	defer resp.Body.Close()

	const maxPublicAuthResp = 1 << 20 // 1 MiB
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicAuthResp+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read %s public-auth response: %w", c.providerName(), err)
	}
	if len(respBody) > maxPublicAuthResp {
		return 0, nil, fmt.Errorf("%s public-auth response exceeded maximum allowed size", c.providerName())
	}

	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		snippet := string(trimmed)
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		slog.Warn("public-auth returned non-JSON response", "provider", c.providerName(), "status", resp.StatusCode, "body_len", len(trimmed), "snippet", snippet)
		return 0, nil, fmt.Errorf("%s public-auth returned invalid non-JSON response (status %d)", c.providerName(), resp.StatusCode)
	}
	return resp.StatusCode, trimmed, nil
}

func (c *SupabaseClient) publicKey() string {
	if c.anonKey != "" {
		return c.anonKey
	}
	return c.serviceRoleKey
}

func (c *SupabaseClient) callRPC(ctx context.Context, fn, apiKey string, payload any, out any) error {
	if c == nil || c.baseURL == "" || apiKey == "" {
		return fmt.Errorf("%s client is not configured", c.providerName())
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal rpc payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/rest/v1/rpc/%s", c.baseURL, url.PathEscape(fn))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("create rpc request: %w", err)
	}
	req.Header.Set("apikey", apiKey)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s rpc %s: %w", c.providerName(), fn, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read %s rpc %s response: %w", c.providerName(), fn, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var pgErr struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details string `json:"details"`
			Hint    string `json:"hint"`
			Error   string `json:"error"`
			Msg     string `json:"msg"`
		}
		_ = json.Unmarshal(respBody, &pgErr)
		msg := pgErr.Message
		if msg == "" {
			msg = pgErr.Error
		}
		if msg == "" {
			msg = pgErr.Msg
		}
		if msg == "" {
			msg = strings.TrimSpace(string(respBody))
		}
		appCode := extractRPCCode(msg)
		if appCode == "" {
			appCode = extractRPCCode(pgErr.Details)
		}
		if appCode == "" {
			appCode = pgErr.Code
		}
		return &RPCError{
			StatusCode: resp.StatusCode,
			Code:       appCode,
			Message:    msg,
			Details:    pgErr.Details,
			Hint:       pgErr.Hint,
		}
	}

	if out != nil && len(bytes.TrimSpace(respBody)) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode %s rpc %s response: %w", c.providerName(), fn, err)
		}
	}
	return nil
}

// Login authenticates a user by username or email via lb_login.
func (c *SupabaseClient) Login(ctx context.Context, identifier, password string) (LoginRPCResult, error) {
	var res LoginRPCResult
	err := c.callRPC(ctx, "lb_login", c.publicKey(), map[string]any{
		"p_username": identifier,
		"p_password": password,
	}, &res)
	return res, err
}

// RegisterPendingUser creates an unverified user and stores the OTP hash via lb_register_pending_user.
func (c *SupabaseClient) RegisterPendingUser(ctx context.Context, username, email, password, codeHash string, ttlMinutes int) error {
	if ttlMinutes <= 0 {
		ttlMinutes = defaultOTPTTLMinutes
	}
	return c.callRPC(ctx, "lb_register_pending_user", c.serviceRoleKey, map[string]any{
		"p_username":    username,
		"p_email":       email,
		"p_password":    password,
		"p_code_hash":   codeHash,
		"p_ttl_minutes": ttlMinutes,
	}, nil)
}

// IssueEmailOTP replaces the pending OTP hash and enforces cooldown/rate limits via lb_issue_email_otp.
func (c *SupabaseClient) IssueEmailOTP(ctx context.Context, email, codeHash string, ttlMinutes int) (IssueOTPResult, error) {
	if ttlMinutes <= 0 {
		ttlMinutes = defaultOTPTTLMinutes
	}
	var res IssueOTPResult
	err := c.callRPC(ctx, "lb_issue_email_otp", c.serviceRoleKey, map[string]any{
		"p_email":       email,
		"p_code_hash":   codeHash,
		"p_ttl_minutes": ttlMinutes,
	}, &res)
	return res, err
}

// ClearOTPCooldown clears any active OTP resend cooldown via lb_service_clear_otp_cooldown.
func (c *SupabaseClient) ClearOTPCooldown(ctx context.Context, email string) error {
	return c.callRPC(ctx, "lb_service_clear_otp_cooldown", c.serviceRoleKey, map[string]any{
		"p_email": strings.ToLower(strings.TrimSpace(email)),
	}, nil)
}

// VerifyEmail verifies a 6-digit OTP code via lb_verify_email.
func (c *SupabaseClient) VerifyEmail(ctx context.Context, email, code string) (VerifyEmailResult, error) {
	var res VerifyEmailResult
	err := c.callRPC(ctx, "lb_verify_email", c.publicKey(), map[string]any{
		"p_email": email,
		"p_code":  code,
	}, &res)
	return res, err
}

// RequestPasswordResetOTP issues a password reset OTP via service_role-only lb_service_request_password_reset.
func (c *SupabaseClient) RequestPasswordResetOTP(ctx context.Context, email, codeHash string, ttlMinutes int) (IssueOTPResult, error) {
	if ttlMinutes <= 0 {
		ttlMinutes = defaultOTPTTLMinutes
	}
	var res IssueOTPResult
	err := c.callRPC(ctx, "lb_service_request_password_reset", c.serviceRoleKey, map[string]any{
		"p_email":       strings.ToLower(strings.TrimSpace(email)),
		"p_code_hash":   codeHash,
		"p_ttl_minutes": ttlMinutes,
	}, &res)
	return res, err
}

// ClearResetCooldown clears the password reset OTP cooldown via service_role-only lb_service_clear_reset_cooldown.
func (c *SupabaseClient) ClearResetCooldown(ctx context.Context, email string) error {
	return c.callRPC(ctx, "lb_service_clear_reset_cooldown", c.serviceRoleKey, map[string]any{
		"p_email": strings.ToLower(strings.TrimSpace(email)),
	}, nil)
}

// ResetPassword verifies a reset OTP and sets a new password via lb_reset_password.
func (c *SupabaseClient) ResetPassword(ctx context.Context, email, code, newPassword string) (ResetPasswordResult, error) {
	var res ResetPasswordResult
	err := c.callRPC(ctx, "lb_reset_password", c.publicKey(), map[string]any{
		"p_email":        strings.ToLower(strings.TrimSpace(email)),
		"p_code":         strings.TrimSpace(code),
		"p_new_password": newPassword,
	}, &res)
	return res, err
}

// TurnstileClient verifies Cloudflare Turnstile CAPTCHA tokens server-side.
type TurnstileClient struct {
	secretKey  string
	verifyURL  string
	httpClient *http.Client
}

// NewTurnstileClient constructs a TurnstileClient.
func NewTurnstileClient(secretKey string) *TurnstileClient {
	return &TurnstileClient{
		secretKey:  strings.TrimSpace(secretKey),
		verifyURL:  defaultTurnstileVerifyURL,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// Enabled reports whether Turnstile secret key is configured.
func (c *TurnstileClient) Enabled() bool {
	return c != nil && c.secretKey != ""
}

// Verify validates a Turnstile response token against Cloudflare siteverify.
func (c *TurnstileClient) Verify(ctx context.Context, token, remoteIP string) error {
	if !c.Enabled() {
		return errors.New("turnstile is not configured")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("turnstile token is required")
	}

	form := url.Values{}
	form.Set("secret", c.secretKey)
	form.Set("response", token)
	if remoteIP = strings.TrimSpace(remoteIP); remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("create turnstile request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("turnstile verification request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read turnstile response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("turnstile verification failed with status %d", resp.StatusCode)
	}

	var result struct {
		Success    bool     `json:"success"`
		ErrorCodes []string `json:"error-codes"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("decode turnstile response: %w", err)
	}
	if !result.Success {
		if len(result.ErrorCodes) > 0 {
			return fmt.Errorf("turnstile verification rejected (%s)", strings.Join(result.ErrorCodes, ", "))
		}
		return errors.New("turnstile verification rejected")
	}
	return nil
}

// ResendClient sends transactional emails via the Resend REST API.
type ResendClient struct {
	apiKey     string
	fromEmail  string
	apiURL     string
	httpClient *http.Client
}

// NewResendClient constructs a ResendClient.
func NewResendClient(apiKey, fromEmail string) *ResendClient {
	return &ResendClient{
		apiKey:     strings.TrimSpace(apiKey),
		fromEmail:  strings.TrimSpace(fromEmail),
		apiURL:     defaultResendAPIURL,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// Enabled reports whether Resend API key and sender address are configured.
func (c *ResendClient) Enabled() bool {
	return c != nil && c.apiKey != "" && c.fromEmail != ""
}

// SendOTPEmail sends a 6-digit verification code email using Resend.
func (c *ResendClient) SendOTPEmail(ctx context.Context, toEmail, username, code string, ttlMinutes int) error {
	if !c.Enabled() {
		return errors.New("resend email client is not configured")
	}
	if ttlMinutes <= 0 {
		ttlMinutes = defaultOTPTTLMinutes
	}

	greeting := "Hello,"
	if strings.TrimSpace(username) != "" {
		greeting = fmt.Sprintf("Hello %s,", username)
	}

	textBody := fmt.Sprintf(
		"%s\n\nYour Logbook email verification code is: %s\n\nThis code expires in %d minutes.\nIf you did not request this code, you can safely ignore this email.\n",
		greeting, code, ttlMinutes,
	)
	htmlBody := fmt.Sprintf(
		`<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#111827;">`+
			`<h2 style="margin:0 0 12px;">Verify your Logbook email</h2>`+
			`<p style="margin:0 0 16px;">%s</p>`+
			`<p style="margin:0 0 12px;">Enter this 6-digit verification code to complete your signup:</p>`+
			`<div style="font-size:28px;font-weight:700;letter-spacing:6px;padding:14px 18px;background:#f3f4f6;border-radius:8px;text-align:center;margin:16px 0;">%s</div>`+
			`<p style="margin:0;color:#6b7280;font-size:13px;">This code expires in %d minutes. If you did not request this, you can safely ignore this email.</p>`+
			`</div>`,
		greeting, code, ttlMinutes,
	)

	payload := map[string]any{
		"from":    c.fromEmail,
		"to":      []string{toEmail},
		"subject": "Your Logbook verification code",
		"text":    textBody,
		"html":    htmlBody,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal resend payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("create resend request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("resend send email: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("resend API returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// SendPasswordResetOTPEmail sends a 6-digit password reset OTP email using Resend.
func (c *ResendClient) SendPasswordResetOTPEmail(ctx context.Context, toEmail, username, code string, ttlMinutes int) error {
	if !c.Enabled() {
		return errors.New("resend email client is not configured")
	}
	if ttlMinutes <= 0 {
		ttlMinutes = defaultOTPTTLMinutes
	}

	greeting := "Hello,"
	if strings.TrimSpace(username) != "" {
		greeting = fmt.Sprintf("Hello %s,", username)
	}

	textBody := fmt.Sprintf(
		"%s\n\nYour Logbook password reset code is: %s\n\nThis code expires in %d minutes.\nIf you did not request a password reset, you can safely ignore this email.\n",
		greeting, code, ttlMinutes,
	)
	htmlBody := fmt.Sprintf(
		`<div style="font-family:sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#111827;">`+
			`<h2 style="margin:0 0 12px;">Reset your Logbook password</h2>`+
			`<p style="margin:0 0 16px;">%s</p>`+
			`<p style="margin:0 0 12px;">Enter this 6-digit code to reset your password:</p>`+
			`<div style="font-size:28px;font-weight:700;letter-spacing:6px;padding:14px 18px;background:#f3f4f6;border-radius:8px;text-align:center;margin:16px 0;">%s</div>`+
			`<p style="margin:0;color:#6b7280;font-size:13px;">This code expires in %d minutes. If you did not request this, you can safely ignore this email.</p>`+
			`</div>`,
		greeting, code, ttlMinutes,
	)

	return c.sendEmail(ctx, toEmail, "Your Logbook password reset code", textBody, htmlBody)
}

func (c *ResendClient) sendEmail(ctx context.Context, toEmail, subject, textBody, htmlBody string) error {
	payload := map[string]any{
		"from":    c.fromEmail,
		"to":      []string{toEmail},
		"subject": subject,
		"text":    textBody,
		"html":    htmlBody,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal resend payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("create resend request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("resend send email: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("resend API returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// generateSixDigitOTP generates a cryptographically secure 6-digit numeric OTP.
func generateSixDigitOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}
