package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"log-server/internal/database"
	"log-server/internal/models"
)

// Cloud DTOs matching the deployed Supabase / Arianet lb_* RPC contracts.

type cloudUserDTO struct {
	ID                 string `json:"id"`
	Username           string `json:"username"`
	Email              string `json:"email"`
	MustChangePassword bool   `json:"must_change_password"`
	HasPassword        *bool  `json:"has_password"`
}

func (u cloudUserDTO) hasPasswordOrDefault() bool {
	if u.HasPassword == nil {
		return true
	}
	return *u.HasPassword
}

type cloudCategoryDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Color     string `json:"color"`
	CreatedAt string `json:"created_at"`
	LogCount  int64  `json:"log_count"`
}

type cloudTagDTO struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Color      string `json:"color"`
	CreatedAt  string `json:"created_at"`
	UsageCount int64  `json:"usage_count"`
}

type cloudLogTagItemDTO struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
}

type cloudLogDTO struct {
	ID            string               `json:"id"`
	Message       string               `json:"message"`
	CategoryID    *string              `json:"category_id"`
	CategoryName  string               `json:"category_name"`
	CategoryColor string               `json:"category_color"`
	Tags          []cloudLogTagItemDTO `json:"tags"`
	Pinned        bool                 `json:"pinned"`
	CreatedAt     string               `json:"created_at"`
	UpdatedAt     string               `json:"updated_at"`
}

type cloudCategoryStatDTO struct {
	CategoryID    string `json:"category_id"`
	CategoryName  string `json:"category_name"`
	CategoryColor string `json:"category_color"`
	Count         int64  `json:"count"`
}

type cloudTagStatDTO struct {
	TagID    string `json:"tag_id"`
	TagName  string `json:"tag_name"`
	TagColor string `json:"tag_color"`
	Count    int64  `json:"count"`
}

type cloudDayStatDTO struct {
	Day   string `json:"day"`
	Count int64  `json:"count"`
}

type cloudStatsDTO struct {
	TotalLogs       int64                  `json:"total_logs"`
	PinnedLogs      int64                  `json:"pinned_logs"`
	TotalCategories int64                  `json:"total_categories"`
	TotalTags       int64                  `json:"total_tags"`
	ByCategory      []cloudCategoryStatDTO `json:"by_category"`
	ByTag           []cloudTagStatDTO      `json:"by_tag"`
	ByDay           []cloudDayStatDTO      `json:"by_day"`
}

type cloudWorkspaceDTO struct {
	Categories []cloudCategoryDTO `json:"categories"`
	Tags       []cloudTagDTO      `json:"tags"`
	Logs       []cloudLogDTO      `json:"logs"`
	TotalCount int                `json:"total_count"`
	Page       int                `json:"page"`
	PageSize   int                `json:"page_size"`
	Stats      cloudStatsDTO      `json:"stats"`
}

type cloudAPITokenDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TokenPrefix string `json:"token_prefix"`
	Token       string `json:"token"`
	RawToken    string `json:"raw_token"`
	LastUsedAt  string `json:"last_used_at"`
	CreatedAt   string `json:"created_at"`
}

type cloudChangePasswordResp struct {
	OK    bool          `json:"ok"`
	Token string        `json:"token"`
	User  *cloudUserDTO `json:"user"`
}

type cloudChangeUsernameResp struct {
	OK      bool          `json:"ok"`
	Code    string        `json:"code"`
	Message string        `json:"message"`
	User    *cloudUserDTO `json:"user"`
}

func parseCloudTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Now().UTC()
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

func mapRPCError(err error) error {
	if err == nil {
		return nil
	}
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		msg := strings.ToLower(rpcErr.Message)
		code := strings.ToUpper(rpcErr.Code)
		if rpcErr.StatusCode == http.StatusNotFound || strings.Contains(msg, "not found") {
			return database.ErrNotFound
		}
		if rpcErr.StatusCode == http.StatusConflict || code == "23505" || strings.Contains(msg, "already exists") || strings.Contains(msg, "duplicate") {
			return database.ErrDuplicate
		}
	}
	return err
}

func (c *SupabaseClient) Me(ctx context.Context, token string) (cloudUserDTO, error) {
	var raw json.RawMessage
	err := c.callRPC(ctx, "lb_me", c.publicKey(), map[string]any{
		"p_token": token,
	}, &raw)
	if err != nil {
		return cloudUserDTO{}, err
	}
	var wrapped struct {
		User *cloudUserDTO `json:"user"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.User != nil && wrapped.User.ID != "" {
		return *wrapped.User, nil
	}
	var direct cloudUserDTO
	if err := json.Unmarshal(raw, &direct); err != nil {
		return cloudUserDTO{}, err
	}
	if direct.ID == "" {
		return cloudUserDTO{}, database.ErrNotFound
	}
	return direct, nil
}

func (c *SupabaseClient) Logout(ctx context.Context, token string) error {
	return c.callRPC(ctx, "lb_logout", c.publicKey(), map[string]any{
		"p_token": token,
	}, nil)
}

func (c *SupabaseClient) ChangePassword(ctx context.Context, token, currentPassword, newPassword string) (cloudChangePasswordResp, error) {
	var res cloudChangePasswordResp
	err := c.callRPC(ctx, "lb_change_password", c.publicKey(), map[string]any{
		"p_token":            token,
		"p_current_password": currentPassword,
		"p_new_password":     newPassword,
	}, &res)
	return res, err
}

func (c *SupabaseClient) SetPassword(ctx context.Context, token, newPassword string) (cloudChangePasswordResp, error) {
	var res cloudChangePasswordResp
	err := c.callRPC(ctx, "lb_set_password", c.publicKey(), map[string]any{
		"p_token":        token,
		"p_new_password": newPassword,
	}, &res)
	return res, err
}

func (c *SupabaseClient) ChangeUsername(ctx context.Context, token, newUsername string) (cloudChangeUsernameResp, error) {
	var res cloudChangeUsernameResp
	err := c.callRPC(ctx, "lb_change_username", c.publicKey(), map[string]any{
		"p_token":        token,
		"p_new_username": newUsername,
	}, &res)
	return res, err
}

func (c *SupabaseClient) GetWorkspace(ctx context.Context, token string, page, pageSize int) (cloudWorkspaceDTO, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 200
	}
	var ws cloudWorkspaceDTO
	err := c.callRPC(ctx, "lb_get_workspace", c.publicKey(), map[string]any{
		"p_token":     token,
		"p_page":      page,
		"p_page_size": pageSize,
	}, &ws)
	return ws, err
}

func (c *SupabaseClient) getFullWorkspace(ctx context.Context, token string) (cloudWorkspaceDTO, error) {
	const pageSize = 200
	const maxPages = 25
	ws, err := c.GetWorkspace(ctx, token, 1, pageSize)
	if err != nil {
		return ws, err
	}
	for page := 2; page <= maxPages && len(ws.Logs) < ws.TotalCount; page++ {
		next, err := c.GetWorkspace(ctx, token, page, pageSize)
		if err != nil {
			return ws, err
		}
		if len(next.Logs) == 0 {
			break
		}
		ws.Logs = append(ws.Logs, next.Logs...)
	}
	return ws, nil
}

// cloudRPCStore adapts the Supabase/Arianet lb_* PostgREST RPC contract
// to database.Storer so release binaries work in Cloud mode without DATABASE_URL.
type cloudRPCStore struct {
	client *SupabaseClient
	token  string
}

var _ database.Storer = (*cloudRPCStore)(nil)

func (s *cloudRPCStore) Close() error    { return nil }
func (s *cloudRPCStore) Dialect() string { return "postgres" }

func (s *cloudRPCStore) CreateUser(context.Context, string, string) (models.User, error) {
	return models.User{}, errors.New("not supported in cloud REST mode")
}

func (s *cloudRPCStore) GetUserByUsername(context.Context, string) (models.User, error) {
	return models.User{}, errors.New("not supported in cloud REST mode")
}

func (s *cloudRPCStore) GetUserByID(ctx context.Context, _ string) (models.User, error) {
	u, err := s.client.Me(ctx, s.token)
	if err != nil {
		return models.User{}, mapRPCError(err)
	}
	return models.User{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		HasPassword:        u.hasPasswordOrDefault(),
		MustChangePassword: u.MustChangePassword,
	}, nil
}

func (s *cloudRPCStore) UpdatePassword(context.Context, string, string, bool) error {
	return errors.New("use /api/change-password in cloud REST mode")
}

func (s *cloudRPCStore) UpdateUsername(context.Context, string, string) error {
	return errors.New("use /api/change-username in cloud REST mode")
}

func (s *cloudRPCStore) CreateSession(context.Context, string, string, time.Time) error {
	return errors.New("sessions are managed by lb_login in cloud REST mode")
}

func (s *cloudRPCStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (models.Session, error) {
	u, err := s.client.Me(ctx, s.token)
	if err != nil {
		return models.Session{}, mapRPCError(err)
	}
	return models.Session{
		UserID:    u.ID,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(sessionDuration),
	}, nil
}

func (s *cloudRPCStore) DeleteSessionByTokenHash(ctx context.Context, _ string) error {
	return s.client.Logout(ctx, s.token)
}

func (s *cloudRPCStore) PruneExpiredSessions(context.Context) error { return nil }

func (s *cloudRPCStore) CheckRateLimit(context.Context, string, string, int, time.Duration) (bool, error) {
	return true, nil
}

func (s *cloudRPCStore) ResetRateLimit(context.Context, string, string) error { return nil }

func (s *cloudRPCStore) ListCategories(ctx context.Context, userID string) ([]models.Category, error) {
	ws, err := s.client.GetWorkspace(ctx, s.token, 1, 1)
	if err != nil {
		return nil, mapRPCError(err)
	}
	out := make([]models.Category, 0, len(ws.Categories))
	for _, c := range ws.Categories {
		out = append(out, models.Category{
			ID:        c.ID,
			UserID:    userID,
			Name:      c.Name,
			Color:     c.Color,
			LogCount:  c.LogCount,
			CreatedAt: parseCloudTime(c.CreatedAt),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (s *cloudRPCStore) GetCategory(ctx context.Context, userID, id string) (models.Category, error) {
	cats, err := s.ListCategories(ctx, userID)
	if err != nil {
		return models.Category{}, err
	}
	for _, c := range cats {
		if c.ID == id {
			return c, nil
		}
	}
	return models.Category{}, database.ErrNotFound
}

func (s *cloudRPCStore) CreateCategory(ctx context.Context, userID, name, color string) (models.Category, error) {
	var dto cloudCategoryDTO
	err := s.client.callRPC(ctx, "lb_create_category", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_name":  strings.TrimSpace(name),
		"p_color": color,
	}, &dto)
	if err != nil {
		return models.Category{}, mapRPCError(err)
	}
	return models.Category{
		ID:        dto.ID,
		UserID:    userID,
		Name:      dto.Name,
		Color:     dto.Color,
		LogCount:  dto.LogCount,
		CreatedAt: parseCloudTime(dto.CreatedAt),
	}, nil
}

func (s *cloudRPCStore) UpdateCategory(ctx context.Context, userID, id, name, color string) (models.Category, error) {
	var dto cloudCategoryDTO
	err := s.client.callRPC(ctx, "lb_update_category", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
		"p_name":  strings.TrimSpace(name),
		"p_color": color,
	}, &dto)
	if err != nil {
		return models.Category{}, mapRPCError(err)
	}
	if dto.ID == "" {
		dto.ID = id
		dto.Name = name
		dto.Color = color
	}
	return models.Category{
		ID:        dto.ID,
		UserID:    userID,
		Name:      dto.Name,
		Color:     dto.Color,
		LogCount:  dto.LogCount,
		CreatedAt: parseCloudTime(dto.CreatedAt),
	}, nil
}

func (s *cloudRPCStore) DeleteCategory(ctx context.Context, _, id string) error {
	err := s.client.callRPC(ctx, "lb_delete_category", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
	}, nil)
	return mapRPCError(err)
}

func (s *cloudRPCStore) ListTags(ctx context.Context, userID string) ([]models.Tag, error) {
	ws, err := s.client.GetWorkspace(ctx, s.token, 1, 1)
	if err != nil {
		return nil, mapRPCError(err)
	}
	out := make([]models.Tag, 0, len(ws.Tags))
	for _, t := range ws.Tags {
		out = append(out, models.Tag{
			ID:        t.ID,
			UserID:    userID,
			Name:      t.Name,
			Color:     t.Color,
			LogCount:  t.UsageCount,
			CreatedAt: parseCloudTime(t.CreatedAt),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (s *cloudRPCStore) GetTag(ctx context.Context, userID, id string) (models.Tag, error) {
	tags, err := s.ListTags(ctx, userID)
	if err != nil {
		return models.Tag{}, err
	}
	for _, t := range tags {
		if t.ID == id {
			return t, nil
		}
	}
	return models.Tag{}, database.ErrNotFound
}

func (s *cloudRPCStore) GetOrCreateTagByName(ctx context.Context, userID, name, color string) (models.Tag, error) {
	var dto cloudTagDTO
	payload := map[string]any{
		"p_token": s.token,
		"p_name":  strings.TrimSpace(name),
	}
	if strings.TrimSpace(color) != "" {
		payload["p_color"] = strings.TrimSpace(color)
	} else {
		payload["p_color"] = nil
	}
	err := s.client.callRPC(ctx, "lb_create_or_get_tag", s.client.publicKey(), payload, &dto)
	if err != nil {
		return models.Tag{}, mapRPCError(err)
	}
	return models.Tag{
		ID:        dto.ID,
		UserID:    userID,
		Name:      dto.Name,
		Color:     dto.Color,
		LogCount:  dto.UsageCount,
		CreatedAt: parseCloudTime(dto.CreatedAt),
	}, nil
}

func (s *cloudRPCStore) CreateTag(ctx context.Context, userID, name, color string) (models.Tag, error) {
	return s.GetOrCreateTagByName(ctx, userID, name, color)
}

func (s *cloudRPCStore) UpdateTag(ctx context.Context, userID, id, name, color string) (models.Tag, error) {
	var dto cloudTagDTO
	err := s.client.callRPC(ctx, "lb_update_tag", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
		"p_name":  strings.TrimSpace(name),
		"p_color": color,
	}, &dto)
	if err != nil {
		return models.Tag{}, mapRPCError(err)
	}
	if dto.ID == "" {
		dto.ID = id
		dto.Name = name
		dto.Color = color
	}
	return models.Tag{
		ID:        dto.ID,
		UserID:    userID,
		Name:      dto.Name,
		Color:     dto.Color,
		LogCount:  dto.UsageCount,
		CreatedAt: parseCloudTime(dto.CreatedAt),
	}, nil
}

func (s *cloudRPCStore) DeleteTag(ctx context.Context, _, id string) error {
	err := s.client.callRPC(ctx, "lb_delete_tag", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
	}, nil)
	return mapRPCError(err)
}

func convertCloudLog(userID string, d cloudLogDTO) models.Log {
	tags := make([]models.Tag, 0, len(d.Tags))
	for _, t := range d.Tags {
		color := t.Color
		if color == "" {
			color = "#64748b"
		}
		tags = append(tags, models.Tag{
			ID:     t.ID,
			UserID: userID,
			Name:   t.Name,
			Color:  color,
		})
	}
	return models.Log{
		ID:            d.ID,
		UserID:        userID,
		Message:       d.Message,
		CategoryID:    d.CategoryID,
		CategoryName:  d.CategoryName,
		CategoryColor: d.CategoryColor,
		Tags:          tags,
		Pinned:        d.Pinned,
		CreatedAt:     parseCloudTime(d.CreatedAt),
		UpdatedAt:     parseCloudTime(d.UpdatedAt),
	}
}

func (s *cloudRPCStore) resolveTagNamesByIDs(ctx context.Context, userID string, tagIDs []string) ([]string, error) {
	if len(tagIDs) == 0 {
		return []string{}, nil
	}
	tags, err := s.ListTags(ctx, userID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]string, len(tags))
	for _, t := range tags {
		byID[t.ID] = t.Name
	}
	names := make([]string, 0, len(tagIDs))
	seen := make(map[string]struct{})
	for _, id := range tagIDs {
		name, ok := byID[id]
		if !ok || name == "" {
			continue
		}
		low := strings.ToLower(name)
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			names = append(names, name)
		}
	}
	return names, nil
}

func (s *cloudRPCStore) CreateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error) {
	tagNames, err := s.resolveTagNamesByIDs(ctx, l.UserID, tagIDs)
	if err != nil {
		return models.Log{}, err
	}
	createdAt := l.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	var catID any
	if l.CategoryID != nil && strings.TrimSpace(*l.CategoryID) != "" {
		catID = strings.TrimSpace(*l.CategoryID)
	}
	var dto cloudLogDTO
	err = s.client.callRPC(ctx, "lb_create_log", s.client.publicKey(), map[string]any{
		"p_token":       s.token,
		"p_message":     strings.TrimSpace(l.Message),
		"p_category_id": catID,
		"p_tags":        tagNames,
		"p_pinned":      l.Pinned,
		"p_created_at":  createdAt.UTC().Format(time.RFC3339),
	}, &dto)
	if err != nil {
		return models.Log{}, mapRPCError(err)
	}
	return convertCloudLog(l.UserID, dto), nil
}

func (s *cloudRPCStore) UpdateLogAndGet(ctx context.Context, l *models.Log, tagIDs []string) (models.Log, error) {
	var tagNames any
	if tagIDs != nil {
		resolved, err := s.resolveTagNamesByIDs(ctx, l.UserID, tagIDs)
		if err != nil {
			return models.Log{}, err
		}
		tagNames = resolved
	}
	var catID any
	clearCategory := true
	if l.CategoryID != nil && strings.TrimSpace(*l.CategoryID) != "" {
		catID = strings.TrimSpace(*l.CategoryID)
		clearCategory = false
	}
	var dto cloudLogDTO
	err := s.client.callRPC(ctx, "lb_update_log", s.client.publicKey(), map[string]any{
		"p_token":          s.token,
		"p_id":             l.ID,
		"p_message":        strings.TrimSpace(l.Message),
		"p_category_id":    catID,
		"p_clear_category": clearCategory,
		"p_tags":           tagNames,
		"p_pinned":         l.Pinned,
	}, &dto)
	if err != nil {
		return models.Log{}, mapRPCError(err)
	}
	if dto.ID == "" {
		return s.GetLog(ctx, l.UserID, l.ID)
	}
	return convertCloudLog(l.UserID, dto), nil
}

func (s *cloudRPCStore) DeleteLog(ctx context.Context, _, id string) (string, error) {
	err := s.client.callRPC(ctx, "lb_delete_log", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
	}, nil)
	return "", mapRPCError(err)
}

func (s *cloudRPCStore) TogglePinAndGet(ctx context.Context, userID, id string) (bool, models.Log, error) {
	err := s.client.callRPC(ctx, "lb_toggle_pin", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
	}, nil)
	if err != nil {
		return false, models.Log{}, mapRPCError(err)
	}
	full, err := s.GetLog(ctx, userID, id)
	if err != nil {
		return false, models.Log{}, err
	}
	return full.Pinned, full, nil
}

func (s *cloudRPCStore) GetLog(ctx context.Context, userID, id string) (models.Log, error) {
	ws, err := s.client.getFullWorkspace(ctx, s.token)
	if err != nil {
		return models.Log{}, mapRPCError(err)
	}
	for _, d := range ws.Logs {
		if d.ID == id {
			return convertCloudLog(userID, d), nil
		}
	}
	return models.Log{}, database.ErrNotFound
}

func (s *cloudRPCStore) ListLogs(ctx context.Context, f models.Filter) ([]models.Log, int, error) {
	// Fast path when no filters are active and we fit in a single page.
	hasFilter := f.Search != "" || f.CategoryID != "" || f.TagID != "" || f.Pinned != nil || f.HasFile || f.Date != "" || f.Since != nil
	if !hasFilter && f.Limit > 0 && f.Limit <= 200 && f.Offset%f.Limit == 0 {
		page := (f.Offset / f.Limit) + 1
		ws, err := s.client.GetWorkspace(ctx, s.token, page, f.Limit)
		if err != nil {
			return nil, 0, mapRPCError(err)
		}
		out := make([]models.Log, 0, len(ws.Logs))
		for _, d := range ws.Logs {
			out = append(out, convertCloudLog(f.UserID, d))
		}
		return out, ws.TotalCount, nil
	}

	ws, err := s.client.getFullWorkspace(ctx, s.token)
	if err != nil {
		return nil, 0, mapRPCError(err)
	}
	q := strings.ToLower(strings.TrimSpace(f.Search))
	filtered := make([]models.Log, 0, len(ws.Logs))
	for _, d := range ws.Logs {
		l := convertCloudLog(f.UserID, d)
		if f.HasFile {
			continue
		}
		if f.Pinned != nil && l.Pinned != *f.Pinned {
			continue
		}
		if f.CategoryID != "" {
			if f.CategoryID == "uncategorized" {
				if l.CategoryID != nil && *l.CategoryID != "" {
					continue
				}
			} else if l.CategoryID == nil || *l.CategoryID != f.CategoryID {
				continue
			}
		}
		if f.TagID != "" {
			matched := false
			for _, t := range l.Tags {
				if t.ID == f.TagID {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if f.Date != "" && l.CreatedAt.UTC().Format("2006-01-02") != f.Date {
			continue
		}
		if f.Since != nil && l.CreatedAt.Before(*f.Since) {
			continue
		}
		if q != "" {
			hit := strings.Contains(strings.ToLower(l.Message), q) ||
				strings.Contains(strings.ToLower(l.CategoryName), q)
			if !hit {
				qTag := strings.TrimPrefix(q, "#")
				for _, t := range l.Tags {
					if strings.Contains(strings.ToLower(t.Name), qTag) {
						hit = true
						break
					}
				}
			}
			if !hit {
				continue
			}
		}
		filtered = append(filtered, l)
	}

	total := len(filtered)
	start := f.Offset
	if start < 0 {
		start = 0
	}
	if start >= total {
		return []models.Log{}, total, nil
	}
	end := total
	if f.Limit > 0 && start+f.Limit < end {
		end = start + f.Limit
	}
	return filtered[start:end], total, nil
}

func (s *cloudRPCStore) SetAttachment(context.Context, string, string, string, string, int64) error {
	return errors.New("file attachments are disabled for cloud database")
}

func (s *cloudRPCStore) ClearAttachment(context.Context, string, string) (string, error) {
	return "", errors.New("file attachments are disabled for cloud database")
}

func (s *cloudRPCStore) AddAttachment(context.Context, string, string, string, string, int64) (models.LogAttachment, error) {
	return models.LogAttachment{}, errors.New("file attachments are disabled for cloud database")
}

func (s *cloudRPCStore) ListAttachments(context.Context, string, string) ([]models.LogAttachment, error) {
	return []models.LogAttachment{}, nil
}

func (s *cloudRPCStore) DeleteAttachment(context.Context, string, string, string) (string, error) {
	return "", errors.New("file attachments are disabled for cloud database")
}

func (s *cloudRPCStore) ClearAllAttachments(context.Context, string, string) ([]string, error) {
	return nil, errors.New("file attachments are disabled for cloud database")
}

func (s *cloudRPCStore) StatsWithFilter(ctx context.Context, _ string, _ *time.Time) (models.Stats, error) {
	ws, err := s.client.GetWorkspace(ctx, s.token, 1, 1)
	if err != nil {
		return models.Stats{}, mapRPCError(err)
	}
	st := models.Stats{
		TotalLogs:       ws.Stats.TotalLogs,
		PinnedLogs:      ws.Stats.PinnedLogs,
		TotalCategories: ws.Stats.TotalCategories,
		ActiveTags:      ws.Stats.TotalTags,
		ByCategory:      make([]models.CategoryCount, 0, len(ws.Stats.ByCategory)),
		ByTag:           make([]models.TagCount, 0, len(ws.Stats.ByTag)),
		ByDay:           make([]models.DayCount, 0, len(ws.Stats.ByDay)),
	}
	for _, c := range ws.Stats.ByCategory {
		st.ByCategory = append(st.ByCategory, models.CategoryCount{
			CategoryID:    c.CategoryID,
			CategoryName:  c.CategoryName,
			CategoryColor: c.CategoryColor,
			Count:         c.Count,
		})
	}
	for _, t := range ws.Stats.ByTag {
		st.ByTag = append(st.ByTag, models.TagCount{
			TagID:    t.TagID,
			TagName:  t.TagName,
			TagColor: t.TagColor,
			Count:    t.Count,
		})
	}
	for _, d := range ws.Stats.ByDay {
		st.ByDay = append(st.ByDay, models.DayCount{
			Day:   d.Day,
			Count: d.Count,
		})
	}
	return st, nil
}

func (s *cloudRPCStore) ListAPITokens(ctx context.Context, userID string) ([]models.APIToken, error) {
	var dtos []cloudAPITokenDTO
	err := s.client.callRPC(ctx, "lb_list_api_tokens", s.client.publicKey(), map[string]any{
		"p_token": s.token,
	}, &dtos)
	if err != nil {
		return nil, mapRPCError(err)
	}
	out := make([]models.APIToken, 0, len(dtos))
	for _, d := range dtos {
		var lastUsed *time.Time
		if strings.TrimSpace(d.LastUsedAt) != "" {
			t := parseCloudTime(d.LastUsedAt)
			lastUsed = &t
		}
		out = append(out, models.APIToken{
			ID:          d.ID,
			UserID:      userID,
			Name:        d.Name,
			TokenPrefix: d.TokenPrefix,
			LastUsedAt:  lastUsed,
			CreatedAt:   parseCloudTime(d.CreatedAt),
		})
	}
	return out, nil
}

func (s *cloudRPCStore) CreateAPIToken(ctx context.Context, userID, name, _, _ string) (models.APIToken, error) {
	var dto cloudAPITokenDTO
	err := s.client.callRPC(ctx, "lb_create_api_token", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_name":  strings.TrimSpace(name),
	}, &dto)
	if err != nil {
		return models.APIToken{}, mapRPCError(err)
	}
	return models.APIToken{
		ID:          dto.ID,
		UserID:      userID,
		Name:        dto.Name,
		TokenPrefix: dto.TokenPrefix,
		CreatedAt:   parseCloudTime(dto.CreatedAt),
	}, nil
}

func (s *cloudRPCStore) DeleteAPIToken(ctx context.Context, _, id string) error {
	err := s.client.callRPC(ctx, "lb_delete_api_token", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_id":    id,
	}, nil)
	return mapRPCError(err)
}

func (s *cloudRPCStore) GetAPITokenByHash(context.Context, string) (models.APIToken, error) {
	return models.APIToken{}, database.ErrNotFound
}

func (s *cloudRPCStore) TouchAPIToken(context.Context, string) error { return nil }

// cloudRPCFor returns a request-scoped cloudRPCStore when the session is in cloud mode
// and no direct PostgreSQL database connection is configured.
// cloudAuthRPCFor returns the active cloud provider's RPC client, provider name, and raw session
// token whenever the request uses a cloud backend ("postgres" cookie) and the provider client is
// enabled — regardless of whether a direct DATABASE_URL connection is also configured.
func (s *Server) cloudAuthRPCFor(r *http.Request) (*SupabaseClient, string, string, bool) {
	c, err := r.Cookie(dbTypeKey)
	if err != nil || c.Value != "postgres" {
		return nil, "", "", false
	}
	provider := s.requestCloudProvider(r)
	client, resolvedProvider := s.authClientFor(provider)
	if client == nil || !client.Enabled() {
		return nil, "", "", false
	}
	sessCookie, err := r.Cookie(sessionCookieName(resolvedProvider))
	if err != nil || strings.TrimSpace(sessCookie.Value) == "" {
		return nil, "", "", false
	}
	return client, resolvedProvider, strings.TrimSpace(sessCookie.Value), true
}

func (s *Server) cloudRPCFor(r *http.Request) (*cloudRPCStore, bool) {
	if s.remoteDBFor(r) != nil {
		return nil, false
	}
	client, _, token, ok := s.cloudAuthRPCFor(r)
	if !ok {
		return nil, false
	}
	return &cloudRPCStore{
		client: client,
		token:  token,
	}, true
}

func (s *Server) remoteDBFor(r *http.Request) database.Storer {
	provider := s.requestCloudProvider(r)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if provider == CloudProviderArianet {
		if s.dbArianet != nil {
			return s.dbArianet
		}
		if s.cloudProvider == CloudProviderArianet {
			return s.dbRemote
		}
		return nil
	}
	return s.dbRemote
}

// CreateAPITokenRaw is used by handleCreateToken in REST/RPC mode where the backend RPC
// generates and returns the raw API token directly.
func (s *cloudRPCStore) CreateAPITokenRaw(ctx context.Context, userID, name string) (models.APIToken, string, error) {
	var dto cloudAPITokenDTO
	err := s.client.callRPC(ctx, "lb_create_api_token", s.client.publicKey(), map[string]any{
		"p_token": s.token,
		"p_name":  strings.TrimSpace(name),
	}, &dto)
	if err != nil {
		return models.APIToken{}, "", mapRPCError(err)
	}
	raw := strings.TrimSpace(dto.RawToken)
	if raw == "" {
		raw = strings.TrimSpace(dto.Token)
	}
	tok := models.APIToken{
		ID:          dto.ID,
		UserID:      userID,
		Name:        dto.Name,
		TokenPrefix: dto.TokenPrefix,
		CreatedAt:   parseCloudTime(dto.CreatedAt),
	}
	if tok.TokenPrefix == "" && len(raw) >= 12 {
		tok.TokenPrefix = raw[:12]
	}
	return tok, raw, nil
}
