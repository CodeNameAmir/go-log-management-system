package models

import "time"

// User represents a registered user.
type User struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	Email              string    `json:"email,omitempty"`
	PasswordHash       string    `json:"-"`
	HasPassword        bool      `json:"has_password"`
	MustChangePassword bool      `json:"must_change_password"`
	CreatedAt          time.Time `json:"created_at"`
}

// Category represents a log category scoped to a user.
type Category struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id,omitempty"`
	Name      string    `json:"name"`
	Color     string    `json:"color"`
	LogCount  int64     `json:"log_count"`
	CreatedAt time.Time `json:"created_at"`
}

// Tag represents a user-scoped tag that can be attached to logs.
type Tag struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id,omitempty"`
	Name      string    `json:"name"`
	Color     string    `json:"color"`
	LogCount  int64     `json:"log_count"`
	CreatedAt time.Time `json:"created_at"`
}

// LogAttachment represents a file attached to a log entry (local SQLite).
type LogAttachment struct {
	ID        string    `json:"id"`
	LogID     string    `json:"log_id,omitempty"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// Log represents a single log entry.
type Log struct {
	ID             string          `json:"id"`
	UserID         string          `json:"user_id,omitempty"`
	Message        string          `json:"message"`
	CategoryID     *string         `json:"category_id"`
	CategoryName   string          `json:"category_name,omitempty"`
	CategoryColor  string          `json:"category_color,omitempty"`
	Tags           []Tag           `json:"tags"`
	Pinned         bool            `json:"pinned"`
	AttachmentName *string         `json:"attachment_name,omitempty"`
	AttachmentPath *string         `json:"attachment_path,omitempty"`
	AttachmentSize *int64          `json:"attachment_size,omitempty"`
	Attachments    []LogAttachment `json:"attachments,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// APIToken represents an API/webhook token for programmatic log ingestion.
type APIToken struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id,omitempty"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenHash   string     `json:"-"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// Session represents a persistent authenticated user session.
type Session struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	TokenHash string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// Filter describes search and filter parameters for listing logs.
type Filter struct {
	UserID     string
	Search     string
	CategoryID string     // empty = any, "uncategorized" = NULL, or UUID
	TagID      string     // empty = any, or UUID
	Pinned     *bool      // nil = any, true = only pinned, false = only unpinned
	HasFile    bool       // true = only logs with attachments
	Date       string     // YYYY-MM-DD in UTC
	Since      *time.Time // nil = any, otherwise filter by created_at >= since
	Limit      int
	Offset     int
}

// Stats contains aggregate counters for the dashboard and statistics view.
type Stats struct {
	TotalLogs       int64           `json:"total_logs"`
	PinnedLogs      int64           `json:"pinned_logs"`
	TotalCategories int64           `json:"total_categories"`
	ActiveTags      int64           `json:"active_tags"`
	ByCategory      []CategoryCount `json:"by_category"`
	ByTag           []TagCount      `json:"by_tag"`
	ByDay           []DayCount      `json:"by_day"`
}

// CategoryCount is a (category, count) pair for charts.
type CategoryCount struct {
	CategoryID    string `json:"category_id"`
	CategoryName  string `json:"category_name"`
	CategoryColor string `json:"category_color"`
	Count         int64  `json:"count"`
}

// TagCount is a (tag, count) pair for charts.
type TagCount struct {
	TagID    string `json:"tag_id"`
	TagName  string `json:"tag_name"`
	TagColor string `json:"tag_color"`
	Count    int64  `json:"count"`
}

// DayCount is a (day, count) pair for charts.
type DayCount struct {
	Day   string `json:"day"`
	Count int64  `json:"count"`
}

// SSEEvent describes a server-sent event payload.
type SSEEvent struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}
