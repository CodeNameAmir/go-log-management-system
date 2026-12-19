package api

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"log-server/internal/database"
	"log-server/internal/models"
)

// ColorEnabled controls whether terminal log output uses ANSI escape codes.
var ColorEnabled = true

// SetColorEnabled updates the terminal color output setting.
func SetColorEnabled(enabled bool) {
	ColorEnabled = enabled
}

var defaultTagPalette = []string{
	"#3b82f6", "#10b981", "#f59e0b", "#ec4899", "#8b5cf6",
	"#06b6d4", "#ef4444", "#84cc16", "#f97316", "#64748b",
}

type logReq struct {
	Message    string   `json:"message"`
	CategoryID *string  `json:"category_id"`
	Pinned     bool     `json:"pinned"`
	TagIDs     []string `json:"tag_ids"`
	Tags       []string `json:"tags"`
}

func (s *Server) handleBulkLogs(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	var req struct {
		IDs        []string `json:"ids"`
		Action     string   `json:"action"` // pin | unpin | delete | category | add_tag
		CategoryID *string  `json:"category_id"`
		Tag        string   `json:"tag"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if len(req.IDs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"affected": 0})
		return
	}
	if len(req.IDs) > 200 {
		writeError(w, http.StatusBadRequest, "bulk action limited to 200 logs")
		return
	}

	db := s.dbFor(r)
	var validCatID *string
	if req.Action == "category" && req.CategoryID != nil && strings.TrimSpace(*req.CategoryID) != "" {
		c, err := s.validateRequiredCategory(r, userID, req.CategoryID)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		validCatID = c
	}

	var addTagID string
	if req.Action == "add_tag" {
		clean := strings.TrimPrefix(strings.TrimSpace(req.Tag), "#")
		if clean == "" {
			writeError(w, http.StatusBadRequest, "tag required")
			return
		}
		tg, err := db.GetOrCreateTagByName(r.Context(), userID, clean, tagColorForName(clean))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "tag error")
			return
		}
		addTagID = tg.ID
	}

	affected := 0
	for _, id := range req.IDs {
		if _, err := uuid.Parse(id); err != nil {
			continue
		}
		switch req.Action {
		case "delete":
			if attPath, err := db.DeleteLog(r.Context(), userID, id); err == nil {
				if attPath != "" {
					_ = tryRemoveFile(s.uploadDir, attPath)
				}
				affected++
			}
		case "pin", "unpin":
			existing, err := db.GetLog(r.Context(), userID, id)
			if err != nil {
				continue
			}
			existing.Pinned = (req.Action == "pin")
			if _, err := db.UpdateLogAndGet(r.Context(), &existing, nil); err == nil {
				affected++
			}
		case "category":
			existing, err := db.GetLog(r.Context(), userID, id)
			if err != nil {
				continue
			}
			existing.CategoryID = validCatID
			if _, err := db.UpdateLogAndGet(r.Context(), &existing, nil); err == nil {
				affected++
			}
		case "add_tag":
			existing, err := db.GetLog(r.Context(), userID, id)
			if err != nil {
				continue
			}
			tagIDs := make([]string, 0, len(existing.Tags)+1)
			hasTag := false
			for _, t := range existing.Tags {
				tagIDs = append(tagIDs, t.ID)
				if t.ID == addTagID {
					hasTag = true
				}
			}
			if !hasTag {
				tagIDs = append(tagIDs, addTagID)
			}
			if _, err := db.UpdateLogAndGet(r.Context(), &existing, tagIDs); err == nil {
				affected++
			}
		default:
			writeError(w, http.StatusBadRequest, "unsupported bulk action")
			return
		}
	}

	s.broker.Publish("log.updated", map[string]any{"bulk": req.Action, "affected": affected})
	writeJSON(w, http.StatusOK, map[string]any{"affected": affected})
}

func (s *Server) handleCreateLog(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	var req logReq
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		writeError(w, http.StatusBadRequest, "message required")
		return
	}
	if len(req.Message) > 10000 {
		writeError(w, http.StatusBadRequest, "message too long")
		return
	}

	catID, err := s.validateRequiredCategory(r, userID, req.CategoryID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tagIDs, err := s.mergeTagIDsAndNames(r, userID, req.TagIDs, req.Tags)
	if err != nil {
		slog.Error("resolve tags", "err", err)
		writeError(w, http.StatusInternalServerError, "tag resolution failed")
		return
	}

	full, err := s.dbFor(r).CreateLogAndGet(r.Context(), &models.Log{
		UserID:     userID,
		Message:    req.Message,
		CategoryID: catID,
		Pinned:     req.Pinned,
	}, tagIDs)
	if err != nil {
		slog.Error("create log", "err", err)
		writeError(w, http.StatusInternalServerError, "create failed")
		return
	}
	s.broker.Publish("log.created", full)
	printLogEntry(full.CategoryName, full.Message)
	writeJSON(w, http.StatusCreated, full)
}

func (s *Server) handleUpdateLog(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req logReq
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		writeError(w, http.StatusBadRequest, "message required")
		return
	}
	if len(req.Message) > 10000 {
		writeError(w, http.StatusBadRequest, "message too long")
		return
	}

	existing, err := s.dbFor(r).GetLog(r.Context(), userID, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	catID, err := s.validateRequiredCategory(r, userID, req.CategoryID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tagIDs, err := s.mergeTagIDsAndNames(r, userID, req.TagIDs, req.Tags)
	if err != nil {
		slog.Error("resolve tags", "err", err)
		writeError(w, http.StatusInternalServerError, "tag resolution failed")
		return
	}

	existing.Message = req.Message
	existing.CategoryID = catID
	existing.Pinned = req.Pinned

	full, err := s.dbFor(r).UpdateLogAndGet(r.Context(), &existing, tagIDs)
	if err != nil {
		slog.Error("update log", "err", err)
		writeError(w, http.StatusInternalServerError, "update failed")
		return
	}
	s.broker.Publish("log.updated", full)
	writeJSON(w, http.StatusOK, full)
}

func (s *Server) handleDeleteLog(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existingAtts, _ := s.dbFor(r).ListAttachments(r.Context(), userID, id)
	attachPath, err := s.dbFor(r).DeleteLog(r.Context(), userID, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		slog.Error("delete log", "err", err)
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	removed := map[string]bool{}
	if attachPath != "" {
		_ = tryRemoveFile(s.uploadDir, attachPath)
		removed[attachPath] = true
	}
	for _, a := range existingAtts {
		if a.Path != "" && !removed[a.Path] {
			_ = tryRemoveFile(s.uploadDir, a.Path)
			removed[a.Path] = true
		}
	}
	s.broker.Publish("log.deleted", map[string]any{"id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTogglePin(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	pinned, full, err := s.dbFor(r).TogglePinAndGet(r.Context(), userID, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "toggle failed")
		return
	}
	s.broker.Publish("log.pinned", full)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "pinned": pinned, "log": full})
}

func (s *Server) handleGetLog(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	l, err := s.dbFor(r).GetLog(r.Context(), userID, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	f := models.Filter{
		UserID:     userID,
		Search:     strings.TrimSpace(r.URL.Query().Get("q")),
		CategoryID: strings.TrimSpace(r.URL.Query().Get("category_id")),
		TagID:      strings.TrimSpace(r.URL.Query().Get("tag_id")),
		Date:       strings.TrimSpace(r.URL.Query().Get("date")),
	}

	if pinnedStr := r.URL.Query().Get("pinned"); pinnedStr == "true" {
		v := true
		f.Pinned = &v
	} else if pinnedStr == "false" {
		v := false
		f.Pinned = &v
	}

	if r.URL.Query().Get("has_file") == "true" {
		f.HasFile = true
	}

	if sinceStr := r.URL.Query().Get("since"); sinceStr != "" {
		if sinceTime, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			f.Since = &sinceTime
		}
	}

	f.Limit = 20
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			f.Limit = n
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			f.Offset = n
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	logs, total, err := s.dbFor(r).ListLogs(ctx, f)
	if err != nil {
		slog.Warn("list logs", "err", err)
		writeError(w, http.StatusInternalServerError, "list failed")
		return
	}
	if logs == nil {
		logs = []models.Log{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":  logs,
		"total": total,
		"time":  time.Now().UTC().Unix(),
	})
}

func (s *Server) validateRequiredCategory(r *http.Request, userID string, raw *string) (*string, error) {
	if raw == nil {
		return nil, errors.New("category required")
	}
	v := strings.TrimSpace(*raw)
	if v == "" || v == "uncategorized" {
		return nil, errors.New("category required")
	}
	if _, err := uuid.Parse(v); err != nil {
		return nil, errors.New("invalid category_id")
	}
	if _, err := s.dbFor(r).GetCategory(r.Context(), userID, v); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, errors.New("unknown category")
		}
		return nil, errors.New("category lookup failed")
	}
	return &v, nil
}

func (s *Server) mergeTagIDsAndNames(r *http.Request, userID string, tagIDs, tagNames []string) ([]string, error) {
	out := make([]string, 0, len(tagIDs)+len(tagNames))
	seen := make(map[string]struct{})
	for _, id := range tagIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	resolved, err := s.resolveTagNames(r, userID, tagNames)
	if err != nil {
		return nil, err
	}
	for _, id := range resolved {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out, nil
}

func tagColorForName(name string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(name))))
	return defaultTagPalette[int(h.Sum32())%len(defaultTagPalette)]
}

func (s *Server) resolveTagNames(r *http.Request, userID string, names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, raw := range names {
		clean := strings.TrimPrefix(strings.TrimSpace(raw), "#")
		if clean == "" {
			continue
		}
		color := tagColorForName(clean)
		tag, err := s.dbFor(r).GetOrCreateTagByName(r.Context(), userID, clean, color)
		if err != nil {
			return nil, err
		}
		out = append(out, tag.ID)
	}
	return out, nil
}

func printLogEntry(category, message string) {
	if category == "" {
		category = "Uncategorized"
	}
	if len(message) > 60 {
		message = message[:57] + "..."
	}
	timestamp := time.Now().Format("15:04:05")
	if !ColorEnabled {
		fmt.Printf("%s [%s] %s\n", timestamp, category, message)
		return
	}
	fmt.Printf("\033[36m%s\033[0m [%s] %s\n", timestamp, category, message)
}
