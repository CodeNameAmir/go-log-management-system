package api

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"log-server/internal/database"
	"log-server/internal/models"
)

type tagReq struct {
	Name  string `json:"name"`
	Color string `json:"color"`
}

func (s *Server) handleListTags(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	tags, err := s.dbFor(r).ListTags(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list failed")
		return
	}
	if tags == nil {
		tags = []models.Tag{}
	}
	writeJSON(w, http.StatusOK, tags)
}

func (s *Server) handleCreateTag(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	var req tagReq
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Name = strings.TrimPrefix(strings.TrimSpace(req.Name), "#")
	req.Color = strings.TrimSpace(req.Color)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "name required (max 64 chars)")
		return
	}
	if !colorHexRe.MatchString(req.Color) {
		req.Color = "#64748b"
	}
	tag, err := s.dbFor(r).CreateTag(r.Context(), userID, req.Name, req.Color)
	if err != nil {
		if errors.Is(err, database.ErrDuplicate) {
			writeError(w, http.StatusConflict, "tag already exists")
			return
		}
		slog.Error("create tag", "err", err)
		writeError(w, http.StatusInternalServerError, "create failed")
		return
	}
	s.broker.Publish("tag.created", tag)
	writeJSON(w, http.StatusCreated, tag)
}

func (s *Server) handleUpdateTag(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req tagReq
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Name = strings.TrimPrefix(strings.TrimSpace(req.Name), "#")
	req.Color = strings.TrimSpace(req.Color)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "name required (max 64 chars)")
		return
	}
	if !colorHexRe.MatchString(req.Color) {
		req.Color = "#64748b"
	}
	tag, err := s.dbFor(r).UpdateTag(r.Context(), userID, id, req.Name, req.Color)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if errors.Is(err, database.ErrDuplicate) {
			writeError(w, http.StatusConflict, "tag already exists")
			return
		}
		slog.Error("update tag", "err", err)
		writeError(w, http.StatusInternalServerError, "update failed")
		return
	}
	s.broker.Publish("tag.updated", tag)
	writeJSON(w, http.StatusOK, tag)
}

func (s *Server) handleDeleteTag(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.dbFor(r).DeleteTag(r.Context(), userID, id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		slog.Error("delete tag", "err", err)
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	s.broker.Publish("tag.deleted", map[string]any{"id": id})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
