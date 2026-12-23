package api

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"log-server/internal/database"
	"log-server/internal/models"
)

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	tokens, err := s.dbFor(r).ListAPITokens(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list tokens failed")
		return
	}
	if tokens == nil {
		tokens = []models.APIToken{}
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeError(w, http.StatusBadRequest, "token name required (max 64 chars)")
		return
	}

	if rpc, ok := s.dbFor(r).(*cloudRPCStore); ok {
		tok, rawToken, err := rpc.CreateAPITokenRaw(r.Context(), userID, req.Name)
		if err != nil {
			slog.Error("create cloud api token", "err", err)
			writeError(w, http.StatusInternalServerError, "create token failed")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":     tok,
			"raw_token": rawToken,
		})
		return
	}

	rawHex, err := randomHexToken(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	rawToken := "lbk_" + rawHex
	prefix := rawToken[:12]

	tok, err := s.dbFor(r).CreateAPIToken(r.Context(), userID, req.Name, prefix, hashToken(rawToken))
	if err != nil {
		slog.Error("create api token", "err", err)
		writeError(w, http.StatusInternalServerError, "create token failed")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     tok,
		"raw_token": rawToken,
	})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.dbFor(r).DeleteAPIToken(r.Context(), userID, id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleIngestWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawToken string   `json:"token"`
		Message  string   `json:"message"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Pinned   bool     `json:"pinned"`
	}
	if err := readJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	rawToken := strings.TrimSpace(req.RawToken)
	if rawToken == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			rawToken = strings.TrimSpace(auth[7:])
		}
	}
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "api token required")
		return
	}

	targetDB := s.dbLocal
	tokHash := hashToken(rawToken)
	var tok models.APIToken
	var err error
	if rem := s.getRemoteDB(); rem != nil {
		tok, err = rem.GetAPITokenByHash(r.Context(), tokHash)
		if err == nil {
			targetDB = rem
		}
	}
	if tok.ID == "" {
		tok, err = s.dbLocal.GetAPITokenByHash(r.Context(), tokHash)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "invalid api token")
				return
			}
			writeError(w, http.StatusInternalServerError, "db error")
			return
		}
		targetDB = s.dbLocal
	}

	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		writeError(w, http.StatusBadRequest, "message required")
		return
	}

	var catID *string
	if catName := strings.TrimSpace(req.Category); catName != "" {
		cats, _ := targetDB.ListCategories(r.Context(), tok.UserID)
		for _, c := range cats {
			if strings.EqualFold(c.Name, catName) {
				id := c.ID
				catID = &id
				break
			}
		}
		if catID == nil {
			if c, err := targetDB.CreateCategory(r.Context(), tok.UserID, catName, "#3b82f6"); err == nil {
				catID = &c.ID
			}
		}
	}

	tagIDs := make([]string, 0, len(req.Tags))
	for i, raw := range req.Tags {
		clean := strings.TrimPrefix(strings.TrimSpace(raw), "#")
		if clean == "" {
			continue
		}
		color := defaultTagPalette[i%len(defaultTagPalette)]
		tag, err := targetDB.GetOrCreateTagByName(r.Context(), tok.UserID, clean, color)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "tag resolution failed")
			return
		}
		tagIDs = append(tagIDs, tag.ID)
	}

	full, err := targetDB.CreateLogAndGet(r.Context(), &models.Log{
		UserID:     tok.UserID,
		Message:    msg,
		CategoryID: catID,
		Pinned:     req.Pinned,
	}, tagIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create log failed")
		return
	}

	_ = targetDB.TouchAPIToken(r.Context(), tok.ID)
	s.broker.Publish("log.created", full)
	writeJSON(w, http.StatusCreated, full)
}
