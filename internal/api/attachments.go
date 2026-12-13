package api

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"log-server/internal/database"
)

func (s *Server) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	if s.dbFor(r).Dialect() == "postgres" {
		writeError(w, http.StatusForbidden, "file attachments are disabled for cloud database")
		return
	}
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, err := s.dbFor(r).GetLog(r.Context(), userID, id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "log not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "file too large or invalid upload")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file field required")
		return
	}
	defer file.Close()

	magic := make([]byte, 512)
	n, _ := file.Read(magic)
	detected := http.DetectContentType(magic[:n])

	if strings.HasPrefix(detected, "text/html") ||
		strings.HasPrefix(detected, "application/x-msdownload") ||
		strings.HasPrefix(detected, "application/x-executable") ||
		strings.HasPrefix(detected, "application/x-sh") ||
		strings.HasPrefix(detected, "application/x-msi") {
		writeError(w, http.StatusBadRequest, "executable content not allowed")
		return
	}

	safeName := database.SafeFileName(hdr.Filename)
	if safeName == "" || safeName == "." {
		writeError(w, http.StatusBadRequest, "invalid filename")
		return
	}

	dstPath := filepath.Join(s.uploadDir, safeName)
	base := safeName[:len(safeName)-len(filepath.Ext(safeName))]
	ext2 := filepath.Ext(safeName)
	counter := 1
	for {
		if _, statErr := os.Stat(dstPath); statErr != nil {
			break
		}
		safeName = fmt.Sprintf("%s_%d%s", base, counter, ext2)
		dstPath = filepath.Join(s.uploadDir, safeName)
		counter++
	}

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		slog.Error("create upload file", "err", err)
		writeError(w, http.StatusInternalServerError, "storage error")
		return
	}
	defer dst.Close()

	if _, err := dst.Write(magic[:n]); err != nil {
		_ = os.Remove(dstPath)
		writeError(w, http.StatusInternalServerError, "write failed")
		return
	}
	written, err := io.Copy(dst, file)
	if err != nil {
		_ = os.Remove(dstPath)
		if err.Error() == "http: request body too large" {
			writeError(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		writeError(w, http.StatusInternalServerError, "write failed")
		return
	}
	totalSize := int64(n) + written

	oldPath, err := s.dbFor(r).ClearAttachment(r.Context(), userID, id)
	if err != nil && !errors.Is(err, database.ErrNotFound) {
		slog.Warn("clear old attachment", "err", err)
	}
	if oldPath != "" {
		_ = tryRemoveFile(s.uploadDir, oldPath)
	}

	if err := s.dbFor(r).SetAttachment(r.Context(), userID, id, hdr.Filename, safeName, totalSize); err != nil {
		_ = os.Remove(dstPath)
		slog.Error("set attachment", "err", err)
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	full, _ := s.dbFor(r).GetLog(r.Context(), userID, id)
	s.broker.Publish("log.updated", full)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"name": hdr.Filename,
		"size": totalSize,
		"url":  "/uploads/" + safeName,
		"log":  full,
	})
}

func (s *Server) handleDeleteAttachment(w http.ResponseWriter, r *http.Request) {
	if s.dbFor(r).Dialect() == "postgres" {
		writeError(w, http.StatusForbidden, "file attachments are disabled for cloud database")
		return
	}
	userID := getUserID(r)
	id, err := paramID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	oldPath, err := s.dbFor(r).ClearAttachment(r.Context(), userID, id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "log not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	if oldPath != "" {
		_ = tryRemoveFile(s.uploadDir, oldPath)
	}
	full, _ := s.dbFor(r).GetLog(r.Context(), userID, id)
	s.broker.Publish("log.updated", full)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": full})
}

func tryRemoveFile(uploadDir, path string) error {
	if path == "" {
		return nil
	}
	if uploadDir == "" {
		uploadDir = "uploads"
	}
	abs, err := filepath.Abs(filepath.Join(uploadDir, filepath.Base(path)))
	if err != nil {
		return err
	}
	base, _ := filepath.Abs(uploadDir)
	if !strings.HasPrefix(abs, base) {
		return errors.New("path escape")
	}
	return os.Remove(abs)
}
