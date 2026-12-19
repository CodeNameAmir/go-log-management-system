package api

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"log-server/internal/database"
	"log-server/internal/models"
)

func (s *Server) saveUploadedFile(hdr *multipart.FileHeader) (safeName string, totalSize int64, errMsg string, status int) {
	file, err := hdr.Open()
	if err != nil {
		return "", 0, "failed to open uploaded file", http.StatusBadRequest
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
		return "", 0, "executable content not allowed", http.StatusBadRequest
	}

	safeName = database.SafeFileName(hdr.Filename)
	if safeName == "" || safeName == "." {
		return "", 0, "invalid filename", http.StatusBadRequest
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
		return "", 0, "storage error", http.StatusInternalServerError
	}
	defer dst.Close()

	if _, err := dst.Write(magic[:n]); err != nil {
		_ = os.Remove(dstPath)
		return "", 0, "write failed", http.StatusInternalServerError
	}
	written, err := io.Copy(dst, file)
	if err != nil {
		_ = os.Remove(dstPath)
		if err.Error() == "http: request body too large" {
			return "", 0, "file too large", http.StatusRequestEntityTooLarge
		}
		return "", 0, "write failed", http.StatusInternalServerError
	}
	return safeName, int64(n) + written, "", http.StatusOK
}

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

	var headers []*multipart.FileHeader
	if r.MultipartForm != nil {
		headers = append(headers, r.MultipartForm.File["files"]...)
		headers = append(headers, r.MultipartForm.File["file"]...)
	}
	if len(headers) == 0 {
		writeError(w, http.StatusBadRequest, "file field required")
		return
	}

	added := make([]models.LogAttachment, 0, len(headers))
	for _, hdr := range headers {
		safeName, totalSize, errMsg, status := s.saveUploadedFile(hdr)
		if errMsg != "" {
			for _, a := range added {
				_, _ = s.dbFor(r).DeleteAttachment(r.Context(), userID, id, a.ID)
				_ = tryRemoveFile(s.uploadDir, a.Path)
			}
			writeError(w, status, errMsg)
			return
		}
		att, err := s.dbFor(r).AddAttachment(r.Context(), userID, id, hdr.Filename, safeName, totalSize)
		if err != nil {
			_ = tryRemoveFile(s.uploadDir, safeName)
			slog.Error("add attachment", "err", err)
			writeError(w, http.StatusInternalServerError, "db error")
			return
		}
		added = append(added, att)
	}

	full, _ := s.dbFor(r).GetLog(r.Context(), userID, id)
	s.broker.Publish("log.updated", full)
	resp := map[string]any{
		"ok":          true,
		"attachments": added,
		"log":         full,
	}
	if len(added) > 0 {
		resp["name"] = added[0].Name
		resp["size"] = added[0].Size
		resp["url"] = "/uploads/" + added[0].Path
	}
	writeJSON(w, http.StatusOK, resp)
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
	attID := strings.TrimSpace(r.PathValue("attId"))
	if attID != "" {
		oldPath, err := s.dbFor(r).DeleteAttachment(r.Context(), userID, id, attID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "attachment not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "db error")
			return
		}
		if oldPath != "" {
			_ = tryRemoveFile(s.uploadDir, oldPath)
		}
	} else {
		oldPaths, err := s.dbFor(r).ClearAllAttachments(r.Context(), userID, id)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "log not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "db error")
			return
		}
		for _, p := range oldPaths {
			_ = tryRemoveFile(s.uploadDir, p)
		}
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
