package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"log-server/internal/database"
	"log-server/internal/models"
)

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	var sinceTime *time.Time
	if sinceStr := r.URL.Query().Get("since"); sinceStr != "" {
		if parsedTime, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			sinceTime = &parsedTime
		}
	}

	st, err := s.dbFor(r).StatsWithFilter(r.Context(), userID, sinceTime)
	if err != nil {
		slog.Error("stats", "err", err)
		writeError(w, http.StatusInternalServerError, "stats failed")
		return
	}
	if st.ByCategory == nil {
		st.ByCategory = []models.CategoryCount{}
	}
	if st.ByTag == nil {
		st.ByTag = []models.TagCount{}
	}
	if st.ByDay == nil {
		st.ByDay = []models.DayCount{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "csv" && format != "json" {
		writeError(w, http.StatusBadRequest, "format must be csv or json")
		return
	}

	userID := getUserID(r)
	f := models.Filter{
		UserID:     userID,
		Search:     strings.TrimSpace(r.URL.Query().Get("q")),
		CategoryID: strings.TrimSpace(r.URL.Query().Get("category_id")),
		TagID:      strings.TrimSpace(r.URL.Query().Get("tag_id")),
		Limit:      50000,
	}

	logs, _, err := s.dbFor(r).ListLogs(r.Context(), f)
	if err != nil {
		slog.Error("export list", "err", err)
		writeError(w, http.StatusInternalServerError, "export failed")
		return
	}
	if logs == nil {
		logs = []models.Log{}
	}

	ts := time.Now().UTC().Format("2006-01-02_15-04-05")

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="logs_`+ts+`.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(logs)

	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="logs_`+ts+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{
			"id", "category", "tags", "pinned", "message",
			"attachment", "attachment_size", "created_at", "updated_at",
		})
		for _, l := range logs {
			att := ""
			if l.AttachmentName != nil {
				att = *l.AttachmentName
			}
			attSize := ""
			if l.AttachmentSize != nil {
				attSize = strconv.FormatInt(*l.AttachmentSize, 10)
			}
			pinned := "false"
			if l.Pinned {
				pinned = "true"
			}
			tagNames := make([]string, 0, len(l.Tags))
			for _, t := range l.Tags {
				tagNames = append(tagNames, t.Name)
			}
			_ = cw.Write([]string{
				l.ID,
				l.CategoryName,
				strings.Join(tagNames, ","),
				pinned,
				l.Message,
				att,
				attSize,
				l.CreatedAt.Format(time.RFC3339),
				l.UpdatedAt.Format(time.RFC3339),
			})
		}
		cw.Flush()
	}
}

type importResult struct {
	Total      int64        `json:"total"`
	Imported   int64        `json:"imported"`
	Skipped    int64        `json:"skipped"`
	Failed     int64        `json:"failed"`
	Categories []string     `json:"categories"`
	Tags       []string     `json:"tags"`
	Preview    []models.Log `json:"preview"`
	Errors     []string     `json:"errors,omitempty"`
}

type importLogRow struct {
	Message       string
	CategoryName  string
	CategoryColor string
	Tags          []string
	Pinned        bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "csv" && format != "json" {
		writeError(w, http.StatusBadRequest, "format must be csv or json")
		return
	}

	body, fileName, err := readImportBody(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body) == 0 {
		writeError(w, http.StatusBadRequest, "uploaded file is empty")
		return
	}
	if fileName != "" {
		ext := strings.ToLower(filepath.Ext(fileName))
		if format == "csv" && ext != "" && ext != ".csv" {
			writeError(w, http.StatusBadRequest, "selected format does not match uploaded file")
			return
		}
		if format == "json" && ext != "" && ext != ".json" {
			writeError(w, http.StatusBadRequest, "selected format does not match uploaded file")
			return
		}
	}

	var parsed []importLogRow
	switch format {
	case "json":
		parsed, err = parseJSONImport(body)
	case "csv":
		parsed, err = parseCSVImport(body)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cats, err := s.dbFor(r).ListCategories(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load categories")
		return
	}
	catByName := make(map[string]models.Category, len(cats))
	for _, c := range cats {
		catByName[strings.ToLower(strings.TrimSpace(c.Name))] = c
	}

	existing, _, err := s.dbFor(r).ListLogs(r.Context(), models.Filter{UserID: userID, Limit: 50000})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing logs")
		return
	}
	seen := make(map[string]struct{}, len(existing)+len(parsed))
	for _, l := range existing {
		seen[logImportSignature(l.CategoryName, l.Message, l.CreatedAt, l.UpdatedAt)] = struct{}{}
	}

	result := importResult{
		Total:      int64(len(parsed)),
		Categories: []string{},
		Tags:       []string{},
		Preview:    []models.Log{},
	}
	usedCats := make(map[string]struct{})
	usedTags := make(map[string]struct{})
	for i, row := range parsed {
		line := i + 1
		row.Message = strings.TrimSpace(row.Message)
		row.CategoryName = strings.TrimSpace(row.CategoryName)
		row.CategoryColor = strings.TrimSpace(row.CategoryColor)

		if row.Message == "" {
			result.Skipped++
			appendImportError(&result, fmt.Sprintf("row %d skipped: empty message", line))
			continue
		}

		var catID *string
		if row.CategoryName != "" && !strings.EqualFold(row.CategoryName, "Uncategorized") {
			id, err := s.resolveImportCategory(r, userID, catByName, row.CategoryName, row.CategoryColor)
			if err != nil {
				result.Failed++
				appendImportError(&result, fmt.Sprintf("row %d failed: %v", line, err))
				continue
			}
			catID = &id
		}

		sig := logImportSignature(row.CategoryName, row.Message, row.CreatedAt, row.UpdatedAt)
		if _, ok := seen[sig]; ok {
			result.Skipped++
			continue
		}

		tagIDs, err := s.resolveTagNames(r, userID, row.Tags)
		if err != nil {
			result.Failed++
			appendImportError(&result, fmt.Sprintf("row %d failed: %v", line, err))
			continue
		}

		createdLog, err := s.dbFor(r).CreateLogAndGet(r.Context(), &models.Log{
			UserID:     userID,
			Message:    row.Message,
			CategoryID: catID,
			Pinned:     row.Pinned,
			CreatedAt:  row.CreatedAt,
			UpdatedAt:  row.UpdatedAt,
		}, tagIDs)
		if err != nil {
			result.Failed++
			appendImportError(&result, fmt.Sprintf("row %d failed: %v", line, err))
			continue
		}

		if createdLog.CategoryName != "" {
			if _, ok := usedCats[createdLog.CategoryName]; !ok {
				usedCats[createdLog.CategoryName] = struct{}{}
				result.Categories = append(result.Categories, createdLog.CategoryName)
			}
		}
		for _, tg := range createdLog.Tags {
			if _, ok := usedTags[tg.Name]; !ok {
				usedTags[tg.Name] = struct{}{}
				result.Tags = append(result.Tags, tg.Name)
			}
		}
		if len(result.Preview) < 5 {
			result.Preview = append(result.Preview, createdLog)
		}

		seen[sig] = struct{}{}
		result.Imported++
	}

	if result.Imported > 0 {
		s.broker.Publish("import.completed", result)
	}
	writeJSON(w, http.StatusOK, result)
}

func readImportBody(w http.ResponseWriter, r *http.Request) ([]byte, string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 50<<20)
	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)
	if strings.HasPrefix(mediaType, "multipart/") {
		if err := r.ParseMultipartForm(50 << 20); err != nil {
			return nil, "", fmt.Errorf("invalid upload: %w", err)
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			return nil, "", errors.New("file field is required")
		}
		defer file.Close()
		b, err := io.ReadAll(file)
		if err != nil {
			return nil, "", fmt.Errorf("failed to read uploaded file: %w", err)
		}
		return b, hdr.Filename, nil
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read request body: %w", err)
	}
	return b, "", nil
}

func parseJSONImport(data []byte) ([]importLogRow, error) {
	type rawRow struct {
		Message       string          `json:"message"`
		Category      string          `json:"category"`
		CategoryName  string          `json:"category_name"`
		CategoryColor string          `json:"category_color"`
		Pinned        bool            `json:"pinned"`
		Tags          json.RawMessage `json:"tags"`
		CreatedAt     time.Time       `json:"created_at"`
		UpdatedAt     time.Time       `json:"updated_at"`
	}

	var rows []rawRow
	if err := json.Unmarshal(data, &rows); err != nil {
		var wrapped struct {
			Logs []rawRow `json:"logs"`
		}
		if err2 := json.Unmarshal(data, &wrapped); err2 != nil || wrapped.Logs == nil {
			return nil, errors.New("invalid JSON import: expected an array of logs or {logs: [...]}")
		}
		rows = wrapped.Logs
	}

	out := make([]importLogRow, 0, len(rows))
	for _, r := range rows {
		cat := r.CategoryName
		if cat == "" {
			cat = r.Category
		}
		var tagNames []string
		if len(r.Tags) > 0 && string(r.Tags) != "null" {
			var strTags []string
			if err := json.Unmarshal(r.Tags, &strTags); err == nil {
				tagNames = strTags
			} else {
				var objTags []models.Tag
				if err := json.Unmarshal(r.Tags, &objTags); err == nil {
					for _, t := range objTags {
						tagNames = append(tagNames, t.Name)
					}
				}
			}
		}
		out = append(out, importLogRow{
			Message:       r.Message,
			CategoryName:  cat,
			CategoryColor: r.CategoryColor,
			Tags:          tagNames,
			Pinned:        r.Pinned,
			CreatedAt:     r.CreatedAt,
			UpdatedAt:     r.UpdatedAt,
		})
	}
	return out, nil
}

func parseCSVImport(data []byte) ([]importLogRow, error) {
	reader := csv.NewReader(strings.NewReader(string(data)))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true

	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV: %w", err)
	}
	if len(records) == 0 {
		return []importLogRow{}, nil
	}

	header := records[0]
	hasHeader := detectCSVHeader(header)
	start := 0
	if hasHeader {
		start = 1
	}

	out := make([]importLogRow, 0, len(records)-start)
	for i := start; i < len(records); i++ {
		row := records[i]
		if isBlankCSVRow(row) {
			continue
		}
		var l importLogRow
		if hasHeader {
			for j, val := range row {
				if j >= len(header) {
					continue
				}
				assignCSVField(&l, strings.ToLower(strings.TrimSpace(header[j])), val)
			}
		} else if len(row) >= 5 {
			l.CategoryName = strings.TrimSpace(row[1])
			l.Tags = splitTagList(row[2])
			l.Pinned = parseBool(row[3])
			l.Message = row[4]
		}
		out = append(out, l)
	}
	return out, nil
}

func detectCSVHeader(row []string) bool {
	known := map[string]struct{}{
		"id": {}, "category": {}, "category_name": {}, "tags": {},
		"pinned": {}, "message": {}, "created_at": {}, "updated_at": {},
	}
	for _, col := range row {
		if _, ok := known[strings.ToLower(strings.TrimSpace(col))]; ok {
			return true
		}
	}
	return false
}

func isBlankCSVRow(row []string) bool {
	for _, v := range row {
		if strings.TrimSpace(v) != "" {
			return false
		}
	}
	return true
}

func assignCSVField(l *importLogRow, col, val string) {
	val = strings.TrimSpace(val)
	switch col {
	case "category", "category_name":
		l.CategoryName = val
	case "category_color":
		l.CategoryColor = val
	case "tags":
		l.Tags = splitTagList(val)
	case "pinned":
		l.Pinned = parseBool(val)
	case "message":
		l.Message = val
	case "created_at":
		l.CreatedAt = parseImportTime(val)
	case "updated_at":
		l.UpdatedAt = parseImportTime(val)
	}
}

func splitTagList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimPrefix(strings.TrimSpace(p), "#")
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseImportTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func parseBool(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == "1" || s == "true" || s == "yes" || s == "y"
}

func (s *Server) resolveImportCategory(r *http.Request, userID string, cache map[string]models.Category, name, color string) (string, error) {
	if c, ok := cache[strings.ToLower(name)]; ok {
		return c.ID, nil
	}
	if !colorHexRe.MatchString(color) {
		color = "#3b82f6"
	}
	c, err := s.dbFor(r).CreateCategory(r.Context(), userID, name, color)
	if err != nil {
		if errors.Is(err, database.ErrDuplicate) {
			cats, listErr := s.dbFor(r).ListCategories(r.Context(), userID)
			if listErr != nil {
				return "", listErr
			}
			for _, cat := range cats {
				cache[strings.ToLower(strings.TrimSpace(cat.Name))] = cat
			}
			if cat, ok := cache[strings.ToLower(name)]; ok {
				return cat.ID, nil
			}
		}
		return "", err
	}
	cache[strings.ToLower(name)] = c
	return c.ID, nil
}

func logImportSignature(categoryName, message string, createdAt, updatedAt time.Time) string {
	t := createdAt
	if t.IsZero() {
		t = updatedAt
	}
	ts := ""
	if !t.IsZero() {
		ts = t.UTC().Format(time.RFC3339)
	}
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(categoryName)),
		strings.TrimSpace(message),
		ts,
	}, "|")
}

func appendImportError(result *importResult, msg string) {
	if len(result.Errors) < 100 {
		result.Errors = append(result.Errors, msg)
	}
}
