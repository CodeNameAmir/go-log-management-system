package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/getlantern/systray"
	"golang.org/x/crypto/bcrypt"

	"log-server/internal/api"
	"log-server/internal/database"
)

//go:embed all:web
var webFS embed.FS

//go:embed icon.ico
var trayIcon []byte

// Build-time variables injected via -ldflags "-X main.<name>=...".
// Only public client-side configuration may be injected into release binaries;
// server-side secrets (DATABASE_URL, *_SERVICE_ROLE_KEY, TURNSTILE_SECRET_KEY,
// RESEND_API_KEY) must stay strictly in runtime environment variables.
var (
	version                 = "dev"
	defaultCloudProvider    = ""
	defaultSupabaseURL      = ""
	defaultSupabaseAnonKey  = ""
	defaultArianetURL       = ""
	defaultArianetAnonKey   = ""
	defaultTurnstileSiteKey = ""
	defaultGoogleWebClientID = ""
)

// ANSI color codes for terminal output
const (
	colorReset  = "\033[0m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorRed    = "\033[31m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
)

var (
	serverAddr string
	appBaseDir string
)

// colorEnabled is detected once at startup based on the terminal capabilities.
var colorEnabled = detectColorSupport()

// noColor forces plain output when --no-color is passed.
var noColor bool

// quitChan is a global channel used to signal shutdown from the tray menu.
var quitChan = make(chan os.Signal, 1)

const appName = "logbook"

type appDirs struct {
	dataDir   string
	configDir string
	portable  bool
}

func main() {
	dirs := resolveAppDirs()
	_ = os.MkdirAll(dirs.dataDir, 0o755)
	_ = os.MkdirAll(dirs.configDir, 0o755)

	baseDir := dirs.dataDir
	configDir := dirs.configDir
	loadDotEnv(filepath.Join(configDir, ".env"))

	addr := flag.String("addr", ":8080", "HTTP listen address")
	pgURL := flag.String("db-url", "", "PostgreSQL connection URL (postgres://...)")
	turso := flag.Bool("turso", false, "Use Turso remote database instead of local SQLite")
	dbPath := flag.String("db", "logs.db", "SQLite database file path (or Turso URL like libsql://...)")
	dbToken := flag.String("db-token", "", "Turso authentication token (for remote databases)")
	addUser := flag.String("add-user", "", "Create a user (username:password) and exit")
	uploadDir := flag.String("uploads", "uploads", "Directory for uploaded files")
	maxUpload := flag.Int64("max-upload", 1<<30, "Max upload size in bytes (default 1 GiB)")
	debug := flag.Bool("debug", false, "Enable debug logging")
	noOpen := flag.Bool("no-open", false, "Do not automatically open the web UI in the default browser")
	noColorFlag := flag.Bool("no-color", false, "Disable colored terminal output")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	dbURLFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "db-url" {
			dbURLFlagSet = true
		}
	})
	serverAddr = *addr
	appBaseDir = baseDir
	noColor = *noColorFlag

	cloudProvider := api.NormalizeCloudProvider(envOrDefault("CLOUD_PROVIDER", defaultCloudProvider))
	supabaseDBURL := os.Getenv("DATABASE_URL")
	arianetDBURL := os.Getenv("ARIANET_DATABASE_URL")

	configPath := filepath.Join(configDir, "config.json")

	// Load optional configuration from config.json
	var fileCfg struct {
		DatabaseURL string `json:"database_url"`
		TursoURL    string `json:"turso_url"`
		TursoToken  string `json:"turso_token"`
	}
	if cfgFile, err := os.ReadFile(configPath); err == nil {
		_ = json.Unmarshal(cfgFile, &fileCfg)
	}

	if !dbURLFlagSet {
		switch cloudProvider {
		case api.CloudProviderArianet:
			if strings.TrimSpace(arianetDBURL) != "" {
				*pgURL = arianetDBURL
			} else {
				*pgURL = supabaseDBURL
			}
		case api.CloudProviderLocal:
			*pgURL = ""
		default:
			*pgURL = supabaseDBURL
		}
		if *pgURL == "" && cloudProvider != api.CloudProviderLocal {
			*pgURL = fileCfg.DatabaseURL
		}
	}

	if *turso {
		if *dbPath == "logs.db" {
			*dbPath = fileCfg.TursoURL
		}
		if *dbToken == "" {
			*dbToken = fileCfg.TursoToken
		}
	}

	// Determine log level based on --debug flag
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}

	handler := &coloredHandler{
		w:     os.Stderr,
		level: level,
		color: isTerminalColorSupported(),
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)

	api.SetColorEnabled(isTerminalColorSupported())

	resolvedDBPath := *dbPath
	if !strings.HasPrefix(resolvedDBPath, "libsql://") && !strings.HasPrefix(resolvedDBPath, "libsqls://") && !strings.HasPrefix(resolvedDBPath, "file:") {
		resolvedDBPath = resolvePath(baseDir, resolvedDBPath)
	}
	resolvedUploadDir := resolvePath(baseDir, *uploadDir)

	localDSN := buildDSN(resolvedDBPath, *dbToken)
	printBanner(*addr, resolvedDBPath, "")

	dbLocal, err := database.Open(localDSN)
	if err != nil {
		printError("Local database connection failed: %v", err)
		os.Exit(1)
	}
	defer dbLocal.Close()
	printSuccess("Local Database: Connected (%s)", resolvedDBPath)

	pgDSN := strings.TrimSpace(*pgURL)

	if *addUser != "" {
		var target database.Storer = dbLocal
		if pgDSN != "" {
			if pgDB, err := database.Open(pgDSN); err == nil {
				defer pgDB.Close()
				target = pgDB
			} else {
				printWarn("PostgreSQL connection failed (%v). Creating user in Local SQLite.", err)
			}
		}
		parts := strings.SplitN(*addUser, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || len(parts[1]) < 6 {
			printError("Usage: --add-user username:password (password min 6 chars)")
			os.Exit(1)
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(parts[1]), bcrypt.DefaultCost)
		if err != nil {
			printError("Password hash failed: %v", err)
			os.Exit(1)
		}
		u, err := target.CreateUser(context.Background(), strings.TrimSpace(parts[0]), string(hash))
		if err != nil {
			printError("Create user failed: %v", err)
			os.Exit(1)
		}
		printSuccess("User created: %s (id=%s, dialect=%s)", u.Username, u.ID, target.Dialect())
		return
	}

	broker := api.NewBroker()
	defer broker.Stop()
	printSuccess("Real-time: Enabled (SSE)")

	web, err := fs.Sub(webFS, "web")
	if err != nil {
		printError("Embedded web fs: %v", err)
		os.Exit(1)
	}

	srv := api.NewServer(dbLocal, nil, broker, api.Config{
		UploadDir:              resolvedUploadDir,
		ConfigPath:             configPath,
		PostgresDSN:            pgDSN,
		MaxUpload:              *maxUpload,
		WebFS:                  web,
		CloudProvider:          cloudProvider,
		SupabaseURL:            envOrDefault("SUPABASE_URL", defaultSupabaseURL),
		SupabaseAnonKey:        envOrDefault("SUPABASE_ANON_KEY", defaultSupabaseAnonKey),
		SupabaseServiceRoleKey: os.Getenv("SUPABASE_SERVICE_ROLE_KEY"),
		ArianetURL:             envOrDefault("ARIANET_URL", defaultArianetURL),
		ArianetAnonKey:         envOrDefault("ARIANET_ANON_KEY", defaultArianetAnonKey),
		ArianetServiceRoleKey:  os.Getenv("ARIANET_SERVICE_ROLE_KEY"),
		ArianetDatabaseURL:     arianetDBURL,
		TurnstileSiteKey:       envOrDefault("TURNSTILE_SITE_KEY", defaultTurnstileSiteKey),
		TurnstileSecretKey:     os.Getenv("TURNSTILE_SECRET_KEY"),
		ResendAPIKey:           os.Getenv("RESEND_API_KEY"),
		ResendFromEmail:        os.Getenv("RESEND_FROM_EMAIL"),
		GoogleWebClientID:      envOrDefault("GOOGLE_WEB_CLIENT_ID", defaultGoogleWebClientID),
	})

	printInfo("Cloud Provider: %s", cloudProvider)

	if pgDSN != "" {
		printInfo("Shared Database: Connecting to PostgreSQL in background...")
		go func() {
			var pgDB *database.DB
			var err error
			for attempt := 1; attempt <= 2; attempt++ {
				pgDB, err = database.Open(pgDSN)
				if err == nil {
					srv.SetRemoteDB(pgDB)
					printSuccess("Shared Database: Connected (PostgreSQL)")
					return
				}
				if attempt == 1 {
					time.Sleep(2 * time.Second)
				}
			}
			printWarn("PostgreSQL connection failed (%v). Local SQLite remains available.", err)
			srv.SetRemoteStatus("error", err.Error())
		}()
	}

	if ariDSN := strings.TrimSpace(arianetDBURL); ariDSN != "" && ariDSN != pgDSN {
		printInfo("Arianet Database: Connecting to PostgreSQL in background...")
		go func() {
			var ariDB *database.DB
			var err error
			for attempt := 1; attempt <= 2; attempt++ {
				ariDB, err = database.Open(ariDSN)
				if err == nil {
					srv.SetArianetDB(ariDB)
					printSuccess("Arianet Database: Connected (PostgreSQL)")
					return
				}
				if attempt == 1 {
					time.Sleep(2 * time.Second)
				}
			}
			printWarn("Arianet PostgreSQL connection failed (%v).", err)
			srv.SetArianetStatus("error", err.Error())
		}()
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           withMiddleware(srv, *debug),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
	}

	// Bind TCP listener synchronously so we can detect an already-running instance
	// and guarantee the server is ready before opening the browser tab.
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		localURL := serverURL(*addr)
		if isExistingInstanceRunning(localURL) {
			printInfo("Log Management System is already running at %s", localURL)
			if !*noOpen {
				openBrowser(localURL)
			}
			return
		}
		printError("HTTP server listen failed (%s): %v", *addr, err)
		os.Exit(1)
	}

	// Register OS signals for graceful shutdown. The same channel is used by the tray menu.
	signal.Notify(quitChan, os.Interrupt, syscall.SIGTERM)

	// Start HTTP server in background
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			printError("HTTP server: %v", err)
			os.Exit(1)
		}
	}()

	// Show ready info before tray starts
	printReady(*addr)

	// Open the web UI automatically in the user's default browser tab
	if !*noOpen {
		openBrowser(serverURL(*addr))
	}

	// Initialise system tray
	go func() {
		systray.Run(onReady, onExit)
	}()

	// Wait for quit signal (OS or tray)
	<-quitChan

	printWarn("Shutdown requested")
	broker.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		printError("Shutdown error: %v", err)
		_ = httpSrv.Close()
	}
	printInfo("Server stopped")
}

// onReady sets up the tray menu items.
func onReady() {
	// Set the tray icon using the embedded .ico file.
	systray.SetIcon(trayIcon)
	systray.SetTitle("LogBook")
	systray.SetTooltip("LogBook - Log Management System")

	openItem := systray.AddMenuItem("Open UI", "Open the web UI in the default browser")
	copyURLItem := systray.AddMenuItem("Copy Network URL", "Copy the local network URL to clipboard")
	openDirItem := systray.AddMenuItem("Open Data Folder", "Open the folder containing logs.db and uploads")
	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Quit", "Exit the application")

	go func() {
		for {
			select {
			case <-openItem.ClickedCh:
				openBrowser(serverURL(serverAddr))
			case <-copyURLItem.ClickedCh:
				url := networkURL(serverAddr)
				if err := copyToClipboard(url); err != nil {
					printWarn("Clipboard copy failed: %v", err)
				} else {
					printInfo("Copied network URL: %s", url)
				}
			case <-openDirItem.ClickedCh:
				openPath(appBaseDir)
			case <-quitItem.ClickedCh:
				// Signal shutdown via SIGTERM to trigger graceful shutdown.
				quitChan <- syscall.SIGTERM
				systray.Quit()
				return
			}
		}
	}()
}

func serverURL(addr string) string {
	port := extractPort(addr)
	if port == "" {
		port = "8080"
	}
	return "http://localhost:" + port
}

func networkURL(addr string) string {
	port := extractPort(addr)
	if port == "" {
		port = "8080"
	}
	if ip := pickDefaultIP(getLocalIPs()); ip != "" {
		return "http://" + ip + ":" + port
	}
	return "http://localhost:" + port
}

func isExistingInstanceRunning(baseURL string) bool {
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(strings.TrimRight(baseURL, "/") + "/healthz")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return false
	}
	return payload.Status == "ok"
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		printWarn("Could not open browser: %v", err)
	}
}

func openPath(path string) {
	if path == "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer", path)
	case "darwin":
		cmd = exec.Command("open", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	if err := cmd.Start(); err != nil {
		printWarn("Could not open folder: %v", err)
	}
}

func copyToClipboard(text string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("clip")
	case "darwin":
		cmd = exec.Command("pbcopy")
	default:
		if _, err := exec.LookPath("wl-copy"); err == nil {
			cmd = exec.Command("wl-copy")
		} else if _, err := exec.LookPath("xclip"); err == nil {
			cmd = exec.Command("xclip", "-selection", "clipboard")
		} else if _, err := exec.LookPath("xsel"); err == nil {
			cmd = exec.Command("xsel", "--clipboard", "--input")
		} else {
			return errors.New("no clipboard utility found (wl-copy, xclip, or xsel)")
		}
	}
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

// onExit is called when the tray exits.
func onExit() {
	// No additional cleanup needed; main will handle server shutdown.
}

// resolveAppDirs determines writable directories for user data and config.
//
// Precedence:
//  1. Portable mode: if the executable is named with "portable", contains a
//     portable marker (.portable), or already has logs.db/.env/config.json next
//     to it in a writable non-system directory, keep everything next to the binary.
//  2. `go run` / temp build directory: keep using the current working directory.
//  3. Installed / AppImage mode: use OS standard per-user directories:
//     - Linux: $XDG_DATA_HOME/logbook and $XDG_CONFIG_HOME/logbook
//     - Windows: %APPDATA%\logbook
//     - macOS: ~/Library/Application Support/logbook
func resolveAppDirs() appDirs {
	if os.Getenv("APPIMAGE") != "" {
		return defaultUserAppDirs()
	}

	exe, err := os.Executable()
	if err != nil {
		if wd, wdErr := os.Getwd(); wdErr == nil {
			return appDirs{dataDir: wd, configDir: wd, portable: true}
		}
		return defaultUserAppDirs()
	}
	if resolved, err2 := filepath.EvalSymlinks(exe); err2 == nil {
		exe = resolved
	}
	exeDir := filepath.Dir(exe)
	exeBase := strings.ToLower(filepath.Base(exe))

	if isTempOrGoRunDir(exeDir) {
		if wd, wdErr := os.Getwd(); wdErr == nil {
			return appDirs{dataDir: wd, configDir: wd, portable: true}
		}
		return defaultUserAppDirs()
	}

	if !isInstalledBinaryDir(exeDir) && (strings.Contains(exeBase, "portable") || hasPortableMarker(exeDir)) && isDirWritable(exeDir) {
		return appDirs{
			dataDir:   exeDir,
			configDir: exeDir,
			portable:  true,
		}
	}

	return defaultUserAppDirs()
}

func defaultUserAppDirs() appDirs {
	switch runtime.GOOS {
	case "windows":
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			dir := filepath.Join(cfg, appName)
			return appDirs{dataDir: dir, configDir: dir}
		}
	case "darwin":
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			dir := filepath.Join(cfg, appName)
			return appDirs{dataDir: dir, configDir: dir}
		}
	default:
		dataHome := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
		cfgHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
		home, _ := os.UserHomeDir()
		if dataHome == "" && home != "" {
			dataHome = filepath.Join(home, ".local", "share")
		}
		if cfgHome == "" && home != "" {
			cfgHome = filepath.Join(home, ".config")
		}
		if dataHome != "" && cfgHome != "" {
			return appDirs{
				dataDir:   filepath.Join(dataHome, appName),
				configDir: filepath.Join(cfgHome, appName),
			}
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return appDirs{dataDir: wd, configDir: wd}
	}
	return appDirs{dataDir: ".", configDir: "."}
}

func isTempOrGoRunDir(dir string) bool {
	return strings.Contains(dir, "go-build") || strings.HasPrefix(dir, os.TempDir())
}

func isInstalledBinaryDir(dir string) bool {
	clean := filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		lower := strings.ToLower(clean)
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
			if p := strings.TrimSpace(os.Getenv(env)); p != "" {
				pl := strings.ToLower(filepath.Clean(p))
				if lower == pl || strings.HasPrefix(lower, pl+string(os.PathSeparator)) {
					return true
				}
			}
		}
		return false
	}

	for _, prefix := range []string{"/usr/", "/bin", "/sbin", "/opt/", "/snap/", "/app/"} {
		p := strings.TrimSuffix(prefix, "/")
		if clean == p || strings.HasPrefix(clean, p+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func hasPortableMarker(dir string) bool {
	for _, name := range []string{".portable", "portable", "logs.db", ".env", "config.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".logbook-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return strings.TrimSpace(fallback)
}

func resolvePath(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

// loadDotEnv reads KEY=VALUE pairs from path (if present) into os.Setenv
// without overwriting already-set environment variables.
func loadDotEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if key != "" && os.Getenv(key) == "" {
			_ = os.Setenv(key, val)
		}
	}
}

// buildDSN builds the DSN for libsql (Turso) or local SQLite
func buildDSN(dbPath, dbToken string) string {
	// If it's a Turso URL (libsql:// or libsqls://), use it with auth token
	if strings.HasPrefix(dbPath, "libsql://") || strings.HasPrefix(dbPath, "libsqls://") {
		if dbToken != "" {
			return fmt.Sprintf("%s?authToken=%s", dbPath, dbToken)
		}
		return dbPath
	}
	// Local SQLite file - use WAL mode and foreign keys
	return fmt.Sprintf("file:%s?_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000", dbPath)
}

// withMiddleware applies request logging (only in debug mode) and recovery.
func withMiddleware(h http.Handler, debug bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("panic", "err", rec, "path", r.URL.Path)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		h.ServeHTTP(sw, r)
		// Only log in debug mode, and skip SSE/static to reduce noise
		if debug && r.URL.Path != "/api/events" && !strings.HasPrefix(r.URL.Path, "/static/") {
			slog.Debug("http",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"remote", r.RemoteAddr,
			)
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (sw *statusWriter) WriteHeader(code int) {
	if !sw.wrote {
		sw.status = code
		sw.wrote = true
	}
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *statusWriter) Write(b []byte) (int, error) {
	if !sw.wrote {
		sw.wrote = true
	}
	return sw.ResponseWriter.Write(b)
}

// Flush implements http.Flusher for SSE support
func (sw *statusWriter) Flush() {
	if flusher, ok := sw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// ============ Colored Terminal Output ============

type coloredHandler struct {
	w     io.Writer
	level slog.Level
	color bool
}

func (h *coloredHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *coloredHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level < h.level {
		return nil
	}

	var buf string
	if h.color {
		var levelColor string
		switch r.Level {
		case slog.LevelDebug:
			levelColor = colorCyan
		case slog.LevelInfo:
			levelColor = colorGreen
		case slog.LevelWarn:
			levelColor = colorYellow
		case slog.LevelError:
			levelColor = colorRed
		default:
			levelColor = colorReset
		}

		buf = fmt.Sprintf("%s[%s]%s %s\n",
			levelColor,
			strings.ToUpper(r.Level.String()),
			colorReset,
			r.Message,
		)
	} else {
		buf = fmt.Sprintf("[%s] %s\n", strings.ToUpper(r.Level.String()), r.Message)
	}

	// Add attributes in debug mode
	if h.level <= slog.LevelDebug && r.NumAttrs() > 0 {
		if h.color {
			buf += colorCyan
		}
		r.Attrs(func(a slog.Attr) bool {
			buf += fmt.Sprintf("  %s=%v", a.Key, a.Value)
			return true
		})
		if h.color {
			buf += colorReset + "\n"
		} else {
			buf += "\n"
		}
	}

	_, err := h.w.Write([]byte(buf))
	return err
}

func (h *coloredHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h
}

func (h *coloredHandler) WithGroup(name string) slog.Handler {
	return h
}

// ============ Banner Functions ============

func printBanner(addr, dbPath, supabaseURL string) {
	isColor := isTerminalColorSupported()

	sep := "═══════════════════════════════════════════════════════════"
	if !isColor {
		sep = strings.Repeat("=", 63)
	}

	fmt.Println()
	if isColor {
		fmt.Println(colorCyan + sep + colorReset)
		fmt.Println(colorBold + "                    Log Management System" + colorReset)
		fmt.Println(colorCyan + sep + colorReset)
		fmt.Printf("%sVersion:%s %s\n", colorCyan, colorReset, version)
		fmt.Printf("%sPlatform:%s %s / %s\n", colorCyan, colorReset, runtime.GOOS, runtime.GOARCH)
	} else {
		fmt.Println(sep)
		fmt.Println("                    Log Management System")
		fmt.Println(sep)
		fmt.Printf("Version: %s\n", version)
		fmt.Printf("Platform: %s / %s\n", runtime.GOOS, runtime.GOARCH)
	}
	fmt.Println()
	if isColor {
		fmt.Printf("%sAddress:%s %s\n", colorCyan, colorReset, addr)
		fmt.Printf("%sDatabase:%s %s\n", colorCyan, colorReset, dbPath)
	} else {
		fmt.Printf("Address: %s\n", addr)
		fmt.Printf("Database: %s\n", dbPath)
	}
	fmt.Println()
}

func printSuccess(format string, args ...interface{}) {
	if isTerminalColorSupported() {
		fmt.Printf(colorGreen+format+colorReset+"\n", args...)
	} else {
		fmt.Printf("[OK] "+format+"\n", args...)
	}
}

func printError(format string, args ...interface{}) {
	if isTerminalColorSupported() {
		fmt.Printf(colorRed+format+colorReset+"\n", args...)
	} else {
		fmt.Printf("[ERROR] "+format+"\n", args...)
	}
}

func printWarn(format string, args ...interface{}) {
	if isTerminalColorSupported() {
		fmt.Printf(colorYellow+format+colorReset+"\n", args...)
	} else {
		fmt.Printf("[WARN] "+format+"\n", args...)
	}
}

func printInfo(format string, args ...interface{}) {
	if isTerminalColorSupported() {
		fmt.Printf(colorCyan+format+colorReset+"\n", args...)
	} else {
		fmt.Printf("[INFO] "+format+"\n", args...)
	}
}

func printReady(addr string) {
	isColor := isTerminalColorSupported()
	localIPs := getLocalIPs()
	defaultIP := pickDefaultIP(localIPs)
	port := extractPort(addr)
	if port == "" {
		port = "8080"
	}
	fmt.Println()
	if isColor {
		fmt.Println(colorGreen + "═══════════════════════════════════════════════════════════" + colorReset)
		fmt.Println(colorBold + colorGreen + "                      Server Ready" + colorReset)
		fmt.Println(colorGreen + "═══════════════════════════════════════════════════════════" + colorReset)
		fmt.Println()
		fmt.Printf("  %sAccess from this device:%s\n", colorBold, colorReset)
		fmt.Printf("    • %shttp://localhost:%s %s\n", colorCyan, port, colorReset)
		fmt.Printf("    • %shttp://127.0.0.1:%s %s\n", colorCyan, port, colorReset)
		fmt.Println()
		if defaultIP != "" {
			fmt.Printf("  %sAccess from other devices on the same network:%s\n", colorBold, colorReset)
			fmt.Printf("    • %shttp://%s:%s %s\n", colorCyan, defaultIP, port, colorReset)
			fmt.Println()
			fmt.Printf("  %sOther detected IPs:%s\n", colorBold, colorReset)
			for _, ip := range localIPs {
				if ip != defaultIP {
					fmt.Printf("    • %shttp://%s:%s %s\n", colorCyan, ip, port, colorReset)
				}
			}
			fmt.Println()
		} else {
			fmt.Printf("  %sNo valid network IP found.%s\n", colorYellow, colorReset)
			fmt.Println()
		}
		fmt.Printf("  %sTroubleshooting:%s\n", colorBold, colorReset)
		fmt.Println("    1. Make sure your phone is on the same WiFi network")
		fmt.Println("    2. Check Windows Firewall: allow port 8080")
		fmt.Println("    3. Disable VPN or virtual adapters if not needed")
		fmt.Println()
		fmt.Println(colorGreen + "═══════════════════════════════════════════════════════════" + colorReset)
	} else {
		fmt.Println(strings.Repeat("=", 63))
		fmt.Println("                    Server Ready")
		fmt.Println(strings.Repeat("=", 63))
		fmt.Println()
		fmt.Println("  Access from this device:")
		fmt.Printf("    • http://localhost:%s\n", port)
		fmt.Printf("    • http://127.0.0.1:%s\n", port)
		fmt.Println()
		if defaultIP != "" {
			fmt.Println("  Access from other devices on the same network:")
			fmt.Printf("    • http://%s:%s\n", defaultIP, port)
			fmt.Println()
			fmt.Println("  Other detected IPs:")
			for _, ip := range localIPs {
				if ip != defaultIP {
					fmt.Printf("    • http://%s:%s\n", ip, port)
				}
			}
			fmt.Println()
		} else {
			fmt.Println("  No valid network IP found.")
			fmt.Println()
		}
		fmt.Println("  Troubleshooting:")
		fmt.Println("    1. Make sure your phone is on the same WiFi network")
		fmt.Println("    2. Check Windows Firewall: allow port 8080")
		fmt.Println("    3. Disable VPN or virtual adapters if not needed")
		fmt.Println()
	}
}

func getLocalIPs() []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	var ips []string

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip == nil || ip.IsLoopback() {
				continue
			}

			ip = ip.To4()
			if ip == nil {
				continue
			}

			ipStr := ip.String()
			if strings.HasPrefix(ipStr, "169.254.") {
				continue
			}
			if _, ok := seen[ipStr]; ok {
				continue
			}
			seen[ipStr] = struct{}{}
			ips = append(ips, ipStr)
		}
	}

	return ips
}

func pickDefaultIP(localIPs []string) string {
	for _, ip := range localIPs {
		if !strings.HasPrefix(ip, "169.254.") && !strings.HasPrefix(ip, "172.") && !strings.HasPrefix(ip, "192.168.") {
			return ip
		}
	}
	if len(localIPs) > 0 {
		return localIPs[0]
	}
	return ""
}

func extractPort(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return port
	}
	if strings.HasPrefix(addr, ":") {
		return strings.TrimPrefix(addr, ":")
	}
	if n, err := strconv.Atoi(addr); err == nil && n > 0 {
		return addr
	}
	return ""
}

func detectColorSupport() bool {
	// Standard convention: NO_COLOR present (any value) disables colors.
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	// TERM=dumb signals a terminal without ANSI support.
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	return consoleColorSupported()
}

func isTerminalColorSupported() bool {
	if noColor {
		return false
	}
	return colorEnabled
}
